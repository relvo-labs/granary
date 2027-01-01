// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
	"github.com/relvo-labs/granary/internal/pubsub"
)

// folderMarkerLocks are the kinds of protection a folder marker can have.
func folderMarkerLocks() map[string]map[string]string {
	return map[string]map[string]string{
		"compliance": {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
		"governance": {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
		"hold":       {lockHoldKey: "ON"},
	}
}

// folderMarkerPut stores the null version of a folder marker.
func folderMarkerPut(t *testing.T, obj ObjectLayer, bucket, object, content string, lock map[string]string) {
	t.Helper()
	metadata := map[string]string{"x-amz-meta-owner": "stored", "content-type": "text/stored", xhttp.AmzObjectTagging: "stored=yes"}
	maps.Copy(metadata, lock)
	if _, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{
		Versioned: true, VersionID: nullVersionID, UserDefined: metadata, MTime: UTCNow().Add(-time.Hour),
	}); err != nil {
		t.Fatal(err)
	}
}

type folderMarkerState struct {
	Content, ETag, Tags string
	ModTime             time.Time
	Metadata            map[string]string
	Versions            int
}

func folderMarkerGet(t *testing.T, obj ObjectLayer, bucket, object string) (state folderMarkerState) {
	t.Helper()
	gr, err := obj.GetObjectNInfo(t.Context(), bucket, object, nil, nil, ObjectOptions{VersionID: nullVersionID})
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	content, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	res, err := obj.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, oi := range res.Objects {
		if oi.Name == object {
			state.Versions++
		}
	}
	state.Content, state.ETag, state.Tags = string(content), gr.ObjInfo.ETag, gr.ObjInfo.UserTags
	state.ModTime, state.Metadata = gr.ObjInfo.ModTime, cloneMSS(gr.ObjInfo.UserDefined)
	return state
}

func folderMarkerUnchanged(t *testing.T, obj ObjectLayer, bucket, object string, before folderMarkerState) {
	t.Helper()
	if after := folderMarkerGet(t, obj, bucket, object); !reflect.DeepEqual(after, before) {
		t.Errorf("stored marker changed:\n got %+v\nwant %+v", after, before)
	}
}

// folderMarkerEvents returns a function that counts the creation events since
// its last call. Events are published synchronously.
func folderMarkerEvents(t *testing.T, bucket string) func() int {
	t.Helper()
	events, done := make(chan event.Event, 100), make(chan struct{})
	t.Cleanup(func() { close(done) })
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectCreatedAll), events, done, func(e event.Event) bool {
		return e.S3.Bucket.Name == bucket
	}); err != nil {
		t.Fatal(err)
	}
	return func() (n int) {
		for {
			select {
			case <-events:
				n++
			default:
				return n
			}
		}
	}
}

func folderMarkerTar(t *testing.T, name, content string, pax map[string]string) []byte {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	header := &tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o755, Size: int64(len(content)), PAXRecords: pax}
	if strings.HasSuffix(name, "/") {
		header.Typeflag = tar.TypeDir
	}
	if err := tw.WriteHeader(header); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(tw, content); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// folderMarkerPost is postReplicaRequest with the given file content.
func folderMarkerPost(t *testing.T, router http.Handler, bucket, object, content string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	form := postReplicaRequest(t, bucket, object, cred, nil, nil)
	body, err := io.ReadAll(form.Body)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+bucket, bytes.NewReader(bytes.Replace(body, []byte("post payload"), []byte(content), 1)))
	maps.Copy(req.Header, header)
	req.Header.Set("Content-Type", form.Header.Get("Content-Type"))
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// folderMarkerPutChunked sends content in signed chunks and declares size.
func folderMarkerPutChunked(t *testing.T, router http.Handler, bucket, object, content string, size int, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	const chunkSize = 64
	req, err := newTestStreamingRequest(http.MethodPut, getPutObjectURL("", bucket, object), int64(len(content)), chunkSize, strings.NewReader(content))
	if err != nil {
		t.Fatal(err)
	}
	maps.Copy(req.Header, header)
	req.Header.Set("x-amz-decoded-content-length", strconv.Itoa(size))
	now := UTCNow()
	signature, err := signStreamingRequest(req, cred.AccessKey, cred.SecretKey, now)
	if err != nil {
		t.Fatal(err)
	}
	if req, err = assembleStreamingChunks(req, strings.NewReader(content), chunkSize, cred.SecretKey, signature, now); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// folderMarkerWriteRequest creates the folder marker object with the given
// content. The content of a self-copy is that of the marker itself.
func folderMarkerWriteRequest(t *testing.T, router http.Handler, operation, bucket, object, content string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	header = header.Clone()
	if header == nil {
		header = http.Header{}
	}
	switch operation {
	case "put":
		return mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), []byte(content), header, cred)
	case "put-chunked":
		return folderMarkerPutChunked(t, router, bucket, object, content, len(content), header, cred)
	case "copy":
		source := "copy-source-data"
		if content == "" {
			source = "copy-source-empty"
		}
		header.Set(xhttp.AmzCopySource, "/"+bucket+"/"+source)
		return mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object), nil, header, cred)
	case "self-copy":
		header.Set(xhttp.AmzCopySource, "/"+bucket+"/"+object)
		header.Set(xhttp.AmzMetadataDirective, "REPLACE")
		return mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object), nil, header, cred)
	case "post":
		return folderMarkerPost(t, router, bucket, object, content, header, cred)
	case "extract":
		name := object
		if content != "" {
			// The only way to give an entry for a folder marker content. Such
			// names are rejected (#269).
			name = encodeDirObject(object)
		}
		header.Set(xhttp.AmzSnowballExtract, "true")
		return mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"), folderMarkerTar(t, name, content, nil), header, cred)
	}
	t.Fatalf("unknown operation %s", operation)
	return nil
}

// folderMarkerContentRejected checks that a request with content for a protected
// marker was rejected. Archive entries are rejected because of their name.
func folderMarkerContentRejected(t *testing.T, rec *httptest.ResponseRecorder, operation string) {
	t.Helper()
	if operation == "extract" {
		internalDirRejected(t, rec, false)
		return
	}
	replicaRepairLocked(t, rec)
}

var folderMarkerOperations = []string{"put", "put-chunked", "copy", "self-copy", "post", "extract"}

var folderMarkerActions = []string{"s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutObjectTagging"}

func folderMarkerSources(t *testing.T, obj ObjectLayer, bucket string) {
	t.Helper()
	for name, content := range map[string]string{"copy-source-data": "replacement", "copy-source-empty": ""} {
		if _, err := obj.PutObject(t.Context(), bucket, name, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
	}
}

func folderMarkerSuccess(rec *httptest.ResponseRecorder) bool {
	return rec.Code == http.StatusOK || rec.Code == http.StatusNoContent
}

// While the null version of a folder marker is protected, creating the folder
// again succeeds without changing anything and storing content is rejected,
// whichever request does it (#177).
func TestAPIFolderMarkerLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, append([]string{"s3:BypassGovernanceRetention"}, folderMarkerActions...)...)
		events := folderMarkerEvents(t, bucket)
		headers := map[string]http.Header{
			"plain": {},
			"metadata": {
				"X-Amz-Meta-Owner": {"request"}, xhttp.AmzObjectTagging: {"request=yes"}, xhttp.AmzTagDirective: {"REPLACE"},
				xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {replicaLockTime(96 * time.Hour)}, xhttp.AmzObjectLockLegalHold: {"OFF"},
			},
			// PUT cannot bypass a retention, even with the permission.
			"bypass": {xhttp.AmzObjectLockBypassGovernance: {"true"}},
		}
		for lockName, lock := range folderMarkerLocks() {
			for _, stored := range []string{"", "original"} {
				for _, operation := range folderMarkerOperations {
					for _, content := range []string{"", "replacement"} {
						if operation == "self-copy" && content != stored {
							if content != "" {
								continue
							}
							content = stored // the marker is its own source
						}
						for headerName, header := range headers {
							object := fmt.Sprintf("%s-%d-%s-%d-%s/", lockName, len(stored), operation, len(content), headerName)
							t.Run(instance+"/"+object, func(t *testing.T) {
								folderMarkerPut(t, obj, bucket, object, stored, lock)
								before := folderMarkerGet(t, obj, bucket, object)
								events()
								rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, header, cred)
								folderMarkerUnchanged(t, obj, bucket, object, before)
								if n := events(); n != 0 {
									t.Errorf("%d creation events", n)
								}
								if content != "" {
									folderMarkerContentRejected(t, rec, operation)
									return
								}
								if !folderMarkerSuccess(rec) {
									t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
								}
								if operation == "extract" {
									return // the response is about the archive
								}
								if got := strings.Trim(strings.Join(rec.Header()[xhttp.ETag], ""), `"`); got != before.ETag {
									t.Errorf("ETag %q, want that of the stored marker %q", got, before.ETag)
								}
								if strings.Contains(operation, "copy") && !strings.Contains(rec.Body.String(), before.ETag) {
									t.Errorf("copy result %s, want ETag %s", rec.Body, before.ETag)
								}
							})
						}
					}
				}
			}
		}
	}})
}

// Markers that are missing or not protected any more are written as before.
func TestAPIFolderMarkerUnprotected(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		events := folderMarkerEvents(t, bucket)
		locks := map[string]map[string]string{
			"missing":            nil,
			"unprotected":        {},
			"expired-compliance": {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(-time.Hour)},
			"expired-governance": {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(-time.Hour)},
			"hold-off":           {lockHoldKey: "OFF"},
		}
		for lockName, lock := range locks {
			for _, operation := range folderMarkerOperations {
				for _, content := range []string{"", "replacement"} {
					if operation == "self-copy" && lock == nil {
						continue
					}
					if operation == "extract" && content != "" {
						continue // always rejected (#269)
					}
					object := fmt.Sprintf("%s-%s-%d/", lockName, operation, len(content))
					t.Run(instance+"/"+object, func(t *testing.T) {
						var before folderMarkerState
						if lock != nil {
							stored := "original"
							if operation == "self-copy" {
								stored = content
							}
							folderMarkerPut(t, obj, bucket, object, stored, lock)
							before = folderMarkerGet(t, obj, bucket, object)
						}
						events()
						rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, http.Header{"X-Amz-Meta-Owner": {"request"}, xhttp.AmzObjectLockLegalHold: {"ON"}}, cred)
						if !folderMarkerSuccess(rec) {
							t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
						}
						after := folderMarkerGet(t, obj, bucket, object)
						if after.Content != content || after.Versions != 1 {
							t.Errorf("content %q in %d versions, want %q in one", after.Content, after.Versions, content)
						}
						if after.ModTime.Equal(before.ModTime) {
							t.Error("marker was not written")
						}
						// POST takes metadata from its form, and copies it from the source by default.
						if strings.HasPrefix(operation, "put") || operation == "self-copy" {
							if after.Metadata["X-Amz-Meta-Owner"] != "request" || after.Metadata[lockHoldKey] != "ON" {
								t.Errorf("metadata %v is not from the request", after.Metadata)
							}
						}
						if n := events(); n != 1 {
							t.Errorf("%d creation events, want 1", n)
						}
					})
				}
			}
		}
		t.Run(instance+"/object", func(t *testing.T) {
			old := replicaLockFixture(t, obj, bucket, "object", "", folderMarkerLocks()["compliance"])
			for _, content := range []string{"", "replacement"} {
				replicaLockOK(t, folderMarkerWriteRequest(t, router, "put", bucket, "object", content, nil, cred))
				replicaRepairContent(t, obj, bucket, "object", "", content)
				replicaRepairContent(t, obj, bucket, "object", old.VersionID, "original")
			}
		})
	}})
}

// Tools such as mc mirror and tar extraction create folders again and again. A
// default retention of the bucket protects them from the first time on.
func TestAPIFolderMarkerDefaultRetention(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		folderMarkerDefaultRetention(t, bucket)
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		for _, operation := range []string{"put", "put-chunked", "copy", "post", "extract"} {
			t.Run(instance+"/"+operation, func(t *testing.T) {
				object := operation + "/"
				if rec := folderMarkerWriteRequest(t, router, operation, bucket, object, "", nil, cred); !folderMarkerSuccess(rec) {
					t.Fatalf("first: HTTP %d: %s", rec.Code, rec.Body)
				}
				before := folderMarkerGet(t, obj, bucket, object)
				if before.Metadata[lockModeKey] != "COMPLIANCE" {
					t.Fatalf("default retention not applied: %v", before.Metadata)
				}
				for _, again := range []string{"put", "put-chunked", "copy", "post", "extract"} {
					if rec := folderMarkerWriteRequest(t, router, again, bucket, object, "", nil, cred); !folderMarkerSuccess(rec) {
						t.Errorf("%s again: HTTP %d: %s", again, rec.Code, rec.Body)
					}
					folderMarkerContentRejected(t, folderMarkerWriteRequest(t, router, again, bucket, object, "replacement", nil, cred), again)
				}
				folderMarkerUnchanged(t, obj, bucket, object, before)
			})
		}
		// An archive that contains the folder again still stores its files.
		t.Run(instance+"/archive", func(t *testing.T) {
			var archive bytes.Buffer
			tw := tar.NewWriter(&archive)
			for _, header := range []*tar.Header{{Name: "tree/", Typeflag: tar.TypeDir, Mode: 0o755}, {Name: "tree/file", Typeflag: tar.TypeReg, Mode: 0o644, Size: 4}} {
				if err := tw.WriteHeader(header); err != nil {
					t.Fatal(err)
				}
				if header.Size > 0 {
					if _, err := io.WriteString(tw, "data"); err != nil {
						t.Fatal(err)
					}
				}
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			for range 2 {
				replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"), archive.Bytes(), http.Header{xhttp.AmzSnowballExtract: {"true"}}, cred))
			}
			if folder, file := folderMarkerGet(t, obj, bucket, "tree/"), folderMarkerVersions(t, obj, bucket, "tree/file"); folder.Versions != 1 || file != 2 {
				t.Errorf("%d versions of the folder and %d of the file, want 1 and 2", folder.Versions, file)
			}
		})
	}})
}

func folderMarkerDefaultRetention(t *testing.T, bucket string) {
	t.Helper()
	replicaRepairBucket(t, bucket)
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

func folderMarkerVersions(t *testing.T, obj ObjectLayer, bucket, object string) (n int) {
	t.Helper()
	res, err := obj.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, oi := range res.Objects {
		if oi.Name == object {
			n++
		}
	}
	return n
}

// The success of an empty write must not hide that a request is not permitted
// or not valid, and no other spelling of a request gets past the check.
func TestAPIFolderMarkerLockNegative(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		all := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		putOnly := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion")
		noPut := newSSEReplTestUser(t, bucket, "s3:GetObject", "s3:GetObjectVersion", "s3:PutObjectRetention", "s3:PutObjectLegalHold")
		const object = "folder/"
		events := folderMarkerEvents(t, bucket)
		reset := func(t *testing.T) folderMarkerState {
			t.Helper()
			folderMarkerPut(t, obj, bucket, object, "", folderMarkerLocks()["compliance"])
			return folderMarkerGet(t, obj, bucket, object)
		}
		check := func(t *testing.T, before folderMarkerState, rec *httptest.ResponseRecorder, code int, errorCode string) {
			t.Helper()
			if rec.Code != code || (errorCode != "" && mpReplicaErrorCode(t, rec) != errorCode) {
				t.Errorf("HTTP %d: %s, want %d %s", rec.Code, rec.Body, code, errorCode)
			}
			folderMarkerUnchanged(t, obj, bucket, object, before)
			if n := events(); n != 0 {
				t.Errorf("%d creation events", n)
			}
		}
		retention := http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {replicaLockTime(time.Hour)}}
		for _, operation := range folderMarkerOperations {
			t.Run(instance+"/"+operation+"/no-put", func(t *testing.T) {
				check(t, reset(t), folderMarkerWriteRequest(t, router, operation, bucket, object, "", nil, noPut), http.StatusForbidden, "AccessDenied")
			})
			if operation == "post" {
				continue // does not take a lock from its headers
			}
			for name, tc := range map[string]struct {
				cred      auth.Credentials
				header    http.Header
				code      int
				errorCode string
			}{
				"no-retention":  {putOnly, retention, http.StatusForbidden, "AccessDenied"},
				"no-hold":       {putOnly, http.Header{xhttp.AmzObjectLockLegalHold: {"ON"}}, http.StatusForbidden, "AccessDenied"},
				"invalid-hold":  {all, http.Header{xhttp.AmzObjectLockLegalHold: {"on!"}}, http.StatusBadRequest, ""},
				"invalid-mode":  {all, http.Header{xhttp.AmzObjectLockMode: {"NONE"}, xhttp.AmzObjectLockRetainUntilDate: {replicaLockTime(time.Hour)}}, http.StatusBadRequest, ""},
				"mode-only":     {all, http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}}, http.StatusBadRequest, ""},
				"invalid-date":  {all, http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {"tomorrow"}}, http.StatusBadRequest, ""},
				"past-date":     {all, http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {replicaLockTime(-time.Hour)}}, http.StatusBadRequest, ""},
				"storage-class": {all, http.Header{xhttp.AmzStorageClass: {"NONE"}}, http.StatusBadRequest, "InvalidStorageClass"},
			} {
				t.Run(instance+"/"+operation+"/"+name, func(t *testing.T) {
					check(t, reset(t), folderMarkerWriteRequest(t, router, operation, bucket, object, "", tc.header, tc.cred), tc.code, tc.errorCode)
				})
			}
		}

		put := getPutObjectURL("", bucket, object)
		for name, tc := range map[string]struct {
			target, content string
			header          http.Header
			code            int
			errorCode       string
		}{
			"invalid-md5":     {put, "", http.Header{"Content-Md5": {"invalid"}}, http.StatusBadRequest, "InvalidDigest"},
			"wrong-md5":       {put, "", http.Header{"Content-Md5": {"XUFAKrxLKna5cZ2REBfFkg=="}}, http.StatusBadRequest, "BadDigest"},
			"wrong-checksum":  {put, "", http.Header{"X-Amz-Checksum-Crc32c": {"AAAAAQ=="}}, http.StatusBadRequest, ""},
			"invalid-tags":    {put, "", http.Header{xhttp.AmzObjectTagging: {"a=1&a=2"}}, http.StatusBadRequest, ""},
			"invalid-sse":     {put, "", http.Header{xhttp.AmzServerSideEncryptionCustomerAlgorithm: {"AES256"}}, http.StatusBadRequest, ""},
			"if-none-match":   {put, "", http.Header{xhttp.IfNoneMatch: {"*"}}, http.StatusPreconditionFailed, "PreconditionFailed"},
			"if-match-other":  {put, "", http.Header{xhttp.IfMatch: {"5d41402abc4b2a76b9719d911017c592"}}, http.StatusPreconditionFailed, ""},
			"version":         {put + "?versionId=null", "", nil, http.StatusBadRequest, "InvalidArgument"},
			"version-encoded": {put + "?%76ersionId=" + mustGetUUID(), "data", nil, http.StatusBadRequest, "InvalidArgument"},
			"status-header":   {put, "", http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}}, http.StatusForbidden, "AccessDenied"},
			"status-query":    {put + "?X-Amz-Replication-Status=REPLICA", "data", nil, http.StatusForbidden, "AccessDenied"},
			"replication":     {put, "data", http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}, http.StatusBadRequest, "InvalidRequest"},
			"repeated-bypass": {put, "data", http.Header{xhttp.AmzObjectLockBypassGovernance: {"true", "true"}}, http.StatusForbidden, "SignatureDoesNotMatch"},
			"encoded-slash":   {strings.TrimSuffix(put, "/") + "%2F", "data", nil, http.StatusBadRequest, "InvalidRequest"},
			"encoded-name":    {strings.TrimSuffix(put, "folder/") + "f%6Flder/", "data", nil, http.StatusBadRequest, "InvalidRequest"},
			"stored-name":     {strings.TrimSuffix(put, "/") + globalDirSuffix, "data", nil, http.StatusBadRequest, "XMinioInvalidObjectName"},
			"encoded-stored":  {strings.TrimSuffix(put, "/") + "%5F_XLDIR__", "data", nil, http.StatusBadRequest, "XMinioInvalidObjectName"},
			"lying-length":    {put, "data", http.Header{"X-Amz-Decoded-Content-Length": {"0"}}, http.StatusBadRequest, "InvalidRequest"},
		} {
			t.Run(instance+"/put/"+name, func(t *testing.T) {
				check(t, reset(t), mpReplicaDo(t, router, http.MethodPut, tc.target, []byte(tc.content), tc.header, all), tc.code, tc.errorCode)
			})
		}
		// The body has more than the declared number of bytes.
		t.Run(instance+"/put-chunked/lying-length", func(t *testing.T) {
			before := reset(t)
			rec := folderMarkerPutChunked(t, router, bucket, object, "data", 0, nil, all)
			if folderMarkerSuccess(rec) {
				t.Errorf("HTTP %d for content that is not empty", rec.Code)
			}
			check(t, before, rec, rec.Code, "")
		})
		// The name in the storage layer is rejected, also for an upload that an
		// earlier release has started (#269).
		t.Run(instance+"/multipart", func(t *testing.T) {
			before := reset(t)
			rec := mpReplicaDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, encodeDirObject(object)), nil, nil, all)
			check(t, before, rec, http.StatusBadRequest, "XMinioInvalidObjectName")
			upload, err := obj.NewMultipartUpload(t.Context(), bucket, encodeDirObject(object), ObjectOptions{Versioned: true})
			if err != nil {
				t.Fatal(err)
			}
			part, err := obj.PutObjectPart(t.Context(), bucket, encodeDirObject(object), upload.UploadID, 1, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, part.ETag)
			rec = mpReplicaDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, encodeDirObject(object), upload.UploadID), []byte(body), nil, all)
			check(t, before, rec, http.StatusBadRequest, "XMinioInvalidObjectName")
			// The name itself is rejected by the object layer.
			rec = mpReplicaDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, "missing/"), nil, nil, all)
			check(t, before, rec, http.StatusBadRequest, "XMinioInvalidObjectName")
		})
	}})
}

// Fan-out stores new versions, also of folder markers. The protected null
// version remains.
func TestPostPolicyFanOutFolderMarkerLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:PutObjectFanOut")
		fanOut := func(t *testing.T, object string) *httptest.ResponseRecorder {
			t.Helper()
			entry, err := json.Marshal(minio.PutObjectFanOutEntry{Key: object})
			if err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, fanOutAuthRequest(t, bucket, "fan", "v4", cred, []fanOutAuthField{{"x-minio-fanout-list", string(entry)}}))
			return rec
		}
		for lockName, lock := range folderMarkerLocks() {
			t.Run(instance+"/"+lockName, func(t *testing.T) {
				object := "fan-" + lockName + "/"
				folderMarkerPut(t, obj, bucket, object, "original", lock)
				before := folderMarkerGet(t, obj, bucket, object)
				replicaLockOK(t, fanOut(t, object))
				before.Versions++
				folderMarkerUnchanged(t, obj, bucket, object, before)
			})
		}
		// Imported settings can exclude folders from versioning, then fan-out
		// writes the null version as well.
		t.Run(instance+"/excluded", func(t *testing.T) {
			const object = "fan-excluded/"
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			versioning := *meta.versioningConfig
			versioning.ExcludeFolders = true
			meta.versioningConfig = &versioning
			globalBucketMetadataSys.Set(bucket, meta)
			folderMarkerPut(t, obj, bucket, object, "original", folderMarkerLocks()["compliance"])
			before := folderMarkerGet(t, obj, bucket, object)
			replicaRepairLocked(t, fanOut(t, object))
			folderMarkerUnchanged(t, obj, bucket, object, before)
			replicaLockOK(t, fanOut(t, "fan-missing/"))
		})
	}})
}

// folderMarkerRaceLayer runs before once, between the check of the request and
// the write.
type folderMarkerRaceLayer struct {
	ObjectLayer
	before func()
}

func (l *folderMarkerRaceLayer) race() {
	if before := l.before; before != nil {
		l.before = nil
		before()
	}
}

func (l *folderMarkerRaceLayer) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	l.race()
	return l.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

func (l *folderMarkerRaceLayer) CopyObject(ctx context.Context, srcBucket, srcObject, dstBucket, dstObject string, srcInfo ObjectInfo, srcOpts, dstOpts ObjectOptions) (ObjectInfo, error) {
	l.race()
	return l.ObjectLayer.CopyObject(ctx, srcBucket, srcObject, dstBucket, dstObject, srcInfo, srcOpts, dstOpts)
}

// A marker that becomes protected, or unreadable, after the check of the
// request is found under the lock of the write.
func TestAPIFolderMarkerLockRace(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		events := folderMarkerEvents(t, bucket)
		layer := &folderMarkerRaceLayer{ObjectLayer: obj}
		setObjectLayer(layer)
		defer setObjectLayer(obj)
		for _, operation := range folderMarkerOperations {
			for _, content := range []string{"", "replacement"} {
				for _, existed := range []bool{true, false} {
					if operation == "self-copy" && !existed {
						continue
					}
					if operation == "extract" && content != "" {
						continue // rejected before anything is written (#269)
					}
					object := fmt.Sprintf("race-%s-%d-%t/", operation, len(content), existed)
					t.Run(instance+"/"+object, func(t *testing.T) {
						if existed {
							folderMarkerPut(t, obj, bucket, object, content, nil)
						}
						var before folderMarkerState
						layer.before = func() {
							folderMarkerPut(t, obj, bucket, object, content, folderMarkerLocks()["hold"])
							before = folderMarkerGet(t, obj, bucket, object)
						}
						events()
						rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, nil, cred)
						if content != "" {
							replicaRepairLocked(t, rec)
						} else if !folderMarkerSuccess(rec) {
							t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
						}
						folderMarkerUnchanged(t, obj, bucket, object, before)
						if n := events(); n != 0 {
							t.Errorf("%d creation events", n)
						}
					})
				}
			}
			t.Run(instance+"/unreadable/"+operation, func(t *testing.T) {
				object := "unreadable-" + operation + "/"
				folderMarkerPut(t, obj, bucket, object, "", nil)
				layer.before = func() { folderMarkerCorrupt(t, obj, bucket, object) }
				rec := folderMarkerWriteRequest(t, router, operation, bucket, object, "", nil, cred)
				if folderMarkerSuccess(rec) {
					t.Errorf("HTTP %d although the marker cannot be read", rec.Code)
				}
				folderMarkerCorrupted(t, obj, bucket, object)
			})
		}
	}})
}

func folderMarkerCorrupt(t *testing.T, obj ObjectLayer, bucket, object string) {
	t.Helper()
	for _, dir := range recreateDrives(obj) {
		if err := os.WriteFile(path.Join(dir, bucket, encodeDirObject(object), xlStorageFormatFile), []byte("corrupted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func folderMarkerCorrupted(t *testing.T, obj ObjectLayer, bucket, object string) {
	t.Helper()
	for _, dir := range recreateDrives(obj) {
		if data, err := os.ReadFile(path.Join(dir, bucket, encodeDirObject(object), xlStorageFormatFile)); err != nil || string(data) != "corrupted" {
			t.Fatalf("unreadable marker was replaced (%v)", err)
		}
	}
}

// Nothing is written if it is not known whether the marker is protected.
func TestAPIFolderMarkerUnreadable(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		for _, operation := range []string{"put", "put-chunked", "copy", "post", "extract"} {
			for _, content := range []string{"", "replacement"} {
				object := fmt.Sprintf("%s-%d/", operation, len(content))
				t.Run(instance+"/"+object, func(t *testing.T) {
					folderMarkerPut(t, obj, bucket, object, "", folderMarkerLocks()["compliance"])
					folderMarkerCorrupt(t, obj, bucket, object)
					rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, nil, cred)
					if folderMarkerSuccess(rec) {
						t.Errorf("HTTP %d although the marker cannot be read", rec.Code)
					}
					folderMarkerCorrupted(t, obj, bucket, object)
				})
			}
		}
	}})
}

// The ETag of an encrypted marker is reported like that of any other object.
func TestAPIFolderMarkerLockEncrypted(t *testing.T) {
	previousKMS := GlobalKMS
	GlobalKMS = kms.NewStub("folder-marker-key")
	defer func() { GlobalKMS = previousKMS }()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		sse := http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}
		for _, stored := range []string{"", "original"} {
			t.Run(fmt.Sprintf("%s/%d", instance, len(stored)), func(t *testing.T) {
				object := fmt.Sprintf("encrypted-%d/", len(stored))
				header := sse.Clone()
				header.Set(xhttp.AmzObjectLockLegalHold, "ON")
				first := folderMarkerWriteRequest(t, router, "put", bucket, object, stored, header, cred)
				replicaLockOK(t, first)
				before := replicaLockInfo(t, obj, ObjectInfo{Bucket: bucket, Name: object, VersionID: nullVersionID})
				for _, again := range []http.Header{sse, {}} {
					rec := folderMarkerWriteRequest(t, router, "put", bucket, object, "", again, cred)
					replicaLockOK(t, rec)
					if got, want := rec.Header()[xhttp.ETag], first.Header()[xhttp.ETag]; !reflect.DeepEqual(got, want) {
						t.Errorf("ETag %v, want %v", got, want)
					}
					if got := rec.Header().Get(xhttp.AmzServerSideEncryption); got != "AES256" {
						t.Errorf("encryption %q, want that of the stored marker", got)
					}
					replicaRepairLocked(t, folderMarkerWriteRequest(t, router, "put", bucket, object, "replacement", again, cred))
				}
				if after := replicaLockInfo(t, obj, before); !after.ModTime.Equal(before.ModTime) || after.ETag != before.ETag {
					t.Error("stored marker changed")
				}
			})
		}
	}})
}

func folderMarkerCRC32C(content string) string {
	sum := crc32.Checksum([]byte(content), crc32.MakeTable(crc32.Castagnoli))
	return base64.StdEncoding.EncodeToString(binary.BigEndian.AppendUint32(nil, sum))
}

// The writer may not be allowed to read the marker, so the response does not
// name the KMS key of its content.
func TestAPIFolderMarkerLockKMSKey(t *testing.T) {
	previousKMS := GlobalKMS
	GlobalKMS = kms.NewStub("folder-marker-key")
	defer func() { GlobalKMS = previousKMS }()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		folderMarkerSources(t, obj, bucket)
		owner := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		putOnly := newSSEReplTestUser(t, bucket, "s3:PutObject")
		for _, stored := range []string{"", "original"} {
			t.Run(fmt.Sprintf("%s/%d", instance, len(stored)), func(t *testing.T) {
				object := fmt.Sprintf("kms-%d/", len(stored))
				first := folderMarkerWriteRequest(t, router, "put", bucket, object, stored, http.Header{
					xhttp.AmzServerSideEncryption: {"aws:kms"}, xhttp.AmzServerSideEncryptionKmsID: {"folder-marker-key"}, xhttp.AmzObjectLockLegalHold: {"ON"},
					"X-Amz-Checksum-Algorithm": {"CRC32C"}, "X-Amz-Checksum-Crc32c": {folderMarkerCRC32C(stored)},
				}, owner)
				replicaLockOK(t, first)
				if first.Header().Get("X-Amz-Checksum-Crc32c") == "" {
					t.Fatal("the marker has no checksum")
				}
				if first.Header().Get(xhttp.AmzServerSideEncryptionKmsID) == "" {
					t.Fatal("the marker is not encrypted with a KMS key")
				}
				rec := folderMarkerWriteRequest(t, router, "put", bucket, object, "", nil, putOnly)
				replicaLockOK(t, rec)
				if got := rec.Header().Get(xhttp.AmzServerSideEncryption); got != "aws:kms" {
					t.Errorf("encryption %q, want that of the stored marker", got)
				}
				for key, values := range rec.Header() {
					if strings.Contains(strings.ToLower(key), "kms") || strings.Contains(strings.Join(values, ","), "folder-marker-key") {
						t.Errorf("response has %s: %v", key, values)
					}
				}
				// Nor may it get the checksum of the stored content.
				if stored == "" {
					return // it would be that of the request
				}
				for operation, cred := range map[string]auth.Credentials{"put": putOnly, "copy": owner, "post": putOnly} {
					rec = folderMarkerWriteRequest(t, router, operation, bucket, object, "", nil, cred)
					if !folderMarkerSuccess(rec) {
						t.Errorf("%s: HTTP %d: %s", operation, rec.Code, rec.Body)
					}
					for key, values := range rec.Header() {
						if strings.Contains(strings.ToLower(key), "checksum") {
							t.Errorf("%s: response has %s: %v", operation, key, values)
						}
					}
				}
			})
		}
	}})
}

// The marker can be in another pool than the one selected for the write.
func TestAPIFolderMarkerLockPools(t *testing.T) {
	resetTestGlobals()
	obj, dirs, err := prepareErasurePools()
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(dirs)
	defer obj.Shutdown(context.Background())
	bucket, router, err := initAPIHandlerTest(t.Context(), obj, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	setObjectLayer(obj)
	replicaRepairBucket(t, bucket)
	folderMarkerSources(t, obj, bucket)
	cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
	for pool, layer := range obj.(*erasureServerPools).serverPools {
		for _, operation := range folderMarkerOperations {
			t.Run(fmt.Sprintf("pool%d/%s", pool, operation), func(t *testing.T) {
				put := func(object, content string, lock map[string]string) {
					t.Helper()
					if _, err := layer.PutObject(t.Context(), bucket, encodeDirObject(object), mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{
						Versioned: true, VersionID: nullVersionID, UserDefined: cloneMSS(lock), MTime: UTCNow().Add(-time.Hour),
					}); err != nil {
						t.Fatal(err)
					}
				}
				for _, content := range []string{"", "replacement"} {
					object := fmt.Sprintf("pool%d-%s-%d/", pool, operation, len(content))
					put(object, content, folderMarkerLocks()["compliance"])
					before := folderMarkerGet(t, obj, bucket, object)
					for range 5 { // the pool is selected at random
						rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, nil, cred)
						if content != "" {
							folderMarkerContentRejected(t, rec, operation)
						} else if !folderMarkerSuccess(rec) {
							t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
						}
						folderMarkerUnchanged(t, obj, bucket, object, before)
					}
					if operation == "extract" && content != "" {
						continue // always rejected (#269)
					}
					object = "un" + object
					put(object, content, nil)
					before = folderMarkerGet(t, obj, bucket, object)
					if rec := folderMarkerWriteRequest(t, router, operation, bucket, object, content, nil, cred); !folderMarkerSuccess(rec) {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
					}
					if after := folderMarkerGet(t, obj, bucket, object); after.Content != content || after.ModTime.Equal(before.ModTime) {
						t.Errorf("unprotected marker was not written: %+v", after)
					}
				}
			})
		}
	}
	// CopyObject holds the lock of all pools.
	t.Run("copy-race", func(t *testing.T) {
		layer := &folderMarkerRaceLayer{ObjectLayer: obj}
		setObjectLayer(layer)
		defer setObjectLayer(obj)
		for i, content := range []string{"", "replacement"} {
			object := fmt.Sprintf("copy-race-%d/", i)
			var before folderMarkerState
			layer.before = func() {
				folderMarkerPut(t, obj, bucket, object, content, folderMarkerLocks()["hold"])
				before = folderMarkerGet(t, obj, bucket, object)
			}
			rec := folderMarkerWriteRequest(t, router, "copy", bucket, object, content, nil, cred)
			if content != "" {
				replicaRepairLocked(t, rec)
			} else {
				replicaLockOK(t, rec)
			}
			folderMarkerUnchanged(t, obj, bucket, object, before)
		}
	})
}

// Batch replication from a remote source writes to the object layer directly.
func TestBatchReplicateFolderMarkerLock(t *testing.T) {
	ts := StartTestServer(t, ErasureSDStr)
	defer ts.Stop()
	core, err := minio.NewCore(ts.Server.Listener.Addr().String(), &minio.Options{Creds: credentials.NewStaticV4(ts.AccessKey, ts.SecretKey, "")})
	if err != nil {
		t.Fatal(err)
	}
	source, target := getRandomBucketName(), getRandomBucketName()
	for _, bucket := range []string{source, target} {
		if err := ts.Obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	replicaRepairBucket(t, target)
	locks := folderMarkerLocks()
	locks["unprotected"] = nil
	for _, resource := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
		job := &BatchJobReplicateV1{Source: BatchJobReplicateSource{Type: resource, Bucket: source}, Target: BatchJobReplicateTarget{Bucket: target}}
		for lockName, lock := range locks {
			for _, content := range []string{"", "replacement"} {
				t.Run(fmt.Sprintf("%s/%s/%d", resource, lockName, len(content)), func(t *testing.T) {
					object := fmt.Sprintf("%s-%s-%d/", resource, lockName, len(content))
					src, err := ts.Obj.PutObject(t.Context(), source, object, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					folderMarkerPut(t, ts.Obj, target, object, "original", lock)
					before := folderMarkerGet(t, ts.Obj, target, object)
					err = job.ReplicateFromSource(t.Context(), ts.Obj, core, src, false)
					if lock == nil {
						if after := folderMarkerGet(t, ts.Obj, target, object); err != nil || after.Content != content || after.Versions != 1 {
							t.Errorf("unprotected marker was not replaced: %+v, %v", after, err)
						}
						return
					}
					if _, locked := err.(ObjectLocked); locked != (content != "") || (err != nil && !locked) {
						t.Errorf("unexpected result %v", err)
					}
					folderMarkerUnchanged(t, ts.Obj, target, object, before)
				})
			}
		}
	}
}

// Batch replication copies objects that were uploaded in parts in the same way.
// The object layer accepts such uploads for the name of a marker on the drives.
func TestBatchReplicateFolderMarkerLockMultipart(t *testing.T) {
	ts := StartTestServer(t, ErasureSDStr)
	defer ts.Stop()
	core, err := minio.NewCore(ts.Server.Listener.Addr().String(), &minio.Options{Creds: credentials.NewStaticV4(ts.AccessKey, ts.SecretKey, "")})
	if err != nil {
		t.Fatal(err)
	}
	source, target, unlocked := getRandomBucketName(), getRandomBucketName(), getRandomBucketName()
	for _, bucket := range []string{source, target, unlocked} {
		if err := ts.Obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	replicaRepairBucket(t, target)
	// upload stores name in the source and returns it as listed there. A remote
	// server that is not based on MinIO can list any name.
	upload := func(t *testing.T, name, content string) ObjectInfo {
		t.Helper()
		stored := encodeDirObject(name)
		res, err := ts.Obj.NewMultipartUpload(t.Context(), source, stored, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		part, err := ts.Obj.PutObjectPart(t.Context(), source, stored, res.UploadID, 1, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		oi, err := ts.Obj.CompleteMultipartUpload(t.Context(), source, stored, res.UploadID, []CompletePart{{PartNumber: 1, ETag: part.ETag}}, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasSuffix(oi.ETag, "-1") {
			t.Fatalf("ETag %q is not that of a multipart upload", oi.ETag)
		}
		oi.Name = name
		return oi
	}
	locks := folderMarkerLocks()
	locks["expired"] = map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(-time.Hour)}
	locks["unprotected"] = map[string]string{}
	for _, resource := range []BatchJobReplicateResourceType{BatchJobReplicateResourceMinIO, BatchJobReplicateResourceS3} {
		job := func(bucket string) *BatchJobReplicateV1 {
			return &BatchJobReplicateV1{Source: BatchJobReplicateSource{Type: resource, Bucket: source}, Target: BatchJobReplicateTarget{Bucket: bucket}}
		}
		for lockName, lock := range locks {
			for _, content := range []string{"", "replacement"} {
				for _, stored := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/%d/stored-name=%t", resource, lockName, len(content), stored), func(t *testing.T) {
						object := fmt.Sprintf("%s-%s-%d-%t/", resource, lockName, len(content), stored)
						name := object
						if stored {
							name = encodeDirObject(object)
						}
						src := upload(t, name, content)
						folderMarkerPut(t, ts.Obj, target, object, "original", lock)
						before := folderMarkerGet(t, ts.Obj, target, object)
						err := job(target).ReplicateFromSource(t.Context(), ts.Obj, core, src, false)
						if folderMarkerLocks()[lockName] == nil || stored {
							// The stored name is always rejected (#269), the name
							// itself by the object layer, as before.
							if _, ok := err.(ObjectNameInvalid); !ok {
								t.Errorf("unexpected result %v", err)
							}
						} else if _, ok := err.(ObjectLocked); !ok {
							t.Errorf("result %v, want ObjectLocked", err)
						}
						folderMarkerUnchanged(t, ts.Obj, target, object, before)
					})
				}
			}
		}
		t.Run(fmt.Sprintf("%s/without-object-lock", resource), func(t *testing.T) {
			object := fmt.Sprintf("%s-unlocked/", resource)
			src := upload(t, encodeDirObject(object), "replacement")
			folderMarkerPut(t, ts.Obj, unlocked, object, "original", nil)
			before := folderMarkerGet(t, ts.Obj, unlocked, object)
			if err := job(unlocked).ReplicateFromSource(t.Context(), ts.Obj, core, src, false); !errors.As(err, &ObjectNameInvalid{}) {
				t.Errorf("result %v, want ObjectNameInvalid", err)
			}
			folderMarkerUnchanged(t, ts.Obj, unlocked, object, before)
		})
		t.Run(fmt.Sprintf("%s/object", resource), func(t *testing.T) {
			object := fmt.Sprintf("%s-object", resource)
			src := upload(t, object, "replacement")
			for _, bucket := range []string{target, unlocked} {
				if err := job(bucket).ReplicateFromSource(t.Context(), ts.Obj, core, src, false); err != nil {
					t.Fatal(err)
				}
				replicaRepairContent(t, ts.Obj, bucket, object, "", "replacement")
			}
		})
	}
}
