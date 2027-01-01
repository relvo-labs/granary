// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"encoding/xml"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// partialUploadFixture serves S3 requests for a set that isn't locked by the
// nodes of the first set. Versions need three of its four drives to be read,
// and are dangling on two.
type partialUploadFixture struct {
	*objectLockFixture
	router   http.Handler
	cred     auth.Credentials
	pool     *erasureSets
	set      *erasureObjects
	drives   []StorageAPI
	versions map[bool]string // bucket by whether it is versioned
}

// fullDisk reports that it has no space left, so that uploads use other pools.
type fullDisk struct{ StorageAPI }

func (d fullDisk) DiskInfo(ctx context.Context, opts DiskInfoOptions) (DiskInfo, error) {
	info, err := d.StorageAPI.DiskInfo(ctx, opts)
	info.Free, info.Used = 0, info.Total
	return info, err
}

func forEachPartialUploadFixture(t *testing.T, fn func(t *testing.T, f *partialUploadFixture)) {
	resetTestGlobals()
	forEachObjectLockDeployment(t, func(t *testing.T, lf *objectLockFixture) {
		fn(t, newPartialUploadFixture(t, lf, 1))
	})
}

func newPartialUploadFixture(t *testing.T, lf *objectLockFixture, parity int) *partialUploadFixture {
	t.Helper()
	f := &partialUploadFixture{objectLockFixture: lf, versions: make(map[bool]string)}
	var err error
	f.versions[true], f.router, err = initAPIHandlerTest(t.Context(), f.z, nil, MakeBucketOptions{LockEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = newTestConfig(globalMinioDefaultRegion, f.z); err != nil {
		t.Fatal(err)
	}
	f.cred = globalActiveCred
	f.versions[false] = getRandomBucketName()
	if err = f.z.MakeBucket(t.Context(), f.versions[false], MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	f.pool = f.z.serverPools[len(f.z.serverPools)-1]
	f.set = f.pool.sets[len(f.pool.sets)-1]
	f.drives = f.set.getDisks()
	setBatchExpireStorageClass(t, len(f.drives), fmt.Sprintf("EC:%d", parity))
	for _, pool := range f.z.serverPools {
		for _, set := range pool.sets {
			set.defaultParityCount = parity
		}
	}
	if len(f.z.serverPools) > 1 {
		f.setDrives(f.z.serverPools[0], 0, func(_ int, drive StorageAPI) StorageAPI { return fullDisk{drive} })
	}
	return f
}

func (f *partialUploadFixture) setDrives(pool *erasureSets, setIdx int, fn func(i int, drive StorageAPI) StorageAPI) {
	pool.erasureDisksMu.Lock()
	defer pool.erasureDisksMu.Unlock()
	for i, drive := range pool.erasureDisks[setIdx] {
		pool.erasureDisks[setIdx][i] = fn(i, drive)
	}
}

func (f *partialUploadFixture) object(prefix string) string {
	return f.objectIn(prefix, f.set.poolIndex, f.set.setIndex)
}

func (f *partialUploadFixture) s3(t *testing.T, method, bucket, object string, query url.Values, header map[string]string, body string) *httptest.ResponseRecorder {
	t.Helper()
	h := make(http.Header)
	for key, value := range header {
		h.Set(key, value)
	}
	return mpReplicaDo(t, f.router, method, makeTestTargetURL("", bucket, object, query), []byte(body), h, f.cred)
}

// s3Retry repeats a request while the server asks for it, as clients do. An
// upload reads the tags of the object before, which may not be possible while
// another one is stored.
func (f *partialUploadFixture) s3Retry(t *testing.T, do func() *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	var rec *httptest.ResponseRecorder
	for wait := 10 * time.Millisecond; wait < 20*time.Second; wait *= 2 {
		if rec = do(); rec.Code != http.StatusServiceUnavailable {
			break
		}
		time.Sleep(wait)
	}
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<Error>") {
		t.Errorf("upload: HTTP %d: %s", rec.Code, rec.Body)
	}
	return rec
}

func responseVersion(rec *httptest.ResponseRecorder) string {
	if id := strings.Join(rec.Header()[xhttp.AmzVersionID], ""); id != "" {
		return id
	}
	return nullVersionID
}

// upload returns a function that stores the object, and returns the response.
// For a multipart upload it only completes it.
func (f *partialUploadFixture) upload(t *testing.T, bucket, object, data string, header map[string]string, multipart bool) func() *httptest.ResponseRecorder {
	t.Helper()
	if !multipart {
		return func() *httptest.ResponseRecorder {
			return f.s3(t, http.MethodPut, bucket, object, nil, header, data)
		}
	}
	rec := f.s3(t, http.MethodPost, bucket, object, url.Values{"uploads": {""}}, header, "")
	var upload InitiateMultipartUploadResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("create multipart upload: HTTP %d, %v: %s", rec.Code, err, rec.Body)
	}
	rec = f.s3(t, http.MethodPut, bucket, object, url.Values{"uploadId": {upload.UploadID}, "partNumber": {"1"}}, nil, data)
	if rec.Code != http.StatusOK {
		t.Fatalf("upload part: HTTP %d: %s", rec.Code, rec.Body)
	}
	complete, err := xml.Marshal(CompleteMultipartUpload{Parts: []CompletePart{{PartNumber: 1, ETag: strings.Join(rec.Header()[xhttp.ETag], "")}}})
	if err != nil {
		t.Fatal(err)
	}
	return func() *httptest.ResponseRecorder {
		return f.s3(t, http.MethodPost, bucket, object, url.Values{"uploadId": {upload.UploadID}}, nil, string(complete))
	}
}

// pausedUpload stops the next upload of an object when some drives have stored
// it, and the others haven't.
type pausedUpload struct {
	bucket, object string
	stored         chan string // version ID, by every drive that stores it at once
	resume         chan struct{}
}

type pausedUploadDisk struct {
	StorageAPI
	upload *pausedUpload
	first  bool
	done   atomic.Bool // the next upload
}

func (d *pausedUploadDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	paused := dstVolume == d.upload.bucket && dstPath == d.upload.object && d.done.CompareAndSwap(false, true)
	if paused && !d.first {
		<-d.upload.resume
	}
	resp, err := d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
	if paused && d.first {
		d.upload.stored <- fi.VersionID
	}
	return resp, err
}

// pauseUpload pauses the next upload after the given drives have stored it.
func (f *partialUploadFixture) pauseUpload(bucket, object string, first ...int) *pausedUpload {
	p := &pausedUpload{bucket: bucket, object: object, stored: make(chan string, len(f.drives)), resume: make(chan struct{})}
	f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI {
		return &pausedUploadDisk{StorageAPI: f.drives[i], upload: p, first: slices.Contains(first, i)}
	})
	return p
}

// assertStored verifies that every drive has the version.
func (f *partialUploadFixture) assertStored(t *testing.T, bucket, object, versionID string) {
	t.Helper()
	for i, drive := range f.drives {
		if _, err := drive.ReadVersion(t.Context(), "", bucket, object, versionID, ReadOptions{}); err != nil {
			t.Errorf("version %s on drive %d: %v", versionID, i, err)
		}
	}
}

func (f *partialUploadFixture) assertContent(t *testing.T, bucket, object, versionID string, want ...string) {
	t.Helper()
	rec := f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {versionID}}, nil, "")
	if rec.Code != http.StatusOK || !slices.Contains(want, rec.Body.String()) {
		t.Errorf("version %s: HTTP %d with %q, want %q", versionID, rec.Code, rec.Body, want)
	}
}

// partialUploadReads are requests that read an object without the lock of its
// set. The result is the response to the read, or nil if there are several.
var partialUploadReads = []struct {
	name    string
	onePool bool // also reads without the lock if there is one pool
	waits   bool // for the upload, after reading
	do      func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder
}{
	{name: "GET", do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		return f.s3(t, http.MethodGet, bucket, object, nil, nil, "")
	}},
	{name: "HEAD", do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		return f.s3(t, http.MethodHead, bucket, object, nil, nil, "")
	}},
	{name: "GET version", do: func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder {
		return f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {versionID}}, nil, "")
	}},
	{name: "upload", waits: true, do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		rec := f.s3Retry(t, func() *httptest.ResponseRecorder {
			return f.s3(t, http.MethodPut, bucket, object, nil, nil, "other")
		})
		f.assertStored(t, bucket, object, responseVersion(rec))
		return nil
	}},
	{name: "list and GET versions", do: func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder {
		rec := f.s3(t, http.MethodGet, bucket, "", url.Values{"versions": {""}, "prefix": {object}}, nil, "")
		var list struct {
			Version []struct{ Key, VersionID string }
		}
		// The element is VersionId, which encoding/xml matches exactly.
		if err := xml.Unmarshal([]byte(strings.ReplaceAll(rec.Body.String(), "VersionId>", "VersionID>")), &list); err != nil || rec.Code != http.StatusOK {
			t.Errorf("list: HTTP %d, %v: %s", rec.Code, err, rec.Body)
		}
		// The list doesn't have to include the version yet.
		ids := map[string]struct{}{versionID: {}}
		for _, version := range list.Version {
			ids[version.VersionID] = struct{}{}
		}
		for id := range ids {
			f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {id}}, nil, "")
		}
		return nil
	}},
	{name: "list one key", onePool: true, do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		if rec := f.s3(t, http.MethodGet, bucket, "", url.Values{"list-type": {"2"}, "max-keys": {"1"}, "prefix": {object}}, nil, ""); rec.Code != http.StatusOK {
			t.Errorf("list: HTTP %d: %s", rec.Code, rec.Body)
		}
		return nil
	}},
	{name: "copy to itself", onePool: true, waits: true, do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		f.s3(t, http.MethodPut, bucket, object, nil, map[string]string{
			xhttp.AmzCopySource: pathJoin(bucket, object), xhttp.AmzMetadataDirective: "REPLACE",
		}, "")
		return nil
	}},
	{name: "select", onePool: true, do: func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) *httptest.ResponseRecorder {
		f.s3(t, http.MethodPost, bucket, object, url.Values{"select": {""}, "select-type": {"2"}}, nil,
			`<SelectObjectContentRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>`)
		return nil
	}},
}

// readDuringUpload stores an object, reads it while only the first drives have
// it, and verifies that nothing is lost.
func (f *partialUploadFixture) readDuringUpload(t *testing.T, versioned, multipart, overwrite bool, header map[string]string, first []int,
	waits bool, read func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder,
) (object, versionID string, status int) {
	t.Helper()
	bucket := f.versions[versioned]
	object = f.object(mustGetUUID())
	var old string
	if overwrite {
		rec := f.upload(t, bucket, object, "old", nil, false)()
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
		}
		old = responseVersion(rec)
		f.assertStored(t, bucket, object, old)
	}

	complete := f.upload(t, bucket, object, "new", header, multipart)
	paused := f.pauseUpload(bucket, object, first...)
	uploaded := make(chan *httptest.ResponseRecorder, 1)
	go func() { uploaded <- complete() }()
	for range first {
		select {
		case versionID = <-paused.stored:
		case rec := <-uploaded:
			t.Fatalf("the upload was not paused: HTTP %d: %s", rec.Code, rec.Body)
		case <-time.After(time.Minute):
			t.Fatal("the upload didn't store the object")
		}
	}
	if versionID == "" {
		versionID = nullVersionID
	}

	result := make(chan *httptest.ResponseRecorder, 1)
	go func() { result <- read(t, f, bucket, object, versionID) }()
	timeout := time.Minute
	if waits {
		timeout = 300 * time.Millisecond // enough to read, then it waits for the upload
	}
	var got *httptest.ResponseRecorder
	finished := false
	select {
	case got = <-result:
		finished = true
	case <-time.After(timeout):
		if !waits {
			t.Error("the read waits for the upload")
		}
	}
	close(paused.resume)
	rec := <-uploaded
	if !finished {
		got = <-result
	}

	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<Error>") || responseVersion(rec) != versionID {
		t.Fatalf("upload of version %s: HTTP %d, version %s: %s", versionID, rec.Code, responseVersion(rec), rec.Body)
	}
	f.assertStored(t, bucket, object, versionID)
	want := []string{"new"}
	if waits && !versioned {
		want = append(want, "other") // replaces it
	}
	f.assertContent(t, bucket, object, versionID, want...)
	if overwrite && versioned {
		f.assertStored(t, bucket, object, old)
		f.assertContent(t, bucket, object, old, "old")
	}

	if got != nil {
		switch status = got.Code; status {
		case http.StatusOK:
			if body := got.Body.String(); body != "" && (body != "old" || !overwrite) && body != "new" {
				t.Errorf("read %q during the upload", body)
			}
		case http.StatusNotFound, http.StatusServiceUnavailable:
		default:
			t.Errorf("read during the upload: HTTP %d: %s", status, got.Body)
		}
	}
	return object, versionID, status
}

// TestReadKeepsPartialUpload verifies that an object isn't removed as dangling
// by a request that reads it while it is being stored (issue #283). Only the
// lock of the set tells an upload from a dangling version, and many reads don't
// have it: with several pools they lock other nodes, and some never lock any.
func TestReadKeepsPartialUpload(t *testing.T) {
	forEachPartialUploadFixture(t, func(t *testing.T, f *partialUploadFixture) {
		statuses := make(map[string]int)
		for _, read := range partialUploadReads {
			if len(f.z.serverPools) == 1 && !read.onePool {
				continue
			}
			t.Run(read.name, func(t *testing.T) {
				for _, versioned := range []bool{true, false} {
					for _, multipart := range []bool{false, true} {
						for _, overwrite := range []bool{false, true} {
							// With the old version on the first drive, that one was removed.
							for _, first := range [][]int{{0, 1}, {2, 3}} {
								t.Run(fmt.Sprintf("versioned %t multipart %t overwrite %t drives %v", versioned, multipart, overwrite, first), func(t *testing.T) {
									_, _, status := f.readDuringUpload(t, versioned, multipart, overwrite, nil, first, read.waits, read.do)
									if status != 0 {
										statuses[fmt.Sprintf("%s versioned %t overwrite %t: HTTP %d", read.name, versioned, overwrite, status)]++
									}
								})
							}
						}
					}
				}
			})
		}
		for _, status := range slices.Sorted(maps.Keys(statuses)) {
			t.Logf("%s (%d)", status, statuses[status])
		}
	})
}

// TestReadKeepsPartialProtectedUpload verifies the same for versions that Object
// Lock protects from the start.
func TestReadKeepsPartialProtectedUpload(t *testing.T) {
	forEachPartialUploadFixture(t, func(t *testing.T, f *partialUploadFixture) {
		for _, protection := range noncurrentProtections {
			header := map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}
			if protection != "legal hold" {
				header = map[string]string{
					xhttp.AmzObjectLockMode: protection, xhttp.AmzObjectLockRetainUntilDate: replicaLockTime(48 * time.Hour),
				}
			}
			for _, read := range partialUploadReads {
				if len(f.z.serverPools) == 1 && !read.onePool {
					continue
				}
				for _, overwrite := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s overwrite %t", protection, read.name, overwrite), func(t *testing.T) {
						object, versionID, _ := f.readDuringUpload(t, true, false, overwrite, header, []int{0, 1}, read.waits, read.do)
						oi, err := f.z.GetObjectInfo(t.Context(), f.versions[true], object, ObjectOptions{VersionID: versionID, Versioned: true})
						if err != nil || !enforceRetentionForDeletion(t.Context(), oi) {
							t.Errorf("the version is not protected: %v, %v", oi.UserDefined, err)
						}
					})
				}
			}
		}
	})
}

// drivesWith returns the drives that have the version.
func (f *partialUploadFixture) drivesWith(t *testing.T, bucket, object, versionID string) (drives []int) {
	t.Helper()
	for i, drive := range f.drives {
		if _, err := drive.ReadVersion(t.Context(), "", bucket, object, versionID, ReadOptions{}); err == nil {
			drives = append(drives, i)
		}
	}
	return drives
}

// putDangling stores a version and removes it from all but the given drives.
func (f *partialUploadFixture) putDangling(t *testing.T, bucket, object string, left ...int) (versionID string) {
	t.Helper()
	rec := f.upload(t, bucket, object, "dangling", nil, false)()
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
	}
	versionID = responseVersion(rec)
	f.makeDangling(t, bucket, object, versionID, left...)
	return versionID
}

// makeDangling removes a version from all but the given drives.
func (f *partialUploadFixture) makeDangling(t *testing.T, bucket, object, versionID string, left ...int) {
	t.Helper()
	f.assertStored(t, bucket, object, versionID)
	for i, drive := range f.drives {
		if slices.Contains(left, i) {
			continue
		}
		if err := drive.DeleteVersion(t.Context(), bucket, object, FileInfo{Volume: bucket, Name: object, VersionID: versionID}, false, DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	if got := f.drivesWith(t, bucket, object, versionID); !slices.Equal(got, left) {
		t.Fatalf("the version is on drives %v, want %v", got, left)
	}
}

// healCandidates heals the versions that a read without the lock queues.
func (f *partialUploadFixture) healCandidates(t *testing.T, bucket, object, versionID string) {
	t.Helper()
	metaArr, _ := readAllFileInfo(t.Context(), f.drives, "", bucket, object, versionID, false, false)
	for _, id := range danglingCandidates(metaArr, versionID) {
		if _, err := f.z.HealObject(t.Context(), bucket, object, id, madmin.HealOpts{}); err != nil && !isErrVersionNotFound(err) {
			t.Errorf("heal version %q: %v", id, err)
		}
	}
}

// TestDanglingVersionRemoval verifies who removes a version that is really
// dangling: reads with the lock of the set and healing do. Other reads have it
// healed, and don't touch it.
func TestDanglingVersionRemoval(t *testing.T) {
	type operation struct {
		name    string
		removes func(pools int) bool
		do      func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string)
	}
	always := func(int) bool { return true }
	never := func(int) bool { return false }
	get := func(t *testing.T, f *partialUploadFixture, bucket, object string, query url.Values) {
		want := http.StatusNotFound
		if len(f.z.serverPools) > 1 {
			want = http.StatusServiceUnavailable
		}
		if rec := f.s3(t, http.MethodGet, bucket, object, query, nil, ""); rec.Code != want {
			t.Errorf("HTTP %d, want %d: %s", rec.Code, want, rec.Body)
		}
	}
	operations := []operation{
		{"GET", func(pools int) bool { return pools == 1 }, func(t *testing.T, f *partialUploadFixture, bucket, object, _ string) {
			get(t, f, bucket, object, nil)
		}},
		{"GET version", func(pools int) bool { return pools == 1 }, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			get(t, f, bucket, object, url.Values{"versionId": {versionID}})
		}},
		{"read without lock", never, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: versionID, NoLock: true})
		}},
		{"read by the holder of the lock", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: versionID, NoLock: true, holdsSetLock: true})
		}},
		{"get tags", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.GetObjectTags(t.Context(), bucket, object, ObjectOptions{VersionID: versionID})
		}},
		{"put tags", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.PutObjectTags(t.Context(), bucket, object, "a=b", ObjectOptions{VersionID: versionID})
		}},
		{"put metadata", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.PutObjectMetadata(t.Context(), bucket, object, ObjectOptions{VersionID: versionID})
		}},
		{"delete", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.DeleteObject(t.Context(), bucket, object, ObjectOptions{VersionID: versionID, Versioned: true})
		}},
		{"heal", always, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			if _, err := f.z.HealObject(t.Context(), bucket, object, versionID, madmin.HealOpts{}); !isErrVersionNotFound(err) {
				t.Errorf("heal: %v", err)
			}
		}},
		// Clients of the admin API can ask for this.
		{"heal without lock", never, func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) {
			f.z.HealObject(t.Context(), bucket, object, versionID, madmin.HealOpts{NoLock: true})
		}},
	}
	forEachPartialUploadFixture(t, func(t *testing.T, f *partialUploadFixture) {
		for _, op := range operations {
			t.Run(op.name, func(t *testing.T) {
				bucket, object := f.versions[true], f.object(mustGetUUID())
				old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
				versionID := f.putDangling(t, bucket, object, 0, 1)

				start := time.Now()
				op.do(t, f, bucket, object, versionID)
				left := f.drivesWith(t, bucket, object, versionID)
				if op.removes(len(f.z.serverPools)) {
					if len(left) != 0 {
						t.Errorf("the dangling version is still on drives %v", left)
					}
				} else {
					// Background healing may have removed it after a second.
					if !slices.Equal(left, []int{0, 1}) && time.Since(start) < time.Second {
						t.Errorf("the version was changed without the lock, drives %v have it", left)
					}
					f.healCandidates(t, bucket, object, "")
					if left = f.drivesWith(t, bucket, object, versionID); len(left) != 0 {
						t.Errorf("healing left the dangling version on drives %v", left)
					}
				}
				f.assertStored(t, bucket, object, old)
				if rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, ""); rec.Code != http.StatusOK || rec.Body.String() != "old" {
					t.Errorf("HTTP %d with %q, want the version before", rec.Code, rec.Body)
				}
			})
		}

		// The dangling version isn't on the first drive, which has another one.
		if len(f.z.serverPools) > 1 {
			t.Run("GET with another version on the first drive", func(t *testing.T) {
				bucket, object := f.versions[true], f.object(mustGetUUID())
				old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
				versionID := f.putDangling(t, bucket, object, 2, 3)
				start := time.Now()
				get(t, f, bucket, object, nil)
				if left := f.drivesWith(t, bucket, object, versionID); !slices.Equal(left, []int{2, 3}) && time.Since(start) < time.Second {
					t.Errorf("the version was changed without the lock, drives %v have it", left)
				}
				f.healCandidates(t, bucket, object, "")
				if left := f.drivesWith(t, bucket, object, versionID); len(left) != 0 {
					t.Errorf("healing left the dangling version on drives %v", left)
				}
				f.assertStored(t, bucket, object, old)
			})
		}
	})
}

// slowRenameDisk takes up to some milliseconds to store an object.
type slowRenameDisk struct{ StorageAPI }

func (d slowRenameDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	time.Sleep(rand.N(3 * time.Millisecond))
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

// TestConcurrentUploadsReadsAndDeletes sends uploads, reads and deletes of one
// object at the same time. Every upload that is reported as successful must be
// there, except for what another request replaced or deleted.
func TestConcurrentUploadsReadsAndDeletes(t *testing.T) {
	forEachPartialUploadFixture(t, func(t *testing.T, f *partialUploadFixture) {
		f.setDrives(f.pool, f.set.setIndex, func(_ int, drive StorageAPI) StorageAPI { return slowRenameDisk{drive} })
		for _, versioned := range []bool{true, false} {
			t.Run(fmt.Sprintf("versioned %t", versioned), func(t *testing.T) {
				bucket, object := f.versions[versioned], f.object(mustGetUUID())
				var deleted []string
				if versioned {
					for range 3 {
						deleted = append(deleted, responseVersion(f.upload(t, bucket, object, "deleted", nil, false)()))
					}
				}
				uploads := make([]func() *httptest.ResponseRecorder, 6)
				for i := range uploads {
					uploads[i] = f.upload(t, bucket, object, fmt.Sprintf("upload %d", i), nil, i%2 == 1)
				}
				ids := make([]string, len(uploads))
				var wg sync.WaitGroup
				var retries atomic.Int64
				for i, upload := range uploads {
					wg.Go(func() {
						ids[i] = responseVersion(f.s3Retry(t, func() *httptest.ResponseRecorder {
							rec := upload()
							if rec.Code == http.StatusServiceUnavailable {
								retries.Add(1)
							}
							return rec
						}))
					})
				}
				for _, id := range deleted {
					wg.Go(func() {
						if rec := f.s3(t, http.MethodDelete, bucket, object, url.Values{"versionId": {id}}, nil, ""); rec.Code != http.StatusNoContent {
							t.Errorf("delete: HTTP %d: %s", rec.Code, rec.Body)
						}
					})
				}
				for _, read := range partialUploadReads {
					if read.waits {
						continue // stores another version
					}
					for range 2 {
						wg.Go(func() {
							for range 4 {
								rec := read.do(t, f, bucket, object, nullVersionID)
								if rec != nil && !slices.Contains([]int{http.StatusOK, http.StatusNotFound, http.StatusServiceUnavailable}, rec.Code) {
									t.Errorf("%s: HTTP %d: %s", read.name, rec.Code, rec.Body)
								}
							}
						})
					}
				}
				wg.Wait()
				t.Logf("%d uploads were repeated", retries.Load())

				var contents []string
				for i, id := range ids {
					content := fmt.Sprintf("upload %d", i)
					contents = append(contents, content)
					if versioned {
						f.assertStored(t, bucket, object, id)
						f.assertContent(t, bucket, object, id, content)
					}
				}
				if !versioned {
					f.assertStored(t, bucket, object, nullVersionID)
					f.assertContent(t, bucket, object, nullVersionID, contents...)
				}
				for _, id := range deleted {
					if drives := f.drivesWith(t, bucket, object, id); len(drives) != 0 {
						t.Errorf("deleted version %s is still on drives %v", id, drives)
					}
				}
			})
		}
	})
}
