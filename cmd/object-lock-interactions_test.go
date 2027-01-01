// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// markerIn returns the name of a folder marker that belongs to the given set.
func (f *objectLockFixture) markerIn(prefix string, poolIdx, setIdx int) string {
	for i := 0; ; i++ {
		if name := fmt.Sprintf("%s-%d/", prefix, i); f.z.serverPools[poolIdx].getHashedSetIndex(encodeDirObject(name)) == setIdx {
			return name
		}
	}
}

// readHook calls before when it is read for the first time.
type readHook struct {
	io.Reader
	before func()
}

func (r *readHook) Read(p []byte) (int, error) {
	if before := r.before; before != nil {
		r.before = nil
		before()
	}
	return r.Reader.Read(p)
}

// TestCopyChecksFolderMarkerWithLock verifies that CopyObject looks for a
// protected folder marker (#177) while it has the locks of the marker in every
// pool (#263). A copy between sets on different nodes only gets them after it has
// read the source.
func TestCopyChecksFolderMarkerWithLock(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		for _, content := range []string{"", "replacement"} {
			for dstSet := range f.z.serverPools[0].sets {
				t.Run(fmt.Sprintf("%d bytes to set %d", len(content), dstSet), func(t *testing.T) {
					marker := f.markerIn(fmt.Sprintf("marker-%d", len(content)), 0, dstSet)
					src := f.objectIn(fmt.Sprintf("src-%d", len(content)), 0, len(f.z.serverPools[0].sets)-1-dstSet)
					for name, data := range map[string]string{src: content, marker: "original"} {
						if _, err := f.z.PutObject(t.Context(), lockNodesTestBucket, name, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
							ObjectOptions{Versioned: name == src}); err != nil {
							t.Fatal(err)
						}
					}
					hold := func() {
						if _, err := f.z.PutObjectMetadata(t.Context(), lockNodesTestBucket, marker, ObjectOptions{
							VersionID: nullVersionID,
							EvalMetadataFn: func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
								oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "ON"
								return ReplicateDecision{}, nil
							},
						}); err != nil {
							t.Error(err)
						}
					}
					gr := f.openSource(t, src)
					closed := false
					opts := ObjectOptions{
						Versioned: true, VersionID: nullVersionID,
						CloseSourceFn: func() { closed = true; gr.Close() },
					}
					write := &folderMarkerWrite{empty: content == ""}
					if err := write.check(t.Context(), lockNodesTestBucket, marker, f.z.GetObjectInfo, &opts); err != nil {
						t.Fatal(err)
					}
					check, checks := opts.CheckPrecondFn, 0
					opts.CheckPrecondFn = func(oi ObjectInfo) bool {
						checks++
						for _, pool := range f.z.serverPools {
							if !f.locked(pool.getHashedSet(encodeDirObject(marker)), encodeDirObject(marker)) {
								t.Errorf("checked without the lock of pool %d", pool.poolIndex)
							}
						}
						return check(oi)
					}
					reader := &readHook{Reader: gr}
					if f.z.readsLockOtherNodes() {
						reader.before = hold // the marker isn't locked yet
					} else {
						hold()
					}
					info := gr.ObjInfo
					info.PutObjReader = mustGetPutObjReader(t, reader, info.Size, "", "")

					_, kept, err := write.put(nil, func() (ObjectInfo, error) {
						return f.z.CopyObject(t.Context(), lockNodesTestBucket, src, lockNodesTestBucket, marker, info, ObjectOptions{Versioned: true}, opts)
					})
					if checks != 1 {
						t.Errorf("%d checks, want 1", checks)
					}
					if f.z.readsLockOtherNodes() && !closed {
						t.Error("the source was not closed before the marker was locked")
					}
					if content == "" && (err != nil || !kept) {
						t.Errorf("kept %t with %v, want the protected marker", kept, err)
					}
					if content != "" && !errors.As(err, &ObjectLocked{}) {
						t.Errorf("result %v, want ObjectLocked", err)
					}
					got := folderMarkerGet(t, f.z, lockNodesTestBucket, marker)
					if got.Content != "original" || got.Versions != 1 || got.Metadata[lockHoldKey] != "ON" {
						t.Errorf("the protected marker changed: %+v", got)
					}
					gr.Close()
					f.awaitUnlocked(t, encodeDirObject(marker), src)
				})
			}
		}
	})
}

// TestConcurrentDeletesAndProtection runs lifecycle expiry (#210), replicated
// deletes (#195), changes of the protection and uploads (#263) of one object at
// the same time, with its versions in two pools. A version whose protection was
// accepted must still be there, and no request may wait for another forever.
func TestConcurrentDeletesAndProtection(t *testing.T) {
	pools := newNoncurrentPoolFixtures(t, true)
	f := pools[0]
	type version struct {
		id         string
		pool       int
		protection string // none: it must be deleted
		before     bool   // protected before the deletes start
	}
	var versions []version
	for i, protection := range append([]string{""}, noncurrentProtections...) {
		for pool := range pools {
			versions = append(versions, version{mustGetUUID(), pool, protection, false})
			if i > 0 {
				versions = append(versions, version{mustGetUUID(), pool, protection, true})
			}
		}
	}
	for _, v := range versions {
		pools[v.pool].putInPool(t, v.id, f.nextOpts())
		if v.before {
			f.protect(t, v.id, v.protection)
		}
	}
	current := mustGetUUID()
	pools[1].putInPool(t, current, f.nextOpts())

	target := func(id string) string {
		return makeTestTargetURL("", f.bucket, noncurrentLockObject, url.Values{"versionId": {id}})
	}
	accepted := make([]bool, len(versions))
	uploads := make([]string, 6)
	start := make(chan struct{})
	var wg sync.WaitGroup
	run := func(fn func()) {
		wg.Go(func() {
			<-start
			fn()
		})
	}
	for i, v := range versions {
		run(func() {
			deleteObjectVersions(t.Context(), f.obj, f.bucket,
				[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: v.id}}},
				[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}}, true)
		})
		run(func() {
			rec := mpReplicaDo(t, f.router, http.MethodDelete, target(v.id), nil, replicaDeleteHeader(false), f.cred)
			if v.before {
				replicaRepairLocked(t, rec)
			} else if rec.Code >= 500 {
				t.Errorf("replicated delete: HTTP %d: %s", rec.Code, rec.Body)
			}
		})
		if v.protection == "" || v.before {
			accepted[i] = v.before
			continue
		}
		run(func() {
			query, body := url.Values{"legal-hold": {""}, "versionId": {v.id}}, legalHoldOn
			if v.protection != "legal hold" {
				query = url.Values{"retention": {""}, "versionId": {v.id}}
				body = fmt.Sprintf(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`,
					v.protection, replicaLockTime(48*time.Hour))
			}
			rec := f.s3(t, http.MethodPut, noncurrentLockObject, query, body)
			accepted[i] = rec.Code == http.StatusOK
			if !accepted[i] && rec.Code != http.StatusNotFound {
				t.Errorf("protection: HTTP %d: %s", rec.Code, rec.Body)
			}
		})
	}
	for i := range uploads {
		run(func() {
			// Reading the tags of the object before may not be possible while
			// another upload is stored. Clients repeat the request then.
			var rec *httptest.ResponseRecorder
			for range 20 {
				if rec = f.s3(t, http.MethodPut, noncurrentLockObject, nil, "uploaded"); rec.Code != http.StatusServiceUnavailable {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
			if rec.Code != http.StatusOK {
				t.Errorf("upload: HTTP %d: %s", rec.Code, rec.Body)
			}
			uploads[i] = responseVersion(rec)
		})
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		wg.Wait()
	}()
	close(start)
	select {
	case <-done:
	case <-time.After(2 * time.Minute):
		t.Fatal("the requests wait for each other")
	}

	kept := 0
	for i, v := range versions {
		oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{VersionID: v.id, Versioned: true})
		switch {
		case !accepted[i]:
			if !isErrVersionNotFound(err) {
				t.Errorf("unprotected version %+v is still there: %v", v, err)
			}
		case err != nil:
			t.Errorf("protected version %+v: %v", v, err)
		default:
			kept++
			if !enforceRetentionForDeletion(t.Context(), oi) {
				t.Errorf("version %+v lost its protection: %v", v, oi.UserDefined)
			}
			f.assertReadable(t, v.id, "data")
		}
	}
	t.Logf("%d of %d versions were kept", kept, len(versions))
	for _, id := range append(uploads, current) {
		if _, err := f.obj.GetObjectInfo(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{VersionID: id, Versioned: true}); err != nil {
			t.Errorf("uploaded version %s: %v", id, err)
		}
	}
}

// TestPostPolicyFanOutCombined combines what the entries of a fan-out list are
// checked for: the signed policy (#196), tag conditions (#197), internal names
// (#269), protected folder markers (#177) and the default retention (#198). One
// entry that is not permitted rejects the list before anything is written.
func TestPostPolicyFanOutCombined(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		setDefaultRetention(t, bucket, "COMPLIANCE")
		meta, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		// Folder markers only have a null version, which another write replaces.
		versioning := *meta.versioningConfig
		versioning.ExcludeFolders = true
		meta.versioningConfig = &versioning
		globalBucketMetadataSys.Set(bucket, meta)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(
			`{"Effect":"Allow","Action":["s3:PutObjectFanOut","s3:PutObjectLegalHold","s3:PutObjectRetention"],"Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:RequestObjectTag/class":"public"}}}`, bucket))

		public := map[string]string{"class": "public"}
		date := replicaLockTime(72 * time.Hour)
		entries := func(prefix string) []minio.PutObjectFanOutEntry {
			return []minio.PutObjectFanOutEntry{
				{Key: prefix + "/default", UserTags: public},
				{Key: prefix + "/folder/", UserTags: public},
				{Key: prefix + "/hold", UserTags: public, UserMetadata: map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}},
				{Key: prefix + "/governance", UserTags: public, UserMetadata: map[string]string{
					xhttp.AmzObjectLockMode: "GOVERNANCE", xhttp.AmzObjectLockRetainUntilDate: date,
				}},
			}
		}
		post := func(t *testing.T, prefix string, entries []minio.PutObjectFanOutEntry, conditions []any) (int, string) {
			t.Helper()
			var list strings.Builder
			for _, entry := range entries {
				if err := json.NewEncoder(&list).Encode(entry); err != nil {
					t.Fatal(err)
				}
			}
			rec, response := fanOutPost(t, router, fanOutPolicyRequest(t, bucket, prefix, "v4", user, 5*time.Minute, conditions,
				[]fanOutAuthField{{fanOutListField, list.String()}}))
			return rec.Code, response.Code
		}

		t.Run(instance+"/accepted", func(t *testing.T) {
			if status, code := post(t, "accepted", entries("accepted"), allowAnyFanOutList()); status != http.StatusOK {
				t.Fatalf("HTTP %d %s", status, code)
			}
			for object, want := range map[string]struct{ mode, date, hold string }{
				"default":    {mode: "COMPLIANCE"},
				"folder/":    {mode: "COMPLIANCE"},
				"hold":       {mode: "COMPLIANCE", hold: "ON"},
				"governance": {mode: "GOVERNANCE", date: date},
			} {
				oi := defaultRetentionAssert(t, obj, bucket, "accepted/"+object, want.mode, want.date, want.hold)
				if oi.UserTags != "class=public" {
					t.Errorf("%s has tags %q", object, oi.UserTags)
				}
			}
			// The folder marker is now protected by the default retention.
			before := folderMarkerGet(t, obj, bucket, "accepted/folder/")
			if status, code := post(t, "again", []minio.PutObjectFanOutEntry{
				{Key: "again/default", UserTags: public}, {Key: "accepted/folder/", UserTags: public},
			}, allowAnyFanOutList()); status != http.StatusBadRequest || code != "InvalidRequest" {
				t.Errorf("HTTP %d %s, want the WORM rejection", status, code)
			}
			folderMarkerUnchanged(t, obj, bucket, "accepted/folder/", before)
			assertBucketEmpty(t, obj, bucket, "again")
		})

		for name, tc := range map[string]struct {
			last       minio.PutObjectFanOutEntry
			conditions []any
			want       string
		}{
			"no-list-condition": {minio.PutObjectFanOutEntry{Key: "/last", UserTags: public}, nil, "AccessDenied"},
			"no-tag":            {minio.PutObjectFanOutEntry{Key: "/last"}, allowAnyFanOutList(), "AccessDenied"},
			"other-tag":         {minio.PutObjectFanOutEntry{Key: "/last/", UserTags: map[string]string{"class": "secret"}}, allowAnyFanOutList(), "AccessDenied"},
			"tag-key-case":      {minio.PutObjectFanOutEntry{Key: "/last", UserTags: map[string]string{"Class": "public"}}, allowAnyFanOutList(), "AccessDenied"},
			"internal-name":     {minio.PutObjectFanOutEntry{Key: "/last" + globalDirSuffix, UserTags: public}, allowAnyFanOutList(), "XMinioInvalidObjectName"},
			"past-retention": {minio.PutObjectFanOutEntry{Key: "/last", UserTags: public, UserMetadata: map[string]string{
				xhttp.AmzObjectLockMode: "GOVERNANCE", xhttp.AmzObjectLockRetainUntilDate: replicaLockTime(-time.Hour),
			}}, allowAnyFanOutList(), "InvalidRequest"},
		} {
			t.Run(instance+"/"+name, func(t *testing.T) {
				tc.last.Key = name + tc.last.Key
				if status, code := post(t, name, append(entries(name), tc.last), tc.conditions); code != tc.want {
					t.Errorf("HTTP %d %s, want %s", status, code, tc.want)
				}
				assertBucketEmpty(t, obj, bucket, name)
			})
		}
	}})
}
