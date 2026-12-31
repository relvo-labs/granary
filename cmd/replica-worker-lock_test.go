// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/crypto"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const replicaWorkerTierName = "WARM"

// replicaWorkerTier is an in-memory remote tier.
type replicaWorkerTier struct {
	mu        sync.Mutex
	objects   map[string][]byte
	beforeGet func() error // optional
}

func (f *replicaWorkerTier) Put(ctx context.Context, object string, r io.Reader, length int64) (remoteVersionID, error) {
	return f.PutWithMeta(ctx, object, r, length, nil)
}

func (f *replicaWorkerTier) PutWithMeta(_ context.Context, object string, r io.Reader, _ int64, _ map[string]string) (remoteVersionID, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.objects[object] = data
	return "", nil
}

func (f *replicaWorkerTier) Get(_ context.Context, object string, _ remoteVersionID, opts WarmBackendGetOpts) (io.ReadCloser, error) {
	f.mu.Lock()
	hook := f.beforeGet
	f.mu.Unlock()
	if hook != nil {
		if err := hook(); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	data, ok := f.objects[object]
	if !ok {
		return nil, errFileNotFound
	}
	if opts.length > 0 {
		data = data[opts.startOffset : opts.startOffset+opts.length]
	}
	return io.NopCloser(bytes.NewReader(data)), nil
}

func (f *replicaWorkerTier) Remove(_ context.Context, object string, _ remoteVersionID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.objects, object)
	return nil
}

func (f *replicaWorkerTier) InUse(context.Context) (bool, error) { return false, nil }

// replicaWorker runs the replication worker from the bucket src to dst, where
// dst is reached through the S3 handlers of a TLS test server.
type replicaWorker struct {
	obj      ObjectLayer
	router   http.Handler
	root     auth.Credentials
	src, dst string
	client   *minio.Client
}

func newReplicaWorker(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, root auth.Credentials) *replicaWorker {
	t.Helper()
	zipListTestEnableKMS(t)
	prevTargets, prevTiers, prevStrict := globalBucketTargetSys, globalTierConfigMgr, globalServerCtxt.StrictS3Compat
	t.Cleanup(func() {
		globalBucketTargetSys, globalTierConfigMgr, globalServerCtxt.StrictS3Compat = prevTargets, prevTiers, prevStrict
	})
	globalServerCtxt.StrictS3Compat = true // the server default
	globalTierConfigMgr = NewTierConfigMgr()
	globalTierConfigMgr.Tiers[replicaWorkerTierName] = madmin.TierConfig{Name: replicaWorkerTierName}
	globalTierConfigMgr.drivercache[replicaWorkerTierName] = &replicaWorkerTier{objects: map[string][]byte{}}

	w := &replicaWorker{obj: obj, router: router, root: root, src: bucket, dst: getRandomBucketName()}
	if err := obj.MakeBucket(t.Context(), w.dst, MakeBucketOptions{LockEnabled: true, VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	replicaRepairBucket(t, w.src)
	replicaRepairBucket(t, w.dst)

	server := httptest.NewTLSServer(router)
	t.Cleanup(server.Close)
	endpoint, err := url.Parse(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	cred := newSSEReplTestUser(t, w.dst, append([]string{"s3:DeleteObject", "s3:ReplicateDelete", "s3:GetObjectTagging", "s3:GetObjectVersionTagging", "s3:GetObjectRetention", "s3:GetObjectLegalHold"}, replicaLockActions...)...)
	w.client, err = minio.New(endpoint.Host, &minio.Options{
		Creds: credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""), Secure: true,
		Transport: server.Client().Transport, Region: globalMinioDefaultRegion,
	})
	if err != nil {
		t.Fatal(err)
	}
	globalBucketTargetSys = &BucketTargetSys{hc: map[string]epHealth{endpoint.Host: {Endpoint: endpoint.Host, Scheme: endpoint.Scheme, Online: true}}}
	return w
}

func (w *replicaWorker) info(t *testing.T, bucket string, oi ObjectInfo) ObjectInfo {
	t.Helper()
	oi.Bucket = bucket
	return replicaLockInfo(t, w.obj, oi)
}

// put creates a source version.
func (w *replicaWorker) put(t *testing.T, object string, data []byte, header http.Header) ObjectInfo {
	t.Helper()
	replicaLockOK(t, mpReplicaDo(t, w.router, http.MethodPut, getPutObjectURL("", w.src, object), data, header, w.root))
	oi, err := w.obj.GetObjectInfo(t.Context(), w.src, object, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

// change updates a subresource of the source version.
func (w *replicaWorker) change(t *testing.T, oi ObjectInfo, subresource, body string) {
	t.Helper()
	sum := md5.Sum([]byte(body))
	h := http.Header{xhttp.ContentMD5: {base64.StdEncoding.EncodeToString(sum[:])}}
	replicaLockOK(t, mpReplicaDo(t, w.router, http.MethodPut, getPutObjectURL("", w.src, oi.Name)+"?"+subresource+"=&versionId="+oi.VersionID, []byte(body), h, w.root))
}

func (w *replicaWorker) replicate(t *testing.T, oi ObjectInfo, storageClass string) replicatedTargetInfo {
	t.Helper()
	ri := ReplicateObjectInfo{Bucket: w.src, Name: oi.Name, VersionID: oi.VersionID, OpType: replication.ObjectReplicationType}
	return ri.replicateAll(t.Context(), w.obj, &TargetClient{Client: w.client, Bucket: w.dst, ARN: "arn:minio:replication::test:" + w.dst, StorageClass: storageClass})
}

func (w *replicaWorker) transition(t *testing.T, bucket string, oi ObjectInfo) {
	t.Helper()
	oi = w.info(t, bucket, oi)
	if err := w.obj.TransitionObject(t.Context(), bucket, oi.Name, ObjectOptions{
		VersionID: oi.VersionID, Versioned: true, MTime: oi.ModTime,
		Transition: TransitionOptions{Status: lifecycle.TransitionPending, Tier: replicaWorkerTierName, ETag: oi.ETag},
	}); err != nil {
		t.Fatal(err)
	}
	if after := w.info(t, bucket, oi); after.TransitionedObject.Status != lifecycle.TransitionComplete || after.StorageClass != replicaWorkerTierName {
		t.Fatalf("not transitioned: %+v", after.TransitionedObject)
	}
}

// assertLockSync changes the tags, retention and legal hold of the source and
// checks that every change reaches the transitioned replica, which stays in
// its tier with an unchanged restore state.
func (w *replicaWorker) assertLockSync(t *testing.T, src ObjectInfo, target, mode string, data []byte) {
	t.Helper()
	before := w.info(t, w.dst, src)
	later := replicaLockTime(96 * time.Hour)
	for _, step := range []struct {
		name, subresource, body string
		want                    map[string]string
		tags                    string
	}{
		{"tag", "tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>`, nil, "a=1"},
		{"extend", "retention", `<Retention><Mode>` + mode + `</Mode><RetainUntilDate>` + later + `</RetainUntilDate></Retention>`, map[string]string{lockModeKey: mode, lockDateKey: later}, "a=1"},
		{"hold-on", "legal-hold", `<LegalHold><Status>ON</Status></LegalHold>`, map[string]string{lockHoldKey: "ON"}, "a=1"},
		{"tag-again", "tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>2</Value></Tag></TagSet></Tagging>`, map[string]string{lockHoldKey: "ON", lockModeKey: mode}, "a=2"},
		{"hold-off", "legal-hold", `<LegalHold><Status>OFF</Status></LegalHold>`, map[string]string{lockHoldKey: "OFF", lockDateKey: later}, "a=2"},
	} {
		w.change(t, src, step.subresource, step.body)
		if res := w.replicate(t, src, target); res.ReplicationStatus != replication.Completed || res.ReplicationAction != replicateMetadata {
			t.Errorf("%s: action=%s status=%s err=%v", step.name, res.ReplicationAction, res.ReplicationStatus, res.Err)
		}
		source, replica := w.info(t, w.src, src), w.info(t, w.dst, src)
		for _, key := range []string{lockModeKey, lockDateKey, lockHoldKey} {
			if got, want := replica.UserDefined[key], source.UserDefined[key]; got != want {
				t.Errorf("%s: replica %s=%q, source %q", step.name, key, got, want)
			}
		}
		for key, want := range step.want {
			if got := replica.UserDefined[key]; got != want {
				t.Errorf("%s: replica %s=%q, want %q", step.name, key, got, want)
			}
		}
		if replica.UserTags != step.tags {
			t.Errorf("%s: replica tags %q, want %q", step.name, replica.UserTags, step.tags)
		}
		if replica.TransitionedObject != before.TransitionedObject || replica.StorageClass != replicaWorkerTierName {
			t.Errorf("%s: replica left its tier: %+v, want %+v", step.name, replica.TransitionedObject, before.TransitionedObject)
		}
		if got, want := replica.UserDefined[xhttp.AmzRestore], before.UserDefined[xhttp.AmzRestore]; got != want {
			t.Errorf("%s: replica restore state %q, want %q", step.name, got, want)
		}
		w.assertContent(t, src, data)
	}
}

// setMetadata overwrites metadata of a stored version in place.
func (w *replicaWorker) setMetadata(t *testing.T, bucket string, oi ObjectInfo, metadata map[string]string) {
	t.Helper()
	oi = w.info(t, bucket, oi)
	oi.metadataOnly = true
	oi.UserDefined = cloneMSS(oi.UserDefined)
	maps.Copy(oi.UserDefined, metadata)
	opts := ObjectOptions{VersionID: oi.VersionID, Versioned: true, MTime: oi.ModTime}
	if _, err := w.obj.CopyObject(t.Context(), bucket, oi.Name, bucket, oi.Name, oi, opts, opts); err != nil {
		t.Fatal(err)
	}
}

// restore brings a transitioned version back temporarily, using the S3 API.
func (w *replicaWorker) restore(t *testing.T, bucket string, oi ObjectInfo) {
	t.Helper()
	restoreRequest(t, w, bucket, oi, "&versionId="+oi.VersionID)
	w.awaitRestore(t, bucket, oi)
}

func (w *replicaWorker) awaitRestore(t *testing.T, bucket string, oi ObjectInfo) {
	t.Helper()
	for range 2400 {
		after := w.info(t, bucket, oi)
		if _, ok := after.UserDefined[xhttp.AmzRestore]; !ok {
			t.Fatal("restore failed")
		}
		if !after.RestoreOngoing {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("restore did not complete")
}

// expireRestored removes the restored copy as the scanner does once it expires.
func (w *replicaWorker) expireRestored(t *testing.T, bucket string, oi ObjectInfo) {
	t.Helper()
	if _, err := w.obj.DeleteObject(t.Context(), bucket, oi.Name, ObjectOptions{
		VersionID: oi.VersionID, Versioned: true, Transition: TransitionOptions{ExpireRestored: true},
	}); err != nil {
		t.Fatal(err)
	}
	if after := w.info(t, bucket, oi); after.UserDefined[xhttp.AmzRestore] != "" || after.TransitionedObject.Status != lifecycle.TransitionComplete {
		t.Fatalf("restored copy not expired: %q %+v", after.UserDefined[xhttp.AmzRestore], after.TransitionedObject)
	}
}

func (w *replicaWorker) assertContent(t *testing.T, oi ObjectInfo, want []byte) {
	t.Helper()
	rec := mpReplicaDo(t, w.router, http.MethodGet, getGetObjectURL("", w.dst, oi.Name)+"?versionId="+oi.VersionID, nil, nil, w.root)
	if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), want) {
		t.Errorf("GET replica: HTTP %d, %d bytes, want %d bytes", rec.Code, rec.Body.Len(), len(want))
	}
}

// Transitioning a replica changes its reported storage class to the tier. The
// worker keeps sending the storage class of the source, which must not turn
// an update of tags, retention or legal hold into a content write (#178).
func TestReplicateToTransitionedLockedVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		data := bytes.Repeat([]byte("0123456789abcdef"), 1024)
		for _, tc := range []struct {
			name   string
			header http.Header
			source bool   // the source version is transitioned as well
			target string // storage class configured for the replication target
			sent   string // storage class that the worker sends
		}{
			{name: "standard", sent: storageclass.STANDARD},
			{name: "rrs", header: http.Header{xhttp.AmzStorageClass: {storageclass.RRS}}, sent: storageclass.RRS},
			{name: "target-rrs", target: storageclass.RRS, sent: storageclass.RRS},
			{name: "no-header", source: true},
			{name: "sse-s3", header: http.Header{xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionAES}}, sent: storageclass.STANDARD},
			{name: "sse-kms", header: http.Header{xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionKMS}}, sent: storageclass.STANDARD},
		} {
			for _, mode := range []string{"COMPLIANCE", "GOVERNANCE"} {
				t.Run(instance+"/"+tc.name+"/"+mode, func(t *testing.T) {
					h := http.Header{}
					for k, v := range tc.header {
						h[http.CanonicalHeaderKey(k)] = v
					}
					h.Set(xhttp.AmzObjectLockMode, mode)
					h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
					src := w.put(t, "tiered-"+tc.name+"-"+mode, data, h)
					if res := w.replicate(t, src, tc.target); res.ReplicationStatus != replication.Completed {
						t.Fatalf("initial replication: %+v", res)
					}
					w.transition(t, w.dst, src)
					if tc.source {
						w.transition(t, w.src, src)
					}
					if sent := getCopyObjMetadata(w.info(t, w.src, src), tc.target)[xhttp.AmzStorageClass]; sent != tc.sent {
						t.Fatalf("worker sends storage class %q, want %q", sent, tc.sent)
					}
					w.assertLockSync(t, src, tc.target, mode, data)
				})
			}
		}

		// Asking for another storage class than the stored one is a content write.
		for _, tc := range []struct {
			name, stored, requested string
			locked                  bool
		}{
			{"locked-standard-to-rrs", storageclass.STANDARD, storageclass.RRS, true},
			{"locked-rrs-to-standard", storageclass.RRS, storageclass.STANDARD, true},
			{"unlocked-standard-to-rrs", storageclass.STANDARD, storageclass.RRS, false},
			{"unlocked-rrs-to-standard", storageclass.RRS, storageclass.STANDARD, false},
		} {
			t.Run(instance+"/storage-class-change/"+tc.name, func(t *testing.T) {
				h := http.Header{}
				if tc.locked {
					h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
					h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
				}
				src := w.put(t, "class-"+tc.name, data, h)
				if res := w.replicate(t, src, tc.stored); res.ReplicationStatus != replication.Completed {
					t.Fatalf("initial replication: %+v", res)
				}
				w.transition(t, w.dst, src)
				before := w.info(t, w.dst, src)
				w.change(t, src, "tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>1</Value></Tag></TagSet></Tagging>`)
				res := w.replicate(t, src, tc.requested)
				after := w.info(t, w.dst, src)
				if tc.locked {
					if res.ReplicationStatus != replication.Failed || after.TransitionedObject != before.TransitionedObject || after.UserTags != "" {
						t.Errorf("status=%s tier=%+v tags=%q, want an unchanged version", res.ReplicationStatus, after.TransitionedObject, after.UserTags)
					}
					replicaLockAssert(t, obj, ObjectInfo{Bucket: w.dst, Name: src.Name, VersionID: src.VersionID}, map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: before.UserDefined[lockDateKey]})
				} else if res.ReplicationStatus != replication.Completed || after.StorageClass != tc.requested || after.TransitionedObject.Status != "" || after.UserTags != "a=1" {
					t.Errorf("status=%s class=%q tier=%+v tags=%q, want rewritten content", res.ReplicationStatus, after.StorageClass, after.TransitionedObject, after.UserTags)
				}
				w.assertContent(t, src, data)
			})
		}

		// Copies without the replica status are content writes, with or without a
		// storage class: they store the content outside of the tier.
		for _, inPlace := range []bool{false, true} {
			for _, locked := range []bool{false, true} {
				for _, class := range []string{storageclass.STANDARD, storageclass.RRS, ""} {
					t.Run(fmt.Sprintf("%s/ordinary-copy/in-place=%t/locked=%t/class=%s", instance, inPlace, locked, class), func(t *testing.T) {
						h := http.Header{}
						if locked {
							h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
							h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
						}
						src := w.put(t, fmt.Sprintf("ordinary-%t-%t-%s", inPlace, locked, class), data, h)
						if res := w.replicate(t, src, ""); res.ReplicationStatus != replication.Completed {
							t.Fatalf("initial replication: %+v", res)
						}
						w.transition(t, w.dst, src)
						before := w.info(t, w.dst, src)

						// Ordinary users cannot select the version to write, so
						// their copy creates one. A replication request that is
						// not marked as a replica can.
						target, actions := getCopyObjectURL("", w.dst, src.Name), []string{"s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"}
						h = http.Header{}
						if inPlace {
							target += "?versionId=" + src.VersionID
							actions = append(actions, "s3:ReplicateObject")
							h.Set(xhttp.MinIOSourceReplicationRequest, "true")
						}
						h.Set(xhttp.AmzCopySource, "/"+w.dst+"/"+src.Name+"?versionId="+src.VersionID)
						h.Set(xhttp.AmzMetadataDirective, "REPLACE")
						if class != "" {
							h.Set(xhttp.AmzStorageClass, class)
						}
						rec := mpReplicaDo(t, router, http.MethodPut, target, nil, h, newSSEReplTestUser(t, w.dst, actions...))
						if inPlace && locked {
							replicaRepairLocked(t, rec)
						} else {
							replicaLockOK(t, rec)
						}

						if !inPlace || locked {
							after := w.info(t, w.dst, src)
							if after.TransitionedObject != before.TransitionedObject {
								t.Errorf("existing version left its tier: %+v", after.TransitionedObject)
							}
							for _, key := range objectLockMetadataKeys {
								if after.UserDefined[key] != before.UserDefined[key] {
									t.Errorf("existing version has %s=%q, want %q", key, after.UserDefined[key], before.UserDefined[key])
								}
							}
							w.assertContent(t, src, data)
							if inPlace {
								return
							}
						}
						written, err := obj.GetObjectInfo(t.Context(), w.dst, src.Name, ObjectOptions{})
						if err != nil {
							t.Fatal(err)
						}
						if (written.VersionID == src.VersionID) != inPlace {
							t.Errorf("wrote version %s, source version %s", written.VersionID, src.VersionID)
						}
						want := class
						if want == "" {
							want = storageclass.STANDARD
						}
						if written.TransitionedObject.Status != "" || written.StorageClass != want {
							t.Errorf("written version has class %q in tier %+v, want %q", written.StorageClass, written.TransitionedObject, want)
						}
						w.assertContent(t, written, data)
					})
				}
			}
		}
	}})
}

// Restoring a transitioned version stores the name of its tier as the storage
// class, and the name stays when the restored copy expires. It is not a class
// that a request can ask for, so it must not make an update of tags, retention
// or legal hold look like a storage class change (#178).
func TestReplicateToRestoredLockedVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		data := bytes.Repeat([]byte("0123456789abcdef"), 1024)
		for _, tc := range []struct {
			name    string
			prepare func(t *testing.T, src ObjectInfo)
			onDisk  bool // a restored copy is available
		}{
			{"restored", func(t *testing.T, src ObjectInfo) { w.restore(t, w.dst, src) }, true},
			{"expired", func(t *testing.T, src ObjectInfo) {
				w.restore(t, w.dst, src)
				w.expireRestored(t, w.dst, src)
			}, false},
			{"restored-again", func(t *testing.T, src ObjectInfo) {
				w.restore(t, w.dst, src)
				w.expireRestored(t, w.dst, src)
				w.restore(t, w.dst, src)
			}, true},
		} {
			for _, mode := range []string{"COMPLIANCE", "GOVERNANCE"} {
				t.Run(instance+"/"+tc.name+"/"+mode, func(t *testing.T) {
					h := http.Header{}
					h.Set(xhttp.AmzObjectLockMode, mode)
					h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
					src := w.put(t, "restore-"+tc.name+"-"+mode, data, h)
					if res := w.replicate(t, src, ""); res.ReplicationStatus != replication.Completed {
						t.Fatalf("initial replication: %+v", res)
					}
					w.transition(t, w.dst, src)
					tc.prepare(t, src)
					before := w.info(t, w.dst, src)
					if got := before.UserDefined[xhttp.AmzStorageClass]; got != replicaWorkerTierName {
						t.Fatalf("restore stored the class %q, want the tier name", got)
					}
					if onDisk := !before.IsRemote(); onDisk != tc.onDisk {
						t.Fatalf("restored copy on disk: %t, want %t", onDisk, tc.onDisk)
					}
					w.assertLockSync(t, src, "", mode, data)
				})
			}
		}
	}})
}

// Whether a replica copy changes the storage class depends on the class stored
// with the version, in every state of transition and restore.
func TestAPIReplicaStorageClassStates(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		replicator := newSSEReplTestUser(t, w.dst, replicaLockActions...)
		restored := completedRestoreObj(UTCNow().Add(24 * time.Hour)).String()
		for _, state := range []struct {
			name         string
			transitioned bool
			restore      string // stored x-amz-restore
		}{
			{"not-transitioned", false, ""},
			{"transitioned", true, ""}, // also after the scanner removed a restored copy
			{"restoring", true, ongoingRestoreObj().String()},
			{"restored", true, restored},
			{"restore-lapsed", true, completedRestoreObj(UTCNow().Add(-time.Hour)).String()},
		} {
			for _, tc := range []struct {
				stored, requested string
				rewrites          bool
			}{
				{"", "", false},
				{"", storageclass.STANDARD, false},
				{"", storageclass.RRS, true},
				{storageclass.STANDARD, "", false},
				{storageclass.STANDARD, storageclass.STANDARD, false},
				{storageclass.STANDARD, storageclass.RRS, true},
				{storageclass.RRS, "", false},
				{storageclass.RRS, storageclass.STANDARD, true},
				{storageclass.RRS, storageclass.RRS, false},
				{replicaWorkerTierName, "", false},
				{replicaWorkerTierName, storageclass.STANDARD, false},
				{replicaWorkerTierName, storageclass.RRS, true},
			} {
				t.Run(fmt.Sprintf("%s/%s/stored=%s/requested=%s", instance, state.name, tc.stored, tc.requested), func(t *testing.T) {
					oi := replicaLockFixture(t, obj, w.dst, fmt.Sprintf("state-%s-%s-%s", state.name, tc.stored, tc.requested), "",
						map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(48 * time.Hour)})
					if state.transitioned {
						w.transition(t, w.dst, oi)
						if state.restore == restored {
							w.restore(t, w.dst, oi) // puts the content on disk
						}
					}
					metadata := map[string]string{}
					if state.restore != "" {
						metadata[xhttp.AmzRestore] = state.restore
					}
					if tc.stored != "" || state.restore == restored {
						metadata[xhttp.AmzStorageClass] = tc.stored
					}
					w.setMetadata(t, w.dst, oi, metadata)
					before := w.info(t, w.dst, oi)

					src := before
					src.VersionID = oi.VersionID
					src.UserTags = "synced=yes"
					h := replicaLockSync(src)
					h.Del(xhttp.AmzStorageClass)
					if tc.requested != "" {
						h.Set(xhttp.AmzStorageClass, tc.requested)
					}
					rec := replicaLockCopy(t, router, src, h, replicator)
					after, tags := w.info(t, w.dst, oi), "synced=yes"
					if tc.rewrites {
						replicaRepairLocked(t, rec)
						tags = ""
					} else {
						replicaLockOK(t, rec)
					}
					if after.UserTags != tags {
						t.Errorf("tags %q, want %q", after.UserTags, tags)
					}
					if after.TransitionedObject != before.TransitionedObject || after.UserDefined[xhttp.AmzRestore] != before.UserDefined[xhttp.AmzRestore] {
						t.Errorf("tier %+v restore %q, want %+v %q", after.TransitionedObject, after.UserDefined[xhttp.AmzRestore], before.TransitionedObject, before.UserDefined[xhttp.AmzRestore])
					}
					w.assertContent(t, oi, []byte("original"))
				})
			}
		}
	}})
}

func replicaSSECHeader(prefix string, b byte) http.Header {
	key := bytes.Repeat([]byte{b}, 32)
	sum := md5.Sum(key)
	h := http.Header{}
	h.Set(prefix+"Server-Side-Encryption-Customer-Algorithm", xhttp.AmzEncryptionAES)
	h.Set(prefix+"Server-Side-Encryption-Customer-Key", base64.StdEncoding.EncodeToString(key))
	h.Set(prefix+"Server-Side-Encryption-Customer-Key-Md5", base64.StdEncoding.EncodeToString(sum[:]))
	return h
}

// Preserving the encryption metadata of unchanged data must not undo a key
// rotation that the same request asks for.
func TestAPIReplicaKeyRotation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		const tagTimeKey = ReservedMetadataPrefixLower + TaggingTimestamp
		zipListTestEnableKMS(t)
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		put := func(t *testing.T, object string, h http.Header) ObjectInfo {
			t.Helper()
			replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), []byte("original"), h, root))
			oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			return oi
		}
		get := func(t *testing.T, oi ObjectInfo, h http.Header, readable bool) {
			t.Helper()
			rec := mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, oi.Name)+"?versionId="+oi.VersionID, nil, h, root)
			if readable && (rec.Code != http.StatusOK || rec.Body.String() != "original") {
				t.Errorf("GET HTTP %d, want the content", rec.Code)
			}
			if !readable && rec.Code != http.StatusForbidden {
				t.Errorf("GET with the replaced key: HTTP %d, want 403", rec.Code)
			}
		}

		for _, replica := range []bool{false, true} {
			for _, directive := range []string{"", "REPLACE"} {
				for _, lock := range []string{"", "COMPLIANCE", "extend", "tag"} {
					if lock != "" && !replica {
						continue // ordinary writes to protected versions are rejected
					}
					t.Run(fmt.Sprintf("%s/sse-c/replica=%t/metadata=%s/lock=%s", instance, replica, directive, lock), func(t *testing.T) {
						h := replicaSSECHeader("X-Amz-", 1)
						until := replicaLockTime(48 * time.Hour)
						if lock != "" {
							h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
							h.Set(xhttp.AmzObjectLockRetainUntilDate, until)
						}
						before := put(t, fmt.Sprintf("rotate-%t-%s-%s", replica, directive, lock), h)
						if lock != "" {
							// Record the time of the stored retention.
							body := `<Retention><Mode>COMPLIANCE</Mode><RetainUntilDate>` + until + `</RetainUntilDate></Retention>`
							sum := md5.Sum([]byte(body))
							replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, before.Name)+"?retention=&versionId="+before.VersionID, []byte(body),
								http.Header{xhttp.ContentMD5: {base64.StdEncoding.EncodeToString(sum[:])}}, root))
							before = replicaLockInfo(t, obj, before)
							if before.UserDefined[lockRetentionTSK] == "" {
								t.Fatal("no retention time stored")
							}
							if lock == "tag" {
								if _, err := obj.PutObjectTags(t.Context(), bucket, before.Name, "a=1", ObjectOptions{
									VersionID: before.VersionID, UserDefined: map[string]string{tagTimeKey: UTCNow().Format(time.RFC3339Nano)},
								}); err != nil {
									t.Fatal(err)
								}
								if before = replicaLockInfo(t, obj, before); before.UserDefined[tagTimeKey] == "" {
									t.Fatal("no tagging time stored")
								}
							}
						}

						h = replicaSSECHeader("X-Amz-", 2)
						maps.Copy(h, replicaSSECHeader("X-Amz-Copy-Source-", 1))
						h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+before.Name+"?versionId="+before.VersionID)
						h.Set(xhttp.MinIOSourceReplicationRequest, "true")
						if replica {
							h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
						}
						if directive != "" {
							h.Set(xhttp.AmzMetadataDirective, directive)
						}
						want := map[string]string{}
						switch lock {
						case "COMPLIANCE":
							want = storedObjectLockMetadata(before.UserDefined)
						case "tag":
							want = storedObjectLockMetadata(before.UserDefined)
							want[tagTimeKey] = UTCNow().Add(time.Minute).Format(time.RFC3339Nano)
							h.Set(xhttp.AmzTagDirective, "REPLACE")
							h.Set(xhttp.AmzObjectTagging, "a=2")
							h.Set(xhttp.MinIOSourceTaggingTimestamp, want[tagTimeKey])
						case "extend":
							want[lockModeKey] = "COMPLIANCE"
							want[lockDateKey] = replicaLockTime(96 * time.Hour)
							want[lockRetentionTSK] = UTCNow().Add(time.Minute).Format(time.RFC3339Nano)
							h.Set(xhttp.AmzObjectLockMode, want[lockModeKey])
							h.Set(xhttp.AmzObjectLockRetainUntilDate, want[lockDateKey])
							h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, want[lockRetentionTSK])
						}
						replicaLockOK(t, replicaLockCopy(t, router, before, h, replicator))
						get(t, before, replicaSSECHeader("X-Amz-", 2), true)
						get(t, before, replicaSSECHeader("X-Amz-", 1), false)
						replicaLockAssert(t, obj, before, want)
						if tags := replicaLockInfo(t, obj, before).UserTags; lock == "tag" && tags != "a=2" {
							t.Errorf("stored tags %q, want a=2", tags)
						}
					})
				}
			}
		}

		// SSE-S3 and SSE-KMS have no in-place rotation in CopyObject: naming
		// the encryption rewrites the content under a new key.
		sseS3 := http.Header{http.CanonicalHeaderKey(xhttp.AmzServerSideEncryption): {xhttp.AmzEncryptionAES}}
		sseKMS := http.Header{http.CanonicalHeaderKey(xhttp.AmzServerSideEncryption): {xhttp.AmzEncryptionKMS}}
		for _, tc := range []struct {
			name     string
			from, to http.Header
			sealed   string
		}{
			{"sse-s3", sseS3, sseS3, crypto.MetaSealedKeyS3},
			{"sse-kms", sseKMS, sseKMS, crypto.MetaSealedKeyKMS},
			{"sse-s3-to-kms", sseS3, sseKMS, crypto.MetaSealedKeyKMS},
		} {
			for _, directive := range []string{"", "REPLACE"} {
				for _, locked := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/metadata=%s/locked=%t", instance, tc.name, directive, locked), func(t *testing.T) {
						h := tc.from.Clone()
						if locked {
							h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
							h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
						}
						before := put(t, fmt.Sprintf("rotate-%s-%s-%t", tc.name, directive, locked), h)
						h = tc.to.Clone()
						h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+before.Name+"?versionId="+before.VersionID)
						h.Set(xhttp.MinIOSourceReplicationRequest, "true")
						h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
						if directive != "" {
							h.Set(xhttp.AmzMetadataDirective, directive)
						}
						rec := replicaLockCopy(t, router, before, h, replicator)
						after := replicaLockInfo(t, obj, before)
						rotated := after.UserDefined[tc.sealed] != before.UserDefined[tc.sealed]
						if locked {
							replicaRepairLocked(t, rec)
							if rotated {
								t.Error("rejected copy replaced the sealed key")
							}
						} else {
							replicaLockOK(t, rec)
							if !rotated || after.UserDefined[tc.sealed] == "" {
								t.Error("copy kept the sealed key")
							}
						}
						get(t, before, nil, true)
					})
				}
			}
		}
	}})
}

// The worker compares and sends the ETag that clients see. If it cannot unseal
// the ETag of an SSE-S3 object it must not send the sealed one.
func TestReplicationSourceETag(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		for _, broken := range []bool{false, true} {
			for _, e := range restoreEncodings() {
				if !e.empty && (e.multipart || e.compressed) {
					continue
				}
				if broken && !strings.HasSuffix(e.name, "sse-s3") {
					continue // needs no key to return the ETag
				}
				t.Run(fmt.Sprintf("%s/%s/broken=%t", instance, e, broken), func(t *testing.T) {
					src, _ := e.put(t, obj, router, root, w.src, fmt.Sprintf("etag-%s-%t", e.name, broken), nil)
					visible := getDecryptedETag(http.Header{}, src, false)
					if broken {
						key := base64.StdEncoding.EncodeToString(make([]byte, 64))
						w.setMetadata(t, w.src, src, map[string]string{crypto.MetaSealedKeyS3: key})
						src = w.info(t, w.src, src)
						visible = ""
					}
					if e.sseC() {
						visible = src.ETag // the destination stores it as it is
					}
					got := src
					got.ETag = replicationSourceETag(src)
					if got.ETag != visible {
						t.Errorf("ETag %q, want %q", got.ETag, visible)
					}
					opts, _, err := putReplicationOpts(t.Context(), "", got)
					if err != nil {
						t.Fatal(err)
					}
					if sent := opts.Header().Get(xhttp.MinIOSourceETag); sent != visible {
						t.Errorf("sends the ETag %q, want %q", sent, visible)
					}
					// Empty objects can be read without the key.
					if !broken || e.empty {
						if res := w.replicate(t, src, ""); res.ReplicationStatus != replication.Completed {
							t.Errorf("replication: %+v", res)
						}
					}
				})
			}
		}
	}})
}

// Updating the metadata of a replica leaves its ETag on disk as it is, e.g.
// sealed, and still returns the ETag that clients see.
func TestAPIReplicaCopyKeepsStoredETag(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		zipListTestEnableKMS(t)
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		for _, e := range restoreEncodings() {
			if e.sseC() {
				continue // see TestAPIReplicaKeyRotation
			}
			for _, directive := range []string{"", "REPLACE"} {
				t.Run(fmt.Sprintf("%s/%s/metadata=%s", instance, e, directive), func(t *testing.T) {
					e.setCompression(t)
					before, _ := e.put(t, obj, router, root, bucket, fmt.Sprintf("stored-%s-%t-%s", e.name, e.multipart, directive), nil)
					head := func() string {
						return mpReplicaDo(t, router, http.MethodHead, getGetObjectURL("", bucket, before.Name)+"?versionId="+before.VersionID, nil, nil, root).Header()[xhttp.ETag][0]
					}
					visible := head()
					src := before
					src.UserTags = "synced=yes"
					h := replicaLockSync(src)
					if directive != "" {
						h.Set(xhttp.AmzMetadataDirective, directive)
					}
					rec := replicaLockCopy(t, router, src, h, replicator)
					replicaLockOK(t, rec)
					var res CopyObjectResponse
					if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil {
						t.Fatal(err)
					}
					after := replicaLockInfo(t, obj, before)
					if after.UserTags != "synced=yes" || after.ETag != before.ETag {
						t.Errorf("tags %q, stored ETag %q, want %q", after.UserTags, after.ETag, before.ETag)
					}
					if got := head(); got != visible || res.ETag != visible {
						t.Errorf("HEAD returns %s, copy returned %s, want %s", got, res.ETag, visible)
					}
				})
			}
		}
	}})
}
