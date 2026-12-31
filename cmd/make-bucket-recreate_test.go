// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/dns"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/store"
)

const (
	recreateVersioningXML = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
	recreateLockXML       = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>`
)

// recreateDrives returns the local paths of all drives of the object layer.
func recreateDrives(obj ObjectLayer) (dirs []string) {
	for _, pool := range obj.(*erasureServerPools).serverPools {
		for _, set := range pool.sets {
			for _, disk := range set.getDisks() {
				dirs = append(dirs, disk.Endpoint().Path)
			}
		}
	}
	return dirs
}

func recreateMetaPath(bucket string) string {
	return path.Join(bucketMetaPrefix, bucket, bucketMetadataFile)
}

func recreateMetaOnDisk(t *testing.T, obj ObjectLayer, bucket string) []byte {
	t.Helper()
	data, err := readConfig(t.Context(), obj, recreateMetaPath(bucket))
	if err != nil {
		t.Fatalf("reading metadata of %s: %v", bucket, err)
	}
	return data
}

func recreateMetaInMemory(t *testing.T, bucket string) []byte {
	t.Helper()
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatalf("metadata of %s not in memory: %v", bucket, err)
	}
	return recreateMarshal(t, meta)
}

// recreateMarshal encodes settings the way they look after loading.
func recreateMarshal(t *testing.T, meta BucketMetadata) []byte {
	t.Helper()
	meta.defaultTimestamps()
	data, err := meta.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func recreateLoad(t *testing.T, obj ObjectLayer, bucket string) BucketMetadata {
	t.Helper()
	meta, err := loadBucketMetadata(t.Context(), obj, bucket)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recreateMarshal(t, meta), recreateMetaInMemory(t, bucket)) {
		t.Error("memory and disk differ")
	}
	return meta
}

// recreateConfigure stores every kind of bucket setting.
func recreateConfigure(t *testing.T, bucket string) {
	t.Helper()
	arn := "arn:minio:replication::a1b2c3d4-0000-0000-0000-000000000000:" + bucket
	for _, c := range []struct{ file, data string }{
		{bucketPolicyConfig, `{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":["*"]},"Action":["s3:PutObject"],"Resource":["arn:aws:s3:::` + bucket + `/denied/*"]}]}`},
		{bucketNotificationConfig, `<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>1</Id><Event>s3:ObjectCreated:*</Event><Queue>arn:minio:sqs::1:webhook</Queue></QueueConfiguration></NotificationConfiguration>`},
		{bucketLifecycleConfig, `<LifecycleConfiguration><Rule><ID>keep</ID><Status>Enabled</Status><Filter><Prefix>logs/</Prefix></Filter><Expiration><Days>3650</Days></Expiration></Rule></LifecycleConfiguration>`},
		{bucketSSEConfig, `<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`},
		{bucketTaggingConfig, `<Tagging xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><TagSet><Tag><Key>team</Key><Value>audit</Value></Tag></TagSet></Tagging>`},
		{bucketQuotaConfigFile, `{"quota":1073741824,"quotatype":"hard"}`},
		{bucketVersioningConfig, recreateVersioningXML},
		{objectLockConfig, recreateLockXML},
		{bucketReplicationConfig, `<ReplicationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Role></Role><Rule><ID>r1</ID><Status>Enabled</Status><Priority>1</Priority><DeleteMarkerReplication><Status>Disabled</Status></DeleteMarkerReplication><Filter><Prefix>replicated/</Prefix></Filter><Destination><Bucket>` + arn + `</Bucket></Destination></Rule></ReplicationConfiguration>`},
		{bucketTargetsFile, `{"targets":[{"sourcebucket":"` + bucket + `","endpoint":"127.0.0.1:1","credentials":{"accessKey":"synthetic","secretKey":"synthetic-secret"},"targetbucket":"` + bucket + `","arn":"` + arn + `","type":"replication"}]}`},
	} {
		if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, c.file, []byte(c.data)); err != nil {
			t.Fatalf("storing %s: %v", c.file, err)
		}
	}
}

func recreateMakeBucket(t *testing.T, obj ObjectLayer, opts MakeBucketOptions) string {
	t.Helper()
	bucket := getRandomBucketName()
	if err := obj.MakeBucket(t.Context(), bucket, opts); err != nil {
		t.Fatal(err)
	}
	return bucket
}

func recreatePut(t *testing.T, obj ObjectLayer, bucket, object string, opts ObjectOptions) ObjectInfo {
	t.Helper()
	const data = "keep me"
	oi, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), opts)
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func recreateRequest(t *testing.T, router http.Handler, method, target, body string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[http.CanonicalHeaderKey(k)] = v
	}
	if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func recreateBucketExists(obj ObjectLayer, bucket string) bool {
	_, err := obj.GetBucketInfo(context.Background(), bucket, BucketOptions{})
	return err == nil
}

// recreateTest runs fn on a single drive and on 16 drives.
func recreateTest(t *testing.T, fn func(t *testing.T, obj ObjectLayer, router http.Handler)) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, _ string, router http.Handler, _ auth.Credentials, t *testing.T) {
		setObjectLayer(obj)
		t.Run(instance, func(t *testing.T) { fn(t, obj, router) })
	}})
}

// Repeating bucket creation must not change any stored setting, on disk or in
// memory, whatever the request asks for.
func TestMakeBucketRecreateKeepsSettings(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true, CreatedAt: time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC)})
		recreateConfigure(t, bucket)
		locked := recreatePut(t, obj, bucket, "locked", ObjectOptions{Versioned: true, UserDefined: map[string]string{
			strings.ToLower(xhttp.AmzObjectLockMode):            "COMPLIANCE",
			strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): "2099-01-01T00:00:00.000Z",
		}})
		before, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		disk, memory := recreateMetaOnDisk(t, obj, bucket), recreateMetaInMemory(t, bucket)

		check := func(t *testing.T) {
			t.Helper()
			if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
				t.Error("metadata on disk changed")
			}
			if !bytes.Equal(memory, recreateMetaInMemory(t, bucket)) {
				t.Error("metadata in memory changed")
			}
			after, _ := globalBucketMetadataSys.Get(bucket)
			for _, c := range []struct {
				name string
				a, b []byte
			}{
				{"policy", before.PolicyConfigJSON, after.PolicyConfigJSON},
				{"notification", before.NotificationConfigXML, after.NotificationConfigXML},
				{"lifecycle", before.LifecycleConfigXML, after.LifecycleConfigXML},
				{"object lock", before.ObjectLockConfigXML, after.ObjectLockConfigXML},
				{"versioning", before.VersioningConfigXML, after.VersioningConfigXML},
				{"encryption", before.EncryptionConfigXML, after.EncryptionConfigXML},
				{"tagging", before.TaggingConfigXML, after.TaggingConfigXML},
				{"quota", before.QuotaConfigJSON, after.QuotaConfigJSON},
				{"replication", before.ReplicationConfigXML, after.ReplicationConfigXML},
				{"targets", before.BucketTargetsConfigJSON, after.BucketTargetsConfigJSON},
			} {
				if len(c.a) == 0 {
					t.Errorf("%s was not configured", c.name)
				}
				if !bytes.Equal(c.a, c.b) {
					t.Errorf("%s changed to %q", c.name, c.b)
				}
			}
			if !after.Created.Equal(before.Created) {
				t.Errorf("creation time changed from %v to %v", before.Created, after.Created)
			}
			body := `<Delete><Object><Key>locked</Key><VersionId>` + locked.VersionID + `</VersionId></Object></Delete>`
			rec := recreateRequest(t, router, http.MethodPost, getMultiDeleteObjectURL("", bucket), body, nil, globalActiveCred)
			if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WORM protected") {
				t.Errorf("deleting a protected version: HTTP %d %s", rec.Code, rec.Body)
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "locked", ObjectOptions{VersionID: locked.VersionID}); err != nil {
				t.Errorf("protected version: %v", err)
			}
		}
		t.Run("baseline", check)

		force, lock := xhttp.MinIOForceCreate, xhttp.AmzObjectLockEnabled
		for _, tc := range []struct {
			name   string
			header http.Header
			want   int
		}{
			{"plain", nil, http.StatusConflict},
			{"plain-lock", http.Header{lock: {"true"}}, http.StatusConflict},
			{"force-false", http.Header{force: {"false"}}, http.StatusConflict},
			{"force-invalid", http.Header{force: {"yes"}}, http.StatusBadRequest},
			{"force-duplicate-false-first", http.Header{force: {"false", "true"}}, http.StatusConflict},
			{"force", http.Header{force: {"true"}}, http.StatusOK},
			{"force-upper", http.Header{force: {"TRUE"}}, http.StatusOK},
			{"force-mixed", http.Header{force: {"tRUE"}}, http.StatusOK},
			{"force-duplicate-true-first", http.Header{force: {"true", "false"}}, http.StatusOK},
			{"force-lock", http.Header{force: {"true"}, lock: {"true"}}, http.StatusOK},
			{"force-lock-upper", http.Header{force: {"TRUE"}, lock: {"TRUE"}}, http.StatusOK},
			{"force-lock-false", http.Header{force: {"true"}, lock: {"false"}}, http.StatusOK},
		} {
			t.Run(tc.name, func(t *testing.T) {
				rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", tc.header, globalActiveCred)
				if rec.Code != tc.want {
					t.Errorf("HTTP %d, want %d: %s", rec.Code, tc.want, rec.Body)
				}
				check(t)
			})
		}
		for _, opts := range []MakeBucketOptions{
			{ForceCreate: true},
			{ForceCreate: true, VersioningEnabled: true},
			{ForceCreate: true, LockEnabled: true, VersioningEnabled: true, CreatedAt: UTCNow()},
			{CreatedAt: UTCNow()},
		} {
			t.Run(fmt.Sprintf("layer-force-%t-lock-%t-versioning-%t", opts.ForceCreate, opts.LockEnabled, opts.VersioningEnabled), func(t *testing.T) {
				err := obj.MakeBucket(t.Context(), bucket, opts)
				if _, exists := err.(BucketExists); opts.ForceCreate && err != nil || !opts.ForceCreate && !exists {
					t.Errorf("unexpected result: %v", err)
				}
				check(t)
			})
		}
		t.Run("cold-cache", func(t *testing.T) {
			globalBucketMetadataSys.Remove(bucket)
			if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true}); err != nil {
				t.Fatal(err)
			}
			// Bucket metadata import reads the in-memory copy right after this call.
			check(t)
		})
	})
}

// A lock or versioning request cannot convert an existing bucket.
func TestMakeBucketRecreateDoesNotEnableLock(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
		disk := recreateMetaOnDisk(t, obj, bucket)
		header := http.Header{xhttp.MinIOForceCreate: {"true"}, xhttp.AmzObjectLockEnabled: {"true"}}
		if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", header, globalActiveCred); rec.Code != http.StatusOK {
			t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
		}
		if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true, LockEnabled: true, VersioningEnabled: true}); err != nil {
			t.Error(err)
		}
		if meta, _ := globalBucketMetadataSys.Get(bucket); meta.ObjectLocking() || meta.Versioning() {
			t.Error("existing bucket was converted")
		}
		if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
			t.Error("metadata on disk changed")
		}
	})
}

// recreateFailDisk fails reads of one object's metadata; writes still work.
type recreateFailDisk struct {
	StorageAPI
	object string
	err    error
	left   *atomic.Int32 // number of failures left, nil for no limit
	on     *atomic.Bool  // whether to fail at all, nil for always
}

func (d recreateFailDisk) fail(object string) bool {
	return object == d.object && (d.on == nil || d.on.Load()) && (d.left == nil || d.left.Add(-1) >= 0)
}

func (d recreateFailDisk) ReadXL(ctx context.Context, volume, object string, readData bool) (RawFileInfo, error) {
	if d.fail(object) {
		return RawFileInfo{}, d.err
	}
	return d.StorageAPI.ReadXL(ctx, volume, object, readData)
}

// recreateWrapDisks replaces the first n drives of the first set (0 for all).
func recreateWrapDisks(t *testing.T, obj ObjectLayer, n int, wrap func(StorageAPI) StorageAPI) (restore func()) {
	t.Helper()
	pool := obj.(*erasureServerPools).serverPools[0]
	pool.erasureDisksMu.Lock()
	defer pool.erasureDisksMu.Unlock()
	saved := append([]StorageAPI{}, pool.erasureDisks[0]...)
	for i := range pool.erasureDisks[0] {
		if n == 0 || i < n {
			pool.erasureDisks[0][i] = wrap(pool.erasureDisks[0][i])
		}
	}
	return func() {
		pool.erasureDisksMu.Lock()
		defer pool.erasureDisksMu.Unlock()
		copy(pool.erasureDisks[0], saved)
	}
}

// Only a definite "not found" may lead to new metadata.
func TestMakeBucketRecreateMetadataReadError(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		force := http.Header{xhttp.MinIOForceCreate: {"true"}}
		const secret = "SyntheticStoredValue"
		broken := newBucketMetadata("broken")
		broken.PolicyConfigJSON = []byte(`{"Version":"` + secret + `","Statement":[]}`)
		if err := broken.parseAllConfigs(t.Context(), obj); err == nil || !strings.Contains(err.Error(), secret) {
			t.Fatalf("this test needs an error that quotes the setting, got %v", err)
		}
		invalid, err := broken.MarshalMsg([]byte("\x01\x00\x01\x00"))
		if err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{
			"no-data":         "\x01\x00",
			"unknown-format":  "\x09\x00\x01\x00rest",
			"unknown-version": "\x01\x00\x09\x00rest",
			"undecodable":     "\x01\x00\x01\x00\xc1\xc1\xc1",
			"invalid-setting": string(invalid),
		} {
			t.Run(name, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				if err := saveConfig(t.Context(), obj, recreateMetaPath(bucket), []byte(data)); err != nil {
					t.Fatal(err)
				}
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true}); err == nil {
					t.Error("unreadable metadata was ignored")
				}
				if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", force, globalActiveCred); rec.Code < 500 || strings.Contains(rec.Body.String(), secret) {
					t.Errorf("HTTP %d, want a server error without stored data: %s", rec.Code, rec.Body)
				}
				if got := recreateMetaOnDisk(t, obj, bucket); string(got) != data {
					t.Errorf("metadata replaced by %q", got)
				}
				if !recreateBucketExists(obj, bucket) {
					t.Error("bucket was deleted")
				}
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); !errors.As(err, new(BucketExists)) {
					t.Errorf("plain creation: %v, want BucketExists", err)
				}
			})
		}
		for name, readErr := range map[string]error{
			"faulty-drives":  errFaultyDisk,
			"offline-drives": errDiskNotFound,
			"timeout":        context.DeadlineExceeded,
		} {
			t.Run(name, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				disk := recreateMetaOnDisk(t, obj, bucket)
				restore := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
					return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: readErr}
				})
				err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true})
				restore()
				if err == nil {
					t.Error("read failure was ignored")
				}
				if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
					t.Error("metadata was overwritten")
				}
				if !recreateBucketExists(obj, bucket) {
					t.Error("bucket was deleted")
				}
			})
		}
	})
}

// recreatePeer runs a function when volumes are created.
type recreatePeer struct {
	peerS3Client
	onMake func()
}

func (p recreatePeer) MakeBucket(ctx context.Context, bucket string, opts MakeBucketOptions) error {
	p.onMake()
	return p.peerS3Client.MakeBucket(ctx, bucket, opts)
}

func recreateOnMakeVolumes(obj ObjectLayer, fn func()) (restore func()) {
	sys := obj.(*erasureServerPools).s3Peer
	clients := sys.peerClients
	sys.peerClients = make([]peerS3Client, len(clients))
	for i, client := range clients {
		sys.peerClients[i] = recreatePeer{peerS3Client: client, onMake: fn}
	}
	return func() { sys.peerClients = clients }
}

// Settings published after force create has read the disk stay in memory.
func TestMakeBucketRecreateKeepsNewerMemory(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		for _, cached := range []bool{true, false} {
			t.Run(fmt.Sprintf("cached-%t", cached), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				recreateConfigure(t, bucket)
				// Timestamps come from several sites, one may be ahead.
				meta := recreateLoad(t, obj, bucket)
				meta.TaggingConfigUpdatedAt = UTCNow().Add(time.Hour)
				if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
					t.Fatal(err)
				}
				if !cached {
					globalBucketMetadataSys.Remove(bucket)
				}
				longer := strings.Replace(recreateLockXML, "<Days>30<", "<Days>60<", 1)
				restore := recreateOnMakeVolumes(obj, func() {
					if _, err := globalBucketMetadataSys.Update(context.Background(), bucket, objectLockConfig, []byte(longer)); err != nil {
						t.Error(err)
					}
				})
				err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true})
				restore()
				if err != nil {
					t.Fatal(err)
				}
				if got := recreateLoad(t, obj, bucket); string(got.ObjectLockConfigXML) != longer {
					t.Errorf("stored lock is %s", got.ObjectLockConfigXML)
				}
				if got, _ := globalBucketMetadataSys.Get(bucket); string(got.ObjectLockConfigXML) != longer {
					t.Errorf("lock in memory is %s", got.ObjectLockConfigXML)
				}
			})
		}
	})
}

// recreateReadHookDisk runs a function before one object's metadata is read.
type recreateReadHookDisk struct {
	StorageAPI
	object string
	fn     func()
}

func (d recreateReadHookDisk) ReadXL(ctx context.Context, volume, object string, readData bool) (RawFileInfo, error) {
	if object == d.object {
		d.fn()
	}
	return d.StorageAPI.ReadXL(ctx, volume, object, readData)
}

// Another node may store the first settings of a bucket while force create has
// found none. They are neither overwritten nor hidden by empty ones in memory.
func TestMakeBucketRecreateConcurrentFirstSettings(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		for _, when := range []string{"after-metadata-read", "before-volumes"} {
			t.Run(when, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
				if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(bucket)
				// The other node has not notified this one yet.
				stored := false
				store := sync.OnceFunc(func() {
					meta := newBucketMetadata(bucket)
					meta.VersioningConfigXML = []byte(recreateVersioningXML)
					if err := meta.Save(context.Background(), obj); err != nil {
						t.Error(err)
					}
					stored = true
				})
				var restore func()
				if when == "before-volumes" {
					restore = recreateOnMakeVolumes(obj, store)
				} else {
					// The last legacy file that is looked up.
					restore = recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
						return recreateReadHookDisk{StorageAPI: d, object: path.Join(bucketMetaPrefix, bucket, objectLockConfig), fn: store}
					})
				}
				err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true})
				restore()
				if err != nil {
					t.Fatal(err)
				}
				if !stored {
					t.Fatal("no settings were stored during the creation")
				}
				meta, err := loadBucketMetadata(t.Context(), obj, bucket)
				if err != nil {
					t.Fatal(err)
				}
				if string(meta.VersioningConfigXML) != recreateVersioningXML {
					t.Errorf("versioning on disk is %q", meta.VersioningConfigXML)
				}
				if meta, err = globalBucketMetadataSys.Get(bucket); err == nil && string(meta.VersioningConfigXML) != recreateVersioningXML {
					t.Errorf("versioning in memory is %q", meta.VersioningConfigXML)
				}
				if !globalBucketVersioningSys.Enabled(bucket) {
					t.Error("versioning is not in effect")
				}
			})
		}
	})
}

// recreateStaleMemory stores a stricter policy and a longer retention that the
// memory of this node does not know about, and returns what is on disk.
func recreateStaleMemory(t *testing.T, obj ObjectLayer, bucket string) (disk BucketMetadata) {
	t.Helper()
	recreateConfigure(t, bucket)
	stale, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	for file, data := range map[string]string{
		bucketPolicyConfig: strings.Replace(string(stale.PolicyConfigJSON), "/denied/*", "/*", 1),
		objectLockConfig:   strings.Replace(recreateLockXML, "<Days>30<", "<Days>60<", 1),
	} {
		if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, file, []byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	disk = recreateLoad(t, obj, bucket)
	globalBucketMetadataSys.Set(bucket, stale)
	if bytes.Equal(stale.PolicyConfigJSON, disk.PolicyConfigJSON) || bytes.Equal(stale.ObjectLockConfigXML, disk.ObjectLockConfigXML) {
		t.Fatal("memory is not outdated")
	}
	return disk
}

// Force create repairs missing volumes and keeps the settings.
func TestMakeBucketRecreateRepairsVolumes(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		dirs := recreateDrives(obj)
		for _, missing := range []int{1, len(dirs) / 4, len(dirs) - 1, len(dirs)} {
			if missing < 1 {
				continue
			}
			t.Run(fmt.Sprintf("missing-%d-of-%d", missing, len(dirs)), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				recreateConfigure(t, bucket)
				disk, memory := recreateMetaOnDisk(t, obj, bucket), recreateMetaInMemory(t, bucket)
				for _, dir := range dirs[:missing] {
					if err := os.RemoveAll(path.Join(dir, bucket)); err != nil {
						t.Fatal(err)
					}
				}
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true}); err != nil {
					t.Fatal(err)
				}
				for _, dir := range dirs {
					if _, err := os.Stat(path.Join(dir, bucket)); err != nil {
						t.Error(err)
					}
				}
				if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) || !bytes.Equal(memory, recreateMetaInMemory(t, bucket)) {
					t.Error("settings changed")
				}
			})
		}
	})
}

// recreateEventTarget receives bucket notifications.
type recreateEventTarget struct {
	id     event.TargetID
	events chan event.Event
}

func (e recreateEventTarget) ID() event.TargetID            { return e.id }
func (e recreateEventTarget) IsActive() (bool, error)       { return true, nil }
func (e recreateEventTarget) SendFromStore(store.Key) error { return nil }
func (e recreateEventTarget) Close() error                  { return nil }
func (e recreateEventTarget) Store() event.TargetStore      { return nil }
func (e recreateEventTarget) Save(ev event.Event) error {
	e.events <- ev
	return nil
}

// After a start without the volumes of a bucket, force create also puts its
// notification rules and replication targets into effect.
func TestMakeBucketRecreateLoadsRules(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		force := http.Header{xhttp.MinIOForceCreate: {"true"}}
		target := recreateEventTarget{id: event.TargetID{ID: "1", Name: "webhook"}, events: make(chan event.Event, 10)}
		if err := globalEventNotifier.targetList.Add(target); err != nil {
			t.Fatal(err)
		}
		defer globalEventNotifier.targetList.Remove(event.NewTargetIDSet(target.id))
		// Tests do not run the workers for asynchronous events.
		syncEvents := func(on bool) (before bool) {
			globalAPIConfig.mu.Lock()
			defer globalAPIConfig.mu.Unlock()
			before, globalAPIConfig.syncEvents = globalAPIConfig.syncEvents, on
			return before
		}
		defer syncEvents(syncEvents(true))
		forget := func(t *testing.T, bucket string) {
			t.Helper()
			for _, dir := range recreateDrives(obj) {
				if err := os.RemoveAll(path.Join(dir, bucket)); err != nil {
					t.Fatal(err)
				}
			}
			globalBucketMetadataSys.Remove(bucket)
			globalEventNotifier.RemoveNotification(bucket)
			globalBucketTargetSys.Delete(bucket)
		}
		recreate := func(t *testing.T, bucket string) {
			t.Helper()
			if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", force, globalActiveCred); rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
			}
		}
		put := func(t *testing.T, bucket, object string) {
			t.Helper()
			if rec := recreateRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object), "data", nil, globalActiveCred); rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
			}
		}

		t.Run("notification", func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
			const config = `<NotificationConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><QueueConfiguration><Id>1</Id><Event>s3:ObjectCreated:*</Event><Queue>arn:minio:sqs::1:webhook</Queue></QueueConfiguration></NotificationConfiguration>`
			if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketNotificationConfig, []byte(config)); err != nil {
				t.Fatal(err)
			}
			globalEventNotifier.set(bucket, recreateLoad(t, obj, bucket))
			for _, object := range []string{"before", "after"} {
				if object == "after" {
					forget(t, bucket)
					recreate(t, bucket)
				}
				put(t, bucket, object)
				select {
				case ev := <-target.events:
					if ev.S3.Bucket.Name != bucket || ev.S3.Object.Key != object {
						t.Errorf("event for %s/%s", ev.S3.Bucket.Name, ev.S3.Object.Key)
					}
				default:
					t.Errorf("no event was sent for the object %q", object)
				}
			}
		})

		t.Run("targets", func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			recreateConfigure(t, bucket)
			forget(t, bucket)
			recreate(t, bucket)
			if targets, err := globalBucketTargetSys.ListBucketTargets(t.Context(), bucket); err != nil || len(targets.Targets) != 1 {
				t.Errorf("replication targets: %v (%v)", targets, err)
			}

			// Settings that stay in memory do not touch what is in effect.
			globalBucketTargetSys.Delete(bucket)
			recreate(t, bucket)
			if targets, err := globalBucketTargetSys.ListBucketTargets(t.Context(), bucket); err == nil {
				t.Errorf("replication targets were loaded again: %v", targets)
			}
		})
	})
}

// Settings in legacy files are migrated and kept. Without any settings the
// bucket is initialized as requested; its objects stay.
func TestMakeBucketRecreateWithoutMetadata(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		for _, tc := range []struct {
			name, file, data string
		}{
			{"none", "", ""},
			{"empty", bucketMetadataFile, ""},
			{"legacy-lock", legacyBucketObjectLockEnabledConfigFile, legacyBucketObjectLockEnabledConfig},
			{"legacy-tags", bucketTaggingConfig, `<Tagging><TagSet><Tag><Key>team</Key><Value>audit</Value></Tag></TagSet></Tagging>`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
				recreatePut(t, obj, bucket, "object", ObjectOptions{})
				if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(bucket)
				if tc.file != "" {
					if err := saveConfig(t.Context(), obj, path.Join(bucketMetaPrefix, bucket, tc.file), []byte(tc.data)); err != nil {
						t.Fatal(err)
					}
				}
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); !errors.As(err, new(BucketExists)) {
					t.Errorf("plain creation: %v, want BucketExists", err)
				}
				// The lock is requested only where it is not expected.
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true, LockEnabled: tc.name != "legacy-lock"}); err != nil {
					t.Fatal(err)
				}
				meta := recreateLoad(t, obj, bucket)
				if want := tc.name != "legacy-tags"; meta.ObjectLocking() != want || meta.versioningConfig.Enabled() != want {
					t.Errorf("lock %t, versioning %t, want %t", meta.ObjectLocking(), meta.versioningConfig.Enabled(), want)
				}
				if tc.name == "legacy-tags" && (meta.taggingConfig == nil || meta.taggingConfig.ToMap()["team"] != "audit") {
					t.Error("tags were lost")
				}
				if meta.Created.IsZero() {
					t.Error("no creation time")
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, "object", ObjectOptions{}); err != nil {
					t.Error(err)
				}
			})
		}
	})
}

// Metadata without a creation time may still have settings in legacy files.
func TestMakeBucketRecreateUnfinishedMigration(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
		globalBucketMetadataSys.Remove(bucket)
		meta := newBucketMetadata(bucket)
		if err := meta.Save(t.Context(), obj); err != nil {
			t.Fatal(err)
		}
		if err := saveConfig(t.Context(), obj, path.Join(bucketMetaPrefix, bucket, objectLockConfig), []byte(recreateLockXML)); err != nil {
			t.Fatal(err)
		}
		// The legacy file must be readable, as for a regular load.
		restore := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
			return recreateFailDisk{StorageAPI: d, object: path.Join(bucketMetaPrefix, bucket, objectLockConfig), err: errFaultyDisk}
		})
		err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true})
		restore()
		if err == nil {
			t.Error("read failure was ignored")
		}
		if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true}); err != nil {
			t.Fatal(err)
		}
		// Look at the memory first, the getters below load what is missing.
		if meta, err := globalBucketMetadataSys.Get(bucket); err != nil || !meta.ObjectLocking() || !meta.Versioning() {
			t.Errorf("in memory: lock %t, versioning %t (%v)", meta.ObjectLocking(), meta.Versioning(), err)
		}
		if lock, err := globalBucketObjectLockSys.Get(bucket); err != nil || !lock.LockEnabled || !globalBucketVersioningSys.Enabled(bucket) {
			t.Errorf("lock %t (%v), versioning %t", lock.LockEnabled, err, globalBucketVersioningSys.Enabled(bucket))
		}
	})
}

// Creating a bucket for the first time, or after it was deleted, starts with
// default settings.
func TestMakeBucketNewSettings(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		created := time.Date(2023, 4, 5, 6, 7, 8, 0, time.UTC)
		for _, opts := range []MakeBucketOptions{
			{},
			{ForceCreate: true},
			{VersioningEnabled: true, CreatedAt: created},
			{LockEnabled: true},
			{LockEnabled: true, ForceCreate: true, CreatedAt: created},
		} {
			start := UTCNow()
			bucket := recreateMakeBucket(t, obj, opts)
			for _, source := range []string{"memory", "disk"} {
				meta, err := globalBucketMetadataSys.Get(bucket)
				if source == "disk" {
					meta, err = loadBucketMetadata(t.Context(), obj, bucket)
				}
				if err != nil {
					t.Fatal(err)
				}
				if meta.ObjectLocking() != opts.LockEnabled || meta.versioningConfig.Enabled() != (opts.LockEnabled || opts.VersioningEnabled) {
					t.Errorf("%+v: %s has lock %t, versioning %t", opts, source, meta.ObjectLocking(), meta.versioningConfig.Enabled())
				}
				if opts.CreatedAt.IsZero() && meta.Created.Before(start) || !opts.CreatedAt.IsZero() && !meta.Created.Equal(opts.CreatedAt) {
					t.Errorf("%+v: %s has creation time %v", opts, source, meta.Created)
				}
			}
		}

		fresh := func(t *testing.T, bucket string, start time.Time) {
			t.Helper()
			meta := recreateLoad(t, obj, bucket)
			if meta.ObjectLocking() || meta.Versioning() || meta.policyConfig != nil || meta.replicationConfig != nil || meta.Created.Before(start) {
				t.Error("settings of the deleted bucket were kept")
			}
		}
		for _, force := range []string{"false", "true"} {
			t.Run("deleted-force-"+force, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				recreateConfigure(t, bucket)
				if err := obj.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{}); err != nil {
					t.Fatal(err)
				}
				globalNotificationSys.DeleteBucketMetadata(t.Context(), bucket)
				start := UTCNow()
				if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {force}}, globalActiveCred); rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
				}
				fresh(t, bucket, start)
			})
		}
		// An interrupted deletion leaves metadata, but no volume on any drive.
		t.Run("interrupted-delete", func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			recreateConfigure(t, bucket)
			for _, dir := range recreateDrives(obj) {
				if err := os.RemoveAll(path.Join(dir, bucket)); err != nil {
					t.Fatal(err)
				}
			}
			start := UTCNow()
			if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			fresh(t, bucket, start)
		})
		// A drive that was offline during the deletion still has the volume.
		t.Run("stale-drive", func(t *testing.T) {
			dirs := recreateDrives(obj)
			if len(dirs) == 1 {
				t.Skip("needs several drives")
			}
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
			if err := obj.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(path.Join(dirs[0], bucket), 0o755); err != nil {
				t.Fatal(err)
			}
			start := UTCNow()
			if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			fresh(t, bucket, start)
		})
	})
}

func TestMakeBucketConcurrent(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		for round := range 6 {
			bucket := getRandomBucketName()
			var wg sync.WaitGroup
			errs := make([]error, 8)
			// Alternate which kind starts last; the scheduler tends to run it first.
			// Plain requests ask for a lock, force requests do not.
			plain := func(i int) bool { return (i+round)%2 == 0 }
			for i := range errs {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs[i] = obj.MakeBucket(context.Background(), bucket, MakeBucketOptions{LockEnabled: plain(i), ForceCreate: !plain(i)})
				}()
			}
			wg.Wait()
			created := 0
			for i, err := range errs {
				switch {
				case plain(i) && err == nil:
					created++
				case plain(i) && !errors.As(err, new(BucketExists)), !plain(i) && err != nil:
					t.Errorf("round %d, request %d: %v", round, i, err)
				}
			}
			if created > 1 {
				t.Errorf("round %d: %d plain requests created the bucket", round, created)
			}
			meta := recreateLoad(t, obj, bucket)
			if meta.ObjectLocking() != (created == 1) {
				t.Errorf("round %d: created with lock %t, stored lock %t", round, created == 1, meta.ObjectLocking())
			}
		}

		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
		recreateConfigure(t, bucket)
		disk, memory := recreateMetaOnDisk(t, obj, bucket), recreateMetaInMemory(t, bucket)
		var wg sync.WaitGroup
		for i := range 2 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := obj.MakeBucket(context.Background(), bucket, MakeBucketOptions{ForceCreate: true, LockEnabled: i == 0}); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) || !bytes.Equal(memory, recreateMetaInMemory(t, bucket)) {
			t.Error("concurrent force create changed the settings")
		}
	})
}

type recreateFailPeer struct {
	peerS3Client
	err error
}

func (p recreateFailPeer) MakeBucket(ctx context.Context, bucket string, opts MakeBucketOptions) error {
	if err := p.peerS3Client.MakeBucket(ctx, bucket, opts); err != nil {
		return err
	}
	return p.err
}

type recreateFailWriteDisk struct {
	StorageAPI
	object string
}

func (d recreateFailWriteDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	if dstPath == d.object {
		return RenameDataResp{}, errFaultyDisk
	}
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

// A failed request removes only a bucket that it created itself.
func TestMakeBucketFailureCleanup(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, _ http.Handler) {
		z := obj.(*erasureServerPools)
		failPeers := func(t *testing.T) {
			clients := z.s3Peer.peerClients
			failing := make([]peerS3Client, len(clients))
			for i, client := range clients {
				failing[i] = recreateFailPeer{peerS3Client: client, err: errFaultyDisk}
			}
			z.s3Peer.peerClients = failing
			t.Cleanup(func() { z.s3Peer.peerClients = clients })
		}
		for _, metadata := range []bool{true, false} {
			t.Run(fmt.Sprintf("existing-metadata-%t", metadata), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
				disk := recreateMetaOnDisk(t, obj, bucket)
				if !metadata {
					if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
						t.Fatal(err)
					}
				}
				failPeers(t)
				if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{ForceCreate: true}); err == nil {
					t.Error("volume failure was ignored")
				}
				if !recreateBucketExists(obj, bucket) {
					t.Error("existing bucket was deleted")
				} else if metadata && !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
					t.Error("metadata changed")
				}
			})
		}
		t.Run("new", func(t *testing.T) {
			failPeers(t)
			bucket := getRandomBucketName()
			if err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); err == nil {
				t.Error("volume failure was ignored")
			}
			if recreateBucketExists(obj, bucket) {
				t.Error("partly created bucket was kept")
			}
		})
		// The settings requested first can still be applied afterwards.
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("metadata-write-force-%t", force), func(t *testing.T) {
				bucket := getRandomBucketName()
				restore := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
					return recreateFailWriteDisk{StorageAPI: d, object: recreateMetaPath(bucket)}
				})
				err := obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{LockEnabled: true, ForceCreate: force})
				restore()
				if err == nil {
					t.Error("metadata failure was ignored")
				}
				if err = obj.MakeBucket(t.Context(), bucket, MakeBucketOptions{LockEnabled: true, ForceCreate: true}); err != nil {
					t.Fatal(err)
				}
				if meta := recreateLoad(t, obj, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() {
					t.Error("retry did not enable the lock")
				}
			})
		}
	})
}

// recreateSlowDisk does not answer StatVol and is slow to read metadata.
type recreateSlowDisk struct{ StorageAPI }

func (d recreateSlowDisk) StatVol(ctx context.Context, _ string) (VolInfo, error) {
	<-ctx.Done()
	return VolInfo{}, ctx.Err()
}

func (d recreateSlowDisk) ReadXL(ctx context.Context, volume, object string, readData bool) (RawFileInfo, error) {
	time.Sleep(200 * time.Millisecond)
	return d.StorageAPI.ReadXL(ctx, volume, object, readData)
}

type recreateDNS struct {
	dns.Store
	putErr error
	onPut  func(bucket string)
}

func (d recreateDNS) Get(string) ([]dns.SrvRecord, error) { return nil, dns.ErrNoEntriesFound }
func (d recreateDNS) Put(bucket string) error {
	if d.onPut != nil {
		d.onPut(bucket)
	}
	return d.putErr
}

// The federation path must not roll back a bucket it did not create.
func TestPutBucketDNSFailure(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		previous := globalDNSConfig
		defer func() { globalDNSConfig = previous }()
		for _, withObject := range []bool{false, true} {
			globalDNSConfig = nil
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			if withObject {
				recreatePut(t, obj, bucket, "object", ObjectOptions{Versioned: true})
			}
			disk := recreateMetaOnDisk(t, obj, bucket)
			globalDNSConfig = recreateDNS{putErr: errors.New("synthetic DNS failure")}
			rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {"true"}}, globalActiveCred)
			if rec.Code < 500 {
				t.Errorf("HTTP %d, want a server error", rec.Code)
			}
			if !recreateBucketExists(obj, bucket) {
				t.Errorf("existing bucket (object %t) was deleted", withObject)
				continue
			}
			if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
				t.Error("metadata changed")
			}
			if withObject {
				if _, err := obj.GetObjectInfo(t.Context(), bucket, "object", ObjectOptions{}); err != nil {
					t.Error(err)
				}
			}
			// The next attempt registers the existing bucket.
			globalDNSConfig = recreateDNS{}
			if rec = recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {"true"}}, globalActiveCred); rec.Code != http.StatusOK {
				t.Errorf("retry: HTTP %d: %s", rec.Code, rec.Body)
			}
		}
		bucket := getRandomBucketName()
		globalDNSConfig = recreateDNS{putErr: errors.New("synthetic DNS failure")}
		if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", nil, globalActiveCred); rec.Code < 500 {
			t.Errorf("HTTP %d, want a server error", rec.Code)
		}
		if recreateBucketExists(obj, bucket) {
			t.Error("new bucket without a DNS record was kept")
		}
		// Another client may already use the new bucket.
		bucket = getRandomBucketName()
		globalDNSConfig = recreateDNS{putErr: errors.New("synthetic DNS failure"), onPut: func(bucket string) {
			recreatePut(t, obj, bucket, "object", ObjectOptions{})
		}}
		if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", nil, globalActiveCred); rec.Code < 500 {
			t.Errorf("HTTP %d, want a server error", rec.Code)
		}
		if _, err := obj.GetObjectInfo(t.Context(), bucket, "object", ObjectOptions{}); err != nil {
			t.Errorf("rollback deleted an object: %v", err)
		}
	})
}

// recreateSiteReplication enables site replication with this site and one
// synthetic peer, and returns the bucket creation requests the peer receives.
func recreateSiteReplication(t *testing.T) (requests func(bucket string) []url.Values) {
	t.Helper()
	var mu sync.Mutex
	var got []url.Values
	peer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-ops") && r.URL.Query().Get("operation") == string(madmin.MakeWithVersioningBktOp) {
			mu.Lock()
			got = append(got, r.URL.Query())
			mu.Unlock()
		}
	}))
	_, secret, err := auth.GenerateCredentials()
	if err != nil {
		t.Fatal(err)
	}
	svc, _, err := globalIAMSys.NewServiceAccount(t.Context(), globalActiveCred.AccessKey, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: secret, allowSiteReplicatorAccount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	c := &globalSiteReplicationSys
	c.Lock()
	state, enabled := c.state, c.enabled
	c.enabled = true
	c.state = srState{
		Name: "local", ServiceAccountAccessKey: svc.AccessKey,
		Peers: map[string]madmin.PeerInfo{
			globalDeploymentID(): {Name: "local", DeploymentID: globalDeploymentID(), Endpoint: "http://127.0.0.1:1"},
			"synthetic-peer":     {Name: "peer", DeploymentID: "synthetic-peer", Endpoint: peer.URL},
		},
	}
	c.Unlock()
	t.Cleanup(func() {
		c.Lock()
		c.state, c.enabled = state, enabled
		c.Unlock()
		peer.Close()
	})
	return func(bucket string) (values []url.Values) {
		mu.Lock()
		defer mu.Unlock()
		for _, v := range got {
			if v.Get("bucket") == bucket {
				values = append(values, v)
			}
		}
		return values
	}
}

func TestMakeBucketRecreateSiteReplication(t *testing.T) {
	recreateTest(t, func(t *testing.T, obj ObjectLayer, router http.Handler) {
		ctx := t.Context()
		created := time.Date(2022, 2, 3, 4, 5, 6, 0, time.UTC)
		existing := recreateMakeBucket(t, obj, MakeBucketOptions{CreatedAt: created})
		requests := recreateSiteReplication(t)
		c := &globalSiteReplicationSys
		state := func(t *testing.T, bucket string) BucketMetadata {
			t.Helper()
			return recreateLoad(t, obj, bucket)
		}

		t.Run("new", func(t *testing.T) {
			for _, lock := range []string{"false", "true"} {
				bucket := getRandomBucketName()
				if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.AmzObjectLockEnabled: {lock}}, globalActiveCred); rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
				}
				meta := state(t, bucket)
				if !meta.versioningConfig.Enabled() || meta.ObjectLocking() != (lock == "true") {
					t.Errorf("lock %s: stored lock %t, versioning %t", lock, meta.ObjectLocking(), meta.versioningConfig.Enabled())
				}
				reqs := requests(bucket)
				if len(reqs) != 1 {
					t.Fatalf("peer received %d requests", len(reqs))
				}
				if got := reqs[0].Get("lockEnabled") == "true"; got != (lock == "true") {
					t.Errorf("lock %s: peer received %v", lock, reqs[0])
				}
				if got := reqs[0].Get("createdAt"); got != meta.Created.UTC().Format(time.RFC3339Nano) {
					t.Errorf("peer received creation time %s, want %s", got, meta.Created)
				}
			}
		})

		// Joining existing buckets relies on this: versioning is switched on.
		t.Run("existing-unversioned", func(t *testing.T) {
			if err := c.MakeBucketHook(ctx, existing, MakeBucketOptions{CreatedAt: created}); err != nil {
				t.Logf("replication rule for the synthetic peer: %v", err)
			}
			if meta := state(t, existing); !meta.versioningConfig.Enabled() || meta.ObjectLocking() || !meta.Created.Equal(created) {
				t.Errorf("lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
			}
		})

		// A client header cannot convert the bucket here or on the peers.
		for _, force := range []string{"false", "true"} {
			t.Run("client-lock-header-force-"+force, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{VersioningEnabled: true, CreatedAt: created})
				header := http.Header{xhttp.AmzObjectLockEnabled: {"true"}, xhttp.MinIOForceCreate: {force}}
				want := http.StatusConflict
				if force == "true" {
					want = http.StatusOK
				}
				if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", header, globalActiveCred); rec.Code != want {
					t.Errorf("HTTP %d, want %d", rec.Code, want)
				}
				if meta := state(t, bucket); meta.ObjectLocking() || !meta.Created.Equal(created) {
					t.Errorf("lock %t, created %v", meta.ObjectLocking(), meta.Created)
				}
				reqs := requests(bucket)
				if len(reqs) == 0 {
					t.Error("peer was not asked to create the bucket")
				}
				for _, req := range reqs {
					if req.Get("lockEnabled") == "true" {
						t.Errorf("peer received %v", req)
					}
				}
			})
		}

		t.Run("force-keeps-settings", func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true, CreatedAt: created})
			recreateConfigure(t, bucket)
			disk := recreateMetaOnDisk(t, obj, bucket)
			if rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {"true"}}, globalActiveCred); rec.Code != http.StatusOK {
				t.Errorf("HTTP %d", rec.Code)
			}
			meta := state(t, bucket)
			want := newBucketMetadata(bucket)
			if _, err := want.UnmarshalMsg(disk[4:]); err != nil {
				t.Fatal(err)
			}
			// The hook adds its own replication rule and target.
			if !bytes.Equal(want.ObjectLockConfigXML, meta.ObjectLockConfigXML) || !bytes.Equal(want.VersioningConfigXML, meta.VersioningConfigXML) ||
				!bytes.Equal(want.PolicyConfigJSON, meta.PolicyConfigJSON) || !bytes.Equal(want.EncryptionConfigXML, meta.EncryptionConfigXML) ||
				!bytes.Equal(want.LifecycleConfigXML, meta.LifecycleConfigXML) || !bytes.Equal(want.QuotaConfigJSON, meta.QuotaConfigJSON) || !meta.Created.Equal(created) {
				t.Error("settings changed")
			}
			// The peer is told about the lock of the source bucket.
			for _, req := range requests(bucket) {
				if req.Get("lockEnabled") != "true" {
					t.Errorf("peer received %v", req)
				}
			}
		})

		t.Run("excluded-prefixes", func(t *testing.T) {
			const excluded = `<VersioningConfiguration><Status>Enabled</Status><ExcludedPrefixes><Prefix>tmp/*</Prefix></ExcludedPrefixes><ExcludeFolders>true</ExcludeFolders></VersioningConfiguration>`
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{CreatedAt: created})
			if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, []byte(excluded)); err != nil {
				t.Fatal(err)
			}
			for _, force := range []string{"false", "true"} {
				recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {force}}, globalActiveCred)
				if got := state(t, bucket); string(got.VersioningConfigXML) != excluded {
					t.Errorf("this site, force %s: versioning is %s", force, got.VersioningConfigXML)
				}
				// This is what a peer runs.
				if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{VersioningEnabled: true, ForceCreate: force == "true", CreatedAt: created}); err != nil {
					t.Fatal(err)
				}
				if got := state(t, bucket); string(got.VersioningConfigXML) != excluded {
					t.Errorf("peer, force %s: versioning is %s", force, got.VersioningConfigXML)
				}
			}
			// Object lock does not work with exclusions.
			if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{LockEnabled: true, CreatedAt: created}); err != nil {
				t.Fatal(err)
			}
			if got := state(t, bucket); !got.ObjectLocking() || !got.versioningConfig.Enabled() || got.versioningConfig.PrefixesExcluded() {
				t.Errorf("locked bucket has versioning %s", got.VersioningConfigXML)
			}
		})

		// Without the stored lock state the peers are not contacted.
		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("state-read-error-force-%t", force), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true, VersioningEnabled: true})
				disk := recreateMetaOnDisk(t, obj, bucket)
				failing := new(atomic.Bool)
				failing.Store(!force) // force create itself must be able to read
				restoreDisks := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
					return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk, on: failing}
				})
				restorePeers := recreateOnMakeVolumes(obj, func() { failing.Store(true) })
				rec := recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {fmt.Sprint(force)}}, globalActiveCred)
				restorePeers()
				restoreDisks()
				want := http.StatusConflict
				if force {
					want = http.StatusServiceUnavailable
				}
				if rec.Code != want {
					t.Errorf("HTTP %d, want %d: %s", rec.Code, want, rec.Body)
				}
				if reqs := requests(bucket); len(reqs) != 0 {
					t.Errorf("peer received %v", reqs)
				}
				if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
					t.Error("metadata changed")
				}
				// A retry reaches the peers.
				recreateRequest(t, router, http.MethodPut, getMakeBucketURL("", bucket), "", http.Header{xhttp.MinIOForceCreate: {fmt.Sprint(force)}}, globalActiveCred)
				if reqs := requests(bucket); len(reqs) != 1 || reqs[0].Get("lockEnabled") != "true" {
					t.Errorf("after a retry the peer received %v", reqs)
				}
			})
		}

		// The initial sync has read the lock state from disk already.
		t.Run("initial-sync-stale-memory", func(t *testing.T) {
			// The sync stops at the first bucket, as the synthetic peer does
			// not support replication rules.
			buckets, err := obj.ListBuckets(ctx, BucketOptions{})
			if err != nil {
				t.Fatal(err)
			}
			for _, b := range buckets {
				if err = obj.DeleteBucket(ctx, b.Name, DeleteBucketOptions{Force: true}); err != nil {
					t.Fatal(err)
				}
			}
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
			if err := c.syncToAllPeers(ctx, madmin.SRAddOptions{}); err != nil {
				t.Logf("replication rule for the synthetic peer: %v", err)
			}
			if reqs := requests(bucket); len(reqs) != 1 || reqs[0].Get("lockEnabled") != "true" {
				t.Errorf("peer received %v", reqs)
			}
		})

		t.Run("peer-handler", func(t *testing.T) {
			for _, force := range []bool{false, true} {
				bucket := getRandomBucketName()
				opts := MakeBucketOptions{LockEnabled: true, ForceCreate: force, CreatedAt: created}
				if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, opts); err != nil {
					t.Fatal(err)
				}
				if meta := state(t, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() || !meta.Created.Equal(created) {
					t.Errorf("new: lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
				}
				recreateConfigure(t, bucket)
				want := recreateLoad(t, obj, bucket)
				for _, lock := range []bool{false, true} {
					if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{ForceCreate: force, LockEnabled: lock, CreatedAt: created}); err != nil {
						t.Fatal(err)
					}
					if !bytes.Equal(recreateMarshal(t, want), recreateMarshal(t, state(t, bucket))) {
						t.Errorf("force %t, lock %t: settings changed", force, lock)
					}
				}

				// The source site has a locked bucket: a peer without the lock
				// converges.
				bucket = recreateMakeBucket(t, obj, MakeBucketOptions{CreatedAt: created})
				if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{LockEnabled: true, ForceCreate: force, CreatedAt: UTCNow()}); err != nil {
					t.Fatal(err)
				}
				if meta := state(t, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() {
					t.Errorf("converged: lock %t, versioning %t", meta.ObjectLocking(), meta.versioningConfig.Enabled())
				}
			}
		})

		for _, force := range []bool{false, true} {
			t.Run(fmt.Sprintf("peer-stale-memory-force-%t", force), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true, CreatedAt: created})
				want := recreateStaleMemory(t, obj, bucket)
				if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{ForceCreate: force, LockEnabled: true, CreatedAt: created}); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(recreateMarshal(t, want), recreateMarshal(t, state(t, bucket))) {
					t.Error("outdated settings were written back")
				}
			})
			t.Run(fmt.Sprintf("peer-without-metadata-force-%t", force), func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
				if err := deleteConfig(ctx, obj, recreateMetaPath(bucket)); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(bucket)
				if err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{ForceCreate: force, LockEnabled: true, CreatedAt: created}); err != nil {
					t.Fatal(err)
				}
				if meta := state(t, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() || !meta.Created.Equal(created) {
					t.Errorf("lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
				}
			})
		}

		// The settings must be readable before and after the volumes are made.
		for _, tc := range []struct {
			name         string
			force, later bool
		}{
			{"existing", false, false},
			{"force", true, false},
			{"force-after-volumes", true, true},
		} {
			t.Run("peer-read-error-"+tc.name, func(t *testing.T) {
				bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true, CreatedAt: created})
				recreateStaleMemory(t, obj, bucket)
				disk := recreateMetaOnDisk(t, obj, bucket)
				failing := new(atomic.Bool)
				failing.Store(!tc.later)
				restoreDisks := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
					return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk, on: failing}
				})
				restorePeers := recreateOnMakeVolumes(obj, func() { failing.Store(true) })
				err := c.PeerBucketMakeWithVersioningHandler(ctx, bucket, MakeBucketOptions{ForceCreate: tc.force, CreatedAt: created})
				restorePeers()
				restoreDisks()
				if err == nil {
					t.Error("read failure was ignored")
				}
				if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
					t.Error("metadata was overwritten")
				}
			})
		}
	})
}

func TestImportBucketMetadataRecreate(t *testing.T) {
	bed, err := prepareAdminErasureTestBed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	setObjectLayer(bed.objLayer)
	obj := bed.objLayer
	const tagging = `<Tagging><TagSet><Tag><Key>imported</Key><Value>yes</Value></Tag></TagSet></Tagging>`
	importFiles := func(t *testing.T, bucket string, files ...string) madmin.BucketStatus {
		t.Helper()
		var buf bytes.Buffer
		zw := zip.NewWriter(&buf)
		for i := 0; i < len(files); i += 2 {
			w, err := zw.Create(bucket + "/" + files[i])
			if err != nil {
				t.Fatal(err)
			}
			if _, err = w.Write([]byte(files[i+1])); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		req, err := buildAdminRequest(url.Values{}, http.MethodPut, "/import-bucket-metadata", int64(buf.Len()), bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		bed.router.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
		}
		var report madmin.BucketMetaImportErrs
		if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
			t.Fatal(err)
		}
		return report.Buckets[bucket]
	}
	load := func(t *testing.T, bucket string) BucketMetadata {
		t.Helper()
		meta, err := loadBucketMetadata(t.Context(), obj, bucket)
		if err != nil {
			t.Fatal(err)
		}
		if meta.taggingConfig == nil || meta.taggingConfig.ToMap()["imported"] != "yes" {
			t.Error("tags were not imported")
		}
		return meta
	}

	t.Run("new", func(t *testing.T) {
		bucket := getRandomBucketName()
		importFiles(t, bucket, objectLockConfig, recreateLockXML, bucketVersioningConfig, recreateVersioningXML, bucketTaggingConfig, tagging)
		meta := load(t, bucket)
		if !recreateBucketExists(obj, bucket) || !meta.ObjectLocking() || !meta.versioningConfig.Enabled() || meta.Created.IsZero() {
			t.Errorf("lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
		}
	})
	t.Run("existing", func(t *testing.T) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
		before, _ := globalBucketMetadataSys.Get(bucket)
		importFiles(t, bucket, bucketTaggingConfig, tagging)
		if meta := load(t, bucket); !meta.ObjectLocking() || !meta.Created.Equal(before.Created) {
			t.Errorf("lock %t, created %v", meta.ObjectLocking(), meta.Created)
		}
	})
	t.Run("without-metadata", func(t *testing.T) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
		recreatePut(t, obj, bucket, "object", ObjectOptions{})
		if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Remove(bucket)
		importFiles(t, bucket, bucketVersioningConfig, recreateVersioningXML, bucketTaggingConfig, tagging)
		if meta := load(t, bucket); meta.ObjectLocking() || !meta.versioningConfig.Enabled() || meta.Created.IsZero() {
			t.Errorf("lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
		}
	})
	t.Run("without-metadata-default-retention", func(t *testing.T) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
		if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Remove(bucket)
		importFiles(t, bucket, objectLockConfig, recreateLockXML, bucketTaggingConfig, tagging)
		meta := load(t, bucket)
		if !meta.ObjectLocking() || meta.objectLockConfig.Rule == nil || !meta.versioningConfig.Enabled() || !globalBucketVersioningSys.Enabled(bucket) {
			t.Errorf("lock %t, versioning %t", meta.ObjectLocking(), meta.versioningConfig.Enabled())
		}
	})
	// Object lock needs versioning, whatever the bucket had before.
	const suspended = `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`
	for _, tc := range []struct {
		name       string
		legacy     bool
		versioning []string
	}{
		{"legacy-tags", true, nil},
		{"unversioned", false, nil},
		{"unversioned-suspended-in-archive", false, []string{bucketVersioningConfig, suspended}},
		{"legacy-tags-enabled-in-archive", true, []string{bucketVersioningConfig, recreateVersioningXML}},
	} {
		t.Run("default-retention-"+tc.name, func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{})
			if tc.legacy {
				if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(bucket)
				if err := saveConfig(t.Context(), obj, path.Join(bucketMetaPrefix, bucket, bucketTaggingConfig), []byte(tagging)); err != nil {
					t.Fatal(err)
				}
				importFiles(t, bucket, append([]string{objectLockConfig, recreateLockXML}, tc.versioning...)...)
			} else {
				importFiles(t, bucket, append([]string{bucketTaggingConfig, tagging, objectLockConfig, recreateLockXML}, tc.versioning...)...)
			}
			if meta := load(t, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() {
				t.Errorf("lock %t, versioning %t", meta.ObjectLocking(), meta.versioningConfig.Enabled())
			}
			router := initTestAPIEndPoints(obj, nil)
			versions := map[string]bool{}
			for range 2 {
				rec := recreateRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "object"), "data", nil, globalActiveCred)
				if rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
				}
				// The handler does not use the canonical header key.
				versions[strings.Join(rec.Header()[xhttp.AmzVersionID], "")] = true
			}
			if len(versions) != 2 || versions[""] {
				t.Errorf("versions created: %v", versions)
			}
		})
	}
	// The import continues with force create after a failed metadata read.
	t.Run("transient-read-error", func(t *testing.T) {
		bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
		before, _ := globalBucketMetadataSys.Get(bucket)
		globalBucketMetadataSys.Remove(bucket)
		restore := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
			left := new(atomic.Int32)
			left.Store(1)
			return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk, left: left}
		})
		importFiles(t, bucket, bucketTaggingConfig, tagging)
		restore()
		if meta := load(t, bucket); !meta.ObjectLocking() || !meta.versioningConfig.Enabled() || !meta.Created.Equal(before.Created) {
			t.Errorf("lock %t, versioning %t, created %v", meta.ObjectLocking(), meta.versioningConfig.Enabled(), meta.Created)
		}
	})
	failReads := func(d StorageAPI, bucket string, n int, on *atomic.Bool) StorageAPI {
		left := new(atomic.Int32)
		left.Store(int32(n))
		return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk, left: left, on: on}
	}
	for _, first := range []struct{ file, data string }{
		{objectLockConfig, recreateLockXML},
		{bucketVersioningConfig, recreateVersioningXML},
		{bucketTaggingConfig, tagging},
	} {
		// The import first reads the settings once for every file.
		files := []string{bucketTaggingConfig, tagging}
		if first.file != bucketTaggingConfig {
			files = append(files, first.file, first.data)
		}
		reads := len(files) / 2
		t.Run("stale-memory-"+first.file, func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			want := recreateStaleMemory(t, obj, bucket)
			restore := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI { return failReads(d, bucket, reads, nil) })
			importFiles(t, bucket, files...)
			restore()
			meta := load(t, bucket)
			if !bytes.Equal(meta.PolicyConfigJSON, want.PolicyConfigJSON) {
				t.Errorf("policy is %s", meta.PolicyConfigJSON)
			}
			// Unless the archive has a lock configuration of its own.
			if first.file != objectLockConfig && !bytes.Equal(meta.ObjectLockConfigXML, want.ObjectLockConfigXML) {
				t.Errorf("lock is %s", meta.ObjectLockConfigXML)
			}
		})
		// The read after force create fails once, that is enough to leave the
		// bucket alone for the rest of the import.
		t.Run("read-error-after-create-"+first.file, func(t *testing.T) {
			bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
			recreateStaleMemory(t, obj, bucket)
			disk := recreateMetaOnDisk(t, obj, bucket)
			made := new(atomic.Bool)
			restoreDisks := recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI {
				return failReads(failReads(d, bucket, reads, nil), bucket, 1, made)
			})
			restorePeers := recreateOnMakeVolumes(obj, func() { made.Store(true) })
			status := importFiles(t, bucket, files...)
			restorePeers()
			restoreDisks()
			if !made.Load() {
				t.Fatal("the bucket was not created again")
			}
			if status.Err == "" {
				t.Errorf("bucket is not reported as failed: %+v", status)
			}
			if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
				t.Error("metadata was overwritten")
			}
		})
	}
}

// A pool added later has no volumes until force create or healing adds them.
func TestMakeBucketRecreateNewPool(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resetTestGlobals()
	defer resetTestGlobals()
	dirs, err := getRandomDisks(8)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(dirs)
	pools := append(mustGetPoolEndpoints(0, dirs[:4]...), mustGetPoolEndpoints(1, dirs[4:]...)...)
	obj, _, err := initObjectLayer(ctx, pools)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	setObjectLayer(obj)
	bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
	disk := recreateMetaOnDisk(t, obj, bucket)
	for _, dir := range dirs[4:] {
		if err := os.RemoveAll(path.Join(dir, bucket)); err != nil {
			t.Fatal(err)
		}
	}
	// One slow drive does not matter, neither here nor for a new bucket.
	restore := recreateWrapDisks(t, obj, 1, func(d StorageAPI) StorageAPI { return recreateSlowDisk{d} })
	defer restore()
	if err := obj.MakeBucket(ctx, bucket, MakeBucketOptions{ForceCreate: true}); err != nil {
		t.Fatal(err)
	}
	for _, force := range []bool{false, true} {
		meta := recreateLoad(t, obj, recreateMakeBucket(t, obj, MakeBucketOptions{ForceCreate: force, LockEnabled: true}))
		if !meta.ObjectLocking() {
			t.Errorf("force %t: lock is missing", force)
		}
	}
	for _, dir := range dirs {
		if _, err := os.Stat(path.Join(dir, bucket)); err != nil {
			t.Error(err)
		}
	}
	if !bytes.Equal(disk, recreateMetaOnDisk(t, obj, bucket)) {
		t.Error("metadata changed")
	}
}

// recreateFullDisk reports to be almost full.
type recreateFullDisk struct{ StorageAPI }

func (d recreateFullDisk) DiskInfo(ctx context.Context, opts DiskInfoOptions) (DiskInfo, error) {
	info, err := d.StorageAPI.DiskInfo(ctx, opts)
	info.Total, info.Used, info.Free = 1000, 990, 10
	return info, err
}

// Pools can disagree: the latest metadata is empty in one that takes no new
// data, and another one has older settings. This cannot be resolved by trying.
func TestMakeBucketRecreateDisagreeingPools(t *testing.T) {
	resetTestGlobals()
	defer resetTestGlobals()
	dirs, err := getRandomDisks(8)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(dirs)
	pools := append(mustGetPoolEndpoints(0, dirs[:4]...), mustGetPoolEndpoints(1, dirs[4:]...)...)
	obj, _, err := initObjectLayer(t.Context(), pools)
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	setObjectLayer(obj)
	bucket := recreateMakeBucket(t, obj, MakeBucketOptions{LockEnabled: true})
	older := recreateMetaOnDisk(t, obj, bucket)
	if err := deleteConfig(t.Context(), obj, recreateMetaPath(bucket)); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Remove(bucket)
	pool := obj.(*erasureServerPools).serverPools
	if err := saveConfig(t.Context(), pool[1], recreateMetaPath(bucket), older); err != nil {
		t.Fatal(err)
	}
	if err := saveConfig(t.Context(), pool[0], recreateMetaPath(bucket), nil); err != nil {
		t.Fatal(err)
	}
	if _, err := readConfig(t.Context(), obj, recreateMetaPath(bucket)); !errors.Is(err, errConfigNotFound) {
		t.Fatalf("this test needs an empty file to be the latest, got %v", err)
	}
	defer recreateWrapDisks(t, obj, 0, func(d StorageAPI) StorageAPI { return recreateFullDisk{d} })()

	made := new(atomic.Int32)
	defer recreateOnMakeVolumes(obj, func() { made.Add(1) })()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	err = obj.MakeBucket(ctx, bucket, MakeBucketOptions{ForceCreate: true})
	if ctx.Err() != nil || made.Load() > 2 {
		t.Errorf("volumes were made %d times: %v", made.Load(), ctx.Err())
	}
	if apiErr := toAPIError(t.Context(), err); err == nil || apiErr.HTTPStatusCode != http.StatusServiceUnavailable {
		t.Errorf("got %v (HTTP %d), want an error to retry", err, apiErr.HTTPStatusCode)
	}
	if got, err := readConfig(t.Context(), pool[1], recreateMetaPath(bucket)); err != nil || !bytes.Equal(got, older) {
		t.Errorf("older settings were overwritten (%v)", err)
	}
	if got, err := readConfig(t.Context(), pool[0], recreateMetaPath(bucket)); !errors.Is(err, errConfigNotFound) {
		t.Errorf("empty metadata was replaced by %q (%v)", got, err)
	}
	if !recreateBucketExists(obj, bucket) {
		t.Error("bucket was deleted")
	}
	// The bucket name lock is free again.
	lk := obj.NewNSLock(minioMetaTmpBucket, bucket+".lck")
	lkctx, err := lk.GetLock(t.Context(), newDynamicTimeout(5*time.Second, time.Second))
	if err != nil {
		t.Fatal(err)
	}
	lk.Unlock(lkctx)
}
