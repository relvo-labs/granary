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
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/dns"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// peerDeleteBed is a site with site replication enabled. "real-peer" is
// reached over HTTP and ends up in the peer handlers of the same object layer,
// so that a bucket can be deleted the way another site does it.
type peerDeleteBed struct {
	obj    ObjectLayer
	router http.Handler
	cred   auth.Credentials
}

func newPeerDeleteBed(t *testing.T) *peerDeleteBed {
	t.Helper()
	bed, err := prepareAdminErasureTestBed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(bed.TearDown)
	_, secret, err := auth.GenerateCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cred, _, err := globalIAMSys.NewServiceAccount(t.Context(), globalActiveCred.AccessKey, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: secret, allowSiteReplicatorAccount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Without a health check the site is taken for offline after a while.
	registerHealthCheckRouter(bed.router)
	server := httptest.NewServer(bed.router)
	c := &globalSiteReplicationSys
	c.Lock()
	state, enabled := c.state, c.enabled
	c.enabled = true
	c.state = srState{Name: "local", ServiceAccountAccessKey: cred.AccessKey, Peers: map[string]madmin.PeerInfo{
		globalDeploymentID(): {Name: "local", DeploymentID: globalDeploymentID(), Endpoint: "http://127.0.0.1:1"},
		"real-peer":          {Name: "real-peer", DeploymentID: "real-peer", Endpoint: server.URL},
	}}
	c.Unlock()
	globalSiteReplicatorCred.RLock()
	oldSecret := globalSiteReplicatorCred.secretKey
	globalSiteReplicatorCred.RUnlock()
	t.Cleanup(func() {
		c.Lock()
		c.state, c.enabled = state, enabled
		c.Unlock()
		globalSiteReplicatorCred.Set(oldSecret)
		server.Close()
	})
	return &peerDeleteBed{obj: bed.objLayer, router: bed.router, cred: cred}
}

// delete sends the request of another site.
func (b *peerDeleteBed) delete(t *testing.T, bucket string, op madmin.BktOp) error {
	t.Helper()
	c := &globalSiteReplicationSys
	c.RLock()
	defer c.RUnlock()
	client, err := c.getAdminClient(t.Context(), "real-peer")
	if err != nil {
		t.Fatal(err)
	}
	return client.SRPeerBucketOps(t.Context(), bucket, op, nil)
}

func (b *peerDeleteBed) markedDeleted(bucket string) bool {
	_, err := os.Stat(filepath.Join(recreateDrives(b.obj)[0], minioMetaBucket, bucketMetaPrefix, deletedBucketsPrefix, bucket))
	return err == nil
}

type peerDeleteVersion struct {
	Name, VersionID, ETag string
	ModTime               time.Time
	DeleteMarker          bool
	UserDefined           map[string]string
}

type peerDeleteState struct {
	Settings, SettingsInMemory []byte
	Versions                   []peerDeleteVersion
	Marked                     bool
}

func (b *peerDeleteBed) versions(t *testing.T, bucket string) (versions []peerDeleteVersion) {
	t.Helper()
	res, err := b.obj.ListObjectVersions(t.Context(), bucket, "", "", "", "", 100)
	if err != nil {
		t.Fatalf("listing %s: %v", bucket, err)
	}
	for _, o := range res.Objects {
		versions = append(versions, peerDeleteVersion{o.Name, o.VersionID, o.ETag, o.ModTime, o.DeleteMarker, o.UserDefined})
		if o.DeleteMarker {
			continue
		}
		r, err := b.obj.GetObjectNInfo(t.Context(), bucket, o.Name, nil, nil, ObjectOptions{VersionID: o.VersionID})
		if err != nil {
			t.Errorf("reading %s/%s: %v", bucket, o.Name, err)
			continue
		}
		data, err := io.ReadAll(r)
		r.Close()
		if err != nil || string(data) != "keep me" {
			t.Errorf("content of %s/%s: %q, %v", bucket, o.Name, data, err)
		}
	}
	return versions
}

func (b *peerDeleteBed) state(t *testing.T, bucket string) peerDeleteState {
	t.Helper()
	return peerDeleteState{
		Settings: recreateMetaOnDisk(t, b.obj, bucket), SettingsInMemory: recreateMetaInMemory(t, bucket),
		Versions: b.versions(t, bucket), Marked: b.markedDeleted(bucket),
	}
}

func (b *peerDeleteBed) unchanged(t *testing.T, bucket string, before peerDeleteState) {
	t.Helper()
	if !recreateBucketExists(b.obj, bucket) {
		t.Fatal("bucket was deleted")
	}
	if after := b.state(t, bucket); !reflect.DeepEqual(before, after) {
		t.Errorf("bucket changed\nbefore %+v\nafter  %+v", before, after)
	}
}

func (b *peerDeleteBed) deleted(t *testing.T, bucket string) {
	t.Helper()
	if recreateBucketExists(b.obj, bucket) {
		t.Error("bucket still exists")
	}
	if _, err := readConfig(t.Context(), b.obj, recreateMetaPath(bucket)); !errors.Is(err, errConfigNotFound) {
		t.Errorf("settings were kept: %v", err)
	}
	if _, err := globalBucketMetadataSys.Get(bucket); !errors.Is(err, errConfigNotFound) {
		t.Errorf("settings are still in memory: %v", err)
	}
}

// empty removes everything, the way an administrator does once it is allowed.
func (b *peerDeleteBed) empty(t *testing.T, bucket string) {
	t.Helper()
	for _, v := range b.versions(t, bucket) {
		if _, err := b.obj.DeleteObject(t.Context(), bucket, v.Name, ObjectOptions{VersionID: v.VersionID, Versioned: true}); err != nil {
			t.Fatal(err)
		}
	}
}

func isPeerNotEmpty(err error) bool {
	var resp madmin.ErrorResponse
	return errors.As(err, &BucketNotEmpty{}) || errors.As(err, &resp) && resp.Code == "BucketNotEmpty"
}

// peerDeleteContents fill a bucket. All of them must survive in a bucket with
// Object Lock.
func peerDeleteContents() map[string]func(t *testing.T, obj ObjectLayer, bucket string) {
	put := func(meta map[string]string) func(t *testing.T, obj ObjectLayer, bucket string) {
		return func(t *testing.T, obj ObjectLayer, bucket string) {
			t.Helper()
			recreatePut(t, obj, bucket, "dir/object", ObjectOptions{Versioned: true, UserDefined: meta})
		}
	}
	mode, until, hold := strings.ToLower(xhttp.AmzObjectLockMode), strings.ToLower(xhttp.AmzObjectLockRetainUntilDate), strings.ToLower(xhttp.AmzObjectLockLegalHold)
	marker := func(t *testing.T, obj ObjectLayer, bucket string) {
		t.Helper()
		oi, err := obj.DeleteObject(t.Context(), bucket, "dir/object", ObjectOptions{Versioned: true})
		if err != nil || !oi.DeleteMarker {
			t.Fatalf("creating a delete marker: %+v, %v", oi, err)
		}
	}
	unprotected := put(nil)
	compliance := put(map[string]string{mode: "COMPLIANCE", until: "2099-01-01T00:00:00.000Z"})
	return map[string]func(t *testing.T, obj ObjectLayer, bucket string){
		"compliance":  compliance,
		"governance":  put(map[string]string{mode: "GOVERNANCE", until: "2099-01-01T00:00:00.000Z"}),
		"legal-hold":  put(map[string]string{hold: "ON"}),
		"expired":     put(map[string]string{mode: "COMPLIANCE", until: "2020-01-01T00:00:00.000Z"}),
		"unprotected": unprotected,
		"marker-only": func(t *testing.T, obj ObjectLayer, bucket string) {
			t.Helper()
			unprotected(t, obj, bucket)
			oi, err := obj.GetObjectInfo(t.Context(), bucket, "dir/object", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			marker(t, obj, bucket)
			if _, err = obj.DeleteObject(t.Context(), bucket, "dir/object", ObjectOptions{VersionID: oi.VersionID, Versioned: true}); err != nil {
				t.Fatal(err)
			}
			if _, err = obj.GetObjectInfo(t.Context(), bucket, "dir/object", ObjectOptions{VersionID: oi.VersionID}); err == nil {
				t.Fatal("version was not deleted")
			}
		},
		"protected-below-marker": func(t *testing.T, obj ObjectLayer, bucket string) {
			t.Helper()
			compliance(t, obj, bucket)
			marker(t, obj, bucket)
		},
	}
}

var peerDeleteOps = []madmin.BktOp{madmin.ForceDeleteBucketBktOp, madmin.DeleteBucketBktOp}

func TestPeerDeleteBucketObjectLock(t *testing.T) {
	b := newPeerDeleteBed(t)
	for name, fill := range peerDeleteContents() {
		for _, op := range peerDeleteOps {
			t.Run(fmt.Sprintf("%s/%s", name, op), func(t *testing.T) {
				bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
				if name == "compliance" {
					recreateConfigure(t, bucket) // includes a default retention
				} else if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, bucketTaggingConfig, []byte(`<Tagging><TagSet><Tag><Key>team</Key><Value>audit</Value></Tag></TagSet></Tagging>`)); err != nil {
					t.Fatal(err)
				}
				fill(t, b.obj, bucket)
				before := b.state(t, bucket)
				for range 3 {
					if err := b.delete(t, bucket, op); !isPeerNotEmpty(err) {
						t.Errorf("result %v, want BucketNotEmpty", err)
					}
					b.unchanged(t, bucket, before)
				}
				b.empty(t, bucket)
				if err := b.delete(t, bucket, op); err != nil {
					t.Errorf("deleting the bucket after it was emptied: %v", err)
				}
				b.deleted(t, bucket)
				if !b.markedDeleted(bucket) {
					t.Error("the deletion is not recorded for the other sites")
				}
			})
			// Without Object Lock a forced deletion works as before.
			t.Run(fmt.Sprintf("%s/%s/without-object-lock", name, op), func(t *testing.T) {
				bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{VersioningEnabled: true})
				fill(t, b.obj, bucket)
				before := b.state(t, bucket)
				err := b.delete(t, bucket, op)
				if op == madmin.DeleteBucketBktOp {
					if !isPeerNotEmpty(err) {
						t.Errorf("result %v, want BucketNotEmpty", err)
					}
					b.unchanged(t, bucket, before)
					return
				}
				if err != nil {
					t.Error(err)
				}
				b.deleted(t, bucket)
				if !b.markedDeleted(bucket) {
					t.Error("the deletion is not recorded for the other sites")
				}
			})
		}
	}
	for _, lock := range []bool{false, true} {
		for _, op := range peerDeleteOps {
			t.Run(fmt.Sprintf("empty/%s/lock-%t", op, lock), func(t *testing.T) {
				bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: lock})
				if err := b.delete(t, bucket, op); err != nil {
					t.Error(err)
				}
				b.deleted(t, bucket)
				if !b.markedDeleted(bucket) {
					t.Error("the deletion is not recorded for the other sites")
				}
			})
		}
	}
	// A site that does not have the bucket still records a forced deletion.
	t.Run("missing", func(t *testing.T) {
		bucket := getRandomBucketName()
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); err != nil {
			t.Error(err)
		}
		if !b.markedDeleted(bucket) {
			t.Error("the deletion is not recorded for the other sites")
		}
	})
}

// No spelling of the request deletes a bucket with protected data.
func TestPeerDeleteBucketObjectLockRequest(t *testing.T) {
	b := newPeerDeleteBed(t)
	bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
	peerDeleteContents()["compliance"](t, b.obj, bucket)
	before := b.state(t, bucket)
	force := string(madmin.ForceDeleteBucketBktOp)
	escaped := fmt.Sprintf("%%%02x%s", bucket[0], bucket[1:])
	for _, query := range []string{
		"bucket=" + bucket + "&operation=" + force,
		"operation=" + force + "&bucket=" + bucket,
		"bucket=" + bucket + "&operation=" + strings.ToUpper(force),
		"bucket=" + strings.ToUpper(bucket) + "&operation=" + force,
		"bucket=" + escaped + "&operation=%66orce%2ddelete%2dbucket",
		"bucket=" + bucket + "&operation=" + force + "&operation=" + force,
		"bucket=" + bucket + "&operation=" + string(madmin.DeleteBucketBktOp) + "&operation=" + force,
		"bucket=" + bucket + "&operation=" + force + "&operation=" + string(madmin.DeleteBucketBktOp),
		"bucket=" + bucket + "&bucket=other-bucket&operation=" + force,
		"bucket=other-bucket&bucket=" + bucket + "&operation=" + force,
		"bucket=" + bucket + "&operation=" + force + "&force=true&lockEnabled=false",
		"bucket=" + bucket + "%2f&operation=" + force,
		"bucket=.%2f" + bucket + "&operation=" + force,
	} {
		rec := recreateRequest(t, b.router, http.MethodPut, adminPathPrefix+adminAPIVersionPrefix+"/site-replication/peer/bucket-ops?"+query, "", http.Header{xhttp.MinIOForceDelete: {"true"}}, b.cred)
		// Deleting a bucket that does not exist succeeds, as before.
		other := strings.HasPrefix(query, "bucket=other-bucket") || strings.HasPrefix(query, "bucket="+strings.ToUpper(bucket))
		if rec.Code == http.StatusOK && !other {
			t.Errorf("%s: HTTP %d", query, rec.Code)
		}
		b.unchanged(t, bucket, before)
	}
}

// Without knowing whether Object Lock is enabled nothing is forced.
func TestPeerDeleteBucketObjectLockUnknown(t *testing.T) {
	b := newPeerDeleteBed(t)
	fill := peerDeleteContents()["compliance"]
	for _, lock := range []bool{false, true} {
		t.Run(fmt.Sprintf("read-error/lock-%t", lock), func(t *testing.T) {
			bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: lock, VersioningEnabled: true})
			fill(t, b.obj, bucket)
			before := b.state(t, bucket)
			failing := new(atomic.Bool)
			failing.Store(true)
			restore := recreateWrapDisks(t, b.obj, 0, func(d StorageAPI) StorageAPI {
				return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk, on: failing}
			})
			defer restore()
			if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); !isPeerNotEmpty(err) {
				t.Errorf("result %v, want BucketNotEmpty", err)
			}
			failing.Store(false)
			b.unchanged(t, bucket, before)
			// The next attempt can read the settings again.
			err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp)
			if lock {
				if !isPeerNotEmpty(err) {
					t.Errorf("result %v, want BucketNotEmpty", err)
				}
				b.unchanged(t, bucket, before)
				return
			}
			if err != nil {
				t.Error(err)
			}
			b.deleted(t, bucket)
		})
	}
	t.Run("read-error/empty", func(t *testing.T) {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
		defer recreateWrapDisks(t, b.obj, 0, func(d StorageAPI) StorageAPI {
			return recreateFailDisk{StorageAPI: d, object: recreateMetaPath(bucket), err: errFaultyDisk}
		})()
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); err != nil {
			t.Error(err)
		}
		if recreateBucketExists(b.obj, bucket) {
			t.Error("empty bucket was kept")
		}
	})
	t.Run("damaged", func(t *testing.T) {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
		fill(t, b.obj, bucket)
		if err := saveConfig(t.Context(), b.obj, recreateMetaPath(bucket), []byte("synthetic garbage")); err != nil {
			t.Fatal(err)
		}
		before := b.state(t, bucket)
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); !isPeerNotEmpty(err) {
			t.Errorf("result %v, want BucketNotEmpty", err)
		}
		b.unchanged(t, bucket, before)
	})
	// This node missed that Object Lock was enabled.
	t.Run("outdated-memory", func(t *testing.T) {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
		fill(t, b.obj, bucket)
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		before := b.state(t, bucket)
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); !isPeerNotEmpty(err) {
			t.Errorf("result %v, want BucketNotEmpty", err)
		}
		b.unchanged(t, bucket, before)
	})
	// Settings of a very old release.
	t.Run("legacy", func(t *testing.T) {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{})
		fill(t, b.obj, bucket)
		b.obj.(*erasureServerPools).deleteAll(t.Context(), minioMetaBucket, recreateMetaPath(bucket))
		if err := saveConfig(t.Context(), b.obj, pathJoin(bucketMetaPrefix, bucket, legacyBucketObjectLockEnabledConfigFile), []byte(legacyBucketObjectLockEnabledConfig)); err != nil {
			t.Fatal(err)
		}
		versions := b.versions(t, bucket)
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); !isPeerNotEmpty(err) {
			t.Errorf("result %v, want BucketNotEmpty", err)
		}
		if !recreateBucketExists(b.obj, bucket) {
			t.Fatal("bucket was deleted")
		}
		if after := b.versions(t, bucket); !reflect.DeepEqual(versions, after) {
			t.Errorf("versions changed from %+v to %+v", versions, after)
		}
	})
}

type peerDeleteDNS struct {
	dns.Store
	mu       sync.Mutex
	calls    []string
	err      error
	onDelete func()
}

func (d *peerDeleteDNS) Delete(bucket string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "delete "+bucket)
	if d.onDelete != nil {
		d.onDelete()
	}
	return d.err
}

func (d *peerDeleteDNS) Put(bucket string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.calls = append(d.calls, "put "+bucket)
	return nil
}

func TestPeerDeleteBucketObjectLockDNS(t *testing.T) {
	b := newPeerDeleteBed(t)
	previous := globalDNSConfig
	defer func() { globalDNSConfig = previous }()
	fill := peerDeleteContents()["compliance"]
	for _, op := range peerDeleteOps {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: true})
		t.Run(string(op)+"/refused", func(t *testing.T) {
			fill(t, b.obj, bucket)
			before := b.state(t, bucket)
			store := &peerDeleteDNS{}
			globalDNSConfig = store
			if err := b.delete(t, bucket, op); !isPeerNotEmpty(err) {
				t.Errorf("result %v, want BucketNotEmpty", err)
			}
			b.unchanged(t, bucket, before)
			if len(store.calls) != 0 {
				t.Errorf("DNS was changed: %v", store.calls)
			}
		})
		t.Run(string(op)+"/dns-error", func(t *testing.T) {
			b.empty(t, bucket)
			before := b.state(t, bucket)
			globalDNSConfig = &peerDeleteDNS{err: errors.New("synthetic DNS failure")}
			if err := b.delete(t, bucket, op); err == nil || !strings.Contains(err.Error(), "synthetic DNS failure") {
				t.Errorf("result %v, want the DNS error", err)
			}
			b.unchanged(t, bucket, before)
		})
		// An object is written while the bucket is being deleted.
		t.Run(string(op)+"/restored", func(t *testing.T) {
			store := &peerDeleteDNS{onDelete: func() {
				if _, err := b.obj.PutObject(t.Context(), bucket, "late", mustGetPutObjReader(t, strings.NewReader("keep me"), 7, "", ""), ObjectOptions{Versioned: true}); err != nil {
					t.Error(err)
				}
			}}
			globalDNSConfig = store
			if err := b.delete(t, bucket, op); !isPeerNotEmpty(err) {
				t.Errorf("result %v, want BucketNotEmpty", err)
			}
			if !recreateBucketExists(b.obj, bucket) || len(b.versions(t, bucket)) != 1 {
				t.Error("object was deleted")
			}
			if want := []string{"delete " + bucket, "put " + bucket}; !slices.Equal(store.calls, want) {
				t.Errorf("DNS calls %v, want %v", store.calls, want)
			}
		})
		t.Run(string(op)+"/deleted", func(t *testing.T) {
			b.empty(t, bucket)
			store := &peerDeleteDNS{}
			globalDNSConfig = store
			if err := b.delete(t, bucket, op); err != nil {
				t.Error(err)
			}
			b.deleted(t, bucket)
			if want := []string{"delete " + bucket}; !slices.Equal(store.calls, want) {
				t.Errorf("DNS calls %v, want %v", store.calls, want)
			}
		})
	}
	t.Run("without-object-lock", func(t *testing.T) {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{VersioningEnabled: true})
		fill(t, b.obj, bucket)
		store := &peerDeleteDNS{}
		globalDNSConfig = store
		if err := b.delete(t, bucket, madmin.ForceDeleteBucketBktOp); err != nil {
			t.Error(err)
		}
		b.deleted(t, bucket)
		if want := []string{"delete " + bucket}; !slices.Equal(store.calls, want) {
			t.Errorf("DNS calls %v, want %v", store.calls, want)
		}
	})
}

// peerDeleteFakeSite is another site that has some buckets, and refuses to
// delete those with protected data.
type peerDeleteFakeSite struct {
	mu        sync.Mutex
	buckets   map[string]bool // whether the bucket has protected data
	deletions map[string]int
}

func (s *peerDeleteFakeSite) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case strings.HasSuffix(r.URL.Path, "/site-replication/metainfo"):
		info := madmin.SRInfo{Enabled: true, DeploymentID: r.Header.Get("X-Test-Site"), Buckets: map[string]madmin.SRBucketInfo{}}
		bucket := r.URL.Query().Get("entityvalue")
		if protected, ok := s.buckets[bucket]; ok {
			bi := madmin.SRBucketInfo{Bucket: bucket, CreatedAt: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)}
			if protected {
				lock := "PE9iamVjdExvY2tDb25maWd1cmF0aW9uLz4="
				bi.ObjectLockConfig = &lock
			}
			info.Buckets[bucket] = bi
		}
		json.NewEncoder(w).Encode(info)
	case strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-ops"):
		bucket := r.URL.Query().Get("bucket")
		if r.URL.Query().Get("operation") != string(madmin.ForceDeleteBucketBktOp) {
			return
		}
		s.deletions[bucket]++
		if s.buckets[bucket] {
			w.WriteHeader(http.StatusConflict)
			w.Write([]byte(`{"Code":"BucketNotEmpty","Message":"The bucket you tried to delete is not empty"}`))
			return
		}
		delete(s.buckets, bucket)
	}
}

// A site that keeps its bucket stops neither the other sites nor the other
// buckets, and the difference remains visible.
func TestHealDeletedBucketRefused(t *testing.T) {
	b := newPeerDeleteBed(t)
	c := &globalSiteReplicationSys
	sites := map[string]*peerDeleteFakeSite{}
	c.Lock()
	delete(c.state.Peers, "real-peer")
	for _, id := range []string{"site-1", "site-2", "site-3", "site-4"} {
		s := &peerDeleteFakeSite{buckets: map[string]bool{}, deletions: map[string]int{}}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Header.Set("X-Test-Site", id)
			s.ServeHTTP(w, r)
		}))
		t.Cleanup(server.Close)
		sites[id] = s
		c.state.Peers[id] = madmin.PeerInfo{Name: id, DeploymentID: id, Endpoint: server.URL}
	}
	c.Unlock()

	var buckets []string
	for range 4 {
		bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{})
		if err := b.obj.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{SRDeleteOp: MarkDelete}); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Remove(bucket)
		buckets = append(buckets, bucket)
		for id, s := range sites {
			s.buckets[bucket] = id == "site-1" || id == "site-3"
		}
	}
	for round := 1; round <= 3; round++ {
		if err := c.healBuckets(t.Context(), b.obj); err != nil {
			t.Fatal(err)
		}
		for _, bucket := range buckets {
			for id, s := range sites {
				_, has := s.buckets[bucket]
				if protected := id == "site-1" || id == "site-3"; protected {
					if !has || s.deletions[bucket] != round {
						t.Errorf("round %d: %s has bucket %t after %d requests", round, id, has, s.deletions[bucket])
					}
				} else if has || s.deletions[bucket] != 1 {
					t.Errorf("round %d: %s has bucket %t after %d requests", round, id, has, s.deletions[bucket])
				}
			}
			// The deletion is not considered complete.
			if !b.markedDeleted(bucket) {
				t.Errorf("round %d: the deletion was forgotten", round)
			}
			if _, err := readConfig(t.Context(), b.obj, recreateMetaPath(bucket)); !errors.Is(err, errConfigNotFound) {
				t.Errorf("round %d: settings of the deleted bucket: %v", round, err)
			}
		}
	}
	info, err := c.siteReplicationStatus(t.Context(), b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: buckets[0], ShowDeleted: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.healBucket(t.Context(), b.obj, buckets[0], info); !isPeerNotEmpty(err) || !strings.Contains(err.Error(), "site-1") || !strings.Contains(err.Error(), "site-3") {
		t.Errorf("healing reported %v", err)
	}
	status, err := c.SiteReplicationStatus(t.Context(), b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: buckets[0], ShowDeleted: true})
	if err != nil {
		t.Fatal(err)
	}
	for id, s := range status.BucketStats[buckets[0]] {
		if want := id == "site-1" || id == "site-3"; s.HasBucket != want || !s.OLockConfigMismatch || s.BucketMarkedDeleted != (id == globalDeploymentID()) {
			t.Errorf("status of %s: %+v", id, s)
		}
	}

	// Once the sites have emptied the bucket everything is cleaned up.
	for _, s := range sites {
		for bucket := range s.buckets {
			s.buckets[bucket] = false
		}
	}
	for range 2 {
		if err := c.healBuckets(t.Context(), b.obj); err != nil {
			t.Fatal(err)
		}
	}
	for _, bucket := range buckets {
		for id, s := range sites {
			if _, ok := s.buckets[bucket]; ok {
				t.Errorf("%s still has the bucket", id)
			}
		}
		if b.markedDeleted(bucket) {
			t.Error("deletion record was not removed")
		}
	}
}

// Healing over HTTP and on the site itself.
func TestHealDeletedBucketObjectLock(t *testing.T) {
	b := newPeerDeleteBed(t)
	c := &globalSiteReplicationSys
	for _, lock := range []bool{true, false} {
		for _, site := range []string{"real-peer", globalDeploymentID()} {
			name := site
			if site != "real-peer" {
				name = "local"
			}
			t.Run(fmt.Sprintf("%s/lock-%t", name, lock), func(t *testing.T) {
				bucket := recreateMakeBucket(t, b.obj, MakeBucketOptions{LockEnabled: lock, VersioningEnabled: true})
				peerDeleteContents()["compliance"](t, b.obj, bucket)
				before := b.state(t, bucket)
				created, removed := time.Now().Add(-time.Hour), time.Now()
				stats := map[string]srBucketStatsSummary{
					"real-peer":          {SRBucketStatsSummary: madmin.SRBucketStatsSummary{HasBucket: site == "real-peer"}},
					globalDeploymentID(): {SRBucketStatsSummary: madmin.SRBucketStatsSummary{HasBucket: site != "real-peer", BucketMarkedDeleted: true}},
				}
				for id, s := range stats {
					if s.HasBucket {
						s.meta.CreatedAt = created
					}
					if id == globalDeploymentID() {
						s.meta.DeletedAt = removed
					}
					stats[id] = s
				}
				info := srStatusInfo{Sites: c.state.Peers, BucketStats: map[string]map[string]srBucketStatsSummary{bucket: stats}}
				if !lock {
					if err := c.healBucket(t.Context(), b.obj, bucket, info); err != nil {
						t.Error(err)
					}
					b.deleted(t, bucket)
					return
				}
				for range 3 {
					if err := c.healBucket(t.Context(), b.obj, bucket, info); !isPeerNotEmpty(err) {
						t.Errorf("healing reported %v, want BucketNotEmpty", err)
					}
					b.unchanged(t, bucket, before)
				}
				b.empty(t, bucket)
				if err := c.healBucket(t.Context(), b.obj, bucket, info); err != nil {
					t.Error(err)
				}
				b.deleted(t, bucket)
			})
		}
	}
}
