// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

const (
	healPolicy    = "policy"
	healTags      = "tags"
	healSSE       = "encryption"
	healQuota     = "quota"
	healVersions  = "versioning"
	healLock      = "object-lock"
	healLifecycle = "lifecycle"

	healDefaultVersions = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
	healSuspended       = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Suspended</Status></VersioningConfiguration>`
	healDefaultLock     = `<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`

	// The order of the sites in a map is random. The site that must not win is
	// first with a probability of at least 1/3, so that the old code passes a
	// case with a probability of at most (2/3)^40, about 1e-7.
	healRepeat = 40
)

type healSettings map[string]string

// healVariant returns settings that differ between variants.
func healVariant(days int) healSettings {
	alg := `<SSEAlgorithm>AES256</SSEAlgorithm>`
	if days%2 == 0 {
		alg = `<SSEAlgorithm>aws:kms</SSEAlgorithm><KMSMasterKeyID>my-minio-key</KMSMasterKeyID>`
	}
	return healSettings{
		healPolicy:   fmt.Sprintf(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":["*"]},"Action":["s3:PutObject"],"Resource":["arn:aws:s3:::BUCKET/denied-%d/*"]}]}`, days),
		healTags:     fmt.Sprintf(`<Tagging><TagSet><Tag><Key>team</Key><Value>audit-%d</Value></Tag></TagSet></Tagging>`, days),
		healSSE:      `<ServerSideEncryptionConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ApplyServerSideEncryptionByDefault>` + alg + `</ApplyServerSideEncryptionByDefault></Rule></ServerSideEncryptionConfiguration>`,
		healQuota:    fmt.Sprintf(`{"quota":%d,"size":0,"rate":0,"requests":0,"quotatype":"hard"}`, days<<20),
		healVersions: fmt.Sprintf(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status><ExcludedPrefixes><Prefix>tmp-%d/*</Prefix></ExcludedPrefixes></VersioningConfiguration>`, days),
		healLock:     fmt.Sprintf(`<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>%d</Days></DefaultRetention></Rule></ObjectLockConfiguration>`, days),
	}
}

// healCleared are the settings after removing everything that can be removed.
func healCleared() healSettings {
	return healSettings{healVersions: healDefaultVersions, healLock: healDefaultLock}
}

type healSite struct {
	id, bucket string
	peer       madmin.PeerInfo
	mu         sync.Mutex
	received   []madmin.SRBucketMeta
}

// healBed has several sites in one object layer. Each has its own bucket, and
// they see the buckets of each other under their own name. Requests between
// sites use HTTP and end up in the real handlers.
type healBed struct {
	*peerDeleteBed
	server *httptest.Server
	sites  []*healSite
	n      int
	lock   bool // use buckets with Object Lock
	// Healing stops at a site that is not available. Expect errors.
	unavailable bool
	source      string // bucket that is synced initially, the others are ignored
}

func newHealBed(t *testing.T, sites int) *healBed {
	t.Helper()
	b := &healBed{peerDeleteBed: newPeerDeleteBed(t), lock: true}
	b.server = httptest.NewServer(b.router)
	t.Cleanup(b.server.Close)
	id := globalDeploymentIDPtr.Load()
	t.Cleanup(func() { globalDeploymentIDPtr.Store(id) })
	peers := make(map[string]madmin.PeerInfo)
	for i := range sites {
		s := &healSite{id: fmt.Sprintf("site-%d", i)}
		server := httptest.NewServer(b.serve(t, s))
		t.Cleanup(server.Close)
		s.peer = madmin.PeerInfo{Name: s.id, DeploymentID: s.id, Endpoint: server.URL, ReplicateILMExpiry: true}
		peers[s.id] = s.peer
		b.sites = append(b.sites, s)
	}
	globalSiteReplicationSys.Lock()
	globalSiteReplicationSys.state.Peers = peers
	globalSiteReplicationSys.Unlock()
	return b
}

func (b *healBed) serve(t *testing.T, s *healSite) http.HandlerFunc {
	rename := func(in any, from, to string, out any) error {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		return json.Unmarshal(bytes.ReplaceAll(data, []byte(from), []byte(to)), out)
	}
	return func(w http.ResponseWriter, r *http.Request) {
		err := func() error {
			switch {
			case strings.HasPrefix(r.URL.Path, healthCheckPathPrefix):
				return nil // the server checks from time to time if other sites are up
			case strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-ops"):
				q := r.URL.Query()
				if q.Get("bucket") != b.source || q.Get("operation") != string(madmin.MakeWithVersioningBktOp) {
					return nil
				}
				opts := make(map[string]string)
				for name := range q {
					opts[name] = q.Get(name)
				}
				client, err := getAdminClient(b.server.URL, b.cred.AccessKey, b.cred.SecretKey)
				if err != nil {
					return err
				}
				return client.SRPeerBucketOps(r.Context(), s.bucket, madmin.MakeWithVersioningBktOp, opts)
			case strings.HasSuffix(r.URL.Path, "/site-replication/peer/iam-item"):
				return nil
			case !strings.HasPrefix(r.URL.Path, minioReservedBucketPath): // validation of a replication target
				switch {
				case r.URL.Query().Has("versioning"):
					_, _ = io.WriteString(w, healDefaultVersions)
				case r.URL.Query().Has("object-lock"):
					_, _ = io.WriteString(w, healDefaultLock)
				case r.URL.Query().Has("location"):
					_, _ = io.WriteString(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`)
				}
				return nil
			case strings.HasSuffix(r.URL.Path, "/site-replication/metainfo"):
				name := r.URL.Query().Get("entityvalue")
				info, err := globalSiteReplicationSys.SiteReplicationMetaInfo(r.Context(), b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: s.bucket, ShowDeleted: true})
				if err != nil {
					return err
				}
				var renamed madmin.SRInfo
				if err = rename(info, s.bucket, name, &renamed); err != nil {
					return err
				}
				renamed.DeploymentID = s.id
				return json.NewEncoder(w).Encode(renamed)
			case strings.HasSuffix(r.URL.Path, "/site-replication/peer/bucket-meta"):
				var item, renamed madmin.SRBucketMeta
				if err := json.NewDecoder(r.Body).Decode(&item); err != nil {
					return err
				}
				if b.source != "" && item.Bucket != b.source {
					return nil
				}
				if err := rename(item, item.Bucket, s.bucket, &renamed); err != nil {
					return err
				}
				s.mu.Lock()
				s.received = append(s.received, renamed)
				s.mu.Unlock()
				client, err := getAdminClient(b.server.URL, b.cred.AccessKey, b.cred.SecretKey)
				if err != nil {
					return err
				}
				return client.SRPeerReplicateBucketMeta(r.Context(), renamed)
			}
			return fmt.Errorf("unexpected request %s", r.URL)
		}()
		if err != nil {
			t.Errorf("%s: %v", s.id, err)
			w.WriteHeader(http.StatusInternalServerError)
		}
	}
}

// reset gives all sites a new bucket name.
func (b *healBed) reset() {
	b.n++
	for i, s := range b.sites {
		s.bucket = fmt.Sprintf("heal-%06d-%d", b.n, i)
		s.received = nil
	}
}

// supported returns the settings that a bucket can have. Object Lock excludes
// other versioning settings than the default.
func (b *healBed) supported(settings healSettings) healSettings {
	settings = maps.Clone(settings)
	if !b.lock {
		delete(settings, healLock)
	} else if _, ok := settings[healVersions]; ok {
		settings[healVersions] = healDefaultVersions
	}
	return settings
}

// create creates the bucket on one site like a client. As in MakeBucketHook,
// sites that have the bucket take over the creation time.
func (b *healBed) create(t *testing.T, site int, existing ...int) {
	t.Helper()
	opts := MakeBucketOptions{LockEnabled: b.lock}
	if err := b.obj.MakeBucket(t.Context(), b.sites[site].bucket, opts); err != nil {
		t.Fatal(err)
	}
	var err error
	if opts.CreatedAt, err = globalBucketMetadataSys.CreatedAt(b.sites[site].bucket); err != nil {
		t.Fatal(err)
	}
	for _, i := range append([]int{site}, existing...) {
		if err = globalSiteReplicationSys.PeerBucketMakeWithVersioningHandler(t.Context(), b.sites[i].bucket, opts); err != nil {
			t.Fatal(err)
		}
	}
}

var healFiles = map[string]string{
	healPolicy: bucketPolicyConfig, healTags: bucketTaggingConfig, healSSE: bucketSSEConfig, healQuota: bucketQuotaConfigFile,
	healVersions: bucketVersioningConfig, healLock: objectLockConfig, healLifecycle: bucketLifecycleConfig,
}

func (b *healBed) set(t *testing.T, site int, settings healSettings) {
	t.Helper()
	bucket := b.sites[site].bucket
	for name, value := range b.supported(settings) {
		if _, err := globalBucketMetadataSys.Update(t.Context(), bucket, healFiles[name], []byte(strings.ReplaceAll(value, "BUCKET", bucket))); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// initial gives a site settings that look like they were made with the bucket.
func (b *healBed) initial(t *testing.T, site int, versions, lock string) {
	t.Helper()
	meta := recreateLoad(t, b.obj, b.sites[site].bucket)
	meta.VersioningConfigXML, meta.VersioningConfigUpdatedAt = []byte(versions), meta.Created
	meta.ObjectLockConfigXML, meta.ObjectLockConfigUpdatedAt = []byte(lock), meta.Created
	if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
		t.Fatal(err)
	}
}

// clear removes settings like the S3 and admin API do.
func (b *healBed) clear(t *testing.T, site int, names ...string) {
	t.Helper()
	for _, name := range names {
		if _, err := globalBucketMetadataSys.Delete(t.Context(), b.sites[site].bucket, healFiles[name]); err != nil {
			t.Fatal(err)
		}
	}
}

func (b *healBed) settings(t *testing.T, site int) healSettings {
	t.Helper()
	bucket := b.sites[site].bucket
	meta := recreateLoad(t, b.obj, bucket)
	res := healSettings{}
	for name, data := range map[string][]byte{
		healPolicy: meta.PolicyConfigJSON, healTags: meta.TaggingConfigXML, healSSE: meta.EncryptionConfigXML,
		healQuota: meta.QuotaConfigJSON, healVersions: meta.VersioningConfigXML, healLock: meta.ObjectLockConfigXML,
	} {
		if len(data) > 0 {
			res[name] = strings.ReplaceAll(string(data), bucket, "BUCKET")
		}
	}
	return res
}

// healFrom heals the settings the way one site does.
func (b *healBed) healFrom(t *testing.T, site int) {
	t.Helper()
	s := b.sites[site]
	globalDeploymentIDPtr.Store(&s.id)
	c, ctx := &globalSiteReplicationSys, t.Context()
	info, err := c.siteReplicationStatus(ctx, b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: s.bucket, ShowDeleted: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(info.BucketStats[s.bucket]) != len(b.sites) {
		t.Fatalf("status of %d sites, want %d", len(info.BucketStats[s.bucket]), len(b.sites))
	}
	// The same order as in healBuckets.
	for _, heal := range []struct {
		name string
		fn   func(context.Context, ObjectLayer, string, srStatusInfo) error
	}{
		{healVersions, c.healVersioningMetadata},
		{healLock, c.healOLockConfigMetadata},
		{healSSE, c.healSSEMetadata},
		{healPolicy, c.healBucketPolicies},
		{healTags, c.healTagMetadata},
		{healQuota, c.healBucketQuotaConfig},
	} {
		if err := heal.fn(ctx, b.obj, s.bucket, info); err != nil && !b.unavailable {
			t.Fatalf("healing %s: %v", heal.name, err)
		}
	}
}

// diff lists the settings of a site that are not as wanted.
func (b *healBed) diff(t *testing.T, site int, want healSettings) (names []string) {
	t.Helper()
	got := b.settings(t, site)
	want = b.supported(want)
	for name := range healFiles {
		if got[name] != want[name] {
			names = append(names, fmt.Sprintf("%s of %s: %q", name, b.sites[site].id, got[name]))
		}
	}
	return names
}

func TestHealBucketSettings(t *testing.T) {
	removable := []string{healPolicy, healTags, healSSE, healQuota}
	unload := func(b *healBed, site int) { globalBucketMetadataSys.Remove(b.sites[site].bucket) }
	for _, tc := range []struct {
		name  string
		sites int
		setup func(t *testing.T, b *healBed)
		want  healSettings
	}{
		// The site was just created, for example again after a deletion.
		{"recreated", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.set(t, 0, healVariant(1))
			b.create(t, 1, 0)
		}, healVariant(1)},
		// The same if that site could not load the settings into memory yet.
		{"recreated-not-in-memory", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.set(t, 0, healVariant(1))
			b.create(t, 1, 0)
			unload(b, 1)
		}, healVariant(1)},
		// A bucket is created without Object Lock if another site has a default
		// retention, and gets it with the settings.
		{"recreated-without-lock", 3, func(t *testing.T, b *healBed) {
			b.create(t, 2)
			b.set(t, 2, healVariant(1))
			lock := b.lock
			b.lock = false
			b.create(t, 0, 2)
			b.create(t, 1, 0, 2)
			b.lock = lock
		}, healVariant(1)},
		// The same without a default retention.
		{"recreated-without-default-lock", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			lock := b.lock
			b.lock = false
			b.create(t, 1, 0)
			b.lock = lock
			settings := healVariant(1)
			delete(settings, healLock)
			delete(settings, healVersions)
			b.set(t, 0, settings)
		}, func() healSettings {
			want := healVariant(1)
			want[healVersions], want[healLock] = healDefaultVersions, healDefaultLock
			return want
		}()},
		{"two-recreated", 3, func(t *testing.T, b *healBed) {
			b.create(t, 1)
			b.set(t, 1, healVariant(1))
			b.create(t, 0, 1)
			b.create(t, 2, 1)
			// If they were created at the same time, the sites receive the
			// requests in any order.
			for _, i := range []int{0, 1} {
				created, err := globalBucketMetadataSys.CreatedAt(b.sites[2-2*i].bucket)
				if err != nil {
					t.Fatal(err)
				}
				if err = globalSiteReplicationSys.PeerBucketMakeWithVersioningHandler(t.Context(), b.sites[2*i].bucket, MakeBucketOptions{LockEnabled: b.lock, CreatedAt: created}); err != nil {
					t.Fatal(err)
				}
			}
		}, healVariant(1)},
		{"both-changed", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 1, healVariant(1))
			b.set(t, 0, healVariant(2))
		}, healVariant(2)},
		{"both-changed-and-recreated", 3, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 0, healVariant(1))
			b.set(t, 1, healVariant(2))
			b.create(t, 2, 0, 1)
		}, healVariant(2)},
		{"cleared", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 0, healVariant(1))
			b.set(t, 1, healVariant(1))
			b.clear(t, 0, removable...)
			b.set(t, 0, healCleared())
		}, healCleared()},
		{"cleared-and-recreated", 3, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 0, healVariant(1))
			b.set(t, 1, healVariant(1))
			b.clear(t, 1, removable...)
			b.set(t, 1, healCleared())
			b.create(t, 2, 0, 1)
		}, healCleared()},
		{"set-after-clearing", 2, func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 0, healVariant(1))
			b.clear(t, 0, removable...)
			b.set(t, 1, healVariant(2))
		}, healVariant(2)},
	} {
		for _, lock := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/lock-%t", tc.name, lock), func(t *testing.T) {
				b := newHealBed(t, tc.sites)
				b.lock = lock
				// Any site can be the first one to heal, so it can be the
				// source as well as the destination.
				failed := make(map[string]int)
				for run := range healRepeat {
					b.reset()
					tc.setup(t, b)
					for i := range b.sites {
						b.healFrom(t, (run+i)%len(b.sites))
					}
					for i := range b.sites {
						for _, d := range b.diff(t, i, tc.want) {
							failed[d]++
						}
					}
				}
				for d, n := range failed {
					t.Errorf("wrong in %d of %d runs: %s", n, healRepeat, d)
				}
			})
		}
	}
}

// Nothing is healed if no site changed a setting since the bucket was created,
// and all have versioning and Object Lock.
func TestHealBucketSettingsUnchanged(t *testing.T) {
	b := newHealBed(t, 3)
	for run := range healRepeat {
		b.reset()
		for i := range b.sites {
			b.create(t, i)
		}
		b.initial(t, 1, healVariant(1)[healVersions], "")
		b.initial(t, 2, healDefaultVersions, healVariant(1)[healLock])
		b.initial(t, 0, healDefaultVersions, healVariant(2)[healLock])
		b.initial(t, 1, healSuspended, healVariant(3)[healLock])
		var before [][]byte
		for _, s := range b.sites {
			before = append(before, recreateMetaOnDisk(t, b.obj, s.bucket))
		}
		for i := range b.sites {
			b.healFrom(t, (run+i)%3)
		}
		for i, s := range b.sites {
			if !bytes.Equal(before[i], recreateMetaOnDisk(t, b.obj, s.bucket)) || len(s.received) != 0 {
				t.Fatalf("run %d: %s was changed, requests %+v", run, s.id, s.received)
			}
		}
	}
}

// With equal times the choice depends neither on the order nor on the site.
func TestHealBucketSettingsSameTime(t *testing.T) {
	for _, lock := range []bool{false, true} {
		t.Run(fmt.Sprintf("lock-%t", lock), func(t *testing.T) { testHealBucketSettingsSameTime(t, lock) })
	}
}

func testHealBucketSettingsSameTime(t *testing.T, lock bool) {
	b := newHealBed(t, 3)
	b.lock = lock
	var first healSettings
	for run := range healRepeat {
		b.reset()
		at := UTCNow().Add(time.Minute)
		for i, s := range b.sites {
			b.create(t, i)
			b.set(t, i, healVariant(i+1))
			meta := recreateLoad(t, b.obj, s.bucket)
			for _, updated := range []*time.Time{
				&meta.PolicyConfigUpdatedAt, &meta.TaggingConfigUpdatedAt, &meta.EncryptionConfigUpdatedAt,
				&meta.QuotaConfigUpdatedAt, &meta.VersioningConfigUpdatedAt, &meta.ObjectLockConfigUpdatedAt,
			} {
				*updated = at
			}
			if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
				t.Fatal(err)
			}
		}
		b.healFrom(t, run%3)
		if first == nil {
			first = b.settings(t, 0)
		}
		for i := range b.sites {
			if d := b.diff(t, i, first); len(d) > 0 {
				t.Fatalf("run %d: %v", run, d)
			}
		}
	}
}

// The site that kept the bucket sends its Object Lock settings, without
// waiting for the other site to heal itself.
func TestHealObjectLockIsSent(t *testing.T) {
	b := newHealBed(t, 2)
	for run := range healRepeat {
		b.reset()
		b.create(t, 0)
		b.set(t, 0, healVariant(1))
		b.create(t, 1, 0)
		b.healFrom(t, 0)
		var sent int
		for _, item := range b.sites[1].received {
			if item.Type != madmin.SRBucketMetaTypeObjectLockConfig {
				continue
			}
			sent++
			if item.Tags != nil || item.ObjectLockConfig == nil {
				t.Fatalf("run %d: Object Lock settings are in the wrong field: %+v", run, item)
			}
		}
		if got := b.settings(t, 1)[healLock]; sent != 1 || got != healVariant(1)[healLock] {
			t.Fatalf("run %d: %d requests, settings %q", run, sent, got)
		}
		if got := b.settings(t, 0)[healLock]; got != healVariant(1)[healLock] {
			t.Fatalf("run %d: the source was changed to %q", run, got)
		}
	}
}

// A request from another site must not remove or disable Object Lock, or
// replace newer settings.
func TestPeerObjectLockConfigIsNotWeakened(t *testing.T) {
	b := newHealBed(t, 1)
	b.reset()
	b.create(t, 0)
	fresh := recreateLoad(t, b.obj, b.sites[0].bucket).ObjectLockConfigUpdatedAt
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	put := func(t *testing.T, fields string, updatedAt time.Time) *httptest.ResponseRecorder {
		t.Helper()
		body := fmt.Sprintf(`{"type":"object-lock-config","bucket":%q,"updatedAt":%q%s}`, b.sites[0].bucket, updatedAt.Format(time.RFC3339Nano), fields)
		return recreateRequest(t, b.router, http.MethodPut, "/minio/admin/v3/site-replication/peer/bucket-meta?api-version=1", body, nil, b.cred)
	}
	lock := func(days int) string { return fmt.Sprintf(`,"objectLockConfig":%q`, b64(healVariant(days)[healLock])) }

	// Settings that were not changed since the creation are replaced, even if
	// the bucket is newer than the settings of the other site.
	if rec := put(t, lock(10), fresh.Add(-time.Hour)); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	if got := b.settings(t, 0)[healLock]; got != healVariant(10)[healLock] {
		t.Fatalf("older settings were not applied to a new bucket: %q", got)
	}

	before := recreateLoad(t, b.obj, b.sites[0].bucket)
	newer := before.ObjectLockConfigUpdatedAt.Add(2 * time.Hour)
	disabled := b64(strings.Replace(healVariant(1)[healLock], ">Enabled<", ">Disabled<", 1))
	for name, tc := range map[string]struct {
		fields string
		at     time.Time
		status int
	}{
		"missing":          {``, newer, http.StatusOK},
		"null":             {`,"objectLockConfig":null`, newer, http.StatusOK},
		"empty":            {`,"objectLockConfig":""`, newer, http.StatusOK},
		"empty-other-case": {`,"OBJECTLOCKCONFIG":""`, newer, http.StatusOK},
		"empty-last":       {lock(1) + `,"objectLockConfig":""`, newer, http.StatusOK},
		"newline":          {`,"objectLockConfig":"\n"`, newer, http.StatusOK},
		"in-tags":          {`,"tags":"` + b64(healVariant(1)[healLock]) + `"`, newer, http.StatusOK},
		"older":            {lock(1), before.ObjectLockConfigUpdatedAt.Add(-time.Second), http.StatusOK},
		"much-older":       {lock(1), fresh.Add(-24 * time.Hour), http.StatusOK},
		"blank":            {`,"objectLockConfig":"` + b64("  ") + `"`, newer, 0},
		"disabled":         {`,"objectLockConfig":"` + disabled + `"`, newer, 0},
		"no-base64":        {`,"objectLockConfig":"%3C"`, newer, 0},
	} {
		t.Run(name, func(t *testing.T) {
			rec := put(t, tc.fields, tc.at)
			if tc.status == http.StatusOK && rec.Code != http.StatusOK || tc.status == 0 && rec.Code == http.StatusOK {
				t.Errorf("status %d: %s", rec.Code, rec.Body)
			}
			after := recreateLoad(t, b.obj, b.sites[0].bucket)
			if !reflect.DeepEqual(before.ObjectLockConfigXML, after.ObjectLockConfigXML) || !before.ObjectLockConfigUpdatedAt.Equal(after.ObjectLockConfigUpdatedAt) || !after.ObjectLocking() {
				t.Errorf("Object Lock settings were changed to %q", after.ObjectLockConfigXML)
				b.set(t, 0, healSettings{healLock: healVariant(10)[healLock]})
				before = recreateLoad(t, b.obj, b.sites[0].bucket)
			}
		})
	}
	if rec := put(t, lock(20), newer); rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	if got := b.settings(t, 0)[healLock]; got != healVariant(20)[healLock] {
		t.Errorf("newer settings were not applied: %q", got)
	}
}

// Only settings that were removed after the creation are reported with a time.
// Older releases may prefer the time of a new bucket.
func TestSiteReplicationMetaInfoCleared(t *testing.T) {
	b := newHealBed(t, 1)
	b.reset()
	b.create(t, 0)
	info := func() madmin.SRBucketInfo {
		t.Helper()
		// A client of another site decodes the JSON representation.
		info, err := globalSiteReplicationSys.SiteReplicationMetaInfo(t.Context(), b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: b.sites[0].bucket})
		if err != nil {
			t.Fatal(err)
		}
		r, w := io.Pipe()
		go func() { w.CloseWithError(json.NewEncoder(w).Encode(info)) }()
		var got madmin.SRInfo
		if err = json.NewDecoder(r).Decode(&got); err != nil {
			t.Fatal(err)
		}
		return got.Buckets[b.sites[0].bucket]
	}
	times := func(i madmin.SRBucketInfo) map[string]time.Time {
		return map[string]time.Time{healTags: i.TagConfigUpdatedAt, healSSE: i.SSEConfigUpdatedAt, healQuota: i.QuotaConfigUpdatedAt}
	}
	got := info()
	for name, at := range times(got) {
		if !at.IsZero() {
			t.Errorf("%s of a new bucket has the time %s", name, at)
		}
	}
	b.set(t, 0, healVariant(1))
	b.clear(t, 0, healPolicy, healTags, healSSE, healQuota)
	got = info()
	if got.Tags != nil || got.SSEConfig != nil || got.QuotaConfig != nil || got.Policy != nil {
		t.Fatalf("settings were not cleared: %+v", got)
	}
	for name, at := range times(got) {
		if !at.After(got.CreatedAt) {
			t.Errorf("removal of %s has the time %s, bucket was created %s", name, at, got.CreatedAt)
		}
	}
}

func TestHealBucketILMExpiry(t *testing.T) {
	b := newHealBed(t, 2)
	const none = `<LifecycleConfiguration></LifecycleConfiguration>`
	rule := func(days int, at time.Time) healSettings {
		return healSettings{healLifecycle: fmt.Sprintf(`<LifecycleConfiguration><Rule><ID>expire</ID><Status>Enabled</Status><Filter><Prefix>logs/</Prefix></Filter><Expiration><Days>%d</Days></Expiration></Rule><ExpiryUpdatedAt>%s</ExpiryUpdatedAt></LifecycleConfiguration>`, days, at.Format(time.RFC3339Nano))}
	}
	heal := func(t *testing.T, site int) {
		t.Helper()
		s := b.sites[site]
		globalDeploymentIDPtr.Store(&s.id)
		c := &globalSiteReplicationSys
		info, err := c.siteReplicationStatus(t.Context(), b.obj, madmin.SRStatusOptions{Entity: madmin.SRBucketEntity, EntityValue: s.bucket})
		if err != nil {
			t.Fatal(err)
		}
		if err = c.healBucketILMExpiry(t.Context(), b.obj, s.bucket, info); err != nil {
			t.Fatal(err)
		}
	}
	days := func(t *testing.T, site int) int {
		t.Helper()
		meta := recreateLoad(t, b.obj, b.sites[site].bucket)
		if meta.lifecycleConfig == nil || len(meta.lifecycleConfig.Rules) == 0 {
			return 0
		}
		return int(meta.lifecycleConfig.Rules[0].Expiration.Days)
	}
	for name, tc := range map[string]struct {
		setup func(t *testing.T, at time.Time)
		want  int
	}{
		"recreated": {func(t *testing.T, at time.Time) { b.set(t, 0, rule(10, at)) }, 10},
		"newer": {func(t *testing.T, at time.Time) {
			b.set(t, 0, rule(10, at.Add(time.Second)))
			b.set(t, 1, rule(20, at))
		}, 10},
		"same-time": {func(t *testing.T, at time.Time) {
			b.set(t, 0, rule(10, at))
			b.set(t, 1, rule(20, at))
		}, 10},
		"cleared": {func(t *testing.T, at time.Time) {
			b.set(t, 0, rule(10, at))
			b.set(t, 1, rule(10, at))
			b.clear(t, 0, healLifecycle)
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			for run := range healRepeat {
				b.reset()
				b.create(t, 0)
				b.create(t, 1, 0)
				tc.setup(t, UTCNow().Add(-time.Second))
				heal(t, run%2)
				heal(t, 1-run%2)
				if a, c := days(t, 0), days(t, 1); a != tc.want || c != tc.want {
					t.Fatalf("run %d: expiration %d and %d days, want %d", run, a, c, tc.want)
				}
			}
		})
	}
	// Nothing is written without expiry rules, and other rules are kept.
	t.Run("none", func(t *testing.T) {
		for run := range healRepeat {
			b.reset()
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 1, healSettings{healLifecycle: none})
			before := [][]byte{recreateMetaOnDisk(t, b.obj, b.sites[0].bucket), recreateMetaOnDisk(t, b.obj, b.sites[1].bucket)}
			heal(t, run%2)
			heal(t, 1-run%2)
			for i, s := range b.sites {
				if len(s.received) > 0 || !bytes.Equal(before[i], recreateMetaOnDisk(t, b.obj, s.bucket)) {
					t.Fatalf("run %d: %s was changed, requests %+v", run, s.id, s.received)
				}
			}
		}
	})
}

// Versioning and Object Lock made with the bucket are added on a site that has
// none, for example because it stopped while creating the bucket. Nothing that
// a site has is replaced.
func TestHealMissingBucketSettings(t *testing.T) {
	type site struct{ versions, lock string }
	versions, excluded := healDefaultVersions, healVariant(1)[healVersions]
	for _, tc := range []struct {
		name         string
		before, want []site
	}{
		{"versioning", []site{{versions, ""}, {"", ""}}, []site{{versions, ""}, {versions, ""}}},
		{"one-of-three", []site{{versions, ""}, {"", ""}, {versions, ""}}, []site{{versions, ""}, {versions, ""}, {versions, ""}}},
		{"two-of-three", []site{{"", ""}, {versions, healDefaultLock}, {"", ""}}, []site{{versions, healDefaultLock}, {versions, healDefaultLock}, {versions, healDefaultLock}}},
		{"lock", []site{{versions, healDefaultLock}, {versions, ""}, {versions, healDefaultLock}}, []site{{versions, healDefaultLock}, {versions, healDefaultLock}, {versions, healDefaultLock}}},
		{"both-with-retention", []site{{versions, healVariant(1)[healLock]}, {"", ""}}, []site{{versions, healVariant(1)[healLock]}, {versions, healVariant(1)[healLock]}}},
		{"suspended", []site{{versions, ""}, {healSuspended, ""}, {"", ""}}, []site{{versions, ""}, {healSuspended, ""}, {versions, ""}}},
		{"no-lock-if-suspended", []site{{versions, healDefaultLock}, {healSuspended, ""}, {"", ""}}, []site{{versions, healDefaultLock}, {healSuspended, ""}, {versions, healDefaultLock}}},
		{"no-lock-if-excluded", []site{{versions, healDefaultLock}, {excluded, ""}}, []site{{versions, healDefaultLock}, {excluded, ""}}},
		{"different", []site{{"", ""}, {versions, healVariant(1)[healLock]}, {versions, healVariant(2)[healLock]}}, []site{{versions, healVariant(1)[healLock]}, {versions, healVariant(1)[healLock]}, {versions, healVariant(2)[healLock]}}},
		{"none", []site{{"", ""}, {"", ""}}, []site{{"", ""}, {"", ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newHealBed(t, len(tc.before))
			b.lock, b.unavailable = false, true // Object Lock may be refused
			for run := range healRepeat {
				b.reset()
				var created []time.Time
				for i, s := range tc.before {
					b.create(t, i)
					b.initial(t, i, s.versions, s.lock)
					created = append(created, recreateLoad(t, b.obj, b.sites[i].bucket).Created)
				}
				for i := range b.sites {
					b.healFrom(t, (run+i)%len(b.sites))
				}
				for i, want := range tc.want {
					meta := recreateLoad(t, b.obj, b.sites[i].bucket)
					if got := (site{string(meta.VersioningConfigXML), string(meta.ObjectLockConfigXML)}); got != want {
						t.Fatalf("run %d: site %d has %+v, want %+v", run, i, got, want)
					}
					// Added settings are not a change, see below.
					if !meta.Created.Equal(created[i]) || !meta.VersioningConfigUpdatedAt.Equal(created[i]) || !meta.ObjectLockConfigUpdatedAt.Equal(created[i]) {
						t.Fatalf("run %d: site %d: settings look changed", run, i)
					}
				}
			}
		})
	}
	// Other settings are not added, they may have been removed.
	t.Run("others", func(t *testing.T) {
		b := newHealBed(t, 2)
		b.reset()
		b.create(t, 0)
		b.create(t, 1)
		meta := recreateLoad(t, b.obj, b.sites[0].bucket)
		meta.TaggingConfigXML, meta.EncryptionConfigXML = []byte(healVariant(1)[healTags]), []byte(healVariant(1)[healSSE])
		meta.QuotaConfigJSON, meta.PolicyConfigJSON = []byte(healVariant(1)[healQuota]), []byte(strings.ReplaceAll(healVariant(1)[healPolicy], "BUCKET", meta.Name))
		if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
			t.Fatal(err)
		}
		b.healFrom(t, 0)
		b.healFrom(t, 1)
		if d := b.diff(t, 1, healCleared()); len(d) > 0 {
			t.Error(d)
		}
		if d := b.diff(t, 0, healVariant(1)); len(d) != 1 { // only the default retention differs
			t.Error(d)
		}
	})
}

// markUnavailable makes requests to a site fail until the next health check.
func (b *healBed) markUnavailable(t *testing.T, site int) {
	t.Helper()
	ep, err := url.Parse(b.sites[site].peer.Endpoint)
	if err != nil {
		t.Fatal(err)
	}
	b.unavailable = true
	globalBucketTargetSys.initHC(ep)
	globalBucketTargetSys.markOffline(ep)
}

func TestHealBucketSettingsUnavailableSite(t *testing.T) {
	b := newHealBed(t, 3)
	for _, lock := range []bool{false, true} {
		b.lock = lock
		for run := range healRepeat {
			b.reset()
			b.create(t, 0)
			b.create(t, 1, 0)
			b.create(t, 2, 0, 1)
			b.set(t, 1-run%2, healVariant(1))
			b.set(t, run%2, healVariant(2))
			b.markUnavailable(t, 2)
			b.healFrom(t, 0)
			b.healFrom(t, 1)
			if d := b.diff(t, run%2, healVariant(2)); len(d) > 0 {
				t.Fatalf("run %d, lock %t: the latest settings were replaced: %v", run, lock, d)
			}
		}
	}
	// A setting that was added must not win when the other site is back.
	b.lock = true
	for run := range healRepeat {
		b.reset()
		b.create(t, 2)
		b.set(t, 2, healVariant(1))
		b.create(t, 0)
		b.create(t, 1)
		b.initial(t, 1, "", "")
		b.markUnavailable(t, 2)
		for range 5 { // healing can stop early
			b.healFrom(t, 1)
		}
		if meta := recreateLoad(t, b.obj, b.sites[1].bucket); !meta.ObjectLocking() || !meta.Versioning() {
			t.Fatalf("run %d: settings were not added", run)
		}
		ep, _ := url.Parse(b.sites[2].peer.Endpoint)
		globalBucketTargetSys.initHC(ep)
		b.unavailable = false
		for i := range b.sites {
			b.healFrom(t, (run+i)%3)
		}
		for i := range b.sites {
			if got := b.settings(t, i)[healLock]; got != healVariant(1)[healLock] {
				t.Fatalf("run %d: site %d has %q", run, i, got)
			}
		}
	}
}

// Adding sites sends the Object Lock settings of existing buckets.
func TestSiteReplicationInitialSyncObjectLock(t *testing.T) {
	for name, tc := range map[string]struct {
		setup        func(t *testing.T, b *healBed)
		synced, want healSettings // of the second site
		notSent      bool
	}{
		"new": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.set(t, 0, healVariant(1))
		}, healVariant(1), healVariant(1), false},
		"unchanged": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
		}, healCleared(), healCleared(), true},
		// The first site was just created again and not healed yet.
		"recreated": {func(t *testing.T, b *healBed) {
			b.create(t, 1)
			b.set(t, 1, healVariant(1))
			b.create(t, 0, 1)
		}, healVariant(1), healVariant(1), true},
		// Migrated from an old format, the time is that of the creation.
		"legacy": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.initial(t, 0, healDefaultVersions, healVariant(1)[healLock])
		}, healVariant(1), healVariant(1), false},
		"legacy-and-changed": {func(t *testing.T, b *healBed) {
			b.create(t, 1)
			b.set(t, 1, healVariant(2))
			b.create(t, 0, 1)
			b.initial(t, 0, healDefaultVersions, healVariant(1)[healLock])
		}, healVariant(2), healVariant(2), false},
		"older": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 1, healVariant(2))
			b.set(t, 0, healVariant(1))
		}, healVariant(1), healVariant(1), false},
		// The third site gets the settings of the first one. That must not make
		// them newer than those of the second one.
		"newer": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 0, healVariant(1))
			b.set(t, 1, healVariant(2))
		}, healVariant(2), healVariant(2), false},
		"newer-than-unchanged": {func(t *testing.T, b *healBed) {
			b.create(t, 0)
			b.create(t, 1, 0)
			b.set(t, 1, healVariant(2))
		}, healVariant(2), healVariant(2), true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newHealBed(t, 3)
			b.reset()
			tc.setup(t, b)
			b.source = b.sites[0].bucket
			globalDeploymentIDPtr.Store(&b.sites[0].id)
			if err := globalSiteReplicationSys.syncToAllPeers(t.Context(), madmin.SRAddOptions{}); err != nil {
				t.Fatal(err)
			}
			b.source = ""
			for _, s := range b.sites[1:] {
				var sent int
				for _, item := range s.received {
					if item.Type == madmin.SRBucketMetaTypeObjectLockConfig {
						sent++
						if item.Tags != nil || item.ObjectLockConfig == nil {
							t.Errorf("Object Lock settings are in the wrong field: %+v", item)
						}
					}
				}
				if tc.notSent != (sent == 0) || sent > 1 {
					t.Errorf("%s received %d requests", s.id, sent)
				}
			}
			if got := b.settings(t, 1)[healLock]; got != tc.synced[healLock] {
				t.Errorf("second site has %q after the sync", got)
			}
			for run := range 2 * len(b.sites) {
				b.healFrom(t, run%len(b.sites))
			}
			for i := range b.sites {
				if got := b.settings(t, i)[healLock]; got != tc.want[healLock] {
					t.Errorf("site %d has %q after healing", i, got)
				}
			}
			if name == "unchanged" {
				for _, s := range b.sites {
					if meta := recreateLoad(t, b.obj, s.bucket); !meta.ObjectLockConfigUpdatedAt.Equal(meta.Created) {
						t.Errorf("%s: unchanged settings look changed", s.id)
					}
				}
			}
		})
	}
}

// The bucket is created again on two of three sites, each time with or without
// Object Lock, before anything is healed.
func TestHealTwoRecreatedObjectLock(t *testing.T) {
	for _, first := range []bool{false, true} {
		for _, second := range []bool{false, true} {
			t.Run(fmt.Sprintf("first-%t/second-%t", first, second), func(t *testing.T) {
				b := newHealBed(t, 3)
				for run := range healRepeat {
					b.reset()
					b.lock = true
					b.create(t, 2)
					b.set(t, 2, healVariant(1))
					b.lock = first
					b.create(t, 0, 2)
					b.lock = second
					b.create(t, 1, 0, 2)
					b.lock = true
					for i := range b.sites {
						b.healFrom(t, (run+i)%3)
					}
					for i := range b.sites {
						if d := b.diff(t, i, healVariant(1)); len(d) > 0 {
							t.Fatalf("run %d: %v", run, d)
						}
					}
				}
			})
		}
	}
}

// Settings that are added because another site has them do not look changed.
func TestPeerMakeBucketAddsInitialSettings(t *testing.T) {
	b := newHealBed(t, 1)
	for _, versions := range []string{"", healSuspended} {
		b.reset()
		b.lock = false
		b.create(t, 0)
		meta := recreateLoad(t, b.obj, b.sites[0].bucket)
		// Older releases did not update these times with the creation time.
		meta.VersioningConfigXML, meta.ObjectLockConfigXML = []byte(versions), nil
		meta.VersioningConfigUpdatedAt = meta.Created.Add(time.Hour)
		meta.ObjectLockConfigUpdatedAt = meta.Created.Add(time.Hour)
		if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
			t.Fatal(err)
		}
		created := meta.Created.Add(2 * time.Hour)
		if err := globalSiteReplicationSys.PeerBucketMakeWithVersioningHandler(t.Context(), b.sites[0].bucket, MakeBucketOptions{LockEnabled: true, CreatedAt: created}); err != nil {
			t.Fatal(err)
		}
		meta = recreateLoad(t, b.obj, b.sites[0].bucket)
		if !meta.ObjectLocking() || !meta.versioningConfig.Enabled() {
			t.Error("settings were not added")
		}
		if !meta.Created.Equal(created) || !meta.VersioningConfigUpdatedAt.Equal(created) || !meta.ObjectLockConfigUpdatedAt.Equal(created) {
			t.Errorf("times %s and %s, bucket was created %s", meta.VersioningConfigUpdatedAt, meta.ObjectLockConfigUpdatedAt, created)
		}
	}
}

// Object Lock is not enabled on a site as long as versioning is missing there.
func TestHealObjectLockNeedsVersioning(t *testing.T) {
	b := newHealBed(t, 2)
	want := healVariant(1)[healLock]
	excluded := healVariant(1)[healVersions]
	for name, versions := range map[string]string{"missing": "", "suspended": healSuspended, "excluded": excluded} {
		t.Run(name, func(t *testing.T) {
			for range healRepeat {
				b.reset()
				b.lock = true
				b.create(t, 0)
				b.create(t, 1, 0)
				b.initial(t, 1, versions, "")
				b.set(t, 0, healSettings{healLock: want})
				check := func(step string, versions, lock string) {
					t.Helper()
					got := b.settings(t, 1)
					if got[healVersions] != versions || got[healLock] != lock {
						t.Fatalf("%s: versioning %q, Object Lock %q", step, got[healVersions], got[healLock])
					}
				}
				b.healFrom(t, 0)
				check("healed by the other site", versions, "")
				for _, item := range b.sites[1].received {
					if item.Type == madmin.SRBucketMetaTypeObjectLockConfig {
						t.Fatal("Object Lock settings were sent")
					}
				}
				if versions != "" {
					b.healFrom(t, 1)
					check("healed by itself", versions, "")
				}
				// The next round after versioning was added.
				b.initial(t, 1, healDefaultVersions, "")
				b.healFrom(t, 0)
				check("healed with versioning", healDefaultVersions, want)
				if versions == "" { // one round is enough for a site that heals itself
					b.initial(t, 1, "", "")
					b.healFrom(t, 1)
					check("healed by itself", healDefaultVersions, want)
				}
			}
		})
	}
}

// importSettings imports an archive with the given settings on one site.
func (b *healBed) importSettings(t *testing.T, site int, settings healSettings) (report string) {
	t.Helper()
	bucket := b.sites[site].bucket
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, value := range settings {
		w, err := zw.Create(bucket + "/" + healFiles[name])
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(w, strings.ReplaceAll(value, "BUCKET", bucket)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	globalDeploymentIDPtr.Store(&b.sites[site].id)
	rec := recreateRequest(t, b.router, http.MethodPut, "/minio/admin/v3/import-bucket-metadata", buf.String(), nil, globalActiveCred)
	if rec.Code != http.StatusOK {
		t.Fatal(rec.Code, rec.Body)
	}
	return rec.Body.String()
}

// An import sends only what was imported. Settings that were made with the
// bucket, or changed long ago, are not a change of today.
func TestImportBucketMetadataKeepsOtherSites(t *testing.T) {
	b := newHealBed(t, 3)
	for name, recreated := range map[string]bool{"recreated": true, "older": false} {
		t.Run(name, func(t *testing.T) {
			b.reset()
			b.create(t, 0)
			b.create(t, 1, 0)
			b.create(t, 2, 0, 1)
			b.set(t, 0, healVariant(1))
			b.set(t, 1, healVariant(2))
			if recreated {
				if err := b.obj.DeleteBucket(t.Context(), b.sites[0].bucket, DeleteBucketOptions{Force: true}); err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Remove(b.sites[0].bucket)
				b.create(t, 0, 1, 2)
			}
			want := healVariant(2)
			want[healTags] = strings.ReplaceAll(healVariant(3)[healTags], "audit", "imported")
			if body := b.importSettings(t, 0, healSettings{healTags: want[healTags]}); !strings.Contains(body, `"tagging":{"isSet":true}`) {
				t.Fatal(body)
			}
			if d := b.diff(t, 1, want); len(d) > 0 {
				t.Errorf("after the import: %v", d)
			}
			for run := range 6 {
				b.healFrom(t, run%3)
			}
			for i := range b.sites {
				if d := b.diff(t, i, want); len(d) > 0 {
					t.Errorf("after healing: %v", d)
				}
			}
		})
	}
}

// versions sets the versioning of a site, at the given time after the creation of
// its bucket. Object Lock is only enabled later, by the import.
func (b *healBed) versions(t *testing.T, site int, config string, after time.Duration) {
	t.Helper()
	meta := recreateLoad(t, b.obj, b.sites[site].bucket)
	meta.VersioningConfigXML, meta.VersioningConfigUpdatedAt = []byte(config), meta.Created.Add(after)
	if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
		t.Fatal(err)
	}
}

// Object Lock needs versioning. An import that only has Object Lock must not
// leave other sites without it, and must not replace their own versioning,
// unless that is older than the one of this site.
func TestImportObjectLockSendsVersioning(t *testing.T) {
	b := newHealBed(t, 3)
	lock := healVariant(2)[healLock]
	own, other := healVariant(3)[healVersions], healVariant(4)[healVersions]
	for _, tc := range []struct {
		name string
		// The versioning of the importing site and the next one, and the time it
		// was set after the creation of the bucket.
		from, to           string
		fromAfter, toAfter time.Duration
		want               string
	}{
		{name: "missing", from: healDefaultVersions, want: healDefaultVersions},
		{name: "missing, changed", from: own, fromAfter: -time.Hour, want: own},
		{name: "unchanged", from: healDefaultVersions, to: healDefaultVersions, want: healDefaultVersions},
		{name: "changed there", from: healDefaultVersions, to: other, toAfter: time.Millisecond, want: other},
		{name: "changed there before the creation", from: healDefaultVersions, to: other, toAfter: -time.Hour, want: other},
		{name: "older there", from: own, fromAfter: 2 * time.Millisecond, to: other, toAfter: time.Millisecond, want: own},
		{name: "newer there", from: own, fromAfter: time.Millisecond, to: other, toAfter: 2 * time.Millisecond, want: other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.reset()
			b.lock = false
			b.create(t, 0)
			b.create(t, 1, 0)
			b.create(t, 2, 0, 1)
			b.lock = true
			b.versions(t, 0, tc.from, tc.fromAfter)
			b.versions(t, 1, tc.to, tc.toAfter)
			before := recreateLoad(t, b.obj, b.sites[1].bucket).VersioningConfigUpdatedAt
			sent := recreateLoad(t, b.obj, b.sites[0].bucket).VersioningConfigUpdatedAt

			if body := b.importSettings(t, 0, healSettings{healLock: lock}); !strings.Contains(body, `"olock":{"isSet":true}`) {
				t.Fatal(body)
			}
			meta := recreateLoad(t, b.obj, b.sites[1].bucket)
			if got := string(meta.ObjectLockConfigXML); got != lock {
				t.Errorf("Object Lock %q, want %q", got, lock)
			}
			if got := string(meta.VersioningConfigXML); got != tc.want {
				t.Errorf("versioning %q, want %q", got, tc.want)
			}
			// It was not changed by the import, and must not look like that.
			wantTime := before
			if tc.to != tc.want {
				wantTime = sent
			}
			if got := meta.VersioningConfigUpdatedAt; !got.Equal(wantTime) {
				t.Errorf("versioning changed at %v, want %v", got, wantTime)
			}
			locked := false
			for _, item := range b.sites[1].received {
				if item.ObjectLockConfig != nil {
					locked = true
				} else if item.Versioning != nil && locked {
					t.Error("versioning was sent after Object Lock")
				}
			}
		})
	}
	// A site that gets versioning from the import must not pass it on as a
	// change of its own.
	t.Run("third site", func(t *testing.T) {
		b.reset()
		b.lock = false
		b.create(t, 0)
		b.create(t, 1, 0)
		b.create(t, 2, 0, 1)
		b.lock = true
		b.versions(t, 1, "", 0)
		b.versions(t, 2, other, time.Millisecond)
		b.importSettings(t, 0, healSettings{healLock: lock})
		for run := range 6 {
			b.healFrom(t, run%3)
		}
		for i := range b.sites {
			if got := b.settings(t, i); got[healVersions] != other || got[healLock] != lock {
				t.Errorf("site %d has versioning %q and Object Lock %q", i, got[healVersions], got[healLock])
			}
		}
	})
	// Importing both sends them together.
	t.Run("both", func(t *testing.T) {
		b.reset()
		b.create(t, 0)
		b.create(t, 1, 0)
		b.create(t, 2, 0, 1)
		b.versions(t, 1, "", 0)
		b.importSettings(t, 0, healSettings{healLock: lock, healVersions: healDefaultVersions})
		if got := b.settings(t, 1); got[healVersions] != healDefaultVersions || got[healLock] != lock {
			t.Errorf("versioning %q and Object Lock %q", got[healVersions], got[healLock])
		}
		if n := len(b.sites[1].received); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
}

// All combinations of the own settings and those of another site.
func TestPeerObjectLockConfigCombinations(t *testing.T) {
	b := newHealBed(t, 1)
	const missing = ""
	own, other := healVariant(1)[healLock], healVariant(2)[healLock]
	// Times in hours. The bucket was created at 10.
	for _, tc := range []struct {
		name    string
		has     string
		at      int
		sent    string
		sentAt  int
		applied bool
	}{
		{"missing, changed before", missing, 10, other, 5, true},
		{"missing, changed after", missing, 10, other, 15, true},
		{"missing, initial", missing, 10, healDefaultLock, 10, true},
		{"missing, initial with retention", missing, 10, other, 10, true},

		{"initial, changed before", healDefaultLock, 10, other, 5, true},
		{"initial, changed after", healDefaultLock, 10, other, 15, true},
		{"initial, retention removed", healDefaultLock, 10, healDefaultLock, 15, true},
		{"initial, initial", healDefaultLock, 10, healDefaultLock, 10, false},
		{"initial, initial with retention", healDefaultLock, 10, other, 10, true},

		{"initial with retention, changed before", own, 10, other, 5, true},
		{"initial with retention, changed after", own, 10, other, 15, true},
		{"initial with retention, retention removed", own, 10, healDefaultLock, 15, true},
		{"initial with retention, initial", own, 10, healDefaultLock, 10, false},
		{"initial with retention, other initial", own, 10, other, 10, false},

		{"changed before, older", own, 5, other, 4, false},
		{"changed before, same time", own, 5, other, 5, true},
		{"changed before, newer", own, 5, other, 6, true},
		{"changed before, newer than creation", own, 5, other, 15, true},
		{"changed before, retention removed", own, 5, healDefaultLock, 6, true},
		{"changed before, initial", own, 5, healDefaultLock, 10, false},
		{"changed before, initial with retention", own, 5, other, 10, false},

		{"changed after, older", own, 15, other, 14, false},
		{"changed after, same time", own, 15, other, 15, true},
		{"changed after, newer", own, 15, other, 16, true},
		{"changed after, retention removed", own, 15, healDefaultLock, 16, true},
		{"changed after, initial", own, 15, healDefaultLock, 10, false},
		{"changed after, initial with retention", own, 15, other, 10, false},

		{"retention removed, older", healDefaultLock, 15, other, 14, false},
		{"retention removed, newer", healDefaultLock, 15, other, 16, true},
		{"retention removed, initial with retention", healDefaultLock, 15, other, 10, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b.reset()
			b.create(t, 0)
			day := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			at := func(hour int) time.Time { return day.Add(time.Duration(hour) * time.Hour) }
			meta := recreateLoad(t, b.obj, b.sites[0].bucket)
			meta.Created, meta.VersioningConfigUpdatedAt = at(10), at(10)
			meta.ObjectLockConfigXML, meta.ObjectLockConfigUpdatedAt = []byte(tc.has), at(tc.at)
			if err := globalBucketMetadataSys.save(t.Context(), meta); err != nil {
				t.Fatal(err)
			}
			sent := base64.StdEncoding.EncodeToString([]byte(tc.sent))
			client, err := getAdminClient(b.server.URL, b.cred.AccessKey, b.cred.SecretKey)
			if err != nil {
				t.Fatal(err)
			}
			if err = client.SRPeerReplicateBucketMeta(t.Context(), madmin.SRBucketMeta{
				Type: madmin.SRBucketMetaTypeObjectLockConfig, Bucket: b.sites[0].bucket, ObjectLockConfig: &sent, UpdatedAt: at(tc.sentAt),
			}); err != nil {
				t.Fatal(err)
			}
			want, wantAt := tc.has, tc.at
			if tc.applied {
				want, wantAt = tc.sent, tc.sentAt
			}
			meta = recreateLoad(t, b.obj, b.sites[0].bucket)
			if string(meta.ObjectLockConfigXML) != want || !meta.ObjectLockConfigUpdatedAt.Equal(at(wantAt)) || !meta.Created.Equal(at(10)) {
				t.Errorf("Object Lock %q at %s, want %q at %s", meta.ObjectLockConfigXML, meta.ObjectLockConfigUpdatedAt, want, at(wantAt))
			}
		})
	}
}
