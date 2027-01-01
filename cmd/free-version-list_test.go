// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/once"
)

const (
	freeVersionExpireNoncurrent = `<NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>`
	freeVersionExpireMarker     = `<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`
	freeVersionExpireMarkerDays = `<DelMarkerExpiration><Days>1</Days></DelMarkerExpiration>`
)

// agedVersions stores versions that are some days old, in a bucket with a lifecycle
// rule. It deletes versions with the kind "removed", and the last one if it is tiered.
func (f *healFreeVersionFixture) agedVersions(t *testing.T, bucket, rule string, kinds ...string) (object string, versions []movedVersion) {
	t.Helper()
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	if meta.lifecycleConfig, err = lifecycle.ParseLifecycleConfig(strings.NewReader(`<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter>` + rule + `</Rule></LifecycleConfiguration>`)); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)

	object = f.object(mustGetUUID())
	f.store(func() {
		for i, kind := range kinds {
			opts := ObjectOptions{Versioned: true, MTime: UTCNow().Add(time.Duration(i-96) * time.Hour)}
			if kind == "marker" {
				oi, err := f.z.DeleteObject(t.Context(), bucket, object, opts)
				if err != nil {
					t.Fatal(err)
				}
				versions = append(versions, movedVersion{id: oi.VersionID})
				continue
			}
			oi, err := f.z.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(kind), int64(len(kind)), "", ""), opts)
			if err != nil {
				t.Fatal(err)
			}
			versions = append(versions, movedVersion{id: oi.VersionID, content: kind})
		}
		if last := len(versions) - 1; kinds[last] == "tiered" {
			f.transition(t, bucket, object, versions[last].id)
			f.removeVersion(t, bucket, object, versions[last].id)
			versions = versions[:last]
		}
		if kinds[0] == "removed" {
			f.removeVersion(t, bucket, object, versions[0].id)
			versions = versions[1:]
		}
	})
	return object, versions
}

// bucketWithoutLock returns a versioned bucket, as rules that remove all versions
// don't apply with object locking.
func (f *healFreeVersionFixture) bucketWithoutLock(t *testing.T) string {
	t.Helper()
	bucket := getRandomBucketName()
	if err := f.z.MakeBucket(t.Context(), bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	return bucket
}

// freeVersionRules are lifecycle rules, and the versions that they expire.
var freeVersionRules = []struct {
	name, rule string
	kinds      []string
	want       int
}{
	{"noncurrent version", freeVersionExpireNoncurrent, []string{"local", "tiered"}, 0},
	{"expired delete marker", freeVersionExpireMarker, []string{"local", "tiered"}, 0},
	{"expired delete marker of free version", freeVersionExpireMarker, []string{"tiered"}, 0},
	{"all versions", freeVersionExpireMarkerDays, []string{"local", "tiered"}, 0},
	{"all versions without versions", freeVersionExpireMarkerDays, []string{"tiered"}, 0},
	// These have to be expired as before.
	{"noncurrent version with marker", freeVersionExpireNoncurrent, []string{"local", "marker"}, 1},
	{"noncurrent version before others", freeVersionExpireNoncurrent, []string{"local", "local", "tiered"}, 1},
	{"real expired delete marker", freeVersionExpireMarker, []string{"removed", "marker"}, 1},
	{"all versions with marker", freeVersionExpireMarkerDays, []string{"local", "marker"}, 1},
}

// expired runs fn and returns the versions that were queued for expiry.
func (f *healFreeVersionFixture) expired(t *testing.T, fn func()) (ids []string) {
	t.Helper()
	prev := globalExpiryState
	defer func() { globalExpiryState = prev }()
	queue := make(chan expiryOp, 100)
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: f.z}
	globalExpiryState.workers.Store(&[]chan expiryOp{queue})
	fn()
	for range len(queue) {
		switch task := (<-queue).(type) {
		case expiryTask:
			if id := fmt.Sprintf("%s %s", task.objInfo.VersionID, task.event.Action); !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		case freeVersionTask: // the cleanup
		default:
			t.Errorf("unexpected task %T", task)
		}
	}
	return ids
}

// TestListFreeVersionLifecycle verifies that lifecycle rules don't take the record of
// content to be removed from a tier for a delete marker when objects are listed.
// Otherwise the latest version expired, or the record was removed without the content.
func TestListFreeVersionLifecycle(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, tt := range freeVersionRules {
			t.Run(tt.name, func(t *testing.T) {
				bucket := f.bucketWithoutLock(t)
				object, _ := f.agedVersions(t, bucket, tt.rule, tt.kinds...)
				for name, list := range map[string]func() error{
					"versions": func() error {
						_, err := f.z.ListObjectVersions(t.Context(), bucket, object, "", "", "", 10)
						return err
					},
					"objects": func() error {
						_, err := f.z.ListObjectsV2(t.Context(), bucket, object, "", "", 10, false, "")
						return err
					},
				} {
					if got := f.expired(t, func() {
						if err := list(); err != nil {
							t.Error(err)
						}
					}); len(got) > tt.want || name == "versions" && len(got) < tt.want { // not all objects are listed without versions
						t.Errorf("list %s: expired %q, want %d", name, got, tt.want)
					}
				}
			})
		}
	})
}

// TestHealDriveFreeVersionLifecycle verifies the same for a replaced drive, which
// doesn't get versions that expire.
func TestHealDriveFreeVersionLifecycle(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, tt := range freeVersionRules {
			t.Run(tt.name, func(t *testing.T) {
				bucket := f.bucketWithoutLock(t)
				object, _ := f.agedVersions(t, bucket, tt.rule, tt.kinds...)
				want := f.headers(t, f.drives[0], bucket, object)
				f.lose(t, bucket, object, 0)
				got := f.expired(t, func() {
					for _, way := range healWays {
						if way.name == "replaced drive" {
							way.do(t, f, bucket, object, []int{0})
						}
					}
				})
				if len(got) != tt.want {
					t.Errorf("expired %q, want %d", got, tt.want)
				}
				if tt.want == 0 {
					f.assertDrives(t, bucket, object, want)
				}
			})
		}
	})
}

// TestListFreeVersionReplication verifies that the record is not replicated as a
// delete marker, which would hide the object at the destination. With replication of
// existing objects, all versions without a replication status are replicated.
func TestListFreeVersionReplication(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		bucket := f.versions[true]
		const arn = "arn:minio:replication::test:target"
		config, err := replication.ParseConfig(strings.NewReader(`<ReplicationConfiguration><Role></Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority>` +
			`<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Enabled</Status></DeleteReplication>` +
			`<ExistingObjectReplication><Status>Enabled</Status></ExistingObjectReplication>` +
			`<Filter><Prefix></Prefix></Filter><Destination><Bucket>` + arn + `</Bucket></Destination></Rule></ReplicationConfiguration>`))
		if err != nil {
			t.Fatal(err)
		}
		prevTargets, prevPool := globalBucketTargetSys, globalReplicationPool
		defer func() { globalBucketTargetSys, globalReplicationPool = prevTargets, prevPool }()
		globalBucketTargetSys = &BucketTargetSys{
			targetsMap:    map[string][]madmin.BucketTarget{bucket: {{Arn: arn}}},
			arnRemotesMap: map[string]arnTarget{arn: {Client: &TargetClient{ARN: arn, Bucket: "target"}}},
		}
		queue := make(chan ReplicationWorkerOperation, 100)
		globalReplicationPool = once.NewSingleton[ReplicationPool]()
		globalReplicationPool.Set(&ReplicationPool{ctx: t.Context(), objLayer: f.z, workers: []chan ReplicationWorkerOperation{queue}})

		for _, kinds := range [][]string{{"local", "tiered"}, {"tiered"}, {"local", "marker", "tiered"}} {
			t.Run(fmt.Sprint(kinds), func(t *testing.T) {
				meta, err := globalBucketMetadataSys.Get(bucket)
				if err != nil {
					t.Fatal(err)
				}
				meta.replicationConfig = nil
				globalBucketMetadataSys.Set(bucket, meta)
				s := f.putScenario(t, true, kinds, len(kinds)-1)
				meta.replicationConfig = config
				globalBucketMetadataSys.Set(bucket, meta)
				if _, err = f.z.ListObjectVersions(t.Context(), bucket, s.object, "", "", "", 10); err != nil {
					t.Fatal(err)
				}
				got := make(map[string]bool)
				for range len(queue) {
					switch op := (<-queue).(type) {
					case DeletedObjectReplicationInfo:
						got[op.DeleteMarkerVersionID] = true
					case ReplicateObjectInfo:
						got[op.VersionID] = true
					}
				}
				for _, v := range s.left {
					if !got[v.id] {
						t.Errorf("version %s is not replicated", v.id)
					}
					delete(got, v.id)
				}
				if len(got) != 0 {
					t.Errorf("the free version is replicated: %v", got)
				}
			})
		}
	})
}

// TestWalkFreeVersions verifies that batch jobs and the resynchronization of
// replication, which walk through all versions, don't get the record as a delete
// marker, and that the version before it is the latest one.
func TestWalkFreeVersions(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, tt := range []struct {
			kinds   []string
			deleted []int
		}{
			{[]string{"local", "tiered"}, []int{1}},
			{[]string{"local", "tiered", "local"}, []int{1}},
			{[]string{"local", "marker", "tiered"}, []int{2}},
			{[]string{"tiered"}, []int{0}},
		} {
			t.Run(fmt.Sprintf("%v without %v", tt.kinds, tt.deleted), func(t *testing.T) {
				s := f.putScenario(t, true, tt.kinds, tt.deleted...)
				var want []string
				for i, v := range s.left {
					want = append(want, fmt.Sprintf("%s marker %t latest %t of %d", v.id, v.content == "", i == len(s.left)-1, len(s.left)))
				}
				for _, sort := range []WalkVersionsSortOrder{WalkVersionsSortAsc, WalkVersionsSortDesc} {
					results := make(chan itemOrErr[ObjectInfo])
					if err := f.z.Walk(t.Context(), s.bucket, s.object, results, WalkOptions{VersionsSort: sort, Filter: func(fi FileInfo) bool {
						if fi.TierFreeVersion() {
							t.Error("the filter got the free version")
						}
						return true
					}}); err != nil {
						t.Fatal(err)
					}
					var got []string
					for res := range results {
						if res.Err != nil {
							t.Fatal(res.Err)
						}
						got = append(got, fmt.Sprintf("%s marker %t latest %t of %d", res.Item.VersionID, res.Item.DeleteMarker, res.Item.IsLatest, res.Item.NumVersions))
					}
					if sort == WalkVersionsSortDesc {
						slices.Reverse(got)
					}
					if !slices.Equal(got, want) {
						t.Errorf("walked through %q, want %q", got, want)
					}
				}
			})
		}
	})
}

// TestBatchExpireFreeVersion verifies that a job for deleted objects keeps an object
// whose latest version was deleted, as the one before it is the latest now.
func TestBatchExpireFreeVersion(t *testing.T) {
	prev := globalBatchJobsMetrics.metrics
	t.Cleanup(func() { globalBatchJobsMetrics.metrics = prev })
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		bucket := f.bucketWithoutLock(t)
		f.versions[true] = bucket
		kept := f.putScenario(t, true, []string{"local", "tiered"}, 1)
		removed := f.putScenario(t, true, []string{"local", "marker"})
		job := newBatchExpireJob(mustGetUUID(), 0)
		job.Expire.Bucket = bucket
		job.Expire.Rules = job.Expire.Rules[1:] // objects with a delete marker
		if err := job.Expire.Start(t.Context(), f.z, job); err != nil {
			t.Fatal(err)
		}
		f.assertVersions(t, bucket, kept.object, kept.left)
		if n := f.freeVersions(t, f.source, bucket, kept.object); n != len(f.drives) {
			t.Errorf("free versions on %d drives, want %d", n, len(f.drives))
		}
		f.assertVersions(t, bucket, removed.object, nil)
	})
}

// TestDeleteBucketWithFreeVersion verifies that a bucket isn't deleted while it has
// the only record of content to be removed from a tier.
func TestDeleteBucketWithFreeVersion(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		bucket := f.bucketWithoutLock(t)
		f.versions[true] = bucket
		s := f.putScenario(t, true, []string{"tiered"}, 0)
		if err := f.z.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{}); !errors.As(err, &BucketNotEmpty{}) {
			t.Errorf("the bucket was deleted: %v", err)
		}
		f.cleanUp(t, 0, bucket, s.object)
		if f.tier.has(s.deleted[0].remote) {
			t.Error("the content is still in the tier")
		}
		if err := f.z.DeleteBucket(t.Context(), bucket, DeleteBucketOptions{}); err != nil {
			t.Errorf("after the cleanup: %v", err)
		}
	})
}
