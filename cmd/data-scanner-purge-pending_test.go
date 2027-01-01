// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/klauspost/compress/zstd"
	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/once"
)

const purgeTestARN = "arn:minio:replication::target:bucket"

// purgeFixture is a bucket with a lifecycle rule. With replication, it has a rule
// that replicates deletions, and retries are kept in a queue.
type purgeFixture struct {
	*freeVersionFixture
	retries chan ReplicationWorkerOperation
}

func newPurgeFixture(t *testing.T, b *noncurrentLockBackend, lockEnabled, replicated bool, rule string) *purgeFixture {
	t.Helper()
	f := &purgeFixture{freeVersionFixture: newFreeVersionFixture(t, b, rule)}
	if lockEnabled {
		f.noncurrentLockFixture = b.newFixture(t, true)
		f.s3OK(t, http.MethodPut, "", url.Values{"lifecycle": {""}},
			`<LifecycleConfiguration><Rule><ID>noncurrent</ID><Status>Enabled</Status><Filter></Filter>`+rule+`</Rule></LifecycleConfiguration>`)
	}
	if !replicated {
		return f
	}

	prevTargets, prevPool := globalBucketTargetSys, globalReplicationPool
	t.Cleanup(func() { globalBucketTargetSys, globalReplicationPool = prevTargets, prevPool })
	remote, err := minio.New("127.0.0.1:1", &minio.Options{}) // not available
	if err != nil {
		t.Fatal(err)
	}
	globalBucketTargetSys = &BucketTargetSys{
		targetsMap:    map[string][]madmin.BucketTarget{f.bucket: {{Arn: purgeTestARN, TargetBucket: "bucket", Credentials: &madmin.Credentials{}}}},
		arnRemotesMap: map[string]arnTarget{purgeTestARN: {Client: &TargetClient{Client: remote, Bucket: "bucket", ARN: purgeTestARN, disableProxy: true}}},
		hc:            map[string]epHealth{"127.0.0.1:1": {Endpoint: "127.0.0.1:1", Scheme: "http"}},
	}
	config, err := replication.ParseConfig(strings.NewReader(`<ReplicationConfiguration><Role></Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority>` +
		`<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Enabled</Status></DeleteReplication>` +
		`<Filter><Prefix></Prefix></Filter><Destination><Bucket>` + purgeTestARN + `</Bucket></Destination></Rule></ReplicationConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	meta, err := globalBucketMetadataSys.Get(f.bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.replicationConfig = config
	globalBucketMetadataSys.Set(f.bucket, meta)

	// A pool without workers: whatever is queued stays there.
	f.retries = make(chan ReplicationWorkerOperation, 100)
	globalReplicationPool = once.NewSingleton[ReplicationPool]()
	globalReplicationPool.Set(&ReplicationPool{ctx: t.Context(), objLayer: f.obj, workers: []chan ReplicationWorkerOperation{f.retries}, mrfSaveCh: make(chan MRFReplicateEntry, 100), mrfStopCh: make(chan struct{})})
	return f
}

// purge sets the state of a version whose deletion is replicated. This is what the
// server does for the DELETE request, and after each attempt to replicate it.
func (f *noncurrentLockFixture) purge(t *testing.T, versionID string, status replication.VersionPurgeStatusType) {
	t.Helper()
	internal := purgeTestARN + "=" + string(status) + ";"
	if _, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
		VersionID:         versionID,
		Versioned:         true,
		DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
	}); err != nil {
		t.Fatal(err)
	}
	f.requirePurge(t, versionID, status, 0, 1, 2, 3)
}

// requirePurge verifies the state on some disks. A version is gone when its deletion
// is complete.
func (f *noncurrentLockFixture) requirePurge(t *testing.T, versionID string, status replication.VersionPurgeStatusType, disks ...int) {
	t.Helper()
	for _, disk := range disks {
		infos := f.versionsOn(t, disk)
		idx := slices.IndexFunc(infos, func(oi ObjectInfo) bool {
			return oi.VersionID == versionID || oi.VersionID == "" && versionID == nullVersionID
		})
		if idx < 0 && status != replication.VersionPurgeComplete || idx >= 0 && infos[idx].VersionPurgeStatus != status {
			t.Fatalf("setup: disk %d: version %s should have purge status %q: %+v", disk, versionID, status, infos)
		}
	}
}

// purgeStatusOf returns the state that the kind of a version stands for.
func purgeStatusOf(kind string) replication.VersionPurgeStatusType {
	switch kind[0] {
	case '~':
		return replication.VersionPurgePending
	case '!':
		return replication.VersionPurgeFailed
	}
	return ""
}

// scanQueue runs the scanner of a disk and returns what it queued, as "<action> <version ID>".
func (f *purgeFixture) scanQueue(t *testing.T, diskIdx int) (queued []string) {
	t.Helper()
	prevExpiry, prevTransition := globalExpiryState, globalTransitionState
	defer func() { globalExpiryState, globalTransitionState = prevExpiry, prevTransition }()
	queue := make(chan expiryOp, 100)
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: f.obj}
	globalExpiryState.workers.Store(&[]chan expiryOp{queue})
	globalTransitionState = newTransitionState(t.Context())

	updates := make(chan dataUsageEntry, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range updates {
		}
	}()
	cache := dataUsageCache{Info: dataUsageCacheInfo{Name: f.bucket, NextCycle: 1, SkipHealing: true}}
	_, err := f.sets.sets[0].getDisks()[diskIdx].NSScanner(t.Context(), cache, updates, madmin.HealNormalScan, nil)
	<-done
	if err != nil {
		t.Fatal(err)
	}
	for range len(queue) {
		switch task := (<-queue).(type) {
		case noncurrentVersionsTask:
			for i, v := range task.versions {
				queued = append(queued, fmt.Sprintf("%v %s", task.events[i].Action, v.VersionID))
			}
		case expiryTask:
			queued = append(queued, fmt.Sprintf("%v %s", task.event.Action, task.objInfo.VersionID))
		}
	}
	for range len(globalTransitionState.transitionCh) {
		task := <-globalTransitionState.transitionCh
		queued = append(queued, fmt.Sprintf("%v %s", task.event.Action, task.objInfo.VersionID))
	}
	slices.Sort(queued)
	return queued
}

// A version whose deletion waits to be replicated can't be read anymore, and is
// removed once that is done. It must not make the versions below it noncurrent, or
// count as one that is retained (#294).
func TestScannerPurgePendingBelow(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name string
		rule string
		// Kinds of the versions, oldest first. The deletion of those with a "~" is
		// pending, and has failed for those with a "!".
		versions []string
		// Indices of the versions that the rule applies to. Versions waiting for
		// their deletion only expire if the bucket isn't replicated anymore.
		want, wantPurge []int
	}{
		{"pending", freeVersionRuleExpire, []string{"local", "~local"}, nil, nil},
		{"failed", freeVersionRuleExpire, []string{"local", "!local"}, nil, nil},
		{"tiered", freeVersionRuleExpire, []string{"tiered", "~tiered"}, nil, nil},
		{"null", freeVersionRuleExpire, []string{"null", "~local"}, nil, nil},
		{"pending null", freeVersionRuleExpire, []string{"local", "~null"}, nil, nil},
		{"several", freeVersionRuleExpire, []string{"local", "local", "~local", "!tiered", "~local"}, []int{0}, nil},
		{"pending marker", freeVersionRuleExpire, []string{"local", "~marker"}, nil, nil},
		{"failed marker", freeVersionRuleExpire, []string{"local", "local", "!marker"}, []int{0}, nil},
		{"marker below", freeVersionRuleExpire, []string{"local", "marker", "~local"}, []int{0}, nil},
		{"in the middle", freeVersionRuleExpire, []string{"local", "~local", "local"}, []int{0}, []int{1}},
		{"in the middle and at the top", freeVersionRuleExpire, []string{"local", "!local", "local", "~local"}, []int{0}, []int{1}},
		{"at the end", freeVersionRuleExpire, []string{"~local", "local"}, nil, []int{0}},
		{"only", freeVersionRuleExpire, []string{"~local"}, nil, nil},
		// Noncurrent since an hour, whenever the deleted version was written.
		{"recent successor", freeVersionRuleExpire, []string{"local", "~local", "recent"}, nil, nil},
		{"record", freeVersionRuleExpire, []string{"local", "local", "-tiered", "~local"}, []int{0}, nil},
		{"record at the top", freeVersionRuleExpire, []string{"local", "local", "~local", "-tiered"}, []int{0}, nil},
		{"none", freeVersionRuleExpire, []string{"null", "local", "marker", "tiered", "local"}, []int{0, 1, 2, 3}, nil},

		{"retained", freeVersionRuleNewer, []string{"local", "local", "~local"}, nil, nil},
		{"retained in the middle", freeVersionRuleNewer, []string{"local", "~local", "local"}, nil, nil},
		{"retained above", freeVersionRuleNewer, []string{"local", "~local", "local", "local"}, []int{0}, []int{1}},
		{"retained below several", freeVersionRuleNewer, []string{"local", "local", "~local", "!local", "local"}, []int{0}, nil},
		{"retained without", freeVersionRuleNewer, []string{"local", "local", "local"}, []int{0}, nil},

		{"transition", freeVersionRuleTransition, []string{"local", "~local"}, nil, nil},
		{"transition several", freeVersionRuleTransition, []string{"local", "null", "~local", "!marker"}, []int{0}, nil},
		{"transition in the middle", freeVersionRuleTransition, []string{"local", "~local", "local"}, []int{0}, nil},
	} {
		for _, replicated := range []bool{true, false} {
			for _, lockEnabled := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/replicated=%v/lock=%v", test.name, replicated, lockEnabled), func(t *testing.T) {
					f := newPurgeFixture(t, b, lockEnabled, replicated, test.rule)
					versions := make([]freeVersionVersion, len(test.versions))
					for i, kind := range test.versions {
						versions[i] = f.add(t, kind)
					}
					var left, purged, want []string
					current := -1
					for i, kind := range test.versions {
						if strings.HasPrefix(kind, "-") {
							f.purge(t, versions[i].id, replication.VersionPurgeComplete)
							continue
						}
						if status := purgeStatusOf(kind); status != "" {
							f.purge(t, versions[i].id, status)
							if replicated || !slices.Contains(test.wantPurge, i) {
								purged = append(purged, versions[i].id)
							} else {
								want = append(want, versions[i].id)
							}
							continue
						}
						current = i
						if slices.Contains(test.want, i) {
							want = append(want, versions[i].id)
						}
						if !slices.Contains(test.want, i) || test.rule == freeVersionRuleTransition {
							left = append(left, versions[i].id)
						}
					}

					for range 2 { // another scan must not change anything
						expired, transitioned := f.scanAndApply(t)
						got := slices.Concat(expired, transitioned)
						slices.Sort(got)
						slices.Sort(want)
						if !slices.Equal(got, want) {
							t.Errorf("scanner selected versions %v as noncurrent, want %v", got, want)
						}
						f.assertVersions(t, slices.Concat(left, purged)...)
						want = nil

						// The scanner still takes care of the deletions.
						var retried []string
						for len(f.retries) > 0 {
							if op, ok := (<-f.retries).(DeletedObjectReplicationInfo); ok && op.VersionID != "" {
								retried = append(retried, op.VersionID)
							}
						}
						if replicated {
							slices.Sort(retried)
							slices.Sort(purged)
							if !slices.Equal(retried, purged) {
								t.Errorf("retried to replicate the deletions of %v, want %v", retried, purged)
							}
						}
					}

					// The target is available again.
					for _, id := range purged {
						f.purge(t, id, replication.VersionPurgeComplete)
					}
					f.assertVersions(t, left...)
					rec := f.get(t, "")
					got := strings.Join(rec.Header()[xhttp.AmzVersionID], "")
					switch {
					case current < 0 || test.versions[current] == "marker":
						if rec.Code != http.StatusNotFound {
							t.Errorf("GET: HTTP %d: %s", rec.Code, rec.Body.String())
						}
					case rec.Code != http.StatusOK || versions[current].id != nullVersionID && got != versions[current].id:
						t.Errorf("GET: HTTP %d with version %q, want %q", rec.Code, got, versions[current].id)
					}
				})
			}
		}
	}
}

// Rules for the current version must neither take a version that is waiting for its
// deletion for the current one, nor remove it before that is replicated. They apply
// to the version below once it is the only one left that can be current.
func TestScannerPurgePendingCurrentRules(t *testing.T) {
	const (
		// The scanner ignores DelMarkerExpiration in a configuration without others.
		other      = `<NoncurrentVersionExpiration><NoncurrentDays>1000</NoncurrentDays></NoncurrentVersionExpiration>`
		days       = `<Expiration><Days>1</Days></Expiration>`
		all        = `<Expiration><Days>1</Days><ExpiredObjectAllVersions>true</ExpiredObjectAllVersions></Expiration>`
		delMarker  = `<DelMarkerExpiration><Days>1</Days></DelMarkerExpiration>` + other
		onlyMarker = `<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`
		transition = `<Transition><Days>1</Days><StorageClass>` + tierExpiryTestTier + `</StorageClass></Transition>`
	)
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name     string
		rule     string
		versions []string
		// What applies to the first version once the deletions are complete.
		want lifecycle.Action
	}{
		{"expiration", days, []string{"local", "~local"}, lifecycle.DeleteAction},
		{"expiration below a marker", days, []string{"local", "!marker"}, lifecycle.DeleteAction},
		{"all versions", all, []string{"local", "~local"}, lifecycle.DeleteAllVersionsAction},
		{"all versions below several", all, []string{"local", "~local", "!marker"}, lifecycle.DeleteAllVersionsAction},
		{"marker below", delMarker, []string{"marker", "~local"}, lifecycle.DelMarkerDeleteAllVersionsAction},
		{"marker above", delMarker, []string{"local", "~marker"}, lifecycle.NoneAction},
		{"version above", delMarker, []string{"local", "~local"}, lifecycle.NoneAction},
		{"only marker", onlyMarker, []string{"marker", "!local"}, lifecycle.DeleteVersionAction},
		{"transition", transition, []string{"local", "~local"}, lifecycle.TransitionAction},
	} {
		for _, replicated := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/replicated=%v", test.name, replicated), func(t *testing.T) {
				f := newPurgeFixture(t, b, false, replicated, test.rule)
				var ids []string
				for _, kind := range test.versions {
					if strings.Contains(kind, "marker") && len(ids) == 0 {
						// A marker is only added to an object with versions.
						older, _ := f.put(t, f.nextOpts())
						ids = append(ids, f.putMarker(t))
						f.purge(t, older, replication.VersionPurgeComplete)
						continue
					}
					ids = append(ids, f.add(t, kind).id)
				}
				for i, kind := range test.versions {
					if status := purgeStatusOf(kind); status != "" {
						f.purge(t, ids[i], status)
					}
				}
				if got := f.scanQueue(t, 0); len(got) != 0 {
					t.Errorf("scanner queued %v while deletions are pending", got)
				}
				for i, kind := range test.versions {
					if purgeStatusOf(kind) != "" {
						f.purge(t, ids[i], replication.VersionPurgeComplete)
					}
				}
				var want []string
				if test.want != lifecycle.NoneAction {
					want = []string{fmt.Sprintf("%v %s", test.want, ids[0])}
				}
				if got := f.scanQueue(t, 0); !slices.Equal(got, want) {
					t.Errorf("scanner queued %v after the deletions, want %v", got, want)
				}
			})
		}
	}
}

// The latest version can be deleted after the scan, or the scanned drive can have
// missed that. The check before the deletion must find out (#294).
func TestScannerPurgePendingAfterScan(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		for _, status := range []replication.VersionPurgeStatusType{replication.VersionPurgePending, replication.VersionPurgeFailed} {
			for _, marker := range []bool{false, true} {
				t.Run(fmt.Sprintf("lock=%v/%s/marker=%v", lockEnabled, status, marker), func(t *testing.T) {
					f := newPurgeFixture(t, b, lockEnabled, false, freeVersionRuleExpire)
					oldest, _ := f.put(t, f.nextOpts())
					version, data := f.put(t, f.nextOpts())
					older, _ := f.put(t, f.nextOpts())
					var latest string
					if marker {
						latest = f.putMarker(t)
					} else {
						latest, _ = f.put(t, f.nextOpts())
					}
					f.scan(t, 0, oldest, version, older)
					f.purge(t, older, status)
					f.purge(t, latest, status)
					got := f.expireAndReport(t)
					f.assertVersions(t, version, older, latest)
					got.assertRemoved(t, oldest)
					got.assertKept(t, version, noncurrentCurrentError)
					got.assertLogged(t, 0, "") // as expected, not a failure

					f.purge(t, older, replication.VersionPurgeComplete)
					f.purge(t, latest, replication.VersionPurgeComplete)
					f.assertVersions(t, version)
					if rec := f.get(t, ""); rec.Code != http.StatusOK || rec.Body.String() != data {
						t.Errorf("GET: HTTP %d: %s", rec.Code, rec.Body.String())
					}

					// It expires once there is a newer version again.
					latest, _ = f.put(t, f.nextOpts())
					f.scan(t, 0, version)
					f.expire()
					f.assertVersions(t, latest)
				})
			}
		}

		for missed := 1; missed <= 2; missed++ {
			t.Run(fmt.Sprintf("lock=%v/%d missed the deletion", lockEnabled, missed), func(t *testing.T) {
				f := newPurgeFixture(t, b, lockEnabled, false, freeVersionRuleExpire)
				version, _ := f.put(t, f.nextOpts())
				latest, _ := f.put(t, f.nextOpts())
				pending := purgeTestARN + "=" + string(replication.VersionPurgePending) + ";"
				restore := f.offline(missed)
				_, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
					VersionID: latest, Versioned: true,
					DeleteReplication: ReplicationState{VersionPurgeStatusInternal: pending, PurgeTargets: versionPurgeStatusesMap(pending)},
				})
				restore()
				if missed == 1 && err != nil {
					t.Fatal(err)
				}
				for i := range 4 {
					status := replication.VersionPurgePending
					if i < missed {
						status = ""
					}
					f.requirePurge(t, latest, status, i)
				}

				f.scan(t, 0, version)
				got := f.expireAndReport(t)
				f.assertVersions(t, version, latest)
				got.assertRemoved(t)
				got.assertKept(t, version, noncurrentCurrentError)
			})
		}
	}
}

// With several pools, a version that is waiting for its deletion doesn't count in
// any of them, and another newer version counts in each.
func TestScannerPurgePendingInPools(t *testing.T) {
	for _, lockEnabled := range []bool{true, false} {
		for _, newer := range []bool{true, false} {
			t.Run(fmt.Sprintf("lock=%v/newer=%v", lockEnabled, newer), func(t *testing.T) {
				pools := newNoncurrentPoolFixtures(t, lockEnabled)
				version, purged, latest := mustGetUUID(), mustGetUUID(), mustGetUUID()
				opts, purgedOpts, latestOpts := pools[0].nextOpts(), pools[0].nextOpts(), pools[0].nextOpts()
				pools[0].putInPool(t, version, opts)
				pools[1].putInPool(t, version, opts)
				pools[1].putInPool(t, purged, purgedOpts)
				if newer {
					pools[0].putInPool(t, latest, latestOpts)
				}
				pools[1].scan(t, 0, version)
				pending := purgeTestARN + "=" + string(replication.VersionPurgePending) + ";"
				if _, err := pools[1].sets.DeleteObject(t.Context(), pools[1].bucket, noncurrentLockObject, ObjectOptions{
					VersionID: purged, Versioned: true,
					DeleteReplication: ReplicationState{VersionPurgeStatusInternal: pending, PurgeTargets: versionPurgeStatusesMap(pending)},
				}); err != nil {
					t.Fatal(err)
				}
				pools[1].requirePurge(t, purged, replication.VersionPurgePending, 0, 1, 2, 3)

				got := pools[1].expireAndReport(t)
				if newer {
					pools[0].assertVersions(t, latest)
					pools[1].assertVersions(t, purged)
					got.assertRemoved(t, version)
					return
				}
				pools[0].assertVersions(t, version)
				pools[1].assertVersions(t, version, purged)
				got.assertRemoved(t)
				got.assertKept(t, version, noncurrentCurrentError)
			})
		}
	}
}

// versionReadsDisk counts how often metadata of an object is read.
type versionReadsDisk struct {
	StorageAPI
	object string
	reads  *atomic.Int64
}

func (d versionReadsDisk) ReadVersion(ctx context.Context, origvolume, volume, path, versionID string, opts ReadOptions) (FileInfo, error) {
	if path == d.object {
		d.reads.Add(1)
	}
	return d.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
}

func (d versionReadsDisk) ReadXL(ctx context.Context, volume, path string, readData bool) (RawFileInfo, error) {
	if path == d.object {
		d.reads.Add(1)
	}
	return d.StorageAPI.ReadXL(ctx, volume, path, readData)
}

// countReads returns how often each disk reads the metadata of an object during fn.
func (f *noncurrentLockFixture) countReads(object string, fn func()) []int64 {
	restore := f.offline(0)
	defer restore()
	counts := make([]atomic.Int64, 4)
	f.sets.erasureDisksMu.Lock()
	disks := f.sets.erasureDisks[0]
	for i := range disks {
		disks[i] = versionReadsDisk{disks[i], object, &counts[i]}
	}
	f.sets.erasureDisksMu.Unlock()
	fn()
	reads := make([]int64, len(counts))
	for i := range counts {
		reads[i] = counts[i].Load()
	}
	return reads
}

// The object is locked while its versions are checked. However many there are in a
// batch, each drive must only read the metadata of the object once for that.
func TestDeleteObjectVersionsReads(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		for _, n := range []int{1, 20} {
			t.Run(fmt.Sprintf("lock=%v/%d versions", lockEnabled, n), func(t *testing.T) {
				f := b.newFixture(t, lockEnabled)
				var ids []string
				var toDel []ObjectToDelete
				for range n {
					id, _ := f.put(t, f.nextOpts())
					ids = append(ids, id)
					// Another object in between must not matter.
					for _, object := range []string{noncurrentLockObject, "other"} {
						toDel = append(toDel, ObjectToDelete{ObjectV: ObjectV{ObjectName: object, VersionID: id}})
					}
				}
				current, _ := f.put(t, f.nextOpts())
				toDel = append(toDel, ObjectToDelete{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: current}})
				want := []string{current}
				if lockEnabled {
					f.protect(t, ids[0], "COMPLIANCE")
					want = append(want, ids[0])
				}
				reads := f.countReads(noncurrentLockObject, func() {
					deleteObjectVersions(t.Context(), f.obj, f.bucket, toDel, make([]lifecycle.Event, len(toDel)), true)
				})
				f.assertVersions(t, want...)
				if !slices.Equal(reads, []int64{1, 1, 1, 1}) {
					t.Errorf("the disks read the metadata %v times, want once each", reads)
				}
			})
		}
	}
}

// Reading all versions of an object once must give the same for each version as reading
// it from the drives on its own, whatever state the drives are in. Only IsLatest differs,
// if all newer versions are free versions, or have a pending deletion.
func TestReadObjectVersionsRandom(t *testing.T) {
	f := newPurgeFixture(t, newNoncurrentLockBackend(t), false, false, freeVersionRuleExpire)
	seed := time.Now().UnixNano()
	t.Logf("seed %d", seed)
	rng := rand.New(rand.NewSource(seed))
	old, err := os.ReadFile("testdata/xl.meta-v1.2.zst")
	if err != nil {
		t.Fatal(err)
	}
	dec, err := zstd.NewReader(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	if old, err = dec.DecodeAll(old, nil); err != nil {
		t.Fatal(err)
	}

	ctx := t.Context()
	set := f.sets.sets[0]
	// The states are compared in a copy of the object, where no heal can change them.
	const object = "copy"
	xlPath := pathJoin(object, xlStorageFormatFile)
	var compared, latest, pendingAbove, unreadable int
	for range 60 {
		f.age = 60
		ids := []string{nullVersionID, mustGetUUID(), "invalid"}
		live := map[string]bool{}
		for range 1 + rng.Intn(12) {
			// Any single drive can miss a change.
			restore := f.offline(0)
			if missing := rng.Intn(8); missing < 4 {
				f.sets.erasureDisksMu.Lock()
				f.sets.erasureDisks[0][missing] = nil
				f.sets.erasureDisksMu.Unlock()
			}
			var id string
			if rng.Intn(5) == 0 {
				// Nothing is added if there are no versions.
				oi, _ := f.obj.DeleteObject(ctx, f.bucket, noncurrentLockObject, f.nextOpts())
				id = oi.VersionID
			} else {
				id = f.add(t, []string{"local", "local", "tiered", "null"}[rng.Intn(4)]).id
			}
			if id != "" {
				ids = append(ids, id)
				live[id] = true
			}
			if old := ids[rng.Intn(len(ids))]; live[old] {
				switch rng.Intn(6) {
				case 0:
					f.obj.DeleteObject(ctx, f.bucket, noncurrentLockObject, ObjectOptions{VersionID: old, Versioned: true})
					delete(live, old)
				case 1, 2, 3:
					internal := purgeTestARN + "=" + string([]replication.VersionPurgeStatusType{replication.VersionPurgePending, replication.VersionPurgeFailed}[rng.Intn(2)]) + ";"
					// It can fail, and reach only some drives.
					f.obj.DeleteObject(ctx, f.bucket, noncurrentLockObject, ObjectOptions{
						VersionID: old, Versioned: true,
						DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
					})
				}
			}
			restore()
		}

		restore := f.offline(0)
		for i, disk := range set.getDisks() {
			raw, err := disk.ReadXL(ctx, f.bucket, noncurrentLockObject, false)
			if err != nil {
				continue
			}
			var meta xlMetaV2
			if err := meta.LoadOrConvert(raw.Buf); err != nil {
				t.Fatal(err)
			}
			for _, v := range meta.versions { // also free versions
				ids = append(ids, uuid.UUID(v.header.VersionID).String())
			}
			buf := raw.Buf
			switch rng.Intn(16) {
			case 0:
				buf = []byte("garbage")
			case 1:
				buf = old
				var oldMeta xlMetaV2
				if err := oldMeta.LoadOrConvert(old); err != nil {
					t.Fatal(err)
				}
				for _, v := range oldMeta.versions[:5] {
					ids = append(ids, uuid.UUID(v.header.VersionID).String())
				}
			case 2, 3: // one version can't be decoded
				meta.versions[rng.Intn(len(meta.versions))].meta = []byte{0xc1}
				if buf, err = meta.AppendTo(nil); err != nil {
					t.Fatal(err)
				}
			case 4: // a header can't be decoded
				buf = slices.Clone(buf)
				buf[len(buf)/2] ^= 0xff
			case 5:
				continue // the drive doesn't have the object
			case 6:
				f.sets.erasureDisksMu.Lock()
				f.sets.erasureDisks[0][i] = nil
				f.sets.erasureDisksMu.Unlock()
				continue
			}
			if err := disk.WriteAll(ctx, f.bucket, xlPath, buf); err != nil {
				t.Fatal(err)
			}
		}

		disks := set.getDisks()
		versions := readObjectVersions(ctx, disks, f.bucket, object)
		for _, id := range ids {
			want, wantErrs := readAllFileInfo(ctx, disks, "", f.bucket, object, id, false, false)
			got, gotErrs := versions.fileInfos(id)
			for i := range disks {
				if fmt.Sprint(gotErrs[i]) != fmt.Sprint(wantErrs[i]) {
					t.Fatalf("disk %d: version %s: error %v, want %v", i, id, gotErrs[i], wantErrs[i])
				}
				compared++
				if wantErrs[i] != nil {
					unreadable++
					continue
				}
				if want[i].TierFreeVersion() {
					// Not a version of the object, and never the current one.
				} else if raw, err := disks[i].ReadXL(ctx, f.bucket, object, false); err != nil {
					t.Fatal(err)
				} else if all, err := getAllFileInfoVersions(raw.Buf, f.bucket, object, true); err == nil {
					isLatest := true
					for _, fi := range all.Versions {
						if fi.VersionID == want[i].VersionID {
							break
						}
						if !fi.TierFreeVersion() && fi.VersionPurgeStatus() == "" {
							isLatest = false
						}
					}
					if isLatest && !want[i].IsLatest {
						pendingAbove++
					}
					want[i].IsLatest = isLatest
				} else if got[i].IsLatest { // undecodable newer versions don't count
					want[i].IsLatest = true
				}
				if want[i].IsLatest {
					latest++
				}
				if !reflect.DeepEqual(got[i], want[i]) {
					t.Fatalf("disk %d: version %s:\n got %+v\nwant %+v", i, id, got[i], want[i])
				}
			}
		}
		restore()
		for _, disk := range set.getDisks() {
			for _, name := range []string{noncurrentLockObject, object} {
				if err := disk.Delete(ctx, f.bucket, name, DeleteOptions{Recursive: true}); err != nil && !errors.Is(err, errFileNotFound) {
					t.Fatal(err)
				}
			}
		}
	}
	t.Logf("%d comparisons: %d latest, %d of them below pending deletions, %d errors", compared, latest, pendingAbove, unreadable)
	if latest == 0 || pendingAbove == 0 || unreadable == 0 {
		t.Error("the random states don't cover everything")
	}
}

// Listings and everything else that reads all versions must not change: a version whose
// deletion is pending is still the latest one there.
func TestGetFileInfoVersionsPurgePending(t *testing.T) {
	f := newPurgeFixture(t, newNoncurrentLockBackend(t), false, false, freeVersionRuleExpire)
	for _, kind := range []string{"local", "~local", "local", "!marker", "~local"} {
		id := f.add(t, kind).id
		if status := purgeStatusOf(kind); status != "" {
			f.purge(t, id, status)
		}
	}
	raw, err := f.sets.sets[0].getDisks()[0].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
	if err != nil {
		t.Fatal(err)
	}
	want, err := getAllFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("all versions: got %+v, want %+v", got, want)
	}

	// For the scanner, only the version in the middle and those above it are the latest.
	got, err = getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, false)
	if err != nil {
		t.Fatal(err)
	}
	successor := want.Versions[2].ModTime
	for i := range want.Versions {
		fi := &want.Versions[i]
		fi.IsLatest, fi.SuccessorModTime, fi.belowPurge = true, time.Time{}, i > 0
		if i > 2 {
			fi.IsLatest, fi.SuccessorModTime, fi.belowPurge = false, successor, false
		}
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("for the scanner: got %+v, want %+v", got, want)
	}
}

// A rebalance counts an object once, although all versions down to the first one without
// a pending deletion are the latest. Without such a version, it is not counted.
func TestRebalanceStatsPurgePending(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		kinds []string
		want  uint64
	}{
		{[]string{"local"}, 1},
		{[]string{"local", "local", "marker"}, 1},
		{[]string{"local", "~local"}, 1},
		{[]string{"local", "!marker"}, 1},
		{[]string{"local", "marker", "~local", "!local"}, 1},
		{[]string{"local", "~local", "local"}, 1},
		{[]string{"~local", "!marker"}, 0},
	} {
		t.Run(fmt.Sprint(test.kinds), func(t *testing.T) {
			f := newPurgeFixture(t, b, false, false, freeVersionRuleExpire)
			f.putKinds(t, test.kinds...)
			raw, err := f.sets.sets[0].getDisks()[0].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
			if err != nil {
				t.Fatal(err)
			}
			versions, err := getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, false)
			if err != nil {
				t.Fatal(err)
			}
			var stats rebalanceStats
			for _, fi := range versions.Versions {
				stats.update(f.bucket, fi)
			}
			if stats.NumObjects != test.want || stats.NumVersions != uint64(len(test.kinds)) {
				t.Errorf("counted %d objects and %d versions, want %d and %d", stats.NumObjects, stats.NumVersions, test.want, len(test.kinds))
			}
		})
	}
}

// Metadata that can't be used must not help to delete a version.
func TestReadObjectVersionsUnusable(t *testing.T) {
	f := newPurgeFixture(t, newNoncurrentLockBackend(t), false, false, freeVersionRuleExpire)
	version, latest := f.add(t, "local").id, f.add(t, "local").id
	disks := f.sets.sets[0].getDisks()
	write := func(i int, buf []byte) {
		if err := disks[i].WriteAll(t.Context(), f.bucket, pathJoin(noncurrentLockObject, xlStorageFormatFile), buf); err != nil {
			t.Fatal(err)
		}
	}

	// A version that can't be decoded doesn't show that there is a newer one.
	for i := range 2 {
		raw, err := disks[i].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
		if err != nil {
			t.Fatal(err)
		}
		var meta xlMetaV2
		if err := meta.LoadOrConvert(raw.Buf); err != nil {
			t.Fatal(err)
		}
		meta.versions[0].meta = []byte{0xc1}
		buf, err := meta.AppendTo(nil)
		if err != nil {
			t.Fatal(err)
		}
		write(i, buf)
	}
	infos, errs := readObjectVersions(t.Context(), disks, f.bucket, noncurrentLockObject).fileInfos(version)
	for i := range disks {
		if errs[i] != nil || infos[i].IsLatest != (i < 2) {
			t.Errorf("disk %d: latest = %v, error %v", i, infos[i].IsLatest, errs[i])
		}
	}
	deleteObjectVersions(t.Context(), f.obj, f.bucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: version}}},
		[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}}, true)
	f.assertVersionsOn(t, 2, latest, version)

	// The name of the data directory comes from the metadata, and is rejected as in ReadVersion.
	for _, buf := range [][]byte{poisonedLegacyJSON(t, "../../../victim"), poisonedLegacyXL2(t, "../../../victim")} {
		write(0, buf)
		_, got := readObjectVersions(t.Context(), disks[:1], f.bucket, noncurrentLockObject).fileInfos(nullVersionID)
		_, want := readAllFileInfo(t.Context(), disks[:1], "", f.bucket, noncurrentLockObject, nullVersionID, false, false)
		if got[0] != errFileCorrupt || want[0] != errFileCorrupt {
			t.Errorf("invalid data directory: got %v, ReadVersion returns %v", got[0], want[0])
		}
	}
}

func (f *noncurrentLockFixture) assertVersionsOn(t *testing.T, diskIdx int, want ...string) {
	t.Helper()
	var got []string
	for _, oi := range f.versionsOn(t, diskIdx) {
		got = append(got, oi.VersionID)
	}
	if !slices.Equal(got, want) {
		t.Errorf("disk %d has versions %v, want %v", diskIdx, got, want)
	}
}
