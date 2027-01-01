// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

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
