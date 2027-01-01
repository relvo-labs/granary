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
	"sync"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
)

const (
	purgeRuleDays      = `<Expiration><Days>1</Days></Expiration>`
	purgeRuleAll       = `<Expiration><Days>1</Days><ExpiredObjectAllVersions>true</ExpiredObjectAllVersions></Expiration>`
	purgeRuleDelMarker = `<DelMarkerExpiration><Days>1</Days></DelMarkerExpiration>`
	purgeRuleMarker    = `<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`
)

// expireAfter runs fn, then meanwhile, and then the workers on everything that fn
// has queued for expiry. It returns that as "<action> <version ID>".
func expireAfter(t *testing.T, obj ObjectLayer, fn, meanwhile func()) (queued []string) {
	t.Helper()
	prev := globalExpiryState
	defer func() { globalExpiryState = prev }()
	queue := make(chan expiryOp, 1000)
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: obj}
	globalExpiryState.workers.Store(&[]chan expiryOp{queue})
	fn()
	if meanwhile != nil {
		meanwhile()
	}
	for range len(queue) {
		op := <-queue
		if task, ok := op.(expiryTask); ok {
			if name := fmt.Sprintf("%v %s", task.event.Action, task.objInfo.VersionID); !slices.Contains(queued, name) {
				queued = append(queued, name)
			}
		}
		queue <- op
	}
	close(queue)
	globalExpiryState.Worker(queue)
	slices.Sort(queued)
	return queued
}

// purgeRequests are the requests that expire versions. Those for a version return
// whether it was found.
var purgeRequests = []struct {
	name      string
	ofVersion bool
	do        func(t *testing.T, f *purgeFixture, versionID string) int
}{
	{"GET", true, func(t *testing.T, f *purgeFixture, versionID string) int {
		return f.s3(t, http.MethodGet, noncurrentLockObject, url.Values{"versionId": {versionID}}, "").Code
	}},
	{"HEAD", true, func(t *testing.T, f *purgeFixture, versionID string) int {
		return f.s3(t, http.MethodHead, noncurrentLockObject, url.Values{"versionId": {versionID}}, "").Code
	}},
	{"GET latest", false, func(t *testing.T, f *purgeFixture, _ string) int {
		f.get(t, "")
		return http.StatusOK
	}},
	{"list", false, func(t *testing.T, f *purgeFixture, _ string) int {
		return f.s3(t, http.MethodGet, "", url.Values{"list-type": {"2"}}, "").Code
	}},
	{"list one", false, func(t *testing.T, f *purgeFixture, _ string) int {
		return f.s3(t, http.MethodGet, "", url.Values{"list-type": {"2"}, "prefix": {noncurrentLockObject}, "max-keys": {"1"}}, "").Code
	}},
	{"list versions", false, func(t *testing.T, f *purgeFixture, _ string) int {
		return f.s3(t, http.MethodGet, "", url.Values{"versions": {""}}, "").Code
	}},
}

// putKinds writes versions, oldest first. See freeVersionFixture.add for the kinds.
// The deletion of those with a "~" is pending, it has failed for those with a "!", and
// those with a "-" are gone.
func (f *purgeFixture) putKinds(t *testing.T, kinds ...string) (ids []string) {
	t.Helper()
	for _, kind := range kinds {
		ids = append(ids, f.add(t, kind).id)
	}
	for i, kind := range kinds {
		if status := purgeStatusOf(kind); status != "" {
			f.purge(t, ids[i], status)
		} else if kind[0] == '-' {
			f.purge(t, ids[i], replication.VersionPurgeComplete)
		}
	}
	return ids
}

// Requests expire versions too, and must not take a version whose deletion waits to be
// replicated for a newer one, or for a delete marker. The version below is still needed,
// and can be read by its ID meanwhile (#294).
func TestRequestPurgePending(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name, rule string
		kinds      []string
		want       lifecycle.Action // for the first version once the deletions are complete
	}{
		{"noncurrent", freeVersionRuleExpire, []string{"local", "~local"}, lifecycle.NoneAction},
		{"noncurrent", freeVersionRuleExpire, []string{"local", "!marker"}, lifecycle.NoneAction},
		{"noncurrent", freeVersionRuleExpire, []string{"null", "!local"}, lifecycle.NoneAction},
		{"noncurrent", freeVersionRuleExpire, []string{"tiered", "~tiered"}, lifecycle.NoneAction},
		{"noncurrent", freeVersionRuleExpire, []string{"local", "!local", "~marker"}, lifecycle.NoneAction},
		{"noncurrent", freeVersionRuleExpire, []string{"local", "~local", "-tiered"}, lifecycle.NoneAction},
		{"noncurrent since an hour", freeVersionRuleExpire, []string{"local", "~local", "recent"}, lifecycle.NoneAction},
		{"delete marker", purgeRuleDelMarker, []string{"local", "~marker"}, lifecycle.NoneAction},
		{"delete marker", purgeRuleDelMarker, []string{"local", "!local"}, lifecycle.NoneAction},
		{"delete marker", purgeRuleDelMarker, []string{"tiered", "~marker", "-tiered"}, lifecycle.NoneAction},
		{"all versions", purgeRuleAll, []string{"local", "~local"}, lifecycle.DeleteAllVersionsAction},
		{"all versions", purgeRuleAll, []string{"local", "!marker"}, lifecycle.DeleteAllVersionsAction},
		{"current", purgeRuleDays, []string{"local", "~local"}, lifecycle.DeleteAction},
		{"current", purgeRuleDays + freeVersionRuleExpire, []string{"local", "!marker"}, lifecycle.DeleteAction},
	} {
		for _, replicated := range []bool{true, false} {
			for _, lockEnabled := range []bool{false, true} {
				if lockEnabled && (test.rule == purgeRuleAll || test.rule == purgeRuleDelMarker) {
					continue // not allowed
				}
				t.Run(fmt.Sprintf("%s/%v/replicated=%v/lock=%v", test.name, test.kinds, replicated, lockEnabled), func(t *testing.T) {
					f := newPurgeFixture(t, b, lockEnabled, replicated, test.rule)
					ids := f.putKinds(t, test.kinds...)
					var left []string
					for _, oi := range f.versionsOn(t, 0) {
						left = append(left, oi.VersionID)
					}
					for _, req := range purgeRequests {
						if queued := expireAfter(t, f.obj, func() {
							if code := req.do(t, f, ids[0]); code != http.StatusOK {
								t.Errorf("%s: HTTP %d", req.name, code)
							}
						}, nil); len(queued) != 0 {
							t.Errorf("%s: queued %v while deletions are pending", req.name, queued)
						}
						f.assertVersions(t, slices.Clone(left)...)
						if t.Failed() {
							return
						}
					}

					for i, kind := range test.kinds {
						if purgeStatusOf(kind) != "" {
							f.purge(t, ids[i], replication.VersionPurgeComplete)
						}
					}
					var want []string
					if test.want != lifecycle.NoneAction {
						want = []string{fmt.Sprintf("%v %s", test.want, ids[0])}
					}
					if queued := expireAfter(t, f.obj, func() {
						if rec := f.get(t, ""); (rec.Code == http.StatusOK) != (len(want) == 0) {
							t.Errorf("GET after the deletions: HTTP %d: %s", rec.Code, rec.Body)
						}
					}, nil); !slices.Equal(queued, want) {
						t.Errorf("queued %v after the deletions, want %v", queued, want)
					}
				})
			}
		}
	}
}

// Without such versions, requests expire versions as before.
func TestRequestExpiry(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name, rule string
		kinds      []string
		want       []string // action and index of the version, by requests for the first version
		wantList   []string // and by listings
		left       []int
	}{
		{"noncurrent", freeVersionRuleExpire, []string{"local", "local"}, []string{"DeleteVersionAction 0"}, []string{"DeleteVersionAction 0"}, []int{1}},
		{"noncurrent", freeVersionRuleExpire, []string{"tiered", "marker"}, []string{"DeleteVersionAction 0"}, []string{"DeleteVersionAction 0"}, []int{1}},
		{"noncurrent", freeVersionRuleExpire, []string{"null", "local"}, []string{"DeleteVersionAction 0"}, []string{"DeleteVersionAction 0"}, []int{1}},
		{"noncurrent", freeVersionRuleExpire, []string{"local", "local", "~local"}, []string{"DeleteVersionAction 0"}, []string{"DeleteVersionAction 0"}, []int{1, 2}},
		{"noncurrent since an hour", freeVersionRuleExpire, []string{"local", "recent"}, nil, nil, []int{0, 1}},
		{"delete marker", purgeRuleDelMarker, []string{"local", "marker"}, nil, []string{"DelMarkerDeleteAllVersionsAction 1"}, nil},
		{"all versions", purgeRuleAll, []string{"local", "local"}, nil, []string{"DeleteAllVersionsAction 1"}, nil},
		{"only delete marker", purgeRuleMarker, []string{"-local", "marker"}, nil, []string{"DeleteVersionAction 1"}, nil},
	} {
		for _, req := range purgeRequests {
			if req.name == "GET latest" || req.name == "list one" {
				continue // only for the current version
			}
			t.Run(fmt.Sprintf("%s/%v/%s", test.name, test.kinds, req.name), func(t *testing.T) {
				if req.ofVersion && test.kinds[0][0] == '-' {
					t.Skip("no such version")
				}
				if req.name == "list" && test.kinds[len(test.kinds)-1] == "marker" {
					t.Skip("objects with a delete marker are not listed")
				}
				f := newPurgeFixture(t, b, false, true, test.rule)
				ids := f.putKinds(t, test.kinds...)
				want, left := test.wantList, test.left
				wantCode := http.StatusOK
				if req.ofVersion {
					want = test.want
					if len(want) > 0 {
						wantCode = http.StatusNotFound
					} else {
						left = []int{0, 1}
					}
				}
				for i := range want {
					action, idx, _ := strings.Cut(want[i], " ")
					want = slices.Clone(want)
					want[i] = action + " " + ids[idx[0]-'0']
				}
				queued := expireAfter(t, f.obj, func() {
					if code := req.do(t, f, ids[0]); code != wantCode {
						t.Errorf("HTTP %d, want %d", code, wantCode)
					}
				}, nil)
				if !slices.Equal(queued, want) {
					t.Errorf("queued %v, want %v", queued, want)
				}
				var wantIDs []string
				for _, i := range left {
					wantIDs = append(wantIDs, ids[i])
				}
				f.assertVersions(t, wantIDs...)
			})
		}
	}
}

// A version can be deleted after a request has queued others, or itself, for expiry. This
// must be noticed with the lock of the object, on which all ways to expire depend (#294).
func TestExpiryPurgePendingAfterRequest(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name, rule string
		kinds      []string
		queued     string   // action and index of the version
		purge      []string // state of the versions afterwards
		recent     bool     // also adds a recent version
	}{
		{"noncurrent", freeVersionRuleExpire, []string{"local", "local"}, "DeleteVersionAction 0", []string{"", "~"}, false},
		{"noncurrent", freeVersionRuleExpire, []string{"tiered", "marker"}, "DeleteVersionAction 0", []string{"", "!"}, false},
		{"noncurrent", freeVersionRuleExpire, []string{"null", "local", "local"}, "DeleteVersionAction 0", []string{"", "~", "-"}, false},
		{"noncurrent", freeVersionRuleExpire, []string{"local", "local"}, "DeleteVersionAction 0", []string{"", "-"}, false},
		{"noncurrent since then", freeVersionRuleExpire, []string{"local", "local"}, "DeleteVersionAction 0", []string{"", "~"}, true},
		{"expired current", purgeRuleDays + freeVersionRuleExpire, []string{"local", "local"}, "DeleteVersionAction 0", []string{"", "-"}, false},
		{"expired current", purgeRuleDays + freeVersionRuleExpire, []string{"tiered", "local"}, "DeleteVersionAction 0", []string{"", "~"}, false},
		{"delete marker", purgeRuleDelMarker, []string{"local", "marker"}, "DelMarkerDeleteAllVersionsAction 1", []string{"", "~"}, false},
		{"delete marker", purgeRuleDelMarker, []string{"tiered", "local", "marker"}, "DelMarkerDeleteAllVersionsAction 2", []string{"", "-", "!"}, false},
		{"all versions", purgeRuleAll, []string{"local", "local"}, "DeleteAllVersionsAction 1", []string{"", "~"}, false},
		{"all versions", purgeRuleAll, []string{"local", "tiered"}, "DeleteAllVersionsAction 1", []string{"", "!"}, false},
		{"current", purgeRuleDays, []string{"local", "local"}, "DeleteAction 1", []string{"", "~"}, false},
		{"current", purgeRuleDays, []string{"local", "tiered"}, "DeleteAction 1", []string{"", "!"}, false},
	} {
		for _, missed := range []bool{false, true} { // by a drive
			t.Run(fmt.Sprintf("%s/%v to %q/missed=%v", test.name, test.kinds, test.purge, missed), func(t *testing.T) {
				f := newPurgeFixture(t, b, false, false, test.rule)
				ids := f.putKinds(t, test.kinds...)
				var left []string
				var queued []string
				got := f.report(t, func() {
					queued = expireAfter(t, f.obj, func() {
						if strings.HasPrefix(test.queued, "DeleteVersionAction") {
							f.get(t, ids[0]) // only for this version
							return
						}
						f.s3OK(t, http.MethodGet, "", url.Values{"versions": {""}}, "")
					}, func() {
						if missed {
							defer f.offline(1)()
						}
						for i, state := range test.purge {
							status := purgeStatusOf(state + " ")
							if state == "-" {
								status = replication.VersionPurgeComplete
							} else {
								left = append(left, ids[i])
							}
							if state == "" {
								continue
							}
							internal := purgeTestARN + "=" + string(status) + ";"
							if _, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
								VersionID: ids[i], Versioned: true,
								DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
							}); err != nil {
								t.Fatal(err)
							}
						}
						if test.recent {
							left = append(left, f.add(t, "recent").id)
						}
					})
				})
				action, idx, _ := strings.Cut(test.queued, " ")
				if want := action + " " + ids[idx[0]-'0']; !slices.Contains(queued, want) {
					t.Fatalf("setup: queued %v, want %s", queued, want)
				}
				got.assertRemoved(t)
				wantErr := "waits to be replicated"
				if action == "DeleteVersionAction" {
					wantErr = noncurrentCurrentError
				}
				if !test.recent { // a newer version exists, so it is just not due
					got.assertKept(t, ids[idx[0]-'0'], wantErr)
				}
				got.assertLogged(t, 0, "") // as expected, not a failure
				slices.Reverse(left)
				for i := range 4 {
					if missed && i == 0 {
						continue
					}
					f.assertVersionsOn(t, i, left...)
				}
			})
		}
	}
}

// The newer version can be in another pool while data is moved.
func TestExpiryPurgePendingInPools(t *testing.T) {
	for _, rule := range []string{purgeRuleAll, purgeRuleDays, freeVersionRuleExpire} {
		for _, pending := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s/pending=%v", rule, pending), func(t *testing.T) {
				pools := newNoncurrentPoolFixtures(t, false)
				f := pools[0]
				f.s3OK(t, http.MethodPut, "", url.Values{"lifecycle": {""}},
					`<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter>`+rule+`</Rule></LifecycleConfiguration>`)
				version, latest := mustGetUUID(), mustGetUUID()
				f.putInPool(t, version, f.nextOpts())
				pools[1].putInPool(t, latest, f.nextOpts())
				if pending {
					internal := purgeTestARN + "=" + string(replication.VersionPurgePending) + ";"
					if _, err := pools[1].sets.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
						VersionID: latest, Versioned: true,
						DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
					}); err != nil {
						t.Fatal(err)
					}
				}
				var task ObjectInfo
				for _, oi := range f.versionsOn(t, 0) {
					task = oi // as seen by the scanner of this pool, which doesn't know the other
				}
				queued := expireAfter(t, f.obj, func() {
					code := f.get(t, version).Code
					if expires := !pending && rule != freeVersionRuleExpire; (code == http.StatusOK) == expires {
						t.Errorf("GET: HTTP %d, expires %v", code, expires)
					}
					if rule == purgeRuleAll {
						globalExpiryState.enqueueByDays(task, lifecycle.Event{Action: lifecycle.DeleteAllVersionsAction}, lcEventSrc_Scanner)
					}
				}, nil)
				if !pending && rule != freeVersionRuleExpire {
					if len(queued) == 0 {
						t.Error("nothing was queued")
					}
					return // as before
				}
				f.assertVersions(t, version)
				pools[1].assertVersions(t, latest)
			})
		}
	}
}

// Requests for versions that don't expire must not read more than before, and those
// for one that does only once more.
func TestRequestExpiryReads(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name, rule string
		kinds      []string
		max        int64
	}{
		{"not expired", freeVersionRuleExpire, []string{"local", "recent"}, 1},
		{"current", freeVersionRuleExpire, []string{"local"}, 1},
		{"expired", freeVersionRuleExpire, []string{"local", "local"}, 2},
		{"pending", freeVersionRuleExpire, []string{"local", "~local"}, 2},
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(test.name+"/"+method, func(t *testing.T) {
				f := newPurgeFixture(t, b, false, false, test.rule)
				ids := f.putKinds(t, test.kinds...)
				reads := f.countReads(noncurrentLockObject, func() {
					f.s3(t, method, noncurrentLockObject, url.Values{"versionId": {ids[0]}}, "")
				})
				if got := slices.Max(reads); got > test.max {
					t.Errorf("the disks read the metadata %v times, want %d at most", reads, test.max)
				}
			})
		}
	}
}

// setVersioning sets the versioning state of the bucket without a request.
func (f *noncurrentLockFixture) setVersioning(t *testing.T, config versioning.Versioning) {
	t.Helper()
	meta, err := globalBucketMetadataSys.Get(f.bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.versioningConfig = &config
	globalBucketMetadataSys.Set(f.bucket, meta)
}

// A bucket that isn't versioned anymore can still have a version with a pending deletion,
// so expiry must look for one there (#294).
func TestExpiryPurgePendingNotVersioned(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, state := range []struct {
		name   string
		config versioning.Versioning
	}{
		{"enabled", versioning.Versioning{Status: versioning.Enabled}},
		{"suspended", versioning.Versioning{Status: versioning.Suspended}},
		{"excluded", versioning.Versioning{Status: versioning.Enabled, ExcludedPrefixes: []versioning.ExcludedPrefix{{Prefix: "*"}}}},
	} {
		for _, test := range []struct{ rule, action string }{
			{purgeRuleDays, "DeleteAction"},
			{purgeRuleAll, "DeleteAllVersionsAction"},
		} {
			for _, kind := range []string{"local", "null"} {
				t.Run(fmt.Sprintf("%s/%s/%s", state.name, test.action, kind), func(t *testing.T) {
					f := newPurgeFixture(t, b, false, false, test.rule)
					ids := f.putKinds(t, kind, "local")
					f.setVersioning(t, state.config)
					if got, want := globalBucketVersioningSys.PrefixEnabled(f.bucket, noncurrentLockObject), state.name == "enabled"; got != want {
						t.Fatalf("setup: versioned %v, want %v", got, want)
					}
					queued := expireAfter(t, f.obj, func() {
						f.s3OK(t, http.MethodGet, "", url.Values{"versions": {""}}, "")
					}, func() {
						f.purge(t, ids[1], replication.VersionPurgePending)
					})
					if want := []string{test.action + " " + ids[1]}; !slices.Equal(queued, want) {
						t.Fatalf("setup: queued %v, want %v", queued, want)
					}
					f.assertVersions(t, ids[1], ids[0])
				})
			}
		}
	}
}

// Without versioning, no deletion can be pending, so that expiry must not read all
// versions once more than it did before.
func TestExpiryReadsUnversioned(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		rule, kind, want string
		max              int64
	}{
		{purgeRuleDays, "null", "DeleteAction ", 2},
		{purgeRuleDays, "null tiered", "DeleteAction ", 2},
		{purgeRuleAll, "null", "DeleteAllVersionsAction ", 1},
		{purgeRuleAll, "null tiered", "DeleteAllVersionsAction ", 2},
	} {
		t.Run(test.want+test.kind, func(t *testing.T) {
			f := newPurgeFixture(t, b, false, false, test.rule)
			f.setVersioning(t, versioning.Versioning{})
			f.add(t, test.kind)
			var queued []string
			reads := f.countReads(noncurrentLockObject, func() {
				queued = expireAfter(t, f.obj, func() {
					f.s3OK(t, http.MethodGet, "", url.Values{"versions": {""}}, "")
				}, nil)
			})
			if !slices.Equal(queued, []string{test.want}) {
				t.Fatalf("setup: queued %q, want %q", queued, test.want)
			}
			f.assertVersions(t)
			if got := slices.Max(reads); got > test.max {
				t.Errorf("the disks read the metadata %v times, want %d at most", reads, test.max)
			}
		})
	}
}

// purge sets the state of a version whose deletion is replicated, see purgeFixture.
func (f *tieredMoveFixture) purge(t *testing.T, bucket, object, versionID string, status replication.VersionPurgeStatusType) {
	t.Helper()
	internal := purgeTestARN + "=" + string(status) + ";"
	if _, err := f.z.DeleteObject(t.Context(), bucket, object, ObjectOptions{
		VersionID: versionID, Versioned: true,
		DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
	}); err != nil {
		t.Fatal(err)
	}
}

// putPurgePending stores versions that are some days old in the source, in a bucket with
// a lifecycle rule. The kinds are the same as for purgeFixture.putKinds.
func (f *healFreeVersionFixture) putPurgePending(t *testing.T, rule string, kinds ...string) (bucket, object string, versions []movedVersion) {
	t.Helper()
	bucket = f.bucketWithoutLock(t)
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
			opts := ObjectOptions{Versioned: !strings.Contains(kind, "null"), MTime: UTCNow().Add(time.Duration(i-96) * time.Hour)}
			if strings.Contains(kind, "recent") {
				opts.MTime = UTCNow().Add(-time.Hour)
			}
			if strings.Contains(kind, "marker") {
				opts.VersionSuspended = !opts.Versioned // otherwise there is no marker
				oi, err := f.z.DeleteObject(t.Context(), bucket, object, opts)
				if err != nil {
					t.Fatal(err)
				}
				if oi.VersionID == "" {
					oi.VersionID = nullVersionID
				}
				versions = append(versions, movedVersion{id: oi.VersionID})
				continue
			}
			v := movedVersion{content: fmt.Sprintf("%s %d", kind, i)}
			oi, err := f.z.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(v.content), int64(len(v.content)), "", ""), opts)
			if err != nil {
				t.Fatal(err)
			}
			if v.id = oi.VersionID; v.id == "" {
				v.id = nullVersionID
			}
			if strings.Contains(kind, "tiered") {
				v.remote = f.transition(t, bucket, object, v.id)
			}
			versions = append(versions, v)
		}
	})
	for i, kind := range kinds {
		if status := purgeStatusOf(kind); status != "" {
			f.purge(t, bucket, object, versions[i].id, status)
		} else if kind[0] == '-' {
			f.purge(t, bucket, object, versions[i].id, replication.VersionPurgeComplete)
		}
	}
	return bucket, object, versions
}

// purgeStates returns the versions on a drive that are no free versions, latest first,
// with the state of their deletion.
func (f *healFreeVersionFixture) purgeStates(t *testing.T, drive StorageAPI, bucket, object string) (states []string) {
	t.Helper()
	raw, err := drive.ReadXL(t.Context(), bucket, object, false)
	if err != nil {
		return []string{err.Error()}
	}
	fivs, err := getFileInfoVersions(raw.Buf, bucket, object, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, fi := range fivs.Versions {
		id := fi.VersionID
		if id == "" {
			id = nullVersionID
		}
		states = append(states, strings.TrimSpace(id+" "+string(fi.VersionPurgeStatus())))
	}
	return states
}

// purgeMoveScenarios are lifecycle rules, and versions that are left. Only the versions
// in want expire.
var purgeMoveScenarios = []struct {
	name, rule string
	kinds      []string
	want       []int
}{
	{"noncurrent", freeVersionRuleExpire, []string{"local", "~local"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"local", "!marker"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"null", "!local"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"tiered", "~tiered"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"local", "~local", "-tiered"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"local", "!local", "recent"}, nil},
	{"noncurrent", freeVersionRuleExpire, []string{"local", "local", "~marker", "!local"}, []int{0}},
	{"delete marker", purgeRuleDelMarker, []string{"local", "~marker"}, nil},
	{"delete marker", purgeRuleDelMarker, []string{"local", "!local"}, nil},
	{"delete marker", purgeRuleDelMarker, []string{"tiered", "!marker", "-tiered"}, nil},
	{"all versions", purgeRuleAll, []string{"local", "~local"}, nil},
	{"all versions", purgeRuleAll, []string{"local", "!marker"}, nil},
	{"current", purgeRuleDays, []string{"local", "~local"}, nil},
	{"current", purgeRuleDays, []string{"tiered", "!marker"}, nil},
	// As before.
	{"noncurrent without", freeVersionRuleExpire, []string{"local", "tiered", "local"}, []int{0, 1}},
	{"delete marker without", purgeRuleDelMarker, []string{"local", "marker"}, []int{1}},
	{"all versions without", purgeRuleAll, []string{"local", "local"}, []int{1}},
}

// A decommission and a rebalance don't move versions that expire, and then remove the
// source. So a version must not expire that is the current one apart from versions whose
// deletion waits to be replicated, and these must still wait for that in the other pool.
func TestMovePurgePending(t *testing.T) {
	resetTestGlobals()
	for _, parity := range []int{1, 2} {
		t.Run(fmt.Sprintf("parity %d", parity), func(t *testing.T) {
			f := newHealFreeVersionFixture(t, newLocalLockFixture(t, 1, 1), parity)
			for _, decom := range []bool{true, false} {
				for _, test := range purgeMoveScenarios {
					t.Run(fmt.Sprintf("decommission %v/%s/%v", decom, test.name, test.kinds), func(t *testing.T) {
						if !decom && strings.Contains(strings.Join(test.kinds, " "), "tiered") {
							t.Skip("tiered versions are not moved")
						}
						if !decom && len(test.want) > 0 {
							t.Skip("the source is kept if versions expire")
						}
						bucket, object, versions := f.putPurgePending(t, test.rule, test.kinds...)
						before := f.purgeStates(t, f.drives[0], bucket, object)
						queued := expireAfter(t, f.z, func() {
							if failed := f.move(t, decom, bucket); failed != 0 {
								t.Errorf("%d versions failed", failed)
							}
						}, nil)
						var want []string
						for _, i := range test.want {
							if i == len(test.kinds)-1 {
								return // all expire
							}
							want = append(want, fmt.Sprintf("DeleteVersionAction %s", versions[i].id))
							before = slices.DeleteFunc(before, func(s string) bool { return s == versions[i].id })
						}
						slices.Sort(want)
						if !slices.Equal(queued, want) {
							t.Errorf("queued %v, want %v", queued, want)
						}
						for i, drive := range f.z.serverPools[0].sets[0].getDisks() {
							if got := f.purgeStates(t, drive, bucket, object); !slices.Equal(got, before) {
								t.Errorf("drive %d of the destination has versions %q, want %q", i, got, before)
							}
						}
						f.assertSourceEmpty(t, bucket, object)

						var left []movedVersion
						for i, kind := range test.kinds {
							switch {
							case purgeStatusOf(kind) != "":
								f.purge(t, bucket, object, versions[i].id, replication.VersionPurgeComplete)
							case kind[0] != '-' && !slices.Contains(test.want, i):
								left = append(left, versions[i])
							}
						}
						// Without lifecycle rules, as the version can expire now.
						meta, err := globalBucketMetadataSys.Get(bucket)
						if err != nil {
							t.Fatal(err)
						}
						meta.lifecycleConfig = nil
						globalBucketMetadataSys.Set(bucket, meta)
						f.assertVersions(t, bucket, object, left)
					})
				}
			}
		})
	}
}

// A replaced drive doesn't get versions that expire, and they are removed from the others.
func TestHealDrivePurgePending(t *testing.T) {
	resetTestGlobals()
	f := newHealFreeVersionFixture(t, newLocalLockFixture(t, 1), 2)
	for _, test := range purgeMoveScenarios {
		t.Run(fmt.Sprintf("%s/%v", test.name, test.kinds), func(t *testing.T) {
			bucket, object, versions := f.putPurgePending(t, test.rule, test.kinds...)
			before := f.stored(t, f.drives[1], bucket, object)
			f.lose(t, bucket, object, 0)
			queued := expireAfter(t, f.z, func() {
				for _, way := range healWays {
					if way.name == "replaced drive" {
						way.do(t, f, bucket, object, []int{0})
					}
				}
			}, nil)
			if len(queued) != len(test.want) {
				t.Errorf("queued %v, want %d", queued, len(test.want))
			}
			if len(test.want) > 0 {
				return
			}
			for i, kind := range test.kinds {
				if kind[0] == '-' || purgeStatusOf(kind) != "" && !strings.Contains(kind, "marker") {
					continue // objects whose deletion is pending are not healed
				}
				_, want, err := before.findVersionStr(versions[i].id)
				if err != nil {
					t.Fatal(err)
				}
				for n, drive := range f.drives {
					x := f.stored(t, drive, bucket, object)
					if _, got, err := x.findVersionStr(versions[i].id); err != nil || got.header() != want.header() {
						t.Errorf("version %d on drive %d: %+v, %v", i, n, got, err)
					}
				}
			}
		})
	}
}

// Batch jobs select objects by their latest version. An object whose latest version
// waits for its deletion is neither deleted nor expired as long as that isn't done, and
// such versions don't count as versions to retain (#294).
func TestBatchExpirePurgePendingLatest(t *testing.T) {
	for _, lockEnabled := range []bool{false, true} {
		forEachBatchExpireBackend(t, MakeBucketOptions{VersioningEnabled: true, LockEnabled: lockEnabled}, func(t *testing.T, f *batchExpireFixture) {
			for _, test := range []struct {
				kinds  []string // oldest first
				retain int
				left   []int
				after  []int // left by another job after the deletions
			}{
				{[]string{"local", "~marker"}, 0, []int{0, 1}, nil},
				{[]string{"local", "!local"}, 0, []int{0, 1}, nil},
				{[]string{"local", "local", "~local", "!marker"}, 0, []int{0, 1, 2, 3}, nil},
				{[]string{"local", "~local", "local"}, 0, nil, nil},
				{[]string{"local", "~marker"}, 1, []int{0, 1}, []int{0}},
				{[]string{"local", "local", "~local"}, 1, []int{0, 1, 2}, []int{1}},
				{[]string{"local", "!local", "local"}, 1, []int{1, 2}, []int{2}},
				{[]string{"local", "local", "~marker", "local"}, 2, []int{1, 2, 3}, []int{1, 3}},
				{[]string{"local", "marker"}, 0, nil, nil},
				{[]string{"local", "local", "local"}, 1, []int{2}, []int{2}},
			} {
				t.Run(fmt.Sprintf("lock=%v/%v/retain %d", lockEnabled, test.kinds, test.retain), func(t *testing.T) {
					object := "object-" + mustGetUUID()
					var versions []ObjectInfo
					purge := func(i int, status replication.VersionPurgeStatusType) {
						internal := purgeTestARN + "=" + string(status) + ";"
						if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, ObjectOptions{
							VersionID: versions[i].VersionID, Versioned: true,
							DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
						}); err != nil {
							t.Fatal(err)
						}
					}
					for i, kind := range test.kinds {
						if strings.Contains(kind, "marker") {
							oi, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, ObjectOptions{Versioned: true, MTime: UTCNow().Add(time.Duration(i-20) * time.Hour)})
							if err != nil {
								t.Fatal(err)
							}
							versions = append(versions, oi)
							continue
						}
						versions = append(versions, f.put(t, object, time.Duration(20-i)*time.Hour, nil))
					}
					for i, kind := range test.kinds {
						if status := purgeStatusOf(kind); status != "" {
							purge(i, status)
						}
					}
					run := func(want []int) {
						t.Helper()
						if report := f.run(t, newBatchExpireJob(mustGetUUID(), test.retain)); report.Failed {
							t.Errorf("the job failed: %+v", report)
						}
						var left []ObjectInfo
						for _, i := range want {
							left = append(left, versions[i])
						}
						f.assertLeftOf(t, object, left...)
					}
					run(test.left)
					if t.Failed() {
						return
					}
					for i, kind := range test.kinds {
						if purgeStatusOf(kind) != "" && slices.Contains(test.left, i) {
							purge(i, replication.VersionPurgeComplete)
						}
					}
					run(test.after)
				})
			}
		})
	}
}

// The latest version can also be deleted after the job has selected the object.
func TestBatchExpirePurgePendingAfterList(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{VersioningEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		for _, status := range []replication.VersionPurgeStatusType{replication.VersionPurgePending, replication.VersionPurgeFailed} {
			t.Run(string(status), func(t *testing.T) {
				object := "object-" + string(status)
				version, latest := f.put(t, object, 2*time.Hour, nil), f.putDeleteMarker(t, object)
				internal := purgeTestARN + "=" + string(status) + ";"
				opts := ObjectOptions{
					VersionID: latest.VersionID, Versioned: true,
					DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
				}
				if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, opts); err != nil {
					t.Fatal(err)
				}
				job := newBatchExpireJob(mustGetUUID(), 0)
				if err := job.Expire.expireAllVersions(t.Context(), f.obj, object); err == nil {
					t.Error("all versions were expired")
				}
				f.assertLeft(t, version, latest)
				internal = purgeTestARN + "=" + string(replication.VersionPurgeComplete) + ";"
				opts.DeleteReplication = ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)}
				if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, opts); err != nil {
					t.Fatal(err)
				}
				if err := job.Expire.expireAllVersions(t.Context(), f.obj, object); err != nil {
					t.Error(err)
				}
				f.assertLeft(t)
			})
		}
	})
}

// This also applies to the versions below, which are deleted one by one. They are
// reported as failed then, for the job to be repeated.
func TestBatchExpirePurgePendingBeforeDelete(t *testing.T) {
	for _, lockEnabled := range []bool{false, true} {
		forEachBatchExpireBackend(t, MakeBucketOptions{VersioningEnabled: true, LockEnabled: lockEnabled}, func(t *testing.T, f *batchExpireFixture) {
			for _, status := range []replication.VersionPurgeStatusType{replication.VersionPurgePending, replication.VersionPurgeFailed, replication.VersionPurgeComplete} {
				for _, retain := range []int{0, 1} {
					if retain == 0 && !lockEnabled {
						continue // see TestBatchExpirePurgePendingAfterList
					}
					t.Run(fmt.Sprintf("lock=%v/%s/retain %d", lockEnabled, status, retain), func(t *testing.T) {
						object := "object-" + mustGetUUID()
						version, latest := f.put(t, object, 3*time.Hour, nil), f.put(t, object, 2*time.Hour, nil)
						var once sync.Once
						f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error {
							once.Do(func() {
								internal := purgeTestARN + "=" + string(status) + ";"
								if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, ObjectOptions{
									VersionID: latest.VersionID, Versioned: true,
									DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
								}); err != nil {
									t.Error(err)
								}
							})
							return nil
						}}
						report := f.run(t, newBatchExpireJob(mustGetUUID(), retain))
						if !report.Failed {
							t.Errorf("unexpected report: %+v", report)
						}
						want := []ObjectInfo{version}
						if status != replication.VersionPurgeComplete {
							want = append(want, latest)
						}
						f.assertLeftOf(t, object, want...)
						if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, ObjectOptions{DeletePrefix: true, DeletePrefixObject: true}); err != nil {
							t.Fatal(err)
						}
					})
				}
			}
		})
	}
}

// assertLeftOf verifies which versions of an object are left.
func (f *batchExpireFixture) assertLeftOf(t *testing.T, object string, want ...ObjectInfo) {
	t.Helper()
	var keys []string
	for _, oi := range want {
		keys = append(keys, batchExpireVersionKey(oi))
	}
	slices.Sort(keys)
	got := slices.DeleteFunc(f.versions(t), func(s string) bool { return !strings.HasPrefix(s, object) })
	if !slices.Equal(got, keys) {
		t.Errorf("versions left\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(keys, "\n"))
	}
}
