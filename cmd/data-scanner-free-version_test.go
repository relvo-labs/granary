// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	freeVersionRuleExpire     = `<NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>`
	freeVersionRuleNewer      = `<NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays><NewerNoncurrentVersions>1</NewerNoncurrentVersions></NoncurrentVersionExpiration>`
	freeVersionRuleTransition = `<NoncurrentVersionTransition><NoncurrentDays>1</NoncurrentDays><StorageClass>` + tierExpiryTestTier + `</StorageClass></NoncurrentVersionTransition>`

	// How a version is reported that is kept because it could be the current one.
	noncurrentCurrentError = "not known to be noncurrent"
)

// freeVersionFixture is a bucket with lifecycle rules for noncurrent versions, and
// a remote tier in memory.
type freeVersionFixture struct {
	*noncurrentLockFixture
	tier *memTier
}

func newFreeVersionFixture(t *testing.T, b *noncurrentLockBackend, rule string) *freeVersionFixture {
	t.Helper()
	f := &freeVersionFixture{noncurrentLockFixture: b.newFixture(t, false), tier: newMemTier(&opRecorder{})}
	useMemTier(t, f.tier)
	// Without workers: the tests decide when records are processed.
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: f.obj}
	globalTierConfigMgr.Tiers[tierExpiryTestTier] = madmin.TierConfig{Version: madmin.TierConfigVer, Type: madmin.S3, Name: tierExpiryTestTier, S3: &madmin.TierS3{}}
	f.s3OK(t, http.MethodPut, "", url.Values{"lifecycle": {""}},
		`<LifecycleConfiguration><Rule><ID>noncurrent</ID><Status>Enabled</Status><Filter></Filter>`+rule+`</Rule></LifecycleConfiguration>`)
	return f
}

// freeVersionVersion is a version of the object. The remote name is only set if its
// content is in the tier.
type freeVersionVersion struct{ id, remote string }

// add writes a version. The kind is a list of words: "tiered" moves the content to
// the tier, "marker" adds a delete marker, "null" is without version ID, and "recent"
// is written an hour ago instead of weeks.
func (f *freeVersionFixture) add(t *testing.T, kind string) freeVersionVersion {
	t.Helper()
	if strings.Contains(kind, "marker") {
		return freeVersionVersion{id: f.putMarker(t)}
	}
	opts := f.nextOpts()
	opts.Versioned = !strings.Contains(kind, "null")
	if strings.Contains(kind, "recent") {
		opts.MTime = UTCNow().Add(-time.Hour)
	}
	v := freeVersionVersion{}
	v.id, _ = f.put(t, opts)
	if !strings.Contains(kind, "tiered") {
		return v
	}
	opts = ObjectOptions{VersionID: v.id, Versioned: true}
	oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, noncurrentLockObject, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.MTime = oi.ModTime
	opts.Transition = TransitionOptions{Status: lifecycle.TransitionPending, Tier: tierExpiryTestTier, ETag: oi.ETag}
	if err = f.obj.TransitionObject(t.Context(), f.bucket, noncurrentLockObject, opts); err != nil {
		t.Fatal(err)
	}
	if oi, err = f.obj.GetObjectInfo(t.Context(), f.bucket, noncurrentLockObject, opts); err != nil {
		t.Fatal(err)
	}
	v.remote = oi.TransitionedObject.Name
	if !f.tier.has(v.remote) {
		t.Fatal("setup: version was not transitioned")
	}
	return v
}

// remove deletes a version through the S3 API.
func (f *noncurrentLockFixture) remove(t *testing.T, versionID string) {
	t.Helper()
	if rec := f.s3(t, http.MethodDelete, noncurrentLockObject, url.Values{"versionId": {versionID}}, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("setup: DELETE of version %s: HTTP %d: %s", versionID, rec.Code, rec.Body.String())
	}
}

func (f *noncurrentLockFixture) get(t *testing.T, versionID string) *httptest.ResponseRecorder {
	t.Helper()
	query := url.Values{}
	if versionID != "" {
		query.Set("versionId", versionID)
	}
	return f.s3(t, http.MethodGet, noncurrentLockObject, query, "")
}

// records returns the number of free versions on a disk.
func (f *freeVersionFixture) records(t *testing.T, diskIdx int) int {
	t.Helper()
	raw, err := f.sets.sets[0].getDisks()[diskIdx].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
	if errors.Is(err, errFileNotFound) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, false)
	if err != nil {
		t.Fatal(err)
	}
	return len(fivs.FreeVersions)
}

// scanAndApply runs the scanner of the first disk, and then the workers on everything
// it has queued. It returns which versions were selected as noncurrent.
func (f *freeVersionFixture) scanAndApply(t *testing.T) (expired, transitioned []string) {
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
	// Healing is random, and not what is tested here.
	cache := dataUsageCache{Info: dataUsageCacheInfo{Name: f.bucket, NextCycle: 1, SkipHealing: true}}
	_, err := f.sets.sets[0].getDisks()[0].NSScanner(t.Context(), cache, updates, madmin.HealNormalScan, nil)
	<-done
	if err != nil {
		t.Fatal(err)
	}

	for range len(queue) {
		op := <-queue
		switch task := op.(type) {
		case noncurrentVersionsTask:
			for _, v := range task.versions {
				expired = append(expired, v.VersionID)
			}
		case freeVersionTask:
		default:
			t.Fatalf("unexpected expiry task %T", op)
		}
		queue <- op
	}
	close(queue)
	globalExpiryState.Worker(queue)
	for range len(globalTransitionState.transitionCh) {
		task := <-globalTransitionState.transitionCh
		transitioned = append(transitioned, task.objInfo.VersionID)
		if err := transitionObject(t.Context(), f.obj, task.objInfo, newLifecycleAuditEvent(task.src, task.event)); err != nil {
			t.Error(err)
		}
	}
	return expired, transitioned
}

// Deleting a tiered version leaves a free version, until its content is removed from
// the tier. It is not a version of the object: the scanner must not take the current
// version for a noncurrent one, or count it, because of a newer free version (#292).
func TestScannerNoncurrentWithFreeVersions(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name string
		rule string
		// Kinds of the versions, oldest first. Those with a "-" are deleted.
		versions []string
		// Indices of the versions that the rule applies to.
		want []int
	}{
		{"local", freeVersionRuleExpire, []string{"local", "-tiered"}, nil},
		{"tiered", freeVersionRuleExpire, []string{"tiered", "-tiered"}, nil},
		{"null", freeVersionRuleExpire, []string{"null", "-tiered"}, nil},
		{"tiered null", freeVersionRuleExpire, []string{"tiered null", "-tiered"}, nil},
		{"deleted null", freeVersionRuleExpire, []string{"-tiered null", "local"}, nil},
		{"several records", freeVersionRuleExpire, []string{"local", "tiered", "-tiered", "-tiered", "-tiered"}, []int{0}},
		{"record in the middle", freeVersionRuleExpire, []string{"local", "-tiered", "local"}, []int{0}},
		{"records at the top and in the middle", freeVersionRuleExpire, []string{"tiered", "-tiered", "tiered", "-tiered"}, []int{0}},
		{"record at the end", freeVersionRuleExpire, []string{"-tiered", "local", "local"}, []int{1}},
		{"marker below the record", freeVersionRuleExpire, []string{"local", "marker", "-tiered"}, []int{0}},
		{"marker above the record", freeVersionRuleExpire, []string{"local", "-tiered", "marker"}, []int{0}},
		{"marker between records", freeVersionRuleExpire, []string{"tiered", "-tiered", "marker", "-tiered"}, []int{0}},
		// The version is noncurrent since an hour. That the deleted version
		// was written long ago must not matter.
		{"recent successor", freeVersionRuleExpire, []string{"local", "-tiered", "recent"}, nil},
		{"no records", freeVersionRuleExpire, []string{"null", "local", "tiered", "local"}, []int{0, 1, 2}},
		{"no records, recent", freeVersionRuleExpire, []string{"local", "recent"}, nil},

		{"retained", freeVersionRuleNewer, []string{"local", "local", "-tiered"}, nil},
		{"retained tiered", freeVersionRuleNewer, []string{"tiered", "tiered", "-tiered", "-tiered"}, nil},
		{"retained with record in the middle", freeVersionRuleNewer, []string{"local", "-tiered", "local", "local", "-tiered"}, []int{0}},
		{"retained without records", freeVersionRuleNewer, []string{"local", "tiered", "local"}, []int{0}},

		{"transition", freeVersionRuleTransition, []string{"local", "-tiered"}, nil},
		{"transition null", freeVersionRuleTransition, []string{"null", "-tiered", "-tiered"}, nil},
		{"transition noncurrent", freeVersionRuleTransition, []string{"local", "-tiered", "local", "-tiered"}, []int{0}},
		{"transition recent successor", freeVersionRuleTransition, []string{"local", "-tiered", "recent"}, nil},
		{"transition without records", freeVersionRuleTransition, []string{"local", "null", "local"}, []int{0, 1}},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFreeVersionFixture(t, b, test.rule)
			versions := make([]freeVersionVersion, len(test.versions))
			for i, kind := range test.versions {
				versions[i] = f.add(t, kind)
			}
			var records int
			var left, want []string
			for i, kind := range test.versions {
				if strings.HasPrefix(kind, "-") {
					f.remove(t, versions[i].id)
					records++
					continue
				}
				if slices.Contains(test.want, i) {
					want = append(want, versions[i].id)
				}
				if !slices.Contains(test.want, i) || test.rule == freeVersionRuleTransition {
					left = append(left, versions[i].id)
				}
			}
			if got := f.records(t, 0); got != records {
				t.Fatalf("setup: %d free versions, want %d", got, records)
			}
			before := f.get(t, "")
			if marker := test.versions[slices.IndexFunc(versions, func(v freeVersionVersion) bool { return v.id == left[len(left)-1] })] == "marker"; marker != (before.Code == http.StatusNotFound) {
				t.Fatalf("setup: GET: HTTP %d: %s", before.Code, before.Body.String())
			}

			expired, transitioned := f.scanAndApply(t)
			got := slices.Concat(expired, transitioned)
			slices.Sort(got)
			slices.Sort(want)
			if !slices.Equal(got, want) {
				t.Errorf("scanner selected versions %v as noncurrent, want %v", got, want)
			}
			// Expired versions can leave new records.
			if expired, _ = f.scanAndApply(t); len(expired) != 0 {
				t.Errorf("next scan selected versions %v as noncurrent", expired)
			}

			f.assertVersions(t, left...)
			after := f.get(t, "")
			if after.Code != before.Code || after.Code == http.StatusOK && after.Body.String() != before.Body.String() ||
				after.Header().Get(xhttp.AmzVersionID) != before.Header().Get(xhttp.AmzVersionID) {
				t.Errorf("GET after the scan: HTTP %d with version %q, want HTTP %d with version %q", after.Code, after.Header().Get(xhttp.AmzVersionID), before.Code, before.Header().Get(xhttp.AmzVersionID))
			}
			for i, v := range versions {
				if v.remote != "" && f.tier.has(v.remote) != slices.Contains(left, v.id) {
					t.Errorf("version %d has content in the tier: %v", i, f.tier.has(v.remote))
				}
				if slices.Contains(left, v.id) && test.versions[i] != "marker" {
					if rec := f.get(t, v.id); rec.Code != http.StatusOK {
						t.Errorf("GET of version %d: HTTP %d: %s", i, rec.Code, rec.Body.String())
					}
				}
			}
			for i := range f.sets.sets[0].getDisks() {
				if got := f.records(t, i); got != 0 {
					t.Errorf("disk %d has %d free versions left", i, got)
				}
			}
		})
	}
}

// Only the split from free versions may change what is known about a version.
func TestGetFileInfoVersionsSplit(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		name     string
		versions []string
		records  int
	}{
		{"without free versions", []string{"null", "local", "marker", "tiered"}, 0},
		{"with free versions", []string{"null", "-tiered", "local", "marker", "-tiered", "tiered", "-tiered"}, 3},
		{"only free versions", []string{"-tiered", "-tiered"}, 2},
	} {
		t.Run(test.name, func(t *testing.T) {
			f := newFreeVersionFixture(t, b, freeVersionRuleExpire)
			versions := make([]freeVersionVersion, len(test.versions))
			for i, kind := range test.versions {
				versions[i] = f.add(t, kind)
			}
			for i, kind := range test.versions {
				if strings.HasPrefix(kind, "-") {
					f.remove(t, versions[i].id)
				}
			}
			raw, err := f.sets.sets[0].getDisks()[0].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
			if err != nil {
				t.Fatal(err)
			}
			parse := func(inclFreeVersions bool) FileInfoVersions {
				fivs, err := getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, inclFreeVersions)
				if err != nil {
					t.Fatal(err)
				}
				return fivs
			}
			stored, err := getAllFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, true)
			if err != nil {
				t.Fatal(err)
			}
			remaining := len(test.versions) - test.records
			all := stored
			all.Versions = slices.Clone(stored.Versions)
			for i := range all.Versions {
				all.Versions[i].NumVersions = remaining
			}
			if got := parse(true); !reflect.DeepEqual(got, all) {
				t.Errorf("all versions: got %+v, want %+v", got, all)
			}

			var want FileInfoVersions
			var successor time.Time
			for _, fi := range stored.Versions {
				if fi.TierFreeVersion() {
					want.FreeVersions = append(want.FreeVersions, fi)
					continue
				}
				if test.records > 0 {
					fi.IsLatest, fi.SuccessorModTime = len(want.Versions) == 0, successor
				}
				fi.NumVersions = remaining
				successor = fi.ModTime
				want.Versions = append(want.Versions, fi)
			}
			got := parse(false)
			if len(got.Versions) != remaining || len(got.FreeVersions) != test.records {
				t.Fatalf("%d versions and %d free versions, want %d and %d", len(got.Versions), len(got.FreeVersions), remaining, test.records)
			}
			for i := range want.Versions {
				if !reflect.DeepEqual(got.Versions[i], want.Versions[i]) {
					t.Errorf("version %d: got %+v, want %+v", i, got.Versions[i], want.Versions[i])
				}
			}
			for i := range want.FreeVersions {
				if !reflect.DeepEqual(got.FreeVersions[i], want.FreeVersions[i]) {
					t.Errorf("free version %d: got %+v, want %+v", i, got.FreeVersions[i], want.FreeVersions[i])
				}
			}
		})
	}
}

// A version that became the current one after the scan must be kept (#292).
func TestScannerNoncurrentCurrentAfterScan(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		for _, null := range []bool{false, true} {
			t.Run(fmt.Sprintf("lock=%v/null=%v", lockEnabled, null), func(t *testing.T) {
				f := b.newFixture(t, lockEnabled)
				oldest, _ := f.put(t, f.nextOpts())
				opts := f.nextOpts()
				opts.Versioned = !null
				version, data := f.put(t, opts)
				latest, _ := f.put(t, f.nextOpts())

				f.scan(t, 0, oldest, version)
				f.remove(t, latest)
				got := f.expireAndReport(t)
				f.assertVersions(t, version)
				if rec := f.get(t, ""); rec.Code != http.StatusOK || rec.Body.String() != data {
					t.Errorf("GET: HTTP %d: %s", rec.Code, rec.Body.String())
				}
				got.assertRemoved(t, oldest)
				got.assertKept(t, version, noncurrentCurrentError)
				got.assertLogged(t, 0, "") // as expected, not a failure

				// It expires once there is a newer version again.
				latest, _ = f.put(t, f.nextOpts())
				f.scan(t, 0, version)
				f.expire()
				f.assertVersions(t, latest)
			})
		}
	}

	t.Run("marker", func(t *testing.T) {
		f := b.newFixture(t, false)
		version, _ := f.put(t, f.nextOpts())
		marker := f.putMarker(t)
		latest, _ := f.put(t, f.nextOpts())
		f.scan(t, 0, version, marker)
		f.remove(t, latest)
		f.expire()
		f.assertVersions(t, marker)
	})

	t.Run("free version", func(t *testing.T) {
		f := newFreeVersionFixture(t, b, freeVersionRuleExpire)
		version, latest := f.add(t, "tiered"), f.add(t, "tiered")
		f.scan(t, 0, version.id)
		f.remove(t, latest.id)
		if f.records(t, 0) != 1 {
			t.Fatal("setup: no free version")
		}
		got := f.expireAndReport(t)
		f.assertVersions(t, version.id)
		got.assertKept(t, version.id, noncurrentCurrentError)
		if rec := f.get(t, ""); rec.Code != http.StatusOK {
			t.Errorf("GET: HTTP %d: %s", rec.Code, rec.Body.String())
		}
	})
}

// A drive that missed the deletion of the latest version hands over the version
// before it. That one must be kept, unless most drives have a newer version.
func TestScannerNoncurrentCurrentOnOtherDisks(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		for missed := 1; missed <= 2; missed++ {
			t.Run(fmt.Sprintf("lock=%v/%d missed the deletion", lockEnabled, missed), func(t *testing.T) {
				f := b.newFixture(t, lockEnabled)
				version, _ := f.put(t, f.nextOpts())
				latest, _ := f.put(t, f.nextOpts())
				restore := f.offline(missed)
				_, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{VersionID: latest, Versioned: true})
				restore()
				if missed == 1 && err != nil {
					t.Fatal(err)
				}
				for i := range 4 {
					if got := len(f.versionsOn(t, i)); got != 1 && i >= missed || got != 2 && i < missed {
						t.Fatalf("setup: disk %d has %d versions", i, got)
					}
				}

				f.scan(t, 0, version)
				got := f.expireAndReport(t)
				for i := range 4 {
					if infos := f.versionsOn(t, i); len(infos) == 0 || infos[len(infos)-1].VersionID != version {
						t.Errorf("disk %d doesn't have the version anymore", i)
					}
				}
				got.assertRemoved(t)
				got.assertKept(t, version, noncurrentCurrentError)
			})
		}

		// This must not delay the expiry until the drive is healed.
		t.Run(fmt.Sprintf("lock=%v/one missed the upload", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			version, _ := f.put(t, f.nextOpts())
			restore := f.offline(1)
			latest, _ := f.put(t, f.nextOpts())
			restore()
			if infos := f.versionsOn(t, 0); len(infos) != 1 || !infos[0].IsLatest {
				t.Fatalf("setup: the first disk has versions %v", infos)
			}
			f.scan(t, 1, version)
			got := f.expireAndReport(t)
			got.assertRemoved(t, version)
			for i := range 4 {
				for _, oi := range f.versionsOn(t, i) {
					if oi.VersionID != latest {
						t.Errorf("disk %d still has version %s", i, oi.VersionID)
					}
				}
			}
		})
	}
}

// While data is moved between pools, the destination can have a version before the
// newer ones. It is noncurrent as long as one pool has a newer version.
func TestScannerNoncurrentCurrentInPools(t *testing.T) {
	for _, lockEnabled := range []bool{true, false} {
		for _, newer := range []bool{true, false} {
			t.Run(fmt.Sprintf("lock=%v/newer=%v", lockEnabled, newer), func(t *testing.T) {
				pools := newNoncurrentPoolFixtures(t, lockEnabled)
				version, latest := mustGetUUID(), mustGetUUID()
				opts, latestOpts := pools[0].nextOpts(), pools[0].nextOpts()
				for _, f := range pools {
					f.putInPool(t, version, opts)
				}
				pools[1].putInPool(t, latest, latestOpts)
				pools[1].scan(t, 0, version)
				if !newer {
					pools[1].remove(t, latest)
				}
				got := pools[1].expireAndReport(t)
				if newer {
					pools[0].assertVersions(t)
					pools[1].assertVersions(t, latest)
					got.assertRemoved(t, version)
					return
				}
				for _, f := range pools {
					f.assertVersions(t, version)
				}
				got.assertRemoved(t)
				got.assertKept(t, version, noncurrentCurrentError)
			})
		}
	}
}

// The check is only for versions that expire as noncurrent. Everybody else can
// still delete the current version, including the rule for delete markers.
func TestScannerNoncurrentOtherDeletes(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			version, _ := f.put(t, f.nextOpts())
			marker := f.putMarker(t)
			f.remove(t, version)
			f.scan(t, 0, marker)
			got := f.expireAndReport(t)
			got.assertRemoved(t, marker)
			f.assertVersions(t)

			older, _ := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())
			_, errs := f.obj.DeleteObjects(t.Context(), f.bucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: current}}}, ObjectOptions{Versioned: true})
			if errs[0] != nil {
				t.Fatal(errs[0])
			}
			f.assertVersions(t, older)
			f.remove(t, older)
			f.assertVersions(t)
		})
	}
}
