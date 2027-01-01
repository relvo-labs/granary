// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

// sourcePoolFixture has two pools. Objects are in the second one, from which
// they are moved to the first one.
type sourcePoolFixture struct {
	*partialUploadFixture
	source int
}

func forEachSourcePoolFixture(t *testing.T, fn func(t *testing.T, f *sourcePoolFixture)) {
	forEachPartialUploadFixture(t, func(t *testing.T, pf *partialUploadFixture) {
		if len(pf.z.serverPools) == 1 {
			t.Skip("needs several pools")
		}
		fn(t, newSourcePoolFixture(pf))
	})
}

func newSourcePoolFixture(pf *partialUploadFixture) *sourcePoolFixture {
	f := &sourcePoolFixture{partialUploadFixture: pf, source: len(pf.z.serverPools) - 1}
	for idx, pool := range f.z.serverPools[:f.source] {
		if idx > 0 {
			f.setPool(idx, &PoolDecommissionInfo{StartTime: UTCNow()}) // not used
			continue
		}
		f.setDrives(pool, 0, func(_ int, drive StorageAPI) StorageAPI {
			if full, ok := drive.(fullDisk); ok {
				return full.StorageAPI
			}
			return drive
		})
	}
	return f
}

func (f *sourcePoolFixture) setPool(idx int, info *PoolDecommissionInfo) {
	f.z.poolMetaMutex.Lock()
	defer f.z.poolMetaMutex.Unlock()
	f.z.poolMeta.Pools[idx].Decommission = info
}

// store runs fn while uploads go to the source.
func (f *sourcePoolFixture) store(fn func()) {
	f.setPool(0, &PoolDecommissionInfo{StartTime: UTCNow()})
	f.setPool(f.source, nil)
	fn()
	f.setPool(0, nil)
}

// sourceStates are the states in which a pool is not written to.
var sourceStates = []struct {
	name string
	info PoolDecommissionInfo
}{
	{"decommissioning", PoolDecommissionInfo{}},
	{"failed", PoolDecommissionInfo{Failed: true}},
	{"canceled", PoolDecommissionInfo{Canceled: true}},
}

func (f *sourcePoolFixture) suspendSource(info PoolDecommissionInfo) {
	info.StartTime = UTCNow()
	f.setPool(f.source, &info)
}

// decommission moves the bucket and returns how many versions failed.
func (f *sourcePoolFixture) decommission(t *testing.T, bucket string) int64 {
	t.Helper()
	f.suspendSource(PoolDecommissionInfo{})
	if err := f.z.decommissionPool(t.Context(), f.source, f.pool, decomBucketInfo{Name: bucket}); err != nil {
		t.Error(err)
	}
	f.z.poolMetaMutex.Lock()
	defer f.z.poolMetaMutex.Unlock()
	return f.z.poolMeta.Pools[f.source].Decommission.ItemsDecommissionFailed
}

func (f *sourcePoolFixture) rebalance(t *testing.T, bucket string) {
	t.Helper()
	f.setPool(f.source, nil)
	stats := make([]*rebalanceStats, len(f.z.serverPools))
	for idx := range stats {
		stats[idx] = &rebalanceStats{InitCapacity: 1 << 50, Info: rebalanceInfo{StartTime: UTCNow()}}
	}
	stats[f.source].Participating, stats[f.source].Info.Status = true, rebalStarted
	f.z.rebalMu.Lock()
	f.z.rebalMeta = &rebalanceMeta{PercentFreeGoal: 10, PoolStats: stats}
	f.z.rebalMu.Unlock()
	defer func() {
		f.z.rebalMu.Lock()
		f.z.rebalMeta = nil
		f.z.rebalMu.Unlock()
	}()
	if err := f.z.rebalanceBucket(t.Context(), bucket, f.source); err != nil {
		t.Error(err)
	}
}

// healBucket heals like the admin API does, which lists the objects.
func (f *sourcePoolFixture) healBucket(t *testing.T, bucket string, opts madmin.HealOpts) {
	t.Helper()
	opts.Recursive = true
	if err := f.z.HealObjects(t.Context(), bucket, "", opts, func(bucket, object, versionID string, scan madmin.HealScanMode) error {
		opts.ScanMode = scan
		_, err := f.z.HealObject(t.Context(), bucket, object, versionID, opts)
		return err
	}); err != nil {
		t.Errorf("heal: %v", err)
	}
}

// inPool returns whether the version can be read from a pool.
func (f *sourcePoolFixture) inPool(t *testing.T, idx int, bucket, object, versionID string) bool {
	t.Helper()
	_, err := f.z.serverPools[idx].GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: versionID})
	return err == nil
}

// storedVersions has the content of the complete versions of an object.
type storedVersions struct {
	object   string
	complete map[string]string
	latest   string // content of the last complete version
	dangling string
}

// sourceVersions are versions of an object, of which one is dangling.
var sourceVersions = [][]string{
	{"dangling"},
	{"old", "dangling"},
	{"old", "dangling", "new"},
}

func (f *sourcePoolFixture) put(t *testing.T, bucket string, versions []string, left ...int) storedVersions {
	t.Helper()
	s := storedVersions{object: f.object(mustGetUUID()), complete: make(map[string]string)}
	f.store(func() {
		for _, content := range versions {
			id := responseVersion(f.upload(t, bucket, s.object, content, nil, false)())
			f.assertStored(t, bucket, s.object, id)
			if content == "dangling" {
				s.dangling = id
				continue
			}
			s.complete[id], s.latest = content, content
		}
		f.makeDangling(t, bucket, s.object, s.dangling, left...)
	})
	return s
}

// assertUsable verifies that the dangling version is gone, that the others can
// be read, and that the object can be changed.
func (f *sourcePoolFixture) assertUsable(t *testing.T, bucket string, s storedVersions) {
	t.Helper()
	if drives := f.drivesWith(t, bucket, s.object, s.dangling); len(drives) != 0 {
		t.Errorf("the dangling version is still on drives %v", drives)
	}
	for id, content := range s.complete {
		f.assertContent(t, bucket, s.object, id, content)
	}
	rec := f.s3(t, http.MethodGet, bucket, s.object, nil, nil, "")
	if s.latest == "" && rec.Code != http.StatusNotFound || s.latest != "" && (rec.Code != http.StatusOK || rec.Body.String() != s.latest) {
		t.Errorf("GET: HTTP %d with %q, want %q", rec.Code, rec.Body, s.latest)
	}
	if rec = f.s3(t, http.MethodDelete, bucket, s.object, url.Values{"versionId": {s.dangling}}, nil, ""); rec.Code != http.StatusNoContent {
		t.Errorf("DELETE version: HTTP %d: %s", rec.Code, rec.Body)
	}
	if rec = f.s3(t, http.MethodPut, bucket, s.object, nil, nil, "after"); rec.Code != http.StatusOK {
		t.Errorf("PUT: HTTP %d: %s", rec.Code, rec.Body)
	}
	f.assertContent(t, bucket, s.object, responseVersion(rec), "after")
}

// TestMoveWithDanglingVersion verifies that a dangling version isn't counted as
// failed, and doesn't keep other versions of the object from being moved. Reading
// the source doesn't remove it, as this has no lock (issue #283). The other
// versions are only removed from the source by the next run. Until then, a
// decommission finds them when it checks the pool at its end, and has to be
// repeated.
func TestMoveWithDanglingVersion(t *testing.T) {
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		bucket := f.versions[true]
		for _, versions := range sourceVersions {
			for _, left := range [][]int{{0, 1}, {2, 3}} {
				for _, decom := range []bool{true, false} {
					t.Run(fmt.Sprintf("decommission %t %v on drives %v", decom, versions, left), func(t *testing.T) {
						s := f.put(t, bucket, versions, left...)
						// Versions stay in the source until a run skips none of them.
						for range 2 {
							if !decom {
								f.rebalance(t, bucket)
							} else if failed := f.decommission(t, bucket); failed != 0 {
								t.Errorf("%d versions failed", failed)
							}
							for id, content := range s.complete {
								if !f.inPool(t, 0, bucket, s.object, id) {
									t.Errorf("%s was not moved", content)
								}
							}
						}
						for id, content := range s.complete {
							if f.inPool(t, f.source, bucket, s.object, id) {
								t.Errorf("%s is still in the source", content)
							}
						}
						f.assertUsable(t, bucket, s)
					})
				}
			}
		}
	})
}

// TestDanglingVersionInSuspendedPool verifies that requests and healing get rid
// of a dangling version in a pool that is, or was, decommissioned.
func TestDanglingVersionInSuspendedPool(t *testing.T) {
	type request struct {
		name string
		do   func(t *testing.T, f *sourcePoolFixture, bucket string, s storedVersions) *httptest.ResponseRecorder
	}
	s3 := func(method string, version bool) func(t *testing.T, f *sourcePoolFixture, bucket string, s storedVersions) *httptest.ResponseRecorder {
		return func(t *testing.T, f *sourcePoolFixture, bucket string, s storedVersions) *httptest.ResponseRecorder {
			query := url.Values{}
			if version {
				query.Set("versionId", s.dangling)
			}
			return f.s3(t, method, bucket, s.object, query, nil, "")
		}
	}
	requests := []request{
		{"GET", s3(http.MethodGet, false)},
		{"GET version", s3(http.MethodGet, true)},
		{"HEAD", s3(http.MethodHead, false)},
		{"PUT", s3(http.MethodPut, false)},
		{"DELETE version", s3(http.MethodDelete, true)},
		{"heal", func(t *testing.T, f *sourcePoolFixture, bucket string, s storedVersions) *httptest.ResponseRecorder {
			f.healBucket(t, bucket, madmin.HealOpts{Remove: true})
			return nil
		}},
	}
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		bucket := f.versions[true]
		for _, state := range sourceStates {
			for _, versions := range sourceVersions {
				for _, request := range requests {
					t.Run(fmt.Sprintf("%s/%v/%s", state.name, versions, request.name), func(t *testing.T) {
						s := f.put(t, bucket, versions, 0, 1)
						f.suspendSource(state.info)
						rec := request.do(t, f, bucket, s)
						if rec != nil {
							if rec.Code == http.StatusServiceUnavailable {
								// What background healing does then.
								if request.name == "GET" || request.name == "HEAD" || request.name == "PUT" {
									f.healCandidates(t, bucket, s.object, "")
								} else {
									f.healCandidates(t, bucket, s.object, s.dangling)
								}
								rec = request.do(t, f, bucket, s)
							}
							if rec.Code == http.StatusServiceUnavailable {
								t.Errorf("HTTP %d after healing: %s", rec.Code, rec.Body)
							}
							if request.name == "PUT" && rec.Code == http.StatusOK {
								if !f.inPool(t, 0, bucket, s.object, responseVersion(rec)) {
									t.Error("the upload is not in the other pool")
								}
								s.complete[responseVersion(rec)], s.latest = "", ""
								if got := f.s3(t, http.MethodGet, bucket, s.object, nil, nil, ""); got.Code != http.StatusOK || got.Body.Len() != 0 {
									t.Errorf("GET: HTTP %d with %q, want the upload", got.Code, got.Body)
								}
								return
							}
						}
						// A request for another version doesn't look at the dangling one.
						if drives := f.drivesWith(t, bucket, s.object, s.dangling); s.latest == "new" && request.name != "heal" && len(drives) != 0 {
							f.healCandidates(t, bucket, s.object, s.dangling)
						}
						f.assertUsable(t, bucket, s)
					})
				}
			}
		}
	})
}

// TestHealSuspendedPool verifies that healing only removes dangling versions in
// a pool that is decommissioned. It writes nothing else there, and a dry run or
// a drive that can't tell changes nothing.
func TestHealSuspendedPool(t *testing.T) {
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		bucket := f.versions[true]
		heal := func(t *testing.T, s storedVersions, opts madmin.HealOpts) {
			t.Helper()
			f.healBucket(t, bucket, opts)
			for id := range s.complete {
				if _, err := f.z.HealObject(t.Context(), bucket, s.object, id, opts); err != nil {
					t.Errorf("heal: %v", err)
				}
			}
		}
		for _, scan := range []madmin.HealScanMode{madmin.HealNormalScan, madmin.HealDeepScan} {
			t.Run(fmt.Sprintf("repairable scan %d", scan), func(t *testing.T) {
				s := f.put(t, bucket, sourceVersions[2], 0, 1)
				for id := range s.complete {
					f.makeDangling(t, bucket, s.object, id, 1, 2, 3) // not dangling
				}
				f.suspendSource(PoolDecommissionInfo{})
				heal(t, s, madmin.HealOpts{Remove: true, ScanMode: scan})
				for id := range s.complete {
					if drives := f.drivesWith(t, bucket, s.object, id); !slices.Equal(drives, []int{1, 2, 3}) {
						t.Errorf("a version is on drives %v, want those before", drives)
					}
				}
				f.assertUsable(t, bucket, s)

				f.setPool(f.source, nil)
				heal(t, s, madmin.HealOpts{Remove: true, ScanMode: scan})
				for id := range s.complete {
					f.assertStored(t, bucket, s.object, id)
				}
			})
		}
		t.Run("dry run", func(t *testing.T) {
			s := f.put(t, bucket, sourceVersions[2], 0, 1)
			f.suspendSource(PoolDecommissionInfo{})
			before := f.snapshot(t, bucket, s.object)
			heal(t, s, madmin.HealOpts{Remove: true, DryRun: true})
			if after := f.snapshot(t, bucket, s.object); fmt.Sprint(before) != fmt.Sprint(after) {
				t.Error("the dry run changed the drives")
			}
			heal(t, s, madmin.HealOpts{Remove: true})
			f.assertUsable(t, bucket, s)
		})
		t.Run("data missing", func(t *testing.T) {
			s := f.put(t, bucket, sourceVersions[2], 0, 1)
			var broken string
			f.store(func() { // large enough to have its own files
				broken = responseVersion(f.upload(t, bucket, s.object, string(make([]byte, 2<<20)), nil, false)())
			})
			for _, drive := range f.drives[:2] {
				fi, err := drive.ReadVersion(t.Context(), "", bucket, s.object, broken, ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if err = drive.Delete(t.Context(), bucket, pathJoin(s.object, fi.DataDir), DeleteOptions{Recursive: true}); err != nil {
					t.Fatal(err)
				}
			}
			f.suspendSource(PoolDecommissionInfo{Failed: true})
			heal(t, s, madmin.HealOpts{Remove: true})
			if drives := f.drivesWith(t, bucket, s.object, broken); len(drives) != 0 {
				t.Errorf("the version without data is still on drives %v", drives)
			}
			f.assertUsable(t, bucket, s)
		})
		t.Run("drive offline", func(t *testing.T) {
			s := f.put(t, bucket, sourceVersions[2], 0, 1)
			f.setDrives(f.pool, f.set.setIndex, func(i int, drive StorageAPI) StorageAPI {
				if i == 3 {
					return nil
				}
				return f.drives[i]
			})
			if failed := f.decommission(t, bucket); failed == 0 {
				t.Error("the decommission doesn't report that it can't read the version")
			}
			heal(t, s, madmin.HealOpts{Remove: true})
			if drives := f.drivesWith(t, bucket, s.object, s.dangling); !slices.Equal(drives, []int{0, 1}) {
				t.Errorf("the version is on drives %v, but it is unknown if it is dangling", drives)
			}
			f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI { return f.drives[i] })
			if failed := f.decommission(t, bucket); failed != 0 {
				t.Errorf("%d versions failed with all drives", failed)
			}
			for id, content := range s.complete {
				if !f.inPool(t, 0, bucket, s.object, id) {
					t.Errorf("%s was not moved", content)
				}
			}
			f.assertUsable(t, bucket, s)
		})
		// A pool can be taken away once it is decommissioned. Healing the others
		// must not fail or wait because of it.
		t.Run("pool offline", func(t *testing.T) {
			f.setPool(f.source, &PoolDecommissionInfo{Complete: true})
			rec := f.s3(t, http.MethodPut, bucket, f.object(mustGetUUID()), nil, nil, "data")
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
			}
			f.setDrives(f.pool, f.set.setIndex, func(int, StorageAPI) StorageAPI { return nil })
			defer f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI { return f.drives[i] })
			start := time.Now()
			healed := 0
			if err := f.z.HealObjects(t.Context(), bucket, "", madmin.HealOpts{Recursive: true, Remove: true}, func(bucket, object, versionID string, _ madmin.HealScanMode) error {
				healed++
				_, err := f.z.HealObject(t.Context(), bucket, object, versionID, madmin.HealOpts{Remove: true})
				return err
			}); err != nil {
				t.Errorf("heal: %v", err)
			}
			if took := time.Since(start); healed == 0 || took > 20*time.Second {
				t.Errorf("healed %d versions in %v", healed, took)
			}
		})
	})
}

// TestHealWithSuspendedPoolOffline verifies that healing doesn't wait for the lock
// in a pool whose drives can't tell if a version is dangling. The nodes that grant
// the lock may be gone with the drives.
func TestHealWithSuspendedPoolOffline(t *testing.T) {
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		if len(f.nodes) == 0 {
			t.Skip("needs several nodes")
		}
		bucket := f.versions[true]
		dangling := f.put(t, bucket, sourceVersions[1], 0, 1)
		f.suspendSource(PoolDecommissionInfo{Complete: true})
		moved := f.object(mustGetUUID())
		rec := f.s3(t, http.MethodPut, bucket, moved, nil, nil, "data")
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
		}

		for name, online := range map[string]int{"pool": 0, "some drives": 2} {
			for _, version := range [][2]string{{moved, responseVersion(rec)}, {dangling.object, dangling.dangling}} {
				t.Run(fmt.Sprintf("%s offline, dangling %t", name, version[0] == dangling.object), func(t *testing.T) {
					down := 0
					for _, locker := range f.pool.erasureLockers[f.set.setIndex] {
						if !slices.Contains(f.z.serverPools[0].erasureLockers[0], locker) {
							locker.(*lockTestNode).down.Store(true)
							defer locker.(*lockTestNode).down.Store(false)
							down++
						}
					}
					if down <= len(f.drives)/2 {
						t.Fatalf("%d nodes are down, the lock can still be granted", down)
					}
					f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI {
						if i < online {
							return f.drives[i]
						}
						return nil
					})
					defer f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI { return f.drives[i] })

					healed := make(chan error, 1)
					go func() {
						_, err := f.z.HealObject(t.Context(), bucket, version[0], version[1], madmin.HealOpts{Remove: true})
						healed <- err
					}()
					select {
					case err := <-healed:
						if err != nil {
							t.Errorf("heal: %v", err)
						}
					case <-time.After(10 * time.Second):
						t.Error("healing waits for the lock")
					}
				})
			}
		}
		if drives := f.drivesWith(t, bucket, dangling.object, dangling.dangling); !slices.Equal(drives, []int{0, 1}) {
			t.Errorf("the version is on drives %v, but it was unknown if it is dangling", drives)
		}
	})
}

// TestHealReportsActivePool verifies that healing reports the drives of the pool
// that it repaired, and not those of a decommissioned one that comes first.
func TestHealReportsActivePool(t *testing.T) {
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		var id string
		f.store(func() { id = responseVersion(f.upload(t, bucket, object, "data", nil, false)()) })
		f.makeDangling(t, bucket, object, id, 1, 2, 3) // not dangling

		f.setPool(0, &PoolDecommissionInfo{StartTime: UTCNow(), Complete: true})
		for setIdx := range f.z.serverPools[0].sets {
			f.setDrives(f.z.serverPools[0], setIdx, func(int, StorageAPI) StorageAPI { return nil })
		}
		result, err := f.z.HealObject(t.Context(), bucket, object, id, madmin.HealOpts{Remove: true})
		if err != nil {
			t.Fatal(err)
		}
		f.assertStored(t, bucket, object, id)
		if len(result.After.Drives) != len(f.drives) {
			t.Fatalf("got %d drives, want %d", len(result.After.Drives), len(f.drives))
		}
		endpoints := f.set.getEndpoints()
		for i, drive := range result.After.Drives {
			if drive.Endpoint != endpoints[i].String() || drive.State != madmin.DriveStateOk {
				t.Errorf("drive %d: %s is %s, want %s to be repaired", i, drive.Endpoint, drive.State, endpoints[i])
			}
		}
	})
}

// TestMoveKeepsPartialUpload verifies that a version isn't taken for a dangling
// one if its upload is not finished when the object is moved.
func TestMoveKeepsPartialUpload(t *testing.T) {
	forEachSourcePoolFixture(t, func(t *testing.T, f *sourcePoolFixture) {
		bucket := f.versions[true]
		for _, decom := range []bool{true, false} {
			for _, overwrite := range []bool{true, false} {
				t.Run(fmt.Sprintf("decommission %t overwrite %t", decom, overwrite), func(t *testing.T) {
					object := f.object(mustGetUUID())
					want := make(map[string]string)
					var id string
					uploaded := make(chan *httptest.ResponseRecorder, 1)
					var paused *pausedUpload
					f.store(func() {
						if overwrite {
							want[responseVersion(f.upload(t, bucket, object, "old", nil, false)())] = "old"
						}
						paused = f.pauseUpload(bucket, object, 0, 1)
						go func() { uploaded <- f.upload(t, bucket, object, "new", nil, false)() }()
						for range 2 {
							select {
							case id = <-paused.stored:
							case <-time.After(time.Minute):
								t.Fatal("the upload didn't store the object")
							}
						}
					})
					want[id] = "new"

					moved := make(chan int64, 1)
					go func() {
						if decom {
							moved <- f.decommission(t, bucket)
							return
						}
						f.rebalance(t, bucket)
						moved <- 0
					}()
					time.Sleep(300 * time.Millisecond) // enough to read the version
					if drives := f.drivesWith(t, bucket, object, id); !slices.Equal(drives, []int{0, 1}) {
						t.Errorf("the version is on drives %v during the upload", drives)
					}
					close(paused.resume)
					if rec := <-uploaded; rec.Code != http.StatusOK || responseVersion(rec) != id {
						t.Errorf("upload: HTTP %d: %s", rec.Code, rec.Body)
					}
					if failed := <-moved; failed != 0 {
						t.Errorf("%d versions failed", failed)
					}
					for id, content := range want {
						f.assertContent(t, bucket, object, id, content)
						if !f.inPool(t, 0, bucket, object, id) {
							t.Errorf("%s was not moved", content)
						}
					}
				})
			}
		}
	})
}

// TestBackgroundHealingOfDanglingVersion verifies that a request fails only until
// background healing has removed a dangling version, which the request can't do
// itself. It runs in its own process, because the background routines of other
// tests would take the work.
func TestBackgroundHealingOfDanglingVersion(t *testing.T) {
	const env = "_GRANARY_TEST_BACKGROUND_HEALING"
	replicatedDelete := func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder {
		return mpReplicaDo(t, f.router, http.MethodDelete, makeTestTargetURL("", bucket, object, url.Values{"versionId": {versionID}}), nil, replicaDeleteHeader(false), f.cred)
	}
	s3 := func(method string, version bool) func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder {
		return func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder {
			query := url.Values{}
			if version {
				query.Set("versionId", versionID)
			}
			return f.s3(t, method, bucket, object, query, nil, "")
		}
	}
	for _, tt := range []struct {
		name      string
		pools     []int
		suspended bool
		request   func(t *testing.T, f *partialUploadFixture, bucket, object, versionID string) *httptest.ResponseRecorder
		want      int
	}{
		{"GET", []int{1, 1}, false, s3(http.MethodGet, false), http.StatusOK},
		{"GET from decommissioned pool", []int{1, 1}, true, s3(http.MethodGet, false), http.StatusOK},
		{"HEAD from decommissioned pool", []int{1, 1}, true, s3(http.MethodHead, false), http.StatusOK},
		{"PUT with decommissioned pool", []int{1, 1}, true, s3(http.MethodPut, false), http.StatusOK},
		{"DELETE from decommissioned pool", []int{1, 1}, true, s3(http.MethodDelete, true), http.StatusNoContent},
		// Replication must not remove anything before Object Lock is checked.
		{"replicated delete", []int{1}, false, replicatedDelete, http.StatusNoContent},
		{"replicated delete in several pools", []int{1, 1}, false, replicatedDelete, http.StatusNoContent},
		{"replicated delete in decommissioned pool", []int{1, 1}, true, replicatedDelete, http.StatusNoContent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if os.Getenv(env) != tt.name {
				if os.Getenv(env) != "" {
					t.Skip("another process")
				}
				cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBackgroundHealingOfDanglingVersion$", "-test.v", "-test.timeout=2m")
				cmd.Env = append(os.Environ(), env+"="+tt.name)
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Errorf("%v\n%s", err, out)
				}
				return
			}
			resetTestGlobals()
			f := newPartialUploadFixture(t, newLocalLockFixture(t, tt.pools...), 1)
			bucket, object := f.versions[true], f.object(mustGetUUID())
			old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
			versionID := f.putDangling(t, bucket, object, 0, 1)
			if tt.suspended {
				f.setDrives(f.z.serverPools[0], 0, func(_ int, drive StorageAPI) StorageAPI { return drive.(fullDisk).StorageAPI })
				f.z.poolMetaMutex.Lock()
				f.z.poolMeta.Pools[f.set.poolIndex].Decommission = &PoolDecommissionInfo{StartTime: UTCNow(), Failed: true}
				f.z.poolMetaMutex.Unlock()
			}
			rec := tt.request(t, f, bucket, object, versionID)
			if rec.Code != http.StatusServiceUnavailable {
				t.Errorf("HTTP %d before healing: %s", rec.Code, rec.Body)
			}
			for start := time.Now(); rec.Code == http.StatusServiceUnavailable && time.Since(start) < 15*time.Second; {
				time.Sleep(100 * time.Millisecond)
				rec = tt.request(t, f, bucket, object, versionID)
			}
			if rec.Code != tt.want {
				t.Errorf("HTTP %d, want %d: %s", rec.Code, tt.want, rec.Body)
			}
			if drives := f.drivesWith(t, bucket, object, versionID); len(drives) != 0 {
				t.Errorf("the dangling version is still on drives %v", drives)
			}
			f.assertStored(t, bucket, object, old)
			f.assertContent(t, bucket, object, old, "old")
		})
	}
}
