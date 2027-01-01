// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
)

// tieredMoveFixture has versions whose content is in a remote tier, in a pool
// that is decommissioned.
type tieredMoveFixture struct {
	*sourcePoolFixture
	tier *memTier
}

func forEachTieredMoveFixture(t *testing.T, fn func(t *testing.T, f *tieredMoveFixture)) {
	forEachSourcePoolFixture(t, func(t *testing.T, sf *sourcePoolFixture) {
		fn(t, newTieredMoveFixture(t, sf))
	})
}

func newTieredMoveFixture(t *testing.T, sf *sourcePoolFixture) *tieredMoveFixture {
	t.Helper()
	f := &tieredMoveFixture{sourcePoolFixture: sf, tier: newMemTier(&opRecorder{})}
	useMemTier(t, f.tier)
	return f
}

// movedVersion is a version of an object. Delete markers have no content.
type movedVersion struct {
	id, content string
	remote      string // name of the content in the tier
}

// putVersions stores versions in the source. A kind is "tiered", "local",
// "marker", or "replica marker" for one that another site has sent.
func (f *tieredMoveFixture) putVersions(t *testing.T, bucket, object string, kinds ...string) (versions []movedVersion) {
	t.Helper()
	f.store(func() {
		for i, kind := range kinds {
			if kind == "marker" {
				rec := f.s3(t, http.MethodDelete, bucket, object, nil, nil, "")
				if rec.Code != http.StatusNoContent {
					t.Fatalf("DELETE: HTTP %d: %s", rec.Code, rec.Body)
				}
				versions = append(versions, movedVersion{id: responseVersion(rec)})
				continue
			}
			if kind == "replica marker" {
				id := mustGetUUID()
				if _, err := f.pool.DeleteObject(t.Context(), bucket, object, ObjectOptions{
					Versioned: true, VersionID: id, DeleteMarker: true, MTime: UTCNow(),
					DeleteReplication: ReplicationState{ReplicaStatus: replication.Replica, ReplicaTimeStamp: UTCNow()},
				}); err != nil {
					t.Fatal(err)
				}
				versions = append(versions, movedVersion{id: id})
				continue
			}
			v := movedVersion{content: fmt.Sprintf("%s %d", kind, i)}
			v.id = responseVersion(f.upload(t, bucket, object, v.content, map[string]string{"x-amz-meta-kind": kind}, false)())
			if kind == "tiered" {
				v.remote = f.transition(t, bucket, object, v.id)
			}
			versions = append(versions, v)
		}
	})
	return versions
}

// transition moves the content of a version to the tier, and returns its name there.
func (f *tieredMoveFixture) transition(t *testing.T, bucket, object, versionID string) string {
	t.Helper()
	opts := ObjectOptions{VersionID: versionID, Versioned: versionID != nullVersionID}
	oi, err := f.z.GetObjectInfo(t.Context(), bucket, object, opts)
	if err != nil {
		t.Fatal(err)
	}
	opts.MTime = oi.ModTime
	opts.Transition = TransitionOptions{Status: lifecycle.TransitionPending, Tier: tierExpiryTestTier, ETag: oi.ETag}
	if err = f.z.TransitionObject(t.Context(), bucket, object, opts); err != nil {
		t.Fatal(err)
	}
	if oi, err = f.z.GetObjectInfo(t.Context(), bucket, object, opts); err != nil {
		t.Fatal(err)
	}
	if !f.tier.has(oi.TransitionedObject.Name) {
		t.Fatal("the version is not in the tier")
	}
	return oi.TransitionedObject.Name
}

// assertReadable verifies that clients can read all versions, and that nothing
// was removed from the tier.
func (f *tieredMoveFixture) assertReadable(t *testing.T, bucket, object string, versions []movedVersion) {
	t.Helper()
	res, err := f.z.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Errorf("list: %v", err)
	}
	var got, want []string
	for _, oi := range res.Objects {
		if oi.TransitionedObject.FreeVersion {
			// Left where a version was stored on too few drives. Its cleanup must
			// not remove the content that is still in use.
			tasks := make(chan expiryOp, 1)
			tasks <- freeVersionTask{ObjectInfo: oi}
			close(tasks)
			(&expiryState{ctx: t.Context(), objAPI: f.z}).Worker(tasks)
			continue
		}
		id := oi.VersionID
		if id == "" {
			id = nullVersionID
		}
		got = append(got, fmt.Sprintf("%s marker %t", id, oi.DeleteMarker))
	}
	for _, v := range slices.Backward(versions) {
		want = append(want, fmt.Sprintf("%s marker %t", v.id, v.content == ""))
		if v.content == "" {
			continue
		}
		f.assertContent(t, bucket, object, v.id, v.content)
		oi, err := f.z.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: v.id})
		if err != nil || oi.TransitionedObject.Name != v.remote || oi.UserDefined["X-Amz-Meta-Kind"] == "" {
			t.Errorf("metadata of %s: %v, %v", v.content, err, oi.UserDefined)
		}
		if v.remote != "" && !f.tier.has(v.remote) {
			t.Errorf("the content of %s was removed from the tier", v.content)
		}
	}
	latest := versions[len(versions)-1]
	rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, "")
	if latest.content == "" && rec.Code != http.StatusNotFound || latest.content != "" && rec.Body.String() != latest.content {
		t.Errorf("GET: HTTP %d with %q, want %q", rec.Code, rec.Body, latest.content)
	}
	if !slices.Equal(got, want) {
		t.Errorf("listed versions %q, want %q", got, want)
	}
	if ops := f.tier.rec.list(); len(ops) != 0 {
		t.Errorf("unexpected requests to the tier: %v", ops)
	}
}

// assertMoved verifies that all versions are complete in the destination, and
// none is in the source.
func (f *tieredMoveFixture) assertMoved(t *testing.T, bucket, object string, versions []movedVersion) {
	t.Helper()
	for _, v := range versions {
		for i, drive := range f.z.serverPools[0].sets[0].getDisks() {
			if _, err := drive.ReadVersion(t.Context(), "", bucket, object, v.id, ReadOptions{}); err != nil {
				t.Errorf("version %q on drive %d of the destination: %v", v.content, i, err)
			}
		}
		if drives := f.drivesWith(t, bucket, object, v.id); len(drives) != 0 {
			t.Errorf("version %q is still on drives %v of the source", v.content, drives)
		}
	}
	f.assertReadable(t, bucket, object, versions)
}

// decommissionItems is like decommission, and returns the number of versions
// that were moved and that failed.
func (f *tieredMoveFixture) decommissionItems(t *testing.T, bucket string) (moved, failed int64) {
	t.Helper()
	failed = f.decommission(t, bucket)
	f.z.poolMetaMutex.Lock()
	defer f.z.poolMetaMutex.Unlock()
	return f.z.poolMeta.Pools[f.source].Decommission.ItemsDecommissioned, failed
}

// runDecommission starts a decommission of the source like the admin API does,
// and returns its final state.
func (f *tieredMoveFixture) runDecommission(t *testing.T) PoolDecommissionInfo {
	t.Helper()
	if len(f.z.decommissionCancelers) != len(f.z.serverPools) {
		f.z.decommissionCancelers = make([]context.CancelFunc, len(f.z.serverPools))
	}
	if err := f.z.StartDecommission(t.Context(), f.source); err != nil {
		t.Fatal(err)
	}
	f.z.doDecommissionInRoutine(t.Context(), f.source)
	f.z.poolMetaMutex.Lock()
	defer f.z.poolMetaMutex.Unlock()
	return *f.z.poolMeta.Pools[f.source].Decommission
}

// moveDisk fails requests that store or remove a version of a bucket.
type moveDisk struct {
	StorageAPI
	bucket         string
	writeMetadata  func() error // for tiered versions
	deleteVersion  error
	deleteMetadata error
	renameMarker   error
}

func (d *moveDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	if dstVolume == d.bucket && d.renameMarker != nil && fi.Deleted {
		return RenameDataResp{}, d.renameMarker
	}
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

func (d *moveDisk) WriteMetadata(ctx context.Context, origvolume, volume, path string, fi FileInfo) error {
	if volume == d.bucket && d.writeMetadata != nil && fi.IsRemote() {
		if err := d.writeMetadata(); err != nil {
			return err
		}
	}
	return d.StorageAPI.WriteMetadata(ctx, origvolume, volume, path, fi)
}

func (d *moveDisk) DeleteVersion(ctx context.Context, volume, path string, fi FileInfo, forceDelMarker bool, opts DeleteOptions) error {
	if volume == d.bucket && d.deleteVersion != nil {
		return d.deleteVersion
	}
	return d.StorageAPI.DeleteVersion(ctx, volume, path, fi, forceDelMarker, opts)
}

func (d *moveDisk) Delete(ctx context.Context, volume, path string, opts DeleteOptions) error {
	if volume == d.bucket && d.deleteMetadata != nil {
		return d.deleteMetadata
	}
	return d.StorageAPI.Delete(ctx, volume, path, opts)
}

// replaceDrives replaces drives of a pool until the returned function is called.
func (f *tieredMoveFixture) replaceDrives(idx int, fn func(i int, drive StorageAPI) StorageAPI) (restore func()) {
	pool := f.z.serverPools[idx]
	prev := pool.sets[0].getDisks()
	f.setDrives(pool, 0, fn)
	return func() { f.setDrives(pool, 0, func(i int, _ StorageAPI) StorageAPI { return prev[i] }) }
}

// failTieredWrites lets n drives of the destination fail to store tiered versions.
func (f *tieredMoveFixture) failTieredWrites(bucket string, n int) (restore func()) {
	return f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
		if i >= n {
			return drive
		}
		return &moveDisk{StorageAPI: drive, bucket: bucket, writeMetadata: func() error { return errFaultyDisk }}
	})
}

type tieredMoveFailure struct {
	name  string
	start func(t *testing.T, f *tieredMoveFixture, bucket, object string) (stop func())
}

// tieredMoveFailures keep a tiered version from being stored in the destination.
var tieredMoveFailures = []tieredMoveFailure{
	{"no pool available", func(_ *testing.T, f *tieredMoveFixture, _, _ string) func() {
		f.setPool(0, &PoolDecommissionInfo{StartTime: UTCNow()})
		return func() { f.setPool(0, nil) }
	}},
	{"no space", func(_ *testing.T, f *tieredMoveFixture, _, _ string) func() {
		return f.replaceDrives(0, func(_ int, drive StorageAPI) StorageAPI { return fullDisk{drive} })
	}},
	{"drives offline", func(_ *testing.T, f *tieredMoveFixture, _, _ string) func() {
		return f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
			if i < 2 {
				return nil
			}
			return drive
		})
	}},
	{"write errors on all drives", func(_ *testing.T, f *tieredMoveFixture, bucket, _ string) func() {
		return f.failTieredWrites(bucket, 4)
	}},
	{"no write quorum with two drives", func(_ *testing.T, f *tieredMoveFixture, bucket, _ string) func() {
		return f.failTieredWrites(bucket, 2)
	}},
	{"no write quorum with one drive", func(_ *testing.T, f *tieredMoveFixture, bucket, _ string) func() {
		return f.failTieredWrites(bucket, 3)
	}},
	{"lock timeout", func(t *testing.T, f *tieredMoveFixture, bucket, object string) func() {
		lk := f.z.newObjectWriteLock(bucket, object)
		lkctx, err := lk.GetLock(t.Context(), globalOperationTimeout)
		if err != nil {
			t.Fatal(err)
		}
		prev := globalOperationTimeout
		globalOperationTimeout = newDynamicTimeout(200*time.Millisecond, 100*time.Millisecond)
		return func() {
			globalOperationTimeout = prev
			lk.Unlock(lkctx)
		}
	}},
}

// TestDecommissionTieredFailure verifies that a tiered version which can't be
// moved is reported as failed and stays in the source, and that it is moved by
// the next decommission (issue #286). It was removed from the source before.
func TestDecommissionTieredFailure(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		for _, failure := range tieredMoveFailures {
			for _, versioned := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/versioned %t", failure.name, versioned), func(t *testing.T) {
					bucket, object := f.versions[versioned], f.object(mustGetUUID())
					versions := f.putVersions(t, bucket, object, "tiered")
					before := f.snapshot(t, bucket, object)

					stop := failure.start(t, f, bucket, object)
					moved, failed := f.decommissionItems(t, bucket)
					stop()
					if moved != 0 || failed != 1 {
						t.Errorf("%d versions were moved and %d failed, want 0 and 1", moved, failed)
					}
					if len(before) == 0 || !maps.Equal(before, f.snapshot(t, bucket, object)) {
						t.Error("the source has changed")
					}
					f.assertReadable(t, bucket, object, versions)

					if moved, failed = f.decommissionItems(t, bucket); moved != 1 || failed != 0 {
						t.Errorf("%d versions were moved and %d failed later, want 1 and 0", moved, failed)
					}
					f.assertMoved(t, bucket, object, versions)
				})
			}
		}
	})
}

// TestDecommissionMixedVersions verifies that an object keeps all its versions
// in the source if only a tiered one can't be moved, and that they are all moved
// in the same order later.
func TestDecommissionMixedVersions(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket := f.versions[true]
		for _, kinds := range [][]string{
			{"tiered", "local"},
			{"local", "tiered"},
			{"local", "tiered", "local"},
			{"local", "marker", "tiered", "marker"},
			{"tiered", "tiered", "local", "marker"},
			{"local", "replica marker", "tiered"},
		} {
			t.Run(fmt.Sprint(kinds), func(t *testing.T) {
				object := f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, kinds...)
				before := f.snapshot(t, bucket, object)

				restore := f.failTieredWrites(bucket, 4)
				first := int64(slices.Index(kinds, "tiered"))
				if moved, failed := f.decommissionItems(t, bucket); moved != first || failed != 1 {
					t.Errorf("%d versions were moved and %d failed, want %d and 1", moved, failed, first)
				}
				restore()
				if !maps.Equal(before, f.snapshot(t, bucket, object)) {
					t.Error("the source has changed")
				}
				f.assertReadable(t, bucket, object, versions)

				if moved, failed := f.decommissionItems(t, bucket); moved != int64(len(kinds)) || failed != 0 {
					t.Errorf("%d versions were moved and %d failed later, want %d and 0", moved, failed, len(kinds))
				}
				f.assertMoved(t, bucket, object, versions)
			})
		}
	})
}

// TestDecommissionTieredRetry verifies that moving a tiered version is tried
// three times, like for other versions.
func TestDecommissionTieredRetry(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		for _, failures := range []int64{0, 1, 2, 3} {
			t.Run(fmt.Sprintf("%d failures", failures), func(t *testing.T) {
				bucket, object := f.versions[true], f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, "tiered")
				var writes atomic.Int64
				restore := f.replaceDrives(0, func(_ int, drive StorageAPI) StorageAPI {
					var n atomic.Int64
					return &moveDisk{StorageAPI: drive, bucket: bucket, writeMetadata: func() error {
						writes.Add(1)
						if n.Add(1) <= failures {
							return errFaultyDisk
						}
						return nil
					}}
				})
				moved, failed := f.decommissionItems(t, bucket)
				restore()
				if got, want := writes.Load(), 4*min(failures+1, 3); got != want {
					t.Errorf("%d writes to 4 drives, want %d", got, want)
				}
				if failures == 3 {
					if moved != 0 || failed != 1 {
						t.Errorf("%d versions were moved and %d failed, want 0 and 1", moved, failed)
					}
					f.assertStored(t, bucket, object, versions[0].id)
					f.assertReadable(t, bucket, object, versions)
					moved, failed = f.decommissionItems(t, bucket)
				}
				if moved != 1 || failed != 0 {
					t.Errorf("%d versions were moved and %d failed, want 1 and 0", moved, failed)
				}
				f.assertMoved(t, bucket, object, versions)
			})
		}
	})
}

// TestDecommissionTieredSkipped verifies that a tiered version which is not found,
// or has no other pool, is skipped as before. It is not a failure, and the source
// keeps it.
func TestDecommissionTieredSkipped(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket := f.versions[true]
		assertSkipped := func(t *testing.T, object string, versions []movedVersion, decommission func()) {
			t.Helper()
			before := f.snapshot(t, bucket, object)
			decommission()
			f.z.poolMetaMutex.Lock()
			if info := f.z.poolMeta.Pools[f.source].Decommission; info != nil && (info.ItemsDecommissioned != 0 || info.ItemsDecommissionFailed != 0) {
				t.Errorf("%d versions were moved and %d failed, want none", info.ItemsDecommissioned, info.ItemsDecommissionFailed)
			}
			f.z.poolMetaMutex.Unlock()
			if !maps.Equal(before, f.snapshot(t, bucket, object)) {
				t.Error("the source has changed")
			}
			f.assertReadable(t, bucket, object, versions)
			if moved, failed := f.decommissionItems(t, bucket); moved != 1 || failed != 0 {
				t.Errorf("%d versions were moved and %d failed later, want 1 and 0", moved, failed)
			}
			f.assertMoved(t, bucket, object, versions)
		}
		for _, err := range []error{errFileNotFound, errFileVersionNotFound} {
			t.Run(err.Error(), func(t *testing.T) {
				object := f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, "tiered")
				assertSkipped(t, object, versions, func() {
					defer f.replaceDrives(0, func(_ int, drive StorageAPI) StorageAPI {
						return &moveDisk{StorageAPI: drive, bucket: bucket, writeMetadata: func() error { return err }}
					})()
					f.decommission(t, bucket)
				})
			})
		}
		t.Run("same pool", func(t *testing.T) {
			object := f.object(mustGetUUID())
			versions := f.putVersions(t, bucket, object, "tiered")
			f.setPool(f.source, nil) // new versions are stored there
			assertSkipped(t, object, versions, func() {
				if err := f.z.decommissionPool(t.Context(), f.source, f.pool, decomBucketInfo{Name: bucket}); err != nil {
					t.Error(err)
				}
			})
		})
	})
}

// TestDecommissionStatus verifies that a decommission is only complete when no
// version was left behind, for every step that can fail, and that it can be
// started again.
func TestDecommissionStatus(t *testing.T) {
	failure := func(name string) func(t *testing.T, f *tieredMoveFixture, bucket, object string) func() {
		return tieredMoveFailures[slices.IndexFunc(tieredMoveFailures, func(failure tieredMoveFailure) bool { return failure.name == name })].start
	}
	onDrives := func(source bool, n int, disk moveDisk) func(t *testing.T, f *tieredMoveFixture, bucket, object string) func() {
		return func(_ *testing.T, f *tieredMoveFixture, bucket, _ string) func() {
			idx := 0
			if source {
				idx = f.source
			}
			return f.replaceDrives(idx, func(i int, drive StorageAPI) StorageAPI {
				if i >= n {
					return drive
				}
				d := disk
				d.StorageAPI, d.bucket = drive, bucket
				return &d
			})
		}
	}
	for _, tt := range []struct {
		name   string
		kinds  []string
		start  func(t *testing.T, f *tieredMoveFixture, bucket, object string) func()
		failed bool
	}{
		{"no failure", []string{"local", "marker", "tiered"}, func(*testing.T, *tieredMoveFixture, string, string) func() { return func() {} }, false},
		{"tiered version", []string{"tiered"}, failure("write errors on all drives"), true},
		{"lock of tiered version", []string{"tiered"}, failure("lock timeout"), true},
		{"delete marker", []string{"local", "marker"}, onDrives(false, 4, moveDisk{deleteVersion: errFaultyDisk}), true},
		{"delete marker on two drives", []string{"local", "marker"}, onDrives(false, 2, moveDisk{deleteVersion: errFaultyDisk}), true},
		{"delete marker after tiered version", []string{"local", "marker", "tiered"}, failure("no write quorum with two drives"), true},
		{"removal from the source", []string{"local", "tiered"}, onDrives(true, 4, moveDisk{deleteMetadata: errFaultyDisk}), true},
		{"removal of deleted object from the source", []string{"tiered", "local", "marker"}, onDrives(true, 4, moveDisk{deleteMetadata: errFaultyDisk}), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
				bucket, object := f.versions[true], f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, tt.kinds...)
				before := f.snapshot(t, bucket, object)
				f.setPool(f.source, nil)
				stop := tt.start(t, f, bucket, object)
				status := f.runDecommission(t)
				stop()
				if status.Failed != tt.failed || status.Complete == tt.failed {
					t.Errorf("failed %t, complete %t, want failed %t", status.Failed, status.Complete, tt.failed)
				}
				if tt.failed {
					if !maps.Equal(before, f.snapshot(t, bucket, object)) {
						t.Error("the source has changed")
					}
					f.assertReadable(t, bucket, object, versions)
					if status = f.runDecommission(t); status.Failed || !status.Complete {
						t.Errorf("failed %t, complete %t later, want it to be complete", status.Failed, status.Complete)
					}
				}
				f.assertMoved(t, bucket, object, versions)
			})
		})
	}
}

// TestDecommissionPartialDeleteMarker verifies that the source keeps a delete
// marker while the other pool has it on too few drives.
func TestDecommissionPartialDeleteMarker(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		versions := f.putVersions(t, bucket, object, "local", "marker")
		before := f.snapshot(t, bucket, object)
		restore := f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
			if i < 2 {
				return &moveDisk{StorageAPI: drive, bucket: bucket, deleteVersion: errFaultyDisk}
			}
			return drive
		})
		if moved, failed := f.decommissionItems(t, bucket); moved != 1 || failed != 1 {
			t.Errorf("%d versions were moved and %d failed, want 1 and 1", moved, failed)
		}
		restore()
		// Healing reports an error if it can't write, but not if drives are offline.
		restore = f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
			if i < 2 {
				return &moveDisk{StorageAPI: drive, bucket: bucket, renameMarker: errFaultyDisk}
			}
			return drive
		})
		if moved, failed := f.decommissionItems(t, bucket); moved != 1 || failed != 1 {
			t.Errorf("%d versions were moved and %d failed again, want 1 and 1", moved, failed)
		}
		restore()
		marker, err := f.drives[0].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		restore = f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
			if i < 2 {
				return nil
			}
			return drive
		})
		if moved, err := f.z.healMovedDeleteMarker(t.Context(), f.source, bucket, marker, versions[1].id); !moved || !isErrWriteQuorum(err) {
			t.Errorf("moved %t with error %v, want no write quorum", moved, err)
		}
		restore()
		if !maps.Equal(before, f.snapshot(t, bucket, object)) {
			t.Error("the source has changed")
		}
		f.assertReadable(t, bucket, object, versions)
		if moved, failed := f.decommissionItems(t, bucket); moved != 2 || failed != 0 {
			t.Errorf("%d versions were moved and %d failed later, want 2 and 0", moved, failed)
		}
		f.assertMoved(t, bucket, object, versions)
	})
}
