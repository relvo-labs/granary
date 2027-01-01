// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// markerDisk runs beforeRead, or afterRead, when a version of a bucket is read.
type markerDisk struct {
	StorageAPI
	bucket, versionID string
	beforeRead        func() error
	afterRead         func()
}

func (d *markerDisk) ReadVersion(ctx context.Context, origvolume, volume, path, versionID string, opts ReadOptions) (FileInfo, error) {
	if volume != d.bucket || versionID != d.versionID {
		return d.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
	}
	if d.beforeRead != nil {
		if err := d.beforeRead(); err != nil {
			return FileInfo{}, err
		}
	}
	if d.afterRead != nil {
		defer d.afterRead()
	}
	return d.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
}

// markerState returns the state of a delete marker in a pool.
func (f *tieredMoveFixture) markerState(t *testing.T, pool int, bucket, object, versionID string) (drives int, status, purge string) {
	t.Helper()
	for _, drive := range f.z.serverPools[pool].sets[0].getDisks() {
		fi, err := drive.ReadVersion(t.Context(), "", bucket, object, versionID, ReadOptions{})
		if err != nil || !fi.Deleted {
			continue
		}
		drives++
		status, purge = fi.ReplicationState.ReplicationStatusInternal, fi.ReplicationState.VersionPurgeStatusInternal
	}
	return drives, status, purge
}

// setMarkerState changes the state of a delete marker in a pool, like replication
// does after a request to the other site, or when the marker is to be removed there.
func (f *tieredMoveFixture) setMarkerState(t *testing.T, pool int, bucket, object string, marker FileInfo, status, purge string) {
	t.Helper()
	if status != "" || purge != "" {
		if _, err := f.z.serverPools[pool].DeleteObject(t.Context(), bucket, object, ObjectOptions{
			VersionID: marker.VersionID, Versioned: true, MTime: marker.ModTime,
			DeleteReplication: ReplicationState{
				ReplicationTimeStamp:       UTCNow(),
				ReplicationStatusInternal:  status,
				Targets:                    replicationStatusesMap(status),
				VersionPurgeStatusInternal: purge,
				PurgeTargets:               versionPurgeStatusesMap(purge),
			},
		}); err != nil {
			t.Fatal(err)
		}
	}
	if n, s, p := f.markerState(t, pool, bucket, object, marker.VersionID); n != 4 || s != status || p != purge {
		t.Fatalf("marker on %d drives of pool %d with status %q and purge status %q, want %q and %q", n, pool, s, p, status, purge)
	}
}

// putMovedMarker stores an object with a delete marker that was moved, but is still
// in the source.
func (f *tieredMoveFixture) putMovedMarker(t *testing.T, decom bool, bucket, object string) (versions []movedVersion, marker FileInfo) {
	t.Helper()
	versions = f.putVersions(t, bucket, object, "local", "marker")
	marker, err := f.drives[0].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	restore := f.replaceDrives(f.source, func(_ int, drive StorageAPI) StorageAPI {
		return &moveDisk{StorageAPI: drive, bucket: bucket, deleteMetadata: errFaultyDisk}
	})
	f.move(t, decom, bucket)
	restore()
	f.assertStored(t, bucket, object, versions[1].id)
	f.assertOnDestination(t, bucket, object, versions[1].id)
	return versions, marker
}

// assertStillDeleted verifies that the marker is complete in the destination and
// that the object can't be read.
func (f *tieredMoveFixture) assertStillDeleted(t *testing.T, bucket, object, versionID string) {
	t.Helper()
	if n, _, _ := f.markerState(t, 0, bucket, object, versionID); n != 4 {
		t.Errorf("the marker is on %d drives of the destination, want 4", n)
	}
	if rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, ""); rec.Code != http.StatusNotFound {
		t.Errorf("GET of the deleted object: HTTP %d with %q", rec.Code, rec.Body)
	}
}

func forEachMove(t *testing.T, fn func(t *testing.T, f *tieredMoveFixture, decom bool)) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		for _, decom := range []bool{true, false} {
			t.Run(fmt.Sprintf("decommission %t", decom), func(t *testing.T) { fn(t, f, decom) })
		}
	})
}

// TestMoveDeleteMarkerStatus verifies that a marker with another replication state
// in the destination is the same one. Moving it again removed it there. The state
// of the destination is kept, unless only the source has one.
func TestMoveDeleteMarkerStatus(t *testing.T) {
	const pending, failed, completed = "arn:a=PENDING;", "arn:a=FAILED;", "arn:a=COMPLETED;"
	type state struct{ status, purge string }
	forEachMove(t, func(t *testing.T, f *tieredMoveFixture, decom bool) {
		for _, tt := range []struct{ source, dest, want state }{
			{state{}, state{completed, ""}, state{completed, ""}},
			{state{}, state{pending, ""}, state{pending, ""}},
			{state{}, state{failed, ""}, state{failed, ""}},
			{state{pending, ""}, state{completed, ""}, state{completed, ""}},
			{state{completed, ""}, state{pending, ""}, state{pending, ""}}, // sent once more
			{state{failed, ""}, state{completed, ""}, state{completed, ""}},
			{state{completed, ""}, state{completed, ""}, state{completed, ""}},
			{state{completed, ""}, state{}, state{}}, // sent once more, also lost by the first move
			{state{pending, ""}, state{}, state{pending, ""}},
			{state{failed, ""}, state{}, state{failed, ""}},
			// The marker is to be removed from the other site, and then here.
			{state{"", pending}, state{}, state{"", pending}},
			{state{completed, pending}, state{}, state{"", pending}},
			{state{completed, failed}, state{completed, ""}, state{completed, failed}},
			{state{}, state{completed, pending}, state{completed, pending}},
			{state{completed, ""}, state{completed, pending}, state{completed, pending}},
			{state{completed, pending}, state{completed, failed}, state{completed, failed}},
			// Several targets
			{state{"arn:a=COMPLETED;arn:b=PENDING;", ""}, state{completed, ""}, state{"arn:a=COMPLETED;arn:b=PENDING;", ""}},
			{state{pending, ""}, state{"arn:b=FAILED;", ""}, state{"arn:a=PENDING;arn:b=FAILED;", ""}},
			{state{"", "arn:a=PENDING;arn:b=PENDING;"}, state{completed, pending}, state{completed, "arn:a=PENDING;arn:b=PENDING;"}},
		} {
			t.Run(fmt.Sprintf("source %q/destination %q", tt.source, tt.dest), func(t *testing.T) {
				bucket, object := f.versions[true], f.object(mustGetUUID())
				_, marker := f.putMovedMarker(t, decom, bucket, object)
				f.setMarkerState(t, f.source, bucket, object, marker, tt.source.status, tt.source.purge)
				f.setMarkerState(t, 0, bucket, object, marker, tt.dest.status, tt.dest.purge)
				if failed := f.move(t, decom, bucket); failed != 0 {
					t.Errorf("%d versions failed", failed)
				}
				f.assertStillDeleted(t, bucket, object, marker.VersionID)
				if _, status, purge := f.markerState(t, 0, bucket, object, marker.VersionID); (state{status, purge}) != tt.want {
					t.Errorf("state %q, want %q", state{status, purge}, tt.want)
				}
				f.assertSourceEmpty(t, bucket, object)
			})
		}
	})
}

// TestMoveDeleteMarkerUnreadable verifies that a marker that can't be read in the
// destination, at all or for a moment, is not taken for a missing one. It was removed.
func TestMoveDeleteMarkerUnreadable(t *testing.T) {
	forEachMove(t, func(t *testing.T, f *tieredMoveFixture, decom bool) {
		for _, failures := range []int64{1, 1 << 30} {
			bucket, object := f.versions[true], f.object(mustGetUUID())
			versions, marker := f.putMovedMarker(t, decom, bucket, object)
			before := f.snapshot(t, bucket, object)
			restore := f.replaceDrives(0, func(_ int, drive StorageAPI) StorageAPI {
				var reads atomic.Int64
				return &markerDisk{StorageAPI: drive, bucket: bucket, versionID: marker.VersionID, beforeRead: func() error {
					if reads.Add(1) <= failures {
						return errDiskNotFound
					}
					return nil
				}}
			})
			failed := f.move(t, decom, bucket)
			restore()
			f.assertStillDeleted(t, bucket, object, marker.VersionID)
			if failures > 1 {
				if decom && failed != 1 {
					t.Errorf("%d versions failed, want 1", failed)
				}
				if after := f.snapshot(t, bucket, object); len(after) == 0 || len(after) != len(before) {
					t.Errorf("the source has %d files, want %d", len(after), len(before))
				}
			}
			if failed := f.move(t, decom, bucket); failed != 0 {
				t.Errorf("%d versions failed later", failed)
			}
			f.assertMoved(t, bucket, object, versions)
		}
	})
}

// TestMoveDeleteMarkerConcurrently verifies that a marker which appears in the
// destination after it was not found there isn't removed again.
func TestMoveDeleteMarkerConcurrently(t *testing.T) {
	forEachMove(t, func(t *testing.T, f *tieredMoveFixture, decom bool) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		versions := f.putVersions(t, bucket, object, "local", "marker")
		marker, err := f.drives[0].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		var once sync.Once
		other := make(chan error, 1)
		restore := f.replaceDrives(0, func(_ int, drive StorageAPI) StorageAPI {
			return &markerDisk{StorageAPI: drive, bucket: bucket, versionID: marker.VersionID, afterRead: func() {
				once.Do(func() { go func() { other <- f.moveMarker(t.Context(), bucket, object, marker) }() })
			}}
		})
		if failed := f.move(t, decom, bucket); failed != 0 {
			t.Errorf("%d versions failed", failed)
		}
		select {
		case err := <-other:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(time.Minute):
			t.Fatal("the marker was not read, or the other move didn't end")
		}
		restore()
		f.assertStillDeleted(t, bucket, object, marker.VersionID)
		f.assertMoved(t, bucket, object, versions)
	})
}

// moveMarker moves a delete marker from the source like decommission and rebalance.
func (f *tieredMoveFixture) moveMarker(ctx context.Context, bucket, object string, marker FileInfo) error {
	versionID := marker.VersionID
	if versionID == "" {
		versionID = nullVersionID
	}
	_, err := f.z.DeleteObject(ctx, bucket, object, ObjectOptions{
		Versioned: true, VersionID: versionID, MTime: marker.ModTime, DeleteReplication: marker.ReplicationState,
		SrcPoolIdx: f.source, DataMovement: true, DeleteMarker: true,
		SkipDecommissioned: true, SkipRebalancing: true, NoAuditLog: true,
	})
	return err
}

// TestMoveDeleteMarkerExisting verifies that moving a marker never removes one
// from the destination, whatever is there.
func TestMoveDeleteMarkerExisting(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		const pending = "arn:a=PENDING;"
		for _, versioned := range []bool{true, false} {
			for _, purge := range []string{"", pending} {
				for _, age := range []time.Duration{-time.Hour, 0, time.Hour} {
					t.Run(fmt.Sprintf("versioned %t/purge status %q/age %v", versioned, purge, age), func(t *testing.T) {
						bucket, object := f.versions[true], f.object(mustGetUUID())
						f.suspendSource(PoolDecommissionInfo{})
						f.upload(t, bucket, object, "content", nil, false)()
						marker := FileInfo{Name: object, Deleted: true, VersionID: mustGetUUID(), ModTime: UTCNow()}
						if !versioned {
							marker.VersionID = ""
						}
						if err := f.moveMarker(t.Context(), bucket, object, marker); err != nil {
							t.Fatal(err)
						}
						stored := marker
						if !versioned {
							stored.VersionID = nullVersionID
						}
						f.setMarkerState(t, 0, bucket, object, stored, "", purge)
						marker.ModTime = marker.ModTime.Add(-age)
						err := f.moveMarker(t.Context(), bucket, object, marker)
						if wantErr := age != 0 && (versioned || purge != ""); (err != nil) != wantErr {
							t.Errorf("error %v, want one: %t", err, wantErr)
						}
						if isErrObjectNotFound(err) || isErrVersionNotFound(err) || isDataMovementOverWriteErr(err) {
							t.Errorf("error %v doesn't count as a failure", err)
						}
						if n, _, got := f.markerState(t, 0, bucket, object, stored.VersionID); n != 4 || got != purge {
							t.Errorf("marker on %d drives with purge status %q, want 4 and %q", n, got, purge)
						}
						if versioned || purge != "" || age <= 0 { // an older null version replaces a newer one, see issue #230
							f.assertStillDeleted(t, bucket, object, stored.VersionID)
						}
					})
				}
			}
		}
	})
}

// TestMoveDeleteMarkerOtherPool verifies that an error of a pool doesn't matter if
// another one has the marker. Otherwise, the pool could have it, and the source is kept.
func TestMoveDeleteMarkerOtherPool(t *testing.T) {
	for _, decom := range []bool{true, false} {
		for _, moved := range []bool{true, false} {
			t.Run(fmt.Sprintf("decommission %t/moved %t", decom, moved), func(t *testing.T) {
				resetTestGlobals()
				f := newTieredMoveFixture(t, newSourcePoolFixture(newPartialUploadFixture(t, newLocalLockFixture(t, 1, 1, 1), 1)))
				bucket, object := f.versions[true], f.object(mustGetUUID())
				var versions []movedVersion
				if moved {
					versions, _ = f.putMovedMarker(t, decom, bucket, object)
				} else {
					versions = f.putVersions(t, bucket, object, "local", "marker")
				}
				f.setPool(1, nil)
				restore := f.replaceDrives(1, func(_ int, drive StorageAPI) StorageAPI {
					// Without space, so that objects are moved to the first pool
					return &markerDisk{StorageAPI: fullDisk{drive}, bucket: bucket, versionID: versions[1].id, beforeRead: func() error { return errDiskNotFound }}
				})
				failed := f.move(t, decom, bucket)
				restore()
				if !moved {
					if decom && failed != 1 {
						t.Errorf("%d versions failed, want 1", failed)
					}
					f.assertStored(t, bucket, object, versions[1].id)
					failed = f.move(t, decom, bucket)
				}
				if failed != 0 {
					t.Errorf("%d versions failed", failed)
				}
				f.assertMoved(t, bucket, object, versions)
			})
		}
	}
}

// TestMoveDeleteMarkerNullObject verifies that a null marker replaces an older null
// version. That was only removed, without storing the marker.
func TestMoveDeleteMarkerNullObject(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		f.suspendSource(PoolDecommissionInfo{})
		for _, object := range []string{f.object(mustGetUUID()), f.object(mustGetUUID()) + "/"} {
			bucket := f.versions[true]
			for _, versioned := range []bool{true, false} {
				if _, err := f.z.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(""), 0, "", ""), ObjectOptions{Versioned: versioned}); err != nil {
					t.Fatal(err)
				}
			}
			marker := FileInfo{Name: object, Deleted: true, ModTime: UTCNow()}
			for range 2 {
				if err := f.moveMarker(t.Context(), bucket, object, marker); err != nil {
					t.Fatal(err)
				}
				if n, _, _ := f.markerState(t, 0, bucket, encodeDirObject(object), nullVersionID); n != 4 {
					t.Errorf("the marker is on %d drives of the destination, want 4", n)
				}
				if rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, ""); rec.Code != http.StatusNotFound {
					t.Errorf("GET of the deleted object: HTTP %d", rec.Code)
				}
			}
		}
	})
}
