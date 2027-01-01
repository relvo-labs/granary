// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"testing"
)

// TestRebalanceDeleteMarkerAgain verifies that a repeated rebalance keeps delete
// markers that the other pool already has. It removed them there.
func TestRebalanceDeleteMarkerAgain(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket := f.versions[true]
		for _, kinds := range [][]string{
			{"local", "marker"},
			{"local", "marker", "local"},
			{"local", "replica marker"},
			{"local", "marker", "marker"},
		} {
			t.Run(fmt.Sprint(kinds), func(t *testing.T) {
				object := f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, kinds...)
				restore := f.replaceDrives(f.source, func(_ int, drive StorageAPI) StorageAPI {
					return &moveDisk{StorageAPI: drive, bucket: bucket, deleteMetadata: errFaultyDisk}
				})
				for range 2 {
					f.rebalance(t, bucket)
					for _, v := range versions {
						f.assertStored(t, bucket, object, v.id)
						f.assertOnDestination(t, bucket, object, v.id)
					}
				}
				restore()
				f.rebalance(t, bucket)
				f.assertMoved(t, bucket, object, versions)
			})
		}
		t.Run("partial", func(t *testing.T) {
			object := f.object(mustGetUUID())
			versions := f.putVersions(t, bucket, object, "local", "marker")
			for _, disk := range []moveDisk{{deleteVersion: errFaultyDisk}, {renameMarker: errFaultyDisk}} {
				restore := f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
					if i >= 2 {
						return drive
					}
					d := disk
					d.StorageAPI, d.bucket = drive, bucket
					return &d
				})
				f.rebalance(t, bucket)
				restore()
				f.assertStored(t, bucket, object, versions[1].id) // no write quorum in the other pool
			}
			f.rebalance(t, bucket)
			f.assertMoved(t, bucket, object, versions)
		})
	})
}

func (f *tieredMoveFixture) assertOnDestination(t *testing.T, bucket, object, versionID string) {
	t.Helper()
	for i, drive := range f.z.serverPools[0].sets[0].getDisks() {
		if _, err := drive.ReadVersion(t.Context(), "", bucket, object, versionID, ReadOptions{}); err != nil {
			t.Errorf("version %s on drive %d of the destination: %v", versionID, i, err)
		}
	}
}

// TestRebalanceDeleteMarkerPools verifies that neither the marker in the source
// nor one in a pool that isn't written to counts as moved.
func TestRebalanceDeleteMarkerPools(t *testing.T) {
	resetTestGlobals()
	f := newTieredMoveFixture(t, newSourcePoolFixture(newPartialUploadFixture(t, newLocalLockFixture(t, 1, 1, 1), 1)))
	bucket, object := f.versions[true], f.object(mustGetUUID())
	versions := f.putVersions(t, bucket, object, "local", "marker")
	marker, err := f.drives[0].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// The source, whose rebalance was stopped, and a pool with a canceled decommission.
	f.setPool(f.source, nil)
	f.setPool(1, &PoolDecommissionInfo{Canceled: true})
	for i, drive := range f.z.serverPools[1].sets[0].getDisks() {
		fi, err := f.drives[i].ReadVersion(t.Context(), "", bucket, object, versions[0].id, ReadOptions{ReadData: true})
		if err != nil {
			t.Fatal(err)
		}
		for _, fi := range []FileInfo{fi, marker} {
			if err = drive.WriteMetadata(t.Context(), "", bucket, object, fi); err != nil {
				t.Fatal(err)
			}
		}
	}
	if moved, err := f.z.healMovedDeleteMarker(t.Context(), bucket, marker, versions[1].id); moved || err != nil {
		t.Errorf("moved %t, error %v, want neither", moved, err)
	}
	for range 2 {
		f.rebalance(t, bucket)
		for _, v := range versions {
			f.assertOnDestination(t, bucket, object, v.id)
		}
		if drives := f.drivesWith(t, bucket, object, versions[1].id); len(drives) != 0 {
			t.Errorf("the marker is still on drives %v of the source", drives)
		}
		for i, drive := range f.z.serverPools[1].sets[0].getDisks() {
			if _, err := drive.ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{}); err != nil {
				t.Errorf("the pool that isn't written to has changed on drive %d: %v", i, err)
			}
		}
	}
}
