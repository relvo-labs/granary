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
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
)

// healFreeVersionFixture is a deployment with background healing, in which
// nothing is removed from the tier unless a test asks for it.
type healFreeVersionFixture struct {
	*tieredMoveFixture
	parity int
}

func newHealFreeVersionFixture(t *testing.T, lf *objectLockFixture, parity int) *healFreeVersionFixture {
	t.Helper()
	pf := newPartialUploadFixture(t, lf, parity)
	f := &healFreeVersionFixture{newTieredMoveFixture(t, newSourcePoolFixture(pf)), parity}

	// The background healing of other tests would take the work.
	prevRoutine, prevExpiry, prevErasure := globalBackgroundHealRoutine, globalExpiryState, globalIsErasure
	t.Cleanup(func() {
		globalBackgroundHealRoutine, globalExpiryState, globalIsErasure = prevRoutine, prevExpiry, prevErasure
	})
	globalIsErasure = true // otherwise the scanner doesn't heal
	globalExpiryState = &expiryState{ctx: t.Context()}
	globalBackgroundHealRoutine = &healRoutine{tasks: make(chan healTask), workers: 1}
	seq := newBgHealSequence()
	setSequence := func(seq *healSequence) (prev *healSequence) {
		globalBackgroundHealState.Lock()
		defer globalBackgroundHealState.Unlock()
		prev = globalBackgroundHealState.healSeqMap[minioReservedBucket]
		if seq == nil {
			delete(globalBackgroundHealState.healSeqMap, minioReservedBucket)
		} else {
			globalBackgroundHealState.healSeqMap[minioReservedBucket] = seq
		}
		return prev
	}
	prevSeq := setSequence(seq)
	t.Cleanup(func() { setSequence(prevSeq) })
	go globalBackgroundHealRoutine.AddWorker(t.Context(), f.z, seq)
	return f
}

func forEachHealFreeVersionFixture(t *testing.T, fn func(t *testing.T, f *healFreeVersionFixture)) {
	resetTestGlobals()
	for _, tt := range []struct{ pools, parity int }{{1, 1}, {1, 2}, {2, 1}, {2, 2}} {
		t.Run(fmt.Sprintf("%d pools with 4 drives and parity %d", tt.pools, tt.parity), func(t *testing.T) {
			fn(t, newHealFreeVersionFixture(t, newLocalLockFixture(t, slices.Repeat([]int{1}, tt.pools)...), tt.parity))
		})
	}
	t.Run("16 drives with parity 4", func(t *testing.T) {
		obj, dirs, err := prepareErasure(t.Context(), 16)
		if err != nil {
			t.Fatal(err)
		}
		prevLayer := newObjectLayerFn()
		t.Cleanup(func() {
			setObjectLayer(prevLayer)
			obj.Shutdown(context.Background())
			removeRoots(dirs)
		})
		setObjectLayer(obj)
		setBatchExpireStorageClass(t, 16, "") // restored at the end
		fn(t, newHealFreeVersionFixture(t, &objectLockFixture{z: obj.(*erasureServerPools)}, 4))
	})
}

// healWays are the ways in which an object is healed after the given drives lost it.
var healWays = []struct {
	name string
	do   func(t *testing.T, f *healFreeVersionFixture, bucket, object string, lost []int)
}{
	{"scanner", func(t *testing.T, f *healFreeVersionFixture, bucket, object string, lost []int) {
		// The scanner of the drive knows the object from the cycle before.
		cache := dataUsageCache{Info: dataUsageCacheInfo{Name: bucket, NextCycle: 1}}
		cache.replace(bucket, "", dataUsageEntry{})
		cache.replace(pathJoin(bucket, object), bucket, dataUsageEntry{Objects: 1})
		updates := make(chan dataUsageEntry, 1)
		done := make(chan struct{})
		go func() {
			defer close(done)
			for range updates {
			}
		}()
		_, err := f.drives[lost[0]].NSScanner(t.Context(), cache, updates, madmin.HealNormalScan, func() bool { return false })
		<-done
		if err != nil {
			t.Error(err)
		}
	}},
	{"replaced drive", func(t *testing.T, f *healFreeVersionFixture, bucket, _ string, lost []int) {
		for _, i := range lost {
			tracker := initHealingTracker(f.drives[i], mustGetUUID())
			tracker.setQueuedBuckets([]BucketInfo{{Name: bucket}})
			if err := f.set.healErasureSet(t.Context(), []string{bucket}, tracker); err != nil {
				t.Error(err)
			}
			if tracker.ItemsFailed != 0 {
				t.Errorf("%d items failed", tracker.ItemsFailed)
			}
			if err := tracker.delete(t.Context()); err != nil {
				t.Error(err)
			}
		}
	}},
	{"admin API", healByAdmin(madmin.HealNormalScan)},
	{"admin API with deep scan", healByAdmin(madmin.HealDeepScan)},
	{"MRF", healByMRF(false, false)},
	{"MRF with deep scan", healByMRF(false, true)},
	{"MRF with list of versions", healByMRF(true, false)},
	{"version", healByVersion(madmin.HealNormalScan)},
	{"version with deep scan", healByVersion(madmin.HealDeepScan)},
}

func healByAdmin(scan madmin.HealScanMode) func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
	return func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
		seq := newHealSequence(t.Context(), bucket, object, "", madmin.HealOpts{Recursive: true, Remove: true, ScanMode: scan}, false)
		if err := seq.healBuckets(f.z); err != nil {
			t.Error(err)
		}
	}
}

func healByMRF(list, deep bool) func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
	return func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
		mrf := newMRFState()
		op := PartialOperation{Bucket: bucket, Object: object, Queued: UTCNow().Add(-time.Minute), BitrotScan: deep}
		for _, id := range f.versionIDs(t, bucket, object) {
			if list {
				u := uuid.Nil
				if id != nullVersionID {
					u = uuid.MustParse(id)
				}
				op.Versions = append(op.Versions, u[:]...)
				continue
			}
			op.VersionID = id
			mrf.addPartialOp(op)
		}
		if list {
			mrf.addPartialOp(op)
		}
		close(mrf.opCh)
		mrf.healRoutine(f.z)
	}
}

func healByVersion(scan madmin.HealScanMode) func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
	return func(t *testing.T, f *healFreeVersionFixture, bucket, object string, _ []int) {
		for _, id := range f.versionIDs(t, bucket, object) {
			if _, err := f.z.HealObject(t.Context(), bucket, object, id, madmin.HealOpts{ScanMode: scan}); err != nil {
				t.Errorf("version %s: %v", id, err)
			}
		}
	}
}

// stored returns what a drive has of an object.
func (f *healFreeVersionFixture) stored(t *testing.T, drive StorageAPI, bucket, object string) (x xlMetaV2) {
	t.Helper()
	raw, err := drive.ReadXL(t.Context(), bucket, object, false)
	if err != nil {
		return x
	}
	if err = x.LoadOrConvert(raw.Buf); err != nil {
		t.Fatal(err)
	}
	return x
}

// headers returns the versions on a drive. The same version has the same header on
// all drives, and the signature includes the metadata of free versions.
func (f *healFreeVersionFixture) headers(t *testing.T, drive StorageAPI, bucket, object string) (headers []string) {
	t.Helper()
	for _, v := range f.stored(t, drive, bucket, object).versions {
		headers = append(headers, v.header.String())
	}
	return headers
}

// versionIDs returns the versions that any drive has, with free versions.
func (f *healFreeVersionFixture) versionIDs(t *testing.T, bucket, object string) (ids []string) {
	t.Helper()
	for _, drive := range f.drives {
		for _, v := range f.stored(t, drive, bucket, object).versions {
			id := uuid.UUID(v.header.VersionID).String()
			if v.header.VersionID == [16]byte{} {
				id = nullVersionID
			}
			if !slices.Contains(ids, id) {
				ids = append(ids, id)
			}
		}
	}
	return ids
}

func (f *healFreeVersionFixture) lose(t *testing.T, bucket, object string, drives ...int) {
	t.Helper()
	for _, i := range drives {
		if err := os.RemoveAll(filepath.Join(f.drives[i].Endpoint().Path, bucket, object)); err != nil {
			t.Fatal(err)
		}
	}
}

// assertDrives verifies that all drives have the same versions.
func (f *healFreeVersionFixture) assertDrives(t *testing.T, bucket, object string, want []string) {
	t.Helper()
	for i, drive := range f.drives {
		if got := f.headers(t, drive, bucket, object); !slices.Equal(got, want) {
			t.Errorf("drive %d has versions\n\t%s\nwant\n\t%s", i, strings.Join(got, "\n\t"), strings.Join(want, "\n\t"))
		}
	}
}

// listed returns the versions in a listing, with free versions, and the response to
// HEAD requests for the object and for all versions.
func (f *healFreeVersionFixture) listed(t *testing.T, bucket, object string) (got []string) {
	t.Helper()
	res, err := f.z.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Error(err)
	}
	for _, oi := range res.Objects {
		got = append(got, fmt.Sprintf("%s: marker %t, latest %t, %d versions, free version %+v", oi.VersionID, oi.DeleteMarker, oi.IsLatest, oi.NumVersions, oi.TransitionedObject))
		rec := f.s3(t, http.MethodHead, bucket, object, url.Values{"versionId": {oi.VersionID}}, nil, "")
		got = append(got, fmt.Sprintf("HEAD version: %d", rec.Code))
	}
	rec := f.s3(t, http.MethodHead, bucket, object, nil, nil, "")
	return append(got, fmt.Sprintf("HEAD: %d %s", rec.Code, responseVersion(rec)))
}

// cleanUp does what the scanner of a drive does for the free versions there.
func (f *healFreeVersionFixture) cleanUp(t *testing.T, drive int, bucket, object string) (n int) {
	t.Helper()
	raw, err := f.drives[drive].ReadXL(t.Context(), bucket, object, false)
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, bucket, object, false)
	if err != nil {
		t.Fatal(err)
	}
	tasks := make(chan expiryOp, len(fivs.FreeVersions))
	for _, fi := range fivs.FreeVersions {
		tasks <- freeVersionTask{ObjectInfo: fi.ToObjectInfo(bucket, object, true)}
	}
	close(tasks)
	(&expiryState{ctx: t.Context(), objAPI: f.z}).Worker(tasks)
	return len(fivs.FreeVersions)
}

// assertNoFreeVersions verifies that a cleanup is complete.
func (f *healFreeVersionFixture) assertNoFreeVersions(t *testing.T, bucket, object string) {
	t.Helper()
	for idx := range f.z.serverPools {
		if n := f.freeVersions(t, idx, bucket, object); n != 0 {
			t.Errorf("pool %d still has %d free versions", idx, n)
		}
	}
}

// healScenario has an object with free versions.
type healScenario struct {
	bucket, object string
	left, deleted  []movedVersion
}

// putScenario stores versions and deletes some of them. The first one is the null
// version of a versioned bucket if its kind is "null".
func (f *healFreeVersionFixture) putScenario(t *testing.T, versioned bool, kinds []string, deleted ...int) (s healScenario) {
	t.Helper()
	s.bucket, s.object = f.versions[versioned], f.object(mustGetUUID())
	var versions []movedVersion
	if strings.HasPrefix(kinds[0], "null") {
		f.store(func() { f.putNull(t, s.bucket, s.object, "null version") })
		v := movedVersion{id: nullVersionID, content: "null version"}
		if kinds[0] == "null tiered" {
			v.remote = f.transition(t, s.bucket, s.object, nullVersionID)
		}
		versions, kinds = append(versions, v), kinds[1:]
	}
	versions = append(versions, f.putVersions(t, s.bucket, s.object, kinds...)...)
	for i, v := range versions {
		if !slices.Contains(deleted, i) {
			s.left = append(s.left, v)
			continue
		}
		s.deleted = append(s.deleted, v)
		if versioned || len(versions) == 1 { // otherwise it was replaced
			f.removeVersion(t, s.bucket, s.object, v.id)
		}
	}
	f.assertVersions(t, s.bucket, s.object, s.left)
	if n := f.freeVersions(t, f.source, s.bucket, s.object); n != len(f.drives)*len(deleted) {
		t.Fatalf("%d free versions on %d drives, want %d for each", n, len(f.drives), len(deleted))
	}
	return s
}

// lostDrives are the drives that can lose an object without losing the object.
func (f *healFreeVersionFixture) lostDrives() [][]int {
	lost := [][]int{{0}, {len(f.drives) - 1}}
	if f.parity > 1 {
		lost = append(lost, f.drivesOf(f.parity, true), f.drivesOf(f.parity, false))
	}
	return lost
}

// TestHealFreeVersion verifies that healing restores the record of content to be
// removed from a tier as it was. It was stored as a delete marker, which hid older
// versions, and the record was lost (issue #290).
func TestHealFreeVersion(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, tt := range []struct {
			versioned bool
			kinds     []string
			deleted   []int
		}{
			{true, []string{"local", "tiered"}, []int{1}},
			{true, []string{"local", "tiered", "local"}, []int{1}},
			{true, []string{"tiered", "tiered", "tiered"}, []int{0, 2}},
			{true, []string{"tiered"}, []int{0}},
			{true, []string{"tiered", "marker"}, []int{0}},
			{true, []string{"local", "tiered", "marker"}, []int{1}},
			{true, []string{"local", "marker", "tiered"}, []int{2}},
			{true, []string{"null", "tiered"}, []int{1}},
			{true, []string{"null tiered", "local"}, []int{0}},
			{false, []string{"tiered"}, []int{0}},
			{false, []string{"tiered", "local"}, []int{0}},
		} {
			t.Run(fmt.Sprintf("versioned %t/%v without %v", tt.versioned, tt.kinds, tt.deleted), func(t *testing.T) {
				s := f.putScenario(t, tt.versioned, tt.kinds, tt.deleted...)
				want, listed := f.headers(t, f.drives[0], s.bucket, s.object), f.listed(t, s.bucket, s.object)
				assertSame := func(t *testing.T) {
					t.Helper()
					f.assertDrives(t, s.bucket, s.object, want)
					f.assertVersions(t, s.bucket, s.object, s.left)
					if got := f.listed(t, s.bucket, s.object); !slices.Equal(got, listed) {
						t.Errorf("listed\n\t%s\nwant\n\t%s", strings.Join(got, "\n\t"), strings.Join(listed, "\n\t"))
					}
				}
				assertSame(t)

				for _, way := range healWays {
					for _, lost := range f.lostDrives() {
						if !t.Run(fmt.Sprintf("%s/drives %v", way.name, lost), func(t *testing.T) {
							f.lose(t, s.bucket, s.object, lost...)
							way.do(t, f, s.bucket, s.object, lost)
							assertSame(t)
							way.do(t, f, s.bucket, s.object, lost) // changes nothing
							assertSame(t)
						}) {
							s = f.putScenario(t, tt.versioned, tt.kinds, tt.deleted...)
							want, listed = f.headers(t, f.drives[0], s.bucket, s.object), f.listed(t, s.bucket, s.object)
						}
					}
				}

				t.Run("dry run", func(t *testing.T) {
					f.lose(t, s.bucket, s.object, 0)
					before := f.snapshot(t, s.bucket, s.object)
					f.healBucket(t, s.bucket, madmin.HealOpts{DryRun: true, Remove: true})
					if !maps.Equal(before, f.snapshot(t, s.bucket, s.object)) {
						t.Error("the dry run has changed the drives")
					}
					healByAdmin(madmin.HealNormalScan)(t, f, s.bucket, s.object, nil)
				})

				// All drives are replaced, one after another.
				for i := range f.drives {
					f.lose(t, s.bucket, s.object, i)
					healByAdmin(madmin.HealNormalScan)(t, f, s.bucket, s.object, nil)
				}
				assertSame(t)

				// The cleanup can start on any drive.
				if n := f.cleanUp(t, len(f.drives)-1, s.bucket, s.object); n != len(s.deleted) {
					t.Errorf("%d free versions to clean up, want %d", n, len(s.deleted))
				}
				for _, v := range s.deleted {
					if f.tier.has(v.remote) {
						t.Errorf("the content of %s is still in the tier", v.content)
					}
				}
				f.assertNoFreeVersions(t, s.bucket, s.object)
				f.assertVersions(t, s.bucket, s.object, s.left)
			})
		}
	})
}

// TestHealFreeVersionSharedContent verifies that a restored record doesn't remove
// content that another version uses.
func TestHealFreeVersionSharedContent(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		original := f.putVersions(t, bucket, object, "tiered")[0]
		src, err := f.z.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: original.id})
		if err != nil {
			t.Fatal(err)
		}
		src.metadataOnly, src.versionOnly = true, true // as if only the metadata is changed
		oi, err := f.set.CopyObject(t.Context(), bucket, object, bucket, object, src,
			ObjectOptions{VersionID: original.id, Versioned: true}, ObjectOptions{Versioned: true, MTime: UTCNow()})
		if err != nil {
			t.Fatal(err)
		}
		shared := movedVersion{id: oi.VersionID, content: original.content, remote: original.remote}
		f.removeVersion(t, bucket, object, original.id)
		want := f.headers(t, f.drives[0], bucket, object)
		for i := range f.drives {
			f.lose(t, bucket, object, i)
			healByAdmin(madmin.HealNormalScan)(t, f, bucket, object, nil)
			if n := f.cleanUp(t, i, bucket, object); n != 1 {
				t.Errorf("%d free versions on drive %d, want 1", n, i)
			}
		}
		f.assertDrives(t, bucket, object, want)
		f.assertVersions(t, bucket, object, []movedVersion{shared})

		f.removeVersion(t, bucket, object, shared.id)
		f.cleanUp(t, 0, bucket, object)
		if f.tier.has(shared.remote) {
			t.Error("the content is still in the tier")
		}
		f.assertNoFreeVersions(t, bucket, object)
	})
}

// olderNode is a drive of a node with a release that stores free versions as delete
// markers when healing.
type olderNode struct{ StorageAPI }

func (d olderNode) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	if fi.Deleted {
		if err := d.DeleteVersion(ctx, dstVolume, dstPath, FileInfo{Volume: dstVolume, Name: dstPath, VersionID: fi.VersionID}, false, DeleteOptions{}); err != nil && !IsErr(err, errFileNotFound, errFileVersionNotFound) {
			return RenameDataResp{}, err
		}
		fi = plainMarker(fi)
	}
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

// plainMarker returns the delete marker that earlier releases stored for fi.
func plainMarker(fi FileInfo) FileInfo {
	marker := FileInfo{Volume: fi.Volume, Name: fi.Name, VersionID: fi.VersionID, Deleted: true, ModTime: fi.ModTime, Erasure: fi.Erasure}
	marker.SetHealing()
	return marker
}

// TestHealFreeVersionBesideMarker verifies that a delete marker that an earlier
// release stored in place of the record is neither copied to other drives, nor
// replaces the record there.
func TestHealFreeVersionBesideMarker(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, way := range healWays {
			for _, first := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/marker on first drive %t", way.name, first), func(t *testing.T) {
					s := f.putScenario(t, true, []string{"local", "tiered"}, 1)
					want := f.headers(t, f.drives[0], s.bucket, s.object)
					marker, lost := 0, len(f.drives)-1
					if !first {
						marker, lost = lost, marker
					}
					free, err := f.drives[marker].ReadVersion(t.Context(), "", s.bucket, s.object, f.versionIDs(t, s.bucket, s.object)[0], ReadOptions{})
					if err != nil || !free.TierFreeVersion() {
						t.Fatalf("no free version: %v, %v", free, err)
					}
					if _, err = (olderNode{f.drives[marker]}).RenameData(t.Context(), minioMetaTmpBucket, mustGetUUID(), free, s.bucket, s.object, RenameOptions{}); err != nil {
						t.Fatal(err)
					}
					if v := f.stored(t, f.drives[marker], s.bucket, s.object).versions; len(v) != 2 || v[0].header.Type != DeleteType || v[0].header.FreeVersion() {
						t.Fatalf("no delete marker: %v", v)
					}

					f.lose(t, s.bucket, s.object, lost)
					way.do(t, f, s.bucket, s.object, []int{lost})
					f.assertDrives(t, s.bucket, s.object, want)
					f.assertVersions(t, s.bucket, s.object, s.left)
					f.cleanUp(t, lost, s.bucket, s.object)
					if f.tier.has(s.deleted[0].remote) {
						t.Error("the content is still in the tier")
					}
					f.assertNoFreeVersions(t, s.bucket, s.object)
				})
			}
		}
	})
}

// TestHealFreeVersionMixedReleases verifies that no drive of an upgraded node loses
// the record while other nodes still have an earlier release. Their drives get a
// delete marker, until the record is cleaned up or they are upgraded.
func TestHealFreeVersionMixedReleases(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, clean := range []bool{true, false} {
			t.Run(fmt.Sprintf("cleanup before upgrade %t", clean), func(t *testing.T) {
				s := f.putScenario(t, true, []string{"local", "tiered"}, 1)
				want := f.headers(t, f.drives[0], s.bucket, s.object)
				f.setDrives(f.pool, f.set.setIndex, func(i int, drive StorageAPI) StorageAPI {
					if i == 0 {
						return olderNode{drive}
					}
					return drive
				})
				upgrade := func() {
					f.setDrives(f.pool, f.set.setIndex, func(_ int, drive StorageAPI) StorageAPI {
						if old, ok := drive.(olderNode); ok {
							return old.StorageAPI
						}
						return drive
					})
				}
				defer upgrade()
				for i := range f.drives {
					f.lose(t, s.bucket, s.object, i)
					for range 2 {
						healByAdmin(madmin.HealNormalScan)(t, f, s.bucket, s.object, nil)
					}
				}

				// A node with an earlier release can also do the healing. It sends the
				// marker if its own drive has one.
				free, err := f.drives[1].ReadVersion(t.Context(), "", s.bucket, s.object, f.versionIDs(t, s.bucket, s.object)[0], ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if _, err = f.drives[1].RenameData(t.Context(), minioMetaTmpBucket, mustGetUUID(), plainMarker(free), s.bucket, s.object, RenameOptions{}); err != nil {
					t.Fatal(err)
				}
				for i, drive := range f.drives[1:] {
					if got := f.headers(t, drive, s.bucket, s.object); !slices.Equal(got, want) {
						t.Errorf("drive %d has versions %q, want %q", i+1, got, want)
					}
				}
				f.assertContent(t, s.bucket, s.object, s.left[0].id, s.left[0].content)

				if !clean {
					upgrade()
					healByAdmin(madmin.HealNormalScan)(t, f, s.bucket, s.object, nil)
					f.assertDrives(t, s.bucket, s.object, want)
				}
				f.cleanUp(t, 1, s.bucket, s.object)
				if f.tier.has(s.deleted[0].remote) {
					t.Error("the content is still in the tier")
				}
				f.assertNoFreeVersions(t, s.bucket, s.object)
				f.assertVersions(t, s.bucket, s.object, s.left)
			})
		}
	})
}

// TestAddFreeVersionFromFileInfo verifies that a free version is stored as it was
// read, also after it was sent to another node, and that nothing else is added.
func TestAddFreeVersionFromFileInfo(t *testing.T) {
	for _, remoteVersion := range []string{"", mustGetUUID(), "none"} {
		object := xlMetaV2Object{ModTime: UTCNow().UnixNano(), MetaSys: map[string][]byte{
			metaTierStatus: []byte("complete"), metaTierName: []byte("TIER"), metaTierObjName: []byte("remote"), metaTierVersionID: []byte(remoteVersion),
		}}
		if remoteVersion == "none" {
			delete(object.MetaSys, metaTierVersionID)
		}
		var deleted FileInfo
		deleted.SetTierFreeVersionID(mustGetUUID())
		free, ok := object.InitFreeVersion(deleted)
		if !ok {
			t.Fatal("no free version")
		}
		var from xlMetaV2
		if err := from.addVersion(free); err != nil {
			t.Fatal(err)
		}
		fi, err := free.ToFileInfo("bucket", "object", true)
		if err != nil {
			t.Fatal(err)
		}
		fi.SetHealing()
		msg, err := fi.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		var received FileInfo
		if _, err = received.UnmarshalMsg(msg); err != nil {
			t.Fatal(err)
		}

		var to xlMetaV2
		for range 2 { // new, and in place of the same one
			if err = to.AddVersion(received); err != nil {
				t.Fatal(err)
			}
			got, err := to.getIdx(0)
			if err != nil {
				t.Fatal(err)
			}
			if len(to.versions) != 1 || to.versions[0].header != from.versions[0].header || fmt.Sprintf("%q", got.DeleteMarker.MetaSys) != fmt.Sprintf("%q", free.DeleteMarker.MetaSys) {
				t.Errorf("stored %v with %q, want %v with %q", to.versions[0].header, got.DeleteMarker.MetaSys, from.versions[0].header, free.DeleteMarker.MetaSys)
			}
			// A delete marker with the same ID is not a real one.
			if err = to.AddVersion(plainMarker(received)); err != nil {
				t.Fatal(err)
			}
			if to.versions[0].header != from.versions[0].header {
				t.Error("the free version was replaced by a delete marker")
			}
		}

		// A real delete marker is stored without metadata, and replaces versions.
		marker := FileInfo{VersionID: mustGetUUID(), Deleted: true, ModTime: UTCNow(), Metadata: map[string]string{metaTierName: "TIER"}}
		for range 2 {
			if err = to.AddVersion(marker); err != nil {
				t.Fatal(err)
			}
			if got, err := to.getIdx(0); err != nil || len(to.versions) != 2 || got.FreeVersion() || len(got.DeleteMarker.MetaSys) != 0 {
				t.Errorf("%d versions, marker %v, %v", len(to.versions), got, err)
			}
		}
	}
}
