// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
)

// removeVersion deletes a version through the S3 API. If it is tiered, the
// server keeps a free version until the content is removed from the tier.
func (f *tieredMoveFixture) removeVersion(t *testing.T, bucket, object, versionID string) {
	t.Helper()
	rec := f.s3(t, http.MethodDelete, bucket, object, url.Values{"versionId": {versionID}}, nil, "")
	if rec.Code != http.StatusNoContent {
		t.Fatalf("DELETE version: HTTP %d: %s", rec.Code, rec.Body)
	}
}

// freeVersions returns how many free versions the drives of a pool have.
func (f *tieredMoveFixture) freeVersions(t *testing.T, pool int, bucket, object string) (n int) {
	t.Helper()
	for _, drive := range f.z.serverPools[pool].sets[0].getDisks() {
		raw, err := drive.ReadXL(t.Context(), bucket, object, false)
		if errors.Is(err, errFileNotFound) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		fivs, err := getFileInfoVersions(raw.Buf, bucket, object, false)
		if err != nil {
			t.Fatal(err)
		}
		n += len(fivs.FreeVersions)
	}
	return n
}

// assertVersions verifies what clients can list and read, apart from free versions.
func (f *tieredMoveFixture) assertVersions(t *testing.T, bucket, object string, versions []movedVersion) {
	t.Helper()
	res, err := f.z.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Errorf("list: %v", err)
	}
	var got, want []string
	for _, oi := range res.Objects {
		if !oi.TransitionedObject.FreeVersion {
			id := oi.VersionID
			if id == "" {
				id = nullVersionID
			}
			got = append(got, fmt.Sprintf("%s marker %t", id, oi.DeleteMarker))
		}
	}
	for _, v := range slices.Backward(versions) {
		want = append(want, fmt.Sprintf("%s marker %t", v.id, v.content == ""))
		if v.content != "" {
			f.assertContent(t, bucket, object, v.id, v.content)
		}
		if v.remote != "" && !f.tier.has(v.remote) {
			t.Errorf("the content of %s was removed from the tier", v.content)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("listed versions %q, want %q", got, want)
	}
	rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, "")
	if len(versions) == 0 || versions[len(versions)-1].content == "" {
		if rec.Code != http.StatusNotFound {
			t.Errorf("GET: HTTP %d with %q, want none", rec.Code, rec.Body)
		}
	} else if latest := versions[len(versions)-1]; rec.Code != http.StatusOK || rec.Body.String() != latest.content {
		t.Errorf("GET: HTTP %d with %q, want %q", rec.Code, rec.Body, latest.content)
	}
}

// assertSourceEmpty verifies that nothing of the object is left in the source.
func (f *tieredMoveFixture) assertSourceEmpty(t *testing.T, bucket, object string) {
	t.Helper()
	if files := f.snapshot(t, bucket, object); len(files) != 0 {
		t.Errorf("%d files are still in the source", len(files))
	}
}

// move decommissions or rebalances the bucket, and returns how many versions of
// a decommission failed.
func (f *tieredMoveFixture) move(t *testing.T, decom bool, bucket string) int64 {
	t.Helper()
	if decom {
		return f.decommission(t, bucket)
	}
	f.rebalance(t, bucket)
	return 0
}

// TestMoveFreeVersion verifies that the record of a deleted version whose content
// must still be removed from a tier is no delete marker in the other pool, which
// hid older versions (issue #288). The content is removed as by the scanner.
func TestMoveFreeVersion(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		for _, tt := range []struct {
			kinds     []string
			deleted   []int
			versioned bool
		}{
			{[]string{"local", "tiered"}, []int{1}, true},
			{[]string{"tiered", "local"}, []int{0}, true},
			{[]string{"local", "tiered", "local"}, []int{1}, true},
			{[]string{"local", "tiered", "tiered"}, []int{1}, true},
			{[]string{"local", "tiered", "tiered"}, []int{2}, true},
			{[]string{"tiered"}, []int{0}, true},
			{[]string{"tiered", "tiered"}, []int{0, 1}, true},
			{[]string{"tiered", "marker"}, []int{0}, true},
			{[]string{"local", "tiered", "marker"}, []int{1}, true},
			{[]string{"local", "marker", "tiered"}, []int{2}, true},
			{[]string{"tiered"}, []int{0}, false},
			{[]string{"tiered", "local"}, []int{0}, false}, // replaced by the upload
		} {
			for _, decom := range []bool{true, false} {
				t.Run(fmt.Sprintf("decommission %t/versioned %t/%v without %v", decom, tt.versioned, tt.kinds, tt.deleted), func(t *testing.T) {
					bucket, object := f.versions[tt.versioned], f.object(mustGetUUID())
					f.tier.rec.ops = nil
					versions := f.putVersions(t, bucket, object, tt.kinds...)
					var left, deleted []movedVersion
					for i, v := range versions {
						if !slices.Contains(tt.deleted, i) {
							left = append(left, v)
							continue
						}
						deleted = append(deleted, v)
						if tt.versioned || len(versions) == 1 {
							f.removeVersion(t, bucket, object, v.id)
						}
					}
					f.assertVersions(t, bucket, object, left)
					if n := f.freeVersions(t, f.source, bucket, object); n != 4*len(deleted) {
						t.Fatalf("%d free versions on 4 drives, want %d", n, 4*len(deleted))
					}

					// A delete marker without other versions is not moved.
					if !slices.ContainsFunc(left, func(v movedVersion) bool { return v.content != "" }) {
						left = nil
					}
					for range 2 {
						if failed := f.move(t, decom, bucket); failed != 0 {
							t.Errorf("%d versions failed", failed)
						}
						f.assertVersions(t, bucket, object, left)
						for _, v := range deleted {
							if f.tier.has(v.remote) {
								t.Errorf("the content of the deleted %s is still in the tier", v.content)
							}
							if rec := f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {v.id}}, nil, ""); tt.versioned && rec.Code != http.StatusNotFound {
								t.Errorf("the deleted version: HTTP %d", rec.Code)
							}
						}
						if ops := f.tier.rec.list(); len(ops) != len(deleted) {
							t.Errorf("requests to the tier: %v, want %d", ops, len(deleted))
						}
						for idx := range f.z.serverPools {
							if n := f.freeVersions(t, idx, bucket, object); n != 0 {
								t.Errorf("pool %d still has free versions on %d drives", idx, n)
							}
						}
						// Rebalancing doesn't move tiered versions.
						if decom || !slices.ContainsFunc(left, func(v movedVersion) bool { return v.remote != "" }) {
							f.assertSourceEmpty(t, bucket, object)
						}
					}
				})
			}
		}
	})
}

// TestMoveFreeVersionFailure verifies that the record stays in the source as long
// as the content can't be removed from the tier.
func TestMoveFreeVersionFailure(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		for _, failure := range []struct {
			name  string
			start func() (stop func())
		}{
			{"tier offline", func() func() {
				f.tier.setRemoveErr(errors.New("injected remote failure"))
				return func() { f.tier.setRemoveErr(nil) }
			}},
			{"tier removed", func() func() {
				prev := globalTierConfigMgr
				globalTierConfigMgr = NewTierConfigMgr()
				return func() { globalTierConfigMgr = prev }
			}},
		} {
			for _, kinds := range [][]string{{"tiered"}, {"local", "tiered"}} {
				for _, decom := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/decommission %t/%v", failure.name, decom, kinds), func(t *testing.T) {
						bucket, object := f.versions[true], f.object(mustGetUUID())
						versions := f.putVersions(t, bucket, object, kinds...)
						last := len(versions) - 1
						deleted, versions := versions[last], versions[:last]
						f.removeVersion(t, bucket, object, deleted.id)
						before := f.snapshot(t, bucket, object)

						stop := failure.start()
						for range 2 {
							if failed := f.move(t, decom, bucket); decom && failed != 1 {
								t.Errorf("%d versions failed, want 1", failed)
							}
							if !maps.Equal(before, f.snapshot(t, bucket, object)) {
								t.Error("the source has changed")
							}
							f.assertVersions(t, bucket, object, versions)
							if !f.tier.has(deleted.remote) {
								t.Error("the content was removed from the tier")
							}
						}
						stop()

						if failed := f.move(t, decom, bucket); failed != 0 {
							t.Errorf("%d versions failed later", failed)
						}
						f.assertVersions(t, bucket, object, versions)
						f.assertSourceEmpty(t, bucket, object)
						if f.tier.has(deleted.remote) {
							t.Error("the content is still in the tier")
						}
					})
				}
			}
		}
	})
}

// TestMoveSharedTierContent verifies that the record neither removes content that
// another version uses, nor keeps the decommission from being completed.
func TestMoveSharedTierContent(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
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
		if n := f.freeVersions(t, f.source, bucket, object); n != 4 {
			t.Fatalf("free versions on %d drives, want 4", n)
		}

		f.rebalance(t, bucket) // doesn't move tiered versions
		f.assertVersions(t, bucket, object, []movedVersion{shared})
		f.assertStored(t, bucket, object, shared.id)

		status := f.runDecommission(t)
		if status.Failed || !status.Complete {
			t.Errorf("failed %t, complete %t", status.Failed, status.Complete)
		}
		f.assertMoved(t, bucket, object, []movedVersion{shared})
		f.assertSourceEmpty(t, bucket, object)

		// The content is removed with the last version.
		f.setPool(f.source, nil)
		f.removeVersion(t, bucket, object, shared.id)
		f.setPool(0, nil)
		if n := f.freeVersions(t, 0, bucket, object); n != 4 {
			t.Errorf("free versions on %d drives of the destination, want 4", n)
		}
	})
}

// TestMoveFreeVersionLifecycle verifies that the record doesn't make the version
// before it noncurrent. It was not moved then, but removed from the source.
func TestMoveFreeVersionLifecycle(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		prev := globalExpiryState
		t.Cleanup(func() { globalExpiryState = prev })
		globalExpiryState = &expiryState{ctx: t.Context()} // nothing is expired in the background
		bucket := f.versions[true]
		meta, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		if meta.lifecycleConfig, err = lifecycle.ParseLifecycleConfig(strings.NewReader(tierExpiryExpireNoncurrent)); err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		for _, decom := range []bool{true, false} {
			t.Run(fmt.Sprintf("decommission %t", decom), func(t *testing.T) {
				object := f.object(mustGetUUID())
				var versions []movedVersion
				f.store(func() {
					for i, content := range []string{"valid", "deleted"} {
						oi, err := f.z.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""),
							ObjectOptions{Versioned: true, MTime: UTCNow().Add(time.Duration(i-96) * time.Hour)})
						if err != nil {
							t.Fatal(err)
						}
						versions = append(versions, movedVersion{id: oi.VersionID, content: content})
					}
					versions[1].remote = f.transition(t, bucket, object, versions[1].id)
				})
				f.removeVersion(t, bucket, object, versions[1].id)
				f.assertVersions(t, bucket, object, versions[:1])
				if failed := f.move(t, decom, bucket); failed != 0 {
					t.Errorf("%d versions failed", failed)
				}
				f.assertVersions(t, bucket, object, versions[:1])
				if !f.inPool(t, 0, bucket, object, versions[0].id) {
					t.Error("the valid version was not moved")
				}
				f.assertSourceEmpty(t, bucket, object)
			})
		}
	})
}

// TestDecommissionStatusFreeVersion verifies that a decommission is not complete
// while the source has the only record of content to be removed from a tier, and
// that it can be completed when the tier is available.
func TestDecommissionStatusFreeVersion(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		versions := f.putVersions(t, bucket, object, "local", "tiered")
		f.removeVersion(t, bucket, object, versions[1].id)
		f.tier.setRemoveErr(errors.New("injected remote failure"))
		if status := f.runDecommission(t); !status.Failed || status.Complete {
			t.Errorf("failed %t, complete %t, want failed", status.Failed, status.Complete)
		}
		f.assertVersions(t, bucket, object, versions[:1])

		f.tier.setRemoveErr(nil)
		if status := f.runDecommission(t); status.Failed || !status.Complete {
			t.Errorf("failed %t, complete %t later, want complete", status.Failed, status.Complete)
		}
		f.assertVersions(t, bucket, object, versions[:1])
		f.assertSourceEmpty(t, bucket, object)
		if f.tier.has(versions[1].remote) {
			t.Error("content of a deleted version is still in the tier")
		}

		// A version can also be deleted after its object was looked at.
		if err := f.z.checkAfterDecom(t.Context(), f.source); err != nil {
			t.Error(err)
		}
		f.setPool(f.source, nil)
		object = f.object(mustGetUUID())
		f.removeVersion(t, bucket, object, f.putVersions(t, bucket, object, "tiered")[0].id)
		if err := f.z.checkAfterDecom(t.Context(), f.source); err == nil {
			t.Error("the source still has a record")
		}
	})
}

// TestDecommissionStatusFreeVersionReplication verifies that the content is also
// removed if the source keeps a delete marker. With replication, a marker without
// other versions is not skipped, but it can't be moved either.
func TestDecommissionStatusFreeVersionReplication(t *testing.T) {
	forEachTieredMoveFixture(t, func(t *testing.T, f *tieredMoveFixture) {
		bucket, object := f.versions[true], f.object(mustGetUUID())
		meta, err := globalBucketMetadataSys.Get(bucket)
		if err != nil {
			t.Fatal(err)
		}
		meta.replicationConfig = &replication.Config{}
		globalBucketMetadataSys.Set(bucket, meta)
		versions := f.putVersions(t, bucket, object, "tiered", "marker")
		f.removeVersion(t, bucket, object, versions[0].id)
		if status := f.runDecommission(t); status.Failed || !status.Complete {
			t.Errorf("failed %t, complete %t, want complete", status.Failed, status.Complete)
		}
		if f.tier.has(versions[0].remote) {
			t.Error("content of a deleted version is still in the tier")
		}
	})
}
