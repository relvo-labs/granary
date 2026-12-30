// Copyright (c) 2015-2022 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
)

// This uses the write API shared by decommission and rebalance, so the
// regression can also run on master without the decommission changes.
func TestDecommissionPreservesNewerNullData(t *testing.T) {
	z, dirs, err := prepareErasurePools()
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(dirs)
	pools := z.(*erasureServerPools)
	ctx := t.Context()
	const bucket, key = "decom-null-data", "object"
	if err := pools.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	old := UTCNow().Add(-time.Hour)
	put := func(data string, opts ObjectOptions) {
		t.Helper()
		_, err := pools.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), opts)
		if err != nil {
			t.Fatal(err)
		}
	}
	if _, err := pools.serverPools[0].PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader("old"), 3, "", ""), ObjectOptions{MTime: old}); err != nil {
		t.Fatal(err)
	}
	if err := pools.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	put("new", ObjectOptions{MTime: old.Add(time.Minute)})
	put("old", ObjectOptions{MTime: old, VersionID: nullVersionID, SrcPoolIdx: 0, DataMovement: true})
	gr, err := pools.serverPools[1].GetObjectNInfo(ctx, bucket, key, nil, nil, ObjectOptions{VersionID: nullVersionID})
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	data, err := io.ReadAll(gr)
	if err != nil || string(data) != "new" {
		t.Fatalf("after migration got %q, want new, err=%v", data, err)
	}
}

func TestDecommissionNullVersionOrder(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	src, dst := z.serverPools[0], z.serverPools[1]
	now := UTCNow()
	type expected struct {
		bucket, key, kind, body string
		mtime                   time.Time
	}
	var checks []expected
	for _, suspended := range []bool{false, true} {
		bucket := "decom-unversioned"
		if suspended {
			bucket = "decom-suspended"
		}
		if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
		if suspended {
			config := []byte("<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>")
			if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, config); err != nil {
				t.Fatal(err)
			}
		}
		for _, kind := range []string{"single", "multipart", "tiered", "marker"} {
			for _, destKind := range []string{"single", "marker"} {
				for _, age := range []struct {
					name  string
					mtime time.Time
				}{{"older", now.Add(-time.Hour)}, {"equal", now}, {"newer", now.Add(time.Hour)}} {
					key := kind + "-" + destKind + "-" + age.name
					putDecommissionNull(t, src.getHashedSet(key), bucket, key, kind, "source", age.mtime, suspended)
					putDecommissionNull(t, dst.getHashedSet(key), bucket, key, destKind, "destination", now, suspended)
					want := expected{bucket, key, destKind, "destination", now}
					if age.mtime.After(now) {
						want = expected{bucket, key, kind, "source", age.mtime}
					}
					checks = append(checks, want)
				}
			}
		}
	}
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	for _, want := range checks {
		t.Run(want.bucket+"/"+want.key, func(t *testing.T) {
			opts := ObjectOptions{VersionID: nullVersionID}
			fi, err := readDecommissionVersion(ctx, dst.getHashedSet(want.key), want.bucket, FileInfo{Name: want.key})
			if err != nil || !fi.ModTime.Equal(want.mtime) || fi.Deleted != (want.kind == "marker") {
				t.Fatalf("destination time=%v marker=%t err=%v, want time=%v kind=%s", fi.ModTime, fi.Deleted, err, want.mtime, want.kind)
			}
			switch want.kind {
			case "marker":
			case "tiered":
				if !fi.IsRemote() || fi.TransitionedObjName != want.body || fi.TransitionTier != "TEST-TIER" || fi.TransitionVersionID != "tier-version" {
					t.Errorf("tier locator changed: %+v", fi.ToObjectInfo(want.bucket, want.key, false).TransitionedObject)
				}
			default:
				gr, err := dst.GetObjectNInfo(ctx, want.bucket, want.key, nil, nil, opts)
				if err != nil {
					t.Fatal(err)
				}
				defer gr.Close()
				body, err := io.ReadAll(gr)
				if err != nil || string(body) != want.body || gr.ObjInfo.isMultipart() != (want.kind == "multipart") {
					t.Errorf("destination body=%q multipart=%t err=%v", body, gr.ObjInfo.isMultipart(), err)
				}
			}
			if _, err := src.GetObjectInfo(ctx, want.bucket, want.key, opts); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
				t.Errorf("source null version still present: %v", err)
			}
		})
	}
}

func putDecommissionNull(t *testing.T, set *erasureObjects, bucket, key, kind, body string, mtime time.Time, suspended bool) {
	t.Helper()
	ctx := t.Context()
	opts := ObjectOptions{MTime: mtime, VersionSuspended: suspended}
	switch kind {
	case "marker":
		// Keep a predecessor so the ordinary lone-marker exception does not apply.
		for _, marker := range []struct {
			id    string
			mtime time.Time
		}{{mustGetUUID(), mtime.Add(-24 * time.Hour)}, {nullVersionID, mtime}} {
			if _, err := set.DeleteObject(ctx, bucket, key, ObjectOptions{
				Versioned: true, VersionID: marker.id, DeleteMarker: true, MTime: marker.mtime,
			}); err != nil {
				t.Fatal(err)
			}
		}
	case "multipart":
		id, parts := stageDecommissionMultipart(t, set, bucket, key, body, opts)
		oi, err := set.CompleteMultipartUpload(ctx, bucket, key, id, parts, opts)
		if err != nil || !oi.isMultipart() {
			t.Fatalf("create source multipart: multipart=%t err=%v", oi.isMultipart(), err)
		}
	default:
		if _, err := set.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader(body), int64(len(body)), "", ""), opts); err != nil {
			t.Fatal(err)
		}
		if kind == "tiered" {
			for _, disk := range set.getDisks() {
				fi, err := disk.ReadVersion(ctx, "", bucket, key, nullVersionID, ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				fi.TransitionStatus = lifecycle.TransitionComplete
				fi.TransitionedObjName = body
				fi.TransitionTier = "TEST-TIER"
				fi.TransitionVersionID = "tier-version"
				if err := disk.WriteMetadata(ctx, "", bucket, key, fi); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}

func stageDecommissionMultipart(t *testing.T, set *erasureObjects, bucket, key, body string, opts ObjectOptions) (string, []CompletePart) {
	t.Helper()
	ctx := t.Context()
	res, err := set.NewMultipartUpload(ctx, bucket, key, opts)
	if err != nil {
		t.Fatal(err)
	}
	part, err := set.PutObjectPart(ctx, bucket, key, res.UploadID, 1,
		mustGetPutObjReader(t, strings.NewReader(body), int64(len(body)), "", ""), ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.UploadID, []CompletePart{{PartNumber: 1, ETag: part.ETag}}
}

func TestDecommissionMultipartConcurrentWrite(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, key = "decom-upload-race", "object"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	dst := z.serverPools[1].getHashedSet(key)
	old := UTCNow().Add(-time.Hour)
	id, parts := stageDecommissionMultipart(t, dst, bucket, key, "old", ObjectOptions{})
	// A client PUT lands while the migration upload is in progress.
	putDecommissionNull(t, dst, bucket, key, "single", "new", old.Add(time.Minute), false)
	info, err := dst.CompleteMultipartUpload(ctx, bucket, key, id, parts, ObjectOptions{DataMovement: true, MTime: old})
	if err != nil || !info.ModTime.Equal(old.Add(time.Minute)) {
		t.Fatalf("multipart commit returned time=%v err=%v", info.ModTime, err)
	}
	var invalidUpload InvalidUploadID
	if _, err := dst.GetMultipartInfo(ctx, bucket, key, id, ObjectOptions{}); !errors.As(err, &invalidUpload) {
		t.Errorf("temporary upload still present: %v", err)
	}
}

type decommissionUnavailableVersion struct{ StorageAPI }

func (d decommissionUnavailableVersion) ReadVersion(context.Context, string, string, string, string, ReadOptions) (FileInfo, error) {
	return FileInfo{}, errDiskNotFound
}

func TestDecommissionNullCleanupRequiresQuorum(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, key = "decom-null-quorum", "object"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	src, dst := z.serverPools[0].getHashedSet(key), z.serverPools[1].getHashedSet(key)
	old := UTCNow().Add(-time.Hour)
	putDecommissionNull(t, src, bucket, key, "single", "old", old, false)
	putDecommissionNull(t, dst, bucket, key, "single", "new", old.Add(time.Minute), false)
	fi, err := readDecommissionVersion(ctx, src, bucket, FileInfo{Name: key})
	if err != nil {
		t.Fatal(err)
	}
	i := 0
	restore := wrapDecomTestDisks(t, z.serverPools[1], func(d StorageAPI) StorageAPI {
		i++
		if i > 1 {
			return decommissionUnavailableVersion{d}
		}
		return d
	})
	if err := z.removeDecommissionSource(ctx, src, dst, bucket, key, nil, []FileInfo{fi}); !isErrReadQuorum(err) {
		t.Fatalf("cleanup with one readable disk returned %v", err)
	}
	if _, err := src.GetObjectInfo(ctx, bucket, key, ObjectOptions{}); err != nil {
		t.Fatalf("failed cleanup removed source: %v", err)
	}
	restore()
	if err := z.removeDecommissionSource(ctx, src, dst, bucket, key, nil, []FileInfo{fi}); err != nil {
		t.Fatalf("cleanup retry with quorum: %v", err)
	}
	if _, err := src.GetObjectInfo(ctx, bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
		t.Errorf("retry did not clear source: %v", err)
	}
}

func TestDecommissionRewrittenUsageCache(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket = "decom-user-cache"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	src, dst := z.serverPools[0], z.serverPools[1]
	putDecommissionNull(t, src.getHashedSet(dataUsageCacheName), bucket, dataUsageCacheName, "single", "user data", UTCNow(), false)
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if err := z.decommissionInBackground(ctx, 0); err != nil {
		t.Fatal(err)
	}
	// The scanner can write these files back after migration and before verification.
	for _, prefix := range []string{bucketMetaPrefix, pathJoin(bucketMetaPrefix, bucket)} {
		for _, file := range []string{dataUsageCacheName, dataUsageCacheName + ".bkp"} {
			key := pathJoin(prefix, file)
			putDecommissionNull(t, src.getHashedSet(key), minioMetaBucket, key, "single", "cache", UTCNow(), false)
		}
	}
	if err := z.checkAfterDecom(ctx, 0); err != nil {
		t.Fatalf("rewritten caches prevent completion: %v", err)
	}
	if err := z.CompleteDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	if info, err := dst.GetObjectInfo(ctx, bucket, dataUsageCacheName, ObjectOptions{}); err != nil || info.Size != 9 {
		t.Fatalf("user object with the cache name was not moved: size=%d err=%v", info.Size, err)
	}
	lookalike := pathJoin(bucketMetaPrefix, "hidden-"+dataUsageCacheName)
	if isDecommissionCache(minioMetaBucket, lookalike) || isDecommissionCache(bucket, dataUsageCacheName) {
		t.Fatal("cache exception matched an unrelated key")
	}
}

func TestDecommissionFreeVersionLocator(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, key = "decom-tier-free", "object"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	src, dst := z.serverPools[0].getHashedSet(key), z.serverPools[1].getHashedSet(key)
	putDecommissionNull(t, src, bucket, key, "tiered", "remote-object", UTCNow(), false)
	if _, err := src.DeleteObject(ctx, bucket, key, ObjectOptions{VersionID: nullVersionID}); err != nil {
		t.Fatal(err)
	}
	raw, err := src.getDisks()[0].ReadXL(ctx, bucket, key, false)
	if err != nil {
		t.Fatal(err)
	}
	versions, err := getFileInfoVersions(raw.Buf, bucket, key, true)
	metaDataPoolPut(raw.Buf)
	if err != nil || len(versions.Versions) != 1 || !versions.Versions[0].TierFreeVersion() {
		t.Fatalf("source free version missing: %d versions, %v", len(versions.Versions), err)
	}
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	want := versions.Versions[0]
	got, err := readDecommissionVersion(ctx, dst, bucket, want)
	if err != nil || !got.TierFreeVersion() || got.TransitionedObjName != want.TransitionedObjName ||
		got.TransitionTier != want.TransitionTier || got.TransitionVersionID != want.TransitionVersionID {
		t.Fatalf("destination free version lost its locator: %v, %v", got.ToObjectInfo(bucket, key, false).TransitionedObject, err)
	}
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed=%d", status.Complete, status.ItemsDecommissionFailed)
	}
}
