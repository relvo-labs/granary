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
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func wrapDecomTestDisks(t *testing.T, pool *erasureSets, wrap func(StorageAPI) StorageAPI) func() {
	t.Helper()
	original := pool.GetDisks(0)()
	pool.erasureDisksMu.Lock()
	for i, disk := range original {
		pool.erasureDisks[0][i] = wrap(disk)
	}
	pool.erasureDisksMu.Unlock()
	restore := func() {
		pool.erasureDisksMu.Lock()
		copy(pool.erasureDisks[0], original)
		pool.erasureDisksMu.Unlock()
	}
	t.Cleanup(restore)
	return restore
}

const decomLifecyclePolicy = `<LifecycleConfiguration>
  <Rule><ID>expire</ID><Status>Enabled</Status><Filter><Prefix>expire/</Prefix></Filter>
    <Expiration><Days>1</Days></Expiration>
  </Rule>
  <Rule><ID>noncurrent</ID><Status>Enabled</Status><Filter><Prefix>noncurrent/</Prefix></Filter>
    <NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration>
  </Rule>
</LifecycleConfiguration>`

func prepareDecomLifecyclePools(t *testing.T) (*erasureServerPools, chan expiryOp) {
	t.Helper()
	obj, dirs, err := prepareErasurePools()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeRoots(dirs) })

	previousLayer, previousExpiry := newObjectLayerFn(), globalExpiryState
	setObjectLayer(obj)
	t.Cleanup(func() {
		setObjectLayer(previousLayer)
		globalExpiryState = previousExpiry
	})

	// Capture expiry tasks so the tests can check what migration schedules.
	queue := make(chan expiryOp, 32)
	es := &expiryState{}
	workers := []chan expiryOp{queue}
	es.workers.Store(&workers)
	globalExpiryState = es
	return obj.(*erasureServerPools), queue
}

// Route configuration writes to one pool during setup so these fixtures start
// with a single persisted bucket configuration.
func stageDecomConfigOnSource(z *erasureServerPools) func() {
	z.poolMetaMutex.Lock()
	z.poolMeta.Pools[1].Decommission = &PoolDecommissionInfo{}
	z.poolMetaMutex.Unlock()
	return func() {
		z.poolMetaMutex.Lock()
		z.poolMeta.Pools[1].Decommission = nil
		z.poolMetaMutex.Unlock()
	}
}

func putDecomTestMarker(t *testing.T, p *erasureSets, bucket, object, versionID string, mtime time.Time) {
	t.Helper()
	oi, err := p.DeleteObject(t.Context(), bucket, object, ObjectOptions{
		Versioned: true, VersionID: versionID, DeleteMarker: true, MTime: mtime,
	})
	if err != nil || !oi.DeleteMarker || oi.VersionID != versionID {
		t.Fatalf("creating marker %q: marker=%t, got version %q, error %v", versionID, oi.DeleteMarker, oi.VersionID, err)
	}
}

func TestDecommissionMarkerOnlyObject(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, object, lone = "marker-only", "stack", "lone"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	old, recent := time.Now().UTC().Add(-time.Hour), time.Now().UTC()
	uuidMarker := mustGetUUID()
	resetKey := targetResetHeader("target")
	if _, err := z.serverPools[0].DeleteObject(ctx, bucket, object, ObjectOptions{
		Versioned: true, VersionID: uuidMarker, DeleteMarker: true, MTime: old,
		DeleteReplication: ReplicationState{
			ReplicationStatusInternal: string(replication.Pending), ReplicationTimeStamp: old,
			ResetStatusesMap: map[string]string{resetKey: "reset"},
		},
	}); err != nil {
		t.Fatal(err)
	}
	putDecomTestMarker(t, z.serverPools[0], bucket, object, nullVersionID, recent)
	putDecomTestMarker(t, z.serverPools[0], bucket, lone, mustGetUUID(), recent)

	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	for _, marker := range []struct {
		id    string
		mtime time.Time
	}{{uuidMarker, old}, {nullVersionID, recent}} {
		opts := ObjectOptions{Versioned: true, VersionID: marker.id}
		oi, err := z.serverPools[1].GetObjectInfo(ctx, bucket, object, opts)
		if !isErrMethodNotAllowed(err) || !oi.DeleteMarker || oi.VersionID != marker.id || !oi.ModTime.Equal(marker.mtime) {
			t.Errorf("destination marker %q not preserved: version=%q, marker=%t, mtime=%v, error=%v",
				marker.id, oi.VersionID, oi.DeleteMarker, oi.ModTime, err)
		}
		if marker.id == uuidMarker {
			fi, err := readDecommissionVersion(ctx, z.serverPools[1].getHashedSet(object), bucket, FileInfo{Name: object, VersionID: marker.id})
			if err != nil || oi.ReplicationStatus != replication.Pending ||
				fi.Metadata[ReservedMetadataPrefixLower+ReplicationTimestamp] != old.Format(time.RFC3339Nano) || fi.Metadata[resetKey] != "reset" {
				t.Errorf("destination marker %q replication metadata: %v, read error: %v", marker.id, fi.Metadata, err)
			}
		}
		if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, opts); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
			t.Errorf("source marker %q still present or unreadable: %v", marker.id, err)
		}
	}
	for _, pool := range z.serverPools {
		oi, err := pool.GetObjectInfo(ctx, bucket, lone, ObjectOptions{})
		if !isErrObjectNotFound(err) || oi.DeleteMarker {
			t.Errorf("lone marker should be omitted: marker=%t, error=%v", oi.DeleteMarker, err)
		}
	}
}

func TestDecommissionMarkerRetry(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket = "marker-retry"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	old, recent := time.Now().UTC().Add(-time.Hour), time.Now().UTC()
	cases := []struct {
		object, markerID, dataID string
	}{
		{"uuid-marker", mustGetUUID(), mustGetUUID()},
		{"null-marker", nullVersionID, mustGetUUID()},
	}
	for _, tt := range cases {
		// Model an interruption after writing the complete destination stack
		// and before removing its source copy.
		for _, pool := range z.serverPools {
			if _, err := pool.PutObject(ctx, bucket, tt.object,
				mustGetPutObjReader(t, strings.NewReader("older data"), 10, "", ""),
				ObjectOptions{VersionID: tt.dataID, Versioned: true, MTime: old}); err != nil {
				t.Fatal(err)
			}
			putDecomTestMarker(t, pool, bucket, tt.object, tt.markerID, recent)
		}
	}

	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	for _, tt := range cases {
		t.Run(tt.object, func(t *testing.T) {
			dst := z.serverPools[1]
			info, err := dst.GetObjectInfo(ctx, bucket, tt.object, ObjectOptions{Versioned: true})
			if !isErrObjectNotFound(err) || !info.DeleteMarker || info.VersionID != tt.markerID || !info.ModTime.Equal(recent) {
				t.Errorf("current version should still be marker %q: version=%q, marker=%t, error=%v",
					tt.markerID, info.VersionID, info.DeleteMarker, err)
			}
			info, err = dst.GetObjectInfo(ctx, bucket, tt.object, ObjectOptions{Versioned: true, VersionID: tt.dataID})
			if err != nil || info.IsLatest {
				t.Errorf("older version should be readable by ID and noncurrent: latest=%t, error=%v", info.IsLatest, err)
			}
			if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, tt.object, ObjectOptions{VersionID: tt.markerID}); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
				t.Errorf("source marker still present or unreadable: %v", err)
			}
		})
	}
}

func TestDecommissionLifecycleVersions(t *testing.T) {
	z, queue := prepareDecomLifecyclePools(t)
	finishSetup := stageDecomConfigOnSource(z)
	ctx := t.Context()
	const key = "expire/current"
	const body = "retained object data"
	const latest = "newer object data"
	older := time.Now().UTC().Add(-7 * 24 * time.Hour)
	newer := older.Add(time.Hour)
	locked := map[string]string{
		strings.ToLower(xhttp.AmzObjectLockMode):            string(objectlock.RetCompliance),
		strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): amztime.ISO8601Format(time.Now().UTC().Add(24 * time.Hour)),
		strings.ToLower(xhttp.AmzObjectLockLegalHold):       string(objectlock.LegalHoldOn),
	}

	makeBucket := func(bucket string, opts MakeBucketOptions) {
		t.Helper()
		if err := z.MakeBucket(ctx, bucket, opts); err != nil {
			t.Fatal(err)
		}
		if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(decomLifecyclePolicy)); err != nil {
			t.Fatal(err)
		}
	}
	setVersioning := func(bucket, config string) {
		t.Helper()
		if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, []byte(config)); err != nil {
			t.Fatal(err)
		}
	}
	put := func(bucket, object, value string, opts ObjectOptions) string {
		t.Helper()
		oi, err := z.serverPools[0].PutObject(ctx, bucket, object,
			mustGetPutObjReader(t, strings.NewReader(value), int64(len(value)), "", ""), opts)
		if err != nil {
			t.Fatal(err)
		}
		return oi.VersionID
	}

	makeBucket("locked-bucket", MakeBucketOptions{LockEnabled: true})
	held := put("locked-bucket", key, body, ObjectOptions{Versioned: true, MTime: older, UserDefined: locked})
	keep := put("locked-bucket", "keep/current", body, ObjectOptions{Versioned: true, MTime: older})
	heldNoncurrent := put("locked-bucket", "noncurrent/held", body, ObjectOptions{Versioned: true, MTime: older, UserDefined: locked})
	heldSuccessor := put("locked-bucket", "noncurrent/held", latest, ObjectOptions{Versioned: true, MTime: newer})

	makeBucket("enabled-null", MakeBucketOptions{})
	put("enabled-null", key, body, ObjectOptions{MTime: older})
	setVersioning("enabled-null", `<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>`)

	makeBucket("suspended-bucket", MakeBucketOptions{VersioningEnabled: true})
	suspended := put("suspended-bucket", key, body, ObjectOptions{Versioned: true, MTime: older})
	suspendedOlder := put("suspended-bucket", "expire/null", body, ObjectOptions{Versioned: true, MTime: older})
	setVersioning("suspended-bucket", `<VersioningConfiguration><Status>Suspended</Status></VersioningConfiguration>`)
	put("suspended-bucket", "expire/null", latest, ObjectOptions{VersionSuspended: true, MTime: newer})

	makeBucket("excluded-bucket", MakeBucketOptions{VersioningEnabled: true})
	excluded := put("excluded-bucket", key, body, ObjectOptions{Versioned: true, MTime: older})
	setVersioning("excluded-bucket", `<VersioningConfiguration><Status>Enabled</Status><ExcludedPrefixes><Prefix>expire/</Prefix></ExcludedPrefixes></VersioningConfiguration>`)

	makeBucket("unversioned-bucket", MakeBucketOptions{})
	put("unversioned-bucket", key, body, ObjectOptions{MTime: older})
	makeBucket("noncurrent-bucket", MakeBucketOptions{VersioningEnabled: true})
	expired := put("noncurrent-bucket", "noncurrent/expired", body, ObjectOptions{Versioned: true, MTime: older})
	successor := put("noncurrent-bucket", "noncurrent/expired", latest, ObjectOptions{Versioned: true, MTime: newer})

	finishSetup()
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	status := z.poolMeta.Pools[0].Decommission
	if !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Fatalf("decommission complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}

	for _, tt := range []struct {
		name, bucket, object, version, value string
		hasLock                              bool
	}{
		{"locked-current", "locked-bucket", key, held, body, true},
		{"unaffected", "locked-bucket", "keep/current", keep, body, false},
		{"locked-noncurrent", "locked-bucket", "noncurrent/held", heldNoncurrent, body, true},
		{"locked-successor", "locked-bucket", "noncurrent/held", heldSuccessor, latest, false},
		{"enabled-null", "enabled-null", key, nullVersionID, body, false},
		{"suspended-current", "suspended-bucket", key, suspended, body, false},
		{"suspended-null", "suspended-bucket", "expire/null", nullVersionID, latest, false},
		{"suspended-older", "suspended-bucket", "expire/null", suspendedOlder, body, false},
		{"excluded-prefix", "excluded-bucket", key, excluded, body, false},
		{"unversioned-expired", "unversioned-bucket", key, "", body, false},
		{"noncurrent-expired", "noncurrent-bucket", "noncurrent/expired", expired, body, false},
		{"noncurrent-successor", "noncurrent-bucket", "noncurrent/expired", successor, latest, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := ObjectOptions{VersionID: tt.version, Versioned: tt.version != ""}
			gr, err := z.serverPools[1].GetObjectNInfo(ctx, tt.bucket, tt.object, nil, http.Header{}, opts)
			if err != nil {
				t.Fatal(err)
			}
			defer gr.Close()
			data, err := io.ReadAll(gr)
			if err != nil || string(data) != tt.value || gr.ObjInfo.VersionID != tt.version {
				t.Fatalf("destination returned data %q, version %q, error %v", data, gr.ObjInfo.VersionID, err)
			}
			if tt.hasLock {
				hold := objectlock.GetObjectLegalHoldMeta(gr.ObjInfo.UserDefined)
				ret := objectlock.GetObjectRetentionMeta(gr.ObjInfo.UserDefined)
				if hold.Status != objectlock.LegalHoldOn || ret.Mode != objectlock.RetCompliance ||
					amztime.ISO8601Format(ret.RetainUntilDate.Time) != locked[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] {
					t.Fatalf("destination returned legal hold %v, retention %v", hold, ret)
				}
			}
			if _, err = z.serverPools[0].GetObjectInfo(ctx, tt.bucket, tt.object, opts); !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
				t.Fatalf("source version still present or unreadable: %v", err)
			}
		})
	}
	if len(queue) != 0 {
		t.Errorf("decommission queued %d expirations", len(queue))
	}

	t.Run("destination-scanner-expiry", func(t *testing.T) {
		dst := z.serverPools[1]
		oi, err := dst.GetObjectInfo(ctx, "unversioned-bucket", key, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if !applyExpiryOnNonTransitionedObjects(ctx, z, oi, lifecycle.Event{Action: lifecycle.DeleteAction}, lcEventSrc_Scanner) {
			t.Fatal("lifecycle expiry of the copied data failed")
		}
		if _, err := dst.GetObjectInfo(ctx, "unversioned-bucket", key, ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Errorf("unversioned expiry left data: %v", err)
		}

		const object = "noncurrent/expired"
		deleteObjectVersions(ctx, z, "noncurrent-bucket",
			[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: object, VersionID: expired}}},
			[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}})
		if _, err := dst.GetObjectInfo(ctx, "noncurrent-bucket", object, ObjectOptions{VersionID: expired}); !isErrVersionNotFound(err) {
			t.Errorf("noncurrent expiry left the expired version: %v", err)
		}
		if oi, err := dst.GetObjectInfo(ctx, "noncurrent-bucket", object, ObjectOptions{Versioned: true}); err != nil || oi.VersionID != successor {
			t.Errorf("noncurrent expiry changed current version to %q: %v", oi.VersionID, err)
		}
	})

	t.Run("completion-verification", func(t *testing.T) {
		put("unversioned-bucket", key, body, ObjectOptions{MTime: older})
		if err := z.checkAfterDecom(ctx, 0); err == nil || !strings.Contains(err.Error(), "unversioned-bucket") {
			t.Errorf("verification accepted the source version that still needs moving: %v", err)
		}
		if len(queue) != 0 {
			t.Errorf("verification queued %d expirations", len(queue))
		}
	})
}

func TestDecommissionLifecycleFailedCopy(t *testing.T) {
	z, queue := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, object = "failed-copy", "expire/current"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(decomLifecyclePolicy)); err != nil {
		t.Fatal(err)
	}
	oi, err := z.serverPools[0].PutObject(ctx, bucket, object,
		mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
			Versioned: true, MTime: time.Now().UTC().Add(-7 * 24 * time.Hour),
		})
	if err != nil {
		t.Fatal(err)
	}

	for i := range z.serverPools {
		if err := z.poolMeta.Decommission(i, poolSpaceInfo{}); err != nil {
			t.Fatal(err)
		}
	}
	// Both pools are suspended, so the copy has no eligible destination.
	z.poolMeta.QueueBuckets(0, []decomBucketInfo{{Name: bucket}})
	z.doDecommissionInRoutine(ctx, 0)
	status := z.poolMeta.Pools[0].Decommission
	if status.Complete || !status.Failed || status.ItemsDecommissioned != 0 || status.ItemsDecommissionFailed != 1 {
		t.Errorf("decommission complete=%t, failed=%t, copied versions=%d, failed versions=%d",
			status.Complete, status.Failed, status.ItemsDecommissioned, status.ItemsDecommissionFailed)
	}
	if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: oi.VersionID}); err != nil {
		t.Errorf("failed copy must leave source version intact: %v", err)
	}
	if len(queue) != 0 {
		t.Error("failed copy queued the source version for expiry")
	}

	z.poolMeta.Pools[1].Decommission = nil
	if err := z.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	buckets, err := z.getBucketsToDecommission(ctx)
	if err != nil {
		t.Fatal(err)
	}
	z.poolMeta.QueueBuckets(0, buckets)
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("retry complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	if _, err := z.serverPools[1].GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: oi.VersionID}); err != nil {
		t.Errorf("retry did not copy the source version: %v", err)
	}
}

func TestDecommissionLifecycleRestoredCopy(t *testing.T) {
	z, queue := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, object = "restored-bucket", "restored"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(decomLifecyclePolicy)); err != nil {
		t.Fatal(err)
	}
	body := strings.Repeat("restored data", 32<<10)
	oi, err := z.serverPools[0].PutObject(ctx, bucket, object,
		mustGetPutObjReader(t, strings.NewReader(body), int64(len(body)), "", ""), ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}

	// Attach tier and expired restore metadata to the local copy without
	// invoking a remote tier.
	for _, disk := range z.serverPools[0].GetDisks(0)() {
		fi, err := disk.ReadVersion(ctx, "", bucket, object, oi.VersionID, ReadOptions{ReadData: true})
		if err != nil {
			t.Fatal(err)
		}
		fi.TransitionStatus = lifecycle.TransitionComplete
		fi.TransitionTier = "TEST-TIER"
		fi.TransitionedObjName = "tier-object"
		fi.TransitionVersionID = "tier-version"
		fi.Metadata[xhttp.AmzRestore] = completedRestoreObj(time.Now().Add(-time.Hour)).String()
		if err := disk.WriteMetadata(ctx, "", bucket, object, fi); err != nil {
			t.Fatal(err)
		}
	}

	expiredCopies := atomic.LoadUint64(&globalScannerMetrics.actions[lifecycle.DeleteRestoredAction])
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Fatalf("decommission complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	moved, err := z.serverPools[1].GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: oi.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	if moved.VersionID != oi.VersionID || !moved.IsRemote() ||
		moved.TransitionedObject.Name != "tier-object" || moved.TransitionedObject.VersionID != "tier-version" ||
		moved.TransitionedObject.Tier != "TEST-TIER" {
		t.Errorf("unexpected destination version or restore status: %+v", moved.TransitionedObject)
	}
	if len(queue) != 0 {
		t.Error("restore-copy expiration must be synchronous")
	}
	if got := atomic.LoadUint64(&globalScannerMetrics.actions[lifecycle.DeleteRestoredAction]) - expiredCopies; got != 1 {
		t.Errorf("synchronously expired restored copies = %d, want 1", got)
	}
}

func TestDecommissionExistingMarkerAPI(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket = "marker-api"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	pool := z.serverPools[1]
	mtime := time.Now().UTC()
	for _, tt := range []struct {
		name     string
		id       string
		existing bool
	}{
		{"empty-uuid", mustGetUUID(), false},
		{"empty-null", nullVersionID, false},
		{"existing-uuid", mustGetUUID(), true},
		{"existing-null", nullVersionID, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.existing {
				if _, err := pool.PutObject(ctx, bucket, tt.name,
					mustGetPutObjReader(t, strings.NewReader("prior"), 5, "", ""),
					ObjectOptions{Versioned: true, MTime: mtime.Add(-time.Hour)}); err != nil {
					t.Fatal(err)
				}
			}
			opts := ObjectOptions{
				Versioned: true, VersionID: tt.id, DeleteMarker: true, MTime: mtime,
				DataMovement: true, SrcPoolIdx: 0, SkipDecommissioned: true,
				DeleteReplication: ReplicationState{ReplicaStatus: replication.Replica, ReplicaTimeStamp: mtime},
			}
			if _, err := pool.DeleteObject(ctx, bucket, tt.name, opts); err != nil {
				t.Fatal(err)
			}
			info, err := pool.GetObjectInfo(ctx, bucket, tt.name, ObjectOptions{VersionID: tt.id, Versioned: true})
			if !isErrMethodNotAllowed(err) || !info.DeleteMarker || info.VersionID != tt.id || !info.ModTime.Equal(mtime) {
				t.Fatalf("marker readback: marker=%t id=%q time=%v err=%v", info.DeleteMarker, info.VersionID, info.ModTime, err)
			}
			if info.ReplicationStatus != replication.Replica {
				t.Errorf("persisted replication status = %q, want %q", info.ReplicationStatus, replication.Replica)
			}
		})
	}
}

func TestDecommissionLoneMarkerAfterMetadataReload(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, object = "lock-marker-reload", "marker"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{LockEnabled: true}); err != nil {
		t.Fatal(err)
	}
	putDecomTestMarker(t, z.serverPools[0], bucket, object, mustGetUUID(), UTCNow())
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Remove(bucket)
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed items=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	for _, pool := range z.serverPools {
		info, err := pool.GetObjectInfo(ctx, bucket, object, ObjectOptions{})
		if !isErrObjectNotFound(err) || info.DeleteMarker {
			t.Errorf("lone marker must be omitted: marker=%t err=%v", info.DeleteMarker, err)
		}
	}
}

func TestDecommissionNullMarkerGenerations(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket = "null-marker-generations"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	src, dst := z.serverPools[0], z.serverPools[1]
	now := UTCNow()
	for _, key := range []string{"older-marker", "older-data", "newer-data"} {
		// An older UUID marker makes each source a multi-version object.
		putDecomTestMarker(t, src, bucket, key, mustGetUUID(), now.Add(-2*time.Hour))
		putDecomTestMarker(t, src, bucket, key, nullVersionID, now)
	}
	putDecomTestMarker(t, dst, bucket, "older-marker", nullVersionID, now.Add(-time.Hour))
	for key, mtime := range map[string]time.Time{"older-data": now.Add(-time.Hour), "newer-data": now.Add(time.Hour)} {
		if _, err := dst.PutObject(ctx, bucket, key,
			mustGetPutObjReader(t, strings.NewReader(key), int64(len(key)), "", ""),
			ObjectOptions{VersionSuspended: true, MTime: mtime}); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("decommission complete=%t, failed items=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	opts := ObjectOptions{Versioned: true, VersionID: nullVersionID}
	for _, key := range []string{"older-marker", "older-data"} {
		info, err := dst.GetObjectInfo(ctx, bucket, key, opts)
		if !isErrMethodNotAllowed(err) || !info.DeleteMarker || !info.ModTime.Equal(now) {
			t.Errorf("%s should be replaced by the source marker: marker=%t time=%v err=%v", key, info.DeleteMarker, info.ModTime, err)
		}
	}
	gr, err := dst.GetObjectNInfo(ctx, bucket, "newer-data", nil, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	if data, err := io.ReadAll(gr); err != nil || string(data) != "newer-data" || !gr.ObjInfo.ModTime.Equal(now.Add(time.Hour)) {
		t.Errorf("newer destination data = %q time=%v err=%v", data, gr.ObjInfo.ModTime, err)
	}
}

type decomReadVersionHook struct {
	StorageAPI
	beforeRead func(string, string)
}

func (d decomReadVersionHook) ReadVersion(ctx context.Context, origVolume, volume, path, version string, opts ReadOptions) (FileInfo, error) {
	d.beforeRead(volume, path)
	return d.StorageAPI.ReadVersion(ctx, origVolume, volume, path, version, opts)
}

func TestDecommissionCopiesVersionWithDivergentTags(t *testing.T) {
	z, queue := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket, object = "expiry-tags", "object"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const policy = `<LifecycleConfiguration><Rule><ID>tags</ID><Status>Enabled</Status>
		<Filter><Tag><Key>expire</Key><Value>yes</Value></Tag></Filter><Expiration><Days>1</Days></Expiration>
	</Rule></LifecycleConfiguration>`
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(policy)); err != nil {
		t.Fatal(err)
	}
	src := z.serverPools[0]
	if _, err := src.PutObject(ctx, bucket, object, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""),
		ObjectOptions{MTime: UTCNow().Add(-7 * 24 * time.Hour), UserDefined: map[string]string{xhttp.AmzObjectTagging: "expire=yes"}}); err != nil {
		t.Fatal(err)
	}

	disks := src.GetDisks(0)()
	var update sync.Once
	var updateErr error
	wrapDecomTestDisks(t, src, func(disk StorageAPI) StorageAPI {
		return decomReadVersionHook{disk, func(volume, path string) {
			if volume == bucket && path == object {
				update.Do(func() {
					// The listing still reports the old tag. Update all but
					// the first disk before the next exact-version read.
					for _, disk := range disks[1:] {
						fi := FileInfo{VersionID: nullVersionID, Metadata: map[string]string{xhttp.AmzObjectTagging: "expire=no"}}
						if err := disk.UpdateMetadata(ctx, bucket, object, fi, UpdateMetadataOpts{}); err != nil {
							updateErr = err
							break
						}
					}
				})
			}
		}}
	})
	if err := z.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	z.poolMeta.QueueBuckets(0, []decomBucketInfo{{Name: bucket}})
	z.doDecommissionInRoutine(ctx, 0)
	if updateErr != nil {
		t.Fatal(updateErr)
	}
	if _, err := z.serverPools[1].GetObjectInfo(ctx, bucket, object, ObjectOptions{}); err != nil {
		t.Errorf("destination version missing: %v", err)
	}
	if len(queue) != 0 {
		t.Errorf("decommission queued %d expirations", len(queue))
	}
}

func TestDecommissionDefersLifecycleExpiry(t *testing.T) {
	z, _ := prepareDecomLifecyclePools(t)
	ctx := t.Context()
	const bucket = "expiry-during-copy"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	policy := strings.Replace(decomLifecyclePolicy, "</LifecycleConfiguration>", `
		<Rule><ID>marker</ID><Status>Enabled</Status><Filter><Prefix>whole</Prefix></Filter>
		  <DelMarkerExpiration><Days>1</Days></DelMarkerExpiration>
		</Rule></LifecycleConfiguration>`, 1)
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(policy)); err != nil {
		t.Fatal(err)
	}
	src, dst := z.serverPools[0], z.serverPools[1]
	old := UTCNow().Add(-7 * 24 * time.Hour)
	put := func(pool *erasureSets, key string, mtime time.Time) {
		t.Helper()
		if _, err := pool.PutObject(ctx, bucket, key, mustGetPutObjReader(t, strings.NewReader(key), int64(len(key)), "", ""),
			ObjectOptions{MTime: mtime}); err != nil {
			t.Fatal(err)
		}
	}
	for _, key := range []string{"expire/current", "expire/bulk"} {
		put(src, key, old)
		put(dst, key, old)
	}
	// The destination scanner sees a marker while the current data is still at the source.
	put(src, "whole", UTCNow())
	put(dst, "whole", old.Add(-time.Hour))
	markerID := mustGetUUID()
	putDecomTestMarker(t, dst, bucket, "whole", markerID, old)
	put(dst, "expire/destination-only", old)
	put(src, "ordinary-delete", old)
	put(src, "ordinary-bulk", old)

	if err := z.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	expiration := ExpirationOptions{Expire: true}
	for _, tc := range []struct {
		key   string
		whole bool
	}{{"whole", true}, {"expire/current", false}} {
		_, err := z.DeleteObject(ctx, bucket, tc.key, ObjectOptions{
			Expiration: expiration, DeletePrefix: tc.whole, DeletePrefixObject: tc.whole,
		})
		if err != errExpiryDuringDecommission {
			t.Errorf("%s expiry should be retryable, got %v", tc.key, err)
		}
		for _, pool := range []*erasureSets{src, dst} {
			if _, err := pool.GetObjectInfo(ctx, bucket, tc.key, ObjectOptions{VersionID: nullVersionID}); err != nil {
				t.Errorf("%s data should remain in both pools: %v", tc.key, err)
			}
		}
	}
	if oi, err := dst.GetObjectInfo(ctx, bucket, "whole", ObjectOptions{VersionID: markerID}); !isErrMethodNotAllowed(err) || !oi.DeleteMarker {
		t.Errorf("destination marker was removed: %+v, %v", oi.VersionID, err)
	}
	bulk := []ObjectToDelete{{ObjectV: ObjectV{ObjectName: "expire/bulk", VersionID: nullVersionID}}}
	if _, errs := z.DeleteObjects(ctx, bucket, bulk, ObjectOptions{Expiration: expiration}); errs[0] != errExpiryDuringDecommission {
		t.Errorf("bulk expiry should be retryable, got %v", errs[0])
	}
	for _, pool := range []*erasureSets{src, dst} {
		if _, err := pool.GetObjectInfo(ctx, bucket, "expire/bulk", ObjectOptions{}); err != nil {
			t.Errorf("bulk expiry removed a copy: %v", err)
		}
	}
	if _, err := z.DeleteObject(ctx, bucket, "expire/destination-only", ObjectOptions{Expiration: expiration}); err != nil {
		t.Errorf("expiry of an object absent from the retiring pool failed: %v", err)
	}
	if _, err := z.DeleteObject(ctx, bucket, "ordinary-delete", ObjectOptions{}); err != nil {
		t.Errorf("ordinary delete was blocked: %v", err)
	}
	bulk[0] = ObjectToDelete{ObjectV: ObjectV{ObjectName: "ordinary-bulk", VersionID: nullVersionID}}
	if _, errs := z.DeleteObjects(ctx, bucket, bulk, ObjectOptions{}); errs[0] != nil {
		t.Errorf("ordinary bulk delete was blocked: %v", errs[0])
	}
	z.poolMeta.DecommissionCancel(0)
	if _, err := z.DeleteObject(ctx, bucket, "expire/current", ObjectOptions{Expiration: expiration}); err != nil {
		t.Errorf("expiry after cancellation failed: %v", err)
	}
}
