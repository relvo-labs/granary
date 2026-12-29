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
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

type decomRenameHookDisk struct {
	StorageAPI
	beforeRename func(string, string)
}

func (d decomRenameHookDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	d.beforeRename(dstVolume, dstPath)
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

type decomConfigReadErrorDisk struct {
	StorageAPI
	configPath string
}

func (d decomConfigReadErrorDisk) ReadXL(ctx context.Context, volume, object string, readData bool) (RawFileInfo, error) {
	if volume == minioMetaBucket && object == d.configPath {
		return RawFileInfo{}, errDiskNotFound
	}
	return d.StorageAPI.ReadXL(ctx, volume, object, readData)
}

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

	// Capture asynchronous expiry requests without running the worker. Source
	// cleanup must be safe even when a queued expiry is delayed or dropped.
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

func TestDecommissionVersioningChangeDuringCopy(t *testing.T) {
	t.Setenv("_MINIO_DECOMMISSION_WORKERS", "1")
	z, queue := prepareDecomLifecyclePools(t)
	finishSetup := stageDecomConfigOnSource(z)
	ctx := t.Context()
	const bucket, object = "versioning-change", "expire/current"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(decomLifecyclePolicy)); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"anchor", object} {
		if _, err := z.serverPools[0].PutObject(ctx, bucket, key,
			mustGetPutObjReader(t, strings.NewReader(key), int64(len(key)), "", ""),
			ObjectOptions{MTime: time.Now().UTC().Add(-7 * 24 * time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	finishSetup()

	dst := z.serverPools[1]
	var enableOnce sync.Once
	var enableErr error
	var enabled bool
	wrapDecomTestDisks(t, dst, func(disk StorageAPI) StorageAPI {
		return decomRenameHookDisk{disk, func(volume, key string) {
			if volume == bucket && key == "anchor" {
				enableOnce.Do(func() {
					_, enableErr = globalBucketMetadataSys.Update(ctx, bucket, bucketVersioningConfig, enabledBucketVersioningConfig)
					enabled = true
				})
			}
		}}
	})

	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if !enabled || enableErr != nil {
		t.Fatalf("enabling versioning during the copy: enabled=%t, error=%v", enabled, enableErr)
	}
	if status := z.poolMeta.Pools[0].Decommission; status.Complete || !status.Failed || status.ItemsDecommissionFailed != 1 {
		t.Errorf("decommission complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	opts := ObjectOptions{Versioned: true, VersionID: nullVersionID}
	if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, opts); err != nil {
		t.Fatalf("source version missing after configuration changed: %v", err)
	}
	if len(queue) != 0 {
		t.Error("queued expiry from the superseded unversioned configuration")
	}
	// Requeue the failed bucket for a new worker run.
	if err := z.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	z.poolMeta.QueueBuckets(0, []decomBucketInfo{{Name: bucket}})
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("retry complete=%t, failed versions=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	gr, err := dst.GetObjectNInfo(ctx, bucket, object, nil, nil, opts)
	if err != nil {
		t.Fatalf("newly versioned current object is missing from the destination: %v", err)
	}
	defer gr.Close()
	data, err := io.ReadAll(gr)
	if err != nil || string(data) != object || gr.ObjInfo.VersionID != nullVersionID {
		t.Errorf("destination returned data %q, version %q, error %v", data, gr.ObjInfo.VersionID, err)
	}
	if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, opts); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
		t.Errorf("source version still present or unreadable: %v", err)
	}
}

func TestDecommissionOmissionConfigReadFailure(t *testing.T) {
	z, queue := prepareDecomLifecyclePools(t)
	finishSetup := stageDecomConfigOnSource(z)
	ctx := t.Context()
	const bucket, object = "config-read-failure", "expire/current"
	if err := z.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketLifecycleConfig, []byte(decomLifecyclePolicy)); err != nil {
		t.Fatal(err)
	}
	if _, err := z.serverPools[0].PutObject(ctx, bucket, object,
		mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""),
		ObjectOptions{MTime: time.Now().UTC().Add(-7 * 24 * time.Hour)}); err != nil {
		t.Fatal(err)
	}
	finishSetup()
	// Leave the cached configuration and stored files valid while injecting
	// a disk read failure for the fresh configuration lookup.
	var restore []func()
	for _, pool := range z.serverPools {
		restore = append(restore, wrapDecomTestDisks(t, pool, func(disk StorageAPI) StorageAPI {
			return decomConfigReadErrorDisk{disk, pathJoin(bucketMetaPrefix, bucket, bucketMetadataFile)}
		}))
	}
	if err := z.poolMeta.Decommission(0, poolSpaceInfo{}); err != nil {
		t.Fatal(err)
	}
	z.poolMeta.QueueBuckets(0, []decomBucketInfo{{Name: bucket}})
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; status.Complete || !status.Failed || status.ItemsDecommissionFailed != 1 {
		t.Errorf("decommission complete=%t, failed=%t, failed items=%d", status.Complete, status.Failed, status.ItemsDecommissionFailed)
	}
	if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, ObjectOptions{}); err != nil || len(queue) != 0 {
		t.Errorf("source read error=%v, queued expiries=%d after failed recheck", err, len(queue))
	}

	for _, restoreDisks := range restore {
		restoreDisks()
	}
	if err := z.StartDecommission(ctx, 0); err != nil {
		t.Fatal(err)
	}
	z.doDecommissionInRoutine(ctx, 0)
	if status := z.poolMeta.Pools[0].Decommission; !status.Complete || status.ItemsDecommissionFailed != 0 {
		t.Errorf("retry complete=%t, failed items=%d", status.Complete, status.ItemsDecommissionFailed)
	}
	if _, err := z.serverPools[0].GetObjectInfo(ctx, bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) || len(queue) != 1 {
		t.Errorf("source read error=%v, queued expiries=%d after retry", err, len(queue))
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
		{"noncurrent-successor", "noncurrent-bucket", "noncurrent/expired", successor, latest, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			opts := ObjectOptions{VersionID: tt.version, Versioned: true}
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
	t.Run("permanent-expiry", func(t *testing.T) {
		for _, p := range z.serverPools {
			for _, candidate := range []struct{ bucket, object, version string }{
				{"unversioned-bucket", key, ""},
				{"noncurrent-bucket", "noncurrent/expired", expired},
			} {
				_, err := p.GetObjectInfo(ctx, candidate.bucket, candidate.object, ObjectOptions{VersionID: candidate.version})
				if !isErrObjectNotFound(err) && !isErrVersionNotFound(err) {
					t.Errorf("%s/%s (%s) should be absent: %v", candidate.bucket, candidate.object, candidate.version, err)
				}
			}
		}
	})

	queued := map[string]lifecycle.Action{}
	if len(queue) != 2 {
		t.Errorf("got %d expiration tasks, want 2", len(queue))
	}
	for len(queue) > 0 {
		task := (<-queue).(expiryTask)
		queued[task.objInfo.Bucket] = task.event.Action
		if task.objInfo.Bucket == "noncurrent-bucket" && task.objInfo.VersionID != expired {
			t.Errorf("queued version %q, want %q", task.objInfo.VersionID, expired)
		}
	}
	if queued["noncurrent-bucket"] != lifecycle.DeleteVersionAction || queued["unversioned-bucket"] != lifecycle.DeleteAction {
		t.Errorf("unexpected expiration tasks: %v", queued)
	}

	t.Run("completion-verification", func(t *testing.T) {
		// Leave an eligible object in the source pool, as can happen if
		// source cleanup failed and the expiry worker has not run.
		put("unversioned-bucket", key, body, ObjectOptions{MTime: older})
		if err := z.checkAfterDecom(ctx, 0); err != nil {
			t.Fatalf("permanent expiry should not prevent completion: %v", err)
		}
		select {
		case op := <-queue:
			if task := op.(expiryTask); task.objInfo.Bucket != "unversioned-bucket" {
				t.Fatalf("unexpected expiry task: %s", task.objInfo.Bucket)
			}
		default:
			t.Fatal("completion verification did not queue permanent expiry")
		}

		put("locked-bucket", key, body, ObjectOptions{Versioned: true, MTime: older, UserDefined: locked})
		if err := z.checkAfterDecom(ctx, 0); err == nil || !strings.Contains(err.Error(), "locked-bucket") {
			t.Errorf("verification should detect the retained source version: %v", err)
		}
		for len(queue) > 0 {
			if task := (<-queue).(expiryTask); task.objInfo.Bucket == "locked-bucket" {
				t.Error("verification queued a version that must be moved")
			}
		}
	})
}

func TestDecommissionLifecycleActionMatrix(t *testing.T) {
	const id = "b2ffb29e-0c93-49e5-bac8-6ec476354003"
	states := []struct {
		name, key      string
		vc             *versioning.Versioning
		nullIsTargeted bool
		unversioned    bool
	}{
		{"unversioned", "object", &versioning.Versioning{}, false, true},
		{"enabled", "object", &versioning.Versioning{Status: versioning.Enabled}, true, false},
		{"suspended", "object", &versioning.Versioning{Status: versioning.Suspended}, true, false},
		{"excluded-prefix", "excluded/object", &versioning.Versioning{
			Status: versioning.Enabled, ExcludedPrefixes: []versioning.ExcludedPrefix{{Prefix: "excluded/"}},
		}, true, false},
		{"excluded-folder", "folder/", &versioning.Versioning{Status: versioning.Enabled, ExcludeFolders: true}, true, false},
		{"missing-config", "object", nil, false, false},
		{"unknown-status", "object", &versioning.Versioning{Status: "Unknown"}, false, false},
	}
	versions := []struct {
		name             string
		fi               FileInfo
		expiresByKey     bool
		expiresByVersion bool
	}{
		{"current-id", FileInfo{VersionID: id, IsLatest: true, NumVersions: 1}, false, false},
		{"current-null", FileInfo{IsLatest: true, NumVersions: 1}, true, false},
		{"current-null-with-older-version", FileInfo{IsLatest: true, NumVersions: 2}, false, false},
		{"noncurrent-id", FileInfo{VersionID: id, NumVersions: 2}, false, true},
		{"noncurrent-null", FileInfo{NumVersions: 2}, false, true},
		{"only-marker-id", FileInfo{VersionID: id, IsLatest: true, Deleted: true, NumVersions: 1}, false, true},
		{"only-marker-null", FileInfo{IsLatest: true, Deleted: true, NumVersions: 1}, false, true},
		{"current-marker-id", FileInfo{VersionID: id, IsLatest: true, Deleted: true, NumVersions: 2}, false, false},
		{"current-marker-null", FileInfo{IsLatest: true, Deleted: true, NumVersions: 2}, false, false},
		{"noncurrent-marker-id", FileInfo{VersionID: id, Deleted: true, NumVersions: 2}, false, true},
		{"noncurrent-marker-null", FileInfo{Deleted: true, NumVersions: 2}, false, true},
		{"inconsistent-version-count", FileInfo{VersionID: id, NumVersions: 1}, false, false},
	}

	for _, state := range states {
		t.Run(state.name, func(t *testing.T) {
			for _, v := range versions {
				versioned := state.vc != nil && state.vc.Versioned(state.key)
				obj := v.fi.ToObjectInfo("matrix-bucket", state.key, versioned)
				for action := lifecycle.NoneAction; action <= lifecycle.ActionCount; action++ {
					for _, locked := range []bool{false, true} {
						want := action == lifecycle.DeleteAction && state.unversioned && v.expiresByKey && !locked ||
							action == lifecycle.DeleteVersionAction && v.expiresByVersion &&
								(v.fi.VersionID != "" || state.nullIsTargeted) && (!locked || v.fi.Deleted)
						lr := objectlock.Retention{LockEnabled: locked}
						if got := decommissionExpiryDeletesVersion(action, state.vc, lr, obj); got != want {
							t.Errorf("%s, %s, lock enabled=%t: skip=%t, want %t", v.name, action, locked, got, want)
						}
					}
				}
			}
		})
	}

	vc := &versioning.Versioning{Status: versioning.Enabled}
	for _, tt := range []struct {
		name string
		obj  ObjectInfo
	}{
		{"tiered", ObjectInfo{VersionID: id, NumVersions: 2, TransitionedObject: TransitionedObject{Status: lifecycle.TransitionComplete}}},
		{"purge-pending", ObjectInfo{VersionID: id, NumVersions: 2, VersionPurgeStatus: replication.VersionPurgePending}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if decommissionExpiryDeletesVersion(lifecycle.DeleteVersionAction, vc, objectlock.Retention{}, tt.obj) {
				t.Error("version must be moved")
			}
		})
	}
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
