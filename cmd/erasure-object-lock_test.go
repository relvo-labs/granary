// Copyright (c) 2015-2026 MinIO, Inc.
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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/crypto"
	"github.com/relvo-labs/granary/internal/dsync"
	"github.com/relvo-labs/granary/internal/hash"
)

const lockNodesTestBucket = "object-lock-nodes"

// objectLockFixture is a deployment in one process.
type objectLockFixture struct {
	z     *erasureServerPools
	nodes []*lockTestNode // nil if not distributed
}

// lockTestNode is the lock server of a node.
type lockTestNode struct {
	*localLocker
	locks atomic.Int64 // requested write locks
	delay atomic.Int64 // nanoseconds a write lock takes
	down  atomic.Bool

	unlockDelay atomic.Int64 // nanoseconds releasing a write lock takes

	mu     sync.Mutex
	denied func(args dsync.LockArgs) // called for every write lock not granted
}

func (n *lockTestNode) Lock(ctx context.Context, args dsync.LockArgs) (bool, error) {
	n.locks.Add(1)
	time.Sleep(time.Duration(n.delay.Load()))
	if n.down.Load() {
		return false, errors.New("node is down")
	}
	ok, err := n.localLocker.Lock(ctx, args)
	n.mu.Lock()
	denied := n.denied
	n.mu.Unlock()
	if !ok && denied != nil {
		denied(args)
	}
	return ok, err
}

func (n *lockTestNode) Unlock(ctx context.Context, args dsync.LockArgs) (bool, error) {
	time.Sleep(time.Duration(n.unlockDelay.Load()))
	return n.localLocker.Unlock(ctx, args)
}

// objectLockDeployments are the smallest deployments in which objects of
// different sets have different locks, as the nodes of every set by pool.
var objectLockDeployments = []struct {
	name  string
	nodes [][][]int // nil for a single node with the given pools
	pools int
}{
	{name: "one pool with two sets", nodes: [][][]int{{{0, 1, 2, 3}, {4, 5, 6, 7}}}},
	{name: "two pools", nodes: [][][]int{{{0, 1, 2, 3}}, {{4, 5, 6, 7}}}},
	{name: "two pools on a single node", pools: 2},
}

func forEachObjectLockDeployment(t *testing.T, fn func(t *testing.T, f *objectLockFixture)) {
	for _, deployment := range objectLockDeployments {
		t.Run(deployment.name, func(t *testing.T) {
			if deployment.nodes == nil {
				fn(t, newLocalLockFixture(t, slices.Repeat([]int{1}, deployment.pools)...))
				return
			}
			fn(t, newObjectLockFixture(t, deployment.nodes))
		})
	}
}

// newObjectLockFixture returns a distributed deployment. nodes are the four
// nodes of every set by pool.
func newObjectLockFixture(t *testing.T, nodes [][][]int) *objectLockFixture {
	t.Helper()
	var sets []int
	for _, pool := range nodes {
		sets = append(sets, len(pool))
	}
	f := newLocalLockFixture(t, sets...)
	for poolIdx, pool := range f.z.serverPools {
		mutex := newNSLock(true)
		for setIdx, set := range pool.sets {
			pool.erasureLockers[setIdx] = nil
			for _, node := range nodes[poolIdx][setIdx] {
				for node >= len(f.nodes) {
					f.nodes = append(f.nodes, &lockTestNode{localLocker: newLocker()})
				}
				pool.erasureLockers[setIdx] = append(pool.erasureLockers[setIdx], f.nodes[node])
			}
			set.nsMutex = mutex
		}
	}
	return f
}

// newLocalLockFixture returns a deployment on a single node with the given
// number of sets by pool.
func newLocalLockFixture(t *testing.T, sets ...int) *objectLockFixture {
	t.Helper()
	return newLocalLockFixtureWithDrives(t, 4, sets...)
}

func newLocalLockFixtureWithDrives(t *testing.T, drivesPerSet int, sets ...int) *objectLockFixture {
	t.Helper()
	var pools EndpointServerPools
	var dirs []string
	for poolIdx, setCount := range sets {
		poolDirs, err := getRandomDisks(setCount * drivesPerSet)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, poolDirs...)
		pools = append(pools, PoolEndpoints{
			SetCount:     setCount,
			DrivesPerSet: drivesPerSet,
			Endpoints:    mustGetNewEndpoints(poolIdx, drivesPerSet, poolDirs...),
			CmdLine:      strings.Join(poolDirs, " "),
		})
	}
	t.Cleanup(func() { removeRoots(dirs) })
	obj, _, err := initObjectLayer(t.Context(), pools)
	if err != nil {
		t.Fatal(err)
	}
	prevLayer := newObjectLayerFn()
	t.Cleanup(func() {
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
	})
	setObjectLayer(obj)
	setBatchExpireStorageClass(t, drivesPerSet, "")

	if err := obj.MakeBucket(t.Context(), lockNodesTestBucket, MakeBucketOptions{LockEnabled: true}); err != nil {
		t.Fatal(err)
	}
	return &objectLockFixture{z: obj.(*erasureServerPools)}
}

// objectIn returns the name of an object that belongs to the given set.
func (f *objectLockFixture) objectIn(prefix string, poolIdx, setIdx int) string {
	for i := 0; ; i++ {
		if name := fmt.Sprintf("%s-%d", prefix, i); f.z.serverPools[poolIdx].getHashedSetIndex(name) == setIdx {
			return name
		}
	}
}

// forEachSet runs fn for an object of every set that doesn't have the nodes
// of the first set.
func (f *objectLockFixture) forEachOtherSet(t *testing.T, fn func(t *testing.T, set *erasureObjects, object string)) {
	for poolIdx, pool := range f.z.serverPools {
		for setIdx, set := range pool.sets {
			if poolIdx == 0 && setIdx == 0 {
				continue
			}
			t.Run(fmt.Sprintf("pool %d set %d", poolIdx, setIdx), func(t *testing.T) {
				fn(t, set, f.objectIn("object", poolIdx, setIdx))
			})
		}
	}
}

func (f *objectLockFixture) put(ctx context.Context, t *testing.T, set *erasureObjects, object, versionID, data string, meta map[string]string) error {
	t.Helper()
	// The pool is given, the server would choose one by free space.
	_, err := f.z.serverPools[set.poolIndex].PutObject(ctx, lockNodesTestBucket, object,
		mustGetPutObjReader(t, bytes.NewReader([]byte(data)), int64(len(data)), "", ""),
		ObjectOptions{Versioned: true, VersionID: versionID, UserDefined: meta})
	return err
}

// locked returns whether a write lock on the object is held on the nodes of set.
func (f *objectLockFixture) locked(set *erasureObjects, object string) bool {
	resource := pathJoin(lockNodesTestBucket, object)
	if f.nodes == nil {
		set.nsMutex.lockMapMutex.Lock()
		defer set.nsMutex.lockMapMutex.Unlock()
		return set.nsMutex.lockMap[resource] != nil
	}
	lockers, _ := set.getLockers()
	var n int
	for _, locker := range lockers {
		if isWriteLock(locker.(*lockTestNode).DupLockMap()[resource]) {
			n++
		}
	}
	return n > len(lockers)/2
}

// objectLockDeletes delete a version, and call check for it while they hold
// the lock and before anything is removed.
var objectLockDeletes = []struct {
	name string
	del  func(ctx context.Context, z *erasureServerPools, object, versionID string, check EvalRetentionBypassFn) error
}{
	{"delete", func(ctx context.Context, z *erasureServerPools, object, versionID string, check EvalRetentionBypassFn) error {
		_, err := z.DeleteObject(ctx, lockNodesTestBucket, object, ObjectOptions{
			Versioned: true, VersionID: versionID, EvalRetentionBypassFn: check,
		})
		return err
	}},
	{"bulk delete", func(ctx context.Context, z *erasureServerPools, object, versionID string, check EvalRetentionBypassFn) error {
		_, errs := z.DeleteObjects(ctx, lockNodesTestBucket, []ObjectToDelete{
			{ObjectV: ObjectV{ObjectName: object, VersionID: versionID}},
		}, ObjectOptions{Versioned: true, EvalRetentionBypassFn: check})
		return errs[0]
	}},
}

func refuseLegalHold(oi ObjectInfo, err error) error {
	if err != nil {
		return err
	}
	if objectlock.GetObjectLegalHoldMeta(oi.UserDefined).Status == objectlock.LegalHoldOn {
		return ObjectLocked{Bucket: oi.Bucket, Object: oi.Name, VersionID: oi.VersionID}
	}
	return nil
}

// TestDeleteAndUploadShareLock verifies that an object can't be locked by a
// delete and by an upload at the same time.
func TestDeleteAndUploadShareLock(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		for _, tt := range objectLockDeletes {
			t.Run(tt.name, func(t *testing.T) {
				f.forEachOtherSet(t, func(t *testing.T, set *erasureObjects, object string) {
					versionID := mustGetUUID()
					if err := f.put(t.Context(), t, set, object, versionID, "data", nil); err != nil {
						t.Fatal(err)
					}
					var checked bool
					err := tt.del(t.Context(), f.z, object, versionID, func(ObjectInfo, error) error {
						if checked {
							return nil
						}
						checked = true
						if !f.locked(f.z.serverPools[0].sets[0], object) {
							t.Error("the delete doesn't hold its lock")
						}
						// This is the lock an upload takes to commit.
						lk := set.NewNSLock(lockNodesTestBucket, object)
						lkctx, err := lk.GetLock(t.Context(), newDynamicTimeout(100*time.Millisecond, 100*time.Millisecond))
						if err == nil {
							t.Error("the delete and an upload hold the write lock of the object at the same time")
							lk.Unlock(lkctx)
						} else if !errors.As(err, &OperationTimedOut{}) {
							t.Error(err)
						}
						return nil
					})
					if err != nil || !checked {
						t.Fatalf("delete returned %v, checked: %v", err, checked)
					}
				})
			})
		}
	})
}

// TestDeleteKeepsProtectedUpload verifies that a delete doesn't remove a
// protected version that was stored after it checked the protection. The
// upload replaces a version, like one from a replication source does.
func TestDeleteKeepsProtectedUpload(t *testing.T) {
	legalHold := map[string]string{strings.ToLower(objectlock.AmzObjectLockLegalHold): string(objectlock.LegalHoldOn)}
	writes := []struct {
		name  string
		write func(t *testing.T, f *objectLockFixture, set *erasureObjects, object, versionID string) error
	}{
		{"upload", func(t *testing.T, f *objectLockFixture, set *erasureObjects, object, versionID string) error {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			return f.put(ctx, t, set, object, versionID, "protected", legalHold)
		}},
		{"legal hold", func(t *testing.T, f *objectLockFixture, _ *erasureObjects, object, versionID string) error {
			ctx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
			defer cancel()
			_, err := f.z.PutObjectMetadata(ctx, lockNodesTestBucket, object, ObjectOptions{
				Versioned: true, VersionID: versionID, MTime: UTCNow(),
				EvalMetadataFn: func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
					for k, v := range legalHold {
						oi.UserDefined[k] = v
					}
					return ReplicateDecision{}, nil
				},
			})
			return err
		}},
	}
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		for _, w := range writes {
			for _, tt := range objectLockDeletes {
				t.Run(w.name+" during "+tt.name, func(t *testing.T) {
					f.forEachOtherSet(t, func(t *testing.T, set *erasureObjects, object string) {
						versionID := mustGetUUID()
						if err := f.put(t.Context(), t, set, object, versionID, "data", nil); err != nil {
							t.Fatal(err)
						}
						var checked, stored bool
						err := tt.del(t.Context(), f.z, object, versionID, func(oi ObjectInfo, err error) error {
							err = refuseLegalHold(oi, err)
							// A bulk delete checks the copy of every drive, all of which have been read.
							if err == nil && !checked {
								stored = w.write(t, f, set, object, versionID) == nil
							}
							checked = true
							return err
						})
						if !checked {
							t.Fatal("the protection was not checked")
						}
						_, infoErr := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{Versioned: true, VersionID: versionID})
						if stored && infoErr != nil {
							t.Errorf("%s was confirmed to the client, but the delete (error: %v) removed the protected version: %v", w.name, err, infoErr)
						}
					})
				})
			}
		}
	})
}

// openSource opens an object for reading, which holds a read lock on it until
// it is closed. The object must be too large to be inlined.
func (f *objectLockFixture) openSource(t *testing.T, object string) *GetObjectReader {
	t.Helper()
	gr, err := f.z.GetObjectNInfo(t.Context(), lockNodesTestBucket, object, nil, nil, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { gr.Close() })
	return gr
}

// awaitDenied returns a channel that is closed when a write lock on the object
// is denied on the nodes of set.
func (f *objectLockFixture) awaitDenied(set *erasureObjects, object string) <-chan struct{} {
	denied := make(chan struct{})
	var once sync.Once
	lockers, _ := set.getLockers()
	for _, locker := range lockers {
		node := locker.(*lockTestNode)
		node.mu.Lock()
		node.denied = func(args dsync.LockArgs) {
			if slices.Contains(args.Resources, pathJoin(lockNodesTestBucket, object)) {
				once.Do(func() { close(denied) })
			}
		}
		node.mu.Unlock()
	}
	return denied
}

const lockNodesLargeObject = 2 << 20 // not inlined

// renameHookDisk calls before when an object is stored on the drive.
type renameHookDisk struct {
	StorageAPI
	before func()
}

func (d *renameHookDisk) RenameData(ctx context.Context, srcVolume, srcPath string, fi FileInfo, dstVolume, dstPath string, opts RenameOptions) (RenameDataResp, error) {
	d.before()
	return d.StorageAPI.RenameData(ctx, srcVolume, srcPath, fi, dstVolume, dstPath, opts)
}

// TestDeleteDuringHealing verifies that healing doesn't write back a version
// that is deleted after healing has read it (issue #228).
func TestDeleteDuringHealing(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		for _, tt := range objectLockDeletes {
			t.Run(tt.name, func(t *testing.T) {
				f.forEachOtherSet(t, func(t *testing.T, set *erasureObjects, object string) {
					versionID := mustGetUUID()
					if err := f.put(t.Context(), t, set, object, versionID, "data", nil); err != nil {
						t.Fatal(err)
					}
					f.awaitUnlocked(t)
					// One drive has lost the object.
					pool := f.z.serverPools[set.poolIndex]
					disks := pool.GetDisks(set.setIndex)()
					drive := disks[1]
					setDrive := func(disk StorageAPI) {
						pool.erasureDisksMu.Lock()
						defer pool.erasureDisksMu.Unlock()
						pool.erasureDisks[set.setIndex][1] = disk
					}
					defer setDrive(drive)
					if err := drive.Delete(t.Context(), lockNodesTestBucket, object, DeleteOptions{Recursive: true}); err != nil {
						t.Fatal(err)
					}

					deleted := make(chan error, 1)
					var healed bool
					setDrive(&renameHookDisk{drive, func() {
						healed = true
						done := make(chan struct{})
						go func() {
							defer close(done)
							deleted <- tt.del(t.Context(), f.z, object, versionID, refuseLegalHold)
						}()
						select {
						case <-done:
							t.Error("the version was deleted while healing holds its lock")
						case <-time.After(300 * time.Millisecond):
						}
					}})
					if _, err := f.z.HealObject(t.Context(), lockNodesTestBucket, object, versionID, madmin.HealOpts{}); err != nil {
						t.Fatal(err)
					}
					if !healed {
						t.Fatal("nothing was healed")
					}
					if err := <-deleted; err != nil {
						t.Fatal(err)
					}
					f.awaitUnlocked(t)
					for i, disk := range disks {
						if _, err := disk.ReadVersion(t.Context(), "", lockNodesTestBucket, object, versionID, ReadOptions{}); err == nil {
							t.Errorf("drive %d still has the deleted version", i)
						}
					}
				})
			})
		}
	})
}

// TestDeleteDuringCopyBetweenSets verifies that deleting the source and the
// destination of a copy together doesn't deadlock with the copy.
func TestDeleteDuringCopyBetweenSets(t *testing.T) {
	copies := []struct {
		name string
		copy func(ctx context.Context, t *testing.T, f *objectLockFixture, src, dst, uploadID string, gr *GetObjectReader) error
	}{
		{"part", func(ctx context.Context, t *testing.T, f *objectLockFixture, src, dst, uploadID string, gr *GetObjectReader) error {
			info := gr.ObjInfo
			info.PutObjReader = mustGetPutObjReader(t, gr, info.Size, "", "")
			_, err := f.z.CopyObjectPart(ctx, lockNodesTestBucket, src, lockNodesTestBucket, dst, uploadID, 1, 0, info.Size, info, ObjectOptions{}, ObjectOptions{})
			return err
		}},
		{"object", func(ctx context.Context, t *testing.T, f *objectLockFixture, src, dst, _ string, gr *GetObjectReader) error {
			info := gr.ObjInfo
			info.PutObjReader = mustGetPutObjReader(t, gr, info.Size, "", "")
			_, err := f.z.CopyObject(ctx, lockNodesTestBucket, src, lockNodesTestBucket, dst, info, ObjectOptions{Versioned: true},
				ObjectOptions{Versioned: true, CloseSourceFn: func() { gr.Close() }})
			return err
		}},
	}
	for _, tt := range copies {
		t.Run(tt.name, func(t *testing.T) {
			f := newObjectLockFixture(t, objectLockDeployments[0].nodes)
			sets := f.z.serverPools[0].sets
			for srcSet := range sets {
				t.Run(fmt.Sprintf("from set %d", srcSet), func(t *testing.T) {
					src, dst := f.objectIn("src", 0, srcSet), f.objectIn("dst", 0, 1-srcSet)
					for i, object := range []string{src, dst} {
						if err := f.put(t.Context(), t, sets[(srcSet+i)%2], object, "", strings.Repeat("x", lockNodesLargeObject), nil); err != nil {
							t.Fatal(err)
						}
					}
					upload, err := f.z.NewMultipartUpload(t.Context(), lockNodesTestBucket, dst, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					gr := f.openSource(t, src)

					waiting := f.awaitDenied(sets[srcSet], src)
					deleted := make(chan []error, 1)
					go func() {
						_, errs := f.z.DeleteObjects(t.Context(), lockNodesTestBucket, []ObjectToDelete{
							{ObjectV: ObjectV{ObjectName: src}}, {ObjectV: ObjectV{ObjectName: dst}},
						}, ObjectOptions{Versioned: true})
						deleted <- errs
					}()
					<-waiting // for the source, which is still being read

					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					if err := tt.copy(ctx, t, f, src, dst, upload.UploadID, gr); err != nil {
						t.Errorf("the copy failed while the delete waits for it: %v", err)
					}
					gr.Close()
					for _, err := range <-deleted {
						if err != nil {
							t.Error(err)
						}
					}
				})
			}
		})
	}
}

// TestCopyInBothDirections verifies that copying an object to another one
// doesn't deadlock with a copy in the other direction, or with deleting both.
func TestCopyInBothDirections(t *testing.T) {
	for _, sameSet := range []bool{false, true} {
		t.Run(fmt.Sprintf("same set %t", sameSet), func(t *testing.T) {
			f := newObjectLockFixture(t, objectLockDeployments[0].nodes)
			bucket, router, err := initAPIHandlerTest(t.Context(), f.z, []string{"CopyObject"}, MakeBucketOptions{})
			if err != nil {
				t.Fatal(err)
			}
			setObjectLayer(f.z)
			setBatchExpireStorageClass(t, f.z.serverPools[0].setDriveCount, "")
			names := [2]string{f.objectIn("a", 0, 0), f.objectIn("b", 0, 1)}
			if sameSet {
				names[0] = f.objectIn("a", 0, 1)
			}
			for _, name := range names {
				if _, err := f.z.PutObject(t.Context(), bucket, name,
					mustGetPutObjReader(t, strings.NewReader(strings.Repeat(name[:1], lockNodesLargeObject)), lockNodesLargeObject, "", ""), ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}

			// Both copies open their source before either continues.
			var opened sync.WaitGroup
			opened.Add(len(names))
			setObjectLayer(&openBarrierLayer{ObjectLayer: f.z, opened: &opened})
			codes := make(chan int, len(names))
			for i, src := range names {
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, names[1-i]), 0, nil,
					globalActiveCred.AccessKey, globalActiveCred.SecretKey, map[string]string{"X-Amz-Copy-Source": pathJoin(bucket, src)})
				if err != nil {
					t.Fatal(err)
				}
				go func() {
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					codes <- rec.Code
				}()
			}
			opened.Wait()
			deleted := make(chan []error, 1)
			go func() {
				_, errs := f.z.DeleteObjects(t.Context(), bucket, []ObjectToDelete{
					{ObjectV: ObjectV{ObjectName: names[0]}}, {ObjectV: ObjectV{ObjectName: names[1]}},
				}, ObjectOptions{})
				deleted <- errs
			}()
			timeout := time.After(time.Minute)
			for range names {
				select {
				case code := <-codes:
					if code != http.StatusOK {
						t.Errorf("copy returned HTTP status %d", code)
					}
				case <-timeout:
					t.Fatal("deadlock")
				}
			}
			select {
			case errs := <-deleted:
				if err := errors.Join(errs...); err != nil {
					t.Error(err)
				}
			case <-timeout:
				t.Fatal("deadlock")
			}
		})
	}
}

// openBarrierLayer returns no reader before all expected ones are open.
type openBarrierLayer struct {
	ObjectLayer
	opened *sync.WaitGroup
}

func (l *openBarrierLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	gr, err := l.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, opts)
	if strings.HasPrefix(bucket, minioMetaBucket) {
		return gr, err
	}
	l.opened.Done()
	l.opened.Wait()
	return gr, err
}

// lockNodesWrite is an operation that changes an existing version.
type lockNodesWrite struct {
	name      string
	poolsOnly bool // only used, or done across pools, with several pools
	remote    bool // for a version that was moved to a tier
	write     func(ctx context.Context, f *objectLockFixture, set *erasureObjects, oi ObjectInfo) error
}

func lockNodesWrites() []lockNodesWrite {
	opts := func(oi ObjectInfo) ObjectOptions {
		return ObjectOptions{Versioned: true, VersionID: oi.VersionID, MTime: oi.ModTime}
	}
	writes := []lockNodesWrite{
		{name: "delete all versions", write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			_, err := f.z.DeleteObject(ctx, oi.Bucket, oi.Name, ObjectOptions{DeletePrefix: true, DeletePrefixObject: true})
			return err
		}},
		{name: "metadata", poolsOnly: true, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			_, err := f.z.PutObjectMetadata(ctx, oi.Bucket, oi.Name, opts(oi))
			return err
		}},
		{name: "tags", poolsOnly: true, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			_, err := f.z.PutObjectTags(ctx, oi.Bucket, oi.Name, "a=b", opts(oi))
			return err
		}},
		{name: "delete tags", poolsOnly: true, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			_, err := f.z.DeleteObjectTags(ctx, oi.Bucket, oi.Name, opts(oi))
			return err
		}},
		{name: "copy to itself", write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			oi = oi.Clone()
			oi.metadataOnly = true
			_, err := f.z.CopyObject(ctx, oi.Bucket, oi.Name, oi.Bucket, oi.Name, oi, ObjectOptions{VersionID: oi.VersionID}, opts(oi))
			return err
		}},
		{name: "copy from another object", write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			hr, err := hash.NewReader(ctx, strings.NewReader("copy"), 4, "", "", 4)
			if err != nil {
				return err
			}
			src := ObjectInfo{Size: 4, UserDefined: map[string]string{}, PutObjReader: NewPutObjReader(hr)}
			_, err = f.z.CopyObject(ctx, oi.Bucket, "source", oi.Bucket, oi.Name, src, ObjectOptions{}, opts(oi))
			return err
		}},
		{name: "key rotation", write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			oi = oi.Clone()
			oi.UserDefined[crypto.MetaSealedKeyS3] = "key"
			job := &BatchJobKeyRotateV1{Bucket: oi.Bucket, Encryption: BatchJobKeyRotateEncryption{Type: sses3}}
			if err := job.KeyRotate(ctx, f.z, oi); errors.As(err, &OperationTimedOut{}) {
				return err
			}
			return nil // the version isn't really encrypted
		}},
		{name: "transition", poolsOnly: true, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			o := opts(oi)
			o.Transition = TransitionOptions{Status: lifecycle.TransitionPending, Tier: tierExpiryTestTier, ETag: oi.ETag}
			return f.z.TransitionObject(ctx, oi.Bucket, oi.Name, o)
		}},
		{name: "restore", poolsOnly: true, remote: true, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			o := opts(oi)
			o.Transition.RestoreRequest = &RestoreObjectRequest{Days: 1}
			return f.z.RestoreTransitionedObject(ctx, oi.Bucket, oi.Name, o)
		}},
		{name: "move tiered version", poolsOnly: true, remote: true, write: func(ctx context.Context, f *objectLockFixture, set *erasureObjects, oi ObjectInfo) error {
			fi, _, _, err := set.getObjectFileInfo(ctx, oi.Bucket, oi.Name, opts(oi), false)
			if err != nil {
				return err
			}
			o := opts(oi)
			o.DataMovement = true
			o.SrcPoolIdx = 1 - set.poolIndex
			return f.z.DecomTieredObject(ctx, oi.Bucket, oi.Name, fi, o)
		}},
	}
	for _, d := range objectLockDeletes {
		writes = append(writes, lockNodesWrite{name: d.name, write: func(ctx context.Context, f *objectLockFixture, _ *erasureObjects, oi ObjectInfo) error {
			return d.del(ctx, f.z, oi.Name, oi.VersionID, refuseLegalHold)
		}})
	}
	return writes
}

// TestObjectWritesLockEverySet verifies that operations across pools wait for
// uploads and for each other, and then succeed.
func TestObjectWritesLockEverySet(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		useMemTier(t, newMemTier(&opRecorder{}))
		for _, tt := range lockNodesWrites() {
			if tt.poolsOnly && f.z.SinglePool() {
				continue // done by the erasure set, like uploads
			}
			for poolIdx, pool := range f.z.serverPools {
				for setIdx, set := range pool.sets {
					t.Run(fmt.Sprintf("%s in pool %d set %d", tt.name, poolIdx, setIdx), func(t *testing.T) {
						t.Parallel()
						object := f.objectIn(fmt.Sprintf("%s-%d", strings.ReplaceAll(tt.name, " ", "-"), poolIdx), poolIdx, setIdx)
						versionID := mustGetUUID()
						if err := f.put(t.Context(), t, set, object, versionID, "data", nil); err != nil {
							t.Fatal(err)
						}
						info := func() ObjectInfo {
							oi, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{Versioned: true, VersionID: versionID})
							if err != nil {
								t.Fatal(err)
							}
							return oi
						}
						oi := info()
						if tt.remote {
							if err := set.TransitionObject(t.Context(), oi.Bucket, oi.Name, ObjectOptions{
								Versioned: true, VersionID: versionID, MTime: oi.ModTime,
								Transition: TransitionOptions{Tier: tierExpiryTestTier, ETag: oi.ETag},
							}); err != nil {
								t.Fatal(err)
							}
							oi = info()
						}
						for _, lk := range []RWLocker{set.NewNSLock(oi.Bucket, object), f.z.NewNSLock(oi.Bucket, object)} {
							lkctx, err := lk.GetLock(t.Context(), globalOperationTimeout)
							if err != nil {
								t.Fatal(err)
							}
							ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
							err = tt.write(ctx, f, set, oi)
							cancel()
							lk.Unlock(lkctx)
							if !errors.As(err, &OperationTimedOut{}) {
								t.Errorf("got %v while the object is locked, want a timeout", err)
							}
							f.awaitUnlocked(t, object)
						}
						ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
						defer cancel()
						if err := tt.write(ctx, f, set, oi); err != nil {
							t.Errorf("failed although nothing else holds the lock: %v", err)
						}
						f.awaitUnlocked(t, object)
					})
				}
			}
		}
	})
}

// awaitUnlocked fails the test if any of the objects is still locked, or any
// object if none is given. Distributed locks are released in the background.
func (f *objectLockFixture) awaitUnlocked(t *testing.T, objects ...string) {
	t.Helper()
	var left []string
	for range 200 {
		left = left[:0]
		for _, node := range f.nodes {
			for resource := range node.DupLockMap() {
				left = append(left, resource)
			}
		}
		for _, pool := range f.z.serverPools {
			mutex := pool.sets[0].nsMutex
			mutex.lockMapMutex.Lock()
			for resource := range mutex.lockMap {
				left = append(left, resource)
			}
			mutex.lockMapMutex.Unlock()
		}
		if left = slices.DeleteFunc(left, func(resource string) bool {
			return strings.HasPrefix(resource, minioMetaBucket) ||
				len(objects) > 0 && !slices.Contains(objects, strings.TrimPrefix(resource, lockNodesTestBucket+SlashSeparator))
		}); len(left) == 0 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("locks are left: %v", left)
}

// TestRestoreAcrossPools verifies that restoring a version works if the locks
// used across pools and by its erasure set are the same.
func TestRestoreAcrossPools(t *testing.T) {
	for _, nodes := range [][][][]int{nil, {{{0, 1, 2, 3}}, {{0, 1, 2, 3}}}, {{{0, 1, 2, 3}}, {{4, 5, 6, 7}}}} {
		for _, multipart := range []bool{false, true} {
			for _, fail := range []bool{false, true} {
				t.Run(fmt.Sprintf("nodes %v multipart %t fail %t", nodes, multipart, fail), func(t *testing.T) {
					var f *objectLockFixture
					if nodes == nil {
						f = newLocalLockFixture(t, 1, 1)
					} else {
						f = newObjectLockFixture(t, nodes)
					}
					tier := newMemTier(&opRecorder{})
					useMemTier(t, tier)
					for _, pool := range f.z.serverPools {
						set, object := pool.sets[0], fmt.Sprintf("restore-%d", pool.poolIndex)
						const data = "restored data"
						if multipart {
							f.putMultipart(t, set, object, data)
						} else if err := f.put(t.Context(), t, set, object, mustGetUUID(), data, nil); err != nil {
							t.Fatal(err)
						}
						oi, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{Versioned: true})
						if err != nil {
							t.Fatal(err)
						}
						opts := ObjectOptions{Versioned: true, VersionID: oi.VersionID, MTime: oi.ModTime}
						opts.Transition = TransitionOptions{Tier: tierExpiryTestTier, ETag: oi.ETag}
						if err = f.z.TransitionObject(t.Context(), oi.Bucket, object, opts); err != nil {
							t.Fatal(err)
						}
						if fail {
							tier.mu.Lock()
							clear(tier.objects)
							tier.mu.Unlock()
						}
						ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
						opts.Transition = TransitionOptions{RestoreRequest: &RestoreObjectRequest{Days: 1}}
						err = f.z.RestoreTransitionedObject(ctx, oi.Bucket, object, opts)
						timedOut := ctx.Err() != nil
						cancel()
						if timedOut || (err != nil) != fail {
							t.Fatalf("pool %d: restore returned %v, timed out: %t", pool.poolIndex, err, timedOut)
						}
						if !fail {
							gr, err := f.z.GetObjectNInfo(t.Context(), oi.Bucket, object, nil, nil, ObjectOptions{Versioned: true})
							if err != nil {
								t.Fatal(err)
							}
							got, err := io.ReadAll(gr)
							gr.Close()
							if err != nil || string(got) != data || gr.ObjInfo.RestoreExpires.IsZero() {
								t.Errorf("got %q (error: %v), restored until %v", got, err, gr.ObjInfo.RestoreExpires)
							}
						}
						f.awaitUnlocked(t)
					}
				})
			}
		}
	}
}

func (f *objectLockFixture) putMultipart(t *testing.T, set *erasureObjects, object, data string) {
	t.Helper()
	upload, err := set.NewMultipartUpload(t.Context(), lockNodesTestBucket, object, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	part, err := set.PutObjectPart(t.Context(), lockNodesTestBucket, object, upload.UploadID, 1,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = set.CompleteMultipartUpload(t.Context(), lockNodesTestBucket, object, upload.UploadID,
		[]CompletePart{{PartNumber: 1, ETag: part.ETag}}, ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
}

// TestObjectWriteLockFailure verifies that no lock is left if one of them
// can't be taken.
func TestObjectWriteLockFailure(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		last := f.z.serverPools[len(f.z.serverPools)-1]
		set := last.sets[len(last.sets)-1]
		objects := []string{f.objectIn("a", last.poolIndex, set.setIndex), f.objectIn("b", last.poolIndex, set.setIndex), f.objectIn("c", 0, 0)}
		for _, canceled := range []bool{false, true} {
			t.Run(fmt.Sprintf("canceled %t", canceled), func(t *testing.T) {
				upload := set.NewNSLock(lockNodesTestBucket, objects[1])
				uploadCtx, err := upload.GetLock(t.Context(), globalOperationTimeout)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				timeout := newDynamicTimeout(500*time.Millisecond, 500*time.Millisecond)
				if canceled {
					timeout = newDynamicTimeout(time.Minute, time.Minute)
					time.AfterFunc(300*time.Millisecond, cancel)
				}
				lk := f.z.newObjectWriteLock(lockNodesTestBucket, objects...)
				_, err = lk.GetLock(ctx, timeout)
				if canceled && !errors.Is(err, context.Canceled) || !canceled && !errors.As(err, &OperationTimedOut{}) {
					t.Errorf("unexpected error %v", err)
				}
				upload.Unlock(uploadCtx)
				f.awaitUnlocked(t)

				lkctx, err := lk.GetLock(t.Context(), globalOperationTimeout)
				if err != nil {
					t.Fatal(err)
				}
				lk.Unlock(lkctx)
				if lkctx.Context().Err() == nil {
					t.Error("the context is still valid after releasing the lock")
				}
				f.awaitUnlocked(t)
			})
		}
	})
}

// TestObjectWriteLockSameNodes verifies that an object is locked once if all
// sets use the same nodes.
func TestObjectWriteLockSameNodes(t *testing.T) {
	for _, nodes := range [][][][]int{
		{{{0, 1, 2, 3}}},
		{{{0, 1, 2, 3}, {3, 2, 1, 0}}},
		{{{0, 1, 2, 3}}, {{1, 0, 3, 2}, {0, 1, 2, 3}}},
	} {
		t.Run(fmt.Sprint(nodes), func(t *testing.T) {
			f := newObjectLockFixture(t, nodes)
			var objects []ObjectToDelete
			for i := range 20 {
				objects = append(objects, ObjectToDelete{ObjectV: ObjectV{ObjectName: fmt.Sprint(i)}})
			}
			for name, del := range map[string]func(){
				"delete": func() { f.z.DeleteObject(t.Context(), lockNodesTestBucket, "object", ObjectOptions{}) },
				"bulk":   func() { f.z.DeleteObjects(t.Context(), lockNodesTestBucket, objects, ObjectOptions{}) },
			} {
				for _, node := range f.nodes {
					node.locks.Store(0)
				}
				del()
				for i, node := range f.nodes {
					if got := node.locks.Load(); got != 1 {
						t.Errorf("%s: %d write locks requested from node %d, want 1", name, got, i)
					}
				}
			}
		})
	}
	t.Run("single node", func(t *testing.T) {
		f := newLocalLockFixture(t, 2)
		if lk, ok := f.z.newObjectWriteLock(lockNodesTestBucket, f.objectIn("a", 0, 0), f.objectIn("b", 0, 1)).(*localLockInstance); !ok || len(lk.paths) != 2 {
			t.Errorf("got %T, want the lock used so far", lk)
		}
		if parts := f.z.splitByLockNodes([]ObjectToDelete{{ObjectV: ObjectV{ObjectName: f.objectIn("a", 0, 0)}}, {ObjectV: ObjectV{ObjectName: f.objectIn("b", 0, 1)}}}); parts != nil {
			t.Errorf("a bulk delete is split into %v", parts)
		}
	})
}

// TestObjectWriteLockSharedNodes verifies that sets may have some nodes in
// common. A node doesn't grant a second lock on the same object.
func TestObjectWriteLockSharedNodes(t *testing.T) {
	for _, nodes := range [][][][]int{
		{{{0, 1, 2, 3}, {2, 3, 4, 5}}},
		{{{0, 1, 2, 3}, {1, 2, 3, 4}}},
		{{{0, 1, 2, 3}, {0, 1}}},
		{{{0, 1}}, {{0, 1, 2, 3}}},
		{{{0, 1, 2, 3}}, {{4, 5, 6, 7}, {8, 9, 10, 11}}, {{6, 7, 8, 9}}},
		{{{0, 1, 2, 3}}, {{2, 3, 4, 5}, {6, 7, 8, 9}}, {{0, 1, 4, 6}}},
	} {
		for _, down := range []bool{false, true} {
			if down && len(nodes[0][0]) < 3 || down && len(nodes[len(nodes)-1][len(nodes[len(nodes)-1])-1]) < 3 {
				continue // no quorum without the node
			}
			t.Run(fmt.Sprintf("%v down %t", nodes, down), func(t *testing.T) {
				f := newObjectLockFixture(t, nodes)
				if down {
					f.nodes[3].down.Store(true)
				}
				var objects []string
				for i := range 50 {
					objects = append(objects, fmt.Sprintf("object-%d", i))
				}
				ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
				defer cancel()
				lk := f.z.newObjectWriteLock(lockNodesTestBucket, objects...)
				lkctx, err := lk.GetLock(ctx, globalOperationTimeout)
				if err != nil {
					t.Fatal(err)
				}
				for _, object := range objects {
					for _, pool := range f.z.serverPools {
						upload := pool.getHashedSet(object).NewNSLock(lockNodesTestBucket, object)
						// Try once.
						uploadCtx, err := upload.GetLock(t.Context(), newDynamicTimeoutWithOpts(dynamicTimeoutOpts{timeout: time.Minute, minimum: time.Minute, retryInterval: -1}))
						if err == nil {
							upload.Unlock(uploadCtx)
							t.Errorf("%s can be uploaded to pool %d", object, pool.poolIndex)
						}
					}
				}
				if l, ok := lk.(*objectWriteLock); ok {
					for i, held := range l.held {
						lockers := l.lockersOf(i)
						for n, granted := range held.dist.rwMutex.WriteLocked() {
							if !granted {
								continue
							}
							if ok, err := lockers[n].Refresh(t.Context(), dsync.LockArgs{UID: held.dist.opsID}); !ok || err != nil {
								t.Errorf("node %d of group %d doesn't refresh the lock: %v", n, i, err)
							}
						}
					}
				}
				lk.Unlock(lkctx)
				f.awaitUnlocked(t)
			})
		}
	}
}

// objectLockLayouts have at least three groups of nodes, given like
// objectLockDeployments.
var objectLockLayouts = []struct {
	name     string
	nodes    [][][]int
	pools    int
	together bool // no node is in two groups
}{
	{name: "separate nodes", nodes: [][][]int{{{0, 1, 2, 3}}, {{4, 5, 6, 7}, {8, 9, 10, 11}}}, together: true},
	{name: "separate pools on a single node", pools: 3, together: true},
	{name: "shared nodes", nodes: [][][]int{{{0, 1, 2, 3}}, {{4, 5, 6, 7}, {8, 9, 10, 11}}, {{7, 8, 12, 13}}}},
	{name: "nodes shared with the first set", nodes: [][][]int{{{0, 1, 2, 3}}, {{3, 4, 5, 6}, {8, 9, 10, 11}}}},
}

// TestObjectWriteLockInternalFiles checks that files of the server itself are
// only locked on the nodes of the first set. Otherwise, a user couldn't be
// removed while nodes of another pool are down.
func TestObjectWriteLockInternalFiles(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		f.forEachOtherSet(t, func(t *testing.T, _ *erasureObjects, object string) {
			if lk, ok := f.z.newObjectWriteLock(lockNodesTestBucket, object).(*objectWriteLock); !ok || len(lk.groups) < 2 {
				t.Errorf("an object is not locked on the nodes of its set: %v", lk)
			}
			if lk, ok := f.z.newObjectWriteLock(minioMetaBucket, object).(*objectWriteLock); ok {
				t.Errorf("an internal file is locked by %d groups of nodes", len(lk.groups))
			}
		})
	})
}

// forEachObjectLockLayout runs fn with objects that need all groups. The clock
// in fn is a fake one. The test fails if fn leaves a goroutine behind.
func forEachObjectLockLayout(t *testing.T, fn func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool)) {
	for _, layout := range objectLockLayouts {
		t.Run(layout.name, func(t *testing.T) {
			var f *objectLockFixture
			if layout.nodes == nil {
				f = newLocalLockFixture(t, slices.Repeat([]int{1}, layout.pools)...)
			} else {
				f = newObjectLockFixture(t, layout.nodes)
			}
			var objects []string
			for poolIdx, pool := range f.z.serverPools {
				for setIdx := range pool.sets {
					objects = append(objects, f.objectIn("a", poolIdx, setIdx), f.objectIn("b", poolIdx, setIdx))
				}
			}
			slices.Sort(objects)
			lk, ok := f.z.newObjectWriteLock(lockNodesTestBucket, slices.Compact(objects)...).(*objectWriteLock)
			if !ok || len(lk.groups) < 3 {
				t.Fatalf("got %T for all sets", lk)
			}
			synctest.Test(t, func(t *testing.T) {
				fn(t, f, lk, layout.together)
				f.awaitUnlocked(t)
			})
		})
	}
}

// block takes the lock an upload to the set of group i would take.
func (l *objectWriteLock) block(t *testing.T, i int) (unlock func()) {
	t.Helper()
	lk := l.groups[i].set.NewNSLock(l.bucket, l.groups[i].objects[0])
	lkctx, err := lk.GetLock(t.Context(), globalOperationTimeout)
	if err != nil {
		t.Fatal(err)
	}
	return func() { lk.Unlock(lkctx) }
}

// delayDenied makes nodes take longer to refuse a write lock. The channel is
// closed once one for the group has been refused. Its last node must not be in a
// group before it. Local locks are asked for repeatedly anyway.
func (f *objectLockFixture) delayDenied(g objectLockGroup, delay time.Duration) <-chan struct{} {
	waiting := make(chan struct{})
	if f.nodes == nil {
		close(waiting)
		return waiting
	}
	last := g.lockers[len(g.lockers)-1].(*lockTestNode)
	var once sync.Once
	for _, node := range f.nodes {
		node.mu.Lock()
		node.denied = func(dsync.LockArgs) {
			if node == last {
				once.Do(func() { close(waiting) })
			}
			time.Sleep(delay)
		}
		node.mu.Unlock()
	}
	return waiting
}

// testLockTimeout returns a timeout that doesn't adapt, with a short interval
// between attempts.
func testLockTimeout(d time.Duration) *dynamicTimeout {
	return newDynamicTimeoutWithOpts(dynamicTimeoutOpts{timeout: d, minimum: d, retryInterval: 10 * time.Millisecond})
}

// TestObjectWriteLockOrder verifies which locks are held while another one is
// awaited, and that all are released if it can't be taken.
func TestObjectWriteLockOrder(t *testing.T) {
	for _, cancelAfter := range []time.Duration{0, 2 * time.Second} {
		t.Run(fmt.Sprintf("canceled %t", cancelAfter > 0), func(t *testing.T) {
			forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool) {
				for blocked := range lk.groups {
					unblock := lk.block(t, blocked)
					// The other locks are only held until the nodes have refused this one.
					waiting := f.delayDenied(lk.groups[blocked], 100*time.Millisecond)
					ctx, cancel := context.WithCancel(t.Context())
					if cancelAfter > 0 {
						time.AfterFunc(cancelAfter, cancel)
					}
					start := time.Now()
					done := make(chan error)
					go func() {
						_, err := lk.GetLock(ctx, testLockTimeout(4*time.Second))
						done <- err
					}()
					<-waiting
					time.Sleep(10 * time.Millisecond)
					for i, g := range lk.groups {
						if i == blocked {
							continue
						}
						// With shared nodes, a group later in the order has to wait for this one.
						want := i < blocked || together && blocked > 0
						// Its first object is locked by another operation.
						if got := f.locked(g.set, g.objects[len(g.objects)-1]); got != want {
							t.Errorf("waiting for group %d: group %d is locked: %t, want %t", blocked, i, got, want)
						}
					}
					f.delayDenied(lk.groups[blocked], 0)
					err := <-done
					if took := time.Since(start); cancelAfter > 0 {
						if !errors.Is(err, context.Canceled) || took < cancelAfter || took > cancelAfter+50*time.Millisecond {
							t.Errorf("group %d: got %v after %v, want it to be canceled after %v", blocked, err, took, cancelAfter)
						}
					} else if !errors.As(err, &OperationTimedOut{}) || took < 4*time.Second || took > 4050*time.Millisecond {
						t.Errorf("group %d: got %v after %v, want a timeout after 4s", blocked, err, took)
					}
					cancel()
					unblock()
					f.awaitUnlocked(t)

					// The lock works afterwards.
					lkctx, err := lk.GetLock(t.Context(), testLockTimeout(4*time.Second))
					if err != nil {
						t.Fatal(err)
					}
					if len(lk.held) != len(lk.groups) {
						t.Errorf("%d of %d groups are locked", len(lk.held), len(lk.groups))
					}
					lk.Unlock(lkctx)
					f.awaitUnlocked(t)
				}
			})
		})
	}
}

// TestObjectWriteLockTotalTimeout verifies that the timeout is for all locks.
func TestObjectWriteLockTotalTimeout(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool) {
		first := f.z.NewNSLock(lk.bucket, slices.Clone(lk.groups[0].objects)...)
		firstCtx, err := first.GetLock(t.Context(), testLockTimeout(time.Second))
		if err != nil {
			t.Fatal(err)
		}
		var unblock []func()
		for i, g := range lk.groups[1:] {
			if together || i == len(lk.groups)-2 && !slices.ContainsFunc(g.nodes(), func(node any) bool {
				return slices.Contains(lk.groups[0].nodes(), node)
			}) {
				unblock = append(unblock, lk.block(t, i+1))
			}
		}
		time.AfterFunc(3*time.Second, func() { first.Unlock(firstCtx) })
		start := time.Now()
		_, err = lk.GetLock(t.Context(), testLockTimeout(4*time.Second))
		if took := time.Since(start); !errors.As(err, &OperationTimedOut{}) || took < 4*time.Second || took > 4050*time.Millisecond {
			t.Errorf("got %v after %v, want a timeout after 4s", err, took)
		}
		for _, fn := range unblock {
			fn()
		}
	})
}

// TestObjectWriteLockTotalTimeoutOfRetry verifies the same if the first lock can't
// be taken again after it was given up.
func TestObjectWriteLockTotalTimeoutOfRetry(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		unblock := lk.block(t, len(lk.groups)-1)
		time.AfterFunc(500*time.Millisecond, func() {
			first := f.z.NewNSLock(lk.bucket, slices.Clone(lk.groups[0].objects)...)
			firstCtx, err := first.GetLock(t.Context(), testLockTimeout(time.Minute))
			if err != nil {
				t.Error(err)
				return
			}
			time.Sleep(10 * time.Second)
			first.Unlock(firstCtx)
		})
		start := time.Now()
		_, err := lk.GetLock(t.Context(), testLockTimeout(4*time.Second))
		if took := time.Since(start); !errors.As(err, &OperationTimedOut{}) || took < 4*time.Second || took > 4050*time.Millisecond {
			t.Errorf("got %v after %v, want a timeout after 4s", err, took)
		}
		unblock()
		time.Sleep(20 * time.Second)
	})
}

// TestObjectWriteLockCancelsOthers verifies that a lock that can't be taken ends
// the wait for the others, and that they are released if granted afterwards.
func TestObjectWriteLockCancelsOthers(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		if f.nodes == nil {
			return // no slow nodes
		}
		unblock := lk.block(t, 1)
		lockers, _ := lk.groups[2].set.getLockers()
		for _, locker := range lockers {
			node := locker.(*lockTestNode)
			node.delay.Store(int64(500 * time.Millisecond))
			defer node.delay.Store(0)
		}
		start := time.Now()
		// Try once, which fails for group 1 before group 2 gets a reply.
		_, err := lk.GetLock(t.Context(), newDynamicTimeoutWithOpts(dynamicTimeoutOpts{timeout: time.Minute, minimum: time.Minute, retryInterval: -1}))
		if took := time.Since(start); !errors.As(err, &OperationTimedOut{}) || took > 50*time.Millisecond {
			t.Errorf("got %v after %v, want a timeout at once", err, took)
		}
		unblock()
		time.Sleep(time.Second)
	})
}

// lockUIDs counts the nodes that have a lock with a UID.
func (f *objectLockFixture) lockUIDs(nodes []*lockTestNode) map[string]int {
	uids := make(map[string]int)
	for _, node := range nodes {
		onNode := make(map[string]struct{})
		for _, infos := range node.DupLockMap() {
			for _, info := range infos {
				onNode[info.UID] = struct{}{}
			}
		}
		for uid := range onNode {
			uids[uid]++
		}
	}
	return uids
}

// lockedBy returns the UID of the lock that most of the lockers granted, apart
// from others.
func (f *objectLockFixture) lockedBy(lockers []dsync.NetLocker, others map[string]int) (uid string) {
	var nodes []*lockTestNode
	for _, locker := range lockers {
		nodes = append(nodes, locker.(*lockTestNode))
	}
	uids := f.lockUIDs(nodes)
	for candidate, n := range uids {
		if _, other := others[candidate]; !other && n > uids[uid] {
			uid = candidate
		}
	}
	return uid
}

// TestObjectWriteLockLost verifies that the operation is canceled if any of its
// locks is lost while it runs. If one is lost while it waits for another one, it
// takes all of them again later.
func TestObjectWriteLockLost(t *testing.T) {
	for _, waiting := range []bool{false, true} {
		t.Run(fmt.Sprintf("waiting %t", waiting), func(t *testing.T) {
			forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool) {
				if f.nodes == nil {
					return // can't be lost
				}
				last := len(lk.groups) - 1
				for lost, g := range lk.groups {
					if waiting && lost == last {
						continue
					}
					var unblock func()
					if waiting {
						unblock = lk.block(t, last)
					}
					others := f.lockUIDs(f.nodes)
					var lkctx LockContext
					done := make(chan error, 1)
					go func() {
						var err error
						lkctx, err = lk.GetLock(t.Context(), testLockTimeout(time.Minute))
						done <- err
					}()
					time.Sleep(500 * time.Millisecond)

					// The nodes forget the lock, as if they had been restarted.
					lockers, _ := g.set.getLockers()
					uid := f.lockedBy(lockers, others)
					for _, locker := range lockers {
						locker.ForceUnlock(t.Context(), dsync.LockArgs{UID: uid})
					}

					if waiting {
						time.Sleep(20 * time.Second) // locks are refreshed every 10s
						if len(done) > 0 {
							t.Errorf("group %d: got %v while another one can't be locked", lost, <-done)
						}
						unblock()
						if err := <-done; err != nil || lkctx.Context().Err() != nil {
							t.Fatalf("group %d: got %v, the context is %v", lost, err, lkctx.Context().Err())
						}
						for i, g := range lk.groups {
							for _, object := range g.objects {
								if !f.locked(g.set, object) {
									t.Errorf("group %d was lost, %s isn't locked in group %d", lost, object, i)
								}
							}
						}
						lk.Unlock(lkctx)
					} else {
						if err := <-done; err != nil {
							t.Fatal(err)
						}
						if err := lkctx.Context().Err(); err != nil {
							t.Error(err)
						}
						time.Sleep(11 * time.Second) // locks are refreshed every 10s
						synctest.Wait()
						if !errors.Is(lkctx.Context().Err(), context.Canceled) {
							t.Errorf("group %d was lost, but the operation goes on", lost)
						}
						lk.Unlock(lkctx)
					}
					f.awaitUnlocked(t)
				}
			})
		})
	}
}

// TestObjectWriteLockRoundTrips verifies that more groups don't take longer.
func TestObjectWriteLockRoundTrips(t *testing.T) {
	const roundTrip = 100 * time.Millisecond
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool) {
		if f.nodes == nil {
			return // no round trips
		}
		for _, node := range f.nodes {
			node.delay.Store(int64(roundTrip))
			defer node.delay.Store(0)
		}
		want := time.Duration(len(lk.groups)) * roundTrip
		if together {
			want = 2 * roundTrip
		}
		start := time.Now()
		lkctx, err := lk.GetLock(t.Context(), testLockTimeout(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		if took := time.Since(start); took != want {
			t.Errorf("took %v, want %v", took, want)
		}
		lk.Unlock(lkctx)
	})
}

// lockWaitWrites are requests that lock an object in all pools.
var lockWaitWrites = []struct {
	name    string
	timeout time.Duration
	write   func(ctx context.Context, z *erasureServerPools, object string) error
	done    func(oi ObjectInfo, err error) bool // checks the object afterwards
}{
	{"tags", 10 * time.Minute, func(ctx context.Context, z *erasureServerPools, object string) error {
		_, err := z.PutObjectTags(ctx, lockNodesTestBucket, object, "a=b", ObjectOptions{})
		return err
	}, func(oi ObjectInfo, err error) bool { return err == nil && oi.UserTags == "a=b" }},
	{"delete", 5 * time.Minute, func(ctx context.Context, z *erasureServerPools, object string) error {
		_, err := z.DeleteObject(ctx, lockNodesTestBucket, object, ObjectOptions{})
		return err
	}, func(_ ObjectInfo, err error) bool { return isErrObjectNotFound(err) }},
	{"bulk delete", 10 * time.Minute, func(ctx context.Context, z *erasureServerPools, object string) error {
		_, errs := z.DeleteObjects(ctx, lockNodesTestBucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: object}}}, ObjectOptions{})
		return errs[0]
	}, func(_ ObjectInfo, err error) bool { return isErrObjectNotFound(err) }},
}

// lockWaitLimit is how long a read or an upload may take while another request
// waits for the lock of the object in some pool.
const lockWaitLimit = 3 * time.Second

// lockWaitFixture has an object in the first of two pools, and the timeouts of a
// server that was just started.
func lockWaitFixture(t *testing.T, distributed bool) (f *objectLockFixture, object string) {
	if distributed {
		f = newObjectLockFixture(t, objectLockDeployments[1].nodes)
	} else {
		f = newLocalLockFixture(t, 1, 1)
	}
	prevOp, prevDelete := globalOperationTimeout, globalDeleteOperationTimeout
	t.Cleanup(func() { globalOperationTimeout, globalDeleteOperationTimeout = prevOp, prevDelete })
	globalOperationTimeout = newDynamicTimeout(10*time.Minute, 5*time.Minute)
	globalDeleteOperationTimeout = newDynamicTimeout(5*time.Minute, time.Minute)
	object = "object"
	if err := f.put(t.Context(), t, f.z.serverPools[0].sets[0], object, nullVersionID, "data", nil); err != nil {
		t.Fatal(err)
	}
	f.awaitUnlocked(t)
	return f, object
}

// useDuringLockWait reads the object, and uploads it if upload is set, from time
// to time until stop returns true. None may take long.
func (f *objectLockFixture) useDuringLockWait(t *testing.T, object string, upload bool, stop func() bool) {
	var longest time.Duration
	var wg sync.WaitGroup
	took := make([]time.Duration, 40)
	for n := range took {
		wg.Go(func() {
			time.Sleep(time.Duration(n) * 50 * time.Millisecond)
			start := time.Now()
			if _, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{}); err != nil {
				t.Errorf("read: %v", err)
			}
			took[n] = time.Since(start)
		})
	}
	wg.Wait()
	longest = slices.Max(took)
	for n := 0; !stop(); n++ {
		start := time.Now()
		if _, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{}); err != nil {
			t.Errorf("read: %v", err)
		}
		longest = max(longest, time.Since(start))
		if upload {
			start = time.Now()
			if err := f.put(t.Context(), t, f.z.serverPools[0].sets[0], object, nullVersionID, "data", nil); err != nil {
				t.Errorf("upload: %v", err)
			}
			longest = max(longest, time.Since(start))
		}
		if t.Failed() {
			return
		}
		time.Sleep(time.Duration(n%7) * 700 * time.Millisecond)
	}
	t.Logf("the longest read or upload took %v", longest)
	if longest > lockWaitLimit {
		t.Errorf("a read or upload took %v, want at most %v", longest, lockWaitLimit)
	}
}

// TestObjectWriteLockWaitWithNodesDown verifies that a request that can't get the
// lock in one pool neither blocks reads of the object nor uploads to another
// pool, and that it succeeds if the nodes come back.
func TestObjectWriteLockWaitWithNodesDown(t *testing.T) {
	for i := range len(lockWaitWrites) * 8 {
		tt, upload, comeBack, hang := lockWaitWrites[i/8], i&1 != 0, i&2 != 0, i&4 != 0
		t.Run(fmt.Sprintf("%s upload %t come back %t hang %t", tt.name, upload, comeBack, hang), func(t *testing.T) {
			f, object := lockWaitFixture(t, true)
			synctest.Test(t, func(t *testing.T) {
				const recoverAfter = 2 * time.Minute
				setDown := func(down bool) {
					for _, node := range f.nodes[4:6] {
						switch {
						case !hang:
							node.down.Store(down)
						case down:
							node.delay.Store(int64(20 * time.Second))
						default:
							node.delay.Store(0)
						}
					}
				}
				setDown(true)
				if comeBack {
					time.AfterFunc(recoverAfter, func() { setDown(false) })
				}
				start := time.Now()
				done := make(chan error, 1)
				go func() { done <- tt.write(t.Context(), f.z, object) }()
				time.Sleep(10 * time.Millisecond)
				// The object may be gone once the nodes are back.
				f.useDuringLockWait(t, object, upload, func() bool {
					return len(done) > 0 || comeBack && time.Since(start) > recoverAfter-lockWaitLimit
				})
				err := <-done
				took := time.Since(start)
				if comeBack {
					if err != nil || took < recoverAfter || took > recoverAfter+15*time.Second {
						t.Errorf("got %v after %v, want success soon after %v", err, took, recoverAfter)
					}
				} else if !errors.As(err, &OperationTimedOut{}) || took < tt.timeout || took > tt.timeout+5*time.Second {
					t.Errorf("got %v after %v, want a timeout after %v", err, took, tt.timeout)
				}
				f.awaitUnlocked(t)
				if oi, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{}); tt.done(oi, err) != comeBack {
					t.Errorf("the object is %+v (error: %v)", oi, err)
				}
				setDown(false)
				time.Sleep(time.Minute) // for late replies
				f.awaitUnlocked(t)
			})
		})
	}
}

// TestObjectWriteLockWaitOfManyRequests verifies that reads and uploads still get
// their turn if many requests for the object wait, or if new ones keep coming, for
// example because clients try again.
func TestObjectWriteLockWaitOfManyRequests(t *testing.T) {
	const (
		wait  = 5 * time.Minute
		burst = 37 * time.Millisecond // between requests that come together
	)
	type load struct {
		distributed bool
		requests    int
		every       time.Duration
		giveUp      time.Duration // of a client
		limit       time.Duration // for 99% of reads and uploads
	}
	var loads []load
	for _, requests := range []int{1, 2, 4, 8, 16, 64, 200} {
		loads = append(loads, load{true, requests, burst, wait, 2 * time.Second})
	}
	for _, every := range []time.Duration{3 * time.Second, time.Second, 300 * time.Millisecond} {
		loads = append(loads, load{true, int(wait / every), every, time.Minute, 2 * time.Second})
	}
	// Local locks are asked for repeatedly, so every attempt takes a while.
	for _, requests := range []int{1, 2, 4, 8, 16} {
		loads = append(loads, load{false, requests, burst, wait, 4 * time.Second})
	}
	for _, tt := range loads {
		t.Run(fmt.Sprintf("%d every %v distributed %t", tt.requests, tt.every, tt.distributed), func(t *testing.T) {
			f, object := lockWaitFixture(t, tt.distributed)
			synctest.Test(t, func(t *testing.T) {
				if tt.distributed {
					for _, node := range f.nodes {
						node.delay.Store(int64(time.Millisecond))
						node.unlockDelay.Store(int64(time.Millisecond))
					}
					for _, node := range f.nodes[4:6] {
						node.down.Store(true)
					}
				} else {
					upload := f.z.serverPools[1].sets[0].NewNSLock(lockNodesTestBucket, object)
					uploadCtx, err := upload.GetLock(t.Context(), globalOperationTimeout)
					if err != nil {
						t.Fatal(err)
					}
					time.AfterFunc(wait+time.Minute, func() { upload.Unlock(uploadCtx) })
				}
				ctx, cancel := context.WithTimeout(t.Context(), wait)
				defer cancel()
				var wg sync.WaitGroup
				for n := range tt.requests {
					wg.Go(func() {
						time.Sleep(time.Duration(n) * tt.every)
						ctx, cancel := context.WithTimeout(ctx, tt.giveUp)
						defer cancel()
						if err := lockWaitWrites[n%len(lockWaitWrites)].write(ctx, f.z, object); !errors.As(err, &OperationTimedOut{}) {
							t.Errorf("got %v, want a timeout", err)
						}
					})
				}
				measure := func(name string, use func() error) {
					wg.Go(func() {
						var took []time.Duration
						for ctx.Err() == nil {
							start := time.Now()
							if err := use(); err != nil {
								t.Errorf("%s: %v", name, err)
							}
							took = append(took, time.Since(start))
							time.Sleep(time.Duration(1+len(took)%7) * 100 * time.Millisecond)
						}
						slices.Sort(took)
						most, longest := took[len(took)*99/100], took[len(took)-1]
						t.Logf("%d %ss, median %v, 99%% within %v, longest %v", len(took), name, took[len(took)/2], most, longest)
						if most > tt.limit || longest > 5*tt.limit {
							t.Errorf("99%% of %ss took up to %v, and the longest %v, want at most %v and %v", name, most, longest, tt.limit, 5*tt.limit)
						}
					})
				}
				measure("read", func() error {
					_, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{})
					return err
				})
				measure("upload", func() error {
					return f.put(t.Context(), t, f.z.serverPools[0].sets[0], object, nullVersionID, "data", nil)
				})
				wg.Wait()
				for _, node := range f.nodes {
					node.delay.Store(0)
					node.unlockDelay.Store(0)
				}
				time.Sleep(2 * time.Minute)
				f.awaitUnlocked(t)
			})
		})
	}
}

// TestObjectWriteLockManyRequestsSucceed verifies that all requests that wait for
// the lock of an object get it once the nodes are back.
func TestObjectWriteLockManyRequestsSucceed(t *testing.T) {
	const (
		requests  = 200
		downFor   = 2 * time.Minute
		roundTrip = time.Millisecond
	)
	f, object := lockWaitFixture(t, true)
	synctest.Test(t, func(t *testing.T) {
		for i, node := range f.nodes {
			node.delay.Store(int64(roundTrip))
			node.unlockDelay.Store(int64(roundTrip))
			node.down.Store(i == 4 || i == 5)
		}
		start := time.Now()
		var wg sync.WaitGroup
		var last atomic.Int64
		for n := range requests {
			wg.Go(func() {
				time.Sleep(time.Duration(n) * 37 * time.Millisecond)
				if _, err := f.z.PutObjectTags(t.Context(), lockNodesTestBucket, object, fmt.Sprintf("a=%d", n), ObjectOptions{}); err != nil {
					t.Errorf("request %d: %v", n, err)
				}
				took := int64(time.Since(start))
				for old := last.Load(); took > old && !last.CompareAndSwap(old, took); old = last.Load() {
				}
			})
		}
		time.Sleep(downFor)
		if last.Load() != 0 {
			t.Error("a request ended while the nodes were down")
		}
		for _, node := range f.nodes {
			node.down.Store(false)
		}
		wg.Wait()
		late := time.Duration(last.Load()) - downFor
		t.Logf("all %d requests were done %v after the nodes were back", requests, late)
		if late > time.Minute {
			t.Errorf("took %v, want at most a minute", late)
		}
		time.Sleep(time.Minute)
		f.awaitUnlocked(t)
	})
}

// TestObjectWriteLockShortUpload verifies that a request that meets the end of an
// upload gets its lock soon after.
func TestObjectWriteLockShortUpload(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, _ *objectLockFixture, lk *objectWriteLock, _ bool) {
		for n := range 50 {
			hold := time.Duration(1+n*2) * time.Millisecond
			unblock := lk.block(t, 1+n%(len(lk.groups)-1))
			var released atomic.Int64
			time.AfterFunc(hold, func() {
				released.Store(time.Now().UnixNano())
				unblock()
			})
			lkctx, err := lk.GetLock(t.Context(), testLockTimeout(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if late := time.Since(time.Unix(0, released.Load())); late > 500*time.Millisecond {
				t.Errorf("got the lock %v after an upload of %v", late, hold)
			}
			lk.Unlock(lkctx)
			time.Sleep(time.Second)
		}
	})
}

// TestObjectWriteLockWaitForUpload verifies the same while a conditional upload
// holds the lock of the object in its pool, as it does until it has received all
// content.
func TestObjectWriteLockWaitForUpload(t *testing.T) {
	for i := range len(lockWaitWrites) * 2 {
		tt, distributed := lockWaitWrites[i/2], i&1 == 0
		t.Run(fmt.Sprintf("%s distributed %t", tt.name, distributed), func(t *testing.T) {
			f, object := lockWaitFixture(t, distributed)
			synctest.Test(t, func(t *testing.T) {
				const uploadTime = 2 * time.Minute
				upload := f.z.serverPools[1].sets[0].NewNSLock(lockNodesTestBucket, object)
				uploadCtx, err := upload.GetLock(t.Context(), globalOperationTimeout)
				if err != nil {
					t.Fatal(err)
				}
				start := time.Now()
				time.AfterFunc(uploadTime, func() { upload.Unlock(uploadCtx) })
				done := make(chan error, 1)
				go func() { done <- tt.write(t.Context(), f.z, object) }()
				time.Sleep(10 * time.Millisecond)
				f.useDuringLockWait(t, object, false, func() bool { return time.Since(start) > uploadTime-lockWaitLimit })
				if err, took := <-done, time.Since(start); err != nil || took < uploadTime || took > uploadTime+15*time.Second {
					t.Errorf("got %v after %v, want success soon after %v", err, took, uploadTime)
				}
				f.awaitUnlocked(t)
				if oi, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{}); !tt.done(oi, err) {
					t.Errorf("the object is %+v (error: %v)", oi, err)
				}
				f.awaitUnlocked(t)
			})
		})
	}
}

// TestObjectWriteLockOldCopy verifies that a bulk delete doesn't deadlock with a
// server that hasn't been upgraded, and copies one of the objects to another
// one. That server locks the destination while it reads the source.
func TestObjectWriteLockOldCopy(t *testing.T) {
	f := newObjectLockFixture(t, objectLockDeployments[0].nodes)
	src, dst := f.objectIn("a", 0, 1), f.objectIn("b", 0, 1)
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		read := f.z.serverPools[0].sets[1].NewNSLock(lockNodesTestBucket, src)
		readCtx, err := read.GetRLock(t.Context(), testLockTimeout(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, errs := f.z.DeleteObjects(t.Context(), lockNodesTestBucket, []ObjectToDelete{
				{ObjectV: ObjectV{ObjectName: src}}, {ObjectV: ObjectV{ObjectName: dst}},
			}, ObjectOptions{})
			done <- errors.Join(errs...)
		}()
		time.Sleep(100 * time.Millisecond)
		write := f.z.NewNSLock(lockNodesTestBucket, dst)
		writeCtx, err := write.GetLock(t.Context(), newDynamicTimeout(5*time.Minute, 5*time.Minute))
		if err != nil {
			t.Errorf("the copy failed after %v: %v", time.Since(start), err)
		} else {
			write.Unlock(writeCtx)
		}
		read.RUnlock(readCtx)
		if err := <-done; err != nil && !isErrObjectNotFound(err) {
			t.Error(err)
		}
		if took := time.Since(start); took > time.Minute {
			t.Errorf("took %v", took)
		}
		f.awaitUnlocked(t)
	})
}

// TestObjectWriteLockRetries verifies that a lock that isn't taken at once is
// taken later, that all requests for the same objects succeed in the end, and
// that every one is counted once for the timeout.
func TestObjectWriteLockRetries(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		const uploadTime = 4 * time.Second // longer than an attempt
		timeout := newDynamicTimeout(10*time.Minute, 10*time.Minute)
		objects := lk.groups[0].objects
		var wg sync.WaitGroup
		var holders atomic.Int64
		start := time.Now()
		for worker := range 8 {
			wg.Go(func() {
				lk := f.z.newObjectWriteLock(lk.bucket, slices.Clone(objects)...)
				lkctx, err := lk.GetLock(t.Context(), timeout)
				if err != nil {
					t.Errorf("worker %d: %v", worker, err)
					return
				}
				if holders.Add(1) != 1 {
					t.Error("two requests hold the lock")
				}
				time.Sleep(50 * time.Millisecond)
				holders.Add(-1)
				lk.Unlock(lkctx)
			})
			wg.Go(func() {
				time.Sleep(time.Duration(worker) * 3 * time.Second)
				unblock := lk.block(t, 1+worker%(len(lk.groups)-1))
				time.Sleep(uploadTime)
				unblock()
			})
		}
		wg.Wait()
		if took := time.Since(start); took > 3*time.Minute {
			t.Errorf("took %v", took)
		}
		if got := atomic.LoadInt64(&timeout.entries); got != 8 {
			t.Errorf("%d results counted for 8 requests", got)
		}
		if timeout.Timeout() != 10*time.Minute {
			t.Errorf("timeout changed to %v", timeout.Timeout())
		}
	})
}

// TestObjectWriteLockSlowNodes verifies that a lock can be taken from nodes that
// are slow or don't answer, as long as dsync itself can.
func TestObjectWriteLockSlowNodes(t *testing.T) {
	for _, tt := range []struct {
		name   string
		delays [4]time.Duration // of the nodes of every group
	}{
		{"slow", [4]time.Duration{900 * time.Millisecond, 900 * time.Millisecond, 900 * time.Millisecond, 900 * time.Millisecond}},
		{"one doesn't answer", [4]time.Duration{0, 0, 0, time.Minute}},
		{"slow and one doesn't answer", [4]time.Duration{900 * time.Millisecond, 900 * time.Millisecond, 900 * time.Millisecond, time.Minute}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, together bool) {
				if !together || f.nodes == nil {
					// Nodes in several groups could be more than half of one.
					for i := range f.nodes {
						f.nodes[i].delay.Store(int64(min(tt.delays[0], tt.delays[3])))
					}
				} else {
					for i := range f.nodes {
						f.nodes[i].delay.Store(int64(tt.delays[i%4]))
					}
				}
				start := time.Now()
				lkctx, err := lk.GetLock(t.Context(), newDynamicTimeout(time.Minute, time.Minute))
				if err != nil || time.Since(start) > 10*time.Second {
					t.Fatalf("got %v after %v", err, time.Since(start))
				}
				lk.Unlock(lkctx)
				for _, node := range f.nodes {
					node.delay.Store(0)
				}
				time.Sleep(2 * time.Minute)
			})
		})
	}
}

// TestObjectWriteLockReleasedBeforeRetry verifies that an attempt starts without
// the locks of the previous one, even if nodes take long to release them.
func TestObjectWriteLockReleasedBeforeRetry(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		unblock := lk.block(t, len(lk.groups)-1)
		var denied atomic.Int64
		for i, node := range f.nodes {
			node.unlockDelay.Store(int64(20 * time.Second))
			if i < 3 { // only used by the first group
				node.denied = func(dsync.LockArgs) { denied.Add(1) }
			}
		}
		time.AfterFunc(time.Minute, unblock)
		lkctx, err := lk.GetLock(t.Context(), newDynamicTimeout(10*time.Minute, 10*time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		for _, node := range f.nodes {
			node.unlockDelay.Store(0)
		}
		lk.Unlock(lkctx)
		if n := denied.Load(); n > 0 {
			t.Errorf("the lock was denied %d times because of an earlier attempt", n)
		}
		time.Sleep(time.Minute)
	})
}

// TestObjectWriteLockRequests verifies that waiting for a node that is down doesn't
// flood the others.
func TestObjectWriteLockRequests(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		if f.nodes == nil {
			return
		}
		lockers, _ := lk.groups[1].set.getLockers()
		for _, locker := range lockers[len(lockers)-2:] {
			locker.(*lockTestNode).down.Store(true)
		}
		for _, node := range f.nodes {
			node.locks.Store(0)
		}
		const wait = 10 * time.Minute
		if _, err := lk.GetLock(t.Context(), newDynamicTimeout(wait, wait)); !errors.As(err, &OperationTimedOut{}) {
			t.Errorf("got %v, want a timeout", err)
		}
		var most int64
		var requests []int64
		for _, node := range f.nodes {
			requests = append(requests, node.locks.Load())
			most = max(most, node.locks.Load())
		}
		t.Logf("lock requests per node in %v: %v", wait, requests)
		if most > 600 {
			t.Errorf("up to %d requests per node, want at most one per second", most)
		}
		for _, node := range f.nodes {
			node.down.Store(false)
		}
	})
}

// TestObjectWriteLockMixedVersions verifies that operations exclude each other
// while servers are upgraded. Servers without the locks on the nodes of every
// set only take the one on those of the first set.
func TestObjectWriteLockMixedVersions(t *testing.T) {
	forEachObjectLockLayout(t, func(t *testing.T, f *objectLockFixture, lk *objectWriteLock, _ bool) {
		objects := lk.groups[0].objects
		writers := make([]atomic.Int64, len(objects)) // bits: new, old, upload
		const isNew, isOld, isUpload = 1, 1 << 16, 1 << 32
		// An old server doesn't exclude uploads of other sets, which is the bug.
		// Uploads to different pools don't exclude each other.
		conflict := func(held int64) bool {
			n, o, u := held%isOld, held%isUpload/isOld, held/isUpload
			return n+o > 1 || n > 0 && u > 0
		}
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Minute)
		defer cancel()
		timeout := newDynamicTimeout(10*time.Minute, 10*time.Minute)
		var wg sync.WaitGroup
		for worker := range 12 {
			wg.Go(func() {
				for round := range 20 {
					var names []string
					for i := range objects {
						if worker%3 != 2 && (worker+round+i)%3 != 0 || worker%3 == 2 && (worker+round)%len(objects) == i {
							names = append(names, objects[i])
						}
					}
					if worker%2 == 0 {
						slices.Reverse(names)
					}
					var l objectWriteLocker
					var kind int64
					switch worker % 3 {
					case 0:
						l, kind = f.z.newObjectWriteLock(lk.bucket, slices.Clone(names)...), isNew
					case 1:
						l, kind = f.z.NewNSLock(lk.bucket, slices.Clone(names)...), isOld
					case 2:
						pool := f.z.serverPools[round%len(f.z.serverPools)]
						l, kind = pool.getHashedSet(names[0]).NewNSLock(lk.bucket, names[0]), isUpload
					}
					lkctx, err := l.GetLock(ctx, timeout)
					if err != nil {
						t.Errorf("worker %d: %v", worker, err)
						return
					}
					for _, name := range names {
						if held := writers[slices.Index(objects, name)].Add(kind); conflict(held) {
							t.Errorf("%s is locked by several operations: %#x", name, held)
						}
					}
					time.Sleep(10 * time.Millisecond)
					for _, name := range names {
						writers[slices.Index(objects, name)].Add(-kind)
					}
					l.Unlock(lkctx)
				}
			})
		}
		wg.Wait()
	})
}

// TestObjectWritesWithNodesDown verifies that operations work with a node down in
// every pool. If half of the nodes of a set can't grant its lock, an upload may
// hold it, so nothing is changed.
func TestObjectWritesWithNodesDown(t *testing.T) {
	for _, down := range []int{1, 2} {
		for _, tt := range lockNodesWrites() {
			t.Run(fmt.Sprintf("%s with %d down", tt.name, down), func(t *testing.T) {
				f := newObjectLockFixture(t, objectLockDeployments[1].nodes)
				useMemTier(t, newMemTier(&opRecorder{}))
				set, object, versionID := f.z.serverPools[0].sets[0], "object", mustGetUUID()
				if err := f.put(t.Context(), t, set, object, versionID, "data", nil); err != nil {
					t.Fatal(err)
				}
				info := func() ObjectInfo {
					oi, err := f.z.GetObjectInfo(t.Context(), lockNodesTestBucket, object, ObjectOptions{Versioned: true, VersionID: versionID})
					if err != nil {
						t.Fatal(err)
					}
					return oi
				}
				oi := info()
				if tt.remote {
					if err := set.TransitionObject(t.Context(), oi.Bucket, oi.Name, ObjectOptions{
						Versioned: true, VersionID: versionID, MTime: oi.ModTime,
						Transition: TransitionOptions{Tier: tierExpiryTestTier, ETag: oi.ETag},
					}); err != nil {
						t.Fatal(err)
					}
					oi = info()
				}
				f.awaitUnlocked(t)
				f.nodes[0].down.Store(true)
				for _, node := range f.nodes[4 : 4+down] {
					node.down.Store(true)
				}
				limit := 20 * time.Second
				if down > 1 {
					limit = 300 * time.Millisecond
				}
				ctx, cancel := context.WithTimeout(t.Context(), limit)
				defer cancel()
				err := tt.write(ctx, f, set, oi)
				if down == 1 {
					if err != nil {
						t.Error(err)
					}
				} else {
					if !errors.As(err, &OperationTimedOut{}) {
						t.Errorf("got %v, want a timeout", err)
					}
					if got := info(); !got.ModTime.Equal(oi.ModTime) || got.UserTags != oi.UserTags || got.TransitionedObject.Status != oi.TransitionedObject.Status || got.RestoreOngoing != oi.RestoreOngoing {
						t.Errorf("the version was changed to %+v", got)
					}
				}
				f.awaitUnlocked(t)
			})
		}
	}
}

// TestObjectWritesConcurrently runs all kinds of operations on a few objects at
// the same time. Every one has to finish, and no lock may be left.
func TestObjectWritesConcurrently(t *testing.T) {
	run := func(t *testing.T, f *objectLockFixture) {
		useMemTier(t, newMemTier(&opRecorder{}))
		size := lockNodesLargeObject
		if !f.z.SinglePool() {
			size = 1 << 10 // see cp
		}
		data := strings.Repeat("x", size)
		type target struct {
			set    *erasureObjects
			object string
		}
		var targets []target
		var forward []string
		for poolIdx, pool := range f.z.serverPools {
			for setIdx, set := range pool.sets {
				for _, prefix := range []string{"a", "b"} {
					object := f.objectIn(prefix, poolIdx, setIdx)
					targets = append(targets, target{set, object})
					forward = append(forward, object)
				}
			}
		}
		backward := slices.Clone(forward)
		slices.Reverse(backward)

		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Minute)
		defer cancel()
		put := func(tg target, opts ObjectOptions) error {
			_, err := f.z.serverPools[tg.set.poolIndex].PutObject(ctx, lockNodesTestBucket, tg.object,
				mustGetPutObjReader(t, strings.NewReader(data), int64(size), "", ""), opts)
			return err
		}
		var ops []func(i int) error
		for _, order := range [][]string{forward, backward} {
			ops = append(ops, func(int) error {
				var objects []ObjectToDelete
				for _, object := range order {
					objects = append(objects, ObjectToDelete{ObjectV: ObjectV{ObjectName: object}})
				}
				_, errs := f.z.DeleteObjects(ctx, lockNodesTestBucket, objects, ObjectOptions{})
				return errors.Join(errs...)
			})
		}
		errSkipCopy := errors.New("source stays locked")
		cp := func(src, dst string) error {
			gr, err := f.z.GetObjectNInfo(ctx, lockNodesTestBucket, src, nil, nil, ObjectOptions{})
			if err != nil {
				return err
			}
			defer gr.Close()
			info := gr.ObjInfo
			if !f.z.SinglePool() && !info.Inlined {
				// With several pools, a source that isn't inlined stays locked
				// on the nodes of the first set until it is read. Copies in both
				// directions wait for each other then, with or without the locks
				// on the nodes of the other sets.
				return errSkipCopy
			}
			hr, err := hash.NewReader(ctx, gr, info.Size, "", "", info.Size)
			if err != nil {
				return err
			}
			info.PutObjReader = NewPutObjReader(hr)
			_, err = f.z.CopyObject(ctx, lockNodesTestBucket, src, lockNodesTestBucket, dst, info, ObjectOptions{}, ObjectOptions{CloseSourceFn: func() { gr.Close() }})
			return err
		}
		// retry uploads the object again if it was deleted or replaced meanwhile.
		retry := func(op func(object string) error) func(i int) error {
			return func(i int) error {
				tg := targets[i%len(targets)]
				err := op(tg.object)
				for range 5 {
					if err == nil || errors.As(err, &OperationTimedOut{}) || ctx.Err() != nil {
						break
					}
					if err = put(tg, ObjectOptions{}); err == nil {
						err = op(tg.object)
					}
				}
				return err
			}
		}
		ops = append(
			ops,
			func(i int) error { return put(targets[i%len(targets)], ObjectOptions{}) },
			func(i int) error { return put(targets[(i*3+1)%len(targets)], ObjectOptions{}) },
			retry(func(object string) error {
				_, err := f.z.DeleteObject(ctx, lockNodesTestBucket, object, ObjectOptions{})
				return err
			}),
			func(i int) error { return cp(forward[i%len(forward)], backward[i%len(forward)]) },
			func(i int) error { return cp(backward[i%len(forward)], forward[i%len(forward)]) },
			retry(func(object string) error {
				_, err := f.z.HealObject(ctx, lockNodesTestBucket, object, "", madmin.HealOpts{})
				return err
			}),
			retry(func(object string) error {
				_, err := f.z.PutObjectTags(ctx, lockNodesTestBucket, object, "a=b", ObjectOptions{})
				return err
			}),
			retry(func(object string) error {
				oi, err := f.z.GetObjectInfo(ctx, lockNodesTestBucket, object, ObjectOptions{})
				if err != nil {
					return err
				}
				if err = f.z.TransitionObject(ctx, lockNodesTestBucket, object, ObjectOptions{
					MTime: oi.ModTime, Transition: TransitionOptions{Tier: tierExpiryTestTier, ETag: oi.ETag},
				}); err != nil {
					return err
				}
				return f.z.RestoreTransitionedObject(ctx, lockNodesTestBucket, object, ObjectOptions{
					Transition: TransitionOptions{RestoreRequest: &RestoreObjectRequest{Days: 1}},
				})
			}),
		)
		succeeded := make([]atomic.Int64, len(ops))
		for i := range 12 {
			for _, tg := range targets {
				if err := put(tg, ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			var wg sync.WaitGroup
			for n, op := range ops {
				wg.Go(func() {
					if n < 2 {
						// The others don't always find all objects deleted.
						time.Sleep(time.Duration(i%4) * 5 * time.Millisecond)
					}
					// Others may have deleted or replaced the object meanwhile.
					err := op(i)
					if errors.As(err, &OperationTimedOut{}) || errors.Is(err, context.DeadlineExceeded) {
						t.Errorf("operation %d: %v", n, err)
					}
					if err == nil {
						succeeded[n].Add(1)
					}
				})
			}
			wg.Wait()
			f.awaitUnlocked(t)
			if t.Failed() {
				return
			}
		}
		for n := range succeeded {
			t.Logf("operation %d succeeded %d times", n, succeeded[n].Load())
			if succeeded[n].Load() == 0 {
				t.Errorf("operation %d never succeeded", n)
			}
		}
	}
	forEachObjectLockDeployment(t, run)
	// A bulk delete takes the locks of three sets at the same time.
	t.Run("two pools with two sets", func(t *testing.T) {
		run(t, newObjectLockFixture(t, [][][]int{{{0, 1, 2, 3}, {4, 5, 6, 7}}, {{8, 9, 10, 11}, {12, 13, 14, 15}}}))
	})
}
