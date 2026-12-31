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
	down  atomic.Bool

	mu     sync.Mutex
	denied func(args dsync.LockArgs) // called for every write lock not granted
}

func (n *lockTestNode) Lock(ctx context.Context, args dsync.LockArgs) (bool, error) {
	n.locks.Add(1)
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
	const drivesPerSet = 4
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
						ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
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
				if lkctx.Context().Err() == nil && f.nodes != nil {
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

// TestObjectWritesConcurrently runs all kinds of operations on a few objects at
// the same time. Every one has to finish, and no lock may be left.
func TestObjectWritesConcurrently(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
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
	})
}
