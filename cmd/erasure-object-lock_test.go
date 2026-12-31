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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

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
