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
	"context"
	"slices"
	"sync"
	"time"

	"github.com/relvo-labs/granary/internal/dsync"
)

// Operations on an object lock its name on one of two groups of nodes:
//
//   - Uploads, healing and everything else that is done by an erasure set use
//     the nodes of the set that the object belongs to.
//   - Deletes and other changes made across pools use the nodes of the first
//     set of the first pool.
//
// To exclude the former, the latter also lock the object on the nodes of the
// set it belongs to in every pool (issue #263). They always take the lock on
// the nodes of the first set before. Servers without this change use the same
// nodes, so an operation still excludes whatever it did before while a cluster
// is being upgraded.
//
// The other groups are locked at the same time, unless some of them have nodes
// in common. That can't deadlock, because
//
//   - the lock on the nodes of the first set is taken before, and for all names
//     at once. Operations with an object in common exclude each other there, so
//     they never wait for each other in the other groups.
//   - an operation that only holds a lock on the nodes of an object's set, such
//     as an upload or healing, doesn't wait for one on the nodes of the first
//     set, or for the lock of another object, before it releases its own.
//
// With a single pool the latter doesn't hold for copies, because they read one
// object and lock another one. See copyCommitLock and splitByLockNodes for how
// a deadlock is avoided there.

// objectWriteLocker is a write lock on one or more objects.
type objectWriteLocker interface {
	GetLock(ctx context.Context, timeout *dynamicTimeout) (LockContext, error)
	Unlock(lkctx LockContext)
}

// objectLockGroup are objects to be locked on the nodes of an erasure set.
type objectLockGroup struct {
	set     *erasureObjects
	lockers []dsync.NetLocker // nil if not distributed
	owner   string
	objects []string
}

func newObjectLockGroup(set *erasureObjects, objects []string) objectLockGroup {
	g := objectLockGroup{set: set, objects: objects}
	if set.nsMutex.isDistErasure {
		g.lockers, g.owner = set.getLockers()
	}
	return g
}

// lockerNode identifies the node of a locker. Every pool has its own client
// for the same node.
func lockerNode(locker dsync.NetLocker) any {
	if c, ok := locker.(*lockRESTClient); ok {
		return c.connection
	}
	return locker
}

// nodes identifies the nodes that lock the group, or the table of its locks if
// the deployment is not distributed.
func (g objectLockGroup) nodes() []any {
	if !g.set.nsMutex.isDistErasure {
		return []any{g.set.nsMutex}
	}
	nodes := make([]any, len(g.lockers))
	for i, locker := range g.lockers {
		nodes[i] = lockerNode(locker)
	}
	return nodes
}

// sameNodes returns whether both groups are locked by the same nodes.
func (g objectLockGroup) sameNodes(o objectLockGroup) bool {
	nodes, others := g.nodes(), o.nodes()
	return len(nodes) == len(others) && !slices.ContainsFunc(nodes, func(node any) bool {
		return !slices.Contains(others, node)
	})
}

// separateNodes returns whether no node is in more than one of the groups.
func separateNodes(groups []objectLockGroup) bool {
	seen := make(map[any]struct{})
	for _, g := range groups {
		nodes := g.nodes()
		for _, node := range nodes {
			if _, ok := seen[node]; ok {
				return false
			}
		}
		for _, node := range nodes {
			seen[node] = struct{}{}
		}
	}
	return true
}

// objectLockGroups returns the groups to lock for changing the given objects,
// in the order in which they have to be locked. No two have the same nodes, but
// they may have some in common.
func (z *erasureServerPools) objectLockGroups(objects []string) []objectLockGroup {
	groups := []objectLockGroup{newObjectLockGroup(z.serverPools[0].sets[0], objects)}
	for _, pool := range z.serverPools {
		bySet := make(map[int][]string)
		for _, object := range objects {
			setIdx := pool.getHashedSetIndex(object)
			bySet[setIdx] = append(bySet[setIdx], object)
		}
		for setIdx, set := range pool.sets {
			if len(bySet[setIdx]) == 0 {
				continue
			}
			g := newObjectLockGroup(set, bySet[setIdx])
			switch i := slices.IndexFunc(groups, g.sameNodes); {
			case i < 0:
				groups = append(groups, g)
			case i > 0: // the first one has all objects
				names := slices.Concat(groups[i].objects, g.objects)
				slices.Sort(names)
				groups[i].objects = slices.Compact(names)
			}
		}
	}
	return groups
}

// newObjectWriteLock returns the lock for deleting objects, or for changing them
// in any other way than an erasure set does on its own. Names must be encoded,
// see encodeDirObject.
func (z *erasureServerPools) newObjectWriteLock(bucket string, objects ...string) objectWriteLocker {
	groups := z.objectLockGroups(objects)
	if len(groups) == 1 {
		return z.NewNSLock(bucket, objects...)
	}
	return &objectWriteLock{bucket: bucket, groups: groups}
}

func newObjectWriteLock(api ObjectLayer, bucket, object string) objectWriteLocker {
	if z, ok := api.(*erasureServerPools); ok {
		return z.newObjectWriteLock(bucket, object)
	}
	return api.NewNSLock(bucket, object)
}

// objectWriteLock locks objects on several groups of nodes.
type objectWriteLock struct {
	bucket string
	groups []objectLockGroup
	held   []heldObjectLock // by group
}

type heldObjectLock struct {
	objectGroupLocker
	dist  *distLockInstance // nil if the locks are local
	lkctx LockContext
}

type objectGroupLocker interface {
	RWLocker
	getLock(ctx context.Context, timeout *dynamicTimeout, lockSource string) (LockContext, error)
}

// GetLock takes the locks of all groups, or none if it returns an error. The
// timeout is for all of them. The context is canceled if any of them is lost.
func (l *objectWriteLock) GetLock(ctx context.Context, timeout *dynamicTimeout) (LockContext, error) {
	lockSource := getSource(2)
	start := time.Now()
	total := timeout.Timeout()
	together := separateNodes(l.groups)

	opCtx, cancel := context.WithCancel(ctx)
	lkctx := LockContext{ctx: opCtx, cancel: cancel}
	for len(l.held) < len(l.groups) {
		n := 1
		if together && len(l.held) > 0 {
			n = len(l.groups) - len(l.held)
		}
		left := dynamicTimeoutOpts{
			timeout:       max(total-time.Since(start), time.Millisecond),
			minimum:       time.Millisecond,
			retryInterval: timeout.RetryInterval(),
		}
		if err := l.lockNext(lkctx, n, left, lockSource); err != nil {
			timeout.LogFailure()
			l.Unlock(lkctx)
			return LockContext{ctx: ctx, cancel: func() {}}, err
		}
	}
	timeout.LogSuccess(time.Since(start))
	return lkctx, nil
}

// lockNext locks the next n groups at the same time. If one of them can't be
// locked, it cancels lkctx, so that the others don't wait any longer, and
// returns once all of them have ended. Those that were locked are in l.held.
func (l *objectWriteLock) lockNext(lkctx LockContext, n int, timeout dynamicTimeoutOpts, lockSource string) error {
	next := make([]heldObjectLock, n)
	for i := range next {
		next[i] = l.newLock(len(l.held) + i)
	}
	errs := make([]error, n)
	var firstErr error
	var once sync.Once
	var wg sync.WaitGroup
	for i := range next {
		wg.Go(func() {
			next[i].lkctx, errs[i] = next[i].getLock(lkctx.Context(), newDynamicTimeoutWithOpts(timeout), lockSource)
			if errs[i] != nil {
				once.Do(func() { firstErr = errs[i] }) // the others may only have been canceled
				lkctx.Cancel()
				return
			}
			// The context of the group ends if its lock is lost.
			context.AfterFunc(next[i].lkctx.Context(), lkctx.Cancel)
		})
	}
	wg.Wait()
	for i := range next {
		if errs[i] == nil {
			l.held = append(l.held, next[i])
		}
	}
	return firstErr
}

// Unlock releases the locks of all groups.
func (l *objectWriteLock) Unlock(lkctx LockContext) {
	lkctx.Cancel()
	for _, held := range slices.Backward(l.held) {
		held.Unlock(held.lkctx)
	}
	l.held = nil
}

// newLock returns the lock of a group. Groups before it that have some of its
// nodes must be locked.
func (l *objectWriteLock) newLock(i int) heldObjectLock {
	g := l.groups[i]
	if !g.set.nsMutex.isDistErasure {
		return heldObjectLock{objectGroupLocker: g.set.nsMutex.newLocalLockInstance(l.bucket, slices.Clone(g.objects)...)}
	}
	lockers := l.lockersOf(i)
	di := newDistLockInstance(func() ([]dsync.NetLocker, string) {
		return lockers, g.owner
	}, l.bucket, g.objects...)
	return heldObjectLock{objectGroupLocker: di, dist: di}
}

// lockersOf returns the lockers for a group. Groups before it that have some of
// its nodes must be locked.
func (l *objectWriteLock) lockersOf(i int) []dsync.NetLocker {
	lockers := slices.Clone(l.groups[i].lockers)
	for n, locker := range lockers {
		if shared := l.sharedLocker(i, locker); shared != nil {
			lockers[n] = shared
		}
	}
	return lockers
}

// sharedLocker returns a locker for group i on the node of locker, if one of the
// groups before has locked objects of group i there. Otherwise it returns nil.
func (l *objectWriteLock) sharedLocker(i int, locker dsync.NetLocker) *sharedNodeLocker {
	missing := l.groups[i].objects
	var uids []string
	for j, held := range l.held[:min(i, len(l.held))] {
		n := slices.IndexFunc(l.groups[j].lockers, func(other dsync.NetLocker) bool {
			return lockerNode(other) == lockerNode(locker)
		})
		if n < 0 {
			continue
		}
		if !held.dist.rwMutex.WriteLocked()[n] {
			continue
		}
		objects := make(map[string]struct{}, len(l.groups[j].objects))
		for _, object := range l.groups[j].objects {
			objects[object] = struct{}{}
		}
		left := slices.DeleteFunc(slices.Clone(missing), func(object string) bool {
			_, ok := objects[object]
			return ok
		})
		if len(left) < len(missing) {
			missing = left
			uids = append(uids, held.dist.opsID)
		}
	}
	if len(uids) == 0 {
		return nil
	}
	return &sharedNodeLocker{NetLocker: locker, uids: uids, missing: pathsJoinPrefix(l.bucket, missing...)}
}

// sharedNodeLocker is a node on which other locks of the same operation already
// cover some of the resources. A node rejects a second lock on them, so only the
// missing ones are requested.
type sharedNodeLocker struct {
	dsync.NetLocker
	uids    []string // of the other locks
	missing []string
}

func (s *sharedNodeLocker) Lock(ctx context.Context, args dsync.LockArgs) (bool, error) {
	if len(s.missing) == 0 {
		return true, nil
	}
	args.Resources = s.missing
	return s.NetLocker.Lock(ctx, args)
}

func (s *sharedNodeLocker) Unlock(ctx context.Context, args dsync.LockArgs) (bool, error) {
	if len(s.missing) == 0 {
		return true, nil
	}
	args.Resources = s.missing
	return s.NetLocker.Unlock(ctx, args)
}

func (s *sharedNodeLocker) Refresh(ctx context.Context, args dsync.LockArgs) (bool, error) {
	uids := s.uids
	if len(s.missing) > 0 {
		uids = append(slices.Clone(uids), args.UID)
	}
	for _, uid := range uids {
		args.UID = uid
		if ok, err := s.NetLocker.Refresh(ctx, args); !ok || err != nil {
			return false, err
		}
	}
	return true, nil
}

// readsLockOtherNodes returns whether reading an object may lock it on other
// nodes than those of the first set. With several pools it never does.
func (z *erasureServerPools) readsLockOtherNodes() bool {
	if !z.SinglePool() {
		return false
	}
	sets := z.serverPools[0].sets
	first := newObjectLockGroup(sets[0], nil)
	return slices.ContainsFunc(sets[1:], func(set *erasureObjects) bool {
		return !first.sameNodes(newObjectLockGroup(set, nil))
	})
}

// copyCommitLock is the lock of the destination of a copy that is taken after
// reading the source. The reader holds a lock on the source. Waiting for the
// destination with it could deadlock with a delete, which has locked the
// destination and waits for the source, or with a copy in the other direction.
type copyCommitLock struct {
	objectWriteLocker
	closeSource func()
}

func (l copyCommitLock) GetLock(ctx context.Context, timeout *dynamicTimeout) (LockContext, error) {
	if l.closeSource != nil {
		l.closeSource()
	}
	return l.objectWriteLocker.GetLock(ctx, timeout)
}

// splitByLockNodes groups the indices of objects by the nodes that lock them.
// Copying a part reads the destination while it holds a lock on the source. If
// both are deleted together, neither may be locked while waiting for the other.
// This only happens with a single pool, reads use the same nodes otherwise.
func (z *erasureServerPools) splitByLockNodes(objects []ObjectToDelete) [][]int {
	if len(objects) < 2 || !z.readsLockOtherNodes() {
		return nil
	}
	pool := z.serverPools[0]
	bySet := make([][]int, len(pool.sets))
	for i := range objects {
		objects[i].ObjectName = encodeDirObject(objects[i].ObjectName)
		setIdx := pool.getHashedSetIndex(objects[i].ObjectName)
		bySet[setIdx] = append(bySet[setIdx], i)
	}
	var groups []objectLockGroup
	var parts [][]int
	for setIdx, indices := range bySet {
		if len(indices) == 0 {
			continue
		}
		g := newObjectLockGroup(pool.sets[setIdx], nil)
		if i := slices.IndexFunc(groups, g.sameNodes); i >= 0 {
			parts[i] = append(parts[i], indices...)
			continue
		}
		groups = append(groups, g)
		parts = append(parts, indices)
	}
	return parts
}

// deleteObjectParts calls DeleteObjects for every part, which are indices of
// objects, and merges the results.
func (z *erasureServerPools) deleteObjectParts(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions, parts [][]int) ([]DeletedObject, []error) {
	if check := opts.EvalRetentionBypassFn; check != nil {
		var mu sync.Mutex // callers don't expect concurrent calls
		opts.EvalRetentionBypassFn = func(oi ObjectInfo, err error) error {
			mu.Lock()
			defer mu.Unlock()
			return check(oi, err)
		}
	}
	dobjects := make([]DeletedObject, len(objects))
	derrs := make([]error, len(objects))
	var wg sync.WaitGroup
	for _, indices := range parts {
		wg.Go(func() {
			part := make([]ObjectToDelete, len(indices))
			for n, i := range indices {
				part[n] = objects[i]
			}
			partObjects, partErrs := z.DeleteObjects(ctx, bucket, part, opts)
			for n, i := range indices {
				dobjects[i], derrs[i] = partObjects[n], partErrs[n]
			}
		})
	}
	wg.Wait()
	return dobjects, derrs
}
