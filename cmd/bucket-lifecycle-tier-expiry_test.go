// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/event"
	"github.com/relvo-labs/granary/internal/pubsub"
)

const (
	tierExpiryTestTier   = "TIER-EXPIRY-TEST"
	tierExpiryTestBucket = "tier-expiry-bucket"
	tierExpiryTestObject = "object"
)

// opRecorder records the order of local and remote deletions.
type opRecorder struct {
	mu  sync.Mutex
	ops []string
}

func (r *opRecorder) add(op string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.ops = append(r.ops, op)
}

func (r *opRecorder) list() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.ops...)
}

// memTier is an in-memory WarmBackend.
type memTier struct {
	rec *opRecorder

	mu        sync.Mutex
	objects   map[string][]byte
	removeErr error
}

func newMemTier(rec *opRecorder) *memTier {
	return &memTier{rec: rec, objects: make(map[string][]byte)}
}

func (m *memTier) Put(_ context.Context, object string, r io.Reader, _ int64) (remoteVersionID, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[object] = b
	return "", nil
}

func (m *memTier) PutWithMeta(ctx context.Context, object string, r io.Reader, length int64, _ map[string]string) (remoteVersionID, error) {
	return m.Put(ctx, object, r, length)
}

func (m *memTier) Get(_ context.Context, object string, _ remoteVersionID, opts WarmBackendGetOpts) (io.ReadCloser, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	b, ok := m.objects[object]
	if !ok {
		return nil, ObjectNotFound{Object: object}
	}
	if opts.length > 0 {
		b = b[opts.startOffset : opts.startOffset+opts.length]
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (m *memTier) Remove(_ context.Context, object string, _ remoteVersionID) error {
	m.rec.add("remote-remove")
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.removeErr != nil {
		return m.removeErr
	}
	delete(m.objects, object)
	return nil
}

func (m *memTier) InUse(context.Context) (bool, error) { return false, nil }

func (m *memTier) setRemoveErr(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removeErr = err
}

func (m *memTier) has(object string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok := m.objects[object]
	return ok
}

// localDeleteStub records DeleteObject calls and returns err.
type localDeleteStub struct {
	ObjectLayer
	rec  *opRecorder
	err  error
	opts []ObjectOptions
}

func (s *localDeleteStub) DeleteObject(_ context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	s.rec.add("local-delete")
	s.opts = append(s.opts, opts)
	return ObjectInfo{Bucket: bucket, Name: object}, s.err
}

// useMemTier installs tier as the only configured remote tier.
func useMemTier(t *testing.T, tier *memTier) {
	t.Helper()
	prev := globalTierConfigMgr
	globalTierMetrics.RLock()
	prevCount := maps.Clone(globalTierMetrics.requestsCount)
	globalTierMetrics.RUnlock()
	t.Cleanup(func() {
		globalTierConfigMgr = prev
		globalTierMetrics.Lock()
		defer globalTierMetrics.Unlock()
		globalTierMetrics.requestsCount = prevCount
		globalTierMetrics.histogram.DeleteLabelValues(tierExpiryTestTier)
	})
	globalTierConfigMgr = NewTierConfigMgr()
	globalTierConfigMgr.drivercache[tierExpiryTestTier] = tier
}

func setTierExpiryBucket(t *testing.T, versioningState versioning.State, lifecycleXML string) {
	t.Helper()
	meta := newBucketMetadata(tierExpiryTestBucket)
	meta.versioningConfig.Status = versioningState
	if lifecycleXML != "" {
		lc, err := lifecycle.ParseLifecycleConfig(strings.NewReader(lifecycleXML))
		if err != nil {
			t.Fatal(err)
		}
		meta.lifecycleConfig = lc
	}
	globalBucketMetadataSys.Set(tierExpiryTestBucket, meta)
}

// TestExpireTransitionedObjectOrdering verifies that lifecycle expiry only
// issues the local delete. The remote object must not be touched before, or
// regardless of, the outcome of that delete, and the local layer must be left
// to record the free version that hands the remote object to the tier cleanup.
func TestExpireTransitionedObjectOrdering(t *testing.T) {
	initAllSubsystems(t.Context())
	prevLayer := newObjectLayerFn()
	t.Cleanup(func() { setObjectLayer(prevLayer) })

	const versionID = "00000000-0000-0000-0000-000000000001"
	errLocal := errors.New("injected local delete failure")

	testCases := []struct {
		name           string
		versioning     versioning.State
		versionID      string
		action         lifecycle.Action
		localErr       error
		expectVersion  string
		expectRestored bool
		expectEvents   int
	}{
		{name: "current version in versioned bucket", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteAction, expectEvents: 1},
		{name: "specific version in versioned bucket", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteVersionAction, expectVersion: versionID, expectEvents: 1},
		{name: "object in unversioned bucket", action: lifecycle.DeleteAction, expectEvents: 1},
		{name: "current version local failure", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteAction, localErr: errLocal},
		{name: "specific version local failure", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteVersionAction, localErr: errLocal, expectVersion: versionID},
		{name: "unversioned local failure", action: lifecycle.DeleteAction, localErr: errLocal},
		{name: "restored copy of current version", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteRestoredAction, expectVersion: versionID, expectRestored: true},
		{name: "restored copy of noncurrent version", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteRestoredVersionAction, expectVersion: versionID, expectRestored: true},
		{name: "restored copy local failure", versioning: versioning.Enabled, versionID: versionID, action: lifecycle.DeleteRestoredVersionAction, localErr: errLocal, expectVersion: versionID, expectRestored: true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &opRecorder{}
			useMemTier(t, newMemTier(rec))
			local := &localDeleteStub{rec: rec, err: tc.localErr}
			setObjectLayer(local)
			setTierExpiryBucket(t, tc.versioning, "")

			events := make(chan event.Event, 4)
			done := make(chan struct{})
			defer close(done)
			if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, func(ev event.Event) bool {
				return ev.S3.Bucket.Name == tierExpiryTestBucket
			}); err != nil {
				t.Fatal(err)
			}

			oi := ObjectInfo{
				Bucket:    tierExpiryTestBucket,
				Name:      tierExpiryTestObject,
				VersionID: tc.versionID,
				IsLatest:  true,
				TransitionedObject: TransitionedObject{
					Name:   "remote-object",
					Tier:   tierExpiryTestTier,
					Status: lifecycle.TransitionComplete,
				},
			}
			err := expireTransitionedObject(t.Context(), local, &oi, lifecycle.Event{Action: tc.action}, lcEventSrc_Scanner)
			if !errors.Is(err, tc.localErr) {
				t.Errorf("expected error %v, got %v", tc.localErr, err)
			}
			if got, want := rec.list(), []string{"local-delete"}; !reflect.DeepEqual(got, want) {
				t.Errorf("expected operations %v, got %v", want, got)
			}
			if len(local.opts) != 1 {
				t.Fatalf("expected one local delete, got %d", len(local.opts))
			}
			opts := local.opts[0]
			if opts.SkipFreeVersion {
				t.Error("local delete must record a free version for the tier cleanup")
			}
			if !opts.Expiration.Expire {
				t.Error("local delete must re-evaluate the lifecycle rules")
			}
			if opts.VersionID != tc.expectVersion {
				t.Errorf("expected version %q, got %q", tc.expectVersion, opts.VersionID)
			}
			if opts.Transition.ExpireRestored != tc.expectRestored {
				t.Errorf("expected ExpireRestored=%v, got %v", tc.expectRestored, opts.Transition.ExpireRestored)
			}
			if got := len(events); got != tc.expectEvents {
				t.Errorf("expected %d notifications, got %d", tc.expectEvents, got)
			}
		})
	}
}

const (
	tierExpiryExpireCurrent    = `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`
	tierExpiryExpireNoncurrent = `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`
	tierExpiryNotDue           = `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter><Expiration><Days>3650</Days></Expiration></Rule></LifecycleConfiguration>`
)

// tierExpiryFixture is a local erasure backend with an in-memory remote tier.
type tierExpiryFixture struct {
	obj       ObjectLayer
	tier      *memTier
	rec       *opRecorder
	versioned bool
	suspended bool
}

// opts returns options naming versionID under the current versioning state.
func (f *tierExpiryFixture) opts(versionID string) ObjectOptions {
	return ObjectOptions{VersionID: versionID, Versioned: f.versioned, VersionSuspended: f.suspended}
}

// configure sets the versioning state and lifecycle rules of the bucket.
func (f *tierExpiryFixture) configure(t *testing.T, state versioning.State, lifecycleXML string) {
	t.Helper()
	f.versioned, f.suspended = state == versioning.Enabled, state == versioning.Suspended
	setTierExpiryBucket(t, state, lifecycleXML)
}

func newTierExpiryFixture(t *testing.T, versioned bool, lifecycleXML string) *tierExpiryFixture {
	t.Helper()
	obj, dirs, err := prepareErasure(t.Context(), 4)
	if err != nil {
		t.Fatal(err)
	}
	return newTierExpiryFixtureWithLayer(t, obj, dirs, versioned, lifecycleXML)
}

func newTierExpiryFixtureWithLayer(t *testing.T, obj ObjectLayer, dirs []string, versioned bool, lifecycleXML string) *tierExpiryFixture {
	t.Helper()
	prevLayer := newObjectLayerFn()
	t.Cleanup(func() {
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
	})
	setObjectLayer(obj)
	if err := obj.MakeBucket(t.Context(), tierExpiryTestBucket, MakeBucketOptions{VersioningEnabled: versioned}); err != nil {
		t.Fatal(err)
	}
	var state versioning.State
	if versioned {
		state = versioning.Enabled
	}
	rec := &opRecorder{}
	tier := newMemTier(rec)
	useMemTier(t, tier)
	f := &tierExpiryFixture{obj: obj, tier: tier, rec: rec}
	f.configure(t, state, lifecycleXML)
	return f
}

// put uploads an object version that was last modified age ago.
func (f *tierExpiryFixture) put(t *testing.T, data string, age time.Duration) ObjectInfo {
	t.Helper()
	return f.putWithMetadata(t, data, age, nil)
}

func (f *tierExpiryFixture) putWithMetadata(t *testing.T, data string, age time.Duration, metadata map[string]string) ObjectInfo {
	t.Helper()
	opts := f.opts("")
	opts.MTime = UTCNow().Add(-age)
	opts.UserDefined = metadata
	oi, err := f.obj.PutObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), opts)
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

// transition moves oi to the remote tier and returns its updated info.
func (f *tierExpiryFixture) transition(t *testing.T, oi ObjectInfo) ObjectInfo {
	t.Helper()
	opts := f.opts(oi.VersionID)
	opts.MTime = oi.ModTime
	opts.Transition = TransitionOptions{Status: lifecycle.TransitionPending, Tier: tierExpiryTestTier, ETag: oi.ETag}
	if err := f.obj.TransitionObject(t.Context(), oi.Bucket, oi.Name, opts); err != nil {
		t.Fatal(err)
	}
	oi = f.info(t, oi.VersionID)
	if oi.TransitionedObject.Status != lifecycle.TransitionComplete || !f.tier.has(oi.TransitionedObject.Name) {
		t.Fatal("object version was not transitioned")
	}
	return oi
}

func (f *tierExpiryFixture) info(t *testing.T, versionID string) ObjectInfo {
	t.Helper()
	oi, err := f.obj.GetObjectInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, f.opts(versionID))
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func (f *tierExpiryFixture) read(t *testing.T, versionID string) string {
	t.Helper()
	gr, err := f.obj.GetObjectNInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, nil, nil, f.opts(versionID))
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	b, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// committed returns the versions stored in xl.meta, split like the scanner
// does into regular and free versions.
func (f *tierExpiryFixture) committed(t *testing.T) FileInfoVersions {
	t.Helper()
	return f.committedOn(t, 0, 0)
}

// committedOn returns the versions stored on one disk of a pool.
func (f *tierExpiryFixture) committedOn(t *testing.T, pool, diskIdx int) FileInfoVersions {
	t.Helper()
	disk := f.obj.(*erasureServerPools).serverPools[pool].sets[0].getDisks()[diskIdx]
	raw, err := disk.ReadXL(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, false)
	if errors.Is(err, errFileNotFound) {
		return FileInfoVersions{}
	}
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, tierExpiryTestBucket, tierExpiryTestObject, false)
	if err != nil {
		t.Fatal(err)
	}
	return fivs
}

func (f *tierExpiryFixture) assertCommitted(t *testing.T, versions, freeVersions int) FileInfoVersions {
	t.Helper()
	fivs := f.committed(t)
	if len(fivs.Versions) != versions || len(fivs.FreeVersions) != freeVersions {
		t.Fatalf("expected %d versions and %d free versions, got %d and %d", versions, freeVersions, len(fivs.Versions), len(fivs.FreeVersions))
	}
	return fivs
}

// expire applies the action the lifecycle rules currently yield for oi.
func (f *tierExpiryFixture) expire(t *testing.T, oi ObjectInfo, want lifecycle.Action) {
	t.Helper()
	lc, err := globalLifecycleSys.Get(oi.Bucket)
	if err != nil {
		t.Fatal(err)
	}
	ev := lc.Eval(oi.ToLifecycleOpts())
	if ev.Action != want {
		t.Fatalf("expected lifecycle action %v, got %v", want, ev.Action)
	}
	if err = expireTransitionedObject(t.Context(), f.obj, &oi, ev, lcEventSrc_Scanner); err != nil {
		t.Fatal(err)
	}
	if got := f.rec.list(); len(got) != 0 {
		t.Fatalf("expected no remote operation during expiry, got %v", got)
	}
}

// sweep runs the existing free version cleanup once, in the foreground.
func (f *tierExpiryFixture) sweep(t *testing.T, fivs FileInfoVersions) {
	t.Helper()
	tasks := make(chan expiryOp, len(fivs.FreeVersions))
	for _, fv := range fivs.FreeVersions {
		tasks <- freeVersionTask{ObjectInfo: fv.ToObjectInfo(tierExpiryTestBucket, tierExpiryTestObject, f.versioned || f.suspended)}
	}
	close(tasks)
	(&expiryState{ctx: t.Context(), objAPI: f.obj}).Worker(tasks)
}

// assertDelegatedCleanup verifies that the remote object of a permanently
// removed version is reclaimed through its free version, surviving a failure.
func (f *tierExpiryFixture) assertDelegatedCleanup(t *testing.T, versions int, remoteName string) {
	t.Helper()
	fivs := f.assertCommitted(t, versions, 1)
	fv := fivs.FreeVersions[0]
	if fv.TransitionedObjName != remoteName || fv.TransitionTier != tierExpiryTestTier {
		t.Fatal("free version doesn't refer to the removed version's remote object")
	}

	f.tier.setRemoveErr(errors.New("injected remote delete failure"))
	f.sweep(t, fivs)
	fivs = f.assertCommitted(t, versions, 1)
	if !f.tier.has(remoteName) {
		t.Fatal("remote object must remain after a failed cleanup")
	}

	f.tier.setRemoveErr(nil)
	f.sweep(t, fivs)
	f.assertCommitted(t, versions, 0)
	if f.tier.has(remoteName) {
		t.Fatal("remote object must be reclaimed by the retried cleanup")
	}
}

// restore creates a local copy of oi for the given number of days. A negative
// number yields a copy that has already expired.
func (f *tierExpiryFixture) restore(t *testing.T, oi ObjectInfo, days int) {
	t.Helper()
	opts := f.opts(oi.VersionID)
	opts.Transition.RestoreRequest = &RestoreObjectRequest{Days: days}
	if err := f.obj.RestoreTransitionedObject(t.Context(), oi.Bucket, oi.Name, opts); err != nil {
		t.Fatal(err)
	}
	if f.info(t, oi.VersionID).RestoreExpires.IsZero() {
		t.Fatal("expected a restored copy")
	}
}

// scanned returns the i-th latest version the way the scanner sees it.
func (f *tierExpiryFixture) scanned(t *testing.T, i int) ObjectInfo {
	t.Helper()
	vc, err := globalBucketVersioningSys.Get(tierExpiryTestBucket)
	if err != nil {
		t.Fatal(err)
	}
	return f.committed(t).Versions[i].ToObjectInfo(tierExpiryTestBucket, tierExpiryTestObject, vc.Versioned(tierExpiryTestObject))
}

// TestExpireTransitionedObjectCommittedState verifies the outcome of lifecycle
// expiry on a local erasure backend, for each kind of committed result.
func TestExpireTransitionedObjectCommittedState(t *testing.T) {
	const (
		data = "transitioned object data"
		age  = 72 * time.Hour
	)

	t.Run("delete marker retains the version", func(t *testing.T) {
		f := newTierExpiryFixture(t, true, tierExpiryExpireCurrent)
		oi := f.transition(t, f.put(t, data, age))
		f.expire(t, oi, lifecycle.DeleteAction)

		fivs := f.assertCommitted(t, 2, 0)
		if !fivs.Versions[0].Deleted {
			t.Fatal("expected a delete marker as the latest version")
		}
		if got := f.read(t, oi.VersionID); got != data {
			t.Fatalf("expected retained version to be readable, got %q", got)
		}
	})

	t.Run("noncurrent version is removed and reclaimed", func(t *testing.T) {
		f := newTierExpiryFixture(t, true, tierExpiryExpireNoncurrent)
		oi := f.transition(t, f.put(t, data, age))
		current := f.put(t, "current", age-time.Hour)
		oi = f.info(t, oi.VersionID)
		f.expire(t, oi, lifecycle.DeleteVersionAction)

		f.assertDelegatedCleanup(t, 1, oi.TransitionedObject.Name)
		if got := f.read(t, current.VersionID); got != "current" {
			t.Fatalf("expected current version to be unchanged, got %q", got)
		}
	})

	t.Run("unversioned object is removed and reclaimed", func(t *testing.T) {
		f := newTierExpiryFixture(t, false, tierExpiryExpireCurrent)
		oi := f.transition(t, f.put(t, data, age))
		f.expire(t, oi, lifecycle.DeleteAction)

		if _, err := f.obj.GetObjectInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Fatalf("expected object to be removed, got %v", err)
		}
		f.assertDelegatedCleanup(t, 0, oi.TransitionedObject.Name)
	})

	t.Run("version no longer due is retained", func(t *testing.T) {
		f := newTierExpiryFixture(t, true, tierExpiryNotDue)
		oi := f.transition(t, f.put(t, data, age))
		// The action was determined before the rules changed.
		err := expireTransitionedObject(t.Context(), f.obj, &oi, lifecycle.Event{Action: lifecycle.DeleteAction}, lcEventSrc_Scanner)
		if !isErrObjectNotFound(err) {
			t.Fatalf("expected the local delete to be rejected, got %v", err)
		}
		f.assertCommitted(t, 1, 0)
		if got := f.read(t, oi.VersionID); got != data {
			t.Fatalf("expected retained version to be readable, got %q", got)
		}
	})

	for _, versioned := range []bool{true, false} {
		name := "restored copy in unversioned bucket"
		if versioned {
			name = "restored copy in versioned bucket"
		}
		t.Run(name, func(t *testing.T) {
			f := newTierExpiryFixture(t, versioned, tierExpiryNotDue)
			oi := f.transition(t, f.put(t, data, age))
			f.restore(t, oi, -2)
			oi = f.info(t, oi.VersionID)
			f.expire(t, oi, lifecycle.DeleteRestoredAction)

			fivs := f.assertCommitted(t, 1, 0)
			if fi := fivs.Versions[0]; fi.Deleted || !fi.IsRemote() {
				t.Fatal("expected only the transitioned version to remain")
			}
			if got := f.info(t, oi.VersionID); !got.RestoreExpires.IsZero() {
				t.Fatal("expected the restore status to be cleared")
			}
			if got := f.read(t, oi.VersionID); got != data {
				t.Fatalf("expected transitioned version to be readable, got %q", got)
			}
		})
	}
}

// faultyDisk returns ordinary disk errors while the toggles are set.
type faultyDisk struct {
	StorageAPI
	failDelete atomic.Bool
	failRead   atomic.Bool
}

func (d *faultyDisk) DeleteVersion(ctx context.Context, volume, path string, fi FileInfo, forceDelMarker bool, opts DeleteOptions) error {
	if d.failDelete.Load() {
		return errFaultyDisk
	}
	return d.StorageAPI.DeleteVersion(ctx, volume, path, fi, forceDelMarker, opts)
}

func (d *faultyDisk) ReadXL(ctx context.Context, volume, path string, readData bool) (RawFileInfo, error) {
	if d.failRead.Load() {
		return RawFileInfo{}, errFaultyDisk
	}
	return d.StorageAPI.ReadXL(ctx, volume, path, readData)
}

// wrapDisks makes the disks of the first erasure set fail on demand.
func (f *tierExpiryFixture) wrapDisks() []*faultyDisk {
	sets := f.obj.(*erasureServerPools).serverPools[0]
	sets.erasureDisksMu.Lock()
	defer sets.erasureDisksMu.Unlock()
	disks := make([]*faultyDisk, len(sets.erasureDisks[0]))
	for i, disk := range sets.erasureDisks[0] {
		disks[i] = &faultyDisk{StorageAPI: disk}
		sets.erasureDisks[0][i] = disks[i]
	}
	return disks
}

func (f *tierExpiryFixture) assertRemoteUntouched(t *testing.T, remoteName string) {
	t.Helper()
	if got := f.rec.list(); len(got) != 0 {
		t.Fatalf("expected no remote operation, got %v", got)
	}
	if !f.tier.has(remoteName) {
		t.Fatal("expected the remote object to remain")
	}
}

// TestFreeVersionCleanupRequiresCommittedRemoval verifies that a free version
// only leads to the removal of the remote object once a write quorum of disks
// no longer has a version that refers to it.
func TestFreeVersionCleanupRequiresCommittedRemoval(t *testing.T) {
	const (
		data = "transitioned object data"
		age  = 72 * time.Hour
	)

	// setup returns a noncurrent transitioned version that is due.
	setup := func(t *testing.T) (*tierExpiryFixture, []*faultyDisk, ObjectInfo) {
		f := newTierExpiryFixture(t, true, tierExpiryExpireNoncurrent)
		oi := f.transition(t, f.put(t, data, age))
		f.put(t, "current", age-time.Hour)
		return f, f.wrapDisks(), f.info(t, oi.VersionID)
	}
	expire := func(t *testing.T, f *tierExpiryFixture, oi ObjectInfo) error {
		return expireTransitionedObject(t.Context(), f.obj, &oi, lifecycle.Event{Action: lifecycle.DeleteVersionAction}, lcEventSrc_Scanner)
	}

	for _, failing := range []int{2, 3} {
		t.Run(fmt.Sprintf("delete fails on %d of 4 disks", failing), func(t *testing.T) {
			f, disks, oi := setup(t)
			for _, disk := range disks[4-failing:] {
				disk.failDelete.Store(true)
			}
			if err := expire(t, f, oi); err == nil {
				t.Fatal("expected the local delete to miss write quorum")
			}
			partial := f.assertCommitted(t, 1, 1)

			f.sweep(t, partial)
			f.assertRemoteUntouched(t, oi.TransitionedObject.Name)
			f.assertCommitted(t, 1, 1) // kept for the next attempt
			if got := f.read(t, oi.VersionID); got != data {
				t.Fatalf("expected version to be readable, got %q", got)
			}

			// Once the disks have recovered, healing brings the version back
			// to the disks missing it and the expiry goes through.
			for _, disk := range disks {
				disk.failDelete.Store(false)
			}
			if _, err := f.obj.HealObject(t.Context(), oi.Bucket, oi.Name, oi.VersionID, madmin.HealOpts{}); err != nil {
				t.Fatal(err)
			}
			if err := expire(t, f, f.info(t, oi.VersionID)); err != nil {
				t.Fatal(err)
			}
			f.sweep(t, f.committedOn(t, 0, 3))
			if f.tier.has(oi.TransitionedObject.Name) {
				t.Fatal("expected the remote object to be reclaimed")
			}
			if got := f.committedOn(t, 0, 3); len(got.Versions) != 1 || len(got.FreeVersions) != 0 {
				t.Fatal("expected only the current version to remain")
			}
		})
	}

	t.Run("delete fails on a minority of disks", func(t *testing.T) {
		f, disks, oi := setup(t)
		disks[3].failDelete.Store(true)
		if err := expire(t, f, oi); err != nil {
			t.Fatal(err)
		}
		disks[3].failDelete.Store(false)
		f.sweep(t, f.assertCommitted(t, 1, 1))
		if f.tier.has(oi.TransitionedObject.Name) {
			t.Fatal("expected the remote object to be reclaimed")
		}
	})

	t.Run("removal can't be confirmed", func(t *testing.T) {
		f, disks, oi := setup(t)
		if err := expire(t, f, oi); err != nil {
			t.Fatal(err)
		}
		fivs := f.assertCommitted(t, 1, 1)
		disks[2].failRead.Store(true)
		disks[3].failRead.Store(true)
		f.sweep(t, fivs)
		f.assertRemoteUntouched(t, oi.TransitionedObject.Name)

		disks[2].failRead.Store(false)
		disks[3].failRead.Store(false)
		f.assertDelegatedCleanup(t, 1, oi.TransitionedObject.Name)
	})

	t.Run("another version refers to the remote object", func(t *testing.T) {
		f, _, oi := setup(t)
		// A metadata-only copy as a new version shares the tiered data.
		src := f.info(t, oi.VersionID)
		src.metadataOnly = true
		src.versionOnly = true
		set := f.obj.(*erasureServerPools).serverPools[0].sets[0]
		shared, err := set.CopyObject(t.Context(), oi.Bucket, oi.Name, oi.Bucket, oi.Name, src, f.opts(oi.VersionID), ObjectOptions{Versioned: true, MTime: UTCNow().Add(-age / 2)})
		if err != nil {
			t.Fatal(err)
		}
		if err := expire(t, f, f.info(t, oi.VersionID)); err != nil {
			t.Fatal(err)
		}
		f.sweep(t, f.assertCommitted(t, 2, 1))
		f.assertRemoteUntouched(t, oi.TransitionedObject.Name)
		if got := f.read(t, shared.VersionID); got != data {
			t.Fatalf("expected sharing version to be readable, got %q", got)
		}
	})

	t.Run("version in another pool refers to the remote object", func(t *testing.T) {
		obj, dirs, err := prepareErasurePools()
		if err != nil {
			t.Fatal(err)
		}
		f := newTierExpiryFixtureWithLayer(t, obj, dirs, true, tierExpiryExpireNoncurrent)
		pools := obj.(*erasureServerPools).serverPools
		oi := f.transition(t, f.put(t, data, age))
		src := 0
		if len(f.committedOn(t, 0, 0).Versions) == 0 {
			src = 1
		}
		// Moving a tiered version between pools copies its metadata only.
		if err = pools[1-src].DecomTieredObject(t.Context(), oi.Bucket, oi.Name, f.committedOn(t, src, 0).Versions[0], ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		remove := func(pool int) {
			t.Helper()
			if _, err := pools[pool].DeleteObject(t.Context(), oi.Bucket, oi.Name, f.opts(oi.VersionID)); err != nil {
				t.Fatal(err)
			}
		}
		remove(src)
		fivs := f.committedOn(t, src, 0)
		if len(fivs.Versions) != 0 || len(fivs.FreeVersions) != 1 {
			t.Fatal("expected only a free version in the source pool")
		}
		f.sweep(t, fivs)
		f.assertRemoteUntouched(t, oi.TransitionedObject.Name)

		remove(1 - src)
		f.sweep(t, fivs)
		if f.tier.has(oi.TransitionedObject.Name) {
			t.Fatal("expected the remote object to be reclaimed")
		}
	})
}

// TestExpireTransitionedObjectSuspended verifies that expiry in a bucket with
// suspended versioning has the same result for transitioned objects as for
// objects that weren't transitioned.
func TestExpireTransitionedObjectSuspended(t *testing.T) {
	const (
		data = "transitioned object data"
		age  = 72 * time.Hour
	)

	for _, transitioned := range []bool{false, true} {
		kind := "regular"
		if transitioned {
			kind = "transitioned"
		}
		expireCurrent := func(t *testing.T, f *tierExpiryFixture) {
			t.Helper()
			oi := f.scanned(t, 0)
			ev := lifecycle.Event{Action: lifecycle.DeleteAction}
			if transitioned {
				if !applyExpiryOnTransitionedObject(t.Context(), f.obj, oi, ev, lcEventSrc_Scanner) {
					t.Fatal("expected the object to be expired")
				}
			} else if !applyExpiryOnNonTransitionedObjects(t.Context(), f.obj, oi, ev, lcEventSrc_Scanner) {
				t.Fatal("expected the object to be expired")
			}
			if got := f.rec.list(); len(got) != 0 {
				t.Fatalf("expected no remote operation during expiry, got %v", got)
			}
			if versions := f.committed(t).Versions; len(versions) == 0 || !versions[0].Deleted || versions[0].VersionID != "" {
				t.Fatal("expected a null delete marker as the latest version")
			}
		}

		t.Run(kind+" current version with an ID", func(t *testing.T) {
			f := newTierExpiryFixture(t, true, tierExpiryExpireCurrent)
			oi := f.put(t, data, age)
			if transitioned {
				oi = f.transition(t, oi)
			}
			f.configure(t, versioning.Suspended, tierExpiryExpireCurrent)
			expireCurrent(t, f)
			f.assertCommitted(t, 2, 0)
			if got := f.read(t, oi.VersionID); got != data {
				t.Fatalf("expected retained version to be readable, got %q", got)
			}
		})

		t.Run(kind+" current null version", func(t *testing.T) {
			f := newTierExpiryFixture(t, true, tierExpiryExpireCurrent)
			f.configure(t, versioning.Suspended, tierExpiryExpireCurrent)
			oi := f.put(t, data, age)
			if transitioned {
				oi = f.transition(t, oi)
			}
			if got := f.scanned(t, 0).VersionID; got != nullVersionID {
				t.Fatalf("expected null version, got %q", got)
			}
			expireCurrent(t, f)
			if transitioned {
				f.assertDelegatedCleanup(t, 1, oi.TransitionedObject.Name)
			} else {
				f.assertCommitted(t, 1, 0)
			}
		})
	}

	t.Run("restored copy of noncurrent null version", func(t *testing.T) {
		f := newTierExpiryFixture(t, true, tierExpiryNotDue)
		f.configure(t, versioning.Suspended, tierExpiryNotDue)
		oi := f.transition(t, f.put(t, data, age))
		f.restore(t, oi, -2)
		f.configure(t, versioning.Enabled, tierExpiryNotDue)
		f.put(t, "current", age-time.Hour)
		f.configure(t, versioning.Suspended, tierExpiryNotDue)

		oi = f.scanned(t, 1)
		if oi.VersionID != nullVersionID {
			t.Fatalf("expected null version, got %q", oi.VersionID)
		}
		f.expire(t, oi, lifecycle.DeleteRestoredVersionAction)

		fivs := f.assertCommitted(t, 2, 0)
		if !fivs.Versions[1].IsRemote() || !f.info(t, nullVersionID).RestoreExpires.IsZero() {
			t.Fatal("expected only the restored copy to be removed")
		}
		if got := f.read(t, nullVersionID); got != data {
			t.Fatalf("expected transitioned version to be readable, got %q", got)
		}
	})
}

// TestExpireTransitionedObjectMaxVersions verifies that an object with more
// versions than a since lowered limit can still be expired.
func TestExpireTransitionedObjectMaxVersions(t *testing.T) {
	const age = 72 * time.Hour
	f := newTierExpiryFixture(t, true, tierExpiryExpireNoncurrent)
	oi := f.transition(t, f.put(t, "transitioned object data", age))
	f.put(t, "noncurrent", age-time.Hour)
	f.put(t, "current", age-2*time.Hour)

	setMaxVersions := func(n int64) int64 {
		globalAPIConfig.mu.Lock()
		defer globalAPIConfig.mu.Unlock()
		prev := globalAPIConfig.objectMaxVersions
		globalAPIConfig.objectMaxVersions = n
		return prev
	}
	prev := setMaxVersions(1)
	t.Cleanup(func() { setMaxVersions(prev) })

	put := func() error {
		_, err := f.obj.PutObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject,
			mustGetPutObjReader(t, strings.NewReader("new"), 3, "", ""), f.opts(""))
		return err
	}
	if err := put(); !errors.Is(err, errMaxVersionsExceeded) {
		t.Fatalf("expected a new version to be rejected, got %v", err)
	}
	f.expire(t, f.info(t, oi.VersionID), lifecycle.DeleteVersionAction)
	f.assertDelegatedCleanup(t, 2, oi.TransitionedObject.Name)
	if err := put(); !errors.Is(err, errMaxVersionsExceeded) {
		t.Fatalf("expected a new version to be rejected, got %v", err)
	}
	f.assertCommitted(t, 2, 0)
}

// TestExpireTransitionedObjectRetention verifies that expiry of a current
// version under Object Lock retention keeps its data and retention.
func TestExpireTransitionedObjectRetention(t *testing.T) {
	const data = "retained object data"
	f := newTierExpiryFixture(t, true, tierExpiryExpireCurrent)
	meta, err := globalBucketMetadataSys.Get(tierExpiryTestBucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(tierExpiryTestBucket, meta)

	until := UTCNow().Add(30 * 24 * time.Hour).Truncate(time.Second)
	oi := f.transition(t, f.putWithMetadata(t, data, 72*time.Hour, map[string]string{
		strings.ToLower(objectlock.AmzObjectLockMode):            string(objectlock.RetCompliance),
		strings.ToLower(objectlock.AmzObjectLockRetainUntilDate): until.Format(time.RFC3339),
	}))
	if !enforceRetentionForDeletion(t.Context(), oi) {
		t.Fatal("expected the version to be under retention")
	}
	f.expire(t, oi, lifecycle.DeleteAction)

	fivs := f.assertCommitted(t, 2, 0)
	if !fivs.Versions[0].Deleted {
		t.Fatal("expected a delete marker as the latest version")
	}
	f.sweep(t, fivs)
	f.assertRemoteUntouched(t, oi.TransitionedObject.Name)
	retained := f.info(t, oi.VersionID)
	ret := objectlock.GetObjectRetentionMeta(retained.UserDefined)
	if ret.Mode != objectlock.RetCompliance || !ret.RetainUntilDate.Equal(until) {
		t.Fatalf("expected retention to be unchanged, got %v until %v", ret.Mode, ret.RetainUntilDate)
	}
	if got := f.read(t, oi.VersionID); got != data {
		t.Fatalf("expected retained version to be readable, got %q", got)
	}
}

// setParity sets the parity of new objects and of the first erasure set.
func (f *tierExpiryFixture) setParity(t *testing.T, parity int) {
	t.Helper()
	set := f.obj.(*erasureServerPools).serverPools[0].sets[0]
	cfg, err := storageclass.LookupConfig(config.KVS{
		config.KV{Key: storageclass.ClassStandard, Value: fmt.Sprintf("EC:%d", parity)},
		config.KV{Key: storageclass.ClassRRS, Value: fmt.Sprintf("EC:%d", min(parity, 1))},
	}, set.setDriveCount)
	if err != nil {
		t.Fatal(err)
	}
	prev := globalStorageClass
	t.Cleanup(func() { globalStorageClass.Update(prev) })
	globalStorageClass.Update(cfg)
	set.defaultParityCount = parity
}

// tierDiskStates sets what each disk of a single erasure set stores.
type tierDiskStates struct {
	f     *tierExpiryFixture
	sets  *erasureSets
	disks []StorageAPI
}

func newTierDiskStates(f *tierExpiryFixture) *tierDiskStates {
	sets := f.obj.(*erasureServerPools).serverPools[0]
	return &tierDiskStates{f: f, sets: sets, disks: sets.sets[0].getDisks()}
}

func (s *tierDiskStates) objectDir(i int) string {
	return filepath.Join(s.disks[i].Endpoint().Path, tierExpiryTestBucket, tierExpiryTestObject)
}

// objectFiles has the content of the files in an object directory by path.
type objectFiles map[string][]byte

// capture returns what every disk currently stores for the object.
func (s *tierDiskStates) capture(t *testing.T) []objectFiles {
	t.Helper()
	states := make([]objectFiles, len(s.disks))
	for i := range s.disks {
		states[i] = make(objectFiles)
		dir := os.DirFS(s.objectDir(i))
		if err := fs.WalkDir(dir, ".", func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			states[i][path], err = fs.ReadFile(dir, path)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return states
}

// apply makes every disk store the given files for the object, if any, and
// takes the disks in offline out of the erasure set.
func (s *tierDiskStates) apply(t *testing.T, states []objectFiles, offline []bool) {
	t.Helper()
	for i, files := range states {
		if err := os.RemoveAll(s.objectDir(i)); err != nil {
			t.Fatal(err)
		}
		for path, content := range files {
			file := filepath.Join(s.objectDir(i), path)
			if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(file, content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	s.sets.erasureDisksMu.Lock()
	defer s.sets.erasureDisksMu.Unlock()
	for i, disk := range s.disks {
		s.sets.erasureDisks[0][i] = disk
		if offline != nil && offline[i] {
			s.sets.erasureDisks[0][i] = nil
		}
	}
}

// readable reports whether the version can be looked up or read.
func (s *tierDiskStates) readable(t *testing.T, versionID string) bool {
	t.Helper()
	if _, err := s.f.obj.GetObjectInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, s.f.opts(versionID)); err == nil {
		return true
	}
	gr, err := s.f.obj.GetObjectNInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, nil, nil, s.f.opts(versionID))
	if err != nil {
		return false
	}
	gr.Close()
	return true
}

// TestTierObjectUnreferencedQuorum verifies for every distribution of a
// version over the disks of an erasure set that the remote object is only
// considered unreferenced if the version can't be read or healed anymore. This
// includes disks that never had the version, and offline disks that return
// with it.
func TestTierObjectUnreferencedQuorum(t *testing.T) {
	testCases := []struct {
		drives, parity int
		data           string
		restored       bool
	}{
		{drives: 2, parity: 1, data: "data"},
		{drives: 4, parity: 1, data: "data"},
		{drives: 4, parity: 2, data: "data"},
		{drives: 4, parity: 2, data: ""},
		{drives: 4, parity: 1, data: "data", restored: true},
		{drives: 4, parity: 2, data: "data", restored: true},
		{drives: 3, parity: 1, data: "data"},
		{drives: 8, parity: 2, data: "data"},
		{drives: 8, parity: 4, data: "data"},
	}
	for _, tc := range testCases {
		t.Run(fmt.Sprintf("drives=%d,parity=%d,size=%d,restored=%v", tc.drives, tc.parity, len(tc.data), tc.restored), func(t *testing.T) {
			obj, dirs, err := prepareErasure(t.Context(), tc.drives)
			if err != nil {
				t.Fatal(err)
			}
			f := newTierExpiryFixtureWithLayer(t, obj, dirs, true, tierExpiryNotDue)
			f.setParity(t, tc.parity)

			oi := f.transition(t, f.put(t, tc.data, 72*time.Hour))
			if got := f.committed(t).Versions[0].Erasure.ParityBlocks; got != tc.parity {
				t.Fatalf("expected parity %d, got %d", tc.parity, got)
			}
			if tc.restored {
				f.restore(t, oi, 1)
			}
			states := newTierDiskStates(f)
			withVersion := states.capture(t)
			if _, err = f.obj.DeleteObject(t.Context(), oi.Bucket, oi.Name, f.opts(oi.VersionID)); err != nil {
				t.Fatal(err)
			}
			f.assertCommitted(t, 0, 1)
			withFreeVersion := states.capture(t)

			var confirmed, readable int
			for referring := 0; referring <= tc.drives; referring++ {
				for missing := 0; referring+missing <= tc.drives; missing++ {
					for offline := 0; referring+missing+offline <= tc.drives; offline++ {
						name := fmt.Sprintf("referring=%d missing=%d offline=%d", referring, missing, offline)
						metas := make([]objectFiles, tc.drives)
						isOffline := make([]bool, tc.drives)
						for i := range metas {
							switch {
							case i < referring:
								metas[i] = withVersion[i]
							case i < referring+missing:
							case i < referring+missing+offline:
								// May still have the version once it returns.
								metas[i] = withVersion[i]
								isOffline[i] = true
							default:
								metas[i] = withFreeVersion[i]
							}
						}

						states.apply(t, metas, isOffline)
						err := checkTierObjectUnreferenced(t.Context(), f.obj, oi)
						if want := tc.drives-referring-offline > tc.drives/2; (err == nil) != want {
							t.Fatalf("%s: expected unreferenced=%v, got error %v", name, want, err)
						}
						if err != nil {
							if states.readable(t, oi.VersionID) {
								readable++
							}
							continue
						}
						confirmed++
						for _, disksOffline := range [][]bool{isOffline, nil} {
							states.apply(t, metas, disksOffline)
							if states.readable(t, oi.VersionID) {
								t.Fatalf("%s: version is readable, all disks back=%v", name, disksOffline == nil)
							}
							states.apply(t, metas, disksOffline)
							f.obj.HealObject(t.Context(), oi.Bucket, oi.Name, oi.VersionID, madmin.HealOpts{})
							if states.readable(t, oi.VersionID) {
								t.Fatalf("%s: version is readable after healing, all disks back=%v", name, disksOffline == nil)
							}
						}
					}
				}
			}
			if confirmed == 0 || readable == 0 {
				t.Fatalf("expected both outcomes, got %d confirmed and %d readable", confirmed, readable)
			}
		})
	}
}

// TestTierObjectUnreferencedSameContent covers an incomplete overwrite with
// the same content. Reads and healing match versions by ETag if none has a
// modification time in quorum. This may select a restored copy that is left on
// a minority of disks, and with it the reference to the remote object.
func TestTierObjectUnreferencedSameContent(t *testing.T) {
	const data = "same content"
	for _, tc := range []struct{ drives, parity int }{{4, 0}, {4, 1}, {4, 2}, {8, 3}, {8, 4}} {
		t.Run(fmt.Sprintf("drives=%d,parity=%d", tc.drives, tc.parity), func(t *testing.T) {
			obj, dirs, err := prepareErasure(t.Context(), tc.drives)
			if err != nil {
				t.Fatal(err)
			}
			f := newTierExpiryFixtureWithLayer(t, obj, dirs, false, tierExpiryNotDue)
			f.setParity(t, tc.parity)
			oi := f.transition(t, f.put(t, data, 72*time.Hour))
			f.restore(t, oi, 1)
			states := newTierDiskStates(f)
			restored := states.capture(t)
			f.put(t, data, time.Hour)
			overwritten := states.capture(t)

			var confirmed, kept int
			for referring := 1; referring < (tc.drives+1)/2; referring++ {
				for overwrites := 0; referring+overwrites <= tc.drives; overwrites++ {
					name := fmt.Sprintf("referring=%d overwritten=%d", referring, overwrites)
					layout := make([]objectFiles, tc.drives)
					copy(layout, restored[:referring])
					copy(layout[referring:], overwritten[referring:referring+overwrites])

					states.apply(t, layout, nil)
					if checkTierObjectUnreferenced(t.Context(), f.obj, oi) != nil {
						kept++
						continue
					}
					confirmed++
					if gr, err := f.obj.GetObjectNInfo(t.Context(), oi.Bucket, oi.Name, nil, nil, f.opts(nullVersionID)); err == nil {
						if gr.ObjInfo.TransitionedObject.Name == oi.TransitionedObject.Name {
							t.Errorf("%s: remote object is considered unreferenced, but is referred to by the version read", name)
						}
						gr.Close()
					}
					states.apply(t, layout, nil)
					f.obj.HealObject(t.Context(), oi.Bucket, oi.Name, nullVersionID, madmin.HealOpts{})
					var refs int
					for i := range tc.drives {
						for _, fi := range f.committedOn(t, 0, i).Versions {
							if fi.TransitionedObjName == oi.TransitionedObject.Name {
								refs++
							}
						}
					}
					if refs > referring {
						t.Errorf("%s: remote object is considered unreferenced, but healing made %d disks refer to it", name, refs)
					}
				}
			}
			if kept == 0 || (confirmed == 0) != (tc.parity == 0) {
				t.Errorf("unexpected outcomes: %d confirmed, %d kept", confirmed, kept)
			}
		})
	}
}

// TestTierObjectUnreferencedMissingBucket verifies that disks without the
// bucket count as not referring to the remote object, unlike missing drives.
func TestTierObjectUnreferencedMissingBucket(t *testing.T) {
	setup := func(t *testing.T, obj ObjectLayer, dirs []string) (*tierExpiryFixture, ObjectInfo, FileInfoVersions, int) {
		f := newTierExpiryFixtureWithLayer(t, obj, dirs, true, tierExpiryNotDue)
		oi := f.transition(t, f.put(t, "data", 72*time.Hour))
		if _, err := obj.DeleteObject(t.Context(), oi.Bucket, oi.Name, f.opts(oi.VersionID)); err != nil {
			t.Fatal(err)
		}
		for pool := range obj.(*erasureServerPools).serverPools {
			if fivs := f.committedOn(t, pool, 0); len(fivs.FreeVersions) == 1 {
				return f, oi, fivs, pool
			}
		}
		t.Fatal("expected a free version")
		return nil, oi, FileInfoVersions{}, 0
	}

	t.Run("other pool", func(t *testing.T) {
		obj, dirs, err := prepareErasurePools()
		if err != nil {
			t.Fatal(err)
		}
		f, oi, fivs, pool := setup(t, obj, dirs)
		for _, disk := range obj.(*erasureServerPools).serverPools[1-pool].sets[0].getDisks() {
			if err := disk.DeleteVol(t.Context(), tierExpiryTestBucket, false); err != nil {
				t.Fatal(err)
			}
			if _, err := disk.ReadXL(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, false); !errors.Is(err, errVolumeNotFound) {
				t.Fatalf("expected %v, got %v", errVolumeNotFound, err)
			}
		}
		if err := checkTierObjectUnreferenced(t.Context(), obj, oi); err != nil {
			t.Fatal(err)
		}
		f.sweep(t, fivs)
		if f.tier.has(oi.TransitionedObject.Name) {
			t.Fatal("expected the remote object to be reclaimed")
		}
	})

	t.Run("missing drives", func(t *testing.T) {
		obj, dirs, err := prepareErasure(t.Context(), 4)
		if err != nil {
			t.Fatal(err)
		}
		_, oi, _, _ := setup(t, obj, dirs)
		disks := obj.(*erasureServerPools).serverPools[0].sets[0].getDisks()
		for _, disk := range disks[:2] {
			// The drive ID is cached briefly, a drive that is gone may
			// therefore be reported as one without the bucket.
			if _, err := disk.GetDiskID(); err != nil {
				t.Fatal(err)
			}
			root := disk.Endpoint().Path
			if err := os.Rename(root, root+"-gone"); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { os.RemoveAll(root + "-gone") })
			_, err := disk.ReadXL(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, false)
			t.Logf("missing drive reports: %v", err)
		}
		if err := checkTierObjectUnreferenced(t.Context(), obj, oi); err == nil {
			t.Fatal("expected missing drives not to confirm")
		}
	})
}
