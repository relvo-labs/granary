// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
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
	t.Cleanup(func() { globalTierConfigMgr = prev })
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
}

func newTierExpiryFixture(t *testing.T, versioned bool, lifecycleXML string) *tierExpiryFixture {
	t.Helper()
	prevLayer := newObjectLayerFn()
	obj, dirs, err := prepareErasure(t.Context(), 4)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
	})
	setObjectLayer(obj)
	if err = obj.MakeBucket(t.Context(), tierExpiryTestBucket, MakeBucketOptions{VersioningEnabled: versioned}); err != nil {
		t.Fatal(err)
	}
	var state versioning.State
	if versioned {
		state = versioning.Enabled
	}
	setTierExpiryBucket(t, state, lifecycleXML)

	rec := &opRecorder{}
	tier := newMemTier(rec)
	useMemTier(t, tier)
	return &tierExpiryFixture{obj: obj, tier: tier, rec: rec, versioned: versioned}
}

// put uploads an object version that was last modified age ago.
func (f *tierExpiryFixture) put(t *testing.T, data string, age time.Duration) ObjectInfo {
	t.Helper()
	oi, err := f.obj.PutObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
		ObjectOptions{Versioned: f.versioned, MTime: UTCNow().Add(-age)})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

// transition moves oi to the remote tier and returns its updated info.
func (f *tierExpiryFixture) transition(t *testing.T, oi ObjectInfo) ObjectInfo {
	t.Helper()
	if err := f.obj.TransitionObject(t.Context(), oi.Bucket, oi.Name, ObjectOptions{
		VersionID:  oi.VersionID,
		Versioned:  f.versioned,
		MTime:      oi.ModTime,
		Transition: TransitionOptions{Status: lifecycle.TransitionPending, Tier: tierExpiryTestTier, ETag: oi.ETag},
	}); err != nil {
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
	oi, err := f.obj.GetObjectInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, ObjectOptions{VersionID: versionID, Versioned: f.versioned})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func (f *tierExpiryFixture) read(t *testing.T, versionID string) string {
	t.Helper()
	gr, err := f.obj.GetObjectNInfo(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, nil, nil, ObjectOptions{VersionID: versionID, Versioned: f.versioned})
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
	disk := f.obj.(*erasureServerPools).serverPools[0].sets[0].getDisks()[0]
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
		tasks <- freeVersionTask{ObjectInfo: fv.ToObjectInfo(tierExpiryTestBucket, tierExpiryTestObject, f.versioned)}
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
			// Negative days yield a restored copy that has already expired.
			if err := f.obj.RestoreTransitionedObject(t.Context(), oi.Bucket, oi.Name, ObjectOptions{
				VersionID:  oi.VersionID,
				Versioned:  versioned,
				Transition: TransitionOptions{RestoreRequest: &RestoreObjectRequest{Days: -2}},
			}); err != nil {
				t.Fatal(err)
			}
			oi = f.info(t, oi.VersionID)
			if oi.RestoreExpires.IsZero() {
				t.Fatal("expected a restored copy")
			}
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
