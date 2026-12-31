// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
	loggerhttp "github.com/relvo-labs/granary/internal/logger/target/http"
	"github.com/relvo-labs/granary/internal/pubsub"
)

const (
	expireAllRule    = `<Expiration><Days>1</Days><ExpiredObjectAllVersions>true</ExpiredObjectAllVersions></Expiration>`
	expireMarkerRule = `<DelMarkerExpiration><Days>1</Days></DelMarkerExpiration>`
	expireAllTag     = `<Tag><Key>expire</Key><Value>yes</Value></Tag>`

	expireAllAge = 72 * time.Hour // of versions that are due
)

func expireAllConfig(filter, actions string) string {
	return `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter>` + filter + `</Filter>` + actions + `</Rule></LifecycleConfiguration>`
}

// expireAllFixture queues expirations like the scanner, but runs them only on
// demand, so that tests can change the object or the rules in between.
type expireAllFixture struct {
	*delAllFixture
	state  versioning.State
	queue  chan expiryOp
	task   expiryOp // the last one
	events chan event.Event
	traces chan madmin.TraceInfo
}

func newExpireAllFixture(t *testing.T, state versioning.State, lifecycleXML string, drives ...int) *expireAllFixture {
	t.Helper()
	f := &expireAllFixture{
		delAllFixture: newDelAllFixture(t, drives...),
		state:         state,
		events:        make(chan event.Event, 100),
		traces:        make(chan madmin.TraceInfo, 100),
	}
	if err := newTestConfig(globalMinioDefaultRegion, f.obj); err != nil {
		t.Fatal(err)
	}
	f.configure(t, state, lifecycleXML)

	prev := globalExpiryState
	t.Cleanup(func() { globalExpiryState = prev })

	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	for _, name := range []event.Name{event.ObjectRemovedAll, event.ILMDelMarkerExpirationDelete} {
		if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(name), f.events, done, func(ev event.Event) bool {
			return ev.S3.Bucket.Name == delAllBucket
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := globalTrace.Subscribe(madmin.TraceILM, f.traces, done, func(ti madmin.TraceInfo) bool {
		return strings.HasPrefix(ti.Path, delAllBucket)
	}); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *expireAllFixture) opts(age time.Duration) ObjectOptions {
	return ObjectOptions{
		Versioned:        f.state == versioning.Enabled,
		VersionSuspended: f.state == versioning.Suspended,
		MTime:            UTCNow().Add(-age),
		UserDefined:      map[string]string{xhttp.AmzObjectTagging: "expire=yes"},
	}
}

// put uploads a version of name, to any pool if pool is negative.
func (f *expireAllFixture) put(t *testing.T, pool int, name string, age time.Duration) ObjectInfo {
	t.Helper()
	size := delAllLarge
	if HasSuffix(name, SlashSeparator) {
		size = 0
	}
	if pool < 0 {
		return delAllPut(t, f.obj, name, size, f.opts(age))
	}
	return delAllPut(t, f.z.serverPools[pool], encodeDirObject(name), size, f.opts(age))
}

// mark adds a delete marker to name, in any pool if pool is negative.
func (f *expireAllFixture) mark(t *testing.T, pool int, name string, age time.Duration) ObjectInfo {
	t.Helper()
	opts := f.opts(age)
	opts.UserDefined = nil
	var (
		oi  ObjectInfo
		err error
	)
	if pool < 0 {
		oi, err = f.obj.DeleteObject(t.Context(), delAllBucket, name, opts)
	} else {
		// Like a replicated one, it doesn't need an object in that pool.
		if opts.Versioned {
			opts.VersionID, opts.DeleteMarker = mustGetUUID(), true
		}
		oi, err = f.z.serverPools[pool].DeleteObject(t.Context(), delAllBucket, encodeDirObject(name), opts)
	}
	if err != nil {
		t.Fatal(err)
	}
	if !oi.DeleteMarker {
		t.Fatalf("expected a delete marker, got %+v", oi)
	}
	return oi
}

// scan evaluates the object on a drive of pool in the way the scanner does,
// which must queue the given action.
func (f *expireAllFixture) scan(t *testing.T, pool int, name string, want lifecycle.Action) {
	t.Helper()
	f.queue = make(chan expiryOp, 10)
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: f.obj}
	globalExpiryState.workers.Store(&[]chan expiryOp{f.queue})

	object := encodeDirObject(name)
	raw, err := f.z.serverPools[pool].getHashedSet(object).getDisks()[0].ReadXL(t.Context(), delAllBucket, object, false)
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, delAllBucket, object, false)
	if err != nil {
		t.Fatal(err)
	}
	infos := make([]ObjectInfo, len(fivs.Versions))
	for i, fi := range fivs.Versions {
		infos[i] = fi.ToObjectInfo(delAllBucket, object, f.state == versioning.Enabled)
	}
	lc, err := globalLifecycleSys.Get(delAllBucket)
	if err != nil {
		t.Fatal(err)
	}
	item := scannerItem{bucket: delAllBucket, objectName: object, lifeCycle: lc}
	item.applyActions(t.Context(), f.obj, infos, objectlock.Retention{}, &sizeSummary{}, nil)
	if len(f.queue) != 1 {
		t.Fatalf("expected one queued task, got %d", len(f.queue))
	}
	task := (<-f.queue).(expiryTask)
	if task.event.Action != want {
		t.Fatalf("expected action %v, got %v", want, task.event.Action)
	}
	f.task = task
	f.queue <- task
}

// requeue queues again what the last scan has queued.
func (f *expireAllFixture) requeue(t *testing.T) {
	t.Helper()
	f.queue = make(chan expiryOp, 1)
	f.queue <- f.task
}

// run executes what scan has queued.
func (f *expireAllFixture) run() {
	close(f.queue)
	globalExpiryState.Worker(f.queue)
}

// requireNotified verifies the events since the last call, and that as many
// deletions were recorded. It returns the errors of failed ones.
func (f *expireAllFixture) requireNotified(t *testing.T, want ...event.Name) (failed []string) {
	t.Helper()
	var got []event.Name
	for range len(f.events) {
		got = append(got, (<-f.events).EventName)
	}
	if !slices.Equal(got, want) {
		t.Errorf("expected events %v, got %v", want, got)
	}
	// auditLogLifecycle writes the audit log and a trace that has the tags.
	var audits int
	for range len(f.traces) {
		ti := <-f.traces
		if ti.Custom["ilm-action"] != "" {
			audits++
		}
		if ti.Error != "" {
			failed = append(failed, ti.Error)
		}
	}
	if audits != len(want) {
		t.Errorf("expected %d audit log entries, got %d", len(want), audits)
	}
	return failed
}

// requireContent verifies that the versions can be read.
func (f *expireAllFixture) requireContent(t *testing.T, name string, versions ...ObjectInfo) {
	t.Helper()
	for _, want := range versions {
		if want.DeleteMarker {
			continue
		}
		opts := f.opts(0)
		opts.VersionID = want.VersionID
		gr, err := f.obj.GetObjectNInfo(t.Context(), delAllBucket, name, nil, http.Header{}, opts)
		if err != nil {
			t.Errorf("get %s (%s): %v", name, want.VersionID, err)
			continue
		}
		b, err := io.ReadAll(gr)
		gr.Close()
		if err != nil || !bytes.Equal(b, delAllData(name, int(want.Size))) {
			t.Errorf("read %s (%s): %d bytes, err %v", name, want.VersionID, len(b), err)
		}
	}
}

// requireKept runs what is queued. It must not change anything.
func (f *expireAllFixture) requireKept(t *testing.T, name string, versions ...ObjectInfo) (failed []string) {
	t.Helper()
	before := f.tree(t)
	f.run()
	requireSameTree(t, before, f.tree(t))
	f.requireContent(t, name, versions...)
	return f.requireNotified(t)
}

// setPoolDisks replaces the drives in the first set of a pool.
func (f *expireAllFixture) setPoolDisks(t *testing.T, pool int, replace func(i int, disk StorageAPI) StorageAPI) (restore func()) {
	t.Helper()
	sets := f.z.serverPools[pool]
	sets.erasureDisksMu.Lock()
	defer sets.erasureDisksMu.Unlock()
	disks := slices.Clone(sets.erasureDisks[0])
	for i, disk := range disks {
		sets.erasureDisks[0][i] = replace(i, disk)
	}
	return func() {
		sets.erasureDisksMu.Lock()
		defer sets.erasureDisksMu.Unlock()
		copy(sets.erasureDisks[0], disks)
	}
}

// setParity sets the parity for uploads to erasure sets with that many drives.
func (f *expireAllFixture) setParity(t *testing.T, drives, parity int) {
	t.Helper()
	sc, err := storageclass.LookupConfig(nil, drives)
	if err != nil {
		t.Fatal(err)
	}
	sc.Standard.Parity = parity
	globalStorageClass.Update(sc)
}

// removeFrom deletes the object from some drives in the first set of a pool, as
// a deletion does that doesn't reach the others.
func (f *expireAllFixture) removeFrom(t *testing.T, pool int, drives ...int) {
	t.Helper()
	disks := f.z.serverPools[pool].sets[0].getDisks()
	for _, i := range drives {
		if err := deleteAllVersionsOnDisk(t.Context(), disks[i], delAllBucket, delAllObject); err != nil {
			t.Fatal(err)
		}
	}
}

// holdHeals keeps queued heals from being processed for about a second. Every
// object layer has a goroutine that takes one and waits that long, so keep them
// busy.
func holdHeals() {
	for len(globalMRFState.opCh) < 5000 {
		globalMRFState.addPartialOp(PartialOperation{Bucket: "no-such-bucket", Object: "object", Queued: time.Now()})
	}
}

// queuedHeals returns the objects and versions queued since holdHeals.
func queuedHeals() (heals []string) {
	for {
		select {
		case op := <-globalMRFState.opCh:
			if op.Bucket == delAllBucket {
				heals = append(heals, op.Object+" "+op.VersionID)
			}
		default:
			return heals
		}
	}
}

// TestExpireAllVersionsRechecksRules changes the object or the rules after the
// expiration was queued. Every version has to be kept.
func TestExpireAllVersionsRechecksRules(t *testing.T) {
	const name = "dir/object"
	both := expireAllConfig("", expireAllRule+expireMarkerRule)
	tagged := expireAllConfig(expireAllTag, expireAllRule)
	setLifecycle := func(config string) func(*testing.T, *expireAllFixture, ObjectInfo) []ObjectInfo {
		return func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			f.configure(t, f.state, config)
			return nil
		}
	}
	for _, tc := range []struct {
		name   string
		config string
		marker bool // a delete marker is the latest version when scanned
		change func(t *testing.T, f *expireAllFixture, latest ObjectInfo) (added []ObjectInfo)
	}{
		{"upload", both, false, func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			return []ObjectInfo{f.put(t, -1, name, 0)}
		}},
		{"upload on delete marker", both, true, func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			return []ObjectInfo{f.put(t, -1, name, 0)}
		}},
		{"delete marker added", both, false, func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			f.mark(t, -1, name, 0)
			return nil
		}},
		{"delete marker added without a rule for it", expireAllConfig("", expireAllRule), false, func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			f.mark(t, -1, name, 48*time.Hour)
			return nil
		}},
		{"delete marker removed", expireAllConfig("", expireMarkerRule), true, func(t *testing.T, f *expireAllFixture, latest ObjectInfo) []ObjectInfo {
			opts := f.opts(0)
			opts.VersionID = latest.VersionID
			if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, name, opts); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"tags removed", tagged, false, func(t *testing.T, f *expireAllFixture, latest ObjectInfo) []ObjectInfo {
			if _, err := f.obj.DeleteObjectTags(t.Context(), delAllBucket, name, ObjectOptions{VersionID: latest.VersionID, Versioned: true}); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"tag changed", tagged, false, func(t *testing.T, f *expireAllFixture, latest ObjectInfo) []ObjectInfo {
			if _, err := f.obj.PutObjectTags(t.Context(), delAllBucket, name, "expire=no", ObjectOptions{VersionID: latest.VersionID, Versioned: true}); err != nil {
				t.Fatal(err)
			}
			return nil
		}},
		{"more days", both, false, setLifecycle(expireAllConfig("", strings.ReplaceAll(expireAllRule, "<Days>1<", "<Days>30<")))},
		{"other prefix", both, false, setLifecycle(expireAllConfig("<Prefix>other/</Prefix>", expireAllRule))},
		{"rule disabled", both, false, setLifecycle(strings.ReplaceAll(both, "Enabled", "Disabled"))},
		{"rule for the current version only", both, false, setLifecycle(expireAllConfig("", `<Expiration><Days>1</Days></Expiration>`))},
		{"rule for delete markers only", both, false, setLifecycle(expireAllConfig("", expireMarkerRule))},
		{"rule for delete markers removed", both, true, setLifecycle(expireAllConfig("", expireAllRule))},
		{"lifecycle removed", both, false, setLifecycle("")},
		{"lifecycle removed for delete marker", both, true, setLifecycle("")},
		{"object lock enabled", both, false, func(t *testing.T, f *expireAllFixture, _ ObjectInfo) []ObjectInfo {
			meta, err := globalBucketMetadataSys.Get(delAllBucket)
			if err != nil {
				t.Fatal(err)
			}
			meta.objectLockConfig = objectlock.NewObjectLockConfig()
			globalBucketMetadataSys.Set(delAllBucket, meta)
			return nil
		}},
	} {
		for _, drives := range [][]int{{4}, {4, 4}} {
			t.Run(fmt.Sprintf("%s in %d pools", tc.name, len(drives)), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, tc.config, drives...)
				versions := []ObjectInfo{
					f.put(t, 0, name, expireAllAge+2*time.Hour),
					f.put(t, 0, name, expireAllAge+time.Hour),
				}
				latest, action := versions[1], lifecycle.DeleteAllVersionsAction
				if tc.marker {
					latest, action = f.mark(t, 0, name, expireAllAge), lifecycle.DelMarkerDeleteAllVersionsAction
				}
				f.scan(t, 0, name, action)
				versions = append(versions, tc.change(t, f, latest)...)
				if failed := f.requireKept(t, name, versions...); len(failed) != 0 {
					t.Errorf("unexpected errors %v", failed)
				}
			})
		}
	}
}

// TestExpireAllVersionsUnversionedOverwrite overwrites objects that have no
// other versions after the expiration was queued.
func TestExpireAllVersionsUnversionedOverwrite(t *testing.T) {
	for _, state := range []versioning.State{"", versioning.Suspended} {
		for _, name := range []string{"object", "folder/"} {
			t.Run(fmt.Sprintf("%q versioning %s", state, name), func(t *testing.T) {
				f := newExpireAllFixture(t, state, expireAllConfig("", expireAllRule), 4)
				f.put(t, -1, name, expireAllAge)
				f.scan(t, 0, name, lifecycle.DeleteAllVersionsAction)
				f.requireKept(t, name, f.put(t, -1, name, 0))
			})
		}
	}
}

// TestExpireAllVersionsChecksEveryPool verifies that the latest version of all
// pools decides, also if the pool that was scanned doesn't have it.
func TestExpireAllVersionsChecksEveryPool(t *testing.T) {
	config := expireAllConfig("", expireAllRule+expireMarkerRule)
	for _, old := range []int{0, 1} {
		for _, queued := range []bool{true, false} { // before the other pool has it
			t.Run(fmt.Sprintf("old version in pool %d, queued first %v", old, queued), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, config, 4, 4)
				versions := []ObjectInfo{f.put(t, old, delAllObject, expireAllAge)}
				if queued {
					f.scan(t, old, delAllObject, lifecycle.DeleteAllVersionsAction)
				}
				versions = append(versions, f.put(t, 1-old, delAllObject, 0))
				if !queued {
					f.scan(t, old, delAllObject, lifecycle.DeleteAllVersionsAction)
				}
				f.requireKept(t, delAllObject, versions...)
			})
		}
		t.Run(fmt.Sprintf("old delete marker in pool %d", old), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, config, 4, 4)
			versions := []ObjectInfo{f.put(t, old, delAllObject, expireAllAge+time.Hour)}
			f.mark(t, old, delAllObject, expireAllAge)
			f.scan(t, old, delAllObject, lifecycle.DelMarkerDeleteAllVersionsAction)
			f.requireKept(t, delAllObject, append(versions, f.put(t, 1-old, delAllObject, 0))...)
		})
		t.Run(fmt.Sprintf("new delete marker in pool %d", 1-old), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, config, 4, 4)
			version := f.put(t, old, delAllObject, expireAllAge)
			f.scan(t, old, delAllObject, lifecycle.DeleteAllVersionsAction)
			f.mark(t, 1-old, delAllObject, 0)
			f.requireKept(t, delAllObject, version)
		})
	}
}

// expireAllFailingDisk fails to read objects.
type expireAllFailingDisk struct {
	StorageAPI
	err error
}

func (d expireAllFailingDisk) ReadXL(context.Context, string, string, bool) (RawFileInfo, error) {
	return RawFileInfo{}, d.err
}

func (d expireAllFailingDisk) ReadVersion(context.Context, string, string, string, string, ReadOptions) (FileInfo, error) {
	return FileInfo{}, d.err
}

// TestExpireAllVersionsUnreadablePool verifies that nothing is deleted from any
// pool if the state of one of them isn't known. The next scan completes it.
func TestExpireAllVersionsUnreadablePool(t *testing.T) {
	failures := map[string]func(StorageAPI) StorageAPI{
		"offline": func(StorageAPI) StorageAPI { return nil },
		"fail":    func(d StorageAPI) StorageAPI { return expireAllFailingDisk{d, errFaultyDisk} },
		"time out": func(d StorageAPI) StorageAPI {
			return expireAllFailingDisk{d, context.DeadlineExceeded}
		},
	}
	for kind, fail := range failures {
		for _, broken := range []int{0, 1} {
			for _, age := range []time.Duration{0, expireAllAge, expireAllAge + 2*time.Hour} {
				t.Run(fmt.Sprintf("3 drives of pool %d %s, other version %v old", broken, kind, age), func(t *testing.T) {
					f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4, 4)
					version := f.put(t, 1-broken, delAllObject, expireAllAge+time.Hour)
					f.scan(t, 1-broken, delAllObject, lifecycle.DeleteAllVersionsAction)
					other := f.put(t, broken, delAllObject, age)

					restore := f.setPoolDisks(t, broken, func(i int, disk StorageAPI) StorageAPI {
						if i > 0 {
							return fail(disk)
						}
						return disk
					})
					before := f.tree(t)
					f.run()
					restore()
					requireSameTree(t, before, f.tree(t))
					f.requireContent(t, delAllObject, version, other)
					if failed := f.requireNotified(t); len(failed) != 1 {
						t.Errorf("expected one error, got %v", failed)
					}

					if age != 0 {
						f.scan(t, 1-broken, delAllObject, lifecycle.DeleteAllVersionsAction)
						f.run()
						f.requireGone(t, delAllObject)
						f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
					}
				})
			}
		}
	}
}

// TestExpireAllVersionsHalfOfDrives leaves drives online that have a read quorum
// for the old version. Either some of them missed an upload, or they are too few
// to delete the object, which would be there again once the others return.
func TestExpireAllVersionsHalfOfDrives(t *testing.T) {
	for _, tc := range []struct{ drives, stale, offline int }{{4, 1, 2}, {6, 2, 2}, {4, 0, 2}, {6, 0, 3}} {
		t.Run(fmt.Sprintf("%d drives, %d missed an upload, %d offline", tc.drives, tc.stale, tc.offline), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), tc.drives)
			versions := []ObjectInfo{f.put(t, 0, delAllObject, expireAllAge)}
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			if tc.stale > 0 {
				restore := f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
					if i < tc.stale {
						return nil
					}
					return disk
				})
				versions = append(versions, f.put(t, 0, delAllObject, 0))
				restore()
			}

			restore := f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i >= tc.drives-tc.offline {
					return nil
				}
				return disk
			})
			before := f.tree(t)
			f.run()
			restore()
			requireSameTree(t, before, f.tree(t))
			f.requireContent(t, delAllObject, versions...)
			if failed := f.requireNotified(t); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
		})
	}
}

// TestExpireAllVersionsNewerCopyOnOneDrive verifies that a pool isn't taken for
// one without the object, or with an old one, if a drive knows better.
func TestExpireAllVersionsNewerCopyOnOneDrive(t *testing.T) {
	for _, withOld := range []bool{false, true} {
		t.Run(fmt.Sprintf("others have the old version %v", withOld), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4, 4)
			f.put(t, 0, delAllObject, expireAllAge)
			if withOld {
				f.put(t, 1, delAllObject, expireAllAge+time.Hour)
			}
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)

			saved := make(map[int][]byte)
			path := func(i int) string {
				return filepath.Join(f.dirs[4+i], delAllBucket, delAllObject, xlStorageFormatFile)
			}
			for i := 1; i < 4; i++ {
				if b, err := os.ReadFile(path(i)); err == nil {
					saved[i] = b
				}
			}
			f.put(t, 1, delAllObject, 0)
			for i := 1; i < 4; i++ {
				var err error
				if b, ok := saved[i]; ok {
					err = os.WriteFile(path(i), b, 0o644)
				} else {
					err = os.Remove(path(i))
				}
				if err != nil {
					t.Fatal(err)
				}
			}
			// Both states of the pool have to be kept.
			f.requireKept(t, delAllObject)
		})
	}
}

// TestExpireAllVersionsStaleTags verifies that a drive that missed a change of
// the tags doesn't decide.
func TestExpireAllVersionsStaleTags(t *testing.T) {
	for _, stale := range []int{0, 3} {
		for _, due := range []bool{false, true} {
			t.Run(fmt.Sprintf("drive %d, due %v", stale, due), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), 4)
				version := f.put(t, 0, delAllObject, expireAllAge)
				f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
				setTags := func(tags string) {
					t.Helper()
					if _, err := f.obj.PutObjectTags(t.Context(), delAllBucket, delAllObject, tags, ObjectOptions{VersionID: version.VersionID, Versioned: true}); err != nil {
						t.Fatal(err)
					}
				}
				current := ""
				if due {
					setTags("")
					current = "expire=yes"
				}
				restore := f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
					if i == stale {
						return nil
					}
					return disk
				})
				setTags(current)
				restore()
				if !due {
					f.requireKept(t, delAllObject, version)
					return
				}
				f.run()
				f.requireGone(t, delAllObject)
				f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
			})
		}
	}
}

// TestExpireAllVersionsKeepsFreeVersions verifies that the record of a remote
// object, which is all that is left of a deleted object, isn't taken for a
// delete marker that is due. The remote object would never be removed.
func TestExpireAllVersionsKeepsFreeVersions(t *testing.T) {
	config := expireAllConfig("", expireAllRule+expireMarkerRule)
	f := newTierExpiryFixture(t, true, config)
	oi := f.transition(t, f.put(t, "transitioned", expireAllAge))
	if _, err := f.obj.DeleteObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, f.opts(oi.VersionID)); err != nil {
		t.Fatal(err)
	}
	f.assertCommitted(t, 0, 1)
	opts := delAllOpts
	opts.Expiration.Expire = true
	if _, err := f.obj.DeleteObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, opts); !isErrObjectNotFound(err) {
		t.Errorf("expected object not found, got %v", err)
	}
	f.assertCommitted(t, 0, 1)
}

// TestExpireAllVersionsRemains verifies that copies without a read quorum, which
// a deletion that reached only some drives has left, don't decide about versions
// in another pool. Healing removes them, which the failed expiration queues.
func TestExpireAllVersionsRemains(t *testing.T) {
	for _, pools := range []int{1, 2} {
		t.Run(fmt.Sprintf("%d pools", pools), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), []int{4, 4}[:pools]...)
			var versions []ObjectInfo
			if pools > 1 {
				opts := f.opts(expireAllAge + time.Hour)
				opts.UserDefined = nil // not due
				versions = append(versions, delAllPut(t, f.z.serverPools[1], delAllObject, delAllLarge, opts))
			}
			clean := f.tree(t)
			remains := f.put(t, 0, delAllObject, expireAllAge)
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			f.removeFrom(t, 0, 1, 2, 3)
			holdHeals()
			if failed := f.requireKept(t, delAllObject, versions...); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}

			if want := []string{delAllObject + " " + remains.VersionID}; !slices.Equal(queuedHeals(), want) {
				t.Errorf("expected queued heals %v", want)
			}
			f.obj.HealObject(t.Context(), delAllBucket, delAllObject, remains.VersionID, newBgHealSequence().settings)
			requireSameTree(t, clean, f.tree(t))
			f.requireContent(t, delAllObject, versions...)
		})
	}
}

// TestExpireAllVersionsOwnQuorum has an upload that failed after it was written
// to 3 of 6 drives. It needs 4, but the version before has a higher parity, for
// which 3 are enough.
func TestExpireAllVersionsOwnQuorum(t *testing.T) {
	const drives = 6
	f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), drives)
	put := func(parity int, opts ObjectOptions) ObjectInfo {
		t.Helper()
		f.setParity(t, drives, parity)
		return delAllPut(t, f.obj, delAllObject, delAllLarge, opts)
	}
	opts := f.opts(expireAllAge + time.Hour)
	opts.UserDefined = nil // not due
	old := put(3, opts)
	path := func(drive int) string {
		return filepath.Join(f.dirs[drive], delAllBucket, delAllObject, xlStorageFormatFile)
	}
	// The drives aren't in the order of the directories.
	first := f.set().getDisks()[0].String()
	missed := make(map[string][]byte)
	for i := range drives {
		if len(missed) < drives/2 && f.dirs[i] != first {
			b, err := os.ReadFile(path(i))
			if err != nil {
				t.Fatal(err)
			}
			missed[path(i)] = b
		}
	}
	put(2, f.opts(expireAllAge))
	for name, b := range missed {
		if err := os.WriteFile(name, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
	if failed := f.requireKept(t, delAllObject, old); len(failed) != 1 {
		t.Errorf("expected one error, got %v", failed)
	}
}

// TestExpireAllVersionsOfflineDriveIsNotDeleted verifies that an offline drive
// doesn't count as one that has deleted the object. It can be read again from
// that and one more drive.
func TestExpireAllVersionsOfflineDriveIsNotDeleted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		offline func(StorageAPI) StorageAPI
		failing bool // one more
	}{
		{"offline", func(StorageAPI) StorageAPI { return nil }, false},
		{"offline and another fails", func(StorageAPI) StorageAPI { return nil }, true},
		{"unreachable and another fails", func(d StorageAPI) StorageAPI { return expireAllOfflineDisk{d} }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4)
			version := f.put(t, 0, delAllObject, expireAllAge)
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			restore := f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				switch {
				case i == 0:
					return tc.offline(disk)
				case i == 1 && tc.failing:
					return &delAllHookDisk{StorageAPI: disk, hook: func(string, string, func() error) error { return errFaultyDisk }}
				}
				return disk
			})
			f.run()
			restore()
			if !tc.failing {
				if failed := f.requireNotified(t, event.ObjectRemovedDeleteAllVersions); len(failed) != 0 {
					t.Errorf("unexpected errors %v", failed)
				}
				f.requireGone(t, delAllObject)
				return
			}
			if failed := f.requireNotified(t); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
			f.requireContent(t, delAllObject, version)

			// Two copies aren't enough to try again, so it asks for a heal.
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			holdHeals()
			if failed := f.requireKept(t, delAllObject, version); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
			if want := []string{delAllObject + " " + version.VersionID}; !slices.Equal(queuedHeals(), want) {
				t.Errorf("expected queued heals %v", want)
			}
			if _, err := f.obj.HealObject(t.Context(), delAllBucket, delAllObject, version.VersionID, newBgHealSequence().settings); err != nil {
				t.Error(err)
			}
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			f.run()
			f.requireGone(t, delAllObject)
			f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
		})
	}
}

// expireAllOfflineDisk is a drive whose calls all fail because it is offline.
type expireAllOfflineDisk struct {
	StorageAPI
}

func (d expireAllOfflineDisk) ReadXL(context.Context, string, string, bool) (RawFileInfo, error) {
	return RawFileInfo{}, errDiskNotFound
}

func (d expireAllOfflineDisk) ListDir(context.Context, string, string, string, int) ([]string, error) {
	return nil, errDiskNotFound
}

// expireAllReadHookDisk calls hook when an object is read.
type expireAllReadHookDisk struct {
	StorageAPI
	hook func()
}

func (d expireAllReadHookDisk) ReadXL(ctx context.Context, volume, path string, readData bool) (RawFileInfo, error) {
	d.hook()
	return d.StorageAPI.ReadXL(ctx, volume, path, readData)
}

// TestExpireAllVersionsRulesChangeWhileReading changes the rules while the last
// pool is read. The new ones decide.
func TestExpireAllVersionsRulesChangeWhileReading(t *testing.T) {
	config := expireAllConfig("", expireAllRule)
	for name, changed := range map[string]string{
		"removed":  "",
		"disabled": strings.ReplaceAll(config, "Enabled", "Disabled"),
	} {
		for _, drives := range [][]int{{4}, {4, 4}} {
			t.Run(fmt.Sprintf("%s in %d pools", name, len(drives)), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, config, drives...)
				version := f.put(t, 0, delAllObject, expireAllAge)
				f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
				var once sync.Once
				restore := f.setPoolDisks(t, len(drives)-1, func(_ int, disk StorageAPI) StorageAPI {
					return expireAllReadHookDisk{disk, func() {
						once.Do(func() { f.configure(t, f.state, changed) })
					}}
				})
				before := f.tree(t)
				f.run()
				restore()
				requireSameTree(t, before, f.tree(t))
				f.requireContent(t, delAllObject, version)
				if failed := f.requireNotified(t); len(failed) != 0 {
					t.Errorf("unexpected errors %v", failed)
				}
			})
		}
	}
}

// TestExpireAllVersionsHalfMissing has a pool that failed to delete a newer
// version. It has it on two drives, which are offline, and no longer on the
// others. That isn't enough to tell that the pool doesn't have the object.
func TestExpireAllVersionsHalfMissing(t *testing.T) {
	for _, old := range []int{0, 1} {
		t.Run(fmt.Sprintf("old version in pool %d", old), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4, 4)
			versions := []ObjectInfo{f.put(t, old, delAllObject, expireAllAge)}
			f.scan(t, old, delAllObject, lifecycle.DeleteAllVersionsAction)
			versions = append(versions, f.put(t, 1-old, delAllObject, 0))
			f.removeFrom(t, 1-old, 0, 1)
			restore := f.setPoolDisks(t, 1-old, func(i int, disk StorageAPI) StorageAPI {
				if i >= 2 {
					return nil
				}
				return disk
			})
			before := f.tree(t)
			holdHeals()
			f.run()
			if heals := queuedHeals(); len(heals) != 0 {
				t.Errorf("unexpected queued heals %v", heals)
			}
			restore()
			requireSameTree(t, before, f.tree(t))
			f.requireContent(t, delAllObject, versions...)
			if failed := f.requireNotified(t); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
		})
	}
}

// TestExpireAllVersionsEmptyObject verifies that an object without data needs as
// many copies as its erasure coding demands, like any other. Reads need only
// half of the drives for it.
func TestExpireAllVersionsEmptyObject(t *testing.T) {
	for _, remains := range []bool{true, false} {
		t.Run(fmt.Sprintf("only on some drives %v", remains), func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), 4, 4)
			f.setParity(t, 4, 1)
			opts := f.opts(expireAllAge + time.Hour)
			opts.UserDefined = nil // not due
			other := delAllPut(t, f.z.serverPools[1], delAllObject, delAllLarge, opts)
			delAllPut(t, f.z.serverPools[0], delAllObject, 0, f.opts(expireAllAge))
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			if remains {
				f.removeFrom(t, 0, 2, 3)
				if failed := f.requireKept(t, delAllObject, other); len(failed) != 1 {
					t.Errorf("expected one error, got %v", failed)
				}
				return
			}
			f.run()
			f.requireGone(t, delAllObject)
			f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
		})
	}
}

// TestExpireAllVersionsNeedsDataBlocks verifies that more than half of the drives
// aren't enough if the object can't be read from them. Healing removes it.
func TestExpireAllVersionsNeedsDataBlocks(t *testing.T) {
	const drives = 6
	f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), drives)
	f.setParity(t, drives, 1)
	version := f.put(t, 0, delAllObject, expireAllAge)
	f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
	f.removeFrom(t, 0, 4, 5)
	before := f.tree(t)
	holdHeals()
	f.run()
	if want := []string{delAllObject + " " + version.VersionID}; !slices.Equal(queuedHeals(), want) {
		t.Errorf("expected queued heals %v", want)
	}
	requireSameTree(t, before, f.tree(t))
	if failed := f.requireNotified(t); len(failed) != 1 {
		t.Errorf("expected one error, got %v", failed)
	}
}

// TestExpireAllVersionsTagsDifferByPool has the same version in both pools, but
// the tags were changed in one of them. It isn't known which are current.
func TestExpireAllVersionsTagsDifferByPool(t *testing.T) {
	for _, due := range []int{0, 1} {
		for _, tags := range []string{"", "expire=no"} {
			t.Run(fmt.Sprintf("due in pool %d, other tags %q", due, tags), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), 4, 4)
				opts := f.opts(expireAllAge)
				opts.VersionID = mustGetUUID()
				version := delAllPut(t, f.z.serverPools[due], delAllObject, delAllLarge, opts)
				f.scan(t, due, delAllObject, lifecycle.DeleteAllVersionsAction)
				opts.UserDefined = map[string]string{xhttp.AmzObjectTagging: tags}
				delAllPut(t, f.z.serverPools[1-due], delAllObject, delAllLarge, opts)
				if failed := f.requireKept(t, delAllObject, version); len(failed) != 0 {
					t.Errorf("unexpected errors %v", failed)
				}
			})
		}
	}
}

// TestExpireAllVersionsHealsOnlyRemains verifies that a heal of the latest
// version is requested if some drives don't have it, but not for a state that
// healing doesn't change, or if a drive didn't answer.
func TestExpireAllVersionsHealsOnlyRemains(t *testing.T) {
	// restoreHalf runs change and undoes it on two of the four drives.
	restoreHalf := func(t *testing.T, f *expireAllFixture, change func()) {
		t.Helper()
		saved := make(map[string][]byte)
		for _, dir := range f.dirs[:2] {
			path := filepath.Join(dir, delAllBucket, delAllObject, xlStorageFormatFile)
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			saved[path] = b
		}
		change()
		for path, b := range saved {
			if err := os.WriteFile(path, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	newer := func(t *testing.T, f *expireAllFixture) (version ObjectInfo) {
		restoreHalf(t, f, func() { version = f.put(t, 0, delAllObject, expireAllAge-time.Hour) })
		return version
	}
	// These change version and return the one to heal, if any.
	for name, change := range map[string]func(t *testing.T, f *expireAllFixture, version ObjectInfo) (restore func(), heal string){
		"tags differ": func(t *testing.T, f *expireAllFixture, version ObjectInfo) (func(), string) {
			restoreHalf(t, f, func() {
				if _, err := f.obj.PutObjectTags(t.Context(), delAllBucket, delAllObject, "", ObjectOptions{VersionID: version.VersionID, Versioned: true}); err != nil {
					t.Fatal(err)
				}
			})
			return func() {}, ""
		},
		"tags differ and copy missing": func(t *testing.T, f *expireAllFixture, version ObjectInfo) (func(), string) {
			restoreHalf(t, f, func() {
				if _, err := f.obj.PutObjectTags(t.Context(), delAllBucket, delAllObject, "", ObjectOptions{VersionID: version.VersionID, Versioned: true}); err != nil {
					t.Fatal(err)
				}
			})
			f.removeFrom(t, 0, 3)
			return func() {}, version.VersionID
		},
		"versions differ": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			return func() {}, newer(t, f).VersionID
		},
		"versions differ and drive offline": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			newer(t, f)
			return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i == 0 {
					return nil
				}
				return disk
			}), ""
		},
		"versions differ and drive fails": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			newer(t, f)
			return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i == 0 {
					return expireAllFailingDisk{disk, errFaultyDisk}
				}
				return disk
			}), ""
		},
		"drives offline": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i < 2 {
					return nil
				}
				return disk
			}), ""
		},
		"copy missing and drive offline": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			f.removeFrom(t, 0, 3)
			return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i == 0 {
					return nil
				}
				return disk
			}), ""
		},
		"drives fail": func(t *testing.T, f *expireAllFixture, _ ObjectInfo) (func(), string) {
			return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i < 2 {
					return expireAllFailingDisk{disk, errFaultyDisk}
				}
				return disk
			}), ""
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), 4)
			version := f.put(t, 0, delAllObject, expireAllAge)
			f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
			restore, heal := change(t, f, version)
			before := f.tree(t)
			var want []string
			if heal != "" {
				want = []string{delAllObject + " " + heal}
			}
			holdHeals()
			f.run()
			if heals := queuedHeals(); !slices.Equal(heals, want) {
				t.Errorf("expected queued heals %v, got %v", want, heals)
			}
			restore()
			requireSameTree(t, before, f.tree(t))
			f.requireContent(t, delAllObject, version)
			if failed := f.requireNotified(t); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
		})
	}
}

// keepAndHeal runs what is queued. It must keep the object with an error, and
// request a heal of version only. That is then done like in the background.
func (f *expireAllFixture) keepAndHeal(t *testing.T, version ObjectInfo) error {
	t.Helper()
	before := f.tree(t)
	holdHeals()
	f.run()
	heals := queuedHeals() // before anything is read, which can request some, too
	requireSameTree(t, before, f.tree(t))
	if failed := f.requireNotified(t); len(failed) != 1 {
		t.Errorf("expected one error, got %v", failed)
	}
	versionID := version.VersionID
	if versionID == nullVersionID {
		versionID = ""
	}
	if want := []string{delAllObject + " " + versionID}; !slices.Equal(heals, want) {
		t.Errorf("expected queued heals %q, got %q", want, heals)
	}
	_, err := f.obj.HealObject(t.Context(), delAllBucket, delAllObject, versionID, newBgHealSequence().settings)
	return err
}

// offline takes a drive of the first pool offline.
func (f *expireAllFixture) offline(t *testing.T, drive int) (restore func()) {
	t.Helper()
	return f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
		if i == drive {
			return nil
		}
		return disk
	})
}

// TestExpireAllVersionsDeletedWhileOffline deletes the latest version while a
// drive is offline, which still has it when it returns. The object is kept until
// the heal that this requests has removed that version.
func TestExpireAllVersionsDeletedWhileOffline(t *testing.T) {
	for _, state := range []versioning.State{versioning.Enabled, versioning.Suspended} {
		for _, stale := range []int{0, 3} {
			t.Run(fmt.Sprintf("%s, drive %d", state, stale), func(t *testing.T) {
				f := newExpireAllFixture(t, state, expireAllConfig("", expireAllRule), 4)
				opts := f.opts(expireAllAge + time.Hour)
				opts.Versioned, opts.VersionSuspended = true, false
				old := delAllPut(t, f.obj, delAllObject, delAllLarge, opts)
				latest := f.put(t, 0, delAllObject, expireAllAge)

				restore := f.offline(t, stale)
				opts = f.opts(0)
				if opts.VersionID = latest.VersionID; opts.VersionID == "" {
					opts.VersionID = nullVersionID
				}
				holdHeals()
				if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, opts); err != nil {
					t.Fatal(err)
				}
				queuedHeals() // it can ask for one, too, but the drive is offline
				restore()
				f.requireNotified(t)

				f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
				if err := f.keepAndHeal(t, latest); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
					t.Errorf("expected the heal to remove the version, got %v", err)
				}
				f.requireContent(t, delAllObject, old)
				f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
				f.run()
				f.requireGone(t, delAllObject)
				f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
			})
		}
	}
}

// TestExpireAllVersionsHealKeepsUpload has a valid upload that a drive missed.
// The others can decide. If one of them has lost it, too, it takes a heal, which
// must restore the version and not remove it.
func TestExpireAllVersionsHealKeepsUpload(t *testing.T) {
	for _, lost := range []bool{false, true} {
		for _, due := range []bool{false, true} {
			t.Run(fmt.Sprintf("lost on another drive %v, due %v", lost, due), func(t *testing.T) {
				f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig(expireAllTag, expireAllRule), 4)
				old := f.put(t, 0, delAllObject, expireAllAge+time.Hour)
				f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
				opts := f.opts(expireAllAge)
				if !due {
					opts.UserDefined = nil
				}
				restore := f.offline(t, 3)
				holdHeals()
				latest := delAllPut(t, f.obj, delAllObject, delAllLarge, opts)
				queuedHeals() // it can ask for one, too, but the drive is offline
				restore()
				requireHealed := func(err error) {
					t.Helper()
					if err != nil {
						t.Errorf("heal: %v", err)
					}
					for i, disk := range f.set().getDisks() {
						if _, err := disk.ReadVersion(t.Context(), "", delAllBucket, delAllObject, latest.VersionID, ReadOptions{}); err != nil {
							t.Errorf("version is not on drive %d: %v", i, err)
						}
					}
				}
				if lost {
					f.removeFrom(t, 0, 2)
					requireHealed(f.keepAndHeal(t, latest))
					f.requeue(t)
				}
				if !due {
					if failed := f.requireKept(t, delAllObject, old, latest); len(failed) != 0 {
						t.Errorf("unexpected errors %v", failed)
					}
					_, err := f.obj.HealObject(t.Context(), delAllBucket, delAllObject, latest.VersionID, newBgHealSequence().settings)
					requireHealed(err)
					f.requireContent(t, delAllObject, old, latest)
					return
				}
				f.run()
				f.requireGone(t, delAllObject)
				f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
			})
		}
	}
}

// TestExpireAllVersionsSetSizes verifies that objects expire in erasure sets of
// all kinds of sizes, with every parity, also if a drive is offline that isn't
// needed for that.
func TestExpireAllVersionsSetSizes(t *testing.T) {
	config := expireAllConfig("", expireAllRule+expireMarkerRule)
	for _, drives := range []int{1, 2, 3, 4, 5, 6} {
		for parity := range drives/2 + 1 {
			for _, offline := range []int{0, 1} {
				if quorum := max(drives-parity, drives/2+1); drives-offline < quorum {
					continue
				}
				t.Run(fmt.Sprintf("%d drives, EC:%d, %d offline", drives, parity, offline), func(t *testing.T) {
					f := newExpireAllFixture(t, versioning.Enabled, config, drives)
					f.setParity(t, drives, parity)
					for _, kind := range []string{"data", "empty", "delete marker"} {
						action, want := lifecycle.DeleteAllVersionsAction, event.ObjectRemovedDeleteAllVersions
						switch kind {
						case "data":
							f.put(t, 0, delAllObject, expireAllAge)
						case "empty":
							delAllPut(t, f.obj, delAllObject, 0, f.opts(expireAllAge))
						default:
							f.put(t, 0, delAllObject, expireAllAge+time.Hour)
							f.mark(t, 0, delAllObject, expireAllAge)
							action, want = lifecycle.DelMarkerDeleteAllVersionsAction, event.ILMDelMarkerExpirationDelete
						}
						f.scan(t, 0, delAllObject, action)
						restore := f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
							if i < offline {
								return nil
							}
							return disk
						})
						f.run()
						restore()
						if failed := f.requireNotified(t, want); len(failed) != 0 {
							t.Errorf("%s: unexpected errors %v", kind, failed)
						}
						f.removeFrom(t, 0, 0) // what was offline
						f.requireGone(t, delAllObject)
					}
				})
			}
		}
	}
}

// TestExpireAllVersionsSameVersionInPools has the same version in both pools,
// as while it is moved. It is read from the first one, which must be deleted last.
func TestExpireAllVersionsSameVersionInPools(t *testing.T) {
	f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4, 4)
	opts := f.opts(expireAllAge)
	opts.VersionID = mustGetUUID()
	version := delAllPut(t, f.z.serverPools[0], delAllObject, delAllLarge, opts)
	delAllPut(t, f.z.serverPools[1], delAllObject, delAllLarge, opts)
	f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
	before := f.tree(t)
	restore := f.hookDisks(1, func(int, string, string, func() error) error { return errFaultyDisk })
	f.run()
	restore()
	requireSameTree(t, before, f.tree(t))
	f.requireContent(t, delAllObject, version)
	if failed := f.requireNotified(t); len(failed) != 1 {
		t.Errorf("expected one error, got %v", failed)
	}

	f.scan(t, 0, delAllObject, lifecycle.DeleteAllVersionsAction)
	f.run()
	f.requireGone(t, delAllObject)
	f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
}

// TestExpireAllVersionsDeleteFails verifies that a failed deletion isn't
// reported as done, leaves the latest version in place, and can be repeated.
func TestExpireAllVersionsDeleteFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		drives  []int
		failing int // pool
		latest  int // pool
	}{
		{"one pool", []int{4}, 0, 0},
		{"pool with the latest version", []int{4, 4}, 0, 0},
		{"pool with the old version", []int{4, 4}, 1, 0},
		{"second pool with the latest version", []int{4, 4}, 1, 1},
		{"first pool with the old version", []int{4, 4}, 0, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), tc.drives...)
			if len(tc.drives) > 1 {
				f.put(t, 1-tc.latest, delAllObject, expireAllAge+time.Hour)
			}
			latest := f.put(t, tc.latest, delAllObject, expireAllAge)
			f.scan(t, tc.latest, delAllObject, lifecycle.DeleteAllVersionsAction)
			restore := f.hookDisks(tc.failing, func(int, string, string, func() error) error { return errFaultyDisk })
			f.run()
			restore()
			if failed := f.requireNotified(t); len(failed) != 1 {
				t.Errorf("expected one error, got %v", failed)
			}
			oi, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{Versioned: true})
			if err != nil || oi.VersionID != latest.VersionID {
				t.Errorf("expected version %s, got %s, err %v", latest.VersionID, oi.VersionID, err)
			}
			f.requireContent(t, delAllObject, latest)

			f.scan(t, tc.latest, delAllObject, lifecycle.DeleteAllVersionsAction)
			f.run()
			f.requireGone(t, delAllObject)
			f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
		})
	}
}

// TestExpireAllVersionsUnchanged verifies that objects which are still due are
// deleted from every pool, and nothing else.
func TestExpireAllVersionsUnchanged(t *testing.T) {
	const (
		versioned   = versioning.Enabled
		suspended   = versioning.Suspended
		unversioned = versioning.State("")

		all    = lifecycle.DeleteAllVersionsAction
		marker = lifecycle.DelMarkerDeleteAllVersionsAction
	)
	both := expireAllConfig("", expireAllRule+expireMarkerRule)
	for _, tc := range []struct {
		name   string
		state  versioning.State
		config string
		object string
		pools  int
		put    func(t *testing.T, f *expireAllFixture, name string)
		scan   int // pool
		action lifecycle.Action
	}{
		{"versions", versioned, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			for i := range 3 {
				f.put(t, 0, name, expireAllAge+time.Duration(3-i)*time.Hour)
			}
		}, 0, all},
		{"tagged", versioned, expireAllConfig(expireAllTag, expireAllRule), "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
		{"delete marker", versioned, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.mark(t, 0, name, expireAllAge)
		}, 0, marker},
		{"unversioned", unversioned, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
		{"suspended", suspended, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.state = versioned
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.state = suspended
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
		{"suspended with delete marker", suspended, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.state = versioned
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.state = suspended
			f.mark(t, 0, name, expireAllAge)
		}, 0, marker},
		{"directory object", versioned, both, "a/", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
		{"unversioned directory object", unversioned, both, "a/", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
		{"versions in both pools", versioned, both, "a", 2, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.put(t, 1, name, expireAllAge)
		}, 1, all},
		{"versions in both pools, scanned the old one", versioned, both, "a", 2, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.put(t, 1, name, expireAllAge)
		}, 0, all},
		{"only in the second pool", versioned, both, "a", 2, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 1, name, expireAllAge)
		}, 1, all},
		{"delete marker and versions in both pools", versioned, both, "a", 2, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+2*time.Hour)
			f.put(t, 1, name, expireAllAge+time.Hour)
			f.mark(t, 1, name, expireAllAge)
		}, 1, marker},
		// In its pool the delete marker is the only version, for which the
		// rules have another action. It isn't in all pools together.
		{"delete marker alone in the second pool", versioned, both, "a", 2, func(t *testing.T, f *expireAllFixture, name string) {
			f.put(t, 0, name, expireAllAge+time.Hour)
			f.mark(t, 1, name, expireAllAge)
		}, 0, all},
		{"one drive offline", versioned, both, "a", 1, func(t *testing.T, f *expireAllFixture, name string) {
			f.setPoolDisks(t, 0, func(i int, disk StorageAPI) StorageAPI {
				if i == 3 {
					return nil
				}
				return disk
			})
			f.put(t, 0, name, expireAllAge)
		}, 0, all},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newExpireAllFixture(t, tc.state, tc.config, []int{4, 4}[:tc.pools]...)
			nested := []ObjectInfo{
				f.put(t, -1, "a/b", expireAllAge),
				f.put(t, -1, delAllUUIDChild, expireAllAge),
				f.put(t, -1, "ab", expireAllAge),
			}
			before := f.tree(t)
			tc.put(t, f, tc.object)
			f.scan(t, tc.scan, tc.object, tc.action)
			f.run()
			for _, pool := range f.z.serverPools {
				if _, err := pool.GetObjectInfo(t.Context(), delAllBucket, encodeDirObject(tc.object), ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Errorf("expected object not found, got %v", err)
				}
			}
			requireSameTree(t, before, f.tree(t))
			for i, name := range []string{"a/b", delAllUUIDChild, "ab"} {
				f.requireContent(t, name, nested[i])
			}
			want := event.ObjectRemovedDeleteAllVersions
			if tc.action == marker {
				want = event.ILMDelMarkerExpirationDelete
			}
			if failed := f.requireNotified(t, want); len(failed) != 0 {
				t.Errorf("unexpected errors %v", failed)
			}
		})
	}
}

// TestExpireAllVersionsAuditLog verifies the entries that an audit log target
// receives. An object that is kept, or can't be deleted, has none.
func TestExpireAllVersionsAuditLog(t *testing.T) {
	f := newExpireAllFixture(t, versioning.Enabled, expireAllConfig("", expireAllRule), 4)
	type entry struct {
		Event string `json:"event"`
		API   struct {
			Objects []struct {
				ObjectName string `json:"objectName"`
			} `json:"objects"`
		} `json:"api"`
	}
	received := make(chan entry, 100)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e entry
		if err := json.NewDecoder(r.Body).Decode(&e); err == nil && e.Event == ILMExpiry {
			received <- e
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint, err := xnet.ParseHTTPURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if errs := logger.UpdateAuditWebhooks(t.Context(), map[string]loggerhttp.Config{"expire-all": {
		Enabled: true, Name: "expire-all", Endpoint: endpoint, BatchSize: 1, QueueSize: 100, Transport: http.DefaultTransport, HTTPTimeout: 10 * time.Second,
		LogOnceIf: func(_ context.Context, err error, _ string, _ ...any) { t.Log(err) },
	}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	defer logger.UpdateAuditWebhooks(t.Context(), nil)

	f.put(t, 0, "kept", expireAllAge)
	f.scan(t, 0, "kept", lifecycle.DeleteAllVersionsAction)
	f.put(t, 0, "kept", 0)
	f.run()

	f.put(t, 0, "failed", expireAllAge)
	f.scan(t, 0, "failed", lifecycle.DeleteAllVersionsAction)
	restore := f.hookDisks(0, func(int, string, string, func() error) error { return errFaultyDisk })
	f.run()
	restore()

	// The entries are sent in order, so this one is the first.
	f.put(t, 0, "deleted", expireAllAge)
	f.scan(t, 0, "deleted", lifecycle.DeleteAllVersionsAction)
	f.run()
	select {
	case e := <-received:
		if len(e.API.Objects) != 1 || e.API.Objects[0].ObjectName != "deleted" {
			t.Errorf("unexpected audit log entry %+v", e)
		}
	case <-time.After(30 * time.Second):
		t.Error("no audit log entry received")
	}
	f.requireNotified(t, event.ObjectRemovedDeleteAllVersions)
}
