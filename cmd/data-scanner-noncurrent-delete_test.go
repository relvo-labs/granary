// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/madmin-go/v3/logger/audit"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
	loggerhttp "github.com/relvo-labs/granary/internal/logger/target/http"
	"github.com/relvo-labs/granary/internal/logger/target/testlogger"
	"github.com/relvo-labs/granary/internal/pubsub"
)

// How the error is reported for a version that is protected, or that could not be
// deleted from enough drives.
const (
	noncurrentWORMError   = "Object is WORM protected"
	noncurrentQuorumError = "Storage resources are insufficient for the write operation"
	noncurrentConfigError = "bucket metadata not initialized yet"
)

const noncurrentLogEnv = "_GRANARY_TEST_NONCURRENT_LOG"

// noncurrentLogEnabled returns whether this process checks the server log, see
// TestScannerNoncurrentServerLog.
var noncurrentLogEnabled = sync.OnceValue(func() bool {
	if os.Getenv(noncurrentLogEnv) == "" {
		return false
	}
	logger.DisableLog = false
	return true
})

// The log is disabled in tests, and can't be enabled safely while goroutines of
// earlier tests may use it. So the tests that check it run in another process.
func TestScannerNoncurrentServerLog(t *testing.T) {
	if noncurrentLogEnabled() {
		t.Skip("already running in the other process")
	}
	tests := []string{
		"TestScannerNoncurrentProtectionMissingOnAnyDisk", "TestScannerNoncurrentProtectedInOtherPool", "TestScannerNoncurrentReports",
		"TestScannerNoncurrentWriteQuorum", "TestScannerNoncurrentPoolWriteQuorum", "TestScannerNoncurrentInvalidProtection", "TestScannerNoncurrentUnknownBucketLock", "TestDeleteObjectVersionsSplit",
		"TestScannerNoncurrentCurrentAfterScan", "TestExpiryPurgePendingAfterRequest",
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^("+strings.Join(tests, "|")+")$", "-test.v", "-test.timeout=5m")
	cmd.Env = append(os.Environ(), noncurrentLogEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, name := range tests {
		if !strings.Contains(string(out), "--- PASS: "+name+" ") {
			t.Errorf("%s did not run", name)
		}
	}
}

// noncurrentReports collects what is reported about the expiry of versions, by
// version ID.
type noncurrentReports struct {
	events map[string]int    // s3:ObjectRemoved:Delete events
	audits map[string]string // rule ID of audit entries for ILMExpiry
	traces map[string]string // error of ILM traces
	logs   []string          // server log
}

// logRecorder is a testing.TB for the test logger.
type logRecorder struct {
	testing.TB
	mu    sync.Mutex
	lines []string
}

func (r *logRecorder) Logf(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lines = append(r.lines, fmt.Sprintf(format, args...))
}

// expireAndReport runs expire and returns everything it reported.
func (f *noncurrentLockFixture) expireAndReport(t *testing.T) noncurrentReports {
	t.Helper()
	return f.report(t, f.expire)
}

func (f *noncurrentLockFixture) report(t *testing.T, fn func()) noncurrentReports {
	t.Helper()
	const sentinel = "sentinel"
	entries := make(chan audit.Entry, 5000)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var entry audit.Entry
		if err := json.NewDecoder(r.Body).Decode(&entry); err != nil {
			t.Error(err)
		}
		entries <- entry
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	endpoint, err := xnet.ParseHTTPURL(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	if errs := logger.UpdateAuditWebhooks(t.Context(), map[string]loggerhttp.Config{"noncurrent": {
		Enabled: true, Name: "noncurrent-" + f.bucket, Endpoint: endpoint, BatchSize: 1, QueueSize: 5000, Transport: http.DefaultTransport, HTTPTimeout: 10 * time.Second,
		LogOnceIf: func(_ context.Context, err error, _ string, _ ...any) { t.Log(err) },
	}}); len(errs) != 0 {
		t.Fatal(errs)
	}
	defer logger.UpdateAuditWebhooks(t.Context(), nil)

	done := make(chan struct{})
	defer close(done)
	events := make(chan event.Event, 5000)
	if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectRemovedAll), events, done, func(ev event.Event) bool {
		return ev.S3.Bucket.Name == f.bucket
	}); err != nil {
		t.Fatal(err)
	}
	traces := make(chan madmin.TraceInfo, 5000)
	if err := globalTrace.Subscribe(madmin.TraceILM, traces, done, func(ti madmin.TraceInfo) bool {
		return strings.HasPrefix(ti.Path, f.bucket+SlashSeparator)
	}); err != nil {
		t.Fatal(err)
	}
	logs := &logRecorder{TB: t}
	restoreLog := testlogger.T.SetLogTB(logs)
	fn()
	restoreLog()

	got := noncurrentReports{events: map[string]int{}, audits: map[string]string{}, traces: map[string]string{}}
	for range len(events) {
		ev := <-events
		if ev.EventName != event.ObjectRemovedDelete || ev.S3.Object.Key != noncurrentLockObject {
			t.Errorf("unexpected event %v for %q", ev.EventName, ev.S3.Object.Key)
		}
		got.events[ev.S3.Object.VersionID]++
	}
	for range len(traces) {
		ti := <-traces
		if ti.Path != pathJoin(f.bucket, noncurrentLockObject) {
			t.Errorf("unexpected trace path %q", ti.Path)
		}
		got.traces[ti.Custom["version-id"]] = ti.Error
	}
	// Entries are sent in order, by a single worker.
	auditLogInternal(t.Context(), AuditLogOptions{Event: sentinel})
	timeout := time.After(30 * time.Second)
	for {
		select {
		case entry := <-entries:
			if entry.Event == sentinel {
				got.logs = logs.lines
				return got
			}
			if entry.API.Name != "ILMExpiry" || entry.API.Bucket != f.bucket {
				continue
			}
			ruleID, _ := entry.Tags["ilm-rule-id"].(string)
			got.audits[entry.API.Objects[0].VersionID] = ruleID
		case <-timeout:
			t.Fatal("audit entries are missing")
		}
	}
}

// assertRemoved verifies that exactly the given versions were reported as
// deleted, once each.
func (r noncurrentReports) assertRemoved(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	for versionID, n := range r.events {
		if n != 1 {
			t.Errorf("%d events for version %s", n, versionID)
		}
	}
	if got := slices.Sorted(maps.Keys(r.events)); !slices.Equal(got, want) {
		t.Errorf("events for versions %v, want %v", got, want)
	}
	if got := slices.Sorted(maps.Keys(r.audits)); !slices.Equal(got, want) {
		t.Errorf("audit entries for versions %v, want %v", got, want)
	}
	for _, versionID := range want {
		if err, ok := r.traces[versionID]; !ok || err != "" {
			t.Errorf("trace for deleted version %s: %v, error %q", versionID, ok, err)
		}
	}
}

// assertKept verifies the trace of a version that was not deleted.
func (r noncurrentReports) assertKept(t *testing.T, versionID, wantErr string) {
	t.Helper()
	if got := r.traces[versionID]; !strings.Contains(got, wantErr) {
		t.Errorf("trace for kept version %s has error %q, want %q", versionID, got, wantErr)
	}
}

// assertLogged verifies the number of errors in the server log, if enabled.
func (r noncurrentReports) assertLogged(t *testing.T, want int, text string) {
	t.Helper()
	if !noncurrentLogEnabled() {
		return
	}
	var got int
	for _, line := range r.logs {
		if strings.Contains(line, text) {
			got++
		}
	}
	if got != want || want == 0 && len(r.logs) != 0 {
		t.Errorf("%d errors with %q in the log, want %d:\n%s", got, text, want, strings.Join(r.logs, "\n"))
	}
}

// offline takes the first n disks out of the erasure set until restored.
func (f *noncurrentLockFixture) offline(n int) (restore func()) {
	f.sets.erasureDisksMu.Lock()
	defer f.sets.erasureDisksMu.Unlock()
	disks := f.sets.erasureDisks[0]
	prev := slices.Clone(disks)
	for i := range n {
		disks[i] = nil
	}
	return func() {
		f.sets.erasureDisksMu.Lock()
		defer f.sets.erasureDisksMu.Unlock()
		copy(disks, prev)
	}
}

// Whichever disk missed the protection, the other copies must keep the version,
// including the first disk, whose copy is the one that reads pick (#246).
func TestScannerNoncurrentProtectionMissingOnAnyDisk(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for stale := range 4 {
		t.Run(fmt.Sprintf("disk %d", stale), func(t *testing.T) {
			f := b.newFixture(t, true)
			protected, _ := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())
			f.protectWithout(t, stale, protected, "COMPLIANCE")
			want := []bool{true, true, true, true}
			want[stale] = false
			f.requireProtectedOn(t, protected, want...)

			f.scan(t, stale, protected)
			got := f.expireAndReport(t)
			f.assertVersions(t, protected, current)
			got.assertRemoved(t)
			got.assertKept(t, protected, noncurrentWORMError)
			got.assertLogged(t, 0, "")
		})
	}
}

// newNoncurrentPoolFixtures returns the same bucket as seen by the disks of each
// of two pools. S3 requests and expiry use both pools.
func newNoncurrentPoolFixtures(t *testing.T, lockEnabled bool) (pools [2]*noncurrentLockFixture) {
	t.Helper()
	noncurrentLogEnabled()
	resetTestGlobals()
	obj, dirs, err := prepareErasurePools()
	if err != nil {
		t.Fatal(err)
	}
	b := newNoncurrentLockBackendWithLayer(t, obj, dirs)
	f := b.newFixture(t, lockEnabled)
	for i, sets := range obj.(*erasureServerPools).serverPools {
		backend := *b
		backend.sets = sets
		pools[i] = &noncurrentLockFixture{noncurrentLockBackend: &backend, bucket: f.bucket, age: f.age}
	}
	return pools
}

// putInPool writes a version to the pool of the fixture only.
func (f *noncurrentLockFixture) putInPool(t *testing.T, versionID string, opts ObjectOptions) {
	t.Helper()
	opts.VersionID = versionID
	if _, err := f.sets.PutObject(t.Context(), f.bucket, noncurrentLockObject, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), opts); err != nil {
		t.Fatal(err)
	}
}

// A version with copies in several pools, which can happen while data is moved
// between them, must be kept in all of them if one copy is protected.
func TestScannerNoncurrentProtectedInOtherPool(t *testing.T) {
	for protectedPool := range 2 {
		t.Run(fmt.Sprintf("pool %d", protectedPool), func(t *testing.T) {
			pools := newNoncurrentPoolFixtures(t, true)
			versionID, unprotected, latest := mustGetUUID(), mustGetUUID(), mustGetUUID()
			ages := []ObjectOptions{pools[0].nextOpts(), pools[0].nextOpts(), pools[0].nextOpts()}
			for i, f := range pools {
				for n, id := range []string{versionID, unprotected, latest} {
					opts := ages[n]
					if i == protectedPool && id == versionID {
						opts.UserDefined = map[string]string{strings.ToLower(xhttp.AmzObjectLockLegalHold): "ON"}
					}
					f.putInPool(t, id, opts)
				}
			}

			scanned := pools[1-protectedPool]
			pools[protectedPool].scan(t, 0, unprotected)
			scanned.scan(t, 0, versionID, unprotected)
			got := scanned.expireAndReport(t)
			for _, pool := range pools {
				pool.assertVersions(t, versionID, latest)
			}
			got.assertRemoved(t, unprotected)
			got.assertKept(t, versionID, noncurrentWORMError)
			got.assertLogged(t, 0, "")
		})
	}
}

// purgePending marks a version as waiting for its deletion to be replicated.
func (f *noncurrentLockFixture) purgePending(t *testing.T, versionID string) {
	t.Helper()
	pending := "arn:minio:replication::target:bucket=" + string(replication.VersionPurgePending) + ";"
	if _, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
		VersionID: versionID,
		Versioned: true,
		DeleteReplication: ReplicationState{
			VersionPurgeStatusInternal: pending,
			PurgeTargets:               versionPurgeStatusesMap(pending),
		},
	}); err != nil {
		t.Fatal(err)
	}
	for _, oi := range f.versionsOn(t, 0) {
		if oi.VersionID == versionID && oi.VersionPurgeStatus == replication.VersionPurgePending {
			return
		}
	}
	t.Fatalf("setup: no pending purge of version %s", versionID)
}

// The scanner takes an object version waiting for its deletion to be replicated
// for a delete marker, which can't be protected. Such versions must be kept while
// they are protected, unlike others in the same state.
func TestScannerNoncurrentPurgePending(t *testing.T) {
	f := newNoncurrentLockBackend(t).newFixture(t, true)
	protected, _ := f.put(t, f.nextOpts())
	plain, _ := f.put(t, f.nextOpts())
	marker := f.putMarker(t)
	current, _ := f.put(t, f.nextOpts())
	f.protect(t, protected, "legal hold")
	for _, versionID := range []string{protected, plain, marker} {
		f.purgePending(t, versionID)
	}

	f.scan(t, 0, protected, plain, marker)
	got := f.expireAndReport(t)
	f.assertVersions(t, protected, current)
	got.assertRemoved(t, plain, marker)
	got.assertKept(t, protected, noncurrentWORMError)
}

// Only versions that were deleted, or did not exist anymore, are reported as
// deleted. Keeping a protected version is not an error.
func TestScannerNoncurrentReports(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			vanished, _ := f.put(t, f.nextOpts())
			protected, _ := f.put(t, f.nextOpts())
			plain, _ := f.put(t, f.nextOpts())
			marker := f.putMarker(t)
			current, _ := f.put(t, f.nextOpts())
			f.scan(t, 0, vanished, protected, plain, marker)

			if _, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{VersionID: vanished, Versioned: true}); err != nil {
				t.Fatal(err)
			}
			removed, left := []string{vanished, plain, marker}, []string{current}
			if lockEnabled {
				f.protect(t, protected, "GOVERNANCE")
				left = append(left, protected)
			} else {
				removed = append(removed, protected)
			}

			got := f.expireAndReport(t)
			f.assertVersions(t, left...)
			got.assertRemoved(t, removed...)
			for _, versionID := range removed {
				if got.audits[versionID] != "noncurrent" {
					t.Errorf("audit entry of version %s has rule %q", versionID, got.audits[versionID])
				}
			}
			got.assertLogged(t, 0, "")
			if lockEnabled {
				got.assertKept(t, protected, noncurrentWORMError)
			}
		})
	}
}

// A deletion that fails must not be reported as done, and is repeated by the
// next scan.
func TestScannerNoncurrentWriteQuorum(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			first, _ := f.put(t, f.nextOpts())
			second, _ := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())
			f.scan(t, 0, first, second)

			restore := f.offline(2)
			got := f.expireAndReport(t)
			restore()
			got.assertRemoved(t)
			got.assertKept(t, first, noncurrentQuorumError)
			got.assertKept(t, second, noncurrentQuorumError)
			got.assertLogged(t, 1, noncurrentQuorumError)

			f.scan(t, 0, first, second)
			got = f.expireAndReport(t)
			f.assertVersions(t, current)
			got.assertRemoved(t, first, second)
			got.assertLogged(t, 0, "")
		})
	}
}

// noncurrentNoDeleteDisk can be read, but fails to delete versions.
type noncurrentNoDeleteDisk struct{ StorageAPI }

func (d noncurrentNoDeleteDisk) DeleteVersions(_ context.Context, _ string, versions []FileInfoVersions, _ DeleteOptions) []error {
	errs := make([]error, len(versions))
	for i := range errs {
		errs[i] = errDiskNotFound
	}
	return errs
}

// A version that is deleted from one pool, but not from another one, still
// exists. It must only be reported as deleted once it is gone from both.
func TestScannerNoncurrentPoolWriteQuorum(t *testing.T) {
	for _, lockEnabled := range []bool{true, false} {
		for failing := range 2 {
			t.Run(fmt.Sprintf("lock=%v/pool %d", lockEnabled, failing), func(t *testing.T) {
				pools := newNoncurrentPoolFixtures(t, lockEnabled)
				f, other := pools[failing], pools[1-failing]
				version, byClient, current := mustGetUUID(), mustGetUUID(), mustGetUUID()
				for _, id := range []string{version, byClient, current} {
					opts := f.nextOpts()
					for _, pool := range pools {
						pool.putInPool(t, id, opts)
					}
				}

				// The other half is one disk less than the write quorum.
				restore := f.offline(0)
				f.sets.erasureDisksMu.Lock()
				disks := f.sets.erasureDisks[0]
				for i := range len(disks) / 2 {
					disks[i] = noncurrentNoDeleteDisk{disks[i]}
				}
				f.sets.erasureDisksMu.Unlock()
				got := f.report(t, func() {
					deleteObjectVersions(t.Context(), f.obj, f.bucket,
						[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: version}}},
						[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}}, true)
				})
				// Clients get the same result as before.
				_, errs := f.obj.DeleteObjects(t.Context(), f.bucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: byClient}}}, ObjectOptions{Versioned: true})
				restore()

				if errs[0] != nil {
					t.Errorf("DeleteObjects without the option of the lifecycle expiration: %v", errs[0])
				}
				other.assertVersions(t, current)
				if left := f.versionsOn(t, 0); len(left) != 3 {
					t.Fatalf("setup: %d versions left in the failing pool, want 3", len(left))
				}
				got.assertRemoved(t)
				got.assertKept(t, version, noncurrentQuorumError)
				got.assertLogged(t, 1, noncurrentQuorumError)

				// The next scan of the pool finds the version again.
				f.scan(t, 0, version, byClient)
				got = f.expireAndReport(t)
				for _, pool := range pools {
					pool.assertVersions(t, current)
				}
				got.assertRemoved(t, version, byClient)
				got.assertLogged(t, 0, "")
			})
		}
	}
}

// A pool without the version doesn't prevent its deletion, unless too many of
// its drives are offline to tell. Then the deletion isn't reported as successful.
func TestScannerNoncurrentMissingInOnePool(t *testing.T) {
	for _, lockEnabled := range []bool{true, false} {
		for has := range 2 {
			t.Run(fmt.Sprintf("lock=%v/pool %d", lockEnabled, has), func(t *testing.T) {
				pools := newNoncurrentPoolFixtures(t, lockEnabled)
				f, other := pools[has], pools[1-has]
				missing, unknown, current := mustGetUUID(), mustGetUUID(), mustGetUUID()
				for _, id := range []string{missing, unknown, current} {
					f.putInPool(t, id, f.nextOpts())
				}
				expire := func(versionID string) noncurrentReports {
					return f.report(t, func() {
						deleteObjectVersions(t.Context(), f.obj, f.bucket,
							[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: versionID}}},
							[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}}, true)
					})
				}

				got := expire(missing)
				f.assertVersions(t, unknown, current)
				got.assertRemoved(t, missing)
				got.assertLogged(t, 0, "")

				restore := other.offline(other.sets.setDriveCount - 1)
				got = expire(unknown)
				restore()
				got.assertRemoved(t)
				if got.traces[unknown] == "" {
					t.Error("no trace with an error for the version")
				}
				got.assertLogged(t, 1, unknown)
				if lockEnabled {
					// The other pool could have a protected copy.
					f.assertVersions(t, unknown, current)
				} else {
					f.assertVersions(t, current)
				}
			})
		}
	}
}

// A version is kept if its lock metadata is not valid, which can't be told apart
// from damaged protection.
func TestScannerNoncurrentInvalidProtection(t *testing.T) {
	f := newNoncurrentLockBackend(t).newFixture(t, true)
	opts := f.nextOpts()
	opts.UserDefined = map[string]string{strings.ToLower(xhttp.AmzObjectLockMode): "COMPLIANCE"}
	invalid, _ := f.put(t, opts)
	plain, _ := f.put(t, f.nextOpts())
	current, _ := f.put(t, f.nextOpts())

	f.scan(t, 0, invalid, plain)
	got := f.expireAndReport(t)
	f.assertVersions(t, invalid, current)
	got.assertRemoved(t, plain)
	got.assertLogged(t, 1, invalid)
	got.assertKept(t, invalid, "invalid retention or legal hold metadata")
}

// Without the object lock nothing is deleted, and the versions are still named.
func TestDeleteObjectVersionsWithoutLock(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			version, _ := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())
			ctx, cancel := context.WithCancel(t.Context())
			cancel()
			got := f.report(t, func() {
				deleteObjectVersions(ctx, f.obj, f.bucket,
					[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: version}}},
					[]lifecycle.Event{{Action: lifecycle.DeleteVersionAction}}, true)
			})
			f.assertVersions(t, version, current)
			got.assertRemoved(t)
			if got.traces[version] == "" {
				t.Error("no trace with an error for the version")
			}
		})
	}
}

// noncurrentNoMetaLayer fails to read bucket metadata while broken is set.
type noncurrentNoMetaLayer struct {
	ObjectLayer
	broken atomic.Bool
}

func (l *noncurrentNoMetaLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	if l.broken.Load() && bucket == minioMetaBucket && strings.HasPrefix(object, bucketMetaPrefix) {
		return nil, InsufficientReadQuorum{Bucket: bucket, Object: object}
	}
	return l.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, opts)
}

// Without knowing whether the bucket has Object Lock enabled nothing may be
// deleted. The next scan tries again.
func TestScannerNoncurrentUnknownBucketLock(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			first, _ := f.put(t, f.nextOpts())
			second, _ := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())
			f.scan(t, 0, first, second)

			layer := &noncurrentNoMetaLayer{ObjectLayer: f.obj}
			setObjectLayer(layer)
			defer setObjectLayer(f.obj)
			layer.broken.Store(true)
			globalBucketMetadataSys.Reset()
			got := f.expireAndReport(t)
			f.assertVersions(t, first, second, current)
			got.assertRemoved(t)
			got.assertLogged(t, 1, f.bucket)
			got.assertKept(t, first, noncurrentConfigError)
			got.assertKept(t, second, noncurrentConfigError)

			// All versions are traced, not only those of the first batch.
			toDel := make([]ObjectToDelete, maxDeleteList+1)
			for i := range toDel {
				toDel[i] = ObjectToDelete{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: mustGetUUID()}}
			}
			got = f.report(t, func() {
				deleteObjectVersions(t.Context(), f.obj, f.bucket, toDel, make([]lifecycle.Event, len(toDel)), true)
			})
			got.assertRemoved(t)
			if len(got.traces) != len(toDel) {
				t.Errorf("%d versions with a trace, want %d", len(got.traces), len(toDel))
			}

			layer.broken.Store(false)
			f.scan(t, 0, first, second)
			got = f.expireAndReport(t)
			f.assertVersions(t, current)
			got.assertRemoved(t, first, second)
		})
	}
}

// More versions than fit in one DeleteObjects call are split. Protection must be
// checked in every part, and versions are audited with their own rule.
func TestDeleteObjectVersionsSplit(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			var stored []string
			for range 4 {
				versionID, _ := f.put(t, f.nextOpts())
				stored = append(stored, versionID)
			}
			current, _ := f.put(t, f.nextOpts())
			left := []string{current}
			if lockEnabled {
				f.protect(t, stored[1], "legal hold")
				f.protect(t, stored[3], "COMPLIANCE")
				left = append(left, stored[1], stored[3])
			}

			// Most versions don't exist, which counts as deleted.
			ids := make([]string, 2*maxDeleteList+3)
			for i := range ids {
				ids[i] = mustGetUUID()
			}
			ids[0], ids[maxDeleteList-1], ids[maxDeleteList], ids[2*maxDeleteList+2] = stored[0], stored[1], stored[2], stored[3]
			toDel := make([]ObjectToDelete, len(ids))
			events := make([]lifecycle.Event, len(ids))
			rules := make(map[string]string, len(ids))
			for i, id := range ids {
				toDel[i] = ObjectToDelete{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: id}}
				events[i] = lifecycle.Event{Action: lifecycle.DeleteVersionAction, RuleID: fmt.Sprintf("rule-%d", i)}
				if !slices.Contains(left, id) {
					rules[id] = events[i].RuleID
				}
			}

			got := f.report(t, func() { deleteObjectVersions(t.Context(), f.obj, f.bucket, toDel, events, true) })
			f.assertVersions(t, left...)
			got.assertRemoved(t, slices.Collect(maps.Keys(rules))...)
			if !maps.Equal(got.audits, rules) {
				var wrong int
				for id, rule := range got.audits {
					if rules[id] != rule {
						wrong++
					}
				}
				t.Errorf("%d of %d audit entries have the wrong rule", wrong, len(got.audits))
			}
			got.assertLogged(t, 0, "")
		})
	}
}

// The time is only needed for versions with a retention, and must not be
// requested, or waited for, more than once for all versions of an object. The
// server address is only read when a process starts, so the test runs itself
// again with one.
func TestDeleteObjectVersionsNTP(t *testing.T) {
	const childEnv = "_GRANARY_TEST_NONCURRENT_NTP"
	addr := os.Getenv(childEnv)
	if addr == "" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = conn.LocalAddr().String()
		conn.Close()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestDeleteObjectVersionsNTP$", "-test.v", "-test.timeout=2m")
		cmd.Env = append(os.Environ(), childEnv+"="+addr, "MINIO_NTP_SERVER="+addr)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestDeleteObjectVersionsNTP/available") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}

	b := newNoncurrentLockBackend(t)
	// Two versions of each kind, in different batches.
	setup := func(t *testing.T, kinds ...map[string]string) (f *noncurrentLockFixture, ids [][]string, current string, expire func()) {
		f = b.newFixture(t, true)
		var toDel []ObjectToDelete
		add := func(id string) {
			toDel = append(toDel, ObjectToDelete{ObjectV: ObjectV{ObjectName: noncurrentLockObject, VersionID: id}})
		}
		ids = make([][]string, len(kinds))
		for n := range 2 {
			for i, meta := range kinds {
				opts := f.nextOpts()
				opts.UserDefined = maps.Clone(meta)
				id, _ := f.put(t, opts)
				ids[i] = append(ids[i], id)
				add(id)
			}
			for n == 0 && len(toDel) < maxDeleteList {
				add(mustGetUUID())
			}
		}
		current, _ = f.put(t, f.nextOpts())
		return f, ids, current, func() {
			deleteObjectVersions(t.Context(), f.obj, f.bucket, toDel, make([]lifecycle.Event, len(toDel)), true)
		}
	}
	retention := func(d time.Duration) map[string]string {
		return map[string]string{
			strings.ToLower(xhttp.AmzObjectLockMode):            "COMPLIANCE",
			strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): amztime.ISO8601Format(UTCNow().Add(d)),
		}
	}
	lapsed, active := retention(-time.Hour), retention(time.Hour)
	held := map[string]string{strings.ToLower(xhttp.AmzObjectLockLegalHold): "ON"}

	t.Run("unavailable", func(t *testing.T) {
		// Receives requests without ever answering, like a server that is down.
		conn, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		requests := func() (n int) {
			buf := make([]byte, 512)
			for {
				conn.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
				if _, _, err := conn.ReadFrom(buf); err != nil {
					return n
				}
				n++
			}
		}

		f, ids, current, expire := setup(t, nil, held)
		got := f.report(t, expire)
		f.assertVersions(t, append(ids[1], current)...)
		for _, id := range ids[1] {
			got.assertKept(t, id, noncurrentWORMError)
		}
		if n := requests(); n != 0 {
			t.Errorf("%d requests without a version with a retention, want 0", n)
		}

		f, ids, current, expire = setup(t, nil, lapsed, active)
		got = f.report(t, expire)
		f.assertVersions(t, slices.Concat(ids[1], ids[2], []string{current})...)
		for _, id := range slices.Concat(ids[1], ids[2]) {
			got.assertKept(t, id, "unable to check the retention without the time")
		}
		if n := requests(); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
	t.Run("available", func(t *testing.T) {
		requests := serveBatchExpireNTP(t, addr)
		f, ids, current, expire := setup(t, nil, lapsed, active)
		got := f.report(t, expire)
		f.assertVersions(t, append(ids[2], current)...)
		for _, id := range ids[2] {
			got.assertKept(t, id, noncurrentWORMError)
		}
		if n := requests.Load(); n != 1 {
			t.Errorf("%d requests, want 1", n)
		}
	})
}
