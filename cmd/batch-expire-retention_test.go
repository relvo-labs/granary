// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/tinylib/msgp/msgp"
)

const batchExpireTestBucket = "batch-expire-bucket"

var errBatchExpireInjected = errors.New("injected failure")

// batchExpireProtections are the lock settings that must keep a version.
var batchExpireProtections = []struct {
	name string
	meta map[string]string
}{
	{"compliance", batchExpireRetention(objectlock.RetCompliance, 24*time.Hour)},
	{"governance", batchExpireRetention(objectlock.RetGovernance, 24*time.Hour)},
	{"legal hold", map[string]string{strings.ToLower(objectlock.AmzObjectLockLegalHold): string(objectlock.LegalHoldOn)}},
}

// batchExpireRetention returns retention metadata ending the given time from now.
func batchExpireRetention(mode objectlock.RetMode, in time.Duration) map[string]string {
	return map[string]string{
		strings.ToLower(objectlock.AmzObjectLockMode):            string(mode),
		strings.ToLower(objectlock.AmzObjectLockRetainUntilDate): UTCNow().Add(in).Format(time.RFC3339),
	}
}

// batchExpireFixture is a local backend with one bucket. Batch jobs run
// against api, everything else uses obj.
type batchExpireFixture struct {
	obj       ObjectLayer
	api       ObjectLayer
	dirs      []string
	versioned bool
}

func newBatchExpireFixture(t *testing.T, disks int, opts MakeBucketOptions) *batchExpireFixture {
	t.Helper()
	obj, dirs, err := prepareErasure(t.Context(), disks)
	if err != nil {
		t.Fatal(err)
	}
	prevLayer := newObjectLayerFn()
	t.Cleanup(func() {
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
		globalBatchJobsMetrics.metrics = nil
	})
	setObjectLayer(obj)
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	if err := obj.MakeBucket(t.Context(), batchExpireTestBucket, opts); err != nil {
		t.Fatal(err)
	}
	return &batchExpireFixture{obj: obj, api: obj, dirs: dirs, versioned: opts.VersioningEnabled || opts.LockEnabled}
}

// forEachBatchExpireBackend runs fn on a single drive and on an erasure set.
func forEachBatchExpireBackend(t *testing.T, opts MakeBucketOptions, fn func(t *testing.T, f *batchExpireFixture)) {
	for _, disks := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d drives", disks), func(t *testing.T) {
			fn(t, newBatchExpireFixture(t, disks, opts))
		})
	}
}

// put writes a version whose data is its own name and age.
func (f *batchExpireFixture) put(t *testing.T, object string, age time.Duration, meta map[string]string) ObjectInfo {
	t.Helper()
	data := batchExpireData(object, age)
	oi, err := f.obj.PutObject(t.Context(), batchExpireTestBucket, object,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
		ObjectOptions{Versioned: f.versioned, MTime: UTCNow().Add(-age), UserDefined: meta})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func batchExpireData(object string, age time.Duration) string {
	return object + "@" + age.String()
}

func (f *batchExpireFixture) putDeleteMarker(t *testing.T, object string) ObjectInfo {
	t.Helper()
	oi, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, object, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	if !oi.DeleteMarker {
		t.Fatalf("expected a delete marker for %s", object)
	}
	return oi
}

// protect sets lock metadata on an existing version.
func (f *batchExpireFixture) protect(t *testing.T, oi ObjectInfo, meta map[string]string, noLock bool) {
	t.Helper()
	if _, err := f.obj.PutObjectMetadata(t.Context(), batchExpireTestBucket, oi.Name, ObjectOptions{
		VersionID: oi.VersionID,
		Versioned: true,
		MTime:     oi.ModTime,
		NoLock:    noLock,
		EvalMetadataFn: func(o *ObjectInfo, _ error) (dsc ReplicateDecision, err error) {
			for k, v := range meta {
				o.UserDefined[k] = v
			}
			return dsc, nil
		},
	}); err != nil {
		t.Error(err)
	}
}

// versions returns the "name versionID" of every version left in the bucket.
func (f *batchExpireFixture) versions(t *testing.T) []string {
	t.Helper()
	results := make(chan itemOrErr[ObjectInfo])
	if err := f.obj.Walk(t.Context(), batchExpireTestBucket, "", results, WalkOptions{}); err != nil {
		t.Fatal(err)
	}
	var left []string
	for res := range results {
		if res.Err != nil {
			t.Fatal(res.Err)
		}
		left = append(left, batchExpireVersionKey(res.Item))
	}
	slices.Sort(left)
	return left
}

func batchExpireVersionKey(oi ObjectInfo) string {
	return oi.Name + " " + oi.VersionID
}

// assertLeft fails unless exactly the given versions remain and are readable.
func (f *batchExpireFixture) assertLeft(t *testing.T, want ...ObjectInfo) {
	t.Helper()
	keys := make([]string, 0, len(want))
	for _, oi := range want {
		keys = append(keys, batchExpireVersionKey(oi))
	}
	slices.Sort(keys)
	if got := f.versions(t); !slices.Equal(got, keys) {
		t.Errorf("expected versions left\n%s\ngot\n%s", strings.Join(keys, "\n"), strings.Join(got, "\n"))
		return
	}
	for _, oi := range want {
		if oi.DeleteMarker {
			continue
		}
		gr, err := f.obj.GetObjectNInfo(t.Context(), batchExpireTestBucket, oi.Name, nil, http.Header{}, ObjectOptions{VersionID: oi.VersionID, Versioned: f.versioned})
		if err != nil {
			t.Errorf("%s is not readable: %v", batchExpireVersionKey(oi), err)
			continue
		}
		data, err := io.ReadAll(gr)
		gr.Close()
		if err != nil || !strings.HasPrefix(string(data), oi.Name+"@") {
			t.Errorf("%s has unexpected data %q: %v", batchExpireVersionKey(oi), data, err)
		}
	}
}

// newBatchExpireJob expires matching objects and delete markers in the bucket.
func newBatchExpireJob(id string, retainVersions int) BatchJobRequest {
	return BatchJobRequest{
		ID:      "expire-" + id,
		Started: time.Now(),
		Expire: &BatchJobExpire{
			APIVersion: batchExpireAPIVersion,
			Bucket:     batchExpireTestBucket,
			Retry:      BatchJobRetry{Attempts: 3, Delay: time.Millisecond},
			Rules: []BatchJobExpireFilter{
				{Type: BatchJobExpireObject, Purge: BatchJobExpirePurge{RetainVersions: retainVersions}},
				{Type: BatchJobExpireDeleted, Purge: BatchJobExpirePurge{RetainVersions: retainVersions}},
			},
		},
	}
}

// run runs job to its end and returns its saved report.
func (f *batchExpireFixture) run(t *testing.T, job BatchJobRequest) batchExpireReport {
	t.Helper()
	started := UTCNow()
	if err := job.Expire.Start(t.Context(), f.api, job); err != nil {
		t.Fatal(err)
	}
	var report batchExpireReport
	waitForBatchExpire(t, "a final report", func() bool {
		ri := &batchJobInfo{}
		if err := ri.load(t.Context(), f.obj, job); err != nil {
			return false
		}
		if !ri.LastUpdate.After(started) || !ri.Complete && !ri.Failed {
			return false
		}
		report = newBatchExpireReport(t, ri)
		return true
	})
	return report
}

func waitForBatchExpire(t *testing.T, what string, fn func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !fn(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Errorf("timed out waiting for %s", what)
			return
		}
	}
}

// batchExpireReport is the part of the JSON job report the tests check.
type batchExpireReport struct {
	Complete            bool  `json:"complete"`
	Failed              bool  `json:"failed"`
	Objects             int64 `json:"objects"`
	DeleteMarkers       int64 `json:"deleteMarkers"`
	ObjectsFailed       int64 `json:"objectsFailed"`
	DeleteMarkersFailed int64 `json:"deleteMarkersFailed"`
	ObjectsProtected    int64 `json:"objectsProtected"`
}

func newBatchExpireReport(t *testing.T, ri *batchJobInfo) (report batchExpireReport) {
	t.Helper()
	buf, err := json.Marshal(ri)
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(buf, &report); err != nil {
		t.Fatal(err)
	}
	return report
}

func assertBatchExpireReport(t *testing.T, got, want batchExpireReport) {
	t.Helper()
	if got != want {
		t.Errorf("expected report %+v, got %+v", want, got)
	}
}

// TestBatchExpireKeepsProtectedVersions verifies that a job keeps versions
// under retention or legal hold, expires all others and reports both numbers.
func TestBatchExpireKeepsProtectedVersions(t *testing.T) {
	for _, protection := range batchExpireProtections {
		for _, retain := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s retain %d", protection.name, retain), func(t *testing.T) {
				forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
					expired := batchExpireRetention(objectlock.RetCompliance, -time.Hour)
					released := map[string]string{strings.ToLower(objectlock.AmzObjectLockLegalHold): string(objectlock.LegalHoldOff)}

					f.put(t, "a-mixed", 3*time.Hour, nil)
					mixedHeld := f.put(t, "a-mixed", 2*time.Hour, protection.meta)
					mixedLatest := f.put(t, "a-mixed", time.Hour, nil)

					f.put(t, "b/plain", 2*time.Hour, nil)
					plainLatest := f.put(t, "b/plain", time.Hour, nil)

					f.put(t, "c-lapsed", 3*time.Hour, expired)
					f.put(t, "c-lapsed", 2*time.Hour, released)
					lapsedLatest := f.put(t, "c-lapsed", time.Hour, expired)

					f.put(t, "d-latest", 2*time.Hour, nil)
					latestHeld := f.put(t, "d-latest", time.Hour, protection.meta)

					markerHeld := f.put(t, "e-marker", 2*time.Hour, protection.meta)
					f.put(t, "e-marker", time.Hour, nil)
					marker := f.putDeleteMarker(t, "e-marker")

					got := f.run(t, newBatchExpireJob("keep", retain))
					if retain == 0 {
						f.assertLeft(t, mixedHeld, latestHeld, markerHeld)
						assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 9, DeleteMarkers: 1, ObjectsProtected: 3})
						return
					}
					f.assertLeft(t, mixedHeld, mixedLatest, plainLatest, lapsedLatest, latestHeld, markerHeld, marker)
					assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 6, ObjectsProtected: 2})
				})
			})
		}
	}
}

// TestBatchExpireOnlyProtectedVersions verifies that a job which only skips
// versions completes and does not count them as deleted or failed.
func TestBatchExpireOnlyProtectedVersions(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		var held []ObjectInfo
		for i := range 25 {
			held = append(held, f.put(t, fmt.Sprintf("held-%02d", i), time.Hour, batchExpireProtections[i%3].meta))
		}

		var (
			mu     sync.Mutex
			notify []byte
		)
		srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			notify, _ = io.ReadAll(r.Body)
		}))
		defer srv.Close()
		job := newBatchExpireJob("only", 0)
		job.Expire.NotificationCfg.Endpoint = srv.URL

		want := batchExpireReport{Complete: true, ObjectsProtected: 25}
		assertBatchExpireReport(t, f.run(t, job), want)
		f.assertLeft(t, held...)

		mu.Lock()
		defer mu.Unlock()
		var notified batchExpireReport
		if err := json.Unmarshal(notify, &notified); err != nil {
			t.Fatal(err)
		}
		assertBatchExpireReport(t, notified, want)
	})
}

// TestBatchExpireLateProtection verifies that protection set after a version
// was listed, while the job waits for the object lock, is honored.
func TestBatchExpireLateProtection(t *testing.T) {
	for _, protection := range batchExpireProtections {
		for _, retain := range []int{0, 1} {
			t.Run(fmt.Sprintf("%s retain %d", protection.name, retain), func(t *testing.T) {
				forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
					f.put(t, "late", 3*time.Hour, nil)
					late := f.put(t, "late", 2*time.Hour, nil)
					latest := f.put(t, "late", time.Hour, nil)

					lk := f.obj.NewNSLock(batchExpireTestBucket, "late")
					lkctx, err := lk.GetLock(t.Context(), globalOperationTimeout)
					if err != nil {
						t.Fatal(err)
					}
					deleting := make(chan struct{})
					var once sync.Once
					f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error {
						once.Do(func() { close(deleting) })
						return nil
					}}
					go func() {
						defer lk.Unlock(lkctx)
						<-deleting
						time.Sleep(50 * time.Millisecond) // let the job queue for the lock
						f.protect(t, late, protection.meta, true)
					}()

					got := f.run(t, newBatchExpireJob("late", retain))
					if retain == 0 {
						f.assertLeft(t, late)
						assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 2, ObjectsProtected: 1})
						return
					}
					f.assertLeft(t, late, latest)
					assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1, ObjectsProtected: 1})
				})
			})
		}
	}
}

// batchExpireLayer calls before ahead of every deletion. A non-nil error
// fails the whole call.
type batchExpireLayer struct {
	ObjectLayer
	before func([]ObjectToDelete) error

	mu          sync.Mutex
	prefixCalls int
	bulkCalls   int
}

func (l *batchExpireLayer) DeleteObject(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == batchExpireTestBucket {
		l.mu.Lock()
		if opts.DeletePrefix {
			l.prefixCalls++
		}
		l.mu.Unlock()
		if err := l.before([]ObjectToDelete{{ObjectV: ObjectV{ObjectName: object, VersionID: opts.VersionID}}}); err != nil {
			return ObjectInfo{}, err
		}
	}
	return l.ObjectLayer.DeleteObject(ctx, bucket, object, opts)
}

func (l *batchExpireLayer) DeleteObjects(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions) ([]DeletedObject, []error) {
	l.mu.Lock()
	l.bulkCalls++
	l.mu.Unlock()
	if err := l.before(objects); err != nil {
		errs := make([]error, len(objects))
		for i := range errs {
			errs[i] = err
		}
		return make([]DeletedObject, len(objects)), errs
	}
	return l.ObjectLayer.DeleteObjects(ctx, bucket, objects, opts)
}

// putBatchExpireMix writes objects that need several delete batches. It
// returns the versions a job with retainVersions 0 must keep and the number
// of versions and delete markers it must delete. Six delete markers, protected
// and other versions belong to objects whose latest version is a delete marker.
func putBatchExpireMix(t *testing.T, f *batchExpireFixture) (held []ObjectInfo, objects, markers int64) {
	t.Helper()
	for i := range 45 { // more versions than a batch usually has
		age := time.Duration(100-i) * time.Hour
		if i%3 == 0 {
			held = append(held, f.put(t, "deep/object", age, batchExpireProtections[i%9/3].meta))
			continue
		}
		f.put(t, "deep/object", age, nil)
		objects++
	}
	for i := range 12 {
		// The names cover the ordering of "-", "/" and letters.
		name := fmt.Sprintf("deep%s%02d", []string{"-", "/", "x"}[i%3], i)
		if i%2 != 0 {
			f.put(t, name, 3*time.Hour, nil)
			objects++
		}
		held = append(held, f.put(t, name, 2*time.Hour, batchExpireProtections[i%3].meta))
		if i%2 == 0 {
			f.put(t, name, time.Hour, nil)
			objects++
		} else {
			f.putDeleteMarker(t, name)
			markers++
		}
	}
	return held, objects, markers
}

// TestBatchExpireManyVersions verifies the result for objects whose versions
// are deleted by several concurrent batches.
func TestBatchExpireManyVersions(t *testing.T) {
	t.Run("retain 0", func(t *testing.T) {
		forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
			held, objects, markers := putBatchExpireMix(t, f)
			got := f.run(t, newBatchExpireJob("many", 0))
			f.assertLeft(t, held...)
			assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: objects, DeleteMarkers: markers, ObjectsProtected: int64(len(held))})
		})
	})
	t.Run("retain 1", func(t *testing.T) {
		forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
			held, objects, _ := putBatchExpireMix(t, f)
			before := int64(len(f.versions(t)))
			got := f.run(t, newBatchExpireJob("many", 1))
			// None of the latest versions is protected: one of the deep
			// object, six other ones and six delete markers are retained.
			assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: objects - 7, ObjectsProtected: int64(len(held))})
			left := f.versions(t)
			if int64(len(left)) != before-got.Objects {
				t.Errorf("expected %d versions left, got %d", before-got.Objects, len(left))
			}
			for _, oi := range held {
				if !slices.Contains(left, batchExpireVersionKey(oi)) {
					t.Errorf("expected %s to be left", batchExpireVersionKey(oi))
				}
			}
		})
	})
}

// TestBatchExpireOverlappingPrefixes verifies that a version covered by
// several prefixes of a job is counted once.
func TestBatchExpireOverlappingPrefixes(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		held, objects, markers := putBatchExpireMix(t, f)
		other := f.put(t, "other", time.Hour, nil)
		first := f.put(t, "a-first", time.Hour, batchExpireProtections[0].meta)
		job := newBatchExpireJob("prefixes", 0)
		job.Expire.Prefix = BatchJobPrefix{"deep/", "deep", "a", "deep"}
		got := f.run(t, job)
		f.assertLeft(t, append(held, other, first)...)
		assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: objects, DeleteMarkers: markers, ObjectsProtected: int64(len(held)) + 1})
	})
}

// TestBatchExpireRetry verifies that retries neither count a version twice
// nor leave a protected version counted as failed.
func TestBatchExpireRetry(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		held, objects, markers := putBatchExpireMix(t, f)
		var mu sync.Mutex
		attempts := make(map[ObjectV]int)
		f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func(objs []ObjectToDelete) error {
			mu.Lock()
			defer mu.Unlock()
			var fail error
			for _, o := range objs {
				if attempts[o.ObjectV]++; attempts[o.ObjectV] < 3 {
					fail = errBatchExpireInjected
				}
			}
			return fail
		}}
		got := f.run(t, newBatchExpireJob("retry", 0))
		f.assertLeft(t, held...)
		assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: objects, DeleteMarkers: markers, ObjectsProtected: int64(len(held))})
	})
}

// TestBatchExpirePartialFailure verifies that versions which keep failing are
// reported as failed and not as protected.
func TestBatchExpirePartialFailure(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		held := f.put(t, "a-held", time.Hour, batchExpireProtections[0].meta)
		for i := range 12 { // a full batch, separate from the failing object
			f.put(t, fmt.Sprintf("b-%02d", i), time.Hour, nil)
		}
		failing := f.put(t, "c-failing", time.Hour, nil)
		f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func(objs []ObjectToDelete) error {
			if slices.ContainsFunc(objs, func(o ObjectToDelete) bool { return o.ObjectName == failing.Name }) {
				return errBatchExpireInjected
			}
			return nil
		}}
		got := f.run(t, newBatchExpireJob("partial", 0))
		if got.Complete || !got.Failed || got.ObjectsFailed == 0 {
			t.Errorf("expected a failed job, got %+v", got)
		}
		if got.ObjectsProtected != 1 || got.Objects+got.ObjectsFailed != 13 {
			t.Errorf("expected one protected and 13 other versions, got %+v", got)
		}
		left := f.versions(t)
		for _, oi := range []ObjectInfo{held, failing} {
			if !slices.Contains(left, batchExpireVersionKey(oi)) {
				t.Errorf("expected %s to be left", batchExpireVersionKey(oi))
			}
		}
	})
}

// TestBatchExpireRestart interrupts a job after every possible number of
// deletion calls and verifies that resuming it from the saved progress ends
// with the same report as an uninterrupted job.
func TestBatchExpireRestart(t *testing.T) {
	t.Run("all objects", func(t *testing.T) { testBatchExpireRestart(t, false) })
	t.Run("delete marker rule only", func(t *testing.T) { testBatchExpireRestart(t, true) })
}

func testBatchExpireRestart(t *testing.T, markersOnly bool) {
	t.Setenv("_MINIO_BATCH_EXPIRATION_WORKERS", "1") // interrupt at a known point
	finished := false
	for calls := 0; !finished; calls++ {
		t.Run(fmt.Sprintf("after %d calls", calls), func(t *testing.T) {
			f := newBatchExpireFixture(t, 1, MakeBucketOptions{LockEnabled: true})
			held, objects, markers := putBatchExpireMix(t, f)
			want := batchExpireReport{Complete: true, Objects: objects, DeleteMarkers: markers, ObjectsProtected: int64(len(held))}
			job := newBatchExpireJob("restart", 0)
			if markersOnly {
				// Expiring the delete marker leaves an object which
				// no longer matches the rule.
				job.Expire.Rules = job.Expire.Rules[1:]
				want.Objects, want.DeleteMarkers, want.ObjectsProtected = 6, 6, 6
			}
			left := int64(len(f.versions(t))) - want.Objects - want.DeleteMarkers

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var seen int
			var interrupted atomic.Bool
			stopped := make(chan struct{})
			layer := &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error {
				if seen++; seen <= calls {
					return nil
				}
				// Stop here once the progress so far is saved, as if
				// the server had gone away before this deletion.
				defer close(stopped)
				interrupted.Store(true)
				cancel()
				waitForBatchExpire(t, "saved progress", func() bool {
					return (&batchJobInfo{}).load(t.Context(), f.obj, job) == nil
				})
				return context.Canceled
			}}
			// No error is returned if everything was queued already.
			if err := job.Expire.Start(ctx, layer, job); err != nil && !interrupted.Load() {
				t.Fatal(err)
			}
			finished = !interrupted.Load()
			if interrupted.Load() {
				<-stopped
			} else {
				// The final report is saved in the background.
				waitForBatchExpire(t, "a final report", func() bool {
					ri := &batchJobInfo{}
					return ri.load(t.Context(), f.obj, job) == nil && ri.Complete
				})
			}

			// Also covers finished jobs, which run again after a restart.
			got := f.run(t, job)
			if markersOnly {
				if n := int64(len(f.versions(t))); n != left {
					t.Errorf("expected %d versions left, got %d", left, n)
				}
			} else {
				f.assertLeft(t, held...)
			}
			assertBatchExpireReport(t, got, want)
			if again := f.run(t, job); again != got {
				t.Errorf("expected another run to keep report %+v, got %+v", got, again)
			}
		})
		if t.Failed() {
			return
		}
	}
}

// batchExpireNoMetaLayer fails to read bucket metadata while broken is set.
type batchExpireNoMetaLayer struct {
	ObjectLayer
	mu     sync.Mutex
	broken bool
}

func (l *batchExpireNoMetaLayer) setBroken(broken bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.broken = broken
}

func (l *batchExpireNoMetaLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	l.mu.Lock()
	broken := l.broken
	l.mu.Unlock()
	if broken && bucket == minioMetaBucket && strings.HasPrefix(object, pathJoin(bucketMetaPrefix, batchExpireTestBucket)) {
		return nil, InsufficientReadQuorum{Bucket: bucket, Object: object}
	}
	return l.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, opts)
}

// TestBatchExpireUnknownBucketLock verifies that nothing is deleted while the
// Object Lock configuration of the bucket cannot be read.
func TestBatchExpireUnknownBucketLock(t *testing.T) {
	for _, retain := range []int{0, 1} {
		t.Run(fmt.Sprintf("retain %d", retain), func(t *testing.T) {
			forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
				layer := &batchExpireNoMetaLayer{ObjectLayer: f.obj, broken: true}
				setObjectLayer(layer)
				globalBucketMetadataSys.Reset()

				held := f.put(t, "object", 3*time.Hour, batchExpireProtections[0].meta)
				older := f.put(t, "object", 2*time.Hour, nil)
				latest := f.put(t, "object", time.Hour, nil)
				got := f.run(t, newBatchExpireJob("unknown", retain))
				f.assertLeft(t, held, older, latest)
				assertBatchExpireReport(t, got, batchExpireReport{Failed: true, ObjectsFailed: int64(3 - retain)})

				// The configuration becomes readable between attempts.
				job := newBatchExpireJob("recovers", retain)
				job.Expire.Retry = BatchJobRetry{Attempts: 50, Delay: 20 * time.Millisecond}
				go func() {
					time.Sleep(100 * time.Millisecond)
					layer.setBroken(false)
				}()
				got = f.run(t, job)
				if retain == 0 {
					f.assertLeft(t, held)
				} else {
					f.assertLeft(t, held, latest)
				}
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: int64(2 - retain), ObjectsProtected: 1})
			})
		})
	}
}

// TestBatchExpireUnreadableVersion verifies that a version whose lock settings
// cannot be read is kept and reported as an error.
func TestBatchExpireUnreadableVersion(t *testing.T) {
	f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
	held := f.put(t, "object", time.Hour, batchExpireProtections[0].meta)
	metaFile := func(dir string) string {
		return filepath.Join(dir, batchExpireTestBucket, "object", xlStorageFormatFile)
	}
	good, err := os.ReadFile(metaFile(f.dirs[0]))
	if err != nil {
		t.Fatal(err)
	}
	for _, dir := range f.dirs[1:] {
		if err := os.WriteFile(metaFile(dir), []byte("corrupted"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	job := newBatchExpireJob("unreadable", 0)
	vc, err := globalBucketVersioningSys.Get(batchExpireTestBucket)
	if err != nil {
		t.Fatal(err)
	}
	errs := job.Expire.Expire(t.Context(), f.obj, vc, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: held.Name, VersionID: held.VersionID}}})
	if len(errs) != 1 || errs[0] == nil || errors.As(errs[0], &ObjectLocked{}) {
		t.Errorf("expected one read error, got %v", errs)
	}
	if got, err := os.ReadFile(metaFile(f.dirs[0])); err != nil || !slices.Equal(got, good) {
		t.Errorf("expected the readable copy to be unchanged, got error %v", err)
	}
}

// TestBatchExpireWithoutObjectLock verifies that buckets without Object Lock
// keep their results, numbers and the all versions delete.
func TestBatchExpireWithoutObjectLock(t *testing.T) {
	for _, versioned := range []bool{false, true} {
		for _, retain := range []int{0, 1} {
			t.Run(fmt.Sprintf("versioned %v retain %d", versioned, retain), func(t *testing.T) {
				forEachBatchExpireBackend(t, MakeBucketOptions{VersioningEnabled: versioned}, func(t *testing.T, f *batchExpireFixture) {
					var latest []ObjectInfo
					perObject := int64(1)
					for i := range 15 {
						name := fmt.Sprintf("dir/object-%02d", i)
						if versioned {
							perObject = 3
							f.put(t, name, 3*time.Hour, nil)
							f.put(t, name, 2*time.Hour, nil)
						}
						latest = append(latest, f.put(t, name, time.Hour, nil))
					}
					want := batchExpireReport{Complete: true, Objects: 15 * (perObject - int64(retain))}
					wantPrefix := 15 * (1 - retain)
					if versioned {
						f.put(t, "marker", time.Hour, nil)
						marker := f.putDeleteMarker(t, "marker")
						want.Objects++
						if retain == 0 {
							want.DeleteMarkers, wantPrefix = 1, wantPrefix+1
						}
						latest = append(latest, marker)
					}
					layer := &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error { return nil }}
					f.api = layer
					got := f.run(t, newBatchExpireJob("unlocked", retain))
					if retain == 0 {
						latest = nil
					}
					f.assertLeft(t, latest...)
					assertBatchExpireReport(t, got, want)
					if layer.prefixCalls != wantPrefix {
						t.Errorf("expected %d all versions deletes, got %d", wantPrefix, layer.prefixCalls)
					}
				})
			})
		}
	}
}

// TestBatchExpireLockEnabledWhileRunning verifies that an object listed for an
// all versions delete is kept if its bucket has Object Lock enabled by then.
func TestBatchExpireLockEnabledWhileRunning(t *testing.T) {
	f := newBatchExpireFixture(t, 1, MakeBucketOptions{LockEnabled: true})
	held := f.put(t, "object", 2*time.Hour, batchExpireProtections[0].meta)
	latest := f.put(t, "object", time.Hour, nil)
	job := newBatchExpireJob("enabled", 0)
	if err := job.Expire.expireAllVersions(t.Context(), f.obj, "object"); !errors.Is(err, errBatchExpireLockedBucket) {
		t.Errorf("expected %v, got %v", errBatchExpireLockedBucket, err)
	}
	f.assertLeft(t, held, latest)
}

// TestDeleteObjectsWithoutRetentionCheck verifies that DeleteObjects does not
// check versions unless the caller asks for it.
func TestDeleteObjectsWithoutRetentionCheck(t *testing.T) {
	f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
	held := f.put(t, "object", time.Hour, batchExpireProtections[1].meta)
	objs := []ObjectToDelete{{ObjectV: ObjectV{ObjectName: held.Name, VersionID: held.VersionID}}}
	opts := ObjectOptions{PrefixEnabledFn: func(string) bool { return true }}
	opts.EvalRetentionBypassFn = evalBatchExpireRetention(t.Context())
	if _, errs := f.obj.DeleteObjects(t.Context(), batchExpireTestBucket, slices.Clone(objs), opts); !errors.As(errs[0], &ObjectLocked{}) {
		t.Fatalf("expected ObjectLocked, got %v", errs)
	}
	f.assertLeft(t, held)
	opts.EvalRetentionBypassFn = nil // governance retention can be bypassed
	if _, errs := f.obj.DeleteObjects(t.Context(), batchExpireTestBucket, slices.Clone(objs), opts); errs[0] != nil {
		t.Fatal(errs)
	}
	f.assertLeft(t)
}

// reloadBatchJobInfo returns the job state a restarted server reads.
func reloadBatchJobInfo(t *testing.T, ri *batchJobInfo) *batchJobInfo {
	t.Helper()
	buf, err := ri.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	restored := &batchJobInfo{}
	if _, err = restored.UnmarshalMsg(buf); err != nil {
		t.Fatal(err)
	}
	return restored
}

// TestBatchJobInfoProtectedOutOfOrder verifies that protected versions are
// counted once when concurrent batches finish out of order and the job is
// resumed, and that the state needed for this does not keep growing.
func TestBatchJobInfoProtectedOutOfOrder(t *testing.T) {
	batch := func(names ...string) (objs []expireObjInfo) {
		for _, name := range names {
			objs = append(objs, expireObjInfo{ObjectInfo: ObjectInfo{Name: name, VersionID: "v1", Size: 10}})
		}
		return objs
	}
	batches := [][]expireObjInfo{batch("a", "b"), batch("b/1", "c"), batch("d", "e"), batch("e-1", "f")}
	batches[1][0].Name = "b" // versions of one object can be in two batches
	batches[1][0].VersionID = "v2"
	track := func(ri *batchJobInfo, objs []expireObjInfo) {
		for _, o := range objs {
			ri.trackProtectedObject("bucket", o.ObjectInfo, 1)
		}
	}

	ri := &batchJobInfo{}
	for seq, objs := range batches[:3] {
		ri.startExpireBatch(seq, objs)
	}
	track(ri, batches[2])
	ri.finishExpireBatch(2)
	track(ri, batches[1])
	ri.finishExpireBatch(1)
	track(ri, batches[0][:1]) // interrupted before "b"
	if ri.ObjectsProtected != 5 || ri.ProtectedBefore != "a" || len(ri.ProtectedSeen) != 5 {
		t.Fatalf("unexpected state %d %q %v", ri.ObjectsProtected, ri.ProtectedBefore, ri.ProtectedSeen)
	}

	ri = reloadBatchJobInfo(t, ri)
	for seq, objs := range batches {
		ri.startExpireBatch(seq, objs)
		track(ri, objs)
		ri.finishExpireBatch(seq)
	}
	if ri.ObjectsProtected != 8 || ri.ProtectedBefore != "f" || len(ri.ProtectedSeen) != 1 {
		t.Fatalf("unexpected state %d %q %v", ri.ObjectsProtected, ri.ProtectedBefore, ri.ProtectedSeen)
	}

	// Another run starting over changes nothing.
	ri = reloadBatchJobInfo(t, ri)
	for seq, objs := range batches {
		ri.startExpireBatch(seq, objs)
		track(ri, objs)
		ri.finishExpireBatch(seq)
	}
	if ri.ObjectsProtected != 8 || ri.ProtectedBefore != "f" || len(ri.ProtectedSeen) != 1 {
		t.Fatalf("unexpected state %d %q %v", ri.ObjectsProtected, ri.ProtectedBefore, ri.ProtectedSeen)
	}
}

// TestBatchJobInfoProtectedAfterFailure verifies that a version found to be
// protected by a retry is no longer counted as failed.
func TestBatchJobInfoProtectedAfterFailure(t *testing.T) {
	ri := &batchJobInfo{}
	oi := ObjectInfo{Name: "object", VersionID: "v1", Size: 10}
	ri.trackCurrentBucketObject("bucket", oi, false, 1)
	ri.trackCurrentBucketObject("bucket", oi, false, 2)
	if ri.ObjectsFailed != 1 || ri.BytesFailed != 10 {
		t.Fatalf("unexpected failures %d, %d bytes", ri.ObjectsFailed, ri.BytesFailed)
	}
	ri.trackProtectedObject("bucket", oi, 3)
	if ri.ObjectsFailed != 0 || ri.BytesFailed != 0 || ri.Objects != 0 || ri.BytesTransferred != 0 || ri.ObjectsProtected != 1 {
		t.Fatalf("unexpected state %+v", newBatchExpireReport(t, ri))
	}
	if c := ri.clone(); c.ObjectsProtected != 1 {
		t.Errorf("expected the job metrics to have 1 protected version, got %d", c.ObjectsProtected)
	}
}

// batchJobInfoOld is a batchJobInfo written before ObjectsProtected was added.
const batchJobInfoOld = "de0011a17601a36a6964aa6578706972652d6f6c64a26a74a6657870697265a27374c70c05000000006b0e2ad800000000" +
	"a26c75c70c05000000006b0e2b1400000000a2726101a2617407a3636d70c2a3666c64c2a46c626b74a162a46c6f626aa16f" +
	"a26f6204a2646d02a36f626601a3646d6603a2627428a262660a"

// TestBatchJobInfoProgressCompatibility verifies that progress saved by older
// servers can be read and that new fields are additions which older servers,
// ignoring unknown keys, can skip.
func TestBatchJobInfoProgressCompatibility(t *testing.T) {
	old, err := hex.DecodeString(batchJobInfoOld)
	if err != nil {
		t.Fatal(err)
	}
	ri := &batchJobInfo{}
	if _, err = ri.UnmarshalMsg(old); err != nil {
		t.Fatal(err)
	}
	if ri.JobID != "expire-old" || ri.Object != "o" || ri.Objects != 4 || ri.ObjectsFailed != 1 || ri.ObjectsProtected != 0 {
		t.Fatalf("unexpected state %+v", newBatchExpireReport(t, ri))
	}

	oldFields, _, err := msgp.ReadMapStrIntfBytes(old, nil)
	if err != nil {
		t.Fatal(err)
	}
	ri.startExpireBatch(1, []expireObjInfo{{ObjectInfo: ObjectInfo{Name: "p"}}})
	ri.trackProtectedObject("b", ObjectInfo{Name: "p", VersionID: "v1"}, 1)
	ri.Object, ri.Attempts = "o", 7
	buf, err := ri.MarshalMsg(nil)
	if err != nil {
		t.Fatal(err)
	}
	newFields, _, err := msgp.ReadMapStrIntfBytes(buf, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, value := range oldFields {
		if fmt.Sprint(newFields[key]) != fmt.Sprint(value) {
			t.Errorf("field %s changed from %v to %v", key, value, newFields[key])
		}
		delete(newFields, key)
	}
	if want := map[string]any{"obp": int64(1), "pbf": "", "psn": map[string]any{"p": map[string]any{"v1": true}}}; fmt.Sprint(newFields) != fmt.Sprint(want) {
		t.Errorf("expected new fields %v, got %v", want, newFields)
	}

	// madmin has no field for the number of protected versions.
	ri.JobType = string(madmin.BatchJobExpire)
	if m := ri.metric(); m.Expired == nil || m.Expired.Objects != 4 || m.Expired.ObjectsFailed != 1 {
		t.Errorf("unexpected metric %+v", m.Expired)
	}
}
