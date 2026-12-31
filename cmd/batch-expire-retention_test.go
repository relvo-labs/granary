// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/storageclass"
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
	return newBatchExpireFixtureWithLayer(t, obj, dirs, opts)
}

func newBatchExpireFixtureWithLayer(t *testing.T, obj ObjectLayer, dirs []string, opts MakeBucketOptions) *batchExpireFixture {
	t.Helper()
	prevLayer := newObjectLayerFn()
	t.Cleanup(func() {
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
		globalBatchJobsMetrics.metrics = nil
	})
	setObjectLayer(obj)
	setBatchExpireStorageClass(t, obj.(*erasureServerPools).serverPools[0].setDriveCount, "")
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	if err := obj.MakeBucket(t.Context(), batchExpireTestBucket, opts); err != nil {
		t.Fatal(err)
	}
	return &batchExpireFixture{obj: obj, api: obj, dirs: dirs, versioned: opts.VersioningEnabled || opts.LockEnabled}
}

// setBatchExpireStorageClass uses the given standard storage class, or the
// default one if it is empty, until the test ends. Tests
// that load the configuration of a single drive leave a parity of 0 behind, with
// which nothing can be read or changed while a drive is missing.
func setBatchExpireStorageClass(t *testing.T, drives int, standard string) {
	t.Helper()
	cfg, err := storageclass.LookupConfig(config.KVS{config.KV{Key: storageclass.ClassStandard, Value: standard}}, drives)
	if err != nil {
		t.Fatal(err)
	}
	// Update cannot restore a configuration that was not loaded yet.
	set := func(cfg storageclass.Config) {
		storageclass.ConfigLock.Lock()
		defer storageclass.ConfigLock.Unlock()
		globalStorageClass = cfg
	}
	prev := globalStorageClass
	t.Cleanup(func() { set(prev) })
	set(cfg)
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

// protect sets lock metadata on an existing version, or ends the test.
func (f *batchExpireFixture) protect(t *testing.T, oi ObjectInfo, meta map[string]string) {
	t.Helper()
	if err := f.setLockMeta(t.Context(), oi, meta, false); err != nil {
		t.Fatalf("unable to change the protection: %v", err)
	}
}

func (f *batchExpireFixture) setLockMeta(ctx context.Context, oi ObjectInfo, meta map[string]string, noLock bool) error {
	_, err := f.obj.PutObjectMetadata(ctx, batchExpireTestBucket, oi.Name, ObjectOptions{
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
	})
	return err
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
					protected := make(chan error, 1)
					go func() {
						defer lk.Unlock(lkctx)
						<-deleting
						time.Sleep(50 * time.Millisecond) // let the job queue for the lock
						protected <- f.setLockMeta(t.Context(), late, protection.meta, true)
					}()

					got := f.run(t, newBatchExpireJob("late", retain))
					if err := <-protected; err != nil {
						t.Fatalf("unable to protect the version: %v", err)
					}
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
		job := newBatchExpireJob("retry", 0)
		got := f.run(t, job)
		f.assertLeft(t, held...)
		assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: objects, DeleteMarkers: markers, ObjectsProtected: int64(len(held))})
		ri := &batchJobInfo{}
		if err := ri.load(t.Context(), f.obj, job); err != nil {
			t.Fatal(err)
		}
		if ri.BytesFailed != 0 {
			t.Errorf("expected no failed bytes, got %d", ri.BytesFailed)
		}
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
			ri.trackProtectedObject("bucket", o.ObjectInfo, true, 1)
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
	ri.trackProtectedObject("bucket", oi, true, 3)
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
	ri.trackProtectedObject("b", ObjectInfo{Name: "p", VersionID: "v1"}, true, 1)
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

// metaFiles returns the xl.meta path of an object on every drive.
func (f *batchExpireFixture) metaFiles(object string) (files []string) {
	for _, dir := range f.dirs {
		files = append(files, filepath.Join(dir, batchExpireTestBucket, object, xlStorageFormatFile))
	}
	return files
}

// TestBatchExpireUnreliableVersion verifies that a version without a reliable
// lock state is kept, and that checking it does not change any drive.
func TestBatchExpireUnreliableVersion(t *testing.T) {
	testCases := []struct {
		name   string
		locked bool // known to be protected
		spoil  func(t *testing.T, f *batchExpireFixture, held ObjectInfo)
	}{
		{"missing on most drives", true, func(t *testing.T, f *batchExpireFixture, held ObjectInfo) {
			for _, file := range f.metaFiles(held.Name)[1:] {
				if err := os.Remove(file); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"missing and corrupted", false, func(t *testing.T, f *batchExpireFixture, held ObjectInfo) {
			files := f.metaFiles(held.Name)
			if err := errors.Join(os.Remove(files[1]), os.Remove(files[2]), os.WriteFile(files[3], []byte("corrupted"), 0o644)); err != nil {
				t.Fatal(err)
			}
		}},
		{"different on every drive", false, func(t *testing.T, f *batchExpireFixture, held ObjectInfo) {
			// Write the same version several times and leave each
			// drive with the metadata of another write.
			files := f.metaFiles(held.Name)
			metas := make([][]byte, len(files))
			for i, file := range files {
				data := fmt.Sprintf("content %d", i)
				if _, err := f.obj.PutObject(t.Context(), batchExpireTestBucket, held.Name,
					mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
					ObjectOptions{Versioned: true, VersionID: held.VersionID, MTime: held.ModTime.Add(time.Duration(i) * time.Minute), UserDefined: batchExpireProtections[0].meta}); err != nil {
					t.Fatal(err)
				}
				var err error
				if metas[i], err = os.ReadFile(file); err != nil {
					t.Fatal(err)
				}
			}
			for i, file := range files {
				if err := os.WriteFile(file, metas[i], 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
			held := f.put(t, "object", time.Hour, batchExpireProtections[0].meta)
			tc.spoil(t, f, held)
			snapshot := func() (state []string) {
				for _, file := range f.metaFiles(held.Name) {
					buf, err := os.ReadFile(file)
					state = append(state, fmt.Sprintf("%x %v", buf, err))
				}
				return state
			}
			before := snapshot()

			vc, err := globalBucketVersioningSys.Get(batchExpireTestBucket)
			if err != nil {
				t.Fatal(err)
			}
			errs := newBatchExpireJob("unreliable", 0).Expire.Expire(t.Context(), f.obj, vc,
				[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: held.Name, VersionID: held.VersionID}}})
			if len(errs) != 1 || errs[0] == nil || errors.As(errs[0], &ObjectLocked{}) != tc.locked || isErrVersionNotFound(errs[0]) || isErrObjectNotFound(errs[0]) {
				t.Errorf("expected one error, for a protected version %v, got %v", tc.locked, errs)
			}
			if !slices.Equal(snapshot(), before) {
				t.Error("expected the drives to be unchanged")
			}
		})
	}
}

// TestBatchExpireVanishedVersion verifies that a version which is gone when it
// would be deleted is handled like before, and that the others are deleted.
func TestBatchExpireVanishedVersion(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		oi := f.put(t, "object", time.Hour, nil)
		vc, err := globalBucketVersioningSys.Get(batchExpireTestBucket)
		if err != nil {
			t.Fatal(err)
		}
		errs := newBatchExpireJob("vanished", 0).Expire.Expire(t.Context(), f.obj, vc, []ObjectToDelete{
			{ObjectV: ObjectV{ObjectName: "object", VersionID: mustGetUUID()}},
			{ObjectV: ObjectV{ObjectName: "missing", VersionID: mustGetUUID()}},
			{ObjectV: ObjectV{ObjectName: "object", VersionID: oi.VersionID}},
		})
		if err := errors.Join(errs...); len(errs) != 3 || err != nil {
			t.Errorf("expected no errors, got %v", errs)
		}
		f.assertLeft(t)
	})
}

// TestBatchExpireSeveralPools verifies the result of versions of one object
// that are stored in different pools.
func TestBatchExpireSeveralPools(t *testing.T) {
	// The other pool holds another version, or an unprotected copy.
	for _, duplicate := range []bool{false, true} {
		for lockedPool := range 2 {
			for _, unreadable := range []bool{false, true} {
				t.Run(fmt.Sprintf("duplicate %v pool %d unreadable %v", duplicate, lockedPool, unreadable), func(t *testing.T) {
					obj, dirs, err := prepareErasurePools()
					if err != nil {
						t.Fatal(err)
					}
					f := newBatchExpireFixtureWithLayer(t, obj, dirs, MakeBucketOptions{LockEnabled: true})
					pools := obj.(*erasureServerPools).serverPools
					put := func(pool int, versionID string, age time.Duration, meta map[string]string) ObjectInfo {
						t.Helper()
						data := batchExpireData("object", age)
						oi, err := pools[pool].PutObject(t.Context(), batchExpireTestBucket, "object",
							mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
							ObjectOptions{Versioned: true, VersionID: versionID, MTime: UTCNow().Add(-age), UserDefined: meta})
						if err != nil {
							t.Fatal(err)
						}
						return oi
					}
					held := put(lockedPool, mustGetUUID(), 2*time.Hour, batchExpireProtections[0].meta)
					otherID := mustGetUUID()
					if duplicate {
						otherID = held.VersionID
					}
					put(1-lockedPool, otherID, time.Hour, nil)
					if unreadable {
						half := len(dirs) / 2
						for _, file := range f.metaFiles("object")[lockedPool*half : (lockedPool+1)*half] {
							if err := os.WriteFile(file, []byte("corrupted"), 0o644); err != nil {
								t.Fatal(err)
							}
						}
					}

					vc, err := globalBucketVersioningSys.Get(batchExpireTestBucket)
					if err != nil {
						t.Fatal(err)
					}
					errs := newBatchExpireJob("pools", 0).Expire.Expire(t.Context(), obj, vc,
						[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: "object", VersionID: held.VersionID}}})
					if len(errs) != 1 || errs[0] == nil || errors.As(errs[0], &ObjectLocked{}) == unreadable {
						t.Errorf("unexpected result %v", errs)
					}
					if unreadable {
						return
					}
					if _, err := pools[lockedPool].GetObjectInfo(t.Context(), batchExpireTestBucket, "object", ObjectOptions{VersionID: held.VersionID, Versioned: true}); err != nil {
						t.Errorf("expected the protected version to be left, got %v", err)
					}
					if duplicate {
						return
					}
					want := batchExpireReport{Complete: true, Objects: 1, ObjectsProtected: 1}
					assertBatchExpireReport(t, f.run(t, newBatchExpireJob("pools", 0)), want)
				})
			}
		}
	}
}

// batchExpireVersionLayer fails the deletion of the versions fail returns true
// for, and deletes the others in the same call.
type batchExpireVersionLayer struct {
	ObjectLayer
	fail func(ObjectToDelete) bool
}

func (l *batchExpireVersionLayer) DeleteObjects(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions) ([]DeletedObject, []error) {
	dobjs, errs := make([]DeletedObject, len(objects)), make([]error, len(objects))
	var (
		rest []ObjectToDelete
		idx  []int
	)
	for i, o := range objects {
		if l.fail(o) {
			errs[i] = errBatchExpireInjected
			continue
		}
		rest, idx = append(rest, o), append(idx, i)
	}
	if len(rest) > 0 {
		d, e := l.ObjectLayer.DeleteObjects(ctx, bucket, rest, opts)
		for i := range rest {
			dobjs[idx[i]], errs[idx[i]] = d[i], e[i]
		}
	}
	return dobjs, errs
}

// TestBatchExpireLatestVersionLast verifies that the latest version, which
// makes the object match the rule, is kept while another version of the object
// cannot be deleted. Protected versions do not keep it.
func TestBatchExpireLatestVersionLast(t *testing.T) {
	for _, marker := range []bool{false, true} {
		t.Run(fmt.Sprintf("delete marker %v", marker), func(t *testing.T) {
			forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
				held := f.put(t, "object", 4*time.Hour, batchExpireProtections[0].meta)
				failing := f.put(t, "object", 3*time.Hour, nil)
				f.put(t, "object", 2*time.Hour, nil)
				var latest ObjectInfo
				want := batchExpireReport{Failed: true, Objects: 1, ObjectsFailed: 1, ObjectsProtected: 1}
				if marker {
					latest = f.putDeleteMarker(t, "object")
					want.DeleteMarkersFailed++
				} else {
					latest = f.put(t, "object", time.Hour, nil)
					want.ObjectsFailed++
				}
				f.put(t, "unrelated", 2*time.Hour, nil)
				if marker {
					f.putDeleteMarker(t, "unrelated")
					want.DeleteMarkers++
				}
				want.Objects++

				var (
					mu       sync.Mutex
					failures int // left
				)
				f.api = &batchExpireVersionLayer{ObjectLayer: f.obj, fail: func(o ObjectToDelete) bool {
					mu.Lock()
					defer mu.Unlock()
					if o.VersionID == latest.VersionID && failures > 0 {
						t.Error("the latest version must not be deleted before the others")
					}
					if o.VersionID != failing.VersionID || failures == 0 {
						return false
					}
					failures--
					return true
				}}
				job := newBatchExpireJob("latest", 0)
				if marker {
					job.Expire.Rules = job.Expire.Rules[1:]
				}
				failures = job.Expire.Retry.Attempts + 1
				assertBatchExpireReport(t, f.run(t, job), want)
				f.assertLeft(t, held, failing, latest)

				// One more failure, then a retry succeeds.
				job.ID += "-again"
				want = batchExpireReport{Complete: true, Objects: 2, ObjectsProtected: 1}
				if marker {
					want.Objects, want.DeleteMarkers = 1, 1
				}
				assertBatchExpireReport(t, f.run(t, job), want)
				f.assertLeft(t, held)
			})
		})
	}
}

// TestBatchExpireLatestVersionLastBulk is TestBatchExpireLatestVersionLast for
// an object that needs several DeleteObjects calls, of which the first fails.
func TestBatchExpireLatestVersionLastBulk(t *testing.T) {
	f := newBatchExpireFixture(t, 1, MakeBucketOptions{LockEnabled: true})
	const others = maxDeleteList + 5
	for i := range others {
		f.put(t, "object", time.Duration(others+1-i)*time.Hour, nil)
	}
	marker := f.putDeleteMarker(t, "object")
	broken := true
	f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func(objs []ObjectToDelete) error {
		if broken && len(objs) == maxDeleteList {
			return errBatchExpireInjected
		}
		return nil
	}}
	job := newBatchExpireJob("bulk", 0)
	job.Expire.Rules = job.Expire.Rules[1:] // delete markers only
	assertBatchExpireReport(t, f.run(t, job), batchExpireReport{
		Failed: true, Objects: others - maxDeleteList, ObjectsFailed: maxDeleteList, DeleteMarkersFailed: 1,
	})
	left := f.versions(t)
	if len(left) != maxDeleteList+1 || !slices.Contains(left, batchExpireVersionKey(marker)) {
		t.Errorf("expected %d versions and the delete marker to be left, got %d versions", maxDeleteList, len(left))
	}

	broken = false
	job.ID += "-again"
	assertBatchExpireReport(t, f.run(t, job), batchExpireReport{Complete: true, Objects: maxDeleteList, DeleteMarkers: 1})
	f.assertLeft(t)
}

// TestBatchExpireDeleteMarkerFailure verifies that a job fails if only a delete
// marker could not be deleted.
func TestBatchExpireDeleteMarkerFailure(t *testing.T) {
	forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
		f.put(t, "object", time.Hour, nil)
		marker := f.putDeleteMarker(t, "object")
		f.api = &batchExpireVersionLayer{ObjectLayer: f.obj, fail: func(o ObjectToDelete) bool { return o.VersionID == marker.VersionID }}
		assertBatchExpireReport(t, f.run(t, newBatchExpireJob("marker", 0)), batchExpireReport{Failed: true, Objects: 1, DeleteMarkersFailed: 1})
		f.assertLeft(t, marker)
	})
}

// drives returns the drives of the only erasure set, in the order they are read.
func (f *batchExpireFixture) drives() []StorageAPI {
	return f.obj.(*erasureServerPools).serverPools[0].erasureDisks[0]
}

// protectWithout sets lock metadata like a client while one drive is offline.
func (f *batchExpireFixture) protectWithout(t *testing.T, drive int, oi ObjectInfo, meta map[string]string) {
	t.Helper()
	drives := f.drives()
	offline := drives[drive]
	drives[drive] = nil
	defer func() { drives[drive] = offline }()
	oi.ModTime = time.Time{} // not changed by clients
	f.protect(t, oi, meta)
}

// forEachStaleDrive runs fn with each drive as the one that misses an update,
// at its own position and as the first one, whose copy is used by other reads.
func forEachStaleDrive(t *testing.T, fn func(t *testing.T, f *batchExpireFixture, drive int)) {
	for drive := range 4 {
		for _, first := range []bool{false, true} {
			if drive == 0 && first {
				continue // already the first one
			}
			t.Run(fmt.Sprintf("drive %d first %v", drive, first), func(t *testing.T) {
				f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
				if first {
					drives := f.drives()
					drives[0], drives[drive] = drives[drive], drives[0]
					fn(t, f, 0)
					return
				}
				fn(t, f, drive)
			})
		}
	}
}

// assertLockMeta fails unless a normal read of the version, which uses the copy
// of the first drive, returns the given lock metadata.
func (f *batchExpireFixture) assertLockMeta(t *testing.T, oi ObjectInfo, want map[string]string) {
	t.Helper()
	got, err := f.obj.GetObjectInfo(t.Context(), batchExpireTestBucket, oi.Name, ObjectOptions{VersionID: oi.VersionID, Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, protection := range batchExpireProtections {
		for k := range protection.meta {
			if got.UserDefined[k] != want[k] {
				t.Fatalf("expected %s to be read as %q, got %q", k, want[k], got.UserDefined[k])
			}
		}
	}
}

// TestBatchExpireProtectionMissedByDrive verifies that a version is kept if
// one drive missed its protection, whichever copy is read first.
func TestBatchExpireProtectionMissedByDrive(t *testing.T) {
	for _, protection := range batchExpireProtections {
		t.Run(protection.name, func(t *testing.T) {
			forEachStaleDrive(t, func(t *testing.T, f *batchExpireFixture, drive int) {
				f.put(t, "object", 3*time.Hour, nil)
				held := f.put(t, "object", 2*time.Hour, nil)
				f.put(t, "object", time.Hour, batchExpireRetention(objectlock.RetCompliance, -time.Hour))
				f.protectWithout(t, drive, held, protection.meta)
				if drive == 0 {
					f.assertLockMeta(t, held, nil)
				}

				got := f.run(t, newBatchExpireJob("missed", 0))
				f.assertLeft(t, held)
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 2, ObjectsProtected: 1})
			})
		})
	}
}

// TestBatchExpireReleaseMissedByDrive verifies that a version is kept while
// one drive still has its legal hold, and expired once that copy is updated.
func TestBatchExpireReleaseMissedByDrive(t *testing.T) {
	hold := batchExpireProtections[2].meta
	released := map[string]string{strings.ToLower(objectlock.AmzObjectLockLegalHold): string(objectlock.LegalHoldOff)}
	for name, repair := range map[string]func(t *testing.T, f *batchExpireFixture, drive int, oi ObjectInfo){
		"released again": func(t *testing.T, f *batchExpireFixture, _ int, oi ObjectInfo) {
			oi.ModTime = time.Time{}
			f.protect(t, oi, released)
		},
		"copy lost and healed": func(t *testing.T, f *batchExpireFixture, drive int, oi ObjectInfo) {
			// Healing does not replace a copy that only has other lock
			// metadata, see https://github.com/relvo-labs/granary/issues/246.
			if err := f.drives()[drive].Delete(t.Context(), batchExpireTestBucket, oi.Name, DeleteOptions{Recursive: true}); err != nil {
				t.Fatal(err)
			}
			if _, err := f.obj.HealObject(t.Context(), batchExpireTestBucket, oi.Name, oi.VersionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan}); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			forEachStaleDrive(t, func(t *testing.T, f *batchExpireFixture, drive int) {
				oi := f.put(t, "object", time.Hour, hold)
				f.protectWithout(t, drive, oi, released)
				if drive == 0 {
					f.assertLockMeta(t, oi, hold)
				}

				got := f.run(t, newBatchExpireJob("held", 0))
				f.assertLeft(t, oi)
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, ObjectsProtected: 1})

				repair(t, f, drive, oi)
				got = f.run(t, newBatchExpireJob("released", 0))
				f.assertLeft(t)
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1})
			})
		})
	}
}

// TestBatchExpireLatestVersionAttempts verifies that waiting for the other
// versions does not use up the attempts of the latest one, and that a job gives
// up on every version after the configured number of attempts.
func TestBatchExpireLatestVersionAttempts(t *testing.T) {
	const attempts = 3
	for _, tc := range []struct {
		name                        string
		olderFailures, lastFailures int
		olderTries, lastTries       int
		want                        batchExpireReport
	}{
		{"both recover", attempts - 1, attempts - 1, attempts, attempts, batchExpireReport{Complete: true, Objects: 3}},
		{"latest keeps failing", attempts - 1, 100, attempts, attempts, batchExpireReport{Failed: true, Objects: 2, ObjectsFailed: 1}},
		{"older keeps failing", 100, 0, attempts, 0, batchExpireReport{Failed: true, Objects: 1, ObjectsFailed: 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
				older := f.put(t, "object", 3*time.Hour, nil)
				f.put(t, "object", 2*time.Hour, nil)
				latest := f.put(t, "object", time.Hour, nil)
				var mu sync.Mutex
				tries := make(map[string]int)
				f.api = &batchExpireVersionLayer{ObjectLayer: f.obj, fail: func(o ObjectToDelete) bool {
					mu.Lock()
					defer mu.Unlock()
					tries[o.VersionID]++
					switch o.VersionID {
					case older.VersionID:
						return tries[o.VersionID] <= tc.olderFailures
					case latest.VersionID:
						return tries[o.VersionID] <= tc.lastFailures
					}
					return false
				}}
				job := newBatchExpireJob("attempts", 0)
				job.Expire.Retry.Attempts = attempts
				assertBatchExpireReport(t, f.run(t, job), tc.want)
				if tries[older.VersionID] != tc.olderTries || tries[latest.VersionID] != tc.lastTries {
					t.Errorf("expected %d and %d attempts, got %d and %d", tc.olderTries, tc.lastTries, tries[older.VersionID], tries[latest.VersionID])
				}
			})
		})
	}
}

// purgePending marks a version as waiting for its deletion to be replicated.
func (f *batchExpireFixture) purgePending(t *testing.T, oi ObjectInfo) {
	t.Helper()
	const arn = "arn:minio:replication::target:bucket"
	pending := arn + "=" + string(replication.VersionPurgePending) + ";"
	if _, err := f.obj.DeleteObject(t.Context(), batchExpireTestBucket, oi.Name, ObjectOptions{
		VersionID: oi.VersionID,
		Versioned: true,
		DeleteReplication: ReplicationState{
			VersionPurgeStatusInternal: pending,
			PurgeTargets:               versionPurgeStatusesMap(pending),
		},
	}); err != nil {
		t.Fatal(err)
	}
	got, err := f.obj.GetObjectInfo(t.Context(), batchExpireTestBucket, oi.Name, ObjectOptions{VersionID: oi.VersionID, Versioned: true})
	if !isErrMethodNotAllowed(err) || got.VersionPurgeStatus != replication.VersionPurgePending {
		t.Fatalf("expected a pending purge of %s, got %q, %v", batchExpireVersionKey(oi), got.VersionPurgeStatus, err)
	}
}

// assertVersionsLeft is assertLeft without reading the data.
func (f *batchExpireFixture) assertVersionsLeft(t *testing.T, want ...ObjectInfo) {
	t.Helper()
	keys := make([]string, 0, len(want))
	for _, oi := range want {
		keys = append(keys, batchExpireVersionKey(oi))
	}
	slices.Sort(keys)
	if got := f.versions(t); !slices.Equal(got, keys) {
		t.Errorf("expected versions left\n%s\ngot\n%s", strings.Join(keys, "\n"), strings.Join(got, "\n"))
	}
}

// TestBatchExpirePurgePending verifies that an object version waiting for its
// deletion to be replicated is kept while it is protected, unlike a delete
// marker in the same state.
func TestBatchExpirePurgePending(t *testing.T) {
	for _, protection := range batchExpireProtections {
		t.Run(protection.name, func(t *testing.T) {
			forEachBatchExpireBackend(t, MakeBucketOptions{LockEnabled: true}, func(t *testing.T, f *batchExpireFixture) {
				held := f.put(t, "object", 5*time.Hour, protection.meta)
				lapsed := f.put(t, "object", 4*time.Hour, batchExpireRetention(objectlock.RetCompliance, -time.Hour))
				plain := f.put(t, "object", 3*time.Hour, nil)
				marker := f.putDeleteMarker(t, "object")
				latest := f.put(t, "object", -time.Hour, nil)
				for _, oi := range []ObjectInfo{held, lapsed, plain, marker} {
					f.purgePending(t, oi)
				}
				f.assertVersionsLeft(t, held, lapsed, plain, marker, latest)

				// The first attempt fails. Listings show versions with
				// a pending purge as delete markers, and so do counts.
				var failed atomic.Bool
				f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error {
					if failed.CompareAndSwap(false, true) {
						return errBatchExpireInjected
					}
					return nil
				}}
				got := f.run(t, newBatchExpireJob("purge", 0))
				f.assertVersionsLeft(t, held)
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1, DeleteMarkers: 3, ObjectsProtected: 1})
			})
		})
	}
}

// TestBatchExpireInvalidProtection verifies that a version whose lock metadata
// is incomplete or cannot be parsed is kept and counted as failed.
func TestBatchExpireInvalidProtection(t *testing.T) {
	mode := strings.ToLower(objectlock.AmzObjectLockMode)
	until := strings.ToLower(objectlock.AmzObjectLockRetainUntilDate)
	hold := strings.ToLower(objectlock.AmzObjectLockLegalHold)
	past := UTCNow().Add(-time.Hour).Format(time.RFC3339)
	future := UTCNow().Add(time.Hour).Format(time.RFC3339)

	const expired, failed, protected = "expired", "failed", "protected"
	for _, tc := range []struct {
		name string
		meta map[string]string
		want string
	}{
		{"mode only", map[string]string{mode: "COMPLIANCE"}, failed},
		{"canonical mode only", map[string]string{objectlock.AmzObjectLockMode: "COMPLIANCE"}, failed},
		{"empty mode only", map[string]string{mode: ""}, failed},
		{"date only", map[string]string{until: future}, failed},
		{"empty date", map[string]string{mode: "GOVERNANCE", until: ""}, failed},
		{"invalid date", map[string]string{mode: "COMPLIANCE", until: "tomorrow"}, failed},
		{"empty mode", map[string]string{mode: "", until: future}, failed},
		{"unknown mode", map[string]string{mode: "STRICT", until: future}, failed},
		{"unknown mode in the past", map[string]string{mode: "STRICT", until: past}, failed},
		{"unknown hold", map[string]string{hold: "YES"}, failed},
		{"empty hold", map[string]string{hold: ""}, failed},
		{"invalid hold, lapsed retention", map[string]string{hold: "?", mode: "COMPLIANCE", until: past}, failed},
		{"invalid retention, hold", map[string]string{mode: "COMPLIANCE", hold: "ON"}, protected},
		{"invalid hold, retention", map[string]string{hold: "?", mode: "GOVERNANCE", until: future}, protected},
		{"other case hold", map[string]string{"x-amz-Object-Lock-legal-hold": "ON"}, failed},
		{"upper case hold", map[string]string{strings.ToUpper(hold): "ON"}, failed},
		{"other case released hold", map[string]string{"x-amz-Object-Lock-legal-hold": "OFF"}, failed},
		{"other case retention", map[string]string{"X-Amz-object-lock-mode": "COMPLIANCE", "X-Amz-object-lock-retain-until-date": future}, failed},
		{"other case mode, released", map[string]string{mode: "", until: "", "X-AMZ-Object-Lock-Mode": "COMPLIANCE"}, failed},
		{"other case mode, hold", map[string]string{"X-AMZ-Object-Lock-Mode": "COMPLIANCE", hold: "ON"}, protected},
		{"canonical hold", map[string]string{objectlock.AmzObjectLockLegalHold: "ON"}, protected},
		{"canonical lapsed", map[string]string{objectlock.AmzObjectLockMode: "COMPLIANCE", objectlock.AmzObjectLockRetainUntilDate: past}, expired},
		{"removed", map[string]string{mode: "", until: "", hold: "OFF"}, expired},
		{"lapsed lower case", map[string]string{mode: "governance", until: past, hold: "off"}, expired},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// One copy is enough, wherever it is.
			for copies := range 5 {
				t.Run(fmt.Sprintf("copy %d", copies), func(t *testing.T) {
					f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
					var oi ObjectInfo
					if copies == 4 { // on all drives
						oi = f.put(t, "object", 2*time.Hour, tc.meta)
					} else {
						oi = f.put(t, "object", 2*time.Hour, nil)
						fi, err := f.drives()[copies].ReadVersion(t.Context(), "", batchExpireTestBucket, oi.Name, oi.VersionID, ReadOptions{})
						if err != nil {
							t.Fatal(err)
						}
						for k, v := range tc.meta {
							fi.Metadata[k] = v
						}
						if err := f.drives()[copies].UpdateMetadata(t.Context(), batchExpireTestBucket, oi.Name, fi, UpdateMetadataOpts{}); err != nil {
							t.Fatal(err)
						}
					}
					latest := f.put(t, "object", time.Hour, nil)

					got := f.run(t, newBatchExpireJob("invalid", 1))
					switch tc.want {
					case expired:
						f.assertLeft(t, latest)
						assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1})
					case failed:
						f.assertLeft(t, oi, latest)
						assertBatchExpireReport(t, got, batchExpireReport{Failed: true, ObjectsFailed: 1})
					case protected:
						f.assertLeft(t, oi, latest)
						assertBatchExpireReport(t, got, batchExpireReport{Complete: true, ObjectsProtected: 1})
					}
				})
			}
		})
	}
}

// TestBatchExpireInvalidAndProtectedCopies verifies that a version is reported
// as protected if any copy is, even if another copy cannot be parsed.
func TestBatchExpireInvalidAndProtectedCopies(t *testing.T) {
	f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
	for protected := range 4 {
		oi := f.put(t, fmt.Sprintf("object-%d", protected), 2*time.Hour, map[string]string{
			strings.ToLower(objectlock.AmzObjectLockMode): "COMPLIANCE",
		})
		disk := f.drives()[protected]
		fi, err := disk.ReadVersion(t.Context(), "", batchExpireTestBucket, oi.Name, oi.VersionID, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range batchExpireProtections[2].meta {
			fi.Metadata[k] = v
		}
		if err := disk.UpdateMetadata(t.Context(), batchExpireTestBucket, oi.Name, fi, UpdateMetadataOpts{}); err != nil {
			t.Fatal(err)
		}
	}
	assertBatchExpireReport(t, f.run(t, newBatchExpireJob("mixed", 0)), batchExpireReport{Complete: true, ObjectsProtected: 4})
	if left := f.versions(t); len(left) != 4 {
		t.Errorf("expected 4 versions left, got %v", left)
	}
}

// TestBatchJobInfoDebugInfo verifies that debug logs have the progress of a job
// but no object names or version IDs.
func TestBatchJobInfoDebugInfo(t *testing.T) {
	saved := UTCNow()
	ri := &batchJobInfo{JobID: "job-id", LastUpdate: saved}
	oi := ObjectInfo{Name: "secret-name", VersionID: "secret-version", Size: 10}
	ri.startExpireBatch(1, []expireObjInfo{{ObjectInfo: oi}})
	ri.trackProtectedObject("bucket", oi, true, 1)
	ri.trackCurrentBucketObject("bucket", oi, true, 1)
	got := ri.debugInfo()
	for _, want := range []string{"job-id", saved.Format(time.RFC3339), " objects:1 ", " objectsProtected:1 "} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in %q", want, got)
		}
	}
	if strings.Contains(got, "secret") {
		t.Errorf("expected no object names or version IDs in %q", got)
	}
}

// batchExpireDrive is a drive whose version deletes fail while broken is set.
type batchExpireDrive struct {
	StorageAPI
	broken *atomic.Bool
}

func (d batchExpireDrive) DeleteVersions(ctx context.Context, volume string, versions []FileInfoVersions, opts DeleteOptions) []error {
	if !d.broken.Load() {
		return d.StorageAPI.DeleteVersions(ctx, volume, versions, opts)
	}
	errs := make([]error, len(versions))
	for i := range errs {
		errs[i] = errBatchExpireInjected
	}
	return errs
}

// newPartialDeleteFixture returns a bucket on eight drives with EC:3, which need
// five copies to read a version. The last four drives fail to delete versions
// while the returned value is set.
func newPartialDeleteFixture(t *testing.T) (*batchExpireFixture, *atomic.Bool) {
	t.Helper()
	f := newBatchExpireFixture(t, 8, MakeBucketOptions{LockEnabled: true})
	setBatchExpireStorageClass(t, 8, "EC:3")
	broken := &atomic.Bool{}
	drives := f.drives()
	for i := 4; i < len(drives); i++ {
		drives[i] = batchExpireDrive{drives[i], broken}
	}
	return f, broken
}

// copies returns the number of online drives which have the version.
func (f *batchExpireFixture) copies(t *testing.T, oi ObjectInfo) (n int) {
	t.Helper()
	for _, drive := range f.drives() {
		if drive == nil {
			continue
		}
		if _, err := drive.ReadVersion(t.Context(), "", batchExpireTestBucket, oi.Name, oi.VersionID, ReadOptions{}); err == nil {
			n++
		}
	}
	return n
}

// TestBatchExpirePartialDelete verifies that a job completes after a deletion
// that reached only some drives, too many for a read quorum of the rest.
func TestBatchExpirePartialDelete(t *testing.T) {
	for _, retain := range []int{0, 1} {
		t.Run(fmt.Sprintf("retain %d", retain), func(t *testing.T) {
			f, broken := newPartialDeleteFixture(t)
			older := f.put(t, "object", 2*time.Hour, batchExpireRetention(objectlock.RetCompliance, -time.Hour))
			latest := f.put(t, "object", time.Hour, nil)
			broken.Store(true)
			var calls atomic.Int32
			f.api = &batchExpireLayer{ObjectLayer: f.obj, before: func([]ObjectToDelete) error {
				if calls.Add(1) == 2 {
					if n := f.copies(t, older); n != 4 {
						t.Errorf("expected 4 copies left by the first attempt, got %d", n)
					}
					broken.Store(false)
				}
				return nil
			}}
			got := f.run(t, newBatchExpireJob("partial-delete", retain))
			if n := f.copies(t, older); n != 0 {
				t.Errorf("expected no copies left, got %d", n)
			}
			if retain == 0 {
				f.assertLeft(t)
			} else {
				f.assertLeft(t, latest)
			}
			assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: int64(2 - retain)})
		})
	}
}

// TestBatchExpirePartialDeleteKept verifies that the copies left by a partial
// deletion are kept while a drive does not answer, or if one is protected.
func TestBatchExpirePartialDeleteKept(t *testing.T) {
	setup := func(t *testing.T) (f *batchExpireFixture, older ObjectInfo, expire func() error) {
		f, broken := newPartialDeleteFixture(t)
		older = f.put(t, "object", 2*time.Hour, nil)
		f.put(t, "object", time.Hour, nil)
		vc, err := globalBucketVersioningSys.Get(batchExpireTestBucket)
		if err != nil {
			t.Fatal(err)
		}
		expire = func() error {
			return newBatchExpireJob("kept", 0).Expire.Expire(t.Context(), f.obj, vc,
				[]ObjectToDelete{{ObjectV: ObjectV{ObjectName: older.Name, VersionID: older.VersionID}}})[0]
		}
		broken.Store(true)
		if err := expire(); err == nil || f.copies(t, older) != 4 {
			t.Fatalf("expected an error and 4 copies left, got %v and %d", err, f.copies(t, older))
		}
		broken.Store(false)
		return f, older, expire
	}
	for drive := range 8 { // without and with a copy
		t.Run(fmt.Sprintf("drive %d offline", drive), func(t *testing.T) {
			f, older, expire := setup(t)
			drives := f.drives()
			offline := drives[drive]
			drives[drive] = nil
			err := expire()
			drives[drive] = offline
			if err == nil || errors.As(err, &ObjectLocked{}) {
				t.Errorf("expected a read error, got %v", err)
			}
			if n := f.copies(t, older); n != 4 {
				t.Errorf("expected 4 copies left, got %d", n)
			}
			if err := expire(); err != nil || f.copies(t, older) != 0 {
				t.Errorf("expected all copies to be deleted, got %v and %d", err, f.copies(t, older))
			}
		})
	}
	for _, protection := range batchExpireProtections {
		for drive := 4; drive < 8; drive++ {
			t.Run(fmt.Sprintf("%s on drive %d", protection.name, drive), func(t *testing.T) {
				f, older, expire := setup(t)
				fi, err := f.drives()[drive].ReadVersion(t.Context(), "", batchExpireTestBucket, older.Name, older.VersionID, ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range protection.meta {
					fi.Metadata[k] = v
				}
				if err := f.drives()[drive].UpdateMetadata(t.Context(), batchExpireTestBucket, older.Name, fi, UpdateMetadataOpts{}); err != nil {
					t.Fatal(err)
				}
				if err := expire(); !errors.As(err, &ObjectLocked{}) {
					t.Errorf("expected the version to be protected, got %v", err)
				}
				if n := f.copies(t, older); n != 4 {
					t.Errorf("expected 4 copies left, got %d", n)
				}
			})
		}
	}
}

// TestBatchExpireManyAttempts verifies that versions are tried however large the
// configured number of attempts is.
func TestBatchExpireManyAttempts(t *testing.T) {
	for _, locked := range []bool{false, true} {
		for _, attempts := range []int{math.MaxInt/2 + 1, math.MaxInt} {
			t.Run(fmt.Sprintf("locked %v attempts %d", locked, attempts), func(t *testing.T) {
				f := newBatchExpireFixture(t, 1, MakeBucketOptions{VersioningEnabled: true, LockEnabled: locked})
				f.put(t, "object", 2*time.Hour, nil)
				latest := f.put(t, "object", time.Hour, nil)
				job := newBatchExpireJob("attempts", 1)
				job.Expire.Retry.Attempts = attempts
				got := f.run(t, job)
				f.assertLeft(t, latest)
				assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1})
			})
		}
	}
}

// TestBatchExpireDeleteMarkerCount verifies the number of delete markers in
// objects that are deleted at once, with objects that match no rule in between.
func TestBatchExpireDeleteMarkerCount(t *testing.T) {
	f := newBatchExpireFixture(t, 1, MakeBucketOptions{VersioningEnabled: true})
	var left []ObjectInfo
	for i := range 3 {
		name := fmt.Sprintf("object-%d", i)
		f.put(t, name, 3*time.Hour, nil)
		f.putDeleteMarker(t, name)
		f.put(t, name, -time.Hour, nil)
		for j := range 2 {
			left = append(left, f.put(t, name+"-other", time.Duration(2-j)*time.Hour, nil))
		}
	}
	job := newBatchExpireJob("markers", 0)
	job.Expire.Rules[0].Name = "object-?"
	got := f.run(t, job)
	f.assertLeft(t, left...)
	assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 6, DeleteMarkers: 3})
}

// serveBatchExpireNTP answers NTP requests on addr and counts them.
func serveBatchExpireNTP(t *testing.T, addr string) *atomic.Int64 {
	t.Helper()
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	requests := &atomic.Int64{}
	go func() {
		buf := make([]byte, 512)
		for {
			n, peer, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 48 {
				continue
			}
			requests.Add(1)
			now := time.Now()
			stamp := uint64(now.Unix()+2208988800)<<32 | uint64(now.Nanosecond())<<32/1e9
			resp := make([]byte, 48)
			resp[0], resp[1] = 4<<3|4, 1 // version 4, server, stratum 1
			copy(resp[24:32], buf[40:48])
			for _, off := range []int{16, 32, 40} {
				binary.BigEndian.PutUint64(resp[off:], stamp)
			}
			conn.WriteTo(resp, peer)
		}
	}()
	return requests
}

// batchExpireNTPLayer counts the NTP requests sent during DeleteObjects calls.
type batchExpireNTPLayer struct {
	ObjectLayer
	requests      *atomic.Int64
	calls, during atomic.Int64
}

func (l *batchExpireNTPLayer) DeleteObjects(ctx context.Context, bucket string, objects []ObjectToDelete, opts ObjectOptions) ([]DeletedObject, []error) {
	l.calls.Add(1)
	before := l.requests.Load()
	defer func() { l.during.Add(l.requests.Load() - before) }()
	return l.ObjectLayer.DeleteObjects(ctx, bucket, objects, opts)
}

// TestBatchExpireNTP verifies that the time is requested once ahead of every
// DeleteObjects call and not under its lock, and that versions with a retention
// are kept and reported as failed while it is unknown. The server address is
// only read when a process starts, so the test runs itself again with one.
func TestBatchExpireNTP(t *testing.T) {
	const childEnv = "_GRANARY_TEST_BATCH_EXPIRE_NTP"
	addr := os.Getenv(childEnv)
	if addr == "" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = conn.LocalAddr().String()
		conn.Close()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestBatchExpireNTP$", "-test.v", "-test.timeout=2m")
		cmd.Env = append(os.Environ(), childEnv+"="+addr, "MINIO_NTP_SERVER="+addr)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "--- PASS: TestBatchExpireNTP/requests") {
			t.Fatalf("%v\n%s", err, out)
		}
		return
	}

	t.Run("unavailable", func(t *testing.T) {
		f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
		lapsed := f.put(t, "lapsed", time.Hour, batchExpireRetention(objectlock.RetCompliance, -time.Hour))
		active := f.put(t, "active", time.Hour, batchExpireRetention(objectlock.RetGovernance, time.Hour))
		held := f.put(t, "held", time.Hour, batchExpireProtections[2].meta)
		f.put(t, "plain", time.Hour, nil)
		got := f.run(t, newBatchExpireJob("unavailable", 0))
		f.assertLeft(t, lapsed, active, held)
		assertBatchExpireReport(t, got, batchExpireReport{Failed: true, Objects: 1, ObjectsFailed: 2, ObjectsProtected: 1})

		serveBatchExpireNTP(t, addr)
		got = f.run(t, newBatchExpireJob("available", 0))
		f.assertLeft(t, active, held)
		assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 1, ObjectsProtected: 2})
	})
	t.Run("requests", func(t *testing.T) {
		f := newBatchExpireFixture(t, 4, MakeBucketOptions{LockEnabled: true})
		for i := range 5 {
			f.put(t, "object", time.Duration(i+1)*time.Hour, batchExpireRetention(objectlock.RetCompliance, -time.Hour))
		}
		layer := &batchExpireNTPLayer{ObjectLayer: f.obj, requests: serveBatchExpireNTP(t, addr)}
		f.api = layer
		got := f.run(t, newBatchExpireJob("requests", 0))
		f.assertLeft(t)
		assertBatchExpireReport(t, got, batchExpireReport{Complete: true, Objects: 5})
		if calls, all, during := layer.calls.Load(), layer.requests.Load(), layer.during.Load(); all != calls || during != 0 {
			t.Errorf("expected one request ahead of each of %d calls, got %d, of which %d during the calls", calls, all, during)
		}
	})
}

// TestBatchExpireRetentionRules verifies that batch expiration takes the same
// versions as protected as enforceRetentionForDeletion.
func TestBatchExpireRetentionRules(t *testing.T) {
	eval := evalBatchExpireRetention(t.Context())
	const missing = "missing"
	locked := 0
	for _, canonical := range []bool{false, true} {
		for _, mode := range []string{missing, "", "COMPLIANCE", "compliance", "GOVERNANCE", "Governance", "STRICT"} {
			for _, until := range []string{missing, "", "tomorrow", UTCNow().Add(-time.Minute).Format(time.RFC3339), UTCNow().Add(time.Hour).Format(time.RFC3339), UTCNow().Add(time.Hour).Format(iso8601Format)} {
				for _, hold := range []string{missing, "", "ON", "on", "OFF", "off", "YES"} {
					for _, marker := range []bool{false, true} {
						oi := ObjectInfo{Bucket: "bucket", Name: "object", DeleteMarker: marker, UserDefined: map[string]string{}}
						for k, v := range map[string]string{
							objectlock.AmzObjectLockMode:            mode,
							objectlock.AmzObjectLockRetainUntilDate: until,
							objectlock.AmzObjectLockLegalHold:       hold,
						} {
							if !canonical {
								k = strings.ToLower(k)
							}
							if v != missing {
								oi.UserDefined[k] = v
							}
						}
						want := enforceRetentionForDeletion(t.Context(), oi)
						if want {
							locked++
						}
						if err := eval(oi, nil); errors.As(err, &ObjectLocked{}) != want {
							t.Errorf("expected protected %v for %+v, got %v", want, oi.UserDefined, err)
						}
					}
				}
			}
		}
	}
	if locked == 0 {
		t.Error("expected protected versions")
	}
}
