// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	noncurrentLockObject = "dir/object"

	noncurrentLockLifecycle = `<LifecycleConfiguration>` +
		`<Rule><ID>noncurrent</ID><Status>Enabled</Status><Filter></Filter><NoncurrentVersionExpiration><NoncurrentDays>1</NoncurrentDays></NoncurrentVersionExpiration></Rule>` +
		`<Rule><ID>marker</ID><Status>Enabled</Status><Filter></Filter><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration></Rule>` +
		`</LifecycleConfiguration>`

	legalHoldOn  = `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`
	legalHoldOff = `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>OFF</Status></LegalHold>`
)

// noncurrentLockBackend is a local erasure backend with one set of four disks
// that serves the S3 API.
type noncurrentLockBackend struct {
	obj    ObjectLayer
	sets   *erasureSets
	router http.Handler
	cred   auth.Credentials
}

func newNoncurrentLockBackend(t *testing.T) *noncurrentLockBackend {
	t.Helper()
	noncurrentLogEnabled()
	resetTestGlobals()
	obj, dirs, err := prepareErasure(t.Context(), 4)
	if err != nil {
		t.Fatal(err)
	}
	return newNoncurrentLockBackendWithLayer(t, obj, dirs)
}

func newNoncurrentLockBackendWithLayer(t *testing.T, obj ObjectLayer, dirs []string) *noncurrentLockBackend {
	t.Helper()
	prevExpiryState, prevLayer := globalExpiryState, newObjectLayerFn()
	t.Cleanup(func() {
		globalExpiryState = prevExpiryState
		setObjectLayer(prevLayer)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
	})
	_, router, err := initAPIHandlerTest(t.Context(), obj, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	return &noncurrentLockBackend{
		obj:    obj,
		sets:   obj.(*erasureServerPools).serverPools[0],
		router: router,
		cred:   globalActiveCred,
	}
}

// noncurrentLockFixture is a bucket whose noncurrent versions expire. Expiry
// tasks of the scanner stay in queue until the test runs them, so that a test
// decides what happens between the scan and the deletion.
type noncurrentLockFixture struct {
	*noncurrentLockBackend
	bucket string
	queue  chan expiryOp
	age    int
}

func (b *noncurrentLockBackend) newFixture(t *testing.T, lockEnabled bool) *noncurrentLockFixture {
	t.Helper()
	f := &noncurrentLockFixture{noncurrentLockBackend: b, bucket: getRandomBucketName(), age: 60}
	if err := b.obj.MakeBucket(t.Context(), f.bucket, MakeBucketOptions{LockEnabled: lockEnabled, VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	f.s3OK(t, http.MethodPut, "", url.Values{"lifecycle": {""}}, noncurrentLockLifecycle)
	if lr, err := globalBucketObjectLockSys.Get(f.bucket); err != nil || lr.LockEnabled != lockEnabled {
		t.Fatalf("Object Lock enabled = %v, want %v (%v)", lr.LockEnabled, lockEnabled, err)
	}
	return f
}

// s3 sends a signed request without permission to bypass governance.
func (f *noncurrentLockFixture) s3(t *testing.T, method, object string, query url.Values, body string) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestSignedRequestV4(method, makeTestTargetURL("", f.bucket, object, query),
		int64(len(body)), strings.NewReader(body), f.cred.AccessKey, f.cred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *noncurrentLockFixture) s3OK(t *testing.T, method, object string, query url.Values, body string) {
	t.Helper()
	if rec := f.s3(t, method, object, query, body); rec.Code != http.StatusOK {
		t.Fatalf("%s %s?%s: HTTP %d: %s", method, object, query.Encode(), rec.Code, rec.Body.String())
	}
}

// nextOpts returns options for a version written a day after the previous
// one, and long enough ago for its predecessor to have expired.
func (f *noncurrentLockFixture) nextOpts() ObjectOptions {
	f.age--
	return ObjectOptions{Versioned: true, MTime: UTCNow().Add(-time.Duration(f.age) * 24 * time.Hour)}
}

func noncurrentLockData(age int) string { return fmt.Sprintf("data written %d days ago", age) }

// put writes a version and returns its ID and content.
func (f *noncurrentLockFixture) put(t *testing.T, opts ObjectOptions) (versionID, data string) {
	t.Helper()
	data = noncurrentLockData(f.age)
	oi, err := f.obj.PutObject(t.Context(), f.bucket, noncurrentLockObject,
		mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), opts)
	if err != nil {
		t.Fatal(err)
	}
	if oi.VersionID == "" {
		return nullVersionID, data
	}
	return oi.VersionID, data
}

func (f *noncurrentLockFixture) putMarker(t *testing.T) string {
	t.Helper()
	oi, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, f.nextOpts())
	if err != nil || !oi.DeleteMarker {
		t.Fatalf("no delete marker added: %+v (%v)", oi, err)
	}
	return oi.VersionID
}

// noncurrentProtections are the kinds of protection, set through the S3 API.
var noncurrentProtections = []string{"legal hold", "COMPLIANCE", "GOVERNANCE"}

func (f *noncurrentLockFixture) protect(t *testing.T, versionID, protection string) {
	t.Helper()
	if protection == "legal hold" {
		f.s3OK(t, http.MethodPut, noncurrentLockObject, url.Values{"legal-hold": {""}, "versionId": {versionID}}, legalHoldOn)
		return
	}
	f.s3OK(t, http.MethodPut, noncurrentLockObject, url.Values{"retention": {""}, "versionId": {versionID}},
		fmt.Sprintf(`<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`,
			protection, amztime.ISO8601Format(UTCNow().Add(30*24*time.Hour))))
}

// protectWithout sets the protection while a disk is offline. The disk is back
// afterwards, without the update.
func (f *noncurrentLockFixture) protectWithout(t *testing.T, diskIdx int, versionID, protection string) {
	t.Helper()
	setDisk := func(disk StorageAPI) (prev StorageAPI) {
		f.sets.erasureDisksMu.Lock()
		defer f.sets.erasureDisksMu.Unlock()
		prev, f.sets.erasureDisks[0][diskIdx] = f.sets.erasureDisks[0][diskIdx], disk
		return prev
	}
	disk := setDisk(nil)
	defer setDisk(disk)
	f.protect(t, versionID, protection)
}

// requireDeleteRefused verifies that the version is protected as far as S3
// clients are concerned.
func (f *noncurrentLockFixture) requireDeleteRefused(t *testing.T, versionID string) {
	t.Helper()
	rec := f.s3(t, http.MethodDelete, noncurrentLockObject, url.Values{"versionId": {versionID}}, "")
	want := errorCodes.ToAPIErr(ErrObjectLocked)
	if rec.Code != want.HTTPStatusCode || !strings.Contains(rec.Body.String(), want.Description) {
		t.Fatalf("setup: DELETE of a protected version: HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

// versionsOn returns the versions stored on a disk, latest first.
func (f *noncurrentLockFixture) versionsOn(t *testing.T, diskIdx int) []ObjectInfo {
	t.Helper()
	raw, err := f.sets.sets[0].getDisks()[diskIdx].ReadXL(t.Context(), f.bucket, noncurrentLockObject, false)
	if errors.Is(err, errFileNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, f.bucket, noncurrentLockObject, false)
	if err != nil {
		t.Fatal(err)
	}
	infos := make([]ObjectInfo, len(fivs.Versions))
	for i, fi := range fivs.Versions {
		infos[i] = fi.ToObjectInfo(f.bucket, noncurrentLockObject, true)
	}
	return infos
}

// requireProtectedOn verifies which disks store the protection of a version.
func (f *noncurrentLockFixture) requireProtectedOn(t *testing.T, versionID string, want ...bool) {
	t.Helper()
	got := make([]bool, len(want))
	for i := range got {
		infos := f.versionsOn(t, i)
		idx := slices.IndexFunc(infos, func(oi ObjectInfo) bool { return oi.VersionID == versionID })
		if idx < 0 {
			t.Fatalf("setup: disk %d doesn't have version %s", i, versionID)
		}
		got[i] = enforceRetentionForDeletion(t.Context(), infos[idx])
	}
	if !slices.Equal(got, want) {
		t.Fatalf("setup: disks with the protection of version %s: %v, want %v", versionID, got, want)
	}
}

// scan runs the scanner of a disk on the bucket and verifies which versions it
// hands over for deletion.
func (f *noncurrentLockFixture) scan(t *testing.T, diskIdx int, wantQueued ...string) {
	t.Helper()
	f.queue = make(chan expiryOp, 10)
	globalExpiryState = &expiryState{ctx: t.Context(), objAPI: f.obj}
	globalExpiryState.workers.Store(&[]chan expiryOp{f.queue})

	updates := make(chan dataUsageEntry, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range updates {
		}
	}()
	// Healing is random, and not what is tested here.
	cache := dataUsageCache{Info: dataUsageCacheInfo{Name: f.bucket, NextCycle: 1, SkipHealing: true}}
	_, err := f.sets.sets[0].getDisks()[diskIdx].NSScanner(t.Context(), cache, updates, madmin.HealNormalScan, nil)
	<-done
	if err != nil {
		t.Fatal(err)
	}

	var queued []string
	for range len(f.queue) {
		op := <-f.queue
		task, ok := op.(noncurrentVersionsTask)
		if !ok {
			t.Fatalf("setup: unexpected expiry task %T", op)
		}
		for _, v := range task.versions {
			queued = append(queued, v.VersionID)
		}
		f.queue <- op
	}
	slices.Sort(queued)
	slices.Sort(wantQueued)
	if !slices.Equal(queued, wantQueued) {
		t.Fatalf("setup: scanner queued versions %v, want %v", queued, wantQueued)
	}
}

// expire lets an expiry worker process everything the scanner queued.
func (f *noncurrentLockFixture) expire() {
	close(f.queue)
	globalExpiryState.Worker(f.queue)
}

// assertVersions verifies that every disk has exactly the given versions.
func (f *noncurrentLockFixture) assertVersions(t *testing.T, want ...string) {
	t.Helper()
	slices.Sort(want)
	for i := range f.sets.sets[0].getDisks() {
		var got []string
		for _, oi := range f.versionsOn(t, i) {
			got = append(got, oi.VersionID)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("disk %d has versions %v, want %v", i, got, want)
		}
	}
}

func (f *noncurrentLockFixture) assertReadable(t *testing.T, versionID, data string) {
	t.Helper()
	rec := f.s3(t, http.MethodGet, noncurrentLockObject, url.Values{"versionId": {versionID}}, "")
	if rec.Code != http.StatusOK || rec.Body.String() != data {
		t.Errorf("GET of protected version %s: HTTP %d: %s", versionID, rec.Code, rec.Body.String())
	}
}

// A version that is protected after the scanner queued it for deletion, and
// before it is deleted, must be kept (#210).
func TestScannerNoncurrentProtectedAfterScan(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, protection := range noncurrentProtections {
		for _, null := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/null=%v", protection, null), func(t *testing.T) {
				f := b.newFixture(t, true)
				opts := f.nextOpts()
				// A null version predates versioning of the bucket.
				opts.Versioned = !null
				protected, data := f.put(t, opts)
				if null != (protected == nullVersionID) {
					t.Fatalf("setup: unexpected version ID %s", protected)
				}
				current, _ := f.put(t, f.nextOpts())

				f.scan(t, 0, protected)
				f.protect(t, protected, protection)
				f.requireProtectedOn(t, protected, true, true, true, true)
				f.requireDeleteRefused(t, protected)

				f.expire()
				f.assertVersions(t, protected, current)
				f.assertReadable(t, protected, data)
			})
		}
	}
}

// The scanner only sees the metadata of one disk. If that disk missed the
// update that protects a version, the version must still be kept (#210).
func TestScannerNoncurrentProtectionMissingOnScannedDisk(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, protection := range noncurrentProtections {
		t.Run(protection, func(t *testing.T) {
			f := b.newFixture(t, true)
			protected, data := f.put(t, f.nextOpts())
			current, _ := f.put(t, f.nextOpts())

			// Not the first disk: reads currently pick its copy, so S3
			// clients wouldn't see the protection either (#246).
			const stale = 3
			f.protectWithout(t, stale, protected, protection)
			f.requireDeleteRefused(t, protected)
			f.requireProtectedOn(t, protected, true, true, true, false)

			// The scanners of the other disks do see the protection.
			for i := range stale {
				f.scan(t, i)
			}
			f.scan(t, stale, protected)
			f.expire()
			f.assertVersions(t, protected, current)
			f.assertReadable(t, protected, data)
		})
	}
}

// Within one batch, only the protected versions must be kept (#210).
func TestScannerNoncurrentMixedBatch(t *testing.T) {
	f := newNoncurrentLockBackend(t).newFixture(t, true)
	var ids, data []string
	for range 6 {
		id, d := f.put(t, f.nextOpts())
		ids, data = append(ids, id), append(data, d)
	}
	marker := f.putMarker(t)
	current, _ := f.put(t, f.nextOpts())

	// ids[1] is protected before the scan, except on the scanned disk.
	const stale = 3
	f.protectWithout(t, stale, ids[1], "legal hold")
	f.scan(t, stale, append(slices.Clone(ids), marker)...)
	f.protect(t, ids[3], "COMPLIANCE")
	f.protect(t, ids[4], "GOVERNANCE")
	protected := []int{1, 3, 4}
	for _, i := range protected {
		f.requireDeleteRefused(t, ids[i])
	}

	f.expire()
	f.assertVersions(t, ids[1], ids[3], ids[4], current)
	for _, i := range protected {
		f.assertReadable(t, ids[i], data[i])
	}
}

// Versions that aren't protected, or not anymore, must still expire.
func TestScannerNoncurrentUnprotectedExpires(t *testing.T) {
	b := newNoncurrentLockBackend(t)
	for _, lockEnabled := range []bool{true, false} {
		t.Run(fmt.Sprintf("unprotected/lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			nullOpts := f.nextOpts()
			nullOpts.Versioned = false
			null, _ := f.put(t, nullOpts)
			first, _ := f.put(t, f.nextOpts())
			second, _ := f.put(t, f.nextOpts())
			current, data := f.put(t, f.nextOpts())
			f.scan(t, 0, null, first, second)
			f.expire()
			f.assertVersions(t, current)
			f.assertReadable(t, current, data)
		})

		t.Run(fmt.Sprintf("delete markers/lock=%v", lockEnabled), func(t *testing.T) {
			f := b.newFixture(t, lockEnabled)
			version, _ := f.put(t, f.nextOpts())
			noncurrent := f.putMarker(t)
			// Another version, as a second marker isn't added on top of the first.
			next, _ := f.put(t, f.nextOpts())
			current := f.putMarker(t)
			f.scan(t, 0, version, noncurrent, next)
			f.expire()
			f.assertVersions(t, current)

			// Without other versions the current delete marker expires, too.
			f.scan(t, 0, current)
			f.expire()
			f.assertVersions(t)
		})
	}

	for _, mode := range []string{"COMPLIANCE", "GOVERNANCE"} {
		t.Run("expired "+mode, func(t *testing.T) {
			f := b.newFixture(t, true)
			opts := f.nextOpts()
			opts.UserDefined = map[string]string{
				strings.ToLower(xhttp.AmzObjectLockMode):            mode,
				strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): amztime.ISO8601Format(UTCNow().Add(-time.Hour)),
			}
			version, _ := f.put(t, opts)
			current, _ := f.put(t, f.nextOpts())
			f.scan(t, 0, version)
			f.expire()
			f.assertVersions(t, current)
		})
	}

	t.Run("legal hold OFF", func(t *testing.T) {
		f := b.newFixture(t, true)
		version, _ := f.put(t, f.nextOpts())
		current, _ := f.put(t, f.nextOpts())
		f.protect(t, version, "legal hold")
		f.scan(t, 0)
		f.s3OK(t, http.MethodPut, noncurrentLockObject, url.Values{"legal-hold": {""}, "versionId": {version}}, legalHoldOff)
		f.scan(t, 0, version)
		f.expire()
		f.assertVersions(t, current)
	})
}
