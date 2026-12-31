// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"math/bits"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	staleModeKey      = "x-amz-object-lock-mode"
	staleUntilKey     = "x-amz-object-lock-retain-until-date"
	staleHoldKey      = "x-amz-object-lock-legal-hold"
	staleRetentionKey = ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp
	staleHoldTimeKey  = ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp
	staleTagTimeKey   = ReservedMetadataPrefixLower + TaggingTimestamp
)

// staleTime returns a stored timestamp the given number of minutes after a
// fixed time.
func staleTime(minutes int) string {
	return time.Date(2026, 12, 1, 0, minutes, 0, 0, time.UTC).Format(time.RFC3339Nano)
}

func staleRetention(mode string, until time.Duration, updated string) map[string]string {
	m := map[string]string{staleModeKey: mode, staleUntilKey: amztime.ISO8601Format(UTCNow().Add(until).Truncate(time.Second))}
	if updated != "" {
		m[staleRetentionKey] = updated
	}
	return m
}

func staleHold(status, updated string) map[string]string {
	m := map[string]string{staleHoldKey: status}
	if updated != "" {
		m[staleHoldTimeKey] = updated
	}
	return m
}

func staleTags(tags, updated string) map[string]string {
	m := map[string]string{xhttp.AmzObjectTagging: tags}
	if updated != "" {
		m[staleTagTimeKey] = updated
	}
	return m
}

func staleMerge(ms ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, m := range ms {
		maps.Copy(merged, m)
	}
	return merged
}

// permuteCopies calls fn with every order of up to four copies, or with every
// rotation of more.
func permuteCopies(copies []map[string]string, fn func([]map[string]string)) {
	if len(copies) > 4 {
		for i := range copies {
			fn(append(slices.Clone(copies[i:]), copies[:i]...))
		}
		return
	}
	var permute func(k int)
	permute = func(k int) {
		if k == len(copies) {
			fn(slices.Clone(copies))
			return
		}
		for i := k; i < len(copies); i++ {
			copies[k], copies[i] = copies[i], copies[k]
			permute(k + 1)
			copies[k], copies[i] = copies[i], copies[k]
		}
	}
	permute(0)
}

// A version is protected if any copy says so, however few these are and
// whenever they were updated.
func TestFindFileInfoInQuorumLockState(t *testing.T) {
	repeat := func(n int, m map[string]string) (ms []map[string]string) {
		for range n {
			ms = append(ms, m)
		}
		return ms
	}
	var (
		none      = map[string]string{}
		offline   map[string]string
		gov       = staleRetention("GOVERNANCE", 24*time.Hour, staleTime(1))
		govLonger = staleRetention("GOVERNANCE", 48*time.Hour, staleTime(2))
		comp      = staleRetention("COMPLIANCE", time.Hour, staleTime(3))
		compSame  = staleMerge(gov, map[string]string{staleModeKey: "COMPLIANCE"})
		cleared   = map[string]string{staleModeKey: "", staleUntilKey: "", staleRetentionKey: staleTime(3)}
		holdOn    = staleHold("ON", staleTime(1))
		holdOff   = staleHold("OFF", staleTime(2))
		canonical = map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}
	)
	testCases := []struct {
		name         string
		copies       []map[string]string
		data, parity int
		want         map[string]string
	}{
		{name: "none", copies: repeat(4, none), want: none},
		{name: "all agree", copies: repeat(4, staleMerge(gov, holdOn)), want: staleMerge(gov, holdOn)},
		{name: "all cleared", copies: repeat(4, staleMerge(cleared, holdOff)), want: staleMerge(cleared, holdOff)},
		{name: "one missed setting", copies: append(repeat(3, staleMerge(gov, holdOn)), none), want: staleMerge(gov, holdOn)},
		{name: "one missed extension", copies: append(repeat(3, govLonger), gov), want: govLonger},
		{name: "one missed removal", copies: append(repeat(3, staleMerge(cleared, holdOff)), staleMerge(gov, holdOn)), want: staleMerge(gov, holdOn)},
		{name: "read quorum set", copies: []map[string]string{staleMerge(gov, holdOn), none, offline, offline}, want: staleMerge(gov, holdOn)},
		{name: "read quorum removed", copies: []map[string]string{staleMerge(cleared, holdOff), staleMerge(gov, holdOn), offline, offline}, want: staleMerge(gov, holdOn)},
		// Shown is the retention that ends last. The other is checked as well.
		{name: "governance longer", copies: append(repeat(3, comp), gov), want: gov},
		{name: "compliance longer", copies: []map[string]string{comp, staleRetention("GOVERNANCE", time.Minute, ""), none, none}, want: comp},
		{name: "same date", copies: []map[string]string{gov, compSame, gov, none}, want: compSame},
		{name: "canonical key", copies: []map[string]string{canonical, holdOff, none, none}, want: canonical},
		{name: "split", copies: []map[string]string{gov, holdOn, none, offline}, want: staleMerge(gov, holdOn)},
		{name: "EC 1+1", copies: []map[string]string{holdOff, holdOn}, data: 1, parity: 1, want: holdOn},
		{name: "EC 8+8", copies: append(repeat(15, holdOff), holdOn), data: 8, parity: 8, want: holdOn},
	}
	modTime := time.Unix(1603863445, 0)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data == 0 {
				tc.data, tc.parity = 2, 2
			}
			permuteCopies(tc.copies, func(copies []map[string]string) {
				metaArr := make([]FileInfo, len(copies))
				before := make([]map[string]string, len(copies))
				for i, m := range copies {
					if m == nil {
						continue
					}
					fi := newFileInfo("object", tc.data, tc.parity)
					fi.Erasure.Index = i + 1
					fi.ModTime = modTime
					fi.Size = 1
					fi.DataDir = "dir"
					fi.AddObjectPart(1, "", 1, 1, modTime, nil, nil)
					// Tags have no stricter value.
					fi.Metadata = staleMerge(m, staleTags(fmt.Sprintf("copy=%d", i), staleTime(i)), map[string]string{"etag": "abc"})
					metaArr[i] = fi
					before[i] = maps.Clone(fi.Metadata)
				}
				fi, err := findFileInfoInQuorum(t.Context(), metaArr, modTime, "", tc.data)
				if err != nil {
					t.Fatal(err)
				}
				// Everything else is from the first copy, as before.
				first := slices.IndexFunc(copies, func(m map[string]string) bool { return m != nil })
				want := staleMerge(tc.want, staleTags(fmt.Sprintf("copy=%d", first), staleTime(first)), map[string]string{"etag": "abc"})
				if !maps.Equal(fi.Metadata, want) || fi.Erasure.Index != first+1 {
					t.Errorf("order %v: got %v of copy %d, want %v of copy %d", copies, fi.Metadata, fi.Erasure.Index-1, want, first)
				}
				for i := range metaArr {
					if !maps.Equal(before[i], metaArr[i].Metadata) {
						t.Errorf("copy %d was modified", i)
					}
				}
			})
		})
	}
}

// Copies with different data directories are from different uploads. The data
// must be read from where the first copy says, as before.
func TestFindFileInfoInQuorumLockStateOtherUpload(t *testing.T) {
	modTime := time.Unix(1603863445, 0)
	reuploaded := staleMerge(staleRetention("COMPLIANCE", 48*time.Hour, ""), staleHold("ON", ""))
	outdated := staleMerge(staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1)), staleHold("OFF", staleTime(1)))
	for name, tc := range map[string]struct {
		copies []map[string]string
		want   map[string]string
	}{
		"read quorum": {[]map[string]string{reuploaded, outdated, nil, nil}, reuploaded},
		"majority":    {[]map[string]string{outdated, reuploaded, reuploaded, reuploaded}, reuploaded},
	} {
		t.Run(name, func(t *testing.T) {
			permuteCopies(tc.copies, func(copies []map[string]string) {
				metaArr := make([]FileInfo, len(copies))
				first := ""
				for i, m := range copies {
					if m == nil {
						continue
					}
					fi := newFileInfo("object", 2, 2)
					fi.Erasure.Index = i + 1
					fi.ModTime = modTime
					fi.DataDir = "old"
					if m[staleHoldKey] == "ON" {
						fi.DataDir = "new"
					}
					if first == "" {
						first = fi.DataDir
					}
					fi.Metadata = maps.Clone(m)
					metaArr[i] = fi
				}
				fi, err := findFileInfoInQuorum(t.Context(), metaArr, modTime, "", 2)
				if err != nil {
					t.Fatal(err)
				}
				if !maps.Equal(fi.Metadata, tc.want) {
					t.Errorf("order %v: got %v", copies, fi.Metadata)
				}
				if fi.DataDir != first {
					t.Errorf("order %v: data directory %q, want %q", copies, fi.DataDir, first)
				}
			})
		})
	}
}

// staleMetaFixture is a server whose drives can miss updates.
type staleMetaFixture struct {
	obj    ObjectLayer
	bucket string
	router http.Handler
	cred   auth.Credentials
}

func newStaleMetaFixture(t testing.TB) *staleMetaFixture {
	t.Helper()
	return newStaleMetaFixtureDrives(t, 4)
}

func newStaleMetaFixtureDrives(t testing.TB, drives int) *staleMetaFixture {
	t.Helper()
	resetTestGlobals()
	obj, dirs, err := prepareErasure(t.Context(), drives)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		obj.Shutdown(t.Context())
		removeRoots(dirs)
	})
	bucket, router, err := initAPIHandlerTest(t.Context(), obj, nil, MakeBucketOptions{LockEnabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	return &staleMetaFixture{obj: obj, bucket: bucket, router: router, cred: globalActiveCred}
}

// offline runs fn while the given drives are not connected.
func (f *staleMetaFixture) offline(fn func(), drives ...int) {
	staleMetaOffline(f.obj, fn, drives...)
}

func staleMetaOffline(obj ObjectLayer, fn func(), drives ...int) {
	sets := obj.(*erasureServerPools).serverPools[0]
	saved := sets.GetDisks(0)()
	set := func(online bool) {
		sets.erasureDisksMu.Lock()
		defer sets.erasureDisksMu.Unlock()
		for _, i := range drives {
			sets.erasureDisks[0][i] = nil
			if online {
				sets.erasureDisks[0][i] = saved[i]
			}
		}
	}
	set(false)
	defer set(true)
	fn()
}

func (f *staleMetaFixture) do(t testing.TB, method, object, query, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	sum := md5.Sum([]byte(body))
	headers = staleMerge(headers, map[string]string{"Content-Md5": base64.StdEncoding.EncodeToString(sum[:])})
	target := "http://127.0.0.1:9000/" + f.bucket
	if object != "" {
		target += "/" + object
	}
	req, err := newTestSignedRequestV4(method, target+query, int64(len(body)), strings.NewReader(body), f.cred.AccessKey, f.cred.SecretKey, headers)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	f.router.ServeHTTP(rec, req)
	return rec
}

func (f *staleMetaFixture) must(t testing.TB, method, object, query, body string, headers map[string]string) *httptest.ResponseRecorder {
	t.Helper()
	rec := f.do(t, method, object, query, body, headers)
	if rec.Code/100 != 2 {
		t.Fatalf("%s %s%s: HTTP %d: %s", method, object, query, rec.Code, rec.Body.String())
	}
	return rec
}

// staleHeader returns a response header. Some are set with a name that is not
// canonical, which Get doesn't find.
func staleHeader(rec *httptest.ResponseRecorder, name string) string {
	for k, v := range rec.Header() {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

func (f *staleMetaFixture) put(t testing.TB, object, data string, headers map[string]string) string {
	t.Helper()
	versionID := staleHeader(f.must(t, http.MethodPut, object, "", data, headers), xhttp.AmzVersionID)
	if versionID == "" {
		t.Fatal("no version ID")
	}
	return versionID
}

func staleRetentionXML(mode string, until time.Time) string {
	return fmt.Sprintf(`<Retention><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>`, mode, amztime.ISO8601Format(until))
}

const staleTaggingXML = `<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`

func staleHoldXML(status string) string {
	return fmt.Sprintf(`<LegalHold><Status>%s</Status></LegalHold>`, status)
}

// copies returns the lock and tag metadata stored on each drive.
func (f *staleMetaFixture) copies(t testing.TB, object, versionID string) (states []map[string]string) {
	t.Helper()
	for _, disk := range f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)() {
		fi, err := disk.ReadVersion(t.Context(), "", f.bucket, object, versionID, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		state := map[string]string{}
		for _, key := range []string{staleModeKey, staleUntilKey, staleRetentionKey, staleHoldKey, staleHoldTimeKey, xhttp.AmzObjectTagging, staleTagTimeKey} {
			if v := fi.Metadata[key]; v != "" {
				state[key] = v
			}
		}
		states = append(states, state)
	}
	return states
}

type staleUpdate struct {
	name string
	// headers of the initial PUT, and the update that a drive misses.
	initial   map[string]string
	update    func(t testing.TB, f *staleMetaFixture, object, query string)
	protected bool
	// Expected state. A removal that a drive missed has no effect.
	mode, hold string
	until      time.Time
}

func staleUpdates() []staleUpdate {
	now := UTCNow().Truncate(time.Second)
	retain := func(mode string, until time.Time) func(testing.TB, *staleMetaFixture, string, string) {
		return func(t testing.TB, f *staleMetaFixture, object, query string) {
			f.must(t, http.MethodPut, object, query+"&retention", staleRetentionXML(mode, until), nil)
		}
	}
	hold := func(status string) func(testing.TB, *staleMetaFixture, string, string) {
		return func(t testing.TB, f *staleMetaFixture, object, query string) {
			f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML(status), nil)
		}
	}
	retained := func(mode string, until time.Time) map[string]string {
		return map[string]string{xhttp.AmzObjectLockMode: mode, xhttp.AmzObjectLockRetainUntilDate: amztime.ISO8601Format(until)}
	}
	day := 24 * time.Hour
	return []staleUpdate{
		{name: "compliance", update: retain("COMPLIANCE", now.Add(4*day)), protected: true, mode: "COMPLIANCE", until: now.Add(4 * day)},
		{name: "governance", update: retain("GOVERNANCE", now.Add(4*day)), protected: true, mode: "GOVERNANCE", until: now.Add(4 * day)},
		{name: "extended", initial: retained("COMPLIANCE", now.Add(day)), update: retain("COMPLIANCE", now.Add(4*day)), protected: true, mode: "COMPLIANCE", until: now.Add(4 * day)},
		{name: "hold", update: hold("ON"), protected: true, hold: "ON"},
		{name: "hold-removed", initial: map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, update: hold("OFF"), protected: true, hold: "ON"},
	}
}

// Every Object Lock decision must see protection that was set, wherever the
// drive that missed it is. A removal that a drive missed has no effect.
func TestAPIObjectLockDriveMissedUpdate(t *testing.T) {
	f := newStaleMetaFixture(t)
	replicator := newSSEReplTestUser(t, f.bucket, "s3:PutObject", "s3:ReplicateObject")
	for _, tc := range staleUpdates() {
		for drive := range 4 {
			t.Run(fmt.Sprintf("%s/drive-%d", tc.name, drive), func(t *testing.T) {
				// Operations that are allowed change or remove the object, so
				// each gets its own then.
				var object, versionID, query string
				stale := func(op string) {
					if tc.protected && object != "" {
						return
					}
					object = fmt.Sprintf("%s-%d-%s", tc.name, drive, op)
					versionID = f.put(t, object, "data", tc.initial)
					query = "?versionId=" + versionID
					f.offline(func() { tc.update(t, f, object, query) }, drive)
				}
				exists := func(object, query string, want bool) {
					t.Helper()
					if got := f.do(t, http.MethodHead, object, query, "", nil).Code == http.StatusOK; got != want {
						t.Errorf("%s exists = %t, want %t", object, got, want)
					}
				}
				denied := func(what string, rec *httptest.ResponseRecorder, want bool) {
					t.Helper()
					if want && (rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "InvalidRequest") {
						t.Errorf("%s: HTTP %d %s, want 400 InvalidRequest", what, rec.Code, rec.Body.String())
					}
					if !want && rec.Code/100 != 2 {
						t.Errorf("%s: HTTP %d %s, want success", what, rec.Code, rec.Body.String())
					}
				}

				stale("read")
				if tc.mode != "" {
					var ret struct {
						Mode            string
						RetainUntilDate time.Time
					}
					rec := f.do(t, http.MethodGet, object, query+"&retention", "", nil)
					if err := xml.Unmarshal(rec.Body.Bytes(), &ret); err != nil || ret.Mode != tc.mode || !ret.RetainUntilDate.Equal(tc.until) {
						t.Errorf("GetObjectRetention: HTTP %d %+v, %v", rec.Code, ret, err)
					}
					// Not allowed for COMPLIANCE, nor for GOVERNANCE without bypass.
					denied("shorten retention", f.do(t, http.MethodPut, object, query+"&retention", staleRetentionXML(tc.mode, tc.until.Add(-24*time.Hour)), nil), true)
				}
				if tc.hold != "" {
					var hold struct{ Status string }
					rec := f.do(t, http.MethodGet, object, query+"&legal-hold", "", nil)
					if err := xml.Unmarshal(rec.Body.Bytes(), &hold); err != nil || hold.Status != tc.hold {
						t.Errorf("GetObjectLegalHold: HTTP %d %+v, %v", rec.Code, hold, err)
					}
				}
				head := f.must(t, http.MethodHead, object, query, "", nil).Header()
				if head.Get(xhttp.AmzObjectLockMode) != tc.mode || head.Get(xhttp.AmzObjectLockLegalHold) != tc.hold {
					t.Errorf("HEAD mode %q hold %q", head.Get(xhttp.AmzObjectLockMode), head.Get(xhttp.AmzObjectLockLegalHold))
				}
				if got := f.must(t, http.MethodGet, object, query, "", nil).Body.String(); got != "data" {
					t.Errorf("GET returned %q", got)
				}

				stale("delete")
				denied("DeleteObject", f.do(t, http.MethodDelete, object, query, "", nil), tc.protected)
				exists(object, query, tc.protected)

				stale("batch")
				rec := f.must(t, http.MethodPost, "", "?delete", fmt.Sprintf(`<Delete><Object><Key>%s</Key><VersionId>%s</VersionId></Object></Delete>`, object, versionID), nil)
				if got := strings.Contains(rec.Body.String(), "<Error>"); got != tc.protected {
					t.Errorf("DeleteObjects denied = %t, want %t: %s", got, tc.protected, rec.Body.String())
				}
				exists(object, query, tc.protected)

				// GOVERNANCE doesn't guard version overwrites by replication.
				if tc.mode != "GOVERNANCE" {
					stale("overwrite")
					denied("overwrite", putQueryReplicaRequest(t, f.router, "http://127.0.0.1:9000/"+f.bucket+"/"+object+query, []byte("replaced"), http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}, replicator), tc.protected)
				}

				// An unrelated update changes no copy's lock state.
				before := f.copies(t, object, versionID)
				f.must(t, http.MethodPut, object, query+"&tagging", staleTaggingXML, nil)
				for i, c := range f.copies(t, object, versionID) {
					want := staleMerge(before[i], map[string]string{xhttp.AmzObjectTagging: "a=b"})
					if !maps.Equal(c, want) {
						t.Errorf("after tagging drive %d has %v, want %v", i, c, want)
					}
				}
			})
		}
	}
}

// A successful update that protects a version is seen with any drives down that
// leave a read quorum, also if other drives missed it.
func TestAPIObjectLockDrivesOffline(t *testing.T) {
	const drives = 6
	f := newStaleMetaFixtureDrives(t, drives)
	for _, tc := range staleUpdates() {
		if tc.name == "hold-removed" {
			continue
		}
		// The write quorum is 4 of 6, and the read quorum 3.
		for missed := range 1 << drives {
			if bits.OnesCount(uint(missed)) != 2 {
				continue
			}
			object := fmt.Sprintf("%s-%d", tc.name, missed)
			query := "?versionId=" + f.put(t, object, "data", tc.initial)
			list := func(mask int) (l []int) {
				for i := range drives {
					if mask&(1<<i) != 0 {
						l = append(l, i)
					}
				}
				return l
			}
			f.offline(func() { tc.update(t, f, object, query) }, list(missed)...)
			for down := range 1 << drives {
				if bits.OnesCount(uint(down)) > 3 {
					continue
				}
				f.offline(func() {
					h := f.must(t, http.MethodGet, object, query, "", nil).Header()
					if h.Get(xhttp.AmzObjectLockMode) != tc.mode || h.Get(xhttp.AmzObjectLockLegalHold) != tc.hold ||
						tc.mode != "" && h.Get(xhttp.AmzObjectLockRetainUntilDate) != amztime.ISO8601Format(tc.until) {
						t.Errorf("%s missed by %v, down %v: mode %q hold %q", tc.name, list(missed), list(down), h.Get(xhttp.AmzObjectLockMode), h.Get(xhttp.AmzObjectLockLegalHold))
					}
					if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest {
						t.Errorf("%s missed by %v, down %v: DeleteObject: HTTP %d", tc.name, list(missed), list(down), rec.Code)
					}
				}, list(down)...)
			}
		}
	}
}

// snapshot returns the content of every file of object on every drive and the
// identity of its part files.
func (f *staleMetaFixture) snapshot(t testing.TB, object string) (files map[string]string, parts map[string]os.FileInfo) {
	t.Helper()
	files, parts = map[string]string{}, map[string]os.FileInfo{}
	for _, disk := range f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)() {
		err := filepath.WalkDir(pathJoin(disk.String(), f.bucket, object), func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] = string(b)
			if d.Name() != xlStorageFormatFile {
				if parts[path], err = os.Stat(path); err != nil {
					return err
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return files, parts
}

func (f *staleMetaFixture) heal(t testing.TB, object, versionID string, opts madmin.HealOpts) madmin.HealResultItem {
	t.Helper()
	res, err := f.obj.HealObject(t.Context(), f.bucket, object, versionID, opts)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func staleDriveStates(drives []madmin.HealDriveInfo) (states []string) {
	for _, d := range drives {
		states = append(states, d.State)
	}
	return states
}

// Healing doesn't decide which copy is right. It leaves intact copies alone, and
// doesn't report them.
func TestHealObjectKeepsLockState(t *testing.T) {
	f := newStaleMetaFixture(t)
	tagged := staleUpdate{name: "tags", initial: map[string]string{xhttp.AmzObjectTagging: "a=old"}, update: func(t testing.TB, f *staleMetaFixture, object, query string) {
		f.must(t, http.MethodPut, object, query+"&tagging", staleTaggingXML, nil)
	}}
	ok := slices.Repeat([]string{madmin.DriveStateOk}, 4)
	for _, tc := range append(staleUpdates(), tagged) {
		for drive := range 4 {
			for _, mode := range []madmin.HealScanMode{madmin.HealNormalScan, madmin.HealDeepScan} {
				for _, size := range []int{4, 300 << 10} {
					object := fmt.Sprintf("%s-%d-%d-%d", tc.name, drive, mode, size)
					versionID := f.put(t, object, strings.Repeat("data", size/4), tc.initial)
					query := "?versionId=" + versionID
					f.offline(func() { tc.update(t, f, object, query) }, drive)
					before, _ := f.snapshot(t, object)
					res := f.heal(t, object, versionID, madmin.HealOpts{ScanMode: mode, Remove: true})
					if got := staleDriveStates(res.Before.Drives); !slices.Equal(got, ok) {
						t.Errorf("%s: drive states %v", object, got)
					}
					if after, _ := f.snapshot(t, object); !maps.Equal(before, after) {
						t.Errorf("%s: healing changed files", object)
					}
					h := f.must(t, http.MethodGet, object, query, "", nil).Header()
					if h.Get(xhttp.AmzObjectLockMode) != tc.mode || h.Get(xhttp.AmzObjectLockLegalHold) != tc.hold {
						t.Errorf("%s: mode %q hold %q", object, h.Get(xhttp.AmzObjectLockMode), h.Get(xhttp.AmzObjectLockLegalHold))
					}
				}
			}
		}
	}
}

// Whole copies that healing writes get the strictest state of the readable ones,
// both for a drive that lost its copy and one with damaged data.
func TestHealObjectWritesStrictestLockState(t *testing.T) {
	f := newStaleMetaFixture(t)
	disks := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()
	expired := staleRetention("COMPLIANCE", -time.Hour, "")
	comp := staleRetention("COMPLIANCE", time.Hour, "")
	gov := staleRetention("GOVERNANCE", 48*time.Hour, "")
	for name, tc := range map[string]struct {
		one, other, want map[string]string
	}{
		"hold":                   {staleHold("ON", staleTime(1)), staleHold("OFF", staleTime(2)), staleHold("ON", staleTime(1))},
		"retention":              {gov, map[string]string{staleModeKey: "", staleUntilKey: "", staleRetentionKey: staleTime(2)}, gov},
		"compliance ends first":  {comp, gov, comp},
		"compliance has expired": {expired, gov, gov},
	} {
		for drive := range 4 {
			for _, lost := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/drive-%d/lost=%t", name, drive, lost), func(t *testing.T) {
					object := strings.ReplaceAll(fmt.Sprintf("%s-%d-%t", name, drive, lost), " ", "-")
					data := strings.Repeat("data", 75<<10)
					versionID := f.put(t, object, data, nil)
					f.update(t, object, versionID, tc.one, (drive+1)%4)
					f.update(t, object, versionID, tc.other, drive, (drive+2)%4, (drive+3)%4)
					want := f.copies(t, object, versionID)
					want[drive] = tc.want
					fi, err := disks[drive].ReadVersion(t.Context(), "", f.bucket, object, versionID, ReadOptions{})
					if err != nil {
						t.Fatal(err)
					}
					damage := pathJoin(disks[drive].String(), f.bucket, object)
					if !lost {
						damage = pathJoin(damage, fi.DataDir, "part.1")
					}
					if err = os.RemoveAll(damage); err != nil {
						t.Fatal(err)
					}
					f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					if _, err = os.Stat(damage); err != nil {
						t.Errorf("not healed: %v", err)
					}
					if got := f.copies(t, object, versionID); !slices.EqualFunc(got, want, maps.Equal[map[string]string]) {
						t.Errorf("got %v, want %v", got, want)
					}
				})
			}
		}
	}
}

// update changes the metadata of a version on some drives only.
func (f *staleMetaFixture) update(t testing.TB, object, versionID string, metadata map[string]string, drives ...int) {
	t.Helper()
	disks := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()
	for _, i := range drives {
		if err := disks[i].UpdateMetadata(t.Context(), f.bucket, object, FileInfo{VersionID: versionID, Metadata: metadata}, UpdateMetadataOpts{}); err != nil {
			t.Fatal(err)
		}
	}
}

// A failed update that only one drive has must not keep the version from being
// replicated, not even after healing.
func TestHealObjectFailedRetentionReplicates(t *testing.T) {
	f := newStaleMetaFixture(t)
	for drive := range 4 {
		object := fmt.Sprintf("object-%d", drive)
		versionID := f.put(t, object, "data", nil)
		f.update(t, object, versionID, staleRetention("GOVERNANCE", time.Hour, staleTime(1)), drive)
		f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
		oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, ObjectOptions{VersionID: versionID, Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		if opts, _, err := putReplicationOpts(t.Context(), "", oi); err != nil || opts.Mode != "GOVERNANCE" {
			t.Errorf("drive %d: mode %q, %v", drive, opts.Mode, err)
		}
	}
}

// Protection remains until a removal reaches all drives, or it is repeated.
func TestAPIObjectLockRemoval(t *testing.T) {
	bypass := map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"}
	hold := func(f *staleMetaFixture, object, query, status string) *httptest.ResponseRecorder {
		return f.do(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML(status), nil)
	}
	for _, kind := range []string{"hold", "retention"} {
		set := func(f *staleMetaFixture, object, query string) *httptest.ResponseRecorder {
			if kind == "hold" {
				return hold(f, object, query, "ON")
			}
			return f.do(t, http.MethodPut, object, query+"&retention", staleRetentionXML("GOVERNANCE", UTCNow().Add(time.Hour)), nil)
		}
		remove := func(f *staleMetaFixture, object, query string) *httptest.ResponseRecorder {
			if kind == "hold" {
				return hold(f, object, query, "OFF")
			}
			return f.do(t, http.MethodPut, object, query+"&retention", "<Retention></Retention>", bypass)
		}
		for _, tc := range []struct {
			name      string
			drives    int
			setMissed []int // drives that are offline when the protection is set
			offline   []int // and when it is removed
			fails     bool
		}{
			{"one drive offline", 4, nil, []int{0}, false},
			{"no write quorum", 4, nil, []int{0, 1}, true},
			{"no write quorum of two drives", 2, nil, []int{0}, true},
			// The drive that missed the protection and the ones that the failed
			// removal reached are a write quorum.
			{"failed after a missed update", 4, []int{0}, []int{0, 1}, true},
		} {
			for shift := range tc.drives {
				t.Run(fmt.Sprintf("%s/%s/shift-%d", kind, tc.name, shift), func(t *testing.T) {
					f := newStaleMetaFixtureDrives(t, tc.drives)
					rotate := func(drives []int) (r []int) {
						for _, d := range drives {
							r = append(r, (d+shift)%tc.drives)
						}
						return r
					}
					versionID := f.put(t, "object", "data", nil)
					query := "?versionId=" + versionID
					f.offline(func() {
						if rec := set(f, "object", query); rec.Code != http.StatusOK {
							t.Fatalf("set: HTTP %d %s", rec.Code, rec.Body)
						}
					}, rotate(tc.setMissed)...)
					f.offline(func() {
						if rec := remove(f, "object", query); (rec.Code != http.StatusOK) != tc.fails {
							t.Fatalf("remove: HTTP %d %s", rec.Code, rec.Body)
						}
					}, rotate(tc.offline)...)
					protected := func(when string) {
						t.Helper()
						if rec := f.do(t, http.MethodDelete, "object", query, "", nil); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "InvalidRequest" {
							t.Fatalf("%s: DeleteObject: HTTP %d %s, want 400 InvalidRequest", when, rec.Code, rec.Body)
						}
					}
					protected("before heal")
					before, _ := f.snapshot(t, "object")
					f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					if after, _ := f.snapshot(t, "object"); !maps.Equal(before, after) {
						t.Error("healing changed files")
					}
					protected("after heal")
					if rec := remove(f, "object", query); rec.Code != http.StatusOK {
						t.Fatalf("second removal: HTTP %d %s", rec.Code, rec.Body)
					}
					f.must(t, http.MethodDelete, "object", query, "", nil)
				})
			}
		}
	}
}

// Copies that are all the same behave as they did when only the first one was
// used.
func TestAPIObjectLockSameCopies(t *testing.T) {
	f := newStaleMetaFixture(t)
	bypass := map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"}
	now := UTCNow().Truncate(time.Second)
	retained := func(mode string) map[string]string {
		return map[string]string{xhttp.AmzObjectLockMode: mode, xhttp.AmzObjectLockRetainUntilDate: amztime.ISO8601Format(now.Add(24 * time.Hour))}
	}
	const denied = http.StatusBadRequest
	for i, tc := range []struct {
		headers map[string]string
		// Status of PutObjectRetention with GOVERNANCE for a shorter time and
		// COMPLIANCE for a longer one, and of DeleteObject, each without and with
		// bypass. Expected copies are those of the last one that succeeded.
		shorten, extend, remove [2]int
	}{
		{nil, [2]int{200, 200}, [2]int{200, 200}, [2]int{204, 0}},
		{retained("GOVERNANCE"), [2]int{denied, 200}, [2]int{denied, 200}, [2]int{denied, 204}},
		{retained("COMPLIANCE"), [2]int{denied, denied}, [2]int{200, 200}, [2]int{denied, denied}},
		{map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, [2]int{200, 200}, [2]int{200, 200}, [2]int{denied, denied}},
	} {
		for j, headers := range []map[string]string{nil, bypass} {
			for op, want := range map[string]int{"shorten": tc.shorten[j], "extend": tc.extend[j], "remove": tc.remove[j]} {
				if want == 0 {
					continue
				}
				object := fmt.Sprintf("object-%d-%d-%s", i, j, op)
				versionID := f.put(t, object, "data", tc.headers)
				query := "?versionId=" + versionID
				state := f.copies(t, object, versionID)[0]
				var got int
				switch op {
				case "shorten":
					got = f.do(t, http.MethodPut, object, query+"&retention", staleRetentionXML("GOVERNANCE", now.Add(time.Hour)), headers).Code
					if got == http.StatusOK {
						state = staleMerge(state, map[string]string{staleModeKey: "GOVERNANCE", staleUntilKey: amztime.ISO8601Format(now.Add(time.Hour))})
					}
				case "extend":
					got = f.do(t, http.MethodPut, object, query+"&retention", staleRetentionXML("COMPLIANCE", now.Add(48*time.Hour)), headers).Code
					if got == http.StatusOK {
						state = staleMerge(state, map[string]string{staleModeKey: "COMPLIANCE", staleUntilKey: amztime.ISO8601Format(now.Add(48 * time.Hour))})
					}
				case "remove":
					got = f.do(t, http.MethodDelete, object, query, "", headers).Code
				}
				if got != want {
					t.Errorf("%s: HTTP %d, want %d", object, got, want)
				}
				if got == http.StatusNoContent {
					continue
				}
				f.must(t, http.MethodPut, object, query+"&tagging", staleTaggingXML, nil)
				state[xhttp.AmzObjectTagging] = "a=b"
				for d, c := range f.copies(t, object, versionID) {
					delete(c, staleRetentionKey)
					if !maps.Equal(c, state) {
						t.Errorf("%s: drive %d has %v, want %v", object, d, c, state)
					}
				}
				h := f.must(t, http.MethodHead, object, query, "", nil).Header()
				if h.Get(xhttp.AmzObjectLockMode) != state[staleModeKey] || h.Get(xhttp.AmzObjectLockRetainUntilDate) != state[staleUntilKey] || h.Get(xhttp.AmzObjectLockLegalHold) != state[staleHoldKey] {
					t.Errorf("%s: HEAD %v, want %v", object, h, state)
				}
			}
		}
	}
}

// staleUpdateOps are updates that aren't meant to change the lock state. Each is
// based on what was read before, without the lock for writing.
func staleUpdateOps(t *testing.T, f *staleMetaFixture) map[string]func(oi ObjectInfo) {
	copyTo := func(oi ObjectInfo, modTime time.Time) {
		oi = oi.Clone()
		oi.metadataOnly = true
		oi.UserDefined["x-amz-meta-updated"] = "true"
		opts := ObjectOptions{VersionID: oi.VersionID}
		dstOpts := ObjectOptions{VersionID: oi.VersionID, MTime: modTime}
		if _, err := f.obj.CopyObject(t.Context(), oi.Bucket, oi.Name, oi.Bucket, oi.Name, oi, opts, dstOpts); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]func(oi ObjectInfo){
		"tags": func(oi ObjectInfo) {
			f.must(t, http.MethodPut, oi.Name, "?versionId="+oi.VersionID+"&tagging", staleTaggingXML, nil)
		},
		// Like the replication status.
		"metadata": func(oi ObjectInfo) {
			opts := ObjectOptions{VersionID: oi.VersionID, Versioned: true}
			opts.EvalMetadataFn = func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
				oi.UserDefined["x-amz-meta-updated"] = "true"
				return ReplicateDecision{}, nil
			}
			if _, err := f.obj.PutObjectMetadata(t.Context(), oi.Bucket, oi.Name, opts); err != nil {
				t.Fatal(err)
			}
		},
		"restore request": func(oi ObjectInfo) { copyTo(oi, oi.ModTime) },
		"key rotation":    func(oi ObjectInfo) { copyTo(oi, time.Time{}) },
	}
}

// An update that has nothing to do with the lock state must not write a state
// that was read before to other drives.
func TestObjectLockUnrelatedUpdate(t *testing.T) {
	f := newStaleMetaFixture(t)
	for name, op := range staleUpdateOps(t, f) {
		for stale := range 4 {
			for down := range 4 {
				if stale == down {
					continue
				}
				// The other drive is back either before the update, or after it.
				for _, back := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/stale-%d/down-%d/back=%t", name, stale, down, back), func(t *testing.T) {
						object := strings.ReplaceAll(fmt.Sprintf("%s-%d-%d-%t", name, stale, down, back), " ", "-")
						versionID := f.put(t, object, "data", staleMerge(map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}))
						query := "?versionId=" + versionID
						remove := func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil) }
						f.offline(remove, stale)
						before := f.copies(t, object, versionID)
						var oi ObjectInfo
						f.offline(func() {
							var err error
							if oi, err = f.obj.GetObjectInfo(t.Context(), f.bucket, object, ObjectOptions{VersionID: versionID, Versioned: true}); err != nil {
								t.Fatal(err)
							}
							if !back {
								op(oi)
							}
						}, down)
						if back {
							op(oi)
						}
						for i, c := range f.copies(t, object, versionID) {
							if c[staleHoldKey] != before[i][staleHoldKey] || c[staleHoldTimeKey] != before[i][staleHoldTimeKey] {
								t.Errorf("drive %d has %v, had %v", i, c, before[i])
							}
						}
						// The drive that missed the removal still protects the version.
						f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
						if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest {
							t.Errorf("DeleteObject: HTTP %d", rec.Code)
						}
						remove()
						f.must(t, http.MethodDelete, object, query, "", nil)
					})
				}
			}
		}
	}
}

// Setting a state that already applies writes it to all drives.
func TestObjectLockSetAgain(t *testing.T) {
	f := newStaleMetaFixture(t)
	until := UTCNow().Add(24 * time.Hour).Truncate(time.Second)
	state := staleMerge(staleHold("ON", staleTime(1)), staleTags("a=b", ""), map[string]string{staleModeKey: "GOVERNANCE", staleUntilKey: amztime.ISO8601Format(until), staleRetentionKey: staleTime(1)})
	for drive := range 4 {
		object := fmt.Sprintf("object-%d", drive)
		versionID := f.put(t, object, "data", nil)
		query := "?versionId=" + versionID
		f.update(t, object, versionID, state, drive)
		f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("ON"), nil)
		f.must(t, http.MethodPut, object, query+"&retention", staleRetentionXML("GOVERNANCE", until), nil)
		f.must(t, http.MethodPut, object, query+"&tagging", staleTaggingXML, nil)
		for i, c := range f.copies(t, object, versionID) {
			for _, key := range []string{staleHoldKey, staleModeKey, staleUntilKey, xhttp.AmzObjectTagging} {
				if c[key] != state[key] {
					t.Errorf("drive %d has %s = %q, want %q", i, key, c[key], state[key])
				}
			}
		}
	}
}

// slowDisk doesn't return versions until release is closed.
type slowDisk struct {
	StorageAPI
	release <-chan struct{}
}

func (d slowDisk) ReadVersion(ctx context.Context, origvolume, volume, path, versionID string, opts ReadOptions) (FileInfo, error) {
	<-d.release
	return d.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
}

// GET and HEAD must not return before the drives that protect the version have
// responded. A failed removal may be on all that respond first.
func TestAPIObjectLockSlowDrives(t *testing.T) {
	const drives, removed = 16, 9
	f := newStaleMetaFixtureDrives(t, drives)
	saved := globalStorageClass.GetParityForSC(storageclass.RRS)
	globalStorageClass.Update(storageclass.Config{Standard: storageclass.StorageClass{Parity: 8}, RRS: storageclass.StorageClass{Parity: 4}})
	t.Cleanup(func() {
		globalStorageClass.Update(storageclass.Config{Standard: storageclass.StorageClass{Parity: 8}, RRS: storageclass.StorageClass{Parity: saved}})
	})
	versionID := f.put(t, "object", "", map[string]string{xhttp.AmzStorageClass: storageclass.RRS, xhttp.AmzObjectLockLegalHold: "ON"})
	f.update(t, "object", versionID, staleHold("OFF", staleTime(1)), 0, 1, 2, 3, 4, 5, 6, 7, 8)

	sets := f.obj.(*erasureServerPools).serverPools[0]
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		release := make(chan struct{})
		disks := slices.Clone(sets.GetDisks(0)())
		sets.erasureDisksMu.Lock()
		for i := removed; i < drives; i++ {
			sets.erasureDisks[0][i] = slowDisk{disks[i], release}
		}
		sets.erasureDisksMu.Unlock()
		timer := time.AfterFunc(300*time.Millisecond, func() { close(release) })
		if got := f.must(t, method, "object", "?versionId="+versionID, "", nil).Header().Get(xhttp.AmzObjectLockLegalHold); got != "ON" {
			t.Errorf("%s: legal hold %q, want ON", method, got)
		}
		if timer.Stop() {
			close(release)
		}
		sets.erasureDisksMu.Lock()
		copy(sets.erasureDisks[0], disks)
		sets.erasureDisksMu.Unlock()
	}
}

// staleNTPServer responds with the time in offset from now, or not at all if
// that is zero, and counts the queries.
func staleNTPServer(t *testing.T, offset time.Duration) (addr string, queries *atomic.Int32) {
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	queries = new(atomic.Int32)
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := conn.ReadFrom(buf)
			if err != nil {
				return
			}
			queries.Add(1)
			if offset == 0 || n < 48 {
				continue
			}
			now := time.Now().Add(offset)
			stamp := uint64(now.Unix()+2208988800)<<32 | uint64(now.Nanosecond())<<32/1e9
			resp := make([]byte, 48)
			resp[0], resp[1] = 4<<3|4, 1 // version 4, server, stratum 1
			copy(resp[24:32], buf[40:48])
			for _, at := range []int{16, 32, 40} { // reference, receive, transmit
				binary.BigEndian.PutUint64(resp[at:], stamp)
			}
			conn.WriteTo(resp, from)
		}
	}()
	return conn.LocalAddr().String(), queries
}

// staleChild runs the calling test in a child process with an environment
// variable, as MINIO_NTP_SERVER is only read at start.
func staleChild(t *testing.T, env string) {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+strings.ReplaceAll(t.Name(), "/", "$/^")+"$", "-test.v")
	cmd.Env = append(os.Environ(), staleChildEnv+"=1", env)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("%v\n%s", err, out)
	}
}

const staleChildEnv = "_GRANARY_TEST_CHILD"

// Copies may have a COMPLIANCE retention that ends before a GOVERNANCE one. Both
// must allow a change, at the time of the NTP server, whatever the local time.
func TestAPIObjectLockBothRetentionModes(t *testing.T) {
	for name, offset := range map[string]time.Duration{"local-ahead": -2 * time.Hour, "local-behind": 2 * time.Hour} {
		t.Run(name, func(t *testing.T) {
			if os.Getenv(staleChildEnv) == "" {
				addr, queries := staleNTPServer(t, offset)
				staleChild(t, "MINIO_NTP_SERVER="+addr)
				if queries.Load() == 0 {
					t.Error("the NTP server wasn't used")
				}
				return
			}
			f := newStaleMetaFixture(t)
			// Expired by one clock only.
			comp := staleRetention("COMPLIANCE", offset/2, "")
			gov := staleRetention("GOVERNANCE", 48*time.Hour, "")
			bypass := map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"}
			// Going by the NTP server, COMPLIANCE is in force or GOVERNANCE is all
			// that is left, which can be bypassed.
			headers, wantBypass := bypass, http.StatusBadRequest
			if offset > 0 {
				headers, wantBypass = nil, http.StatusNoContent
			}
			for drive := range 4 {
				object := fmt.Sprintf("object-%d", drive)
				versionID := f.put(t, object, "data", nil)
				query := "?versionId=" + versionID
				f.update(t, object, versionID, comp, drive, (drive+1)%4)
				f.update(t, object, versionID, gov, (drive+2)%4, (drive+3)%4)
				for _, xml := range []string{staleRetentionXML("GOVERNANCE", UTCNow().Add(24*time.Hour)), "<Retention></Retention>"} {
					if rec := f.do(t, http.MethodPut, object, query+"&retention", xml, headers); rec.Code != http.StatusBadRequest {
						t.Errorf("PutObjectRetention: HTTP %d, want 400", rec.Code)
					}
				}
				rec := f.must(t, http.MethodPost, "", "?delete", fmt.Sprintf(`<Delete><Object><Key>%s</Key><VersionId>%s</VersionId></Object></Delete>`, object, versionID), headers)
				if !strings.Contains(rec.Body.String(), "<Error>") {
					t.Errorf("DeleteObjects: %s", rec.Body)
				}
				if rec := f.do(t, http.MethodDelete, object, query, "", headers); rec.Code != http.StatusBadRequest {
					t.Errorf("DeleteObject: HTTP %d, want 400", rec.Code)
				}
				if rec := f.do(t, http.MethodDelete, object, query, "", bypass); rec.Code != wantBypass {
					t.Errorf("DeleteObject with bypass: HTTP %d, want %d", rec.Code, wantBypass)
				}
			}
		})
	}
}

// With MINIO_NTP_SERVER set, reads must not ask the server for the time. It may
// be unreachable, and each query takes seconds then.
func TestObjectLockReadsDoNotQueryNTP(t *testing.T) {
	if os.Getenv(staleChildEnv) == "" {
		addr, queries := staleNTPServer(t, 0)
		staleChild(t, "MINIO_NTP_SERVER="+addr)
		if n := queries.Load(); n != 0 {
			t.Errorf("%d NTP queries", n)
		}
		return
	}
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	f.update(t, "object", versionID, staleRetention("COMPLIANCE", time.Hour, ""), 0, 1)
	f.update(t, "object", versionID, staleRetention("GOVERNANCE", 48*time.Hour, ""), 2, 3)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if got := f.must(t, method, "object", "?versionId="+versionID, "", nil).Header().Get(xhttp.AmzObjectLockMode); got != "GOVERNANCE" {
			t.Errorf("%s: mode %q, want the one that ends last", method, got)
		}
	}
}

// Differences that are not a missed lock or tag update are left alone.
func TestHealObjectKeepsLegitimateDifferences(t *testing.T) {
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
	f.update(t, "object", versionID, map[string]string{
		ReservedMetadataPrefixLower + ReplicationStatus:    "arn:minio:replication::1:b=PENDING;",
		ReservedMetadataPrefixLower + ReplicationTimestamp: staleTime(1),
		xhttp.AmzRestore: ongoingRestoreObj().String(),
		// Removed tags and never having had any are the same.
		xhttp.AmzObjectTagging: "",
		staleModeKey:           "",
		staleUntilKey:          "",
	}, 0)
	before, _ := f.snapshot(t, "object")
	res := f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealDeepScan})
	if after, _ := f.snapshot(t, "object"); !maps.Equal(before, after) {
		t.Errorf("healing changed files: %v", staleDriveStates(res.Before.Drives))
	}
	// Delete markers have no lock state.
	marker := staleHeader(f.must(t, http.MethodDelete, "object", "", "", nil), xhttp.AmzVersionID)
	res = f.heal(t, "object", marker, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	if got := staleDriveStates(res.Before.Drives); slices.Contains(got, madmin.DriveStateMissing) {
		t.Errorf("delete marker states %v", got)
	}
}

// Reads keep working for every way object data is stored.
func TestAPIObjectLockDriveMissedUpdateDataLayouts(t *testing.T) {
	type layout struct {
		name  string
		setup func(t *testing.T)
		size  int
		parts int
	}
	const mib = 1 << 20
	for _, l := range []layout{
		{name: "empty"},
		{name: "inline", size: 1000},
		{name: "part", size: 300 << 10},
		{name: "multipart", size: 5*mib + 100, parts: 2},
		{name: "encrypted-inline", size: 1000, setup: enableEncryption},
		{name: "encrypted", size: 300 << 10, setup: enableEncryption},
		{name: "compressed", size: mib, setup: func(t *testing.T) { enableCompression(t, false, []string{"text/*"}, []string{".txt"}) }},
		{name: "compressed-encrypted", size: mib, setup: func(t *testing.T) { enableCompression(t, true, []string{"text/*"}, []string{".txt"}) }},
	} {
		t.Run(l.name, func(t *testing.T) {
			f := newStaleMetaFixture(t)
			resetCompressEncryption()
			t.Cleanup(resetCompressEncryption)
			if l.setup != nil {
				l.setup(t)
			}
			data := strings.Repeat("0123456789", l.size/10+1)[:l.size]
			for drive := range 4 {
				object := fmt.Sprintf("object-%d.txt", drive)
				var versionID string
				if l.parts == 0 {
					versionID = f.put(t, object, data, nil)
				} else {
					var init struct {
						UploadID string `xml:"UploadId"`
					}
					if err := xml.Unmarshal(f.must(t, http.MethodPost, object, "?uploads", "", nil).Body.Bytes(), &init); err != nil {
						t.Fatal(err)
					}
					body := "<CompleteMultipartUpload>"
					for i, part := range []string{data[:5*mib], data[5*mib:]} {
						etag := staleHeader(f.must(t, http.MethodPut, object, fmt.Sprintf("?partNumber=%d&uploadId=%s", i+1, init.UploadID), part, nil), "ETag")
						body += fmt.Sprintf("<Part><PartNumber>%d</PartNumber><ETag>%s</ETag></Part>", i+1, etag)
					}
					versionID = staleHeader(f.must(t, http.MethodPost, object, "?uploadId="+init.UploadID, body+"</CompleteMultipartUpload>", nil), xhttp.AmzVersionID)
				}
				query := "?versionId=" + versionID
				f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("ON"), nil) }, drive)
				check := func(when string) {
					t.Helper()
					for _, q := range []string{query, ""} {
						rec := f.must(t, http.MethodGet, object, q, "", nil)
						if rec.Body.String() != data {
							t.Errorf("drive %d %s: GET %q returned %d bytes, want %d", drive, when, q, rec.Body.Len(), len(data))
						}
						if got := rec.Header().Get(xhttp.AmzObjectLockLegalHold); got != "ON" {
							t.Errorf("drive %d %s: legal hold = %q", drive, when, got)
						}
					}
				}
				check("before heal")
				f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealDeepScan})
				check("after heal")
				// Read with other drives than the corrected one missing.
				f.offline(func() { check("degraded") }, (drive+1)%4, (drive+2)%4)
			}
			for _, q := range []string{"?list-type=2", "?versions"} {
				if body := f.must(t, http.MethodGet, "", q, "", nil).Body.String(); strings.Count(body, "<Key>") != 4 {
					t.Errorf("list %s: %s", q, body)
				}
			}
		})
	}
}

// A rebalance that was stopped may leave the same version with another data
// directory on some drives. Their data must keep being read from there.
func TestStaleLockStateDifferentDataDir(t *testing.T) {
	f := newStaleMetaFixture(t)
	data := strings.Repeat("0123456789", 30<<10)
	disks := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()
	for staleDrive := range 4 {
		for other := range 4 {
			object := fmt.Sprintf("object-%d-%d", staleDrive, other)
			versionID := f.put(t, object, data, nil)
			fi, err := disks[other].ReadVersion(t.Context(), "", f.bucket, object, versionID, ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			dir := pathJoin(disks[other].String(), f.bucket, object)
			dataDir := mustGetUUID()
			if err = os.Rename(pathJoin(dir, fi.DataDir), pathJoin(dir, dataDir)); err != nil {
				t.Fatal(err)
			}
			fi.DataDir = dataDir
			if err = disks[other].WriteMetadata(t.Context(), "", f.bucket, object, fi); err != nil {
				t.Fatal(err)
			}
			query := "?versionId=" + versionID
			f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("ON"), nil) }, staleDrive)
			for _, when := range []string{"before", "after"} {
				rec := f.must(t, http.MethodGet, object, query, "", nil)
				if rec.Body.String() != data || rec.Header().Get(xhttp.AmzObjectLockLegalHold) != "ON" {
					t.Errorf("stale %d, other %d: %s heal GET returned %d bytes, hold %q", staleDrive, other, when, rec.Body.Len(), rec.Header().Get(xhttp.AmzObjectLockLegalHold))
				}
				// Healing gives up if the first drive is the odd one.
				if _, err := f.obj.HealObject(t.Context(), f.bucket, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan}); err != nil && other != 0 {
					t.Errorf("stale %d, other %d: heal: %v", staleDrive, other, err)
				}
			}
		}
	}
}

// Transitioned and restored versions stay protected, and keep their remote
// object.
func TestStaleLockStateTransitioned(t *testing.T) {
	for _, restored := range []bool{false, true} {
		for drive := range 4 {
			t.Run(fmt.Sprintf("restored=%t/drive-%d", restored, drive), func(t *testing.T) {
				f := newTierExpiryFixture(t, true, "")
				if err := newTestConfig(globalMinioDefaultRegion, f.obj); err != nil {
					t.Fatal(err)
				}
				f.configure(t, versioning.Enabled, "")
				const data = "transitioned data"
				oi := f.transition(t, f.put(t, data, time.Hour))
				if restored {
					opts := f.opts(oi.VersionID)
					opts.Transition.RestoreRequest = &RestoreObjectRequest{Days: 1}
					opts.Transition.RestoreExpiry = lifecycle.ExpectedExpiryTime(UTCNow(), 1)
					if err := f.obj.RestoreTransitionedObject(t.Context(), oi.Bucket, oi.Name, opts); err != nil {
						t.Fatal(err)
					}
				}
				staleMetaOffline(f.obj, func() {
					opts := f.opts(oi.VersionID)
					opts.EvalMetadataFn = func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
						maps.Copy(oi.UserDefined, staleHold("ON", staleTime(1)))
						return ReplicateDecision{}, nil
					}
					if _, err := f.obj.PutObjectMetadata(t.Context(), oi.Bucket, oi.Name, opts); err != nil {
						t.Fatal(err)
					}
				}, drive)
				check := func(when string) {
					t.Helper()
					gr, err := f.obj.GetObjectNInfo(t.Context(), oi.Bucket, oi.Name, nil, http.Header{}, f.opts(oi.VersionID))
					if err != nil {
						t.Fatal(when, err)
					}
					defer gr.Close()
					var got bytes.Buffer
					if _, err = io.Copy(&got, gr); err != nil || got.String() != data {
						t.Errorf("%s: read %q, %v", when, got.String(), err)
					}
					if gr.ObjInfo.UserDefined[staleHoldKey] != "ON" {
						t.Errorf("%s: legal hold = %q", when, gr.ObjInfo.UserDefined[staleHoldKey])
					}
					if gr.ObjInfo.TransitionedObject.Name != oi.TransitionedObject.Name || gr.ObjInfo.RestoreExpires.IsZero() == restored {
						t.Errorf("%s: transition %+v, restore expiry %v", when, gr.ObjInfo.TransitionedObject, gr.ObjInfo.RestoreExpires)
					}
				}
				check("before heal")
				res, err := f.obj.HealObject(t.Context(), oi.Bucket, oi.Name, oi.VersionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
				if err != nil {
					t.Fatal(err)
				}
				if got := staleDriveStates(res.Before.Drives); slices.Contains(got, madmin.DriveStateMissing) {
					t.Errorf("heal: %v", got)
				}
				check("after heal")
			})
		}
	}
}

// Versions in the old xl.json format have no in-place updates, but may have
// been created with a lock.
func TestFindFileInfoInQuorumLegacyFormat(t *testing.T) {
	modTime := time.Unix(1603863445, 0)
	metaArr := make([]FileInfo, 4)
	for i := range metaArr {
		fi := newFileInfo("object", 2, 2)
		fi.Erasure.Index = i + 1
		fi.ModTime = modTime
		fi.XLV1 = true
		fi.Metadata = map[string]string{"X-Amz-Object-Lock-Mode": "GOVERNANCE", "X-Amz-Object-Lock-Retain-Until-Date": "2099-01-01T00:00:00.000Z"}
		metaArr[i] = fi
	}
	fi, err := findFileInfoInQuorum(t.Context(), metaArr, modTime, "", 2)
	if err != nil || !fi.XLV1 || !maps.Equal(fi.Metadata, metaArr[0].Metadata) {
		t.Fatalf("got %+v, %v", fi, err)
	}
}

// The read path, with all copies equal and with a stale one.
func BenchmarkFindFileInfoInQuorum(b *testing.B) {
	modTime := time.Unix(1603863445, 0)
	for _, drives := range []int{4, 16} {
		for _, stale := range []bool{false, true} {
			b.Run(fmt.Sprintf("drives=%d/stale=%t", drives, stale), func(b *testing.B) {
				metaArr := make([]FileInfo, drives)
				for i := range metaArr {
					fi := newFileInfo("object", drives/2, drives/2)
					fi.Erasure.Index = i + 1
					fi.ModTime = modTime
					fi.Size = 1
					fi.AddObjectPart(1, "", 1, 1, modTime, nil, nil)
					fi.Metadata = map[string]string{"etag": "abc", "content-type": "text/plain", "x-amz-meta-a": "b"}
					if !stale || i > 0 {
						maps.Copy(fi.Metadata, staleMerge(staleRetention("GOVERNANCE", time.Hour, staleTime(1)), staleTags("a=b", "")))
					}
					metaArr[i] = fi
				}
				b.ReportAllocs()
				for b.Loop() {
					if _, err := findFileInfoInQuorum(b.Context(), metaArr, modTime, "", drives/2); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}

// rotate rewrites the metadata of a version like a key rotation, which changes
// its modification time.
func (f *staleMetaFixture) rotate(t *testing.T, object, versionID string) {
	t.Helper()
	oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, ObjectOptions{VersionID: versionID, Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	staleUpdateOps(t, f)["key rotation"](oi)
}

// A drive that missed a key rotation has a copy with another modification time.
// It is not used to read the version, but protects it like any other copy.
func TestObjectLockCopyMissedRotation(t *testing.T) {
	bypass := map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"}
	for _, kind := range []string{"legal-hold", "retention"} {
		set, remove, key, want := staleHoldXML("ON"), staleHoldXML("OFF"), staleHoldKey, "ON"
		if kind == "retention" {
			set, remove, key, want = staleRetentionXML("GOVERNANCE", UTCNow().Add(24*time.Hour)), "<Retention></Retention>", staleModeKey, "GOVERNANCE"
		}
		for _, size := range []int{4, 300 << 10} {
			for drive := range 4 {
				t.Run(fmt.Sprintf("%s/size-%d/drive-%d", kind, size, drive), func(t *testing.T) {
					f := newStaleMetaFixture(t)
					data := strings.Repeat("data", size/4)
					// outdated returns a version whose drive misses the rotation,
					// and before it an update.
					outdated := func(object, initial, missed string) (versionID, query string) {
						versionID = f.put(t, object, data, nil)
						query = "?versionId=" + versionID
						if initial != "" {
							f.must(t, http.MethodPut, object, query+"&"+kind, initial, nil)
						}
						f.offline(func() {
							if missed != "" {
								f.must(t, http.MethodPut, object, query+"&"+kind, missed, bypass)
							}
							f.rotate(t, object, versionID)
						}, drive)
						return versionID, query
					}
					protected := func(when, object, query string) {
						t.Helper()
						for _, q := range []string{query, ""} {
							rec := f.must(t, http.MethodGet, object, q, "", nil)
							if got := rec.Header().Get(http.CanonicalHeaderKey(key)); got != want || rec.Body.String() != data {
								t.Errorf("%s: GET %q: %s = %q, want %q, %d bytes", when, q, key, got, want, rec.Body.Len())
							}
						}
						if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest {
							t.Errorf("%s: DeleteObject: HTTP %d, want 400", when, rec.Code)
						}
					}

					versionID, query := outdated("healed", set, remove)
					protected("before heal", "healed", query)
					f.heal(t, "healed", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					protected("after heal", "healed", query)

					// An explicit change is written to all copies, but nothing
					// else to the outdated one.
					versionID, query = outdated("removed", set, remove)
					modTime := f.modTimes(t, "removed", versionID)
					f.must(t, http.MethodPut, "removed", query+"&"+kind, remove, bypass)
					for i, c := range f.copies(t, "removed", versionID) {
						if c[key] == want {
							t.Errorf("drive %d still has %v", i, c)
						}
					}
					if got := f.modTimes(t, "removed", versionID); !slices.Equal(got, modTime) || got[drive].Equal(got[(drive+1)%4]) {
						t.Errorf("modification times %v, had %v", got, modTime)
					}
					f.must(t, http.MethodDelete, "removed", query, "", nil)

					versionID, query = outdated("set", "", "")
					f.must(t, http.MethodPut, "set", query+"&"+kind, set, nil)
					for i, c := range f.copies(t, "set", versionID) {
						if c[key] != want {
							t.Errorf("drive %d has %v", i, c)
						}
					}
					protected("set", "set", query)
				})
			}
		}
	}
}

// modTimes returns the modification time of a version on each drive.
func (f *staleMetaFixture) modTimes(t *testing.T, object, versionID string) (times []time.Time) {
	t.Helper()
	for _, disk := range f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)() {
		fi, err := disk.ReadVersion(t.Context(), "", f.bucket, object, versionID, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		times = append(times, fi.ModTime)
	}
	return times
}

// The null version can be replaced. Only copies of the same upload tell how it
// is protected.
func TestObjectLockNullVersion(t *testing.T) {
	f := newStaleMetaFixture(t)
	opts := ObjectOptions{VersionSuspended: true}
	put := func(object, data string, metadata map[string]string) {
		t.Helper()
		opts := opts
		opts.UserDefined = maps.Clone(metadata)
		if _, err := f.obj.PutObject(t.Context(), f.bucket, object, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), opts); err != nil {
			t.Fatal(err)
		}
	}
	const query = "?versionId=null"
	hold := func(object string) string {
		t.Helper()
		return f.must(t, http.MethodGet, object, query, "", nil).Header().Get(xhttp.AmzObjectLockLegalHold)
	}
	old := staleHold("ON", staleTime(1))
	for drive := range 4 {
		object := fmt.Sprintf("replaced-%d", drive)
		put(object, "old", old)
		f.offline(func() { put(object, "new", nil) }, drive)
		if got := hold(object); got != "" {
			t.Errorf("%s: legal hold %q of the replaced upload", object, got)
		}
		f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil)
		if c := f.copies(t, object, nullVersionID)[drive]; !maps.Equal(c, old) {
			t.Errorf("%s: copy of the replaced upload was changed to %v", object, c)
		}
		f.must(t, http.MethodDelete, object, query, "", nil)

		object = fmt.Sprintf("rotated-%d", drive)
		put(object, "data", old)
		f.offline(func() {
			f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil)
			f.rotate(t, object, nullVersionID)
		}, drive)
		if got := hold(object); got != "ON" {
			t.Errorf("%s: legal hold %q, want ON", object, got)
		}
		if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: DeleteObject: HTTP %d, want 400", object, rec.Code)
		}
		f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil)
		f.must(t, http.MethodDelete, object, query, "", nil)

		// A delete marker has no lock state, whatever it replaced.
		object = fmt.Sprintf("marker-%d", drive)
		put(object, "data", old)
		f.offline(func() {
			if _, err := f.obj.DeleteObject(t.Context(), f.bucket, object, opts); err != nil {
				t.Fatal(err)
			}
		}, drive)
		opts := opts
		opts.VersionID = nullVersionID
		oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, opts)
		if !isErrMethodNotAllowed(err) || !oi.DeleteMarker || oi.UserDefined[staleHoldKey] != "" {
			t.Errorf("%s: got %+v, %v", object, oi, err)
		}
		f.heal(t, object, nullVersionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
		if _, err = f.obj.GetObjectInfo(t.Context(), f.bucket, object, opts); !isErrMethodNotAllowed(err) {
			t.Errorf("%s: after heal: %v", object, err)
		}
	}
}

// Replicating the metadata of a version changes the lock state of its copies
// only as far as the source sends a newer one.
func TestAPIReplicaMetadataKeepsLockOfCopies(t *testing.T) {
	comp := staleRetention("COMPLIANCE", 48*time.Hour, staleTime(2))
	for name, tc := range map[string]struct {
		all, most map[string]string // state of all copies, and update that a drive missed
		source    map[string]string
		changed   lockKeys // what the source changes
	}{
		"same extension":   {staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1)), comp, comp, nil},
		"older retention":  {staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1)), comp, staleRetention("COMPLIANCE", 72*time.Hour, staleTime(1)), nil},
		"both modes":       {staleRetention("GOVERNANCE", 72*time.Hour, staleTime(3)), comp, comp, nil},
		"same hold":        {staleHold("ON", staleTime(1)), staleHold("OFF", staleTime(2)), staleHold("OFF", staleTime(1)), nil},
		"only tags":        {staleMerge(comp, staleHold("ON", staleTime(1))), staleHold("OFF", staleTime(2)), nil, nil},
		"hold changed":     {staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1)), comp, staleMerge(comp, staleHold("ON", staleTime(3))), legalHoldKeys},
		"hold removed":     {staleMerge(comp, staleHold("ON", staleTime(1))), staleHold("OFF", staleTime(2)), staleMerge(comp, staleHold("OFF", staleTime(3))), legalHoldKeys},
		"retention longer": {staleMerge(comp, staleHold("ON", staleTime(1))), staleHold("OFF", staleTime(2)), staleRetention("COMPLIANCE", 96*time.Hour, staleTime(3)), retentionKeys},
	} {
		for _, rotated := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/rotated=%t", name, rotated), func(t *testing.T) {
				f := newStaleMetaFixture(t)
				replicator := newSSEReplTestUser(t, f.bucket, replicaLockActions...)
				for drive := range 4 {
					object := fmt.Sprintf("object-%d", drive)
					versionID := f.put(t, object, "data", nil)
					f.update(t, object, versionID, tc.all, 0, 1, 2, 3)
					f.update(t, object, versionID, tc.most, (drive+1)%4, (drive+2)%4, (drive+3)%4)
					if rotated {
						f.offline(func() { f.rotate(t, object, versionID) }, drive)
					}
					want := f.copies(t, object, versionID)
					for i := range want {
						tc.changed.replace(want[i], tc.source)
						if !rotated || i != drive {
							want[i] = staleMerge(want[i], staleTags("a=b", staleTime(5)))
						}
					}
					oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, ObjectOptions{VersionID: versionID, Versioned: true})
					if err != nil {
						t.Fatal(err)
					}
					oi.UserTags = "a=b"
					oi.UserDefined = staleMerge(tc.source, staleTags("a=b", staleTime(5)))
					replicaLockOK(t, replicaLockCopy(t, f.router, oi, replicaLockSync(oi), replicator))
					for i, c := range f.copies(t, object, versionID) {
						if !maps.Equal(c, want[i]) {
							t.Errorf("missed by %d: drive %d has %v, want %v", drive, i, c, want[i])
						}
					}
				}
			})
		}
	}
}

// Each mode must allow an update of the retention, also if COMPLIANCE lasts as
// long as GOVERNANCE, or longer. An update that extends COMPLIANCE changes the
// mode of the GOVERNANCE retention, which needs a bypass.
func TestAPIObjectLockComplianceNotShorter(t *testing.T) {
	bypass := map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"}
	gov := staleRetention("GOVERNANCE", 24*time.Hour, staleTime(1))
	for name, tc := range map[string]struct {
		comp, gov map[string]string
		denied    bool
	}{
		"later":              {staleRetention("COMPLIANCE", 48*time.Hour, staleTime(1)), gov, true},
		"same date":          {staleMerge(gov, map[string]string{staleModeKey: "COMPLIANCE"}), gov, true},
		"governance expired": {staleRetention("COMPLIANCE", 48*time.Hour, staleTime(1)), staleRetention("GOVERNANCE", -time.Hour, staleTime(1)), false},
	} {
		t.Run(name, func(t *testing.T) {
			f := newStaleMetaFixture(t)
			replicator := newSSEReplTestUser(t, f.bucket, replicaLockActions...)
			longer := UTCNow().Add(96 * time.Hour)
			for drive := range 4 {
				object := fmt.Sprintf("object-%d", drive)
				versionID := f.put(t, object, "data", nil)
				query := "?versionId=" + versionID
				f.update(t, object, versionID, tc.gov, drive)
				f.update(t, object, versionID, tc.comp, (drive+1)%4, (drive+2)%4, (drive+3)%4)
				if got := f.must(t, http.MethodHead, object, query, "", nil).Header().Get(xhttp.AmzObjectLockMode); got != "COMPLIANCE" {
					t.Errorf("mode %q, want COMPLIANCE", got)
				}
				want := http.StatusOK
				if tc.denied {
					want = http.StatusBadRequest
				}
				before := f.copies(t, object, versionID)
				oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, ObjectOptions{VersionID: versionID, Versioned: true})
				if err != nil {
					t.Fatal(err)
				}
				oi.UserDefined = staleRetention("COMPLIANCE", 72*time.Hour, staleTime(4))
				if rec := replicaLockCopy(t, f.router, oi, replicaLockSync(oi), replicator); rec.Code != want {
					t.Errorf("replication: HTTP %d, want %d", rec.Code, want)
				}
				rec := f.do(t, http.MethodPut, object, query+"&retention", staleRetentionXML("COMPLIANCE", longer), nil)
				if rec.Code != want {
					t.Errorf("PutObjectRetention: HTTP %d, want %d", rec.Code, want)
				}
				if tc.denied {
					if got := f.copies(t, object, versionID); !slices.EqualFunc(got, before, maps.Equal[map[string]string]) {
						t.Errorf("denied updates changed %v to %v", before, got)
					}
				}
				f.must(t, http.MethodPut, object, query+"&retention", staleRetentionXML("COMPLIANCE", longer), bypass)
				f.must(t, http.MethodPut, object, query+"&retention", staleRetentionXML("COMPLIANCE", longer.Add(time.Hour)), nil)
				if rec = f.do(t, http.MethodDelete, object, query, "", bypass); rec.Code != http.StatusBadRequest {
					t.Errorf("DeleteObject with bypass: HTTP %d, want 400", rec.Code)
				}
			}
		})
	}
}

// A replica has one retention. It gets the COMPLIANCE one as long as that is in
// force, however it is created, and later updates are still replicated.
func TestReplicateBothRetentionModes(t *testing.T) {
	f := newStaleMetaFixture(t)
	w := newReplicaWorker(t, f.obj, f.bucket, f.router, f.cred)
	gov := staleRetention("GOVERNANCE", 48*time.Hour, staleTime(2))
	for name, tc := range map[string]struct{ comp, want map[string]string }{
		"in-force": {comp: staleRetention("COMPLIANCE", time.Hour, staleTime(1))},
		"expired":  {comp: staleRetention("COMPLIANCE", -time.Hour, staleTime(1)), want: gov},
	} {
		if tc.want == nil {
			tc.want = tc.comp
		}
		for drive := range 4 {
			for _, worker := range []string{"replicateObject", "replicateAll"} {
				t.Run(fmt.Sprintf("%s/drive-%d/%s", name, drive, worker), func(t *testing.T) {
					oi := w.put(t, fmt.Sprintf("%s-%d-%s", name, drive, worker), []byte("data"), nil)
					f.update(t, oi.Name, oi.VersionID, tc.comp, drive, (drive+1)%4)
					f.update(t, oi.Name, oi.VersionID, gov, (drive+2)%4, (drive+3)%4)
					replicated := func(res replicatedTargetInfo) {
						t.Helper()
						if res.ReplicationStatus != replication.Completed || res.Err != nil {
							t.Fatalf("action %s, status %s, %v", res.ReplicationAction, res.ReplicationStatus, res.Err)
						}
						got := w.info(t, w.dst, oi).UserDefined
						for _, key := range []string{staleModeKey, staleUntilKey, staleRetentionKey} {
							if got[key] != tc.want[key] {
								t.Errorf("replica has %s = %q, want %q", key, got[key], tc.want[key])
							}
						}
					}
					if worker == "replicateAll" {
						replicated(w.replicate(t, oi, ""))
					} else {
						ri := ReplicateObjectInfo{Bucket: w.src, Name: oi.Name, VersionID: oi.VersionID, OpType: replication.ObjectReplicationType}
						replicated(ri.replicateObject(t.Context(), w.obj, &TargetClient{Client: w.client, Bucket: w.dst, ARN: "arn:minio:replication::test:" + w.dst}))
					}
					w.change(t, oi, "tagging", staleTaggingXML)
					replicated(w.replicate(t, oi, ""))
					if got := w.info(t, w.dst, oi).UserTags; got != "a=b" {
						t.Errorf("replica has tags %q", got)
					}
				})
			}
		}
	}
}

// Protection that is stored with canonical keys is returned only to readers
// that may see it, like any other.
func TestAPIObjectLockCanonicalKeysPermission(t *testing.T) {
	f := newStaleMetaFixture(t)
	until := amztime.ISO8601Format(UTCNow().Add(24 * time.Hour))
	read := []string{"s3:GetObject", "s3:GetObjectVersion"}
	users := map[string]auth.Credentials{
		"none":       newSSEReplTestUser(t, f.bucket, read...),
		"retention":  newSSEReplTestUser(t, f.bucket, append(read, "s3:GetObjectRetention")...),
		"legal hold": newSSEReplTestUser(t, f.bucket, append(read, "s3:GetObjectLegalHold")...),
	}
	for drive := range 4 {
		object := fmt.Sprintf("object-%d", drive)
		versionID := f.put(t, object, "data", nil)
		f.update(t, object, versionID, map[string]string{
			xhttp.AmzObjectLockMode: "COMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: until, xhttp.AmzObjectLockLegalHold: "ON",
		}, drive)
		for user, cred := range users {
			want := map[string]string{xhttp.AmzObjectLockMode: "", xhttp.AmzObjectLockRetainUntilDate: "", xhttp.AmzObjectLockLegalHold: ""}
			switch user {
			case "retention":
				want[xhttp.AmzObjectLockMode], want[xhttp.AmzObjectLockRetainUntilDate] = "COMPLIANCE", until
			case "legal hold":
				want[xhttp.AmzObjectLockLegalHold] = "ON"
			}
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				rec := mpReplicaDo(t, f.router, method, "http://127.0.0.1:9000/"+f.bucket+"/"+object+"?versionId="+versionID, nil, nil, cred)
				if rec.Code != http.StatusOK {
					t.Fatalf("%s: HTTP %d %s", method, rec.Code, rec.Body)
				}
				for name, value := range want {
					if got := staleHeader(rec, name); got != value {
						t.Errorf("drive %d, permission %s: %s %s = %q, want %q", drive, user, method, name, got, value)
					}
				}
			}
		}
	}
}
