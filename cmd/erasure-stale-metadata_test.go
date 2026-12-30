// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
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
	"github.com/relvo-labs/granary/internal/bucket/versioning"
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
	m := map[string]string{staleModeKey: mode, staleUntilKey: amztime.ISO8601Format(UTCNow().Add(until))}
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

func TestFindFileInfoInQuorumCurrentLockState(t *testing.T) {
	repeat := func(n int, m map[string]string) (ms []map[string]string) {
		for range n {
			ms = append(ms, m)
		}
		return ms
	}
	var (
		none       = map[string]string{}
		offline    map[string]string
		gov        = staleRetention("GOVERNANCE", 24*time.Hour, staleTime(1))
		govLonger  = staleRetention("GOVERNANCE", 48*time.Hour, staleTime(2))
		govPut     = staleRetention("GOVERNANCE", 24*time.Hour, "")
		govPutLong = staleRetention("GOVERNANCE", 48*time.Hour, "")
		compPut    = staleRetention("COMPLIANCE", time.Hour, "")
		compOld    = staleRetention("COMPLIANCE", -time.Hour, "")
		cleared    = map[string]string{staleModeKey: "", staleUntilKey: "", staleRetentionKey: staleTime(3)}
		holdOn     = staleHold("ON", staleTime(1))
		holdOff    = staleHold("OFF", staleTime(2))
		canonical  = map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}
	)
	testCases := []struct {
		name         string
		copies       []map[string]string
		data, parity int
		want         map[string]string
	}{
		{name: "all agree", copies: repeat(4, gov), want: gov},
		{name: "retention set", copies: append(repeat(3, gov), none), want: gov},
		{name: "retention extended", copies: append(repeat(3, govLonger), gov), want: govLonger},
		{name: "retention cleared", copies: append(repeat(3, cleared), govLonger), want: cleared},
		{name: "hold set", copies: append(repeat(3, holdOn), none), want: holdOn},
		{name: "hold removed", copies: append(repeat(3, holdOff), holdOn), want: holdOff},
		// As many copies as an update must reach prove it. The times that
		// servers stored don't matter, as their clocks may differ.
		{name: "slow clock hold removed", copies: append(repeat(3, staleHold("OFF", staleTime(-60))), holdOn), want: staleHold("OFF", staleTime(-60))},
		{name: "slow clock hold set", copies: append(repeat(3, staleHold("ON", staleTime(-60))), holdOff), want: staleHold("ON", staleTime(-60))},
		{name: "same state set twice", copies: []map[string]string{staleHold("OFF", staleTime(3)), staleHold("OFF", staleTime(3)), staleHold("OFF", staleTime(3)), staleHold("OFF", staleTime(3))}, want: staleHold("OFF", staleTime(3))},
		// With fewer the update may have failed. The stricter state applies, even
		// if it is older or on a single copy.
		{name: "three readable hold removed", copies: []map[string]string{holdOff, holdOff, holdOn, offline}, want: holdOn},
		{name: "three readable hold set", copies: []map[string]string{holdOn, staleHold("OFF", ""), staleHold("OFF", ""), offline}, want: holdOn},
		{name: "one of two retention set", copies: []map[string]string{gov, none, offline, offline}, want: gov},
		{name: "one of two retention extended", copies: []map[string]string{gov, govLonger, offline, offline}, want: govLonger},
		{name: "one of two retention cleared", copies: []map[string]string{cleared, gov, offline, offline}, want: gov},
		{name: "one of two hold set", copies: []map[string]string{holdOn, none, offline, offline}, want: holdOn},
		{name: "one of two hold removed", copies: []map[string]string{holdOff, holdOn, offline, offline}, want: holdOn},
		{name: "two and two hold", copies: []map[string]string{holdOff, holdOff, holdOn, holdOn}, want: holdOn},
		{name: "two and two retention", copies: []map[string]string{cleared, cleared, gov, gov}, want: gov},
		{name: "longer retention", copies: []map[string]string{govPut, govPutLong, offline, offline}, want: govPutLong},
		{name: "compliance", copies: []map[string]string{compPut, govPutLong, offline, offline}, want: compPut},
		{name: "expired compliance", copies: []map[string]string{compOld, govPut, offline, offline}, want: govPut},
		{name: "canonical key", copies: []map[string]string{canonical, none, offline, offline}, want: staleHold("ON", "")},
		// Retention and hold are independent of each other.
		{name: "split updates", copies: []map[string]string{gov, holdOn, offline, offline}, want: staleMerge(gov, holdOn)},
		{name: "one state proven", copies: []map[string]string{staleMerge(gov, holdOff), staleMerge(cleared, holdOff), staleMerge(cleared, holdOff), offline}, want: staleMerge(gov, holdOff)},
		{name: "EC 12+4", copies: append(repeat(12, holdOff), repeat(4, holdOn)...), data: 12, parity: 4, want: holdOff},
		{name: "EC 12+4 failed update", copies: append(repeat(11, holdOff), repeat(5, holdOn)...), data: 12, parity: 4, want: holdOn},
		{name: "EC 8+8", copies: append(repeat(9, holdOff), repeat(7, holdOn)...), data: 8, parity: 8, want: holdOff},
		{name: "EC 8+8 failed update", copies: append(repeat(8, holdOff), repeat(8, holdOn)...), data: 8, parity: 8, want: holdOn},
		{name: "EC 8+8 read quorum", copies: append(append(repeat(7, holdOff), repeat(1, holdOn)...), repeat(8, offline)...), data: 8, parity: 8, want: holdOn},
		{name: "EC 1+1", copies: []map[string]string{holdOff, holdOff}, data: 1, parity: 1, want: holdOff},
		{name: "EC 1+1 failed update", copies: []map[string]string{holdOff, holdOn}, data: 1, parity: 1, want: holdOn},
	}
	modTime := time.Unix(1603863445, 0)
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.data == 0 {
				tc.data, tc.parity = 2, 2
			}
			permuteCopies(tc.copies, func(copies []map[string]string) {
				metaArr := make([]FileInfo, len(copies))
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
					fi.Metadata = staleMerge(m, map[string]string{"etag": "abc", "x-amz-meta-copy": fmt.Sprint(i)})
					metaArr[i] = fi
				}
				before := make([]map[string]string, len(copies))
				for i := range metaArr {
					before[i] = maps.Clone(metaArr[i].Metadata)
				}
				fi, err := findFileInfoInQuorum(t.Context(), metaArr, modTime, "", tc.data)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{staleModeKey, staleUntilKey, staleRetentionKey, staleHoldKey, staleHoldTimeKey} {
					got, ok := fi.Metadata[key]
					if !ok {
						got = fi.Metadata[http.CanonicalHeaderKey(key)]
					}
					if got != tc.want[key] {
						t.Errorf("order %v: %s = %q, want %q", copies, key, got, tc.want[key])
					}
				}
				// Everything else is from the first copy, as before.
				first := slices.IndexFunc(copies, func(m map[string]string) bool { return m != nil })
				if from := fi.Metadata["x-amz-meta-copy"]; from != fmt.Sprint(first) || fi.Erasure.Index != first+1 {
					t.Errorf("metadata from copy %s, erasure info from copy %d, want %d", from, fi.Erasure.Index-1, first)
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
func TestFindFileInfoInQuorumCurrentLockStateOtherUpload(t *testing.T) {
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

// Tags have no stricter value. Without proof those of the first copy are used,
// as before.
func TestFindFileInfoInQuorumCurrentTags(t *testing.T) {
	modTime := time.Unix(1603863445, 0)
	pick := func(t *testing.T, copies []map[string]string) string {
		t.Helper()
		metaArr := make([]FileInfo, len(copies))
		for i, m := range copies {
			if m == nil {
				continue
			}
			fi := newFileInfo("object", 2, 2)
			fi.Erasure.Index = i + 1
			fi.ModTime = modTime
			fi.Metadata = maps.Clone(m)
			metaArr[i] = fi
		}
		fi, err := findFileInfoInQuorum(t.Context(), metaArr, modTime, "", 2)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Metadata[xhttp.AmzObjectTagging]
	}
	for _, tc := range []struct {
		name   string
		copies []map[string]string
		want   string
	}{
		{"majority", []map[string]string{staleTags("a=new", ""), staleTags("a=new", ""), staleTags("a=new", ""), staleTags("a=old", "")}, "a=new"},
		{"majority removed", []map[string]string{staleTags("", staleTime(1)), staleTags("", staleTime(1)), staleTags("", staleTime(1)), staleTags("a=old", staleTime(2))}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			permuteCopies(tc.copies, func(copies []map[string]string) {
				if got := pick(t, copies); got != tc.want {
					t.Errorf("order %v: tags = %q, want %q", copies, got, tc.want)
				}
			})
		})
	}
	for _, copies := range [][]map[string]string{
		{staleTags("a=1", staleTime(1)), staleTags("a=2", staleTime(2)), nil, nil},
		{nil, staleTags("a=1", ""), staleTags("a=2", ""), staleTags("a=2", "")},
		{staleTags("a=1", ""), staleTags("a=1", ""), staleTags("a=2", staleTime(1)), staleTags("a=2", staleTime(1))},
		// Not even together with a stricter lock state.
		{staleTags("a=1", ""), staleMerge(staleTags("a=2", ""), staleHold("ON", staleTime(1))), nil, nil},
	} {
		if got := pick(t, copies); got != "a=1" {
			t.Errorf("%v: tags = %q, want those of the first copy", copies, got)
		}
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
	// Expected current state.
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
		{name: "hold-removed", initial: map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, update: hold("OFF"), hold: "OFF"},
	}
}

// Every Object Lock decision must use the last successful update, wherever
// the drive that missed it is.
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

				// A later unrelated update must not write the stale state back.
				stale("tag")
				f.must(t, http.MethodPut, object, query+"&tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`, nil)
				copies := f.copies(t, object, versionID)
				for i, c := range copies {
					if c[staleModeKey] != tc.mode || c[staleHoldKey] != tc.hold || !maps.Equal(c, copies[0]) {
						t.Errorf("after tagging drive %d has %v, drive 0 %v", i, c, copies[0])
					}
				}
			})
		}
	}
}

// With two drives down, one current and one stale copy are a read quorum. That
// doesn't tell which one is current, so the stricter state applies.
func TestAPIObjectLockDriveMissedUpdateReadQuorum(t *testing.T) {
	f := newStaleMetaFixture(t)
	for _, tc := range staleUpdates() {
		if tc.name == "hold-removed" {
			tc.hold = "ON"
		}
		for staleDrive := range 4 {
			for current := range 4 {
				if current == staleDrive {
					continue
				}
				t.Run(fmt.Sprintf("%s/stale-%d-current-%d", tc.name, staleDrive, current), func(t *testing.T) {
					object := fmt.Sprintf("%s-%d-%d", tc.name, staleDrive, current)
					query := "?versionId=" + f.put(t, object, "data", tc.initial)
					f.offline(func() { tc.update(t, f, object, query) }, staleDrive)
					var down []int
					for i := range 4 {
						if i != staleDrive && i != current {
							down = append(down, i)
						}
					}
					f.offline(func() {
						rec := f.must(t, http.MethodGet, object, query, "", nil)
						if rec.Body.String() != "data" {
							t.Errorf("GET returned %q", rec.Body.String())
						}
						if h := rec.Header(); h.Get(xhttp.AmzObjectLockMode) != tc.mode || h.Get(xhttp.AmzObjectLockLegalHold) != tc.hold {
							t.Errorf("mode %q hold %q", h.Get(xhttp.AmzObjectLockMode), h.Get(xhttp.AmzObjectLockLegalHold))
						}
						if tc.mode != "" && rec.Header().Get(xhttp.AmzObjectLockRetainUntilDate) != amztime.ISO8601Format(tc.until) {
							t.Errorf("retained until %q, want %v", rec.Header().Get(xhttp.AmzObjectLockRetainUntilDate), tc.until)
						}
					}, down...)
				})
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

// Healing corrects the metadata of a copy that missed an update, and nothing
// else, exactly once.
func TestHealObjectStaleLockState(t *testing.T) {
	f := newStaleMetaFixture(t)
	tagged := staleUpdate{name: "tags", initial: map[string]string{xhttp.AmzObjectTagging: "a=old"}, update: func(t testing.TB, f *staleMetaFixture, object, query string) {
		f.must(t, http.MethodPut, object, query+"&tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>new</Value></Tag></TagSet></Tagging>`, nil)
	}}
	untagged := staleUpdate{name: "untagged", initial: map[string]string{xhttp.AmzObjectTagging: "a=old"}, update: func(t testing.TB, f *staleMetaFixture, object, query string) {
		f.must(t, http.MethodDelete, object, query+"&tagging", "", nil)
	}}
	ok := slices.Repeat([]string{madmin.DriveStateOk}, 4)
	for _, tc := range append(staleUpdates(), tagged, untagged) {
		for drive := range 4 {
			for _, mode := range []madmin.HealScanMode{madmin.HealNormalScan, madmin.HealDeepScan} {
				for _, size := range []int{4, 300 << 10} {
					// All four combinations for one kind of update.
					if tc.name != "hold" && (mode == madmin.HealDeepScan) != (size == 4) {
						continue
					}
					t.Run(fmt.Sprintf("%s/drive-%d/scan-%d/size-%d", tc.name, drive, mode, size), func(t *testing.T) {
						object := fmt.Sprintf("%s-%d-%d-%d", tc.name, drive, mode, size)
						data := strings.Repeat("data", size/4)
						f.put(t, object, "other version", nil)
						versionID := f.put(t, object, data, tc.initial)
						query := "?versionId=" + versionID
						f.offline(func() { tc.update(t, f, object, query) }, drive)
						current := f.copies(t, object, versionID)[(drive+1)%4]
						before, partsBefore := f.snapshot(t, object)

						want := slices.Clone(ok)
						want[drive] = madmin.DriveStateMissing
						res := f.heal(t, object, versionID, madmin.HealOpts{ScanMode: mode, DryRun: true})
						if got := staleDriveStates(res.Before.Drives); !slices.Equal(got, want) {
							t.Errorf("dry run before = %v, want %v", got, want)
						}
						if after, _ := f.snapshot(t, object); !maps.Equal(before, after) {
							t.Error("dry run changed files")
						}

						res = f.heal(t, object, versionID, madmin.HealOpts{ScanMode: mode})
						if b, a := staleDriveStates(res.Before.Drives), staleDriveStates(res.After.Drives); !slices.Equal(b, want) || !slices.Equal(a, ok) {
							t.Errorf("heal before = %v, after = %v", b, a)
						}
						for i, c := range f.copies(t, object, versionID) {
							if !maps.Equal(c, current) {
								t.Errorf("drive %d has %v, want %v", i, c, current)
							}
						}
						healed, partsAfter := f.snapshot(t, object)
						for path, content := range healed {
							disk := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()[drive].String()
							changed := content != before[path]
							if want := strings.HasPrefix(path, disk+SlashSeparator) && strings.HasSuffix(path, xlStorageFormatFile); changed != want {
								t.Errorf("%s changed = %t, want %t", path, changed, want)
							}
						}
						if len(partsAfter) != len(partsBefore) || size > 4 && len(partsAfter) == 0 {
							t.Errorf("%d part files, want %d", len(partsAfter), len(partsBefore))
						}
						for path, fi := range partsBefore {
							if !os.SameFile(fi, partsAfter[path]) || !fi.ModTime().Equal(partsAfter[path].ModTime()) {
								t.Errorf("%s was rewritten", path)
							}
						}

						res = f.heal(t, object, versionID, madmin.HealOpts{ScanMode: mode})
						if b := staleDriveStates(res.Before.Drives); !slices.Equal(b, ok) {
							t.Errorf("second heal before = %v", b)
						}
						if again, _ := f.snapshot(t, object); !maps.Equal(healed, again) {
							t.Error("second heal changed files")
						}
						if got := f.must(t, http.MethodGet, object, query, "", nil).Body.String(); got != data {
							t.Error("GET returned wrong data")
						}
						if got := f.must(t, http.MethodGet, object, "?versionId="+versionID, "", nil).Header().Get(xhttp.AmzObjectLockMode); got != tc.mode {
							t.Errorf("mode = %q, want %q", got, tc.mode)
						}
					})
				}
			}
		}
	}
}

// Three readable copies, one of them stale, don't tell which state is current.
// A drive that lost the object gets the stricter one, and the other copies are
// kept until the state is known.
func TestHealObjectLostCopyWithStaleCopy(t *testing.T) {
	f := newStaleMetaFixture(t)
	disks := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()
	for _, set := range []string{"ON", "OFF"} {
		initial := map[string]string{"ON": "OFF", "OFF": "ON"}[set]
		for staleDrive := range 4 {
			for lost := range 4 {
				if lost == staleDrive {
					continue
				}
				for _, size := range []int{4, 300 << 10} {
					t.Run(fmt.Sprintf("%s/stale-%d/lost-%d/size-%d", set, staleDrive, lost, size), func(t *testing.T) {
						object := fmt.Sprintf("object-%s-%d-%d-%d", set, staleDrive, lost, size)
						data := strings.Repeat("data", size/4)
						versionID := f.put(t, object, data, map[string]string{xhttp.AmzObjectLockLegalHold: initial})
						query := "?versionId=" + versionID
						f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML(set), nil) }, staleDrive)
						want := f.copies(t, object, versionID)
						if err := os.RemoveAll(pathJoin(disks[lost].String(), f.bucket, object)); err != nil {
							t.Fatal(err)
						}
						f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
						if set == "OFF" {
							want[lost] = want[staleDrive]
						}
						if got := f.copies(t, object, versionID); !slices.EqualFunc(got, want, maps.Equal[map[string]string]) {
							t.Errorf("after heal got %v, want %v", got, want)
						}
						// The hold is on enough drives again, or else must be removed again.
						if set == "OFF" {
							f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML(set), nil)
						}
						f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
						for i, c := range f.copies(t, object, versionID) {
							if c[staleHoldKey] != set {
								t.Errorf("drive %d has %v", i, c)
							}
						}
						if got := f.must(t, http.MethodGet, object, query, "", nil).Body.String(); got != data {
							t.Error("GET returned wrong data")
						}
					})
				}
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

// Without a state on enough drives healing must not overwrite any, and the
// object must not be considered dangling. Each stricter state applies.
func TestHealObjectUndecidedMetadata(t *testing.T) {
	f := newStaleMetaFixture(t)
	retained := staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1))
	for name, updates := range map[string][2]map[string]string{
		"same time":       {staleMerge(retained, staleHold("ON", staleTime(1)), staleTags("a=1", "")), staleMerge(staleHold("OFF", staleTime(1)), staleTags("a=2", ""))},
		"weaker is newer": {staleMerge(retained, staleHold("ON", staleTime(1))), staleMerge(map[string]string{staleModeKey: "", staleUntilKey: "", staleRetentionKey: staleTime(2)}, staleHold("OFF", staleTime(2)))},
		"split":           {retained, staleHold("ON", staleTime(2))},
	} {
		t.Run(name, func(t *testing.T) {
			object := strings.ReplaceAll(name, " ", "-")
			versionID := f.put(t, object, "data", nil)
			f.update(t, object, versionID, updates[0], 0, 1)
			f.update(t, object, versionID, updates[1], 2, 3)
			before, _ := f.snapshot(t, object)
			f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan, Remove: true})
			if after, _ := f.snapshot(t, object); !maps.Equal(before, after) {
				t.Error("healing changed files")
			}
			rec := f.must(t, http.MethodGet, object, "?versionId="+versionID, "", nil)
			if h := rec.Header(); rec.Body.String() != "data" || h.Get(xhttp.AmzObjectLockLegalHold) != "ON" || h.Get(xhttp.AmzObjectLockMode) != "COMPLIANCE" {
				t.Errorf("GET returned %q, hold %q, mode %q", rec.Body, h.Get(xhttp.AmzObjectLockLegalHold), h.Get(xhttp.AmzObjectLockMode))
			}
		})
	}
}

// While too many drives are missing healing replaces nothing. Once they are back
// the state on enough of them is used, whatever time was stored.
func TestHealObjectStaleWithDrivesMissing(t *testing.T) {
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	// The current state was written by a server with a slow clock.
	current := staleHold("OFF", staleTime(1))
	f.update(t, "object", versionID, staleHold("ON", staleTime(2)), 0)
	f.update(t, "object", versionID, current, 1, 2, 3)
	before, _ := f.snapshot(t, "object")
	f.offline(func() { f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan}) }, 2, 3)
	if after, _ := f.snapshot(t, "object"); !maps.Equal(before, after) {
		t.Error("healing changed files while drives were missing")
	}
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	for i, c := range f.copies(t, "object", versionID) {
		if !maps.Equal(c, current) {
			t.Errorf("drive %d has %v, want %v", i, c, current)
		}
	}
}

// Drives merge an update into what they have, which can't remove the state that
// a failed update left behind. Empty values mean the same. The time can't be
// empty, that would keep the version from being replicated.
func TestHealObjectClearsFailedUpdate(t *testing.T) {
	f := newStaleMetaFixture(t)
	disk := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()[2]
	versionID := f.put(t, "object", "data", nil)
	f.update(t, "object", versionID, staleMerge(staleRetention("GOVERNANCE", time.Hour, staleTime(1)), staleHold("ON", staleTime(1)), staleTags("a=b", staleTime(1))), 2)
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	fi, err := disk.ReadVersion(t.Context(), "", f.bucket, "object", versionID, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{staleModeKey, staleUntilKey, staleHoldKey, xhttp.AmzObjectTagging} {
		if v := fi.Metadata[key]; v != "" {
			t.Errorf("%s = %q was kept", key, v)
		}
	}
	for _, key := range []string{staleRetentionKey, staleHoldTimeKey, staleTagTimeKey} {
		if v, ok := fi.Metadata[key]; ok {
			if updated, err := time.Parse(time.RFC3339Nano, v); err != nil || !updated.Equal(fi.ModTime) {
				t.Errorf("%s = %q, want the time of the version %v", key, v, fi.ModTime)
			}
		}
	}
	before, _ := f.snapshot(t, "object")
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	if after, _ := f.snapshot(t, "object"); !maps.Equal(before, after) {
		t.Error("second heal changed files")
	}
	f.must(t, http.MethodDelete, "object", "?versionId="+versionID, "", nil)
}

// A removal that reached too few drives returned an error, so the version stays
// protected. Repeating it works.
func TestAPIObjectLockFailedRemoval(t *testing.T) {
	for _, drives := range []int{2, 4} {
		f := newStaleMetaFixtureDrives(t, drives)
		for _, tc := range []struct {
			name    string
			initial map[string]string
			remove  func(object, query string) *httptest.ResponseRecorder
		}{
			{"hold", map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, func(object, query string) *httptest.ResponseRecorder {
				return f.do(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil)
			}},
			{"retention", map[string]string{xhttp.AmzObjectLockMode: "GOVERNANCE", xhttp.AmzObjectLockRetainUntilDate: amztime.ISO8601Format(UTCNow().Add(time.Hour))}, func(object, query string) *httptest.ResponseRecorder {
				return f.do(t, http.MethodPut, object, query+"&retention", "<Retention></Retention>", map[string]string{xhttp.AmzObjectLockBypassGovernance: "true"})
			}},
		} {
			for down := range drives {
				t.Run(fmt.Sprintf("%s/drives-%d/down-%d", tc.name, drives, down), func(t *testing.T) {
					object := fmt.Sprintf("%s-%d", tc.name, down)
					versionID := f.put(t, object, "data", tc.initial)
					query := "?versionId=" + versionID
					offline := []int{down, (down + 1) % drives}[:drives/2]
					f.offline(func() {
						if rec := tc.remove(object, query); rec.Code/100 == 2 {
							t.Fatalf("removal succeeded without write quorum: HTTP %d", rec.Code)
						}
					}, offline...)
					protected := func(when string) {
						t.Helper()
						if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "InvalidRequest" {
							t.Fatalf("%s: DeleteObject: HTTP %d %s, want 400 InvalidRequest", when, rec.Code, rec.Body)
						}
					}
					protected("before heal")
					before, _ := f.snapshot(t, object)
					f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					if after, _ := f.snapshot(t, object); !maps.Equal(before, after) {
						t.Error("healing changed files")
					}
					protected("after heal")
					if rec := tc.remove(object, query); rec.Code/100 != 2 {
						t.Fatalf("second removal: HTTP %d %s", rec.Code, rec.Body)
					}
					copies := f.copies(t, object, versionID)
					for i, c := range copies {
						if !maps.Equal(c, copies[0]) {
							t.Errorf("drive %d has %v, drive 0 %v", i, c, copies[0])
						}
					}
					f.must(t, http.MethodDelete, object, query, "", nil)
				})
			}
		}
	}
}

// staleUpdateOps are updates that aren't meant to change the lock state.
func staleUpdateOps(t *testing.T, f *staleMetaFixture) map[string]func(object, versionID string) {
	opts := func(versionID string) ObjectOptions {
		return ObjectOptions{VersionID: versionID, Versioned: true}
	}
	return map[string]func(object, versionID string){
		"tags": func(object, versionID string) {
			f.must(t, http.MethodPut, object, "?versionId="+versionID+"&tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`, nil)
		},
		// Like the replication status.
		"metadata": func(object, versionID string) {
			o := opts(versionID)
			o.EvalMetadataFn = func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
				oi.UserDefined["x-amz-meta-updated"] = "true"
				return ReplicateDecision{}, nil
			}
			if _, err := f.obj.PutObjectMetadata(t.Context(), f.bucket, object, o); err != nil {
				t.Fatal(err)
			}
		},
		// Like the request to restore a transitioned version.
		"copy": func(object, versionID string) {
			oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, object, opts(versionID))
			if err != nil {
				t.Fatal(err)
			}
			oi.metadataOnly = true
			oi.UserDefined["x-amz-meta-updated"] = "true"
			if _, err = f.obj.CopyObject(t.Context(), f.bucket, object, f.bucket, object, oi, ObjectOptions{VersionID: versionID}, ObjectOptions{VersionID: versionID, MTime: oi.ModTime}); err != nil {
				t.Fatal(err)
			}
		},
	}
}

// An update that has nothing to do with the lock state must not write a state
// that isn't known to be current to all drives. Otherwise a removed hold would
// be back for good once the drives are.
func TestObjectLockUndecidedUnrelatedUpdate(t *testing.T) {
	f := newStaleMetaFixture(t)
	for name, op := range staleUpdateOps(t, f) {
		for stale := range 4 {
			for down := range 4 {
				if stale == down {
					continue
				}
				t.Run(fmt.Sprintf("%s/stale-%d/down-%d", name, stale, down), func(t *testing.T) {
					object := fmt.Sprintf("%s-%d-%d", name, stale, down)
					versionID := f.put(t, object, "data", map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
					query := "?versionId=" + versionID
					f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil) }, stale)
					// The clock of the server that set the hold was ahead.
					f.update(t, object, versionID, staleHold("ON", UTCNow().Add(time.Hour).Format(time.RFC3339Nano)), stale)
					before := f.copies(t, object, versionID)
					f.offline(func() {
						if rec := f.do(t, http.MethodDelete, object, query, "", nil); rec.Code != http.StatusBadRequest {
							t.Errorf("DeleteObject with a drive down: HTTP %d", rec.Code)
						}
						op(object, versionID)
					}, down)
					for i, c := range f.copies(t, object, versionID) {
						if c[staleHoldKey] != before[i][staleHoldKey] || c[staleHoldTimeKey] != before[i][staleHoldTimeKey] {
							t.Errorf("drive %d has %v, had %v", i, c, before[i])
						}
						if name == "tags" && i != down && c[xhttp.AmzObjectTagging] != "a=b" {
							t.Errorf("drive %d has tags %q", i, c[xhttp.AmzObjectTagging])
						}
					}
					f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					for i, c := range f.copies(t, object, versionID) {
						if c[staleHoldKey] != "OFF" {
							t.Errorf("drive %d has %v after heal", i, c)
						}
					}
					f.must(t, http.MethodDelete, object, query, "", nil)
				})
			}
		}
	}
}

// Setting a state that already applies, but isn't known to be current, must
// write it to all drives.
func TestObjectLockUndecidedSetAgain(t *testing.T) {
	f := newStaleMetaFixture(t)
	until := UTCNow().Add(24 * time.Hour).Truncate(time.Second)
	for down := range 4 {
		object := fmt.Sprintf("object-%d", down)
		versionID := f.put(t, object, "data", nil)
		query := "?versionId=" + versionID
		state := staleMerge(staleHold("ON", staleTime(1)), staleTags("a=b", ""), map[string]string{staleModeKey: "GOVERNANCE", staleUntilKey: amztime.ISO8601Format(until), staleRetentionKey: staleTime(1)})
		f.update(t, object, versionID, state, (down+1)%4)
		f.offline(func() {
			f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("ON"), nil)
			f.must(t, http.MethodPut, object, query+"&retention", staleRetentionXML("GOVERNANCE", until), nil)
			f.must(t, http.MethodPut, object, query+"&tagging", `<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`, nil)
		}, down)
		f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
		for i, c := range f.copies(t, object, versionID) {
			for _, key := range []string{staleHoldKey, staleModeKey, staleUntilKey, xhttp.AmzObjectTagging} {
				if c[key] != state[key] {
					t.Errorf("down %d: drive %d has %s = %q, want %q", down, i, key, c[key], state[key])
				}
			}
		}
	}
}

// Healing the data of a drive must not replace its state with one that isn't
// known to be current.
func TestHealObjectDataUndecidedState(t *testing.T) {
	f := newStaleMetaFixture(t)
	disks := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()
	for damaged := range 3 {
		object := fmt.Sprintf("object-%d", damaged)
		data := strings.Repeat("data", 75<<10)
		versionID := f.put(t, object, data, map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
		query := "?versionId=" + versionID
		// Drive 3 misses the removal, and another one is down later.
		f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil) }, 3)
		fi, err := disks[damaged].ReadVersion(t.Context(), "", f.bucket, object, versionID, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		part := pathJoin(disks[damaged].String(), f.bucket, object, fi.DataDir, "part.1")
		if err = os.Remove(part); err != nil {
			t.Fatal(err)
		}
		before := f.copies(t, object, versionID)
		f.offline(func() { f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan}) }, (damaged+1)%3)
		if _, err = os.Stat(part); err != nil {
			t.Errorf("damaged %d: not healed: %v", damaged, err)
		}
		if got := f.copies(t, object, versionID); !slices.EqualFunc(got, before, maps.Equal[map[string]string]) {
			t.Errorf("damaged %d: got %v, want %v", damaged, got, before)
		}
		f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
		f.must(t, http.MethodDelete, object, query, "", nil)
	}
}

// With MINIO_NTP_SERVER set, reads must not ask the server for the time. It may
// be unreachable, and each query takes seconds then.
func TestObjectLockReadsDoNotQueryNTP(t *testing.T) {
	const env = "_GRANARY_TEST_NTP_CHILD"
	if os.Getenv(env) == "" {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		var queries atomic.Int32
		go func() {
			buf := make([]byte, 512)
			for {
				if _, _, err := conn.ReadFrom(buf); err != nil {
					return
				}
				queries.Add(1)
			}
		}()
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1", "MINIO_NTP_SERVER="+conn.LocalAddr().String())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
		if n := queries.Load(); n != 0 {
			t.Errorf("%d NTP queries", n)
		}
		return
	}
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	f.update(t, "object", versionID, staleRetention("COMPLIANCE", time.Hour, ""), 0, 1)
	f.update(t, "object", versionID, staleRetention("GOVERNANCE", 48*time.Hour, ""), 2, 3)
	start := time.Now()
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if got := f.must(t, method, "object", "?versionId="+versionID, "", nil).Header().Get(xhttp.AmzObjectLockMode); got != "COMPLIANCE" {
			t.Errorf("%s: mode %q", method, got)
		}
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("GET and HEAD took %v", d)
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

// Transitioned and restored versions keep their remote object, and get their
// lock state corrected without their data being touched.
func TestHealStaleLockStateTransitioned(t *testing.T) {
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
				for i := range 2 {
					res, err := f.obj.HealObject(t.Context(), oi.Bucket, oi.Name, oi.VersionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					if err != nil {
						t.Fatal(err)
					}
					if stale := slices.Contains(staleDriveStates(res.Before.Drives), madmin.DriveStateMissing); stale != (i == 0) {
						t.Errorf("heal %d: %v", i, staleDriveStates(res.Before.Drives))
					}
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
