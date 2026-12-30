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
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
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
		// More copies than could have missed an update prove it, whatever
		// the clocks of the servers that made the two updates said.
		{name: "slow clock hold removed", copies: append(repeat(3, staleHold("OFF", staleTime(-60))), holdOn), want: staleHold("OFF", staleTime(-60))},
		{name: "slow clock hold set", copies: append(repeat(3, staleHold("ON", staleTime(-60))), holdOff), want: staleHold("ON", staleTime(-60))},
		{name: "three readable", copies: []map[string]string{holdOff, holdOff, holdOn, offline}, want: holdOff},
		// The offline copy may be like the single one, which is newer going by
		// the time. Hence it isn't known which one is current.
		{name: "three readable slow clock hold set", copies: []map[string]string{staleHold("ON", staleTime(-60)), staleHold("ON", staleTime(-60)), holdOff, offline}, want: staleHold("ON", staleTime(-60))},
		{name: "three readable slow clock hold removed", copies: []map[string]string{staleHold("OFF", staleTime(-60)), staleHold("OFF", staleTime(-60)), holdOn, offline}, want: holdOn},
		// Read quorum with one current and one stale copy: timestamps decide.
		{name: "one of two retention set", copies: []map[string]string{gov, none, offline, offline}, want: gov},
		{name: "one of two retention extended", copies: []map[string]string{gov, govLonger, offline, offline}, want: govLonger},
		{name: "one of two hold set", copies: []map[string]string{holdOn, none, offline, offline}, want: holdOn},
		{name: "one of two hold removed", copies: []map[string]string{holdOff, holdOn, offline, offline}, want: holdOff},
		{name: "one of two hold removed after put", copies: []map[string]string{holdOff, staleHold("ON", ""), offline, offline}, want: holdOff},
		{name: "two and two", copies: []map[string]string{holdOff, holdOff, holdOn, holdOn}, want: holdOff},
		// No usable timestamp: the stricter state wins.
		{name: "no timestamp hold", copies: []map[string]string{staleHold("ON", ""), staleHold("OFF", ""), offline, offline}, want: staleHold("ON", "")},
		{name: "no timestamp hold absent", copies: []map[string]string{staleHold("ON", ""), none, offline, offline}, want: staleHold("ON", "")},
		{name: "equal timestamp hold", copies: []map[string]string{holdOn, staleHold("OFF", staleTime(1)), offline, offline}, want: holdOn},
		{name: "invalid timestamp hold", copies: []map[string]string{staleHold("ON", ""), staleHold("OFF", "tomorrow"), offline, offline}, want: staleHold("ON", "")},
		{name: "no timestamp longer retention", copies: []map[string]string{govPut, govPutLong, offline, offline}, want: govPutLong},
		{name: "no timestamp compliance first", copies: []map[string]string{compPut, govPutLong, offline, offline}, want: compPut},
		{name: "no timestamp expired compliance", copies: []map[string]string{compOld, govPut, offline, offline}, want: govPut},
		{name: "canonical key", copies: []map[string]string{canonical, none, offline, offline}, want: staleHold("ON", "")},
		// Each of retention and hold is current on another copy.
		{name: "split updates", copies: []map[string]string{gov, holdOn, offline, offline}, want: staleMerge(gov, holdOn)},
		{name: "split updates of older state", copies: []map[string]string{staleMerge(govLonger, holdOn), staleMerge(gov, holdOff), offline, offline}, want: staleMerge(govLonger, holdOff)},
		// Up to the number of drives a write quorum allows to miss.
		{name: "EC 12+4", copies: append(repeat(12, gov), repeat(4, none)...), data: 12, parity: 4, want: gov},
		{name: "EC 8+8", copies: append(repeat(9, holdOff), repeat(7, holdOn)...), data: 8, parity: 8, want: holdOff},
		{name: "EC 8+8 read quorum", copies: append(append(repeat(1, holdOff), repeat(7, holdOn)...), repeat(8, offline)...), data: 8, parity: 8, want: holdOff},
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
				// Everything else is from a single copy.
				if from := fi.Metadata["x-amz-meta-copy"]; from != fmt.Sprint(fi.Erasure.Index-1) {
					t.Errorf("metadata from copy %s, erasure info from copy %d", from, fi.Erasure.Index-1)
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

// Copies with different data directories were not only updated in place. A
// replica that was uploaded again has a current state without a timestamp, so
// a copy with one isn't newer for that reason. The data must be read from where
// the first copy says, as before.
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

// Tags have a timestamp only with replication, so there may be no evidence.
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
	hold := staleHold("ON", staleTime(5))
	for _, tc := range []struct {
		name   string
		copies []map[string]string
		want   string
	}{
		{"majority", []map[string]string{staleTags("a=new", ""), staleTags("a=new", ""), staleTags("a=new", ""), staleTags("a=old", "")}, "a=new"},
		{"majority removed", []map[string]string{staleTags("", staleTime(1)), staleTags("", staleTime(1)), staleTags("", staleTime(1)), staleTags("a=old", staleTime(1))}, ""},
		{"timestamp", []map[string]string{staleTags("a=new", staleTime(2)), staleTags("a=old", staleTime(1)), nil, nil}, "a=new"},
		// The copy with the current lock state is also the newer one.
		{"follows lock state", []map[string]string{staleMerge(staleTags("a=new", ""), hold), staleTags("a=old", ""), nil, nil}, "a=new"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			permuteCopies(tc.copies, func(copies []map[string]string) {
				if got := pick(t, copies); got != tc.want {
					t.Errorf("order %v: tags = %q, want %q", copies, got, tc.want)
				}
			})
		})
	}
	t.Run("no evidence keeps the first copy", func(t *testing.T) {
		if got := pick(t, []map[string]string{nil, staleTags("a=1", staleTime(1)), staleTags("a=2", staleTime(1)), nil}); got != "a=1" {
			t.Errorf("tags = %q, want those of the first copy", got)
		}
	})
}

// staleMetaFixture is a 4 drive server whose drives can miss updates.
type staleMetaFixture struct {
	obj    ObjectLayer
	bucket string
	router http.Handler
	cred   auth.Credentials
}

func newStaleMetaFixture(t testing.TB) *staleMetaFixture {
	t.Helper()
	resetTestGlobals()
	obj, dirs, err := prepareErasure(t.Context(), 4)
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

// With two drives down, one current and one stale copy are a read quorum.
func TestAPIObjectLockDriveMissedUpdateReadQuorum(t *testing.T) {
	f := newStaleMetaFixture(t)
	for _, tc := range staleUpdates() {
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

// A drive that lost the object must get the current state, never that of a
// stale copy, which is corrected along the way.
func TestHealObjectLostCopyWithStaleCopy(t *testing.T) {
	f := newStaleMetaFixture(t)
	for staleDrive := range 4 {
		for lost := range 4 {
			if lost == staleDrive {
				continue
			}
			for _, size := range []int{4, 300 << 10} {
				t.Run(fmt.Sprintf("stale-%d/lost-%d/size-%d", staleDrive, lost, size), func(t *testing.T) {
					object := fmt.Sprintf("object-%d-%d-%d", staleDrive, lost, size)
					data := strings.Repeat("data", size/4)
					versionID := f.put(t, object, data, map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
					query := "?versionId=" + versionID
					f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("OFF"), nil) }, staleDrive)
					disk := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()[lost]
					if err := os.RemoveAll(pathJoin(disk.String(), f.bucket, object)); err != nil {
						t.Fatal(err)
					}
					f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
					copies := f.copies(t, object, versionID)
					for i, c := range copies {
						if c[staleHoldKey] != "OFF" || !maps.Equal(c, copies[0]) {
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

// More stale copies than parity, for example after failed updates, must be
// corrected and must not make the object look dangling.
func TestHealObjectStaleOnEveryDrive(t *testing.T) {
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	retained := staleRetention("COMPLIANCE", 24*time.Hour, staleTime(1))
	f.update(t, "object", versionID, retained, 0, 1)
	f.update(t, "object", versionID, staleHold("ON", staleTime(2)), 2, 3)
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan, Remove: true})
	want := staleMerge(retained, staleHold("ON", staleTime(2)))
	for i, c := range f.copies(t, "object", versionID) {
		if !maps.Equal(c, want) {
			t.Errorf("drive %d has %v, want %v", i, c, want)
		}
	}
	if got := f.must(t, http.MethodGet, "object", "?versionId="+versionID, "", nil).Body.String(); got != "data" {
		t.Errorf("GET returned %q", got)
	}
}

// Without evidence which copy is current, healing must not overwrite any.
func TestHealObjectUndecidedMetadata(t *testing.T) {
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	f.update(t, "object", versionID, staleMerge(staleHold("ON", staleTime(1)), staleTags("a=1", "")), 0, 1)
	f.update(t, "object", versionID, staleMerge(staleHold("OFF", staleTime(1)), staleTags("a=2", "")), 2, 3)
	before, _ := f.snapshot(t, "object")
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	if after, _ := f.snapshot(t, "object"); !maps.Equal(before, after) {
		t.Error("healing changed files")
	}
	// HEAD may not wait for all drives.
	oi, err := f.obj.GetObjectInfo(t.Context(), f.bucket, "object", ObjectOptions{VersionID: versionID, Versioned: true})
	if err != nil || oi.UserDefined[staleHoldKey] != "ON" {
		t.Errorf("legal hold = %q, want the stricter ON, %v", oi.UserDefined[staleHoldKey], err)
	}
}

// While drives are missing, time alone is no reason to replace metadata, since
// the clocks of servers may differ. Once they are back the majority decides.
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

// A state left behind by a failed update is removed entirely. An empty
// timestamp instead would keep the version from being replicated.
func TestHealObjectRemovesFailedUpdate(t *testing.T) {
	f := newStaleMetaFixture(t)
	versionID := f.put(t, "object", "data", nil)
	f.update(t, "object", versionID, staleMerge(staleRetention("GOVERNANCE", time.Hour, staleTime(1)), staleHold("ON", staleTime(1))), 2)
	f.heal(t, "object", versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
	fi, err := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()[2].ReadVersion(t.Context(), "", f.bucket, "object", versionID, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{staleModeKey, staleUntilKey, staleRetentionKey, staleHoldKey, staleHoldTimeKey} {
		if v, ok := fi.Metadata[key]; ok {
			t.Errorf("%s = %q was kept", key, v)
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
