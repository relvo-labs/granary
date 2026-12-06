// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"math"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// extractOverflowUnixSec is a tar mtime (PAX or GNU base-256) whose seconds
// overflow time.Time's internal representation: After reports it as earlier
// than now while Unix stays positive, and UnixNano wraps to 2200-01-01.
const extractOverflowUnixSec int64 = 9223371988772661987

func TestExtractObjectModTime(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 2, 3, 123456789, time.UTC)
	pastNanos := time.Date(2001, 1, 1, 0, 0, 0, 123456789, time.UTC)
	for _, tt := range []struct {
		name  string
		mtime time.Time
		want  time.Time
	}{
		{name: "past", mtime: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), want: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "past-nanosecond-precision", mtime: pastNanos, want: pastNanos},
		{name: "equal", mtime: now, want: now},
		{name: "one-nanosecond-before", mtime: now.Add(-time.Nanosecond), want: now.Add(-time.Nanosecond)},
		{name: "one-nanosecond-after", mtime: now.Add(time.Nanosecond), want: now},
		{name: "one-second-after", mtime: now.Add(time.Second), want: now},
		{name: "equal-other-timezone", mtime: now.In(time.FixedZone("UTC+8", 8*60*60)), want: now},
		{name: "past-other-timezone", mtime: now.Add(-time.Nanosecond).In(time.FixedZone("UTC-8", -8*60*60)), want: now.Add(-time.Nanosecond)},
		{name: "future-other-timezone", mtime: now.Add(time.Nanosecond).In(time.FixedZone("UTC-8", -8*60*60)), want: now},
		{name: "future-2200", mtime: time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC), want: now},
		{name: "beyond-unixnano-range", mtime: time.Date(2300, 1, 1, 0, 0, 0, 0, time.UTC), want: now},
		{name: "zero", mtime: time.Time{}, want: now},
		{name: "epoch", mtime: time.Unix(0, 0), want: now},
		{name: "before-epoch", mtime: time.Unix(-1, 0), want: now},
		// Values beyond time.Time's internal range must not bypass the cap.
		{name: "overflow-wraps-to-2200", mtime: time.Unix(extractOverflowUnixSec, 0), want: now},
		{name: "last-non-overflowing-seconds", mtime: time.Unix(math.MaxInt64-62135596800, 0), want: now},
		{name: "first-overflowing-seconds", mtime: time.Unix(math.MaxInt64-62135596800+1, 0), want: now},
		{name: "max-int64-seconds", mtime: time.Unix(math.MaxInt64, 0), want: now},
		{name: "max-int64-seconds-max-nanos", mtime: time.Unix(math.MaxInt64, 999999999), want: now},
		{name: "min-int64-seconds", mtime: time.Unix(math.MinInt64, 0), want: now},
		{name: "min-int64-nanos", mtime: time.Unix(0, math.MinInt64), want: now},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := extractObjectModTime(tt.mtime, now)
			if !got.Equal(tt.want) {
				t.Errorf("extractObjectModTime(%v) = %v, want %v", tt.mtime, got, tt.want)
			}
			// xl-meta stores UnixNano; it must be the same instant and not after now.
			if ns := got.UnixNano(); ns <= 0 || ns > now.UnixNano() || ns != tt.want.UnixNano() || got.Unix() != tt.want.Unix() {
				t.Errorf("extractObjectModTime(%v) stores UnixNano %d (Unix %d), want %d (Unix %d)", tt.mtime, ns, got.Unix(), tt.want.UnixNano(), tt.want.Unix())
			}
		})
	}
}

// Issue #151: archive timestamps must not pin an extracted version ahead of
// subsequent ordinary writes, including when PAX or GNU supplies the timestamp.
func TestAPIExtractMTime(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIExtractMTime})
}

func extractMTimeSetVersioning(t *testing.T, router http.Handler, bucket string, root auth.Credentials, status string) {
	t.Helper()
	body := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>` + status + `</Status></VersioningConfiguration>`)
	sourceIdentityDoStatus(t, router, http.MethodPut, getBucketVersioningConfigURL("", bucket), body, nil, root, http.StatusOK)
}

func testAPIExtractMTime(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
	future := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	overflow := time.Unix(extractOverflowUnixSec, 0)
	small := []byte("extracted entry")
	// Entries above xioutil.MediumBlock are written synchronously by untar.
	large := bytes.Repeat([]byte("large extracted entry\n"), (2<<20)/22+1)
	for _, mode := range []string{"unversioned", "versioned", "suspended"} {
		switch mode {
		case "versioned":
			extractMTimeSetVersioning(t, router, bucket, root, "Enabled")
		case "suspended":
			extractMTimeSetVersioning(t, router, bucket, root, "Suspended")
		}
		for _, variant := range []string{
			"future", "future-pax", "future-large", "past", "near-now", "past-timezone", "zero", "epoch",
			"overflow-pax", "overflow-gnu", "overflow-pax-large", "overflow-gnu-large",
			"header-uppercase", "header-mixed-case", "header-duplicate", "header-multivalue",
			"header-encoded", "query-encoded-duplicate", "pax-source", "pax-source-uppercase",
			"replication-header", "replication-pax", "future-replication-header", "future-replication-pax",
		} {
			t.Run(instance+"/"+mode+"/"+variant, func(t *testing.T) {
				entry := "extract-mtime-" + mode + "-" + variant
				mtime := future
				// preserve: the tar entry time must be stored unchanged;
				// otherwise it must be replaced by the server time.
				preserve := false
				content := small
				format := tar.FormatUSTAR
				pax := make(map[string]string)
				h := make(http.Header)
				h.Set(xhttp.AmzSnowballExtract, "true")
				cred := regular
				query := ""
				// Source-mtime variants use a historical tar time and a
				// future source time, so a stored future time would show
				// that the source time was honoured.
				sourceTime := future.Format(time.RFC3339Nano)
				switch variant {
				case "future-pax":
					format = tar.FormatPAX
					mtime = future.Add(123456789 * time.Nanosecond)
				case "future-large":
					content = large
				case "past":
					mtime, preserve = past, true
				case "near-now":
					format = tar.FormatPAX
					mtime, preserve = UTCNow().Add(-time.Second), true
				case "past-timezone":
					mtime, preserve = past.In(time.FixedZone("UTC+8", 8*60*60)), true
				case "zero":
					format = tar.FormatPAX
					mtime = time.Time{}
				case "epoch":
					mtime = time.Unix(0, 0)
				case "overflow-pax", "overflow-pax-large":
					format, mtime = tar.FormatPAX, overflow
				case "overflow-gnu", "overflow-gnu-large":
					format, mtime = tar.FormatGNU, overflow
				case "header-uppercase":
					mtime, preserve = past, true
					h[strings.ToUpper(xhttp.MinIOSourceMTime)] = []string{sourceTime}
				case "header-mixed-case":
					mtime, preserve = past, true
					h["x-mInIo-SoUrCe-MtImE"] = []string{sourceTime}
				case "header-duplicate":
					mtime, preserve = past, true
					h.Add(xhttp.MinIOSourceMTime, sourceTime)
					h.Add(xhttp.MinIOSourceMTime, sourceTime)
				case "header-multivalue":
					mtime, preserve = past, true
					h.Set(xhttp.MinIOSourceMTime, sourceTime+","+sourceTime)
				case "header-encoded":
					mtime, preserve = past, true
					h.Set(xhttp.MinIOSourceMTime, url.QueryEscape(sourceTime))
				case "query-encoded-duplicate":
					mtime, preserve = past, true
					q := url.Values{xhttp.MinIOSourceMTime: {sourceTime, sourceTime}}
					query = "?" + strings.ReplaceAll(q.Encode(), "X-Minio", "%58-Minio")
				case "pax-source", "pax-source-uppercase", "replication-pax", "future-replication-pax":
					format = tar.FormatPAX
					key := xhttp.MinIOSourceMTime
					if variant == "pax-source-uppercase" {
						key = strings.ToUpper(key)
					}
					pax["minio.metadata."+key] = sourceTime
					if variant == "replication-pax" || variant == "future-replication-pax" {
						cred = replicator
					}
					if variant != "future-replication-pax" {
						mtime, preserve = past, true
					}
				case "replication-header", "future-replication-header":
					cred = replicator
					if variant == "replication-header" {
						mtime, preserve = past, true
					}
					h.Set(xhttp.MinIOSourceMTime, sourceTime)
				}
				if strings.HasSuffix(variant, "-large") {
					content = large
				}
				// A forged source flag must not bypass the ordinary tar cap.
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				var archive bytes.Buffer
				tw := tar.NewWriter(&archive)
				if err := tw.WriteHeader(&tar.Header{
					Name: entry, Mode: 0o644, Size: int64(len(content)), ModTime: mtime,
					Format: format, PAXRecords: pax,
				}); err != nil {
					t.Fatal(err)
				}
				if _, err := tw.Write(content); err != nil {
					t.Fatal(err)
				}
				if err := tw.Close(); err != nil {
					t.Fatal(err)
				}
				hdr, err := tar.NewReader(bytes.NewReader(archive.Bytes())).Next()
				if err != nil {
					t.Fatal(err)
				}
				switch {
				case variant == "future-pax":
					if hdr.PAXRecords["mtime"] == "" || !hdr.ModTime.Equal(mtime) {
						t.Fatalf("archive must carry future PAX mtime: header=%+v", hdr)
					}
				case strings.HasPrefix(variant, "overflow-"):
					// The archive must really carry the overflowing value
					// that defeats a plain After/UnixNano comparison.
					if hdr.ModTime.Unix() != extractOverflowUnixSec || hdr.ModTime.After(UTCNow()) ||
						hdr.ModTime.UnixNano() <= 0 || !time.Unix(0, hdr.ModTime.UnixNano()).After(future.Add(-time.Second)) {
						t.Fatalf("archive must carry overflowing mtime: Unix=%d UnixNano=%d", hdr.ModTime.Unix(), hdr.ModTime.UnixNano())
					}
					if (format == tar.FormatPAX) != (hdr.PAXRecords["mtime"] != "") {
						t.Fatalf("unexpected mtime encoding for %v: PAX records %v", format, hdr.PAXRecords)
					}
				}
				before := UTCNow()
				sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, entry+".tar")+query, archive.Bytes(), h, cred)
				after := UTCNow()
				oi, err := obj.GetObjectInfo(t.Context(), bucket, entry, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if preserve {
					if !oi.ModTime.Equal(mtime) {
						t.Errorf("extracted ModTime = %v, want preserved %v", oi.ModTime, mtime)
					}
				} else if oi.ModTime.Before(before) || oi.ModTime.After(after) {
					t.Errorf("extracted ModTime = %v, want server time in [%v, %v]", oi.ModTime, before, after)
				}
				if oi.ETag != getMD5Hash(content) {
					t.Errorf("extracted ETag = %q, want %q", oi.ETag, getMD5Hash(content))
				}
				switch mode {
				case "versioned":
					if oi.VersionID == "" || oi.VersionID == nullVersionID {
						t.Errorf("extracted object is not versioned: %q", oi.VersionID)
					}
				case "suspended":
					if oi.VersionID != "" && oi.VersionID != nullVersionID {
						t.Errorf("extracted object in suspended bucket has version %q, want null", oi.VersionID)
					}
				}
				newContent := []byte("ordinary PUT after extraction")
				sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, entry), newContent, nil, regular)
				got := sourceIdentityDo(t, router, http.MethodGet, getGetObjectURL("", bucket, entry), nil, nil, root)
				if !bytes.Equal(got.Body.Bytes(), newContent) {
					t.Errorf("latest GET = %.64q, want later PUT content %q", got.Body.Bytes(), newContent)
				}
				latest, err := obj.GetObjectInfo(t.Context(), bucket, entry, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if mode == "versioned" && (latest.VersionID == "" || latest.VersionID == oi.VersionID) {
					t.Errorf("latest version = %q, want a new version after extracted %q", latest.VersionID, oi.VersionID)
				}
				if latest.ModTime.Before(after) {
					t.Errorf("latest ModTime = %v, want ordinary PUT time after %v", latest.ModTime, after)
				}
			})
		}
	}
}
