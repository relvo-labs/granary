// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func TestExtractObjectModTime(t *testing.T) {
	now := time.Date(2026, 12, 6, 1, 2, 3, 123456789, time.UTC)
	for _, tt := range []struct {
		name  string
		mtime time.Time
		want  time.Time
	}{
		{name: "past", mtime: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC), want: time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)},
		{name: "equal", mtime: now, want: now},
		{name: "one-nanosecond-before", mtime: now.Add(-time.Nanosecond), want: now.Add(-time.Nanosecond)},
		{name: "one-nanosecond-after", mtime: now.Add(time.Nanosecond), want: now},
		{name: "equal-other-timezone", mtime: now.In(time.FixedZone("UTC+8", 8*60*60)), want: now},
		{name: "past-other-timezone", mtime: now.Add(-time.Nanosecond).In(time.FixedZone("UTC-8", -8*60*60)), want: now.Add(-time.Nanosecond)},
		{name: "future-other-timezone", mtime: now.Add(time.Nanosecond).In(time.FixedZone("UTC-8", -8*60*60)), want: now},
		{name: "zero", mtime: time.Time{}, want: now},
		{name: "epoch", mtime: time.Unix(0, 0), want: now},
		{name: "before-epoch", mtime: time.Unix(-1, 0), want: now},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := extractObjectModTime(tt.mtime, now); !got.Equal(tt.want) {
				t.Errorf("extractObjectModTime(%v, %v) = %v, want %v", tt.mtime, now, got, tt.want)
			}
		})
	}
}

// Issue #151: archive timestamps must not pin an extracted version ahead of
// subsequent ordinary writes, including when PAX supplies the timestamp.
func TestAPIExtractMTime(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIExtractMTime})
}

func testAPIExtractMTime(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
	future := time.Date(2200, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	content := []byte("extracted entry")
	for _, versioned := range []bool{false, true} {
		mode := "unversioned"
		if versioned {
			mode = "versioned"
			sourceIdentityEnableVersioning(t, router, bucket, root)
		}
		for _, variant := range []string{
			"future", "future-pax", "past", "near-now", "past-timezone", "zero", "epoch",
			"header-uppercase", "header-mixed-case", "header-duplicate", "header-multivalue",
			"header-encoded", "query-encoded-duplicate", "pax-source", "pax-source-uppercase",
			"replication-header", "replication-pax", "future-replication-header", "future-replication-pax",
		} {
			t.Run(instance+"/"+mode+"/"+variant, func(t *testing.T) {
				entry := "extract-mtime-" + mode + "-" + variant
				mtime := future
				format := tar.FormatUSTAR
				pax := make(map[string]string)
				h := make(http.Header)
				h.Set(xhttp.AmzSnowballExtract, "true")
				cred := regular
				query := ""
				sourceTime := future.Format(time.RFC3339Nano)
				switch variant {
				case "future-pax":
					format = tar.FormatPAX
					mtime = future.Add(123456789 * time.Nanosecond)
				case "past":
					mtime = past
				case "near-now":
					format = tar.FormatPAX
					mtime = UTCNow().Add(-time.Second)
				case "past-timezone":
					mtime = past.In(time.FixedZone("UTC+8", 8*60*60))
				case "zero":
					format = tar.FormatPAX
					mtime = time.Time{}
				case "epoch":
					mtime = time.Unix(0, 0)
				case "header-uppercase":
					h[strings.ToUpper(xhttp.MinIOSourceMTime)] = []string{sourceTime}
				case "header-mixed-case":
					h["x-mInIo-SoUrCe-MtImE"] = []string{sourceTime}
				case "header-duplicate":
					h.Add(xhttp.MinIOSourceMTime, sourceTime)
					h.Add(xhttp.MinIOSourceMTime, sourceTime)
				case "header-multivalue":
					h.Set(xhttp.MinIOSourceMTime, sourceTime+","+sourceTime)
				case "header-encoded":
					h.Set(xhttp.MinIOSourceMTime, url.QueryEscape(sourceTime))
				case "query-encoded-duplicate":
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
					if variant == "replication-pax" {
						mtime = past
					}
				case "replication-header", "future-replication-header":
					cred = replicator
					if variant == "replication-header" {
						mtime = past
					}
					h.Set(xhttp.MinIOSourceMTime, sourceTime)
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
				if variant == "future-pax" {
					hdr, err := tar.NewReader(bytes.NewReader(archive.Bytes())).Next()
					if err != nil || hdr.PAXRecords["mtime"] == "" || !hdr.ModTime.Equal(mtime) {
						t.Fatalf("archive must carry future PAX mtime: header=%+v err=%v", hdr, err)
					}
				}
				before := UTCNow()
				sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, entry+".tar")+query, archive.Bytes(), h, cred)
				after := UTCNow()
				oi, err := obj.GetObjectInfo(t.Context(), bucket, entry, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if mtime.Unix() <= 0 || mtime.After(before) {
					if oi.ModTime.Before(before) || oi.ModTime.After(after) {
						t.Errorf("extracted ModTime = %v, want server time in [%v, %v]", oi.ModTime, before, after)
					}
				} else if !oi.ModTime.Equal(mtime) {
					t.Errorf("extracted ModTime = %v, want preserved %v", oi.ModTime, mtime)
				}
				if oi.ETag != getMD5Hash(content) {
					t.Errorf("extracted ETag = %q, want %q", oi.ETag, getMD5Hash(content))
				}
				if versioned && (oi.VersionID == "" || oi.VersionID == nullVersionID) {
					t.Errorf("extracted object is not versioned: %q", oi.VersionID)
				}
				newContent := []byte("ordinary PUT after extraction")
				sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, entry), newContent, nil, regular)
				got := sourceIdentityDo(t, router, http.MethodGet, getGetObjectURL("", bucket, entry), nil, nil, root)
				if !bytes.Equal(got.Body.Bytes(), newContent) {
					t.Errorf("latest GET = %q, want later PUT content %q", got.Body.Bytes(), newContent)
				}
				latest, err := obj.GetObjectInfo(t.Context(), bucket, entry, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if versioned && (latest.VersionID == "" || latest.VersionID == oi.VersionID) {
					t.Errorf("latest version = %q, want a new version after extracted %q", latest.VersionID, oi.VersionID)
				}
			})
		}
	}
}
