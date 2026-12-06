// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const sourceIdentityFutureMTime = "2200-01-01T00:00:00Z"

func sourceIdentityDoStatus(t *testing.T, router http.Handler, method, target string, data []byte, h http.Header, cred auth.Credentials, want int) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, sourceIdentityRequest(t, method, target, data, h, cred))
	if rec.Code != want {
		t.Fatalf("%s HTTP %d, want %d: %s", method, rec.Code, want, rec.Body.String())
	}
	return rec
}

func sourceIdentityEnableVersioning(t *testing.T, router http.Handler, bucket string, root auth.Credentials) {
	t.Helper()
	body := []byte(`<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`)
	sourceIdentityDoStatus(t, router, http.MethodPut, getBucketVersioningConfigURL("", bucket), body, nil, root, http.StatusOK)
}

func sourceIdentityDeleteMarkers(t *testing.T, obj ObjectLayer, bucket, object string) (markers []ObjectInfo) {
	t.Helper()
	res, err := obj.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, oi := range res.Objects {
		if oi.Name == object && oi.DeleteMarker {
			markers = append(markers, oi)
		}
	}
	return markers
}

// Issue #129: DeleteObject permission must not choose the modification time
// or version of a delete marker through replication-only source headers. A
// future-dated marker would stay latest and hide every later write.
func TestAPISourceDeleteAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPISourceDeleteAuthorization})
}

func testAPISourceDeleteAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
	sourceIdentityEnableVersioning(t, router, bucket, root)
	deleter := newSSEReplTestUser(t, bucket, "s3:DeleteObject", "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:DeleteObject", "s3:PutObject", "s3:ReplicateDelete")
	sourceTime, _ := time.Parse(time.RFC3339Nano, sourceIdentityMTime)

	for _, name := range []string{
		"ordinary", "future", "past", "forged-source-flag", "uppercase", "mixed-case", "encoded-names",
		"duplicate", "comma-values", "invalid-time", "encoded-values", "query", "query-source-flag",
		"replicator-without-flag", "forced-marker", "forced-marker-replicator-without-flag",
		"replication", "replication-latest",
	} {
		t.Run(instance+"/delete/"+name, func(t *testing.T) {
			object := "identity-delete-" + name
			sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), []byte("v1"), nil, root)

			h := make(http.Header)
			h.Set(xhttp.MinIOSourceMTime, sourceIdentityFutureMTime)
			cred := deleter
			query := url.Values{}
			forcedVersion := ""
			switch name {
			case "ordinary":
				h = make(http.Header)
			case "past":
				h.Set(xhttp.MinIOSourceMTime, sourceIdentityMTime)
			case "forged-source-flag":
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			case "uppercase", "mixed-case", "encoded-names":
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				for k, v := range h.Clone() {
					delete(h, k)
					key := strings.ToUpper(k)
					if name == "mixed-case" {
						key = "x-mInIo-" + strings.TrimPrefix(k, "X-Minio-")
					}
					if name == "encoded-names" {
						key = "%58" + k[1:]
					}
					h[key] = v
				}
			case "duplicate":
				h.Add(xhttp.MinIOSourceMTime, sourceIdentityFutureMTime)
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			case "comma-values":
				h.Set(xhttp.MinIOSourceMTime, sourceIdentityFutureMTime+","+sourceIdentityFutureMTime)
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			case "invalid-time":
				// Unauthorized values are ignored before parsing, not rejected.
				h.Set(xhttp.MinIOSourceMTime, "invalid")
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			case "encoded-values":
				h.Set(xhttp.MinIOSourceMTime, url.QueryEscape(sourceIdentityFutureMTime))
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			case "query":
				query.Add(xhttp.MinIOSourceMTime, sourceIdentityFutureMTime)
				query.Add(xhttp.MinIOSourceReplicationRequest, "true")
				h = make(http.Header)
			case "query-source-flag":
				cred = replicator
				query.Add(xhttp.MinIOSourceReplicationRequest, "true")
			case "replicator-without-flag":
				cred = replicator
			case "forced-marker", "forced-marker-replicator-without-flag":
				// A forced delete marker would otherwise create a marker at
				// a caller-chosen version ID that does not exist yet.
				forcedVersion = uuid.New().String()
				query.Set(xhttp.VersionID, forcedVersion)
				h.Set(xhttp.MinIOSourceDeleteMarker, "true")
				if name == "forced-marker" {
					h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				} else {
					cred = replicator
				}
			case "replication":
				// Shape of the delete-marker replication request built by
				// replicateDelete (minio-go RemoveObject Internal options).
				cred = replicator
				forcedVersion = uuid.New().String()
				query.Set(xhttp.VersionID, forcedVersion)
				h.Set(xhttp.MinIOSourceMTime, sourceIdentityMTime)
				h.Set(xhttp.MinIOSourceDeleteMarker, "true")
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			case "replication-latest":
				// Authorized replication may carry a later source time.
				cred = replicator
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
			}
			target := getDeleteObjectURL("", bucket, object)
			if len(query) > 0 {
				target += "?" + strings.ReplaceAll(query.Encode(), "X-Minio", "%58-Minio")
			}
			before := UTCNow()
			sourceIdentityDoStatus(t, router, http.MethodDelete, target, nil, h, cred, http.StatusNoContent)
			after := UTCNow()

			markers := sourceIdentityDeleteMarkers(t, obj, bucket, object)
			switch name {
			case "forced-marker", "forced-marker-replicator-without-flag":
				if len(markers) != 0 {
					t.Fatalf("unauthorized forced delete marker created: version=%s mtime=%v", markers[0].VersionID, markers[0].ModTime)
				}
			case "replication":
				if len(markers) != 1 || markers[0].VersionID != forcedVersion || !markers[0].ModTime.Equal(sourceTime) {
					t.Fatalf("replicated delete marker lost source identity: %+v", markers)
				}
			case "replication-latest":
				want, _ := time.Parse(time.RFC3339Nano, sourceIdentityFutureMTime)
				if len(markers) != 1 || !markers[0].ModTime.Equal(want) {
					t.Fatalf("replicated delete marker lost source mtime: %+v", markers)
				}
				return // An authorized future marker is expected to stay latest.
			default:
				if len(markers) != 1 {
					t.Fatalf("got %d delete markers, want 1", len(markers))
				}
				if mt := markers[0].ModTime; mt.Before(before) || mt.After(after) {
					t.Errorf("delete marker ModTime = %v, want server time in [%v, %v]", mt, before, after)
				}
			}

			// A later legitimate write must become the latest version.
			v2 := []byte("v2 after delete")
			sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), v2, nil, root)
			oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if err != nil {
				t.Fatalf("write after DELETE hidden: %v", err)
			}
			if oi.ETag != getMD5Hash(v2) {
				t.Errorf("latest ETag = %q, want new write %q", oi.ETag, getMD5Hash(v2))
			}
		})
	}

	// DeleteObjects never reads source headers; keep it that way.
	for _, name := range []string{"forged", "forged-replicator"} {
		t.Run(instance+"/delete-objects/"+name, func(t *testing.T) {
			object := "identity-delete-objects-" + name
			sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), []byte("v1"), nil, root)
			body := []byte(fmt.Sprintf(`<Delete><Object><Key>%s</Key></Object></Delete>`, object))
			sum := md5.Sum(body)
			h := make(http.Header)
			h.Set("Content-Md5", base64.StdEncoding.EncodeToString(sum[:]))
			h.Set(xhttp.MinIOSourceMTime, sourceIdentityFutureMTime)
			h.Set(xhttp.MinIOSourceDeleteMarker, "true")
			h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			cred := deleter
			if name == "forged-replicator" {
				cred = replicator
			}
			before := UTCNow()
			rec := sourceIdentityDoStatus(t, router, http.MethodPost, getMultiDeleteObjectURL("", bucket), body, h, cred, http.StatusOK)
			after := UTCNow()
			if strings.Contains(rec.Body.String(), "<Error>") {
				t.Fatalf("DeleteObjects failed: %s", rec.Body.String())
			}
			markers := sourceIdentityDeleteMarkers(t, obj, bucket, object)
			if len(markers) != 1 {
				t.Fatalf("got %d delete markers, want 1", len(markers))
			}
			if mt := markers[0].ModTime; mt.Before(before) || mt.After(after) {
				t.Errorf("delete marker ModTime = %v, want server time in [%v, %v]", mt, before, after)
			}
			v2 := []byte("v2 after batch delete")
			sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), v2, nil, root)
			if oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); err != nil || oi.ETag != getMD5Hash(v2) {
				t.Fatalf("write after DeleteObjects hidden: err=%v etag=%q", err, oi.ETag)
			}
		})
	}
}

// Issue #129: PutObjectExtract and POST policy uploads share the PUT options
// path; ordinary callers must not set source identity through either the
// request headers or PAX "minio.metadata." records.
func TestAPISourceIdentityExtractAndPostPolicy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPISourceIdentityExtractAndPostPolicy})
}

func testAPISourceIdentityExtractAndPostPolicy(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	content := []byte("issue 129 extract entry")
	entryTime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	forgedTime, _ := time.Parse(time.RFC3339Nano, sourceIdentityMTime)
	forgedETag := sourceIdentityHeaders().Get(xhttp.MinIOSourceETag)

	for _, source := range []string{"pax", "pax-uppercase", "header", "header-uppercase"} {
		t.Run(instance+"/extract/"+source, func(t *testing.T) {
			entry := "identity-extract-" + source
			hdr := &tar.Header{Name: entry, Mode: 0o644, Size: int64(len(content)), ModTime: entryTime}
			h := make(http.Header)
			h.Set(xhttp.AmzSnowballExtract, "true")
			if strings.HasPrefix(source, "pax") {
				hdr.Format = tar.FormatPAX
				hdr.PAXRecords = make(map[string]string)
				for k, v := range sourceIdentityHeaders() {
					if source == "pax-uppercase" {
						k = strings.ToUpper(k)
					}
					hdr.PAXRecords["minio.metadata."+k] = v[0]
				}
				hdr.PAXRecords["minio.metadata."+xhttp.MinIOSourceReplicationRequest] = "true"
			} else {
				for k, v := range sourceIdentityHeaders() {
					if source == "header-uppercase" {
						k = strings.ToUpper(k)
					}
					h[k] = v
				}
			}
			h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			var archive bytes.Buffer
			tw := tar.NewWriter(&archive)
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write(content); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, entry+".tar"), archive.Bytes(), h, regular)
			oi, err := obj.GetObjectInfo(t.Context(), bucket, entry, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if oi.ETag != getMD5Hash(content) {
				t.Errorf("extracted ETag = %q, want content MD5 %q (forged %q)", oi.ETag, getMD5Hash(content), forgedETag)
			}
			if oi.ModTime.Equal(forgedTime) {
				t.Errorf("extracted ModTime = forged source mtime %v", oi.ModTime)
			}
		})
	}

	for _, variant := range []string{"canonical", "uppercase"} {
		t.Run(instance+"/post-policy/"+variant, func(t *testing.T) {
			objectName := "identity-post-" + variant
			data := []byte("issue 129 post policy")
			now := UTCNow()
			region := globalSite.Region()
			credStr := getCredentialString(regular.AccessKey, region, now)
			conds := []string{
				fmt.Sprintf(`["eq", "$bucket", %q]`, bucket),
				fmt.Sprintf(`["eq", "$key", %q]`, objectName+"/upload.txt"),
				`["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"]`,
				fmt.Sprintf(`["eq", "$x-amz-date", %q]`, now.Format(iso8601DateFormat)),
				fmt.Sprintf(`["eq", "$x-amz-credential", %q]`, credStr),
				`["eq", "$x-amz-meta-uuid", "1234"]`,
				`["eq", "$content-encoding", "gzip"]`,
			}
			form := map[string]string{}
			for k, v := range sourceIdentityHeaders() {
				form[strings.ToLower(k)] = v[0]
			}
			form[strings.ToLower(xhttp.MinIOSourceReplicationRequest)] = "true"
			for k, v := range form {
				conds = append(conds, fmt.Sprintf(`["eq", "$%s", %q]`, k, v))
			}
			policyDoc := fmt.Sprintf(`{"expiration": %q, "conditions": [%s]}`,
				now.Add(5*time.Minute).Format(iso8601TimeFormat), strings.Join(conds, ", "))
			req, err := newPostRequestV4Generic("", bucket, objectName, data, regular.AccessKey, regular.SecretKey, region,
				now, []byte(policyDoc), form, true, false, false)
			if err != nil {
				t.Fatal(err)
			}
			// POST policy signs the form, not the request headers.
			for k, v := range sourceIdentityHeaders() {
				if variant == "uppercase" {
					k = strings.ToUpper(k)
				}
				req.Header[k] = v
			}
			req.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
			// Round-trip through the HTTP parser for real wire casing.
			var wire bytes.Buffer
			if err = req.Write(&wire); err != nil {
				t.Fatal(err)
			}
			if req, err = http.ReadRequest(bufio.NewReader(&wire)); err != nil {
				t.Fatal(err)
			}
			defer req.Body.Close()
			before := UTCNow()
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusNoContent {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			oi, err := obj.GetObjectInfo(t.Context(), bucket, objectName+"/upload.txt", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			// POST may use a random ETag when Content-MD5 is absent; it
			// must never be the forged source ETag.
			if oi.ETag == forgedETag {
				t.Errorf("POST ETag = forged source ETag %q", oi.ETag)
			}
			if oi.ModTime.Before(before) || oi.ModTime.After(UTCNow()) {
				t.Errorf("POST ModTime = %v, want server time >= %v", oi.ModTime, before)
			}
		})
	}
}
