// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func replicaRepairBucket(t *testing.T, bucket string) {
	t.Helper()
	meta := newBucketMetadata(bucket)
	meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
	var err error
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

func replicaRepairFixture(t *testing.T, obj ObjectLayer, bucket, object, version, lock string) ObjectInfo {
	t.Helper()
	md := map[string]string{}
	switch lock {
	case "COMPLIANCE", "GOVERNANCE":
		md[strings.ToLower(xhttp.AmzObjectLockMode)] = lock
		md[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = UTCNow().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	case "hold":
		md[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "ON"
	}
	oi, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{Versioned: true, VersionID: version, UserDefined: md})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func replicaRepairContent(t *testing.T, obj ObjectLayer, bucket, object, version, want string) {
	t.Helper()
	gr, err := obj.GetObjectNInfo(t.Context(), bucket, object, nil, nil, ObjectOptions{VersionID: version})
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	data, err := io.ReadAll(gr)
	if err != nil || string(data) != want {
		t.Errorf("stored content=%q want %q, err=%v", data, want, err)
	}
}

func replicaRepairLocked(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || mpReplicaErrorCode(t, rec) != "InvalidRequest" || !strings.Contains(rec.Body.String(), "Object is WORM protected and cannot be overwritten") {
		t.Errorf("HTTP %d: %s; want existing WORM rejection", rec.Code, rec.Body.String())
	}
}

func TestAPIReplicaPostLockedContent(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		bypass := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:BypassGovernanceRetention")
		request := func(t *testing.T, object, query string, cred auth.Credentials, replica, bypassHeader bool) *httptest.ResponseRecorder {
			t.Helper()
			var conds []string
			var fields [][2]string
			if replica {
				conds = []string{`["eq", "$x-amz-replication-status", "REPLICA"]`}
				fields = [][2]string{{`name="x-aMz-rEpLiCaTiOn-sTaTuS"`, "REPLICA"}}
			}
			req := postReplicaRequest(t, bucket, object, cred, conds, fields)
			req.URL.RawQuery = query
			if replica {
				req.Header.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
				req.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
			}
			if bypassHeader {
				req.Header.Set(xhttp.AmzObjectLockBypassGovernance, "true")
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			return rec
		}
		for _, lock := range []string{"COMPLIANCE", "hold", "GOVERNANCE"} {
			for _, replica := range []bool{false, true} {
				for _, variant := range []string{"selected", "encoded-query", "duplicate-query", "null"} {
					t.Run(fmt.Sprintf("%s/%s/replica=%t/%s", instance, lock, replica, variant), func(t *testing.T) {
						object := fmt.Sprintf("post-lock-%s-%t-%s", lock, replica, variant)
						version := ""
						if variant == "null" {
							version = nullVersionID
						}
						oi := replicaRepairFixture(t, obj, bucket, object, version, lock)
						if version == "" {
							version = oi.VersionID
						}
						query := "versionId=" + version
						switch variant {
						case "encoded-query":
							query = "%76ersionId=" + version
						case "duplicate-query":
							query += "&versionId=" + mustGetUUID()
						}
						cred := regular
						if replica {
							cred = replicator
						}
						rec := request(t, object, query, cred, replica, false)
						replicaRepairLocked(t, rec)
						replicaRepairContent(t, obj, bucket, object, version, "original")
					})
				}
			}
		}
		for _, kind := range []string{"unprotected", "missing", "new-version", "governance-bypass", "governance-no-permission"} {
			t.Run(instance+"/positive/"+kind, func(t *testing.T) {
				object := "post-positive-" + kind
				version := mustGetUUID()
				query := "versionId=" + version
				if kind != "missing" {
					lock := ""
					if strings.HasPrefix(kind, "governance") {
						lock = "GOVERNANCE"
					}
					if kind == "new-version" {
						lock = "COMPLIANCE"
					}
					replicaRepairFixture(t, obj, bucket, object, version, lock)
				}
				if kind == "new-version" {
					query = ""
				}
				cred := replicator
				if kind == "governance-bypass" {
					cred = bypass
				}
				rec := request(t, object, query, cred, true, strings.HasPrefix(kind, "governance"))
				if kind == "governance-no-permission" {
					if rec.Code != http.StatusForbidden {
						t.Errorf("HTTP %d want 403: %s", rec.Code, rec.Body.String())
					}
					replicaRepairContent(t, obj, bucket, object, version, "original")
					return
				}
				if rec.Code != http.StatusNoContent {
					t.Fatalf("POST HTTP %d: %s", rec.Code, rec.Body.String())
				}
				if kind == "new-version" {
					replicaRepairContent(t, obj, bucket, object, version, "original")
					version = ""
				}
				replicaRepairContent(t, obj, bucket, object, version, "post payload")
			})
		}
	}})
}

func TestAPIReplicaMultipartNullLockedContent(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		h := http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
		for _, lock := range []string{"COMPLIANCE", "hold", "GOVERNANCE", "unprotected", "missing"} {
			for _, existed := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/existed=%t", instance, lock, existed), func(t *testing.T) {
					object := fmt.Sprintf("multipart-null-%s-%t", lock, existed)
					if existed {
						replicaRepairFixture(t, obj, bucket, object, nullVersionID, "")
					}
					upload := mpReplicaInit(t, router, bucket, object, "versionId=null", h, replicator)
					info, err := obj.GetMultipartInfo(t.Context(), bucket, object, upload, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if info.VersionID != nullVersionID {
						t.Errorf("persisted version=%q, want null", info.VersionID)
					}
					part := mpReplicaPart(t, router, bucket, object, upload, []byte("replacement"), h, replicator)
					if part.Code != http.StatusOK {
						t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
					}
					if lock != "missing" {
						replicaRepairFixture(t, obj, bucket, object, nullVersionID, lock)
					}
					// A different query selector must not replace the persisted null ID.
					target := getCompleteMultipartUploadURL("", bucket, object, upload) + "&versionId=" + mustGetUUID()
					etag := strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`)
					body := []byte(fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, etag))
					rec := mpReplicaDo(t, router, http.MethodPost, target, body, h, replicator)
					if lock == "unprotected" || lock == "missing" {
						if rec.Code != http.StatusOK {
							t.Fatalf("complete HTTP %d: %s", rec.Code, rec.Body.String())
						}
						replicaRepairContent(t, obj, bucket, object, nullVersionID, "replacement")
					} else {
						replicaRepairLocked(t, rec)
						replicaRepairContent(t, obj, bucket, object, nullVersionID, "original")
					}
				})
			}
		}
	}})
}

func TestAPIReplicaMetadataCompressionCompatibility(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject", "s3:PutObjectRetention")
		data := bytes.Repeat([]byte("Granary compressed replica contents\n"), compMinIndexSize/35+100)
		if len(data) <= compMinIndexSize {
			t.Fatal("fixture must exercise compression indexes")
		}
		globalCompressConfigMu.Lock()
		previous := globalCompressConfig
		globalCompressConfigMu.Unlock()
		t.Cleanup(func() {
			globalCompressConfigMu.Lock()
			globalCompressConfig = previous
			globalCompressConfigMu.Unlock()
		})
		configure := func(enabled bool) {
			globalCompressConfigMu.Lock()
			globalCompressConfig.Enabled = enabled
			globalCompressConfig.AllowEncrypted = true
			globalCompressConfig.MimeTypes = nil
			globalCompressConfig.Extensions = nil
			globalCompressConfigMu.Unlock()
		}
		for _, tc := range []struct {
			name             string
			before, after    bool
			oldType, newType string
			encrypted        bool
		}{
			{"disable", true, false, "text/plain", "text/plain", false},
			{"exclude-mime", true, true, "text/plain", "application/zip", false},
			{"enable", false, true, "text/plain", "text/plain", false},
			{"include-mime", true, true, "application/zip", "text/plain", false},
			{"encrypted-disable", true, false, "text/plain", "text/plain", true},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				if tc.encrypted {
					zipListTestEnableKMS(t)
				}
				configure(tc.before)
				object := "compression-replica-" + tc.name
				h := http.Header{}
				h.Set(xhttp.ContentType, tc.oldType)
				h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
				h.Set(xhttp.AmzObjectLockRetainUntilDate, UTCNow().Add(48*time.Hour).UTC().Format(time.RFC3339))
				if tc.encrypted {
					h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
				}
				rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), data, h, root)
				if rec.Code != http.StatusOK {
					t.Fatalf("initial PUT HTTP %d: %s", rec.Code, rec.Body.String())
				}
				before, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				compressed := tc.before && tc.oldType == "text/plain"
				if before.IsCompressed() != compressed {
					t.Fatalf("initial compressed=%t want %t", before.IsCompressed(), compressed)
				}
				if compressed && (len(before.Parts) == 0 || len(before.Parts[0].Index) == 0) {
					t.Fatal("compressed fixture must have an index")
				}
				configure(tc.after)
				h = http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
				h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+object+"?versionId="+before.VersionID)
				h.Set(xhttp.AmzMetadataDirective, "REPLACE")
				h.Set(xhttp.ContentType, tc.newType)
				for _, key := range []string{xhttp.AmzObjectLockMode, xhttp.AmzObjectLockRetainUntilDate} {
					h.Set(key, before.UserDefined[strings.ToLower(key)])
				}
				h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, UTCNow().UTC().Format(time.RFC3339))
				rec = mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+before.VersionID, nil, h, replicator)
				if rec.Code != http.StatusOK {
					t.Fatalf("metadata COPY HTTP %d: %s", rec.Code, rec.Body.String())
				}
				after, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: before.VersionID})
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{ReservedMetadataPrefix + "compression", ReservedMetadataPrefix + "actual-size"} {
					if after.UserDefined[key] != before.UserDefined[key] {
						t.Errorf("decoder metadata %s changed from %q to %q", key, before.UserDefined[key], after.UserDefined[key])
					}
				}
				if after.IsCompressed() != compressed || !reflect.DeepEqual(before.Parts, after.Parts) {
					t.Error("metadata COPY changed data compression or part/index information")
				}
				if after.ContentType != tc.newType {
					t.Errorf("Content-Type=%q want %q", after.ContentType, tc.newType)
				}
				for _, ranged := range []bool{false, true} {
					hdr := http.Header{}
					want := data
					status := http.StatusOK
					if ranged {
						start := compMinIndexSize + 10
						end := start + 199
						hdr.Set(xhttp.Range, fmt.Sprintf("bytes=%d-%d", start, end))
						want = data[start : end+1]
						status = http.StatusPartialContent
					}
					rec = mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, object)+"?versionId="+before.VersionID, nil, hdr, replicator)
					if rec.Code != status || !bytes.Equal(rec.Body.Bytes(), want) {
						t.Errorf("range=%t GET HTTP %d, bytes=%d; want HTTP %d and original %d bytes", ranged, rec.Code, rec.Body.Len(), status, len(want))
					}
				}
			})
		}
	}})
}
