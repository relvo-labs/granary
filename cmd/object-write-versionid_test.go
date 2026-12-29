// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func writeVersionBucket(bucket string) {
	meta := newBucketMetadata(bucket)
	meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
	meta.objectLockConfig = &objectlock.Config{ObjectLockEnabled: objectlock.Enabled}
	globalBucketMetadataSys.Set(bucket, meta)
}

func writeVersionFixture(t *testing.T, obj ObjectLayer, bucket, key, lock string) ObjectInfo {
	t.Helper()
	metadata := map[string]string{}
	if lock == "hold" {
		metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "ON"
	} else if lock != "" {
		metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = lock
		metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = UTCNow().Add(24 * time.Hour).Format(time.RFC3339)
	}
	oi, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
	if err != nil {
		t.Fatal(err)
	}
	return oi
}

func writeVersionUnchanged(t *testing.T, obj ObjectLayer, bucket string, before ObjectInfo, versions int) {
	t.Helper()
	after, err := obj.GetObjectInfo(t.Context(), bucket, before.Name, ObjectOptions{VersionID: before.VersionID})
	if err != nil || after.ETag != before.ETag || after.Size != before.Size {
		t.Errorf("original version changed: info=%+v err=%v", after, err)
	}
	listed, err := obj.ListObjectVersions(t.Context(), bucket, before.Name, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed.Objects) != versions {
		t.Errorf("version count = %d, want %d", len(listed.Objects), versions)
	}
}

func writeVersionInvalid(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "InvalidArgument" {
		t.Errorf("HTTP %d: %s, want 400 InvalidArgument", rec.Code, rec.Body.String())
	}
}

func writeVersionArchive(t *testing.T, pax map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	if err := tw.WriteHeader(&tar.Header{Name: "entry", Mode: 0o600, Size: 8, PAXRecords: pax}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("replaced")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// Ordinary PutObject permission must never select a destination version (#160).
func TestAPIWriteVersionIDRejected(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject")
		for _, lock := range []string{"", "GOVERNANCE", "COMPLIANCE", "hold"} {
			for i, query := range []string{"versionId=%s", "VersionId=%s", "versionID=%s", "version%%49d=%s", "versionId=&versionId=%s", "versionId=%s&versionId=null", "versionId=", "versionId=null", "versionId=%%20", "versionId=not-a-uuid", "versionId=%s%%2Cnull", "versionid=%s"} {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, lock, i), func(t *testing.T) {
					key := fmt.Sprintf("put-%s-%d", lock, i)
					before := writeVersionFixture(t, obj, bucket, key, lock)
					writeVersionFixture(t, obj, bucket, key, "") // Keep the protected version historical.
					if strings.Contains(query, "%s") {
						query = fmt.Sprintf(query, before.VersionID)
					} else {
						query = strings.ReplaceAll(query, "%%", "%")
					}
					// A source flag alone, including repeated/case-varied fields, grants nothing.
					header := http.Header{"x-mInIo-SoUrCe-RePlIcAtIoN-ReQuEsT": {"true", "true"}}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, key)+"?"+query, []byte("replaced"), header, user)
					writeVersionInvalid(t, rec)
					writeVersionUnchanged(t, obj, bucket, before, 2)
				})
			}
		}
		t.Run(instance+"/missing-version", func(t *testing.T) {
			rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, "absent")+"?versionId=11111111-1111-4111-8111-111111111111", []byte("replaced"), nil, user)
			writeVersionInvalid(t, rec)
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "absent", ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Errorf("rejected PUT created object: %v", err)
			}
		})
	}})
}

func TestAPIExtractVersionIDRejected(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject")
		for _, lock := range []string{"", "GOVERNANCE", "COMPLIANCE", "hold"} {
			for _, variant := range []string{"pax", "empty-pax", "null-pax", "case-pax", "query", "query-with-metadata", "conflict"} {
				t.Run(instance+"/"+lock+"/"+variant, func(t *testing.T) {
					prefix := "extract-" + lock + "-" + variant
					before := writeVersionFixture(t, obj, bucket, prefix+"/entry", lock)
					writeVersionFixture(t, obj, bucket, before.Name, "")
					pax := map[string]string{"minio.versionId": before.VersionID}
					query := ""
					switch variant {
					case "empty-pax":
						pax["minio.versionId"] = ""
					case "null-pax":
						pax["minio.versionId"] = "null"
					case "case-pax":
						pax = map[string]string{"minio.VersionID": before.VersionID}
					case "query":
						pax = nil
						query = "?versionId=" + before.VersionID
					case "query-with-metadata":
						pax = map[string]string{"minio.metadata.X-Amz-Meta-Test": "value"}
						query = "?versionId=" + before.VersionID
					case "conflict":
						query = "?versionId=11111111-1111-4111-8111-111111111111"
					}
					header := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}, xhttp.MinIOSourceReplicationRequest: {"true"}}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, prefix)+query, writeVersionArchive(t, pax), header, user)
					writeVersionInvalid(t, rec)
					writeVersionUnchanged(t, obj, bucket, before, 2)
				})
			}
		}
	}})
}

func TestAPIWriteVersionIDOtherEntrypoints(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
		writeVersionFixture(t, obj, bucket, "copy-source", "")
		for _, entry := range []string{"copy", "initiate", "complete"} {
			for i, query := range []string{"versionId=%s", "VersionId=%s", "versionID=%s", "version%%49d=%s", "versionId=&versionId=%s", "versionId=null", "versionId="} {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, entry, i), func(t *testing.T) {
					key := fmt.Sprintf("%s-%d", entry, i)
					before := writeVersionFixture(t, obj, bucket, key, "")
					if strings.Contains(query, "%s") {
						query = fmt.Sprintf(query, before.VersionID)
					}
					var rec *httptest.ResponseRecorder
					switch entry {
					case "copy":
						rec = mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, key)+"?"+query, nil, http.Header{xhttp.AmzCopySource: {"/" + bucket + "/copy-source"}}, user)
					case "initiate":
						rec = mpReplicaDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, key)+"&"+query, nil, nil, user)
						mpReplicaAssertNoUpload(t, obj, bucket, key)
					case "complete":
						upload := mpReplicaInit(t, router, bucket, key, "", nil, user)
						part := mpReplicaPart(t, router, bucket, key, upload, []byte("replaced"), nil, user)
						if part.Code != http.StatusOK {
							t.Fatal(part.Body.String())
						}
						etag := strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`)
						body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, etag)
						rec = mpReplicaDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, key, upload)+"&"+query, []byte(body), nil, user)
					}
					writeVersionInvalid(t, rec)
					writeVersionUnchanged(t, obj, bucket, before, 1)
				})
			}
		}
	}})
}

func TestAPIPostWriteVersionIDRejected(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject")
		for i, query := range []string{"versionId=%s", "VersionId=%s", "versionID=%s", "version%%49d=%s", "versionId=&versionId=%s", "versionId=null", "versionId="} {
			t.Run(fmt.Sprintf("%s/%d", instance, i), func(t *testing.T) {
				key := fmt.Sprintf("post-%d", i)
				before := writeVersionFixture(t, obj, bucket, key, "")
				if strings.Contains(query, "%s") {
					query = fmt.Sprintf(query, before.VersionID)
				}
				req := postReplicaRequest(t, bucket, key, user, nil, nil)
				req.URL.RawQuery = query
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				writeVersionInvalid(t, rec)
				writeVersionUnchanged(t, obj, bucket, before, 1)
			})
		}
	}})
}

func TestAPIWriteVersionIDReplicationAndOrdinary(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		for _, extract := range []bool{false, true} {
			for _, replicate := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/extract=%t/replicate=%t", instance, extract, replicate), func(t *testing.T) {
					key := fmt.Sprintf("allowed-%t-%t", extract, replicate)
					if extract {
						key += "/entry"
					}
					before := writeVersionFixture(t, obj, bucket, key, "")
					target := getPutObjectURL("", bucket, key)
					content := []byte("replaced")
					header := http.Header{}
					cred := regular
					if replicate {
						cred = replicator
						header.Set(xhttp.MinIOSourceReplicationRequest, "true")
					}
					if extract {
						prefix := strings.TrimSuffix(key, "/entry")
						target = getPutObjectURL("", bucket, prefix)
						header.Set(xhttp.AmzSnowballExtract, "true")
						header.Set(xhttp.MinIOSnowballPrefix, prefix)
						var pax map[string]string
						if replicate {
							pax = map[string]string{"minio.versionId": before.VersionID}
						}
						content = writeVersionArchive(t, pax)
					} else if replicate {
						target += "?versionId=" + before.VersionID
					}
					rec := putQueryReplicaRequest(t, router, target, content, header, cred)
					if rec.Code != http.StatusOK {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
					}
					latest, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if err != nil || latest.ETag != getMD5Hash([]byte("replaced")) {
						t.Fatalf("write missing: %+v %v", latest, err)
					}
					if replicate {
						if latest.VersionID != before.VersionID {
							t.Errorf("replication version = %q, want %q", latest.VersionID, before.VersionID)
						}
					} else {
						if latest.VersionID == before.VersionID {
							t.Error("ordinary write did not create a new version")
						}
						writeVersionUnchanged(t, obj, bucket, before, 2)
					}
				})
			}
		}
	}})
}

func TestAPIWriteVersionIDReplicationCopyMultipart(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
		writeVersionFixture(t, obj, bucket, "replication-copy-source", "")
		for _, entry := range []string{"copy", "multipart"} {
			t.Run(instance+"/"+entry, func(t *testing.T) {
				key := "replication-" + entry
				const version = "11111111-1111-4111-8111-111111111111"
				header := http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}
				if entry == "copy" {
					header.Set(xhttp.AmzCopySource, "/"+bucket+"/replication-copy-source")
					rec := mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, key)+"?versionId="+version, nil, header, user)
					if rec.Code != http.StatusOK {
						t.Fatalf("copy HTTP %d: %s", rec.Code, rec.Body.String())
					}
				} else {
					upload := mpReplicaInit(t, router, bucket, key, "versionId="+version, header, user)
					part := mpReplicaPart(t, router, bucket, key, upload, []byte("original"), header, user)
					if part.Code != http.StatusOK {
						t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
					}
					mpReplicaComplete(t, router, bucket, key, upload, part, header, user)
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: version})
				if err != nil || oi.VersionID != version || oi.Size != 8 {
					t.Errorf("replication lost destination version: %q, size %d, err %v", oi.VersionID, oi.Size, err)
				}
			})
		}
	}})
}
