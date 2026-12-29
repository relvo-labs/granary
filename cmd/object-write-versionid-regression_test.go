// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func TestAPIExtractVersionIDImplicitDirectoryRetention(t *testing.T) {
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, header := range []*tar.Header{
		{Name: "d/", Typeflag: tar.TypeDir, Mode: 0o755},
		{Name: "d/f", Typeflag: tar.TypeReg, Mode: 0o600, Size: 4},
	} {
		if err := tw.WriteHeader(header); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := tw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:PutObjectRetention")
		for _, mode := range []string{"COMPLIANCE", "GOVERNANCE"} {
			t.Run(instance+"/"+mode, func(t *testing.T) {
				meta := newBucketMetadata(bucket)
				meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
				var err error
				meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>` + mode + `</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
				if err != nil {
					t.Fatal(err)
				}
				globalBucketMetadataSys.Set(bucket, meta)
				prefix := "implicit-" + strings.ToLower(mode)
				for attempt := 1; attempt <= 2; attempt++ {
					header := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, prefix), archive.Bytes(), header, user)
					if rec.Code != http.StatusOK {
						t.Errorf("Extract #%d HTTP %d: %s", attempt, rec.Code, rec.Body.String())
					}
					rec = putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, prefix+"/p/"), nil, nil, user)
					if rec.Code != http.StatusOK {
						t.Errorf("directory PUT #%d HTTP %d: %s", attempt, rec.Code, rec.Body.String())
					}
				}
				for _, key := range []string{prefix + "/d/", prefix + "/d/f", prefix + "/p/"} {
					info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					retention := objectlock.GetObjectRetentionMeta(info.UserDefined)
					if string(retention.Mode) != mode || !retention.RetainUntilDate.After(UTCNow()) {
						t.Errorf("%s lost default retention: %+v", key, retention)
					}
					if strings.HasSuffix(key, "/d/f") && info.ETag != getMD5Hash([]byte("data")) {
						t.Errorf("Extract file content missing: %+v", info)
					}
				}
			})
		}
	}})
}

func TestPutObjectLockVersionIDNonLockOptions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
		for _, enabled := range []bool{false, true} {
			objectLockTestBucket(bucket, enabled)
			for _, variant := range []string{"part-number", "delete-marker"} {
				t.Run(fmt.Sprintf("%s/lock=%t/%s", instance, enabled, variant), func(t *testing.T) {
					req := httptest.NewRequest(http.MethodPut, "/"+bucket+"/entry", nil)
					if variant == "part-number" {
						req.URL.RawQuery = "partNumber=invalid"
					} else {
						req.Header.Set(xhttp.MinIOSourceDeleteMarker, "invalid")
					}
					if err := req.ParseForm(); err != nil {
						t.Fatal(err)
					}
					ctx := newContext(req, httptest.NewRecorder(), "PutObject")
					getInfo := func(context.Context, string, string, ObjectOptions) (ObjectInfo, error) {
						t.Error("lock guard unexpectedly looked up an object")
						return ObjectInfo{}, nil
					}
					mode, date, hold, code := checkPutObjectLockAllowed(ctx, req, bucket, "entry", getInfo, ErrNone, ErrNone)
					if !enabled && (code != ErrNone || mode != "" || !date.IsZero() || hold.Status != "") {
						t.Errorf("non-lock bucket parsed irrelevant options: %v %v %v %v", mode, date, hold, code)
					}
					if enabled && code == ErrNone {
						t.Error("lock-enabled bucket ignored malformed options")
					}
				})
			}
		}
	}})
}

func TestAPIWriteVersionIDBeforeTagPolicy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::%s/*"},
		{"Effect":"Deny","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"old"}}}`, bucket, bucket))
		repairTagFixture(t, obj, bucket, "source", "", true)
		for _, operation := range []string{"put", "copy", "multipart", "extract"} {
			for _, sourceFlag := range []bool{false, true} {
				for _, exists := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/source=%t/exists=%t", instance, operation, sourceFlag, exists), func(t *testing.T) {
						prefix := fmt.Sprintf("policy-%s-%t-%t", operation, sourceFlag, exists)
						before := repairTagFixture(t, obj, bucket, prefix+"/entry", "test=old", true)
						versionID := "11111111-1111-4111-8111-111111111111"
						if exists {
							versionID = before.VersionID
						}
						target := getPutObjectURL("", bucket, before.Name) + "?versionId=" + versionID
						header := http.Header{}
						if sourceFlag {
							header.Set(xhttp.MinIOSourceReplicationRequest, "true")
						}
						method, body := http.MethodPut, []byte("replaced")
						switch operation {
						case "copy":
							header.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
							body = nil
						case "multipart":
							method, body = http.MethodPost, nil
							target += "&uploads"
						case "extract":
							target = getPutObjectURL("", bucket, prefix)
							header.Set(xhttp.AmzSnowballExtract, "true")
							header.Set(xhttp.MinIOSnowballPrefix, prefix)
							body = writeVersionArchive(t, map[string]string{"minio.versionId": versionID})
						}
						rec := mpReplicaDo(t, router, method, target, body, header, user)
						writeVersionInvalid(t, rec)
						writeVersionUnchanged(t, obj, bucket, before, 1)
					})
				}
			}
		}
		// ReplicateObject may itself depend on the selected version's stored tags.
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"},
		{"Effect":"Allow","Action":"s3:ReplicateObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"old"}}}`, bucket, bucket))
		for _, extract := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/conditional-replication/extract=%t", instance, extract), func(t *testing.T) {
				prefix := fmt.Sprintf("conditional-%t", extract)
				before := repairTagFixture(t, obj, bucket, prefix+"/entry", "test=old", true)
				target := getPutObjectURL("", bucket, before.Name) + "?versionId=" + before.VersionID
				header := http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}
				body := []byte("replaced")
				if extract {
					target = getPutObjectURL("", bucket, prefix)
					header.Set(xhttp.AmzSnowballExtract, "true")
					header.Set(xhttp.MinIOSnowballPrefix, prefix)
					body = writeVersionArchive(t, map[string]string{"minio.versionId": before.VersionID})
				}
				rec := putQueryReplicaRequest(t, router, target, body, header, user)
				if rec.Code != http.StatusOK {
					t.Fatalf("tag-conditioned replication HTTP %d: %s", rec.Code, rec.Body.String())
				}
				after, err := obj.GetObjectInfo(t.Context(), bucket, before.Name, ObjectOptions{VersionID: before.VersionID})
				if err != nil || after.ETag != getMD5Hash([]byte("replaced")) {
					t.Fatalf("tag-conditioned replication did not write selected version: %v", err)
				}
				writeVersionUnchanged(t, obj, bucket, after, 1)
			})
		}
	}})
}
