// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Use the same Core.CopyObject, getCopyObjMetadata and AdvancedPutOptions as
// ReplicateObjectInfo.replicateAll's metadata-only branch, including the
// absence of a governance bypass header. The destination version already exists.
func TestAPIWriteVersionIDLockedMetadataReplication(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold")
		server := httptest.NewServer(router)
		defer server.Close()
		client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{Creds: credentials.NewStaticV4(replicator.AccessKey, replicator.SecretKey, ""), Region: globalSite.Region()})
		if err != nil {
			t.Fatal(err)
		}
		core := minio.Core{Client: client}
		for _, lock := range []string{"COMPLIANCE", "hold", "GOVERNANCE"} {
			t.Run(instance+"/"+lock, func(t *testing.T) {
				before := writeVersionFixture(t, obj, bucket, "metadata-replica-"+strings.ToLower(lock), lock)
				// A newer version must not be selected instead of the historical replica.
				latest := writeVersionFixture(t, obj, bucket, before.Name, "")
				source := before
				source.UserDefined = map[string]string{}
				for k, v := range before.UserDefined {
					source.UserDefined[k] = v
				}
				source.UserTags = "replicated=updated"
				stamp := UTCNow().Add(time.Minute).UTC().Truncate(time.Second)
				opts := minio.PutObjectOptions{Internal: minio.AdvancedPutOptions{SourceVersionID: before.VersionID, ReplicationRequest: true, TaggingTimestamp: stamp}}
				until := UTCNow().Add(48 * time.Hour).UTC().Truncate(time.Second)
				if lock != "hold" {
					source.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = until.Format(time.RFC3339)
					opts.Internal.RetentionTimestamp = stamp
				} else {
					source.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "OFF"
					opts.Internal.LegalholdTimestamp = stamp
				}
				_, err = core.CopyObject(t.Context(), bucket, before.Name, bucket, before.Name, getCopyObjMetadata(source, ""), minio.CopySrcOptions{Bucket: bucket, Object: before.Name, VersionID: before.VersionID}, opts)
				if err != nil {
					t.Fatalf("locked metadata replication failed: %v", err)
				}
				after, err := obj.GetObjectInfo(t.Context(), bucket, before.Name, ObjectOptions{VersionID: before.VersionID})
				if err != nil {
					t.Fatal(err)
				}
				if after.UserTags != source.UserTags {
					t.Errorf("tags = %q, want %q", after.UserTags, source.UserTags)
				}
				if lock == "hold" {
					if objectlock.GetObjectLegalHoldMeta(after.UserDefined).Status != objectlock.LegalHoldOff {
						t.Error("legal hold update was not replicated")
					}
				} else if retention := objectlock.GetObjectRetentionMeta(after.UserDefined); string(retention.Mode) != lock || !retention.RetainUntilDate.Equal(until) {
					t.Errorf("replicated retention = %v, want %s until %v", retention, lock, until)
				}
				reader, err := obj.GetObjectNInfo(t.Context(), bucket, before.Name, nil, http.Header{}, ObjectOptions{VersionID: before.VersionID})
				if err != nil {
					t.Fatal(err)
				}
				content, readErr := io.ReadAll(reader)
				reader.Close()
				if readErr != nil || string(content) != "original" {
					t.Errorf("metadata replication changed content: %q, error %v", content, readErr)
				}
				writeVersionUnchanged(t, obj, bucket, before, 2)
				writeVersionUnchanged(t, obj, bucket, latest, 2)
			})
		}
	}})
}

func TestAPIWriteVersionIDMetadataReplicationAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold")
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold")
		for _, variant := range []string{"no-replicate-permission", "no-source-flag"} {
			t.Run(instance+"/"+variant, func(t *testing.T) {
				before := writeVersionFixture(t, obj, bucket, "metadata-auth-"+variant, "COMPLIANCE")
				header := http.Header{}
				for k, v := range getCopyObjMetadata(before, "") {
					header.Set(k, v)
				}
				header.Set(xhttp.AmzCopySource, "/"+bucket+"/"+before.Name+"?versionId="+before.VersionID)
				cred := replicator
				if variant == "no-replicate-permission" {
					cred = regular
					header.Set(xhttp.MinIOSourceReplicationRequest, "true")
				}
				rec := copyReplicaRequest(t, router, getCopyObjectURL("", bucket, before.Name)+"?versionId="+before.VersionID, header, cred)
				writeVersionInvalid(t, rec)
				writeVersionUnchanged(t, obj, bucket, before, 1)
			})
		}
	}})
}
