// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Authorized replication can select versions, but it cannot overwrite WORM
// data. Extract must check the PAX-selected version, never an outer decoy.
func TestAPIExtractVersionIDLockEnforcement(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		bypass := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:BypassGovernanceRetention")
		for _, lock := range []string{"GOVERNANCE", "COMPLIANCE", "hold"} {
			for _, variant := range []string{"no-bypass", "header-only", "permission-only", "bypass", "replica-status", "pax-whitespace"} {
				t.Run(instance+"/"+lock+"/"+variant, func(t *testing.T) {
					prefix := "locked-" + lock + "-" + variant
					before := writeVersionFixture(t, obj, bucket, prefix+"/entry", lock)
					decoy := writeVersionFixture(t, obj, bucket, before.Name, "")
					header := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}, xhttp.MinIOSourceReplicationRequest: {"true"}}
					cred := replicator
					if variant == "permission-only" || variant == "bypass" {
						cred = bypass
					}
					if variant == "header-only" || variant == "bypass" {
						header.Set(xhttp.AmzObjectLockBypassGovernance, "true")
					}
					if variant == "replica-status" {
						header.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
					}
					versionID := before.VersionID
					if variant == "pax-whitespace" {
						versionID = " " + versionID + " "
					}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, prefix)+"?versionId="+decoy.VersionID, writeVersionArchive(t, map[string]string{"minio.versionId": versionID}), header, cred)
					allowed := lock == "GOVERNANCE" && variant == "bypass"
					if allowed {
						if rec.Code != http.StatusOK {
							t.Fatalf("bypass HTTP %d: %s", rec.Code, rec.Body.String())
						}
						after, err := obj.GetObjectInfo(t.Context(), bucket, before.Name, ObjectOptions{VersionID: before.VersionID})
						if err != nil || after.ETag != getMD5Hash([]byte("replaced")) {
							t.Errorf("authorized bypass did not write entry version: %v", err)
						}
					} else {
						wantStatus, wantCode := http.StatusBadRequest, "InvalidRequest"
						if lock == "GOVERNANCE" && variant == "header-only" {
							wantStatus, wantCode = http.StatusForbidden, "AccessDenied"
						}
						if rec.Code != wantStatus || apiErrorCode(t, rec) != wantCode {
							t.Errorf("HTTP %d: %s, want %d %s", rec.Code, rec.Body.String(), wantStatus, wantCode)
						}
						writeVersionUnchanged(t, obj, bucket, before, 2)
					}
					writeVersionUnchanged(t, obj, bucket, decoy, 2)
				})
			}
		}
	}})
}

// Preserve the base lock boundary for trusted server-side content replication:
// REPLICA status skips existing-version locks; without that status, COMPLIANCE
// and legal hold block overwrites while GOVERNANCE retains the base behavior.
// Extract deliberately has stricter entry-version checks, exercised above.
func TestAPIWriteVersionIDReplicationContentCompatibility(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		for _, lock := range []string{"GOVERNANCE", "COMPLIANCE", "hold"} {
			for _, status := range []string{"", "REPLICA"} {
				name := lock + "/" + status
				t.Run(instance+"/"+name, func(t *testing.T) {
					before := writeVersionFixture(t, obj, bucket, "direct-"+strings.ToLower(lock)+"-"+strings.ToLower(status), lock)
					header := http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}
					if status != "" {
						header.Set(xhttp.AmzBucketReplicationStatus, status)
					}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, before.Name)+"?versionId="+before.VersionID, []byte("replaced"), header, user)
					// Authorized replication may not replace protected content (#178).
					if rec.Code != http.StatusBadRequest || apiErrorCode(t, rec) != "InvalidRequest" {
						t.Errorf("HTTP %d: %s, want 400 InvalidRequest", rec.Code, rec.Body.String())
					}
					writeVersionUnchanged(t, obj, bucket, before, 1)
					after, err := obj.GetObjectInfo(t.Context(), bucket, before.Name, ObjectOptions{VersionID: before.VersionID})
					if err != nil {
						t.Fatal(err)
					}
					if !reflect.DeepEqual(objectlock.GetObjectRetentionMeta(after.UserDefined), objectlock.GetObjectRetentionMeta(before.UserDefined)) ||
						objectlock.GetObjectLegalHoldMeta(after.UserDefined) != objectlock.GetObjectLegalHoldMeta(before.UserDefined) {
						t.Errorf("lock changed: before=%v after=%v", before.UserDefined, after.UserDefined)
					}
				})
			}
		}
	}})
}
