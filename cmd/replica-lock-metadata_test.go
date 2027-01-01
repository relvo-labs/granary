// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	sse "github.com/relvo-labs/granary/internal/bucket/encryption"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	lockModeKey      = "x-amz-object-lock-mode"
	lockDateKey      = "x-amz-object-lock-retain-until-date"
	lockHoldKey      = "x-amz-object-lock-legal-hold"
	lockRetentionTSK = ReservedMetadataPrefixLower + ObjectLockRetentionTimestamp
	lockHoldTSK      = ReservedMetadataPrefixLower + ObjectLockLegalHoldTimestamp
)

var replicaLockActions = []string{
	"s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject", "s3:ReplicateTags",
	"s3:PutObjectRetention", "s3:PutObjectLegalHold",
}

func replicaLockTime(d time.Duration) string {
	return amztime.ISO8601Format(UTCNow().Add(d).UTC().Truncate(time.Second))
}

func replicaLockFixture(t *testing.T, obj ObjectLayer, bucket, object, version string, metadata map[string]string) ObjectInfo {
	t.Helper()
	oi, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{
		Versioned: true, VersionID: version, UserDefined: cloneMSS(metadata), MTime: UTCNow().Add(-time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	if oi.VersionID == "" {
		oi.VersionID = nullVersionID
	}
	return oi
}

func replicaLockInfo(t *testing.T, obj ObjectLayer, oi ObjectInfo) ObjectInfo {
	t.Helper()
	after, err := obj.GetObjectInfo(t.Context(), oi.Bucket, oi.Name, ObjectOptions{VersionID: oi.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	return after
}

// replicaLockAssert compares the stored lock with want; absent and empty
// values both mean that nothing is protected.
func replicaLockAssert(t *testing.T, obj ObjectLayer, oi ObjectInfo, want map[string]string) {
	t.Helper()
	after := replicaLockInfo(t, obj, oi)
	for key, value := range want {
		if got := after.UserDefined[key]; got != value {
			t.Errorf("stored %s=%q, want %q", key, got, value)
		}
	}
}

// replicaLockSync builds the request that replicateObject sends to update an
// existing replica's metadata for the source version src.
func replicaLockSync(src ObjectInfo) http.Header {
	h := http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}
	for k, v := range getCopyObjMetadata(src, "") {
		h.Set(k, v)
	}
	timestamp := func(key string) string {
		if v := src.UserDefined[key]; v != "" {
			return v
		}
		return src.ModTime.Format(time.RFC3339Nano)
	}
	if _, ok := src.UserDefined[lockDateKey]; ok {
		h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, timestamp(lockRetentionTSK))
	}
	if _, ok := src.UserDefined[lockHoldKey]; ok {
		h.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, timestamp(lockHoldTSK))
	}
	h.Set(xhttp.MinIOSourceTaggingTimestamp, timestamp(ReservedMetadataPrefixLower+TaggingTimestamp))
	h.Set(xhttp.AmzCopySource, "/"+src.Bucket+"/"+src.Name+"?versionId="+src.VersionID)
	return h
}

func replicaLockCopy(t *testing.T, router http.Handler, oi ObjectInfo, h http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	return mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", oi.Bucket, oi.Name)+"?versionId="+oi.VersionID, nil, h, cred)
}

func replicaLockOK(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

// A metadata-only replica copy of a protected version follows the rules of
// PutObjectRetention: otherwise weakening the lock first would make the
// content replaceable after all (#178).
func TestAPIReplicaMetadataRetentionRules(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		bypass := newSSEReplTestUser(t, bucket, append([]string{"s3:BypassGovernanceRetention"}, replicaLockActions...)...)
		until, sooner, later := replicaLockTime(48*time.Hour), replicaLockTime(time.Hour), replicaLockTime(72*time.Hour)
		for _, tc := range []struct {
			name       string
			mode, date string
			newMode    []string
			newDate    []string
			bypass     bool
			allowed    bool
		}{
			{"compliance-shorten", "COMPLIANCE", until, []string{"COMPLIANCE"}, []string{sooner}, false, false},
			{"compliance-to-governance", "COMPLIANCE", until, []string{"GOVERNANCE"}, []string{later}, false, false},
			{"compliance-clear", "COMPLIANCE", until, []string{""}, []string{""}, false, false},
			{"compliance-shorten-bypass", "COMPLIANCE", until, []string{"COMPLIANCE"}, []string{sooner}, true, false},
			{"compliance-clear-bypass", "COMPLIANCE", until, []string{""}, []string{""}, true, false},
			{"compliance-mode-case", "COMPLIANCE", until, []string{"gOvErNaNcE"}, []string{later}, false, false},
			{"compliance-repeated-headers", "COMPLIANCE", until, []string{"COMPLIANCE", "COMPLIANCE"}, []string{sooner, later}, false, false},
			{"compliance-repeated-empty", "COMPLIANCE", until, []string{"", "COMPLIANCE"}, []string{"", later}, false, false},
			{"governance-shorten", "GOVERNANCE", until, []string{"GOVERNANCE"}, []string{sooner}, false, false},
			{"governance-to-compliance", "GOVERNANCE", until, []string{"COMPLIANCE"}, []string{later}, false, false},
			{"governance-clear", "GOVERNANCE", until, []string{""}, []string{""}, false, false},
			{"compliance-extend", "COMPLIANCE", until, []string{"COMPLIANCE"}, []string{later}, false, true},
			{"governance-extend", "GOVERNANCE", until, []string{"GOVERNANCE"}, []string{later}, false, true},
			{"governance-shorten-bypass", "GOVERNANCE", until, []string{"GOVERNANCE"}, []string{sooner}, true, true},
			{"governance-clear-bypass", "GOVERNANCE", until, []string{""}, []string{""}, true, true},
			{"expired-clear", "GOVERNANCE", replicaLockTime(-time.Hour), []string{""}, []string{""}, false, true},
			{"unprotected-set", "", "", []string{"COMPLIANCE"}, []string{later}, false, true},
		} {
			for _, directive := range []string{"", "REPLACE"} {
				t.Run(fmt.Sprintf("%s/%s/metadata=%s", instance, tc.name, directive), func(t *testing.T) {
					metadata := map[string]string{}
					stamp := UTCNow().Add(-30 * time.Minute).Format(time.RFC3339Nano)
					if tc.mode != "" {
						metadata = map[string]string{lockModeKey: tc.mode, lockDateKey: tc.date, lockRetentionTSK: stamp}
					}
					before := replicaLockFixture(t, obj, bucket, "rules-"+tc.name+directive, "", metadata)
					newer := UTCNow().Format(time.RFC3339Nano)
					src := before
					src.UserTags = "synced=yes"
					src.UserDefined = map[string]string{lockModeKey: "", lockDateKey: "", lockRetentionTSK: newer}
					h := replicaLockSync(src)
					h[xhttp.AmzObjectLockMode] = tc.newMode
					h[xhttp.AmzObjectLockRetainUntilDate] = tc.newDate
					if directive != "" {
						h.Set(xhttp.AmzMetadataDirective, directive)
					}
					cred := replicator
					if tc.bypass {
						h.Set(xhttp.AmzObjectLockBypassGovernance, "true")
						cred = bypass
					}
					rec := replicaLockCopy(t, router, before, h, cred)
					if tc.allowed {
						replicaLockOK(t, rec)
						replicaLockAssert(t, obj, before, map[string]string{lockModeKey: tc.newMode[0], lockDateKey: tc.newDate[0], lockRetentionTSK: newer})
					} else {
						if len(tc.newMode) > 1 { // repeated headers are not authenticated (#256)
							repeatedHeaderRejected(t, rec)
						} else {
							replicaRepairLocked(t, rec)
						}
						replicaLockAssert(t, obj, before, metadata)
						if tags := replicaLockInfo(t, obj, before).UserTags; tags != "" {
							t.Errorf("rejected copy stored tags %q", tags)
						}
					}
					replicaRepairContent(t, obj, bucket, before.Name, before.VersionID, "original")
				})
			}
		}
	}})
}

// Replicating unrelated metadata must keep the replica's Object Lock (#194),
// and a request that names no lock must not remove it (#178).
func TestAPIReplicaMetadataKeepsLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		deleter := newSSEReplTestUser(t, bucket, "s3:DeleteObject", "s3:DeleteObjectVersion")
		assertUndeletable := func(t *testing.T, oi ObjectInfo) {
			t.Helper()
			rec := mpReplicaDo(t, router, http.MethodDelete, getDeleteObjectURL("", bucket, oi.Name)+"?versionId="+oi.VersionID, nil, nil, deleter)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("DELETE HTTP %d: %s, want 400", rec.Code, rec.Body.String())
			}
			replicaLockInfo(t, obj, oi)
		}
		until := replicaLockTime(48 * time.Hour)
		locks := map[string]map[string]string{
			"compliance": {lockModeKey: "COMPLIANCE", lockDateKey: until},
			"governance": {lockModeKey: "GOVERNANCE", lockDateKey: until},
			"hold":       {lockHoldKey: "ON"},
			"both":       {lockModeKey: "COMPLIANCE", lockDateKey: until, lockHoldKey: "ON"},
		}
		for name, lock := range locks {
			for _, stamped := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/repeated-sync/%s/timestamps=%t", instance, name, stamped), func(t *testing.T) {
					src := ObjectInfo{
						Bucket: bucket, Name: fmt.Sprintf("repeat-%s-%t", name, stamped), VersionID: mustGetUUID(),
						ModTime: UTCNow().Add(-time.Hour), ETag: getMD5Hash([]byte("original")), UserDefined: cloneMSS(lock),
					}
					want := cloneMSS(lock)
					retentionTime, holdTime := src.ModTime.Format(time.RFC3339Nano), src.ModTime.Format(time.RFC3339Nano)
					if stamped {
						// The hold changed after the retention, so a mix-up of
						// the two timestamps cannot go unnoticed.
						retentionTime = src.ModTime.Add(time.Minute).Format(time.RFC3339Nano)
						holdTime = src.ModTime.Add(2 * time.Minute).Format(time.RFC3339Nano)
						if _, ok := lock[lockModeKey]; ok {
							src.UserDefined[lockRetentionTSK] = retentionTime
						}
						if _, ok := lock[lockHoldKey]; ok {
							src.UserDefined[lockHoldTSK] = holdTime
						}
					}
					if _, ok := lock[lockModeKey]; ok {
						want[lockRetentionTSK] = retentionTime
					}
					if _, ok := lock[lockHoldKey]; ok {
						want[lockHoldTSK] = holdTime
					}
					put, _, err := putReplicationOpts(t.Context(), "", src)
					if err != nil {
						t.Fatal(err)
					}
					replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, src.Name)+"?versionId="+src.VersionID, []byte("original"), put.Header(), replicator))
					for i := range 4 {
						src.UserTags = fmt.Sprintf("a=%d", i)
						src.UserDefined[ReservedMetadataPrefixLower+TaggingTimestamp] = UTCNow().Format(time.RFC3339Nano)
						replicaLockOK(t, replicaLockCopy(t, router, src, replicaLockSync(src), replicator))
						replicaLockAssert(t, obj, src, want)
						if tags := replicaLockInfo(t, obj, src).UserTags; tags != src.UserTags {
							t.Errorf("sync %d stored tags %q, want %q", i, tags, src.UserTags)
						}
					}
					assertUndeletable(t, src)
				})
			}
			for _, variant := range []string{"none", "metadata-replace", "timestamps-only", "mode-only", "date-only", "no-timestamps", "query"} {
				t.Run(fmt.Sprintf("%s/missing-lock/%s/%s", instance, name, variant), func(t *testing.T) {
					before := replicaLockFixture(t, obj, bucket, "missing-"+name+"-"+variant, "", lock)
					src := before
					src.UserTags = "a=1"
					src.UserDefined = nil
					h := replicaLockSync(src)
					now := UTCNow().Format(time.RFC3339Nano)
					target := before
					query := ""
					switch variant {
					case "metadata-replace":
						h.Set(xhttp.AmzMetadataDirective, "REPLACE")
					case "timestamps-only":
						h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, now)
						h.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, now)
					case "mode-only":
						h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, now)
						h.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
					case "date-only":
						h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, now)
						h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(time.Hour))
					case "no-timestamps":
						h.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
						h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(time.Hour))
						h.Set(xhttp.AmzObjectLockLegalHold, "OFF")
					case "query":
						query = "&%58-Amz-Object-Lock-Mode=&X-Amz-Object-Lock-Retain-Until-Date=&x-amz-object-lock-legal-hold=OFF"
						h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, now)
						h.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, now)
					}
					replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, target.Name)+"?versionId="+target.VersionID+query, nil, h, replicator))
					replicaLockAssert(t, obj, before, lock)
					if tags := replicaLockInfo(t, obj, before).UserTags; tags != "a=1" {
						t.Errorf("stored tags %q", tags)
					}
					assertUndeletable(t, before)
				})
			}
		}
	}})
}

// An explicit change with a newer source timestamp is still replicated, and
// an older one never replaces the stored value.
func TestAPIReplicaMetadataLockTimestamps(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		noHold := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject", "s3:PutObjectRetention")
		until, later := replicaLockTime(48*time.Hour), replicaLockTime(72*time.Hour)
		base := UTCNow().Truncate(time.Hour)
		at := func(minute int) string {
			return base.Add(time.Duration(minute-600) * time.Minute).Format(time.RFC3339Nano)
		}
		for _, tc := range []struct {
			name              string
			disk, source, end map[string]string
		}{
			{
				"hold-off",
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(1)},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(2)},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(2)},
			},
			{
				"hold-on",
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(1)},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(2)},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(2)},
			},
			{
				"old-hold-off",
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(3)},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(2)},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(3)},
			},
			{
				"same-time-hold-off",
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(3)},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(3)},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(3)},
			},
			{
				"hold-off-keeps-retention",
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(5), lockHoldKey: "ON", lockHoldTSK: at(1)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(5), lockHoldKey: "OFF", lockHoldTSK: at(2)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(5), lockHoldKey: "OFF", lockHoldTSK: at(2)},
			},
			{
				"extension-before-hold",
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(1), lockHoldKey: "ON", lockHoldTSK: at(5)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(3), lockHoldKey: "ON", lockHoldTSK: at(5)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(3), lockHoldKey: "ON", lockHoldTSK: at(5)},
			},
			{
				"old-shorter-retention",
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(5)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(4)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(5)},
			},
			// Earlier releases stored the legal hold time under the retention key.
			{
				"legacy-repeat",
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(5), lockHoldKey: "ON"},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(1), lockHoldKey: "ON", lockHoldTSK: at(5)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(1), lockHoldKey: "ON", lockHoldTSK: at(5)},
			},
			{
				"legacy-extension",
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(5), lockHoldKey: "ON"},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(3), lockHoldKey: "ON", lockHoldTSK: at(5)},
				map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(3), lockHoldKey: "ON", lockHoldTSK: at(5)},
			},
			{
				"legacy-old-shorter",
				map[string]string{lockModeKey: "GOVERNANCE", lockDateKey: later, lockRetentionTSK: at(5), lockHoldKey: "ON"},
				map[string]string{lockModeKey: "GOVERNANCE", lockDateKey: until, lockRetentionTSK: at(3), lockHoldKey: "ON", lockHoldTSK: at(5)},
				map[string]string{lockModeKey: "GOVERNANCE", lockDateKey: later, lockRetentionTSK: at(5), lockHoldKey: "ON", lockHoldTSK: at(5)},
			},
			{
				"legacy-old-hold-off",
				map[string]string{lockRetentionTSK: at(5), lockHoldKey: "ON"},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(4)},
				map[string]string{lockHoldKey: "ON"},
			},
			{
				"legacy-hold-off",
				map[string]string{lockRetentionTSK: at(5), lockHoldKey: "ON"},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(6)},
				map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(6)},
			},
			{
				"legacy-hold-on",
				map[string]string{lockRetentionTSK: at(5), lockHoldKey: "OFF"},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(4)},
				map[string]string{lockHoldKey: "ON", lockHoldTSK: at(4)},
			},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				before := replicaLockFixture(t, obj, bucket, "timestamps-"+tc.name, "", tc.disk)
				src := before
				src.UserTags = "a=1"
				src.UserDefined = tc.source
				for range 2 { // a retry must not change the result
					replicaLockOK(t, replicaLockCopy(t, router, before, replicaLockSync(src), replicator))
					replicaLockAssert(t, obj, before, tc.end)
				}
				replicaRepairContent(t, obj, bucket, before.Name, before.VersionID, "original")
			})
		}
		t.Run(instance+"/hold-off-permission", func(t *testing.T) {
			disk := map[string]string{lockHoldKey: "ON", lockHoldTSK: at(1)}
			before := replicaLockFixture(t, obj, bucket, "hold-off-permission", "", disk)
			src := before
			src.UserDefined = map[string]string{lockHoldKey: "OFF", lockHoldTSK: at(2)}
			if rec := replicaLockCopy(t, router, before, replicaLockSync(src), noHold); rec.Code != http.StatusForbidden {
				t.Errorf("HTTP %d: %s, want 403", rec.Code, rec.Body.String())
			}
			replicaLockAssert(t, obj, before, disk)
		})
		t.Run(instance+"/kms-default", func(t *testing.T) {
			// A bucket's SSE-KMS default must not hide the source timestamps.
			zipListTestEnableKMS(t)
			replicaRepairBucket(t, bucket)
			meta, err := globalBucketMetadataSys.Get(bucket)
			if err != nil {
				t.Fatal(err)
			}
			meta.sseConfig = &sse.BucketSSEConfig{Rules: []sse.Rule{{DefaultEncryptionAction: sse.EncryptionAction{Algorithm: sse.AWSKms, MasterKeyID: "my-minio-key"}}}}
			globalBucketMetadataSys.Set(bucket, meta)
			t.Cleanup(func() { replicaRepairBucket(t, bucket) })
			before := replicaLockFixture(t, obj, bucket, "kms-default", "", map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockRetentionTSK: at(1), lockHoldKey: "ON", lockHoldTSK: at(1)})
			src := before
			src.UserDefined = map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: later, lockRetentionTSK: at(2), lockHoldKey: "OFF", lockHoldTSK: at(2)}
			replicaLockOK(t, replicaLockCopy(t, router, before, replicaLockSync(src), replicator))
			replicaLockAssert(t, obj, before, src.UserDefined)
			replicaRepairContent(t, obj, bucket, before.Name, before.VersionID, "original")
		})
	}})
}

// A replica copy that creates a version has no stored lock to compare with:
// it stores the requested lock, and its data stays readable.
func TestAPIReplicaCopyCreatesVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, replicaLockActions...)
		until := replicaLockTime(48 * time.Hour)
		stamp := UTCNow().Add(-time.Minute).Format(time.RFC3339Nano)
		for _, stamped := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/other-object/timestamps=%t", instance, stamped), func(t *testing.T) {
				// Lock timestamps of the copy source are not the destination's.
				src := replicaLockFixture(t, obj, bucket, "create-source", "", map[string]string{lockRetentionTSK: replicaLockTime(0), lockHoldTSK: replicaLockTime(0)})
				h := http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
				h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+src.Name+"?versionId="+src.VersionID)
				h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
				h.Set(xhttp.AmzObjectLockRetainUntilDate, until)
				h.Set(xhttp.AmzObjectLockLegalHold, "ON")
				want := map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until, lockHoldKey: "ON"}
				if stamped {
					h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, stamp)
					h.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, stamp)
					want[lockRetentionTSK], want[lockHoldTSK] = stamp, stamp
				}
				dst := ObjectInfo{Bucket: bucket, Name: fmt.Sprintf("create-%t", stamped), VersionID: mustGetUUID()}
				replicaLockOK(t, replicaLockCopy(t, router, dst, h, replicator))
				replicaLockAssert(t, obj, dst, want)
			})
		}
		t.Run(instance+"/encrypted-null-source", func(t *testing.T) {
			// Copying the null version without naming a destination version
			// writes a new version, so the content is encrypted anew.
			zipListTestEnableKMS(t)
			h := http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}, xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionAES}}
			replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "null-source")+"?versionId=null", []byte("original"), h, replicator))
			h.Del(xhttp.AmzServerSideEncryption)
			h.Set(xhttp.AmzCopySource, "/"+bucket+"/null-source")
			h.Set(xhttp.AmzMetadataDirective, "REPLACE")
			replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, "null-source"), nil, h, replicator))
			for _, query := range []string{"", "?versionId=null"} {
				rec := mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, "null-source")+query, nil, nil, replicator)
				if rec.Code != http.StatusOK || rec.Body.String() != "original" {
					t.Errorf("GET%s HTTP %d, %d bytes; content mismatch", query, rec.Code, rec.Body.Len())
				}
			}
		})
	}})
}
