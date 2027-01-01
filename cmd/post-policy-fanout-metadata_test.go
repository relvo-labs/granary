// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func TestPostPolicyFanOutEntryMetadata(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		lockFields := map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: "2099-01-01T00:00:00Z", xhttp.AmzObjectLockLegalHold: "ON"}
		for _, signature := range []string{"v2", "v4"} {
			for index, tc := range []struct {
				name                         string
				metadata                     map[string]string
				rawMetadata                  string
				deny                         string
				condition                    string
				unlocked, spoof, split, many bool
				want                         int
				code                         string
				retention, hold              bool
			}{
				{name: "deny-both", metadata: lockFields, deny: `["s3:PutObjectRetention","s3:PutObjectLegalHold"]`, want: 403, code: "AccessDenied"},
				{name: "deny-retention", metadata: lockFields, deny: `"s3:PutObjectRetention"`, want: 403, code: "AccessDenied"},
				{name: "deny-hold", metadata: lockFields, deny: `"s3:PutObjectLegalHold"`, want: 403, code: "AccessDenied"},
				{name: "hold-only-denied", metadata: map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}, deny: `"s3:PutObjectLegalHold"`, want: 403, code: "AccessDenied"},
				{name: "retention-only-denied", metadata: map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: "2099-01-01T00:00:00Z"}, deny: `"s3:PutObjectRetention"`, want: 403, code: "AccessDenied"},
				{name: "lowercase-denied", metadata: map[string]string{"x-amz-object-lock-mode": "COMPLIANCE", "x-amz-object-lock-retain-until-date": "2099-01-01T00:00:00Z"}, deny: `"s3:PutObjectRetention"`, want: 403, code: "AccessDenied"},
				{name: "internal", metadata: map[string]string{"X-Minio-Internal-Review": "injected"}, want: 400, code: "InvalidArgument"},
				{name: "internal-mixed-case", metadata: map[string]string{"x-mInIo-InTeRnAl-ReViEw": "injected"}, split: true, want: 400, code: "InvalidArgument"},
				{name: "internal-sealed-key", metadata: map[string]string{"X-Minio-Internal-Server-Side-Encryption-Sealed-Key": "injected", "X-Minio-Internal-Review": "injected"}, want: 400, code: "InvalidArgument"},
				{name: "replication-key", metadata: map[string]string{"x-mInIo-RePlIcAtIoN-Actual-Object-Size": "42"}, want: 400, code: "InvalidArgument"},
				{name: "replica-marker", metadata: map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"}, want: 400, code: "InvalidArgument"},
				{name: "late-invalid-entry", metadata: map[string]string{"X-Minio-Internal-Review": "injected"}, many: true, want: 400, code: "InvalidArgument"},
				{name: "lock-disabled", metadata: lockFields, unlocked: true, want: 400, code: "InvalidRequest"},
				{name: "missing-date", metadata: map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE"}, want: 400, code: "InvalidRequest"},
				{name: "past-date", metadata: map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: "2000-01-01T00:00:00Z"}, want: 400, code: "InvalidRequest"},
				{name: "encoded-value", metadata: map[string]string{xhttp.AmzObjectLockMode: "%43OMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: "2099-01-01T00:00:00Z"}, want: 400, code: "InvalidRequest"},
				{name: "multi-value", metadata: map[string]string{xhttp.AmzObjectLockLegalHold: "OFF,ON"}, want: 400, code: "InvalidRequest"},
				{name: "case-duplicate", rawMetadata: `{"X-Amz-Object-Lock-Legal-Hold":"OFF","x-amz-object-lock-legal-hold":"ON"}`, want: 400, code: "InvalidArgument"},
				{name: "json-duplicate-denied", rawMetadata: `{"X-Amz-Object-Lock-Legal-Hold":"OFF","X-Amz-Object-Lock-Legal-Hold":"ON"}`, deny: `"s3:PutObjectLegalHold"`, want: 403, code: "AccessDenied"},
				{name: "json-escaped-internal", rawMetadata: `{"\u0058-Minio-Internal-Review":"injected"}`, want: 400, code: "InvalidArgument"},
				{name: "condition-spoof", metadata: lockFields, condition: `{"StringEquals":{"s3:object-lock-mode":"GOVERNANCE"}}`, spoof: true, want: 403, code: "AccessDenied"},
				{name: "condition-effective-entry", metadata: lockFields, condition: `{"StringEquals":{"s3:object-lock-mode":"COMPLIANCE"}}`, spoof: true, want: 200, retention: true, hold: true},
				{name: "authorized", metadata: lockFields, want: 200, retention: true, hold: true},
				{name: "mixed-case-authorized", metadata: map[string]string{"x-aMz-ObJeCt-LoCk-MoDe": "COMPLIANCE", "x-amz-object-lock-retain-until-date": "2099-01-01T00:00:00Z", "x-amz-object-lock-legal-hold": "ON"}, want: 200, retention: true, hold: true},
				{name: "ordinary", metadata: map[string]string{"X-Amz-Meta-Test": "value", "Content-Type": "text/plain", "Content-Encoding": "gzip", "X-Minio-Meta-Test": "minio-value"}, unlocked: true, want: 200},
				{name: "encoded-key-is-literal", metadata: map[string]string{"%58-Minio-Internal-Review": "injected", "X-Amz-Meta-Encoded": "%43OMPLIANCE"}, want: 200},
				{name: "unencrypted-hints-filtered", metadata: map[string]string{xhttp.AmzMetaUnencryptedContentLength: "42", xhttp.AmzMetaUnencryptedContentMD5: "invalid"}, want: 200},
			} {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					meta := newBucketMetadata(bucket)
					if !tc.unlocked {
						meta.objectLockConfig = &objectlock.Config{ObjectLockEnabled: objectlock.Enabled}
						meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
					}
					globalBucketMetadataSys.Set(bucket, meta)
					prefix := fmt.Sprintf("metadata-%s-%d", signature, index)
					resource := fmt.Sprintf("arn:aws:s3:::%s/%s/*", bucket, prefix)
					statement := fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectFanOut"],"Resource":%q}`, resource)
					statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":%q}`, resource)
					statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":%q`, resource)
					if tc.condition != "" {
						statement += `,"Condition":` + tc.condition
					}
					statement += `}`
					if tc.deny != "" {
						statement += fmt.Sprintf(`,{"Effect":"Deny","Action":%s,"Resource":%q}`, tc.deny, resource)
					}
					setTaggingTestPolicy(t, bucket, user, statement)
					entries := []minio.PutObjectFanOutEntry{{Key: prefix + "/first"}, {Key: prefix + "/last", UserMetadata: tc.metadata, UserTags: map[string]string{"role": "user"}}}
					if tc.many {
						for n := 0; n < 100; n++ {
							entries = append(entries[:len(entries)-1], minio.PutObjectFanOutEntry{Key: fmt.Sprintf("%s/middle-%d", prefix, n)}, entries[len(entries)-1])
						}
					}
					var list strings.Builder
					for i, entry := range entries {
						data, err := json.Marshal(entry)
						if err != nil {
							t.Fatal(err)
						}
						if i == len(entries)-1 && tc.rawMetadata != "" {
							data = []byte(fmt.Sprintf(`{"key":%q,"metadata":%s,"tags":{"role":"user"}}`, entry.Key, tc.rawMetadata))
						}
						list.Write(data)
						list.WriteByte('\n')
					}
					fields := []fanOutAuthField{{"x-minio-fanout-list", list.String()}}
					if tc.split {
						// Only the old behavior accepts a repeated list.
						t.Setenv("MINIO_API_POST_FANOUT_WITHOUT_POLICY", "on")
						parts := strings.SplitN(list.String(), "\n", 2)
						fields = []fanOutAuthField{{"x-minio-fanout-list", parts[0]}, {"X-Minio-Fanout-List", parts[1]}}
					}
					req := fanOutAuthRequest(t, bucket, prefix, signature, user, fields)
					if tc.spoof {
						req.Header[xhttp.AmzObjectLockMode] = []string{"GOVERNANCE", "GOVERNANCE"}
						req.Header[xhttp.AmzObjectLockLegalHold] = []string{"OFF", "OFF"}
						req.URL.RawQuery = "object-lock-mode=GOVERNANCE&object-lock-mode=GOVERNANCE&X-Amz-Object-Lock-Mode=GOVERNANCE&object-lock-legal-hold=OFF&%6fbject-lock-legal-hold=OFF"
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Errorf("HTTP %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
					}
					if tc.code != "" {
						var response APIErrorResponse
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != tc.code {
							t.Errorf("API code %s, want %s (decode %v)", response.Code, tc.code, err)
						}
					}
					for i, entry := range entries {
						info, err := obj.GetObjectInfo(t.Context(), bucket, entry.Key, ObjectOptions{})
						if tc.want != 200 {
							if !isErrObjectNotFound(err) {
								t.Errorf("rejected batch wrote %s: %v", entry.Key, err)
							}
							continue
						}
						if err != nil {
							t.Errorf("missing authorized object %s: %v", entry.Key, err)
							continue
						}
						if info.Size != int64(len("fanout payload")) {
							t.Errorf("wrong payload size: %d", info.Size)
						}
						retention := objectlock.GetObjectRetentionMeta(info.UserDefined)
						hold := objectlock.GetObjectLegalHoldMeta(info.UserDefined)
						if i == len(entries)-1 {
							if tc.retention && (retention.Mode != objectlock.RetCompliance || retention.RetainUntilDate.UTC().Format("2006-01-02T15:04:05Z") != "2099-01-01T00:00:00Z") {
								t.Errorf("wrong retention: %+v", retention)
							}
							if tc.hold && hold.Status != objectlock.LegalHoldOn {
								t.Errorf("wrong legal hold: %+v", hold)
							}
							if info.UserTags != "role=user" {
								t.Errorf("wrong tags: %s", info.UserTags)
							}
							if tc.name == "encoded-key-is-literal" && info.UserDefined["X-Amz-Meta-Encoded"] != "%43OMPLIANCE" {
								t.Error("encoded user metadata value changed")
							}
							if tc.name == "ordinary" && (info.ContentType != "text/plain" || info.ContentEncoding != "gzip" || info.UserDefined["X-Amz-Meta-Test"] != "value" || info.UserDefined["X-Minio-Meta-Test"] != "minio-value") {
								t.Errorf("ordinary metadata changed: %+v", info.UserDefined)
							}
						}
						if (!tc.retention || i == 0) && retention.Mode.Valid() {
							t.Errorf("unexpected retention: %+v", retention)
						}
						if (!tc.hold || i == 0) && hold.Status == objectlock.LegalHoldOn {
							t.Errorf("unexpected legal hold: %+v", hold)
						}
						for k := range info.UserDefined {
							if strings.HasPrefix(strings.ToLower(k), "%58-minio-internal-") || strings.EqualFold(k, xhttp.AmzMetaUnencryptedContentLength) || strings.EqualFold(k, xhttp.AmzMetaUnencryptedContentMD5) {
								t.Errorf("unfiltered metadata key %s", k)
							}
						}
					}
				})
			}
		}
	}})
}

// A fan-out PUT always creates a version. Governance bypass cannot alter an
// existing retained version, and bucket defaults apply as on ordinary PUT.
func TestPostPolicyFanOutEntryLockVersions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		for _, tc := range []struct {
			name                               string
			explicit, grant, defaults, replica bool
			date                               string
			want                               int
		}{
			{name: "missing-lock-actions", explicit: true, date: "2099-01-01T00:00:00Z", want: 403},
			{name: "governance-new-version", explicit: true, grant: true, date: "2099-01-01T00:00:00Z", want: 200},
			{name: "bucket-default", defaults: true, want: 200},
			{name: "outer-replica-cannot-skip-default", defaults: true, replica: true, want: 200},
			{name: "outer-replica-cannot-allow-expired", explicit: true, grant: true, replica: true, date: "2000-01-01T00:00:00Z", want: 400},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				meta := newBucketMetadata(bucket)
				config := `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>`
				if tc.defaults {
					config += `<Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule>`
				}
				var err error
				meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(config + `</ObjectLockConfiguration>`))
				if err != nil {
					t.Fatal(err)
				}
				meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
				globalBucketMetadataSys.Set(bucket, meta)
				prefix := "lock-versions-" + tc.name
				resource := fmt.Sprintf("arn:aws:s3:::%s/%s/*", bucket, prefix)
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectFanOut"],"Resource":%q},{"Effect":"Deny","Action":"s3:BypassGovernanceRetention","Resource":%q}`, resource, resource)
				if tc.grant {
					statement += fmt.Sprintf(`,{"Effect":"Allow","Action":["s3:PutObjectRetention","s3:PutObjectLegalHold"],"Resource":%q}`, resource)
				}
				setTaggingTestPolicy(t, bucket, user, statement)
				key := prefix + "/existing"
				old, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, strings.NewReader("old"), 3, "", ""), ObjectOptions{Versioned: true, UserDefined: map[string]string{strings.ToLower(xhttp.AmzObjectLockMode): "GOVERNANCE", strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): "2099-01-01T00:00:00Z"}})
				if err != nil {
					t.Fatal(err)
				}
				entry := minio.PutObjectFanOutEntry{Key: key}
				if tc.explicit {
					entry.UserMetadata = map[string]string{xhttp.AmzObjectLockMode: "GOVERNANCE", xhttp.AmzObjectLockRetainUntilDate: tc.date, objectlock.AmzObjectLockBypassRetGovernance: "true"}
				}
				first, _ := json.Marshal(minio.PutObjectFanOutEntry{Key: prefix + "/new"})
				last, _ := json.Marshal(entry)
				req := fanOutAuthRequest(t, bucket, prefix, "v4", user, []fanOutAuthField{{"x-minio-fanout-list", string(first) + "\n" + string(last)}})
				if tc.replica {
					req.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
					req.Header.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("HTTP %d, want %d: %s", rec.Code, tc.want, rec.Body.String())
				}
				current, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if tc.want != 200 {
					if current.VersionID != old.VersionID {
						t.Error("rejected batch created a version")
					}
					if _, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/new", ObjectOptions{}); !isErrObjectNotFound(err) {
						t.Errorf("rejected batch created first destination: %v", err)
					}
				} else {
					if current.VersionID == old.VersionID || current.Size != int64(len("fanout payload")) {
						t.Error("authorized write did not create a new version")
					}
					retention := objectlock.GetObjectRetentionMeta(current.UserDefined)
					if retention.Mode != objectlock.RetGovernance {
						t.Errorf("missing governance retention: %+v", retention)
					}
					if tc.explicit && retention.RetainUntilDate.UTC().Format("2006-01-02T15:04:05Z") != tc.date {
						t.Errorf("wrong retention date: %+v", retention)
					}
					if tc.defaults && (retention.RetainUntilDate.Sub(UTCNow()) < 23*time.Hour || retention.RetainUntilDate.Sub(UTCNow()) > 25*time.Hour) {
						t.Errorf("wrong bucket default date: %+v", retention)
					}
					if current.UserDefined[objectlock.AmzObjectLockBypassRetGovernance] != "" {
						t.Error("bypass request field persisted as metadata")
					}
				}
				retained, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: old.VersionID})
				if err != nil {
					t.Fatal(err)
				}
				retention := objectlock.GetObjectRetentionMeta(retained.UserDefined)
				if retained.ETag != old.ETag || retention.Mode != objectlock.RetGovernance || retention.RetainUntilDate.UTC().Format("2006-01-02T15:04:05Z") != "2099-01-01T00:00:00Z" {
					t.Error("existing retained version changed")
				}
			})
		}
	}})
}

func TestPostPolicyFanOutEntryContentTypes(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectFanOut"],"Resource":"arn:aws:s3:::%s/*"}`, bucket))
		for _, signature := range []string{"v2", "v4"} {
			t.Run(instance+"/"+signature, func(t *testing.T) {
				cases := []struct {
					key, contentType string
					metadata         map[string]string
				}{
					{key: "x.json", contentType: "application/json"},
					{key: "a.png", contentType: "image/png"},
					{key: "user.json", contentType: "application/json", metadata: map[string]string{"X-Amz-Meta-Project": "retained", "X-Minio-Meta-Project": "also-retained", "project": "discarded"}},
					{key: "explicit.json", contentType: "text/plain", metadata: map[string]string{"Content-Type": "text/plain"}},
					{key: "mixed.png", contentType: "image/custom", metadata: map[string]string{"cOnTeNt-TyPe": "image/custom"}},
					{key: "binary.json", contentType: "binary/octet-stream", metadata: map[string]string{"content-type": "binary/octet-stream"}},
				}
				prefix := "content-type-" + signature
				var list strings.Builder
				for _, tc := range cases {
					data, err := json.Marshal(minio.PutObjectFanOutEntry{Key: prefix + "/" + tc.key, UserMetadata: tc.metadata})
					if err != nil {
						t.Fatal(err)
					}
					list.Write(data)
					list.WriteByte('\n')
				}
				req := fanOutAuthRequest(t, bucket, prefix, signature, user, []fanOutAuthField{{"x-minio-fanout-list", list.String()}})
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d, want 200: %s", rec.Code, rec.Body.String())
				}
				for _, tc := range cases {
					info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/"+tc.key, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if info.ContentType != tc.contentType {
						t.Errorf("%s Content-Type %q, want %q", tc.key, info.ContentType, tc.contentType)
					}
					if tc.key == "user.json" {
						for key := range info.UserDefined {
							if strings.EqualFold(key, "project") {
								t.Errorf("unprefixed metadata key %q persisted", key)
							}
						}
						if info.UserDefined["X-Amz-Meta-Project"] != "retained" || info.UserDefined["X-Minio-Meta-Project"] != "also-retained" {
							t.Error("prefixed user metadata was lost")
						}
					}
				}
			})
		}
	}})
}

func TestPostPolicyFanOutEntryLockConditionNormalization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		meta := newBucketMetadata(bucket)
		meta.objectLockConfig = &objectlock.Config{ObjectLockEnabled: objectlock.Enabled}
		meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
		globalBucketMetadataSys.Set(bucket, meta)
		user := newTaggingTestUser(t)
		type conditionCase struct {
			name, operator, conditionKey, conditionValue, action string
			mode, date, hold                                     string
			allow                                                bool
			// invalid: a non-ASCII value the lock parser rejects (#143).
			invalid bool
		}
		var cases []conditionCase
		for _, operator := range []string{"StringEquals", "StringEqualsIgnoreCase"} {
			for _, mode := range []string{"COMPLIANCE", "compliance", "complıance"} {
				cases = append(cases, conditionCase{name: operator + "/" + mode, operator: operator, conditionKey: "s3:object-lock-mode", conditionValue: "COMPLIANCE", action: "s3:PutObjectRetention", mode: mode, date: "2099-01-01T00:00:00Z", invalid: mode == "complıance"})
			}
		}
		cases = append(cases,
			conditionCase{name: "allow-lowercase-mode", operator: "StringEquals", conditionKey: "s3:object-lock-mode", conditionValue: "COMPLIANCE", action: "s3:PutObjectRetention", mode: "compliance", date: "2099-01-01T00:00:00Z", allow: true},
			conditionCase{name: "allow-dotless-i-mode", operator: "StringEquals", conditionKey: "s3:object-lock-mode", conditionValue: "COMPLIANCE", action: "s3:PutObjectRetention", mode: "complıance", date: "2099-01-01T00:00:00Z", allow: true, invalid: true},
			conditionCase{name: "allow-unstorable-date", operator: "StringEquals", conditionKey: "s3:object-lock-mode", conditionValue: "COMPLIANCE", action: "s3:PutObjectRetention", mode: "COMPLIANCE", date: unstorableRetentionDate, allow: true, invalid: true},
			conditionCase{name: "deny-lowercase-hold", operator: "StringEquals", conditionKey: "s3:object-lock-legal-hold", conditionValue: "ON", action: "s3:PutObjectLegalHold", hold: "on"},
			conditionCase{name: "allow-lowercase-hold", operator: "StringEquals", conditionKey: "s3:object-lock-legal-hold", conditionValue: "ON", action: "s3:PutObjectLegalHold", hold: "on", allow: true},
			conditionCase{name: "deny-offset-date", operator: "StringEquals", conditionKey: "s3:object-lock-retain-until-date", conditionValue: "2099-01-01T00:00:00.000Z", action: "s3:PutObjectRetention", mode: "COMPLIANCE", date: "2099-01-01T08:00:00+08:00"},
			conditionCase{name: "allow-offset-date", operator: "StringEquals", conditionKey: "s3:object-lock-retain-until-date", conditionValue: "2099-01-01T00:00:00.000Z", action: "s3:PutObjectRetention", mode: "COMPLIANCE", date: "2099-01-01T08:00:00+08:00", allow: true},
			conditionCase{name: "deny-fractional-date", operator: "StringEquals", conditionKey: "s3:object-lock-retain-until-date", conditionValue: "2099-01-01T00:00:00.123Z", action: "s3:PutObjectRetention", mode: "COMPLIANCE", date: "2099-01-01T00:00:00.123999Z"},
		)
		for _, signature := range []string{"v2", "v4"} {
			for i, tc := range cases {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					prefix := fmt.Sprintf("normalized-%s-%d", signature, i)
					resource := fmt.Sprintf("arn:aws:s3:::%s/%s/*", bucket, prefix)
					statement := fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectFanOut"],"Resource":%q}`, resource)
					effect := "Deny"
					if tc.allow {
						effect = "Allow"
					} else {
						statement += fmt.Sprintf(`,{"Effect":"Allow","Action":["s3:PutObjectRetention","s3:PutObjectLegalHold"],"Resource":%q}`, resource)
					}
					// Only the entry's explicit lock request needs the condition-bound action.
					statement += fmt.Sprintf(`,{"Effect":%q,"Action":%q,"Resource":%q,"Condition":{%q:{%q:%q}}}`, effect, tc.action, resource, tc.operator, tc.conditionKey, tc.conditionValue)
					setTaggingTestPolicy(t, bucket, user, statement)
					metadata := make(map[string]string)
					if tc.mode != "" {
						metadata[xhttp.AmzObjectLockMode] = tc.mode
						metadata[xhttp.AmzObjectLockRetainUntilDate] = tc.date
					}
					if tc.hold != "" {
						metadata[xhttp.AmzObjectLockLegalHold] = tc.hold
					}
					entries := []minio.PutObjectFanOutEntry{{Key: prefix + "/first"}, {Key: prefix + "/last", UserMetadata: metadata}}
					var list strings.Builder
					for _, entry := range entries {
						data, err := json.Marshal(entry)
						if err != nil {
							t.Fatal(err)
						}
						list.Write(data)
						list.WriteByte('\n')
					}
					req := fanOutAuthRequest(t, bucket, prefix, signature, user, []fanOutAuthField{{"x-minio-fanout-list", list.String()}})
					req.Header[xhttp.AmzObjectLockMode] = []string{"GOVERNANCE", "GOVERNANCE"}
					req.URL.RawQuery = "object-lock-mode=GOVERNANCE&%6fbject-lock-mode=GOVERNANCE&object-lock-legal-hold=OFF&object-lock-legal-hold=OFF"
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					want := http.StatusForbidden
					switch {
					case tc.invalid:
						want = http.StatusBadRequest
					case tc.allow:
						want = http.StatusOK
					}
					if rec.Code != want {
						t.Errorf("HTTP %d, want %d: %s", rec.Code, want, rec.Body.String())
					}
					if want == http.StatusForbidden {
						assertFanOutAccessDenied(t, rec)
					}
					for index, entry := range entries {
						info, err := obj.GetObjectInfo(t.Context(), bucket, entry.Key, ObjectOptions{})
						if want != http.StatusOK {
							if !isErrObjectNotFound(err) {
								t.Errorf("denied batch wrote %s: %v", entry.Key, err)
							}
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						if index == 0 {
							continue
						}
						if tc.mode != "" {
							if info.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)] != "COMPLIANCE" {
								t.Error("stored mode is not canonical COMPLIANCE")
							}
							if info.UserDefined[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] != "2099-01-01T00:00:00.000Z" {
								t.Error("stored retention date is not canonical UTC")
							}
						}
						if tc.hold != "" && info.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] != "ON" {
							t.Error("stored legal hold is not canonical ON")
						}
					}
				})
			}
		}
	}})
}
