// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/relvo-labs/granary/internal/auth"
	sse "github.com/relvo-labs/granary/internal/bucket/encryption"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/crypto"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

type fanOutAuthField struct{ name, value string }

// fanOutAuthRequest signs a policy that allows the encryption fields and any
// fan-out list among the given fields. A policy can't allow a repeated list.
func fanOutAuthRequest(t *testing.T, bucket, prefix, signature string, cred auth.Credentials, fields []fanOutAuthField) *http.Request {
	t.Helper()
	var conditions []any
	lists := 0
	for _, field := range fields {
		name := strings.ToLower(field.name)
		if strings.HasPrefix(name, "x-amz-server-side-encryption") {
			conditions = append(conditions, []string{"starts-with", "$" + name, ""})
		}
		if name == "x-minio-fanout-list" {
			lists++
		}
	}
	if lists == 1 {
		conditions = append(conditions, []string{"starts-with", "$x-minio-fanout-list", ""})
	}
	return fanOutPolicyRequest(t, bucket, prefix, signature, cred, 5*time.Minute, conditions, fields)
}

// fanOutPolicyRequest signs a policy with the given additional conditions.
// Keep field order and repetitions intact so the parser sees the actual attack inputs.
func fanOutPolicyRequest(t *testing.T, bucket, prefix, signature string, cred auth.Credentials, expiry time.Duration, conditions []any, fields []fanOutAuthField) *http.Request {
	t.Helper()
	now := UTCNow()
	document := newPostPolicyBytesV2(bucket, prefix, now.Add(expiry))
	// The V4 policy reads the clock itself. Repeat it if the second changed in
	// between, or its date condition doesn't match the form.
	for signature == "v4" {
		document = newPostPolicyBytesV4(getCredentialString(cred.AccessKey, "us-east-1", now), bucket, prefix, now.Add(expiry))
		if bytes.Contains(document, []byte(now.Format(iso8601DateFormat))) {
			break
		}
		now = UTCNow()
	}
	if len(conditions) > 0 {
		var policyDocument map[string]any
		if err := json.Unmarshal(document, &policyDocument); err != nil {
			t.Fatal(err)
		}
		policyDocument["conditions"] = append(policyDocument["conditions"].([]any), conditions...)
		var err error
		if document, err = json.Marshal(policyDocument); err != nil {
			t.Fatal(err)
		}
	}
	encoded := base64.StdEncoding.EncodeToString(document)
	form := []fanOutAuthField{{"key", prefix + "/upload.txt"}, {"policy", encoded}}
	switch signature {
	case "v2":
		form = append(form, fanOutAuthField{"AWSAccessKeyId", cred.AccessKey}, fanOutAuthField{"signature", calculateSignatureV2(encoded, cred.SecretKey)})
	case "v4":
		form = append(form,
			fanOutAuthField{"x-amz-credential", getCredentialString(cred.AccessKey, "us-east-1", now)},
			fanOutAuthField{"x-amz-signature", postPresignSignatureV4(encoded, now, cred.SecretKey, "us-east-1")},
			fanOutAuthField{"x-amz-date", now.Format(iso8601DateFormat)},
			fanOutAuthField{"x-amz-algorithm", "AWS4-HMAC-SHA256"},
			fanOutAuthField{"x-amz-meta-uuid", "1234"}, fanOutAuthField{"Content-Encoding", "gzip"})
	}
	form = append(form, fields...)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range form {
		if err := writer.WriteField(field.name, field.value); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("file", "upload.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(file, "fanout payload"); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+bucket, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

func TestPostPolicyFanOutPutObjectAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		for _, signature := range []string{"v2", "v4"} {
			for index, tc := range []struct {
				name, actions, denied, target, listName string
				duplicate, split, ordinary, spoof       bool
				want                                    int
			}{
				{name: "explicit-deny", actions: "s3:*", denied: "admin/*", target: "admin/x", want: 403},
				{name: "fanout-only", actions: "s3:PutObjectFanOut", target: "allowed-b", want: 403},
				{name: "put-only", actions: "s3:PutObject", target: "allowed-b", want: 403},
				{name: "both-allowed", actions: "s3:PutObject*", target: "allowed-b", want: 200},
				{name: "case-sensitive-deny", actions: "s3:*", denied: "Admin/*", target: "Admin/x", listName: "X-MiNiO-FaNoUt-LiSt", want: 403},
				{name: "encoded-literal-deny", actions: "s3:*", denied: "admin%2F*", target: "admin%2Fx", want: 403},
				{name: "encoded-literal-is-distinct", actions: "s3:*", denied: "admin/*", target: "admin%2Fx", want: 200},
				{name: "case-is-distinct", actions: "s3:*", denied: "admin/*", target: "Admin/x", want: 200},
				{name: "duplicate-target", actions: "s3:*", denied: "admin/*", target: "admin/x", duplicate: true, want: 403},
				{name: "repeated-list-fields", actions: "s3:*", denied: "admin/*", target: "admin/x", split: true, want: 403},
				{name: "header-query-spoof", actions: "s3:*", denied: "admin/*", target: "admin/x", spoof: true, want: 403},
				{name: "ordinary-put-only", actions: "s3:PutObject", ordinary: true, want: 204},
				{name: "ordinary-denied", actions: "s3:*", denied: "*", ordinary: true, want: 403},
			} {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					prefix := fmt.Sprintf("%s-%d", signature, index)
					statement := fmt.Sprintf(`{"Effect":"Allow","Action":"%s","Resource":"arn:aws:s3:::%s/%s/*"}`, tc.actions, bucket, prefix)
					if tc.denied != "" {
						statement += fmt.Sprintf(`,{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/%s/%s"}`, bucket, prefix, tc.denied)
					}
					setTaggingTestPolicy(t, bucket, user, statement)
					destinations := []string{prefix + "/allowed-a", prefix + "/" + tc.target}
					first, _ := json.Marshal(map[string]string{"key": destinations[0]})
					second, _ := json.Marshal(map[string]string{"key": destinations[1]})
					// JSON escapes decode to the same protected destination, unlike literal URL escapes.
					second = bytes.ReplaceAll(second, []byte("/"), []byte(`\u002f`))
					name := tc.listName
					if name == "" {
						name = "x-minio-fanout-list"
					}
					fields := []fanOutAuthField{{name, string(first) + "\n" + string(second)}}
					if tc.duplicate {
						fields[0].value += "\n" + string(second)
					}
					if tc.split {
						// Only the old behavior accepts a repeated list.
						t.Setenv("MINIO_API_POST_FANOUT_WITHOUT_POLICY", "on")
						fields = []fanOutAuthField{{name, string(first)}, {"X-Minio-Fanout-List", string(second)}}
					}
					if tc.ordinary {
						fields = nil
						destinations = []string{prefix + "/upload.txt"}
					}
					req := fanOutAuthRequest(t, bucket, prefix, signature, user, fields)
					if tc.spoof {
						req.Header["X-Minio-Fanout-List"] = []string{string(first), string(first)}
						req.Header["Key"] = []string{destinations[0], destinations[0]}
						req.URL.RawQuery = "key=allowed&key=allowed&x-minio-fanout-list=allowed&X-Minio-Fanout-List=allowed"
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Errorf("HTTP %d, want %d", rec.Code, tc.want)
					}
					if tc.want == http.StatusForbidden {
						var response APIErrorResponse
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != "AccessDenied" {
							t.Errorf("want AccessDenied response, got HTTP %d", rec.Code)
						}
					}
					for _, key := range destinations {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if tc.want == http.StatusForbidden {
							if !isErrObjectNotFound(err) {
								t.Errorf("denied batch wrote destination %s (err=%v)", key, err)
							}
						} else if err != nil || info.Size != int64(len("fanout payload")) {
							t.Errorf("authorized destination %s missing payload (err=%v)", key, err)
						}
					}
				})
			}
		}
	}})
}

func TestPostPolicyFanOutPutObjectStoredTags(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"},
   {"Effect":"Allow","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"old"}}}`, bucket, bucket)
		setTaggingTestPolicy(t, bucket, user, statement)
		for _, stored := range []string{"test=other", "test=old"} {
			t.Run(instance+"/"+stored, func(t *testing.T) {
				before := []ObjectInfo{repairTagFixture(t, obj, bucket, "tag-a", "test=old", false), repairTagFixture(t, obj, bucket, "tag-b", stored, false)}
				req := fanOutAuthRequest(t, bucket, "post", "v4", user, []fanOutAuthField{{"x-minio-fanout-list", `{"key":"tag-a"}
{"key":"tag-b"}`}})
				// Raw multi-valued conditions must not replace either destination's stored tags.
				req.Header["ExistingObjectTag/Test"] = []string{"old", "old"}
				req.URL.RawQuery = "ExistingObjectTag%2Ftest=old&eXiStInGoBjEcTtAg%2Ftest=old&ExistingObjectTag%2Ftest=old"
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				want := http.StatusForbidden
				if stored == "test=old" {
					want = http.StatusOK
				}
				if rec.Code != want {
					t.Errorf("HTTP %d, want %d", rec.Code, want)
				}
				for _, original := range before {
					info, err := obj.GetObjectInfo(t.Context(), bucket, original.Name, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if want == http.StatusForbidden && (info.ETag != original.ETag || info.UserTags != original.UserTags) {
						t.Errorf("denied batch overwrote %s", original.Name)
					}
					if want == http.StatusOK && info.Size != int64(len("fanout payload")) {
						t.Errorf("authorized overwrite missing for %s", original.Name)
					}
				}
			})
		}
	}})
}

func TestPostPolicyFanOutUnsignedBucketPolicy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		// This installs an anonymous bucket policy as well as the user's IAM policy.
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::%s/*"}`, bucket))
		req := fanOutAuthRequest(t, bucket, "post", "unsigned", auth.AnonymousCredentials, []fanOutAuthField{{"x-minio-fanout-list", `{"key":"anonymous-a"}
{"key":"anonymous-b"}`}})
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, req)
		if rec.Code < 400 || rec.Code >= 500 {
			t.Errorf("%s: unsigned POST accepted: HTTP %d", instance, rec.Code)
		}
		for _, key := range []string{"anonymous-a", "anonymous-b"} {
			if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Errorf("unsigned POST wrote %s (err=%v)", key, err)
			}
		}
	}})
}

func TestPostPolicyFanOutRequestTags(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		for i, tc := range []struct {
			name, effect, role string
			duplicate          bool
			want               int
		}{
			{name: "conditional-deny", effect: "Deny", role: "admin", want: 403},
			{name: "conditional-allow", effect: "Allow", role: "user", want: 200},
			{name: "per-entry-tag-isolation", effect: "Allow", role: "", want: 403},
			{name: "duplicate-key-different-tags", effect: "Deny", role: "admin", duplicate: true, want: 403},
			{name: "invalid-tags", effect: "Allow", role: strings.Repeat("x", 257), want: 400},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				prefix := fmt.Sprintf("request-tags-%d", i)
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				if tc.effect == "Deny" {
					statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				}
				condition := "user"
				if tc.effect == "Deny" {
					condition = "admin"
				}
				statement += fmt.Sprintf(`,{"Effect":"%s","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:RequestObjectTag/role":"%s"}}}`, tc.effect, bucket, condition)
				if tc.name == "invalid-tags" {
					statement = fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				}
				setTaggingTestPolicy(t, bucket, user, statement)
				entries := []minio.PutObjectFanOutEntry{{Key: prefix + "/first", UserTags: map[string]string{"role": "user"}}, {Key: prefix + "/second", UserTags: map[string]string{"role": tc.role}}}
				if tc.role == "" {
					entries[1].UserTags = nil
				}
				if tc.duplicate {
					entries[1].Key = entries[0].Key
				}
				var list bytes.Buffer
				for _, entry := range entries {
					if err := json.NewEncoder(&list).Encode(entry); err != nil {
						t.Fatal(err)
					}
				}
				req := fanOutAuthRequest(t, bucket, prefix, "v4", user, []fanOutAuthField{{"x-minio-fanout-list", list.String()}})
				req.Header.Set(xhttp.AmzObjectTagging, "role=user")
				req.URL.RawQuery = "RequestObjectTag%2Frole=user&requestobjecttag%2Frole=user&RequestObjectTag%2Frole=user"
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("HTTP %d, want %d", rec.Code, tc.want)
				}
				if tc.want == http.StatusForbidden {
					assertFanOutAccessDenied(t, rec)
				}
				for _, entry := range entries {
					info, err := obj.GetObjectInfo(t.Context(), bucket, entry.Key, ObjectOptions{})
					if tc.want != http.StatusOK {
						if !isErrObjectNotFound(err) {
							t.Errorf("rejected batch wrote %s (err=%v)", entry.Key, err)
						}
					} else if err != nil || info.UserTags != "role=user" {
						t.Errorf("actual tags differ for %s (err=%v)", entry.Key, err)
					}
				}
			})
		}
	}})
}

func assertFanOutAccessDenied(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var response APIErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != "AccessDenied" {
		t.Error("want AccessDenied response")
	}
}

func TestPostPolicyFanOutEncryptionConditions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		previousKMS := GlobalKMS
		GlobalKMS = kms.NewStub("fanout-test-key")
		defer func() { GlobalKMS = previousKMS }()
		user := newTaggingTestUser(t)
		customerKey := bytes.Repeat([]byte{1}, 32)
		customerMD5 := md5.Sum(customerKey)
		for i, tc := range []struct {
			name, conditionKey, conditionValue, effect, query string
			headers                                           http.Header
			fields                                            []fanOutAuthField
			defaultAlgorithm                                  sse.Algorithm
			autoEncrypt                                       bool
			want                                              int
			encrypted                                         bool
		}{
			{name: "header-only", headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}, want: 403},
			{name: "header-multiple-values", headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256", "aws:kms"}}, want: 403},
			{name: "query-only-encoded-repeated", query: "x-amz-server-side-encryption=AES256&x-amz-server-side-encryption=AES256&X-Amz-Server-Side-Encryption=AES256", want: 403},
			{name: "form-sse-s3", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 200, encrypted: true},
			{name: "form-matches-header", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}, want: 200, encrypted: true},
			{name: "deny-form-encryption", effect: "Deny", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 403},
			{name: "deny-form-encryption-multiple-values", effect: "Deny", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}, {"X-Amz-Server-Side-Encryption", "aws:kms"}}, want: 403},
			{name: "ignored-query-cannot-deny", effect: "Deny", query: "x-amz-server-side-encryption=AES256", want: 200},
			{name: "multiple-header-cannot-deny-form", effect: "Deny", conditionValue: "aws:kms", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256", "aws:kms"}}, want: 200, encrypted: true},
			{name: "default-sse-s3", defaultAlgorithm: sse.AES256, want: 200, encrypted: true},
			{name: "default-sse-kms", defaultAlgorithm: sse.AWSKms, conditionValue: "aws:kms", want: 200, encrypted: true},
			{name: "default-kms-key", defaultAlgorithm: sse.AWSKms, conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", want: 200, encrypted: true},
			{name: "auto-encryption", autoEncrypt: true, conditionValue: "aws:kms", want: 200, encrypted: true},
			{name: "query-customer-algorithm", conditionKey: "s3:x-amz-server-side-encryption-customer-algorithm", query: "x-amz-server-side-encryption-customer-algorithm=AES256", want: 403},
			{name: "form-sse-c", conditionKey: "s3:x-amz-server-side-encryption-customer-algorithm", fields: []fanOutAuthField{
				{xhttp.AmzServerSideEncryptionCustomerAlgorithm, "AES256"},
				{xhttp.AmzServerSideEncryptionCustomerKey, base64.StdEncoding.EncodeToString(customerKey)},
				{xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(customerMD5[:])},
			}, want: 200, encrypted: true},
			{name: "query-kms-key", conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", query: "x-amz-server-side-encryption-aws-kms-key-id=fanout-test-key", want: 403},
			{name: "form-sse-kms", conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "aws:kms"}, {xhttp.AmzServerSideEncryptionKmsID, "fanout-test-key"}}, want: 200, encrypted: true},
			{name: "form-overrides-bucket-default", defaultAlgorithm: sse.AWSKms, fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 200, encrypted: true},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				meta, _, err := globalBucketMetadataSys.GetConfig(t.Context(), bucket)
				if err != nil {
					t.Fatal(err)
				}
				meta.sseConfig = nil
				if tc.defaultAlgorithm != "" {
					action := sse.EncryptionAction{Algorithm: tc.defaultAlgorithm}
					if tc.defaultAlgorithm == sse.AWSKms {
						action.MasterKeyID = "fanout-test-key"
					}
					meta.sseConfig = &sse.BucketSSEConfig{Rules: []sse.Rule{{DefaultEncryptionAction: action}}}
				}
				globalBucketMetadataSys.Set(bucket, meta)
				beforeAutoEncrypt := globalAutoEncryption
				globalAutoEncryption = tc.autoEncrypt
				defer func() { globalAutoEncryption = beforeAutoEncrypt }()
				effect, key, value := tc.effect, tc.conditionKey, tc.conditionValue
				if effect == "" {
					effect = "Allow"
				}
				if key == "" {
					key = "s3:x-amz-server-side-encryption"
				}
				if value == "" {
					value = "AES256"
				}
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				if effect == "Deny" {
					statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				}
				statement += fmt.Sprintf(`,{"Effect":"%s","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"%s":"%s"}}}`, effect, bucket, key, value)
				setTaggingTestPolicy(t, bucket, user, statement)
				prefix := fmt.Sprintf("encryption-%d", i)
				keys := []string{prefix + "/first", prefix + "/second"}
				list := fmt.Sprintf(`{"key":"%s"}
{"key":"%s"}`, keys[0], keys[1])
				fields := append([]fanOutAuthField{{"x-minio-fanout-list", list}}, tc.fields...)
				req := fanOutAuthRequest(t, bucket, prefix, "v4", user, fields)
				for key, values := range tc.headers {
					req.Header[key] = values
				}
				req.URL.RawQuery = tc.query
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("HTTP %d, want %d", rec.Code, tc.want)
				}
				if tc.want == http.StatusForbidden {
					assertFanOutAccessDenied(t, rec)
				}
				for _, key := range keys {
					info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if tc.want == http.StatusForbidden {
						if !isErrObjectNotFound(err) {
							t.Errorf("denied batch wrote %s (err=%v)", key, err)
						}
					} else {
						if err != nil {
							t.Errorf("missing destination %s: %v", key, err)
							continue
						}
						_, encrypted := crypto.IsEncrypted(info.UserDefined)
						if encrypted != tc.encrypted {
							t.Errorf("%s encryption=%t, want %t", key, encrypted, tc.encrypted)
						}
					}
				}
			})
		}
	}})
}

func TestPostPolicyFanOutVersionSelection(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		meta := newBucketMetadata(bucket)
		meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
		globalBucketMetadataSys.Set(bucket, meta)
		user := newTaggingTestUser(t)
		for i, tc := range []struct {
			name, query, header             string
			versionCondition, latestAllowed bool
			want                            int
		}{
			{name: "version-condition", query: "versionId=%s", versionCondition: true, want: 400},
			{name: "historical-tags", query: "versionId=%s", want: 400},
			{name: "encoded-version-selector", query: "version%%49d=%s", want: 400},
			{name: "case-variant-selector", query: "VersionId=%s", want: 400},
			{name: "repeated-selector", query: "versionId=&versionId=%s", want: 400},
			{name: "empty-selector", query: "versionId=", want: 400},
			{name: "header-selector", header: "X-Amz-Version-Id", want: 400},
			{name: "current-tags-deny", want: 403},
			{name: "current-tags-allow-new-version", latestAllowed: true, want: 200},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				prefix := fmt.Sprintf("version-%d", i)
				key := prefix + "/target"
				old := repairTagFixture(t, obj, bucket, key, "test=old", true)
				stored := "test=other"
				if tc.latestAllowed {
					stored = "test=old"
				}
				latest := repairTagFixture(t, obj, bucket, key, stored, true)
				first := repairTagFixture(t, obj, bucket, prefix+"/first", "test=old", true)
				condition := `"s3:ExistingObjectTag/test":"old"`
				action := "s3:PutObject*"
				if tc.versionCondition {
					condition = fmt.Sprintf(`"s3:versionid":"%s"`, old.VersionID)
					action = "s3:PutObject"
				}
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"},
{"Effect":"Allow","Action":"%s","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{%s}}}`, bucket, action, bucket, condition)
				setTaggingTestPolicy(t, bucket, user, statement)
				// A single target lets the historical version ID match the requested object.
				list := fmt.Sprintf(`{"key":"%s"}`, key)
				if tc.query == "" && tc.header == "" {
					list = fmt.Sprintf(`{"key":"%s"}
%s`, first.Name, list)
				}
				req := fanOutAuthRequest(t, bucket, prefix, "v4", user, []fanOutAuthField{{"x-minio-fanout-list", list}})
				req.URL.RawQuery = tc.query
				if strings.Contains(tc.query, "%s") {
					req.URL.RawQuery = fmt.Sprintf(tc.query, old.VersionID)
				}
				if tc.header != "" {
					req.Header.Set(tc.header, old.VersionID)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("HTTP %d, want %d", rec.Code, tc.want)
				}
				for _, original := range []ObjectInfo{first, latest} {
					info, err := obj.GetObjectInfo(t.Context(), bucket, original.Name, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if tc.want != http.StatusOK && (info.VersionID != original.VersionID || info.UserTags != original.UserTags) {
						t.Errorf("rejected batch changed current version of %s", original.Name)
					}
					if tc.want == http.StatusOK && (info.VersionID == original.VersionID || info.VersionID == "" || info.Size != int64(len("fanout payload"))) {
						t.Errorf("authorized fan-out did not create a new version of %s", original.Name)
					}
				}
			})
		}
	}})
}

func TestPostPolicyFanOutEncryptionConflicts(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		previousKMS := GlobalKMS
		GlobalKMS = kms.NewStub("fanout-test-key")
		defer func() { GlobalKMS = previousKMS }()
		user := newTaggingTestUser(t)
		customerKey := bytes.Repeat([]byte{1}, 32)
		customerMD5 := md5.Sum(customerKey)
		customerFields := []fanOutAuthField{
			{xhttp.AmzServerSideEncryptionCustomerAlgorithm, "AES256"},
			{xhttp.AmzServerSideEncryptionCustomerKey, base64.StdEncoding.EncodeToString(customerKey)},
			{xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(customerMD5[:])},
		}
		for _, signature := range []string{"v2", "v4"} {
			for i, tc := range []struct {
				name, required   string
				customer, noPut  bool
				fields           []fanOutAuthField
				defaultAlgorithm sse.Algorithm
				want             int
				kind             crypto.Type
			}{
				{name: "ssec-plus-s3", required: "customer", customer: true, fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}}, want: 400},
				{name: "ssec-plus-kms", required: "customer", customer: true, fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "aws:kms"}}, want: 400},
				{name: "ssec-plus-kms-id", required: "customer", customer: true, fields: []fanOutAuthField{{xhttp.AmzServerSideEncryptionKmsID, "fanout-test-key"}}, want: 400},
				{name: "s3-plus-kms-id", required: "kms", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}, {xhttp.AmzServerSideEncryptionKmsID, "fanout-test-key"}}, want: 400},
				{name: "s3-plus-kms-context", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}, {xhttp.AmzServerSideEncryptionKmsContext, "e30="}}, want: 400},
				{name: "s3-plus-empty-kms-id", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}, {xhttp.AmzServerSideEncryptionKmsID, ""}}, want: 400},
				{name: "s3-plus-empty-kms-context", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}, {xhttp.AmzServerSideEncryptionKmsContext, ""}}, want: 400},
				{name: "mixed-case-repeated-fields", required: "customer", customer: true, fields: []fanOutAuthField{{"x-aMz-SeRvEr-SiDe-EnCrYpTiOn", "AES256"}, {xhttp.AmzServerSideEncryption, "AES256"}}, want: 400},
				{name: "conflict-before-authorization", customer: true, noPut: true, fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}}, want: 400},
				{name: "ssec-only", required: "customer", customer: true, want: 200, kind: crypto.SSEC},
				{name: "s3-only", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}}, want: 200, kind: crypto.S3},
				{name: "kms-only", required: "kms", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "aws:kms"}, {xhttp.AmzServerSideEncryptionKmsID, "fanout-test-key"}}, want: 200, kind: crypto.S3KMS},
				{name: "default-s3", defaultAlgorithm: sse.AES256, want: 200, kind: crypto.S3},
				{name: "default-kms", required: "kms", defaultAlgorithm: sse.AWSKms, want: 200, kind: crypto.S3KMS},
				{name: "ssec-overrides-default", required: "customer", customer: true, defaultAlgorithm: sse.AWSKms, want: 200, kind: crypto.SSEC},
				{name: "s3-overrides-default", defaultAlgorithm: sse.AWSKms, fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "AES256"}}, want: 200, kind: crypto.S3},
			} {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					meta, _, err := globalBucketMetadataSys.GetConfig(t.Context(), bucket)
					if err != nil {
						t.Fatal(err)
					}
					meta.sseConfig = nil
					if tc.defaultAlgorithm != "" {
						action := sse.EncryptionAction{Algorithm: tc.defaultAlgorithm}
						if tc.defaultAlgorithm == sse.AWSKms {
							action.MasterKeyID = "fanout-test-key"
						}
						meta.sseConfig = &sse.BucketSSEConfig{Rules: []sse.Rule{{DefaultEncryptionAction: action}}}
					}
					globalBucketMetadataSys.Set(bucket, meta)
					statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"}`, bucket)
					if tc.required == "kms" {
						statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:x-amz-server-side-encryption-aws-kms-key-id":"fanout-test-key"}}}`, bucket)
					} else if !tc.noPut {
						statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
					}
					if tc.required == "customer" {
						statement += fmt.Sprintf(`,{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"Null":{"s3:x-amz-server-side-encryption-customer-algorithm":"true"}}}`, bucket)
					}
					setTaggingTestPolicy(t, bucket, user, statement)
					prefix := fmt.Sprintf("conflict-%s-%d", signature, i)
					keys := []string{prefix + "/first", prefix + "/second"}
					var before ObjectInfo
					if tc.want == http.StatusBadRequest {
						before = repairTagFixture(t, obj, bucket, keys[0], "test=old", false)
					}
					fields := []fanOutAuthField{{"x-minio-fanout-list", fmt.Sprintf("{\"key\":\"%s\"}\n{\"key\":\"%s\"}", keys[0], keys[1])}}
					if tc.customer {
						fields = append(fields, customerFields...)
					}
					fields = append(fields, tc.fields...)
					req := fanOutAuthRequest(t, bucket, prefix, signature, user, fields)
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if rec.Code != tc.want {
						t.Errorf("HTTP %d, want %d", rec.Code, tc.want)
					}
					if tc.want == http.StatusBadRequest {
						var response APIErrorResponse
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != "InvalidArgument" {
							t.Error("want InvalidArgument response for conflicting encryption")
						}
					}
					for _, key := range keys {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if tc.want == http.StatusBadRequest {
							if key == before.Name {
								if err != nil || info.ETag != before.ETag || info.UserTags != before.UserTags {
									t.Errorf("rejected batch overwrote %s", key)
								}
							} else if !isErrObjectNotFound(err) {
								t.Errorf("rejected batch wrote %s (err=%v)", key, err)
							}
						} else {
							if err != nil {
								t.Errorf("missing destination %s: %v", key, err)
								continue
							}
							kind, _ := crypto.IsEncrypted(info.UserDefined)
							if kind != tc.kind {
								t.Errorf("%s stored with kind=%v, want %v", key, kind, tc.kind)
							}
						}
					}
				})
			}
		}
	}})
}
