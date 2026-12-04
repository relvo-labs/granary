// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
)

type fanOutAuthField struct{ name, value string }

// Keep field order and repetitions intact so the parser sees the actual attack inputs.
func fanOutAuthRequest(t *testing.T, bucket, prefix, signature string, cred auth.Credentials, fields []fanOutAuthField) *http.Request {
	t.Helper()
	now := UTCNow()
	document := newPostPolicyBytesV2(bucket, prefix, now.Add(5*time.Minute))
	if signature == "v4" {
		document = buildGenericPolicy(now, cred.AccessKey, "us-east-1", bucket, prefix, false)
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
