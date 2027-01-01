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

	"github.com/minio/pkg/v3/policy"
	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// conditionLookup returns the values a policy condition on key evaluates,
// using the same lookup order as minio/pkg (canonical header name first).
func conditionLookup(values map[string][]string, key condition.KeyName) []string {
	name := key.Name()
	if got, ok := values[http.CanonicalHeaderKey(name)]; ok {
		return got
	}
	return values[name]
}

// conditionTestRequest builds a request as the HTTP server would see it:
// header names are canonicalized and repeated headers keep their order.
func conditionTestRequest(rawQuery string, header [][2]string) *http.Request {
	req := httptest.NewRequest(http.MethodPut, "http://localhost/bucket/object", nil)
	req.URL.RawQuery = rawQuery
	for _, kv := range header {
		req.Header.Add(kv[0], kv[1])
	}
	return req
}

// Every request-derived condition key must evaluate exactly the one value the
// handler reads: the first value from the header or query parameter the handler
// uses. Repeated values and aliases with another case, encoding or source must
// not satisfy a condition the handler-selected value does not (issue #90).
func TestPolicyConditionSingleHandlerValue(t *testing.T) {
	const (
		sse     = xhttp.AmzServerSideEncryption
		sseKMS  = xhttp.AmzServerSideEncryptionKmsID
		sseCAlg = xhttp.AmzServerSideEncryptionCustomerAlgorithm
	)
	for _, tc := range []struct {
		name   string
		key    condition.KeyName
		query  string
		header [][2]string
		want   []string // nil: the condition key must be absent
	}{
		// s3:prefix, s3:delimiter and s3:max-keys: handlers call r.Form.Get.
		{name: "prefix/single", key: condition.S3Prefix, query: "prefix=public/", want: []string{"public/"}},
		{name: "prefix/duplicate", key: condition.S3Prefix, query: "prefix=private/&prefix=public/", want: []string{"private/"}},
		{name: "prefix/case-alias", key: condition.S3Prefix, query: "prefix=private/&Prefix=public/", want: []string{"private/"}},
		{name: "prefix/upper-alias-only", key: condition.S3Prefix, query: "PREFIX=public/"},
		{name: "prefix/canonical-alias-only", key: condition.S3Prefix, query: "Prefix=public/"},
		{name: "prefix/encoded-key-duplicate", key: condition.S3Prefix, query: "pre%66ix=private/&prefix=public/", want: []string{"private/"}},
		{name: "prefix/double-encoded-alias", key: condition.S3Prefix, query: "prefix=private/&pre%2566ix=public/", want: []string{"private/"}},
		{name: "prefix/namespaced-alias", key: condition.S3Prefix, query: "prefix=private/&s3%3Aprefix=public/", want: []string{"private/"}},
		{name: "prefix/header-alias", key: condition.S3Prefix, query: "prefix=private/", header: [][2]string{{"Prefix", "public/"}}, want: []string{"private/"}},
		{name: "prefix/header-only", key: condition.S3Prefix, header: [][2]string{{"prefix", "public/"}}},
		{name: "prefix/empty", key: condition.S3Prefix, query: "prefix=&prefix=public/", want: []string{""}},
		{name: "delimiter/duplicate", key: condition.S3Delimiter, query: "delimiter=%2F&delimiter=-", want: []string{"/"}},
		{name: "delimiter/case-alias", key: condition.S3Delimiter, query: "delimiter=%2F&Delimiter=-", want: []string{"/"}},
		{name: "max-keys/duplicate", key: condition.S3MaxKeys, query: "max-keys=1000&max-keys=10", want: []string{"1000"}},
		{name: "max-keys/header-alias", key: condition.S3MaxKeys, query: "max-keys=1000", header: [][2]string{{"Max-Keys", "10"}}, want: []string{"1000"}},

		// Object lock headers: http.Header.Get / h[key][0], as the write
		// stores it (the retain-until date in milliseconds, #143).
		{name: "lock-mode/single", key: condition.S3ObjectLockMode, header: [][2]string{{xhttp.AmzObjectLockMode, "GOVERNANCE"}}, want: []string{"GOVERNANCE"}},
		{name: "lock-mode/duplicate", key: condition.S3ObjectLockMode, header: [][2]string{{xhttp.AmzObjectLockMode, "COMPLIANCE"}, {xhttp.AmzObjectLockMode, "GOVERNANCE"}}, want: []string{"COMPLIANCE"}},
		{name: "lock-mode/case-duplicate", key: condition.S3ObjectLockMode, header: [][2]string{{"x-amz-object-lock-mode", "COMPLIANCE"}, {"X-AMZ-OBJECT-LOCK-MODE", "GOVERNANCE"}}, want: []string{"COMPLIANCE"}},
		{name: "lock-mode/query", key: condition.S3ObjectLockMode, query: "object-lock-mode=GOVERNANCE&X-Amz-Object-Lock-Mode=GOVERNANCE"},
		{name: "lock-legal-hold/duplicate", key: condition.S3ObjectLockLegalHold, header: [][2]string{{xhttp.AmzObjectLockLegalHold, "ON"}, {xhttp.AmzObjectLockLegalHold, "OFF"}}, want: []string{"ON"}},
		{name: "lock-retain-until/duplicate", key: condition.S3ObjectLockRetainUntilDate, header: [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2040-01-01T00:00:00Z"}, {xhttp.AmzObjectLockRetainUntilDate, "2030-01-01T00:00:00Z"}}, want: []string{"2040-01-01T00:00:00.000Z"}},

		// SSE headers: crypto parsers use http.Header.Get and never read the query.
		{name: "sse/single", key: condition.S3XAmzServerSideEncryption, header: [][2]string{{sse, "AES256"}}, want: []string{"AES256"}},
		{name: "sse/duplicate", key: condition.S3XAmzServerSideEncryption, header: [][2]string{{sse, "aws:kms"}, {sse, "AES256"}}, want: []string{"aws:kms"}},
		{name: "sse/query-only", key: condition.S3XAmzServerSideEncryption, query: "X-Amz-Server-Side-Encryption=AES256&x-amz-server-side-encryption=AES256"},
		{name: "sse/query-alias", key: condition.S3XAmzServerSideEncryption, query: "x-amz-server-side-encryption=AES256", header: [][2]string{{sse, "aws:kms"}}, want: []string{"aws:kms"}},
		{name: "sse-kms-key/duplicate", key: condition.S3XAmzServerSideEncryptionAwsKmsKeyID, header: [][2]string{{sseKMS, "other-key"}, {sseKMS, "allowed-key"}}, want: []string{"other-key"}},
		{name: "sse-c-algorithm/duplicate", key: condition.S3XAmzServerSideEncryptionCustomerAlgorithm, header: [][2]string{{sseCAlg, "other"}, {sseCAlg, "AES256"}}, want: []string{"other"}},

		// Copy and metadata directives: http.Header.Get.
		{name: "copy-source/duplicate", key: condition.S3XAmzCopySource, header: [][2]string{{xhttp.AmzCopySource, "bucket/private"}, {xhttp.AmzCopySource, "bucket/public"}}, want: []string{"bucket/private"}},
		{name: "copy-source/query-only", key: condition.S3XAmzCopySource, query: "X-Amz-Copy-Source=bucket%2Fpublic"},
		{name: "metadata-directive/duplicate", key: condition.S3XAmzMetadataDirective, header: [][2]string{{xhttp.AmzMetadataDirective, "REPLACE"}, {xhttp.AmzMetadataDirective, "COPY"}}, want: []string{"REPLACE"}},

		// Storage class: the value PutObject and NewMultipartUpload store
		// (extractMetadataFromReq): the header's values joined with ",", else
		// those of the query parameter whose name canonicalizes to it.
		// TestStorageClassConditionMatchesStoredMetadata cross-checks this.
		{name: "storage-class/single", key: condition.S3XAmzStorageClass, header: [][2]string{{xhttp.AmzStorageClass, "REDUCED_REDUNDANCY"}}, want: []string{"REDUCED_REDUNDANCY"}},
		{name: "storage-class/duplicate", key: condition.S3XAmzStorageClass, header: [][2]string{{xhttp.AmzStorageClass, "STANDARD"}, {xhttp.AmzStorageClass, "REDUCED_REDUNDANCY"}}, want: []string{"STANDARD,REDUCED_REDUNDANCY"}},
		{name: "storage-class/header-over-query", key: condition.S3XAmzStorageClass, query: "x-amz-storage-class=REDUCED_REDUNDANCY", header: [][2]string{{xhttp.AmzStorageClass, "STANDARD"}}, want: []string{"STANDARD"}},
		{name: "storage-class/query-fallback", key: condition.S3XAmzStorageClass, query: "x-amz-storage-class=STANDARD&x-amz-storage-class=REDUCED_REDUNDANCY", want: []string{"STANDARD,REDUCED_REDUNDANCY"}},
		{name: "storage-class/query-case-alias", key: condition.S3XAmzStorageClass, query: "X-Amz-Storage-Class=REDUCED_REDUNDANCY", want: []string{"REDUCED_REDUNDANCY"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := conditionTestRequest(tc.query, tc.header)
			for _, cred := range []auth.Credentials{auth.AnonymousCredentials, {AccessKey: "fixture-user"}} {
				got := conditionLookup(getConditionValues(req, "", cred), tc.key)
				if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", tc.want) {
					t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
				}
			}
		})
	}
}

// The two issue #90 reproductions, evaluated through a bucket policy.
func TestBucketPolicyDuplicateConditionValues(t *testing.T) {
	const bucket = "policy-dup-bucket"
	parse := func(t *testing.T, action, key, value string) *policy.BucketPolicy {
		t.Helper()
		p, err := policy.ParseBucketPolicyConfig(strings.NewReader(fmt.Sprintf(
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":"%s","Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"],"Condition":{"StringEquals":{"%s":"%s"}}}]}`,
			action, bucket, bucket, key, value)), bucket)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}

	list := parse(t, "s3:ListBucket", "s3:prefix", "public/")
	for _, tc := range []struct {
		query string
		want  bool
	}{
		{"prefix=public/", true},
		{"prefix=private/", false},
		{"prefix=private/&prefix=public/", false},
		{"prefix=private/&Prefix=public/", false},
		{"Prefix=public/", false},
	} {
		req := conditionTestRequest(tc.query, nil)
		prefix, _, _, _, _, _ := getListObjectsV1Args(req.URL.Query())
		got := list.IsAllowed(policy.BucketPolicyArgs{
			Action: policy.ListBucketAction, BucketName: bucket,
			ConditionValues: getConditionValues(req, "", auth.AnonymousCredentials),
		})
		if got != tc.want {
			t.Errorf("ListBucket ?%s (handler prefix %q): allowed=%t, want %t", tc.query, prefix, got, tc.want)
		}
	}

	retention := parse(t, "s3:PutObjectRetention", "s3:object-lock-mode", "GOVERNANCE")
	for _, tc := range []struct {
		modes []string
		want  bool
	}{
		{[]string{"GOVERNANCE"}, true},
		{[]string{"COMPLIANCE"}, false},
		{[]string{"COMPLIANCE", "GOVERNANCE"}, false},
	} {
		var header [][2]string
		for _, mode := range tc.modes {
			header = append(header, [2]string{xhttp.AmzObjectLockMode, mode})
		}
		req := conditionTestRequest("", header)
		got := retention.IsAllowed(policy.BucketPolicyArgs{
			Action: policy.PutObjectRetentionAction, BucketName: bucket, ObjectName: "object",
			ConditionValues: getConditionValues(req, "", auth.AnonymousCredentials),
		})
		if got != tc.want {
			t.Errorf("PutObjectRetention mode %q (handler mode %q): allowed=%t, want %t", tc.modes, req.Header.Get(xhttp.AmzObjectLockMode), got, tc.want)
		}
	}
}

// assertRequestDenied checks that the policy denied the request, or for signed
// requests with a repeated header, that they were not authenticated (#256). Only
// anonymous requests get as far as the policy conditions with repeated headers.
func assertRequestDenied(t *testing.T, rec *httptest.ResponseRecorder, cred auth.Credentials, values []string) {
	t.Helper()
	want := "AccessDenied"
	if cred.AccessKey != "" && len(values) > 1 {
		want = "SignatureDoesNotMatch"
	}
	if rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != want {
		t.Errorf("HTTP %d %q, want HTTP 403 %s", rec.Code, rec.Body.String(), want)
	}
}

// Anonymous (bucket policy) and signed (IAM policy) listings must evaluate
// s3:prefix against the prefix the listing handler uses.
func TestAPIPolicyConditionDuplicatePrefix(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":"arn:aws:s3:::%s","Condition":{"StringEquals":{"s3:prefix":"public/"}}}`, bucket))
		for _, api := range []struct{ name, query string }{
			{"v1", ""}, {"v2", "list-type=2&"}, {"versions", "versions&"},
		} {
			for _, tc := range []struct {
				name, query string
				header      http.Header
				want        int
			}{
				{name: "allowed", query: "prefix=public/", want: http.StatusOK},
				{name: "other", query: "prefix=private/", want: http.StatusForbidden},
				{name: "duplicate", query: "prefix=private/&prefix=public/", want: http.StatusForbidden},
				{name: "case-alias", query: "prefix=private/&Prefix=public/", want: http.StatusForbidden},
				{name: "encoded-duplicate", query: "prefix=private/&pre%66ix=public/", want: http.StatusForbidden},
				{name: "header-alias", query: "prefix=private/", header: http.Header{"Prefix": {"public/"}}, want: http.StatusForbidden},
				{name: "header-alias-only", header: http.Header{"Prefix": {"public/"}}, want: http.StatusForbidden},
			} {
				for _, identity := range []struct {
					name string
					cred auth.Credentials
				}{{"user", user}, {"anonymous", auth.AnonymousCredentials}} {
					t.Run(instance+"/"+api.name+"/"+tc.name+"/"+identity.name, func(t *testing.T) {
						rec := existingTagsTestRequest(t, router, http.MethodGet, "/"+bucket+"?"+api.query+tc.query, "", tc.header, identity.cred)
						if rec.Code != tc.want {
							t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
						}
					})
				}
			}
		}
	}})
}

// Object lock conditions must evaluate the mode and legal-hold status the
// handler applies, not a repeated header value or a header that the
// PutObjectRetention XML body overrides.
func TestAPIPolicyConditionDuplicateObjectLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-mode":"GOVERNANCE"}}},
			{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-legal-hold":"OFF"}}}`, bucket))
		until := UTCNow().Add(24 * time.Hour).Format(time.RFC3339)

		// Retention headers on PutObject (anonymous callers never get retention).
		for _, tc := range []struct {
			name  string
			modes []string
			want  int
		}{
			{"governance", []string{"GOVERNANCE"}, http.StatusOK},
			{"compliance", []string{"COMPLIANCE"}, http.StatusForbidden},
			{"duplicate", []string{"COMPLIANCE", "GOVERNANCE"}, http.StatusForbidden},
		} {
			t.Run(instance+"/put-retention/"+tc.name, func(t *testing.T) {
				header := http.Header{xhttp.AmzObjectLockMode: tc.modes, xhttp.AmzObjectLockRetainUntilDate: {until}}
				rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "put-retention-"+tc.name), "data", header, user)
				if tc.want == http.StatusForbidden {
					assertRequestDenied(t, rec, user, tc.modes)
				} else if rec.Code != tc.want {
					t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
				}
			})
		}

		// PutObjectRetention applies the XML body; a header must not stand in for it.
		for _, tc := range []struct {
			name, bodyMode string
			headerModes    []string
			anonymous      bool
			want           int
		}{
			{name: "governance", bodyMode: "GOVERNANCE", want: http.StatusOK},
			{name: "compliance", bodyMode: "COMPLIANCE", want: http.StatusForbidden},
			{name: "compliance-header-governance", bodyMode: "COMPLIANCE", headerModes: []string{"GOVERNANCE"}, want: http.StatusForbidden},
			{name: "compliance-header-lower", bodyMode: "COMPLIANCE", headerModes: []string{"governance"}, want: http.StatusForbidden},
			{name: "governance-header-compliance", bodyMode: "GOVERNANCE", headerModes: []string{"COMPLIANCE"}, want: http.StatusOK},
			{name: "compliance-header-duplicate", bodyMode: "COMPLIANCE", headerModes: []string{"GOVERNANCE", "COMPLIANCE"}, want: http.StatusForbidden},
			{name: "compliance-header-duplicate-anonymous", bodyMode: "COMPLIANCE", headerModes: []string{"GOVERNANCE", "COMPLIANCE"}, anonymous: true, want: http.StatusForbidden},
		} {
			t.Run(instance+"/retention-api/"+tc.name, func(t *testing.T) {
				object := "retention-api-" + tc.name
				if rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object), "data", nil, user); rec.Code != http.StatusOK {
					t.Fatalf("fixture HTTP %d %q", rec.Code, rec.Body.String())
				}
				header := http.Header{}
				if tc.headerModes != nil {
					header[xhttp.AmzObjectLockMode] = tc.headerModes
				}
				body := "<Retention><Mode>" + tc.bodyMode + "</Mode><RetainUntilDate>" + until + "</RetainUntilDate></Retention>"
				cred := user
				if tc.anonymous {
					cred = auth.AnonymousCredentials
				}
				rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?retention", body, header, cred)
				stored := tc.bodyMode
				if tc.want == http.StatusForbidden {
					assertRequestDenied(t, rec, cred, tc.headerModes)
					stored = ""
				} else if rec.Code != tc.want {
					t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
				}
				info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockMode)]; got != stored {
					t.Errorf("stored mode %q, want %q", got, stored)
				}
			})
		}

		// Legal hold header on PutObject, for signed and anonymous callers.
		for _, tc := range []struct {
			name  string
			holds []string
			want  int
		}{
			{"off", []string{"OFF"}, http.StatusOK},
			{"on", []string{"ON"}, http.StatusForbidden},
			{"duplicate", []string{"ON", "OFF"}, http.StatusForbidden},
		} {
			for _, identity := range []struct {
				name string
				cred auth.Credentials
			}{{"user", user}, {"anonymous", auth.AnonymousCredentials}} {
				t.Run(instance+"/put-legal-hold/"+tc.name+"/"+identity.name, func(t *testing.T) {
					header := http.Header{xhttp.AmzObjectLockLegalHold: tc.holds}
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "legal-hold-"+tc.name), "data", header, identity.cred)
					if tc.want == http.StatusForbidden {
						assertRequestDenied(t, rec, identity.cred, tc.holds)
					} else if rec.Code != tc.want {
						t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
					}
				})
			}
		}
	}})
}

// Header conditions on writes: repeated storage-class and copy-source headers
// must not satisfy a condition the handler-selected value does not.
func TestAPIPolicyConditionDuplicateWriteHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		for _, object := range []string{"private", "public"} {
			repairTagFixture(t, obj, bucket, object, "", false)
		}
		for _, identity := range []struct {
			name string
			cred auth.Credentials
		}{{"user", user}, {"anonymous", auth.AnonymousCredentials}} {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/sc-*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, bucket))
			for _, tc := range []struct {
				name    string
				classes []string
				want    int
			}{
				{"rrs", []string{"REDUCED_REDUNDANCY"}, http.StatusOK},
				{"standard", []string{"STANDARD"}, http.StatusForbidden},
				// Several storage classes are rejected before authorization (#147).
				{"duplicate", []string{"STANDARD", "REDUCED_REDUNDANCY"}, http.StatusBadRequest},
			} {
				t.Run(instance+"/storage-class/"+tc.name+"/"+identity.name, func(t *testing.T) {
					header := http.Header{http.CanonicalHeaderKey(xhttp.AmzStorageClass): tc.classes}
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "sc-"+tc.name), "data", header, identity.cred)
					if rec.Code != tc.want {
						t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
					}
				})
			}

			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%[1]s/*"},
				{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/copy-*","Condition":{"StringEquals":{"s3:x-amz-copy-source":"%[1]s/public"}}}`, bucket))
			for _, tc := range []struct {
				name    string
				sources []string
				want    int
			}{
				{"public", []string{bucket + "/public"}, http.StatusOK},
				{"private", []string{bucket + "/private"}, http.StatusForbidden},
				{"duplicate", []string{bucket + "/private", bucket + "/public"}, http.StatusForbidden},
			} {
				t.Run(instance+"/copy-source/"+tc.name+"/"+identity.name, func(t *testing.T) {
					header := http.Header{xhttp.AmzCopySource: tc.sources}
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "copy-"+tc.name), "", header, identity.cred)
					if tc.want == http.StatusForbidden {
						assertRequestDenied(t, rec, identity.cred, tc.sources)
					} else if rec.Code != tc.want {
						t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
					}
				})
			}
		}
	}})
}
