// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	sse "github.com/relvo-labs/granary/internal/bucket/encryption"
	"github.com/relvo-labs/granary/internal/crypto"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

func TestPostPolicyEncryptionConditions(t *testing.T) {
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
			{name: "query-only-encoded-repeated", query: "x-amz-server-side-encrypt%69on=AES256&x-amz-server-side-encryption=AES256&X-Amz-Server-Side-Encryption=AES256", want: 403},
			{name: "mixed-case-form", fields: []fanOutAuthField{{"x-aMz-SeRvEr-SiDe-EnCrYpTiOn", "AES256"}}, want: 204, encrypted: true},
			{name: "form-wins-over-header", conditionValue: "aws:kms", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "aws:kms"}}, headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}, want: 204, encrypted: true},
			{name: "repeated-form-rejected", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}, {"X-Amz-Server-Side-Encryption", "aws:kms"}}, want: 403},

			{name: "form-sse-s3", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 204, encrypted: true},
			{name: "form-matches-header", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}, want: 204, encrypted: true},
			{name: "deny-form-encryption", effect: "Deny", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 403},
			{name: "deny-form-encryption-multiple-values", effect: "Deny", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}, {"X-Amz-Server-Side-Encryption", "aws:kms"}}, want: 403},
			{name: "ignored-query-cannot-deny", effect: "Deny", query: "x-amz-server-side-encryption=AES256", want: 204},
			{name: "multiple-header-cannot-deny-form", effect: "Deny", conditionValue: "aws:kms", fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, headers: http.Header{xhttp.AmzServerSideEncryption: {"AES256", "aws:kms"}}, want: 204, encrypted: true},
			{name: "default-sse-s3", defaultAlgorithm: sse.AES256, want: 204, encrypted: true},
			{name: "default-sse-kms", defaultAlgorithm: sse.AWSKms, conditionValue: "aws:kms", want: 204, encrypted: true},
			{name: "default-kms-key", defaultAlgorithm: sse.AWSKms, conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", want: 204, encrypted: true},
			{name: "auto-encryption", autoEncrypt: true, conditionValue: "aws:kms", want: 204, encrypted: true},
			{name: "query-customer-algorithm", conditionKey: "s3:x-amz-server-side-encryption-customer-algorithm", query: "x-amz-server-side-encryption-customer-algorithm=AES256", want: 403},
			{name: "form-sse-c", conditionKey: "s3:x-amz-server-side-encryption-customer-algorithm", fields: []fanOutAuthField{
				{xhttp.AmzServerSideEncryptionCustomerAlgorithm, "AES256"},
				{xhttp.AmzServerSideEncryptionCustomerKey, base64.StdEncoding.EncodeToString(customerKey)},
				{xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(customerMD5[:])},
			}, want: 204, encrypted: true},
			{name: "query-kms-key", conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", query: "x-amz-server-side-encryption-aws-kms-key-id=fanout-test-key", want: 403},
			{name: "form-sse-kms", conditionKey: "s3:x-amz-server-side-encryption-aws-kms-key-id", conditionValue: "fanout-test-key", fields: []fanOutAuthField{{xhttp.AmzServerSideEncryption, "aws:kms"}, {xhttp.AmzServerSideEncryptionKmsID, "fanout-test-key"}}, want: 204, encrypted: true},
			{name: "form-overrides-bucket-default", defaultAlgorithm: sse.AWSKms, fields: []fanOutAuthField{{"x-amz-server-side-encryption", "AES256"}}, want: 204, encrypted: true},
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
				keys := []string{prefix + "/upload.txt"}
				req := fanOutAuthRequest(t, bucket, prefix, "v4", user, tc.fields)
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
