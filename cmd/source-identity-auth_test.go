// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/crypto"
	"github.com/relvo-labs/granary/internal/etag"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

const sourceIdentityMTime = "2001-02-03T04:05:06.123456789Z"

func sourceIdentityHeaders() http.Header {
	h := make(http.Header)
	h.Set(xhttp.MinIOSourceMTime, sourceIdentityMTime)
	h.Set(xhttp.MinIOSourceETag, "0123456789abcdef0123456789abcdef")
	h.Set(xhttp.MinIOSourceTaggingTimestamp, "2001-02-03T04:05:07Z")
	h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, "2001-02-03T04:05:08Z")
	h.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, "2001-02-03T04:05:09Z")
	return h
}

// Round-trip signed requests through the HTTP parser to exercise actual wire
// casing and repeated header fields, rather than noncanonical Go map keys.
func sourceIdentityRequest(t *testing.T, method, target string, data []byte, h http.Header, cred auth.Credentials) *http.Request {
	t.Helper()
	r, err := newTestRequest(method, target, int64(len(data)), bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range h {
		r.Header[k] = append([]string(nil), v...)
	}
	if err = signRequestV4(r, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
	}
	var wire bytes.Buffer
	if err = r.Write(&wire); err != nil {
		t.Fatal(err)
	}
	r, err = http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Body.Close() })
	return r
}

func sourceIdentityDo(t *testing.T, router http.Handler, method, target string, data []byte, h http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, sourceIdentityRequest(t, method, target, data, h, cred))
	if rec.Code != http.StatusOK {
		t.Fatalf("%s HTTP %d: %s", method, rec.Code, rec.Body.String())
	}
	return rec
}

// Issue #129: PutObject permission must not grant control over the stored
// identity of an object through replication-only source headers.
func TestAPISourceIdentityAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPISourceIdentityAuthorization})
}

func testAPISourceIdentityAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	copier := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
	data := []byte("issue 129 content")
	if _, err := obj.PutObject(t.Context(), bucket, "identity-copy-source", mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, operation := range []string{"put", "multipart", "copy"} {
		for _, name := range []string{
			"ordinary", "forged", "forged-source-flag", "uppercase", "mixed-case", "duplicate",
			"comma-values", "invalid-time", "encoded-values", "encoded-names", "query", "query-source-flag",
			"replicator-without-flag", "replication",
		} {
			t.Run(instance+"/"+operation+"/"+name, func(t *testing.T) {
				h := sourceIdentityHeaders()
				cred := regular
				if operation == "copy" {
					cred = copier
				}
				query := ""
				switch name {
				case "ordinary":
					h = make(http.Header)
				case "forged-source-flag":
					h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				case "uppercase", "mixed-case", "encoded-names":
					for k, v := range h.Clone() {
						delete(h, k)
						key := strings.ToUpper(k)
						if name == "mixed-case" {
							key = "x-mInIo-" + strings.TrimPrefix(k, "X-Minio-")
						}
						if name == "encoded-names" {
							key = "%58" + k[1:]
						}
						h[key] = v
					}
				case "duplicate":
					for k, v := range h {
						h[k] = []string{v[0], v[0]}
					}
				case "comma-values":
					for k, v := range h {
						h[k] = []string{v[0] + "," + v[0]}
					}
				case "invalid-time":
					h.Set(xhttp.MinIOSourceMTime, "invalid")
				case "encoded-values":
					for k, v := range h {
						h[k] = []string{url.QueryEscape(v[0])}
					}
				case "query":
					q := make(url.Values)
					for k, v := range h {
						q[k] = []string{v[0], v[0]}
					}
					query = strings.ReplaceAll(q.Encode(), "X-Minio", "%58-Minio")
					h = make(http.Header)
				case "query-source-flag":
					cred = replicator
					query = "%58-Minio-Source-Replication-Request=true&X-Minio-Source-Replication-Request=true"
				case "replicator-without-flag":
					cred = replicator
				case "replication":
					cred = replicator
					h.Set(xhttp.MinIOSourceReplicationRequest, "true")
					h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
				}
				object := "identity-" + operation + "-" + name
				withQuery := func(target string) string {
					if query == "" {
						return target
					}
					sep := "?"
					if strings.Contains(target, "?") {
						sep = "&"
					}
					return target + sep + query
				}
				before := UTCNow()
				wantETag := getMD5Hash(data)
				switch operation {
				case "put":
					sourceIdentityDo(t, router, http.MethodPut, withQuery(getPutObjectURL("", bucket, object)), data, h, cred)
				case "copy":
					h.Set(xhttp.AmzCopySource, "/"+bucket+"/identity-copy-source")
					sourceIdentityDo(t, router, http.MethodPut, withQuery(getCopyObjectURL("", bucket, object)), nil, h, cred)
				case "multipart":
					rec := sourceIdentityDo(t, router, http.MethodPost, withQuery(getNewMultipartURL("", bucket, object)), nil, h, cred)
					var upload sseReplTestInitResult
					if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil || upload.UploadID == "" {
						t.Fatalf("invalid upload response: %v", err)
					}
					rec = sourceIdentityDo(t, router, http.MethodPut, withQuery(getPutObjectPartURL("", bucket, object, upload.UploadID, "1")), data, h, cred)
					partETag := strings.Trim(strings.Join(rec.Header()[xhttp.ETag], ""), `"`)
					part, err := etag.Parse(partETag)
					if err != nil {
						t.Fatal(err)
					}
					wantETag = etag.Multipart(part).String()
					body := []byte(fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, partETag))
					sourceIdentityDo(t, router, http.MethodPost, withQuery(getCompleteMultipartUploadURL("", bucket, object, upload.UploadID)), body, h, cred)
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if name == "replication" {
					// CopyObject has its own ETag behavior; it must still accept
					// authorized source options without changing that behavior.
					if operation != "copy" {
						wantETag = sourceIdentityHeaders().Get(xhttp.MinIOSourceETag)
					}
					wantTime, _ := time.Parse(time.RFC3339Nano, sourceIdentityMTime)
					if !oi.ModTime.Equal(wantTime) {
						t.Errorf("replica ModTime = %v, want %v", oi.ModTime, wantTime)
					}
				} else if oi.ModTime.Before(before) || oi.ModTime.After(UTCNow()) {
					t.Errorf("ordinary ModTime = %v, want server time >= %v", oi.ModTime, before)
				}
				if oi.ETag != wantETag {
					t.Errorf("ETag = %q, want %q", oi.ETag, wantETag)
				}
			})
		}
	}

	// Exercise the shared options boundary for all five source fields and
	// encrypted PUT options, including the separate SSE-KMS parser branch.
	for _, mode := range []string{"plain", "SSE-S3", "SSE-KMS"} {
		for _, authorized := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/options/%s/%t", instance, mode, authorized), func(t *testing.T) {
				h := sourceIdentityHeaders()
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				cred := regular
				if authorized {
					cred = replicator
				}
				switch mode {
				case "SSE-S3":
					h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
				case "SSE-KMS":
					h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
				}
				r := sourceIdentityRequest(t, http.MethodPut, getPutObjectURL("", bucket, "options"), nil, h, cred)
				opts, err := putOptsFromReq(newContext(r, httptest.NewRecorder(), "PutObject"), r, bucket, "options", nil)
				if err != nil {
					t.Fatal(err)
				}
				if authorized {
					if opts.MTime.Format(time.RFC3339Nano) != sourceIdentityMTime || opts.PreserveETag != h.Get(xhttp.MinIOSourceETag) {
						t.Error("authorized encrypted/plain options lost source identity")
					}
					// SSE-KMS already omits the three metadata timestamps.
					if mode != "SSE-KMS" && (opts.ReplicationSourceTaggingTimestamp.IsZero() || opts.ReplicationSourceRetentionTimestamp.IsZero() || opts.ReplicationSourceLegalholdTimestamp.IsZero()) {
						t.Error("authorized options lost source metadata timestamps")
					}
				} else if !opts.MTime.IsZero() || opts.PreserveETag != "" || !opts.ReplicationSourceTaggingTimestamp.IsZero() || !opts.ReplicationSourceRetentionTimestamp.IsZero() || !opts.ReplicationSourceLegalholdTimestamp.IsZero() {
					t.Error("unauthorized options retained source identity or metadata timestamps")
				}
				if mode != "plain" && opts.ServerSideEncryption == nil {
					t.Error("source authorization changed encryption options")
				}
			})
		}
	}

	previousKMS := GlobalKMS
	GlobalKMS = kms.NewStub("source-identity-test")
	defer func() { GlobalKMS = previousKMS }()
	for _, operation := range []string{"put", "multipart"} {
		for _, mode := range []string{xhttp.AmzEncryptionAES, xhttp.AmzEncryptionKMS} {
			t.Run(instance+"/encrypted-replication/"+operation+"/"+mode, func(t *testing.T) {
				h := sourceIdentityHeaders()
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
				h.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
				h.Set(xhttp.AmzServerSideEncryption, mode)
				// SSE-S3 deliberately recalculates and seals single PUT ETags.
				// Supply the real source ETag and verify its decrypted value.
				if mode == xhttp.AmzEncryptionAES && operation == "put" {
					h.Set(xhttp.MinIOSourceETag, getMD5Hash(data))
				}
				object := "identity-encrypted-" + operation + "-" + strings.ReplaceAll(mode, ":", "-")
				if operation == "put" {
					sourceIdentityDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), data, h, replicator)
				} else {
					rec := sourceIdentityDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, object), nil, h, replicator)
					var upload sseReplTestInitResult
					if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil || upload.UploadID == "" {
						t.Fatalf("invalid upload response: %v", err)
					}
					rec = sourceIdentityDo(t, router, http.MethodPut, getPutObjectPartURL("", bucket, object, upload.UploadID, "1"), data, h, replicator)
					partETag := strings.Trim(strings.Join(rec.Header()[xhttp.ETag], ""), `"`)
					body := []byte(fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, partETag))
					// The replication sender supplies SSE headers on initiation
					// and parts, but only the source mtime on completion.
					completeHeaders := sourceIdentityHeaders()
					completeHeaders.Set(xhttp.MinIOSourceReplicationRequest, "true")
					sourceIdentityDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, upload.UploadID), body, completeHeaders, replicator)
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if mode == xhttp.AmzEncryptionAES && operation == "put" {
					oi.ETag = getDecryptedETag(h, oi, false)
				}
				wantTime, _ := time.Parse(time.RFC3339Nano, sourceIdentityMTime)
				if !oi.ModTime.Equal(wantTime) || oi.ETag != h.Get(xhttp.MinIOSourceETag) {
					t.Errorf("encrypted replica lost identity: ETag=%q ModTime=%v", oi.ETag, oi.ModTime)
				}
				if _, ok := crypto.IsEncrypted(oi.UserDefined); !ok {
					t.Error("expected encrypted replica")
				}
			})
		}
	}
}
