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
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/crypto"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Regression tests for issue #84 (CVE-2026-55800 multipart variant): only
// callers allowed s3:ReplicateObject may create replica multipart uploads,
// and only authorized replication may store SSE-C parts without re-encrypting.

// mpReplicaDo passes signed headers through the HTTP parser so casing and
// repeated fields have the same representation as requests on the wire. Anonymous
// requests are not signed.
func mpReplicaDo(t *testing.T, router http.Handler, method, target string, body []byte, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for key, values := range header {
		req.Header[key] = append([]string(nil), values...)
	}
	if cred.AccessKey != "" {
		if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
			t.Fatal(err)
		}
	}
	var wire bytes.Buffer
	if err = req.Write(&wire); err != nil {
		t.Fatal(err)
	}
	parsed, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Body.Close()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, parsed)
	return rec
}

func mpReplicaErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var response APIErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("HTTP %d with unparsable body %q: %v", rec.Code, rec.Body.String(), err)
	}
	return response.Code
}

func mpReplicaInit(t *testing.T, router http.Handler, bucket, object, query string, header http.Header, cred auth.Credentials) string {
	t.Helper()
	target := getNewMultipartURL("", bucket, object)
	if query != "" {
		target += "&" + query
	}
	rec := mpReplicaDo(t, router, http.MethodPost, target, nil, header, cred)
	if rec.Code != http.StatusOK {
		t.Fatalf("initiate HTTP %d: %s", rec.Code, rec.Body.String())
	}
	var res sseReplTestInitResult
	if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil || res.UploadID == "" {
		t.Fatalf("invalid initiate response %q: %v", rec.Body.String(), err)
	}
	return res.UploadID
}

func mpReplicaPart(t *testing.T, router http.Handler, bucket, object, uploadID string, data []byte, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	return mpReplicaDo(t, router, http.MethodPut, getPutObjectPartURL("", bucket, object, uploadID, "1"), data, header, cred)
}

func mpReplicaComplete(t *testing.T, router http.Handler, bucket, object, uploadID string, part *httptest.ResponseRecorder, header http.Header, cred auth.Credentials) {
	t.Helper()
	// ETag is set with a non-canonical key, so Header.Get cannot find it.
	etag := strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`)
	body := fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, etag)
	rec := mpReplicaDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, uploadID), []byte(body), header, cred)
	if rec.Code != http.StatusOK {
		t.Fatalf("complete HTTP %d: %s", rec.Code, rec.Body.String())
	}
}

func mpReplicaAssertNoUpload(t *testing.T, obj ObjectLayer, bucket, object string) {
	t.Helper()
	res, err := obj.ListMultipartUploads(t.Context(), bucket, object, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Uploads) != 0 {
		t.Errorf("rejected initiation created %d upload(s)", len(res.Uploads))
	}
}

func mpReplicaParts(t *testing.T, obj ObjectLayer, bucket, object, uploadID string) []PartInfo {
	t.Helper()
	res, err := obj.ListObjectParts(t.Context(), bucket, object, uploadID, 0, 1000, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	return res.Parts
}

func TestAPINewMultipartUploadReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPINewMultipartUploadReplicaAuthorization})
}

func testAPINewMultipartUploadReplicaAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
	meta := newBucketMetadata(bucket)
	var err error
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)

	status := xhttp.AmzBucketReplicationStatus
	source := xhttp.MinIOSourceReplicationRequest
	data := []byte("multipart replica data")

	// uploadAndComplete finishes an accepted upload and checks the final
	// object, since replica status and retention are only visible there.
	uploadAndComplete := func(t *testing.T, object, query string, header http.Header, cred auth.Credentials, replica bool) {
		t.Helper()
		uploadID := mpReplicaInit(t, router, bucket, object, query, header, cred)
		part := mpReplicaPart(t, router, bucket, object, uploadID, data, nil, cred)
		if part.Code != http.StatusOK {
			t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
		}
		mpReplicaComplete(t, router, bucket, object, uploadID, part, nil, cred)
		oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		assertCopyReplicaState(t, oi, replica)
	}

	// Callers holding only s3:PutObject must not record REPLICA, however the
	// header or query parameter is spelled.
	denied := []struct {
		name   string
		query  string
		header http.Header
	}{
		{"replica", "", http.Header{status: {"REPLICA"}}},
		{"replica-source-flag", "", http.Header{status: {"REPLICA"}, source: {"true"}}},
		{"lowercase-header", "", http.Header{strings.ToLower(status): {"REPLICA"}}},
		{"mixed-case-header", "", http.Header{"x-aMz-rEpLiCaTiOn-sTaTuS": {"REPLICA"}, strings.ToLower(source): {"true"}}},
		{"duplicate", "", http.Header{status: {"REPLICA", "REPLICA"}}},
		{"replica-first", "", http.Header{status: {"REPLICA", "PENDING"}}},
		{"invalid-first", "", http.Header{status: {"PENDING", "REPLICA"}}},
		{"empty-first", "", http.Header{status: {"", "REPLICA"}}},
		{"query", "X-Amz-Replication-Status=REPLICA", nil},
		{"lowercase-query", "x-amz-replication-status=REPLICA", nil},
		{"encoded-query", "%58-Amz-Replication-Status=%52EPLICA", nil},
		{"query-with-source-flag", "X-Amz-Replication-Status=REPLICA", http.Header{source: {"true"}}},
	}
	for _, tc := range denied {
		t.Run(instance+"/denied/"+tc.name, func(t *testing.T) {
			object := "mp-denied-" + tc.name
			target := getNewMultipartURL("", bucket, object)
			if tc.query != "" {
				target += "&" + tc.query
			}
			rec := mpReplicaDo(t, router, http.MethodPost, target, nil, tc.header, regular)
			if rec.Code != http.StatusForbidden {
				t.Fatalf("HTTP %d, want 403: %s", rec.Code, rec.Body.String())
			}
			wantCode := "AccessDenied"
			if len(tc.header[status]) > 1 { // not authenticated (#256)
				wantCode = "SignatureDoesNotMatch"
			}
			if code := mpReplicaErrorCode(t, rec); code != wantCode {
				t.Errorf("error code %q, want %s", code, wantCode)
			}
			mpReplicaAssertNoUpload(t, obj, bucket, object)

			// The same principal can still upload without the replica marker,
			// and the bucket default retention applies.
			uploadAndComplete(t, object, "", nil, regular, false)
		})
	}

	// Anonymous requests have no signature that covers a repeated header, so the
	// handler has to check its first value.
	for name, values := range map[string][]string{
		"replica-first": {"REPLICA", "PENDING"},
		"duplicate":     {"REPLICA", "REPLICA"},
		"empty-second":  {"REPLICA", ""},
		"single":        {"REPLICA"},
		"pending":       {"PENDING"},
	} {
		t.Run(instance+"/anonymous/"+name, func(t *testing.T) {
			setTaggingTestPolicy(t, bucket, newTaggingTestUser(t), fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket))
			object := "mp-anonymous-" + name
			rec := existingTagsTestRequest(t, router, http.MethodPost, getNewMultipartURL("", bucket, object), "", http.Header{status: values}, auth.AnonymousCredentials)
			if name == "pending" {
				if rec.Code != http.StatusOK {
					t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
				}
				return
			}
			assertQueryReplicaDenied(t, rec)
			mpReplicaAssertNoUpload(t, obj, bucket, object)
		})
	}

	// Values that are not exactly REPLICA never made an upload a replica; they
	// stay accepted and must not suppress default retention.
	accepted := []struct {
		name   string
		query  string
		header http.Header
	}{
		{"no-header", "", nil},
		{"source-flag-only", "", http.Header{source: {"true"}}},
		{"lowercase-value", "", http.Header{status: {"replica"}}},
		{"edge", "", http.Header{status: {"REPLICA-EDGE"}}},
		{"pending", "", http.Header{status: {"PENDING"}}},
		{"encoded-value", "", http.Header{status: {"%52EPLICA"}}},
		{"comma-values", "", http.Header{status: {"PENDING,REPLICA"}}},
		{"duplicate-query", "X-Amz-Replication-Status=PENDING&X-Amz-Replication-Status=REPLICA", nil},
		{"header-overrides-query", "X-Amz-Replication-Status=REPLICA", http.Header{status: {"PENDING"}}},
	}
	for _, tc := range accepted {
		t.Run(instance+"/accepted/"+tc.name, func(t *testing.T) {
			uploadAndComplete(t, "mp-accepted-"+tc.name, tc.query, tc.header, regular, false)
		})
	}

	// Replication principals keep creating replicas, which inherit retention
	// from the source instead of the bucket default.
	authorized := []struct {
		name   string
		cred   auth.Credentials
		header http.Header
	}{
		{"replicator", replicator, http.Header{status: {"REPLICA"}, source: {"true"}}},
		{"replicator-without-source-flag", replicator, http.Header{status: {"REPLICA"}}},
		{"replicator-lowercase-header", replicator, http.Header{strings.ToLower(status): {"REPLICA"}, strings.ToLower(source): {"true"}}},
		{"root", root, http.Header{status: {"REPLICA"}, source: {"true"}}},
	}
	for _, tc := range authorized {
		t.Run(instance+"/authorized/"+tc.name, func(t *testing.T) {
			uploadAndComplete(t, "mp-authorized-"+tc.name, "", tc.header, tc.cred, true)
		})
	}
	t.Run(instance+"/authorized/replicator-ordinary-upload", func(t *testing.T) {
		uploadAndComplete(t, "mp-authorized-ordinary", "", nil, replicator, false)
	})
}

func TestAPIPutObjectPartReplicaEncryption(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPutObjectPartReplicaEncryption})
}

func testAPIPutObjectPartReplicaEncryption(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
	zipListTestEnableKMS(t) // SSE-C needs TLS; SSE-S3 and SSE-KMS need a KMS.
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")

	status := xhttp.AmzBucketReplicationStatus
	source := xhttp.MinIOSourceReplicationRequest
	data := bytes.Repeat([]byte("granary-84 "), 100)
	ssec := zipListTestSSECHeader()
	withSSEC := func(h http.Header) http.Header {
		out := ssec.Clone()
		for k, v := range h {
			out[k] = v
		}
		return out
	}

	// assertEncryptedRoundTrip checks that the stored part is ciphertext and
	// that the completed object decrypts to the uploaded data.
	assertEncryptedRoundTrip := func(t *testing.T, object, uploadID string, part *httptest.ResponseRecorder, keyHeader http.Header, cred auth.Credentials) {
		t.Helper()
		parts := mpReplicaParts(t, obj, bucket, object, uploadID)
		if len(parts) != 1 {
			t.Fatalf("stored %d parts, want 1", len(parts))
		}
		if parts[0].Size == int64(len(data)) {
			t.Errorf("part stored without encryption: size %d equals plaintext size", parts[0].Size)
		}
		mpReplicaComplete(t, router, bucket, object, uploadID, part, keyHeader, cred)
		rec := mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, object), nil, keyHeader, cred)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET HTTP %d: %s", rec.Code, rec.Body.String())
		}
		if !bytes.Equal(rec.Body.Bytes(), data) {
			t.Errorf("GET returned %d bytes that do not match the uploaded data", rec.Body.Len())
		}
	}

	// An ordinary SSE-C upload must encrypt every part, even when the part
	// request claims to be replication traffic.
	for _, tc := range []struct {
		name   string
		header http.Header
	}{
		{"no-source-flag", nil},
		{"source-flag", http.Header{source: {"true"}}},
		{"lowercase-source-flag", http.Header{strings.ToLower(source): {"true"}}},
		{"duplicate-source-flag", http.Header{source: {"true", "true"}}},
		{"false-source-flag", http.Header{source: {"false"}}},
		{"source-flag-and-replica-status", http.Header{source: {"true"}, status: {"REPLICA"}}},
	} {
		t.Run(instance+"/ssec-ordinary/"+tc.name, func(t *testing.T) {
			object := "ssec-ordinary-" + tc.name
			uploadID := mpReplicaInit(t, router, bucket, object, "", ssec, regular)
			part := mpReplicaPart(t, router, bucket, object, uploadID, data, withSSEC(tc.header), regular)
			if part.Code != http.StatusOK {
				t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
			}
			assertEncryptedRoundTrip(t, object, uploadID, part, ssec, regular)
		})
	}

	// A client-chosen replication status at initiation does not make the
	// upload a replica, so parts still need the SSE-C key.
	for _, tc := range []struct {
		name  string
		query string
		init  http.Header
	}{
		{"pending", "", http.Header{status: {"PENDING"}}},
		{"lowercase-value", "", http.Header{status: {"replica"}}},
		{"comma-values", "", http.Header{status: {"PENDING,REPLICA"}}},
		{"empty", "", http.Header{status: {""}}},
		{"duplicate-query", "X-Amz-Replication-Status=PENDING&X-Amz-Replication-Status=REPLICA", nil},
	} {
		t.Run(instance+"/ssec-forged-status/"+tc.name, func(t *testing.T) {
			object := "ssec-forged-" + tc.name
			uploadID := mpReplicaInit(t, router, bucket, object, tc.query, withSSEC(tc.init), regular)
			for _, partHeader := range []http.Header{
				{source: {"true"}},
				{strings.ToLower(source): {"true"}},
				nil,
			} {
				rec := mpReplicaPart(t, router, bucket, object, uploadID, data, partHeader, regular)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("part %v HTTP %d, want 400: %s", partHeader, rec.Code, rec.Body.String())
				}
				if code := mpReplicaErrorCode(t, rec); code != "InvalidRequest" {
					t.Errorf("part %v error code %q, want InvalidRequest", partHeader, code)
				}
			}
			if parts := mpReplicaParts(t, obj, bucket, object, uploadID); len(parts) != 0 {
				t.Errorf("rejected parts stored %d part(s)", len(parts))
			}
		})
	}

	// Authorized replication of an SSE-C object: initiation carries the sealed
	// key and parts carry ciphertext that must be stored as received.
	replicaInit := sseReplTestMerge(sseReplTestHeaders(), sseReplSourceFlag, sseReplReplica)
	replicaInitHeader := http.Header{}
	for k, v := range replicaInit {
		replicaInitHeader.Set(k, v)
	}
	for _, tc := range []struct {
		name string
		cred auth.Credentials
		part http.Header
	}{
		{"replicator", replicator, http.Header{source: {"true"}}},
		{"replicator-lowercase-source-flag", replicator, http.Header{strings.ToLower(source): {"true"}}},
		{"root", root, http.Header{source: {"true"}}},
	} {
		t.Run(instance+"/ssec-replica/"+tc.name, func(t *testing.T) {
			object := "ssec-replica-" + tc.name
			uploadID := mpReplicaInit(t, router, bucket, object, "", replicaInitHeader, tc.cred)
			info, err := obj.GetMultipartInfo(t.Context(), bucket, object, uploadID, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !crypto.SSEC.IsEncrypted(info.UserDefined) || info.UserDefined[ReservedMetadataPrefixLower+ReplicaStatus] != replication.Replica.String() {
				t.Fatalf("replication initiation did not create an SSE-C replica upload: %v", info.UserDefined)
			}
			rec := mpReplicaPart(t, router, bucket, object, uploadID, data, tc.part, tc.cred)
			if rec.Code != http.StatusOK {
				t.Fatalf("replica part HTTP %d: %s", rec.Code, rec.Body.String())
			}
			parts := mpReplicaParts(t, obj, bucket, object, uploadID)
			if len(parts) != 1 || parts[0].Size != int64(len(data)) {
				t.Errorf("replica part not stored as received: %+v", parts)
			}
		})
	}

	// Replica uploads accept key-less parts only from authorized replication
	// requests; other callers or plain requests must be rejected.
	for _, tc := range []struct {
		name string
		cred auth.Credentials
		part http.Header
	}{
		{"regular-source-flag", regular, http.Header{source: {"true"}}},
		{"regular-lowercase-source-flag", regular, http.Header{strings.ToLower(source): {"true"}}},
		{"regular-source-flag-and-status", regular, http.Header{source: {"true"}, status: {"REPLICA"}}},
		{"regular-no-source-flag", regular, nil},
		{"replicator-no-source-flag", replicator, nil},
	} {
		t.Run(instance+"/ssec-replica-denied/"+tc.name, func(t *testing.T) {
			object := "ssec-replica-denied-" + tc.name
			uploadID := mpReplicaInit(t, router, bucket, object, "", replicaInitHeader, replicator)
			rec := mpReplicaPart(t, router, bucket, object, uploadID, data, tc.part, tc.cred)
			if rec.Code == http.StatusOK {
				t.Errorf("unauthorized key-less part accepted")
			}
			if parts := mpReplicaParts(t, obj, bucket, object, uploadID); len(parts) != 0 {
				t.Errorf("rejected part stored %d part(s)", len(parts))
			}
		})
	}

	// SSE-S3 and SSE-KMS replica uploads are still encrypted on the target.
	for _, tc := range []struct {
		name string
		sse  http.Header
	}{
		{"sse-s3", http.Header{xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionAES}}},
		{"sse-kms", http.Header{xhttp.AmzServerSideEncryption: {xhttp.AmzEncryptionKMS}, xhttp.AmzServerSideEncryptionKmsID: {"my-minio-key"}}},
	} {
		t.Run(instance+"/replica/"+tc.name, func(t *testing.T) {
			object := "replica-" + tc.name
			init := tc.sse.Clone()
			init.Set(status, replication.Replica.String())
			init.Set(source, "true")
			uploadID := mpReplicaInit(t, router, bucket, object, "", init, replicator)
			part := mpReplicaPart(t, router, bucket, object, uploadID, data, http.Header{source: {"true"}}, replicator)
			if part.Code != http.StatusOK {
				t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
			}
			assertEncryptedRoundTrip(t, object, uploadID, part, nil, replicator)
		})
	}
}
