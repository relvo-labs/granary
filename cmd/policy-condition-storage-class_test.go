// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// PutObject and NewMultipartUpload store the storage class that
// extractMetadataFromReq selects, which also reads query parameters whose names
// canonicalize to X-Amz-Storage-Class. s3:x-amz-storage-class must evaluate
// exactly that value, and the selection must be deterministic (issue #90).
func TestStorageClassConditionMatchesStoredMetadata(t *testing.T) {
	const rrs = storageclass.RRS
	for _, tc := range []struct {
		name   string
		query  string
		header [][2]string
	}{
		{name: "none"},
		{name: "header", header: [][2]string{{xhttp.AmzStorageClass, rrs}}},
		{name: "header-empty", header: [][2]string{{xhttp.AmzStorageClass, ""}}},
		{name: "header-duplicate", header: [][2]string{{xhttp.AmzStorageClass, "STANDARD"}, {xhttp.AmzStorageClass, rrs}}},
		{name: "query-lower", query: "x-amz-storage-class=" + rrs},
		{name: "query-canonical", query: "X-Amz-Storage-Class=" + rrs},
		{name: "query-upper", query: "X-AMZ-STORAGE-CLASS=" + rrs},
		{name: "query-encoded-name", query: "x-amz-storage%2Dclass=" + rrs},
		{name: "query-duplicate", query: "x-amz-storage-class=STANDARD&x-amz-storage-class=" + rrs},
		{name: "query-case-variants", query: "X-Amz-Storage-Class=STANDARD&x-amz-storage-class=" + rrs},
		{name: "query-case-variants-reversed", query: "x-amz-storage-class=STANDARD&X-Amz-Storage-Class=" + rrs},
		{name: "header-over-query", query: "X-Amz-Storage-Class=" + rrs, header: [][2]string{{xhttp.AmzStorageClass, "STANDARD"}}},
		{name: "empty-header-over-query", query: "x-amz-storage-class=" + rrs, header: [][2]string{{xhttp.AmzStorageClass, ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := conditionTestRequest(tc.query, tc.header)
			for _, cred := range []auth.Credentials{auth.AnonymousCredentials, {AccessKey: "fixture-user"}} {
				got := conditionLookup(getConditionValues(req, "", cred), condition.S3XAmzStorageClass)
				// Map iteration order varies between runs; every run must store the
				// same value, and the condition must see that value.
				stored := map[string]bool{}
				var want []string
				for range 64 {
					metadata, err := extractMetadataFromReq(t.Context(), req)
					if err != nil {
						t.Fatal(err)
					}
					value, ok := metadata[xhttp.AmzStorageClass]
					stored[fmt.Sprintf("%t %q", ok, value)] = true
					want = nil
					if ok {
						want = []string{value}
					}
				}
				if len(stored) != 1 {
					t.Fatalf("extractMetadataFromReq stored storage class nondeterministically: %v", stored)
				}
				if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
					t.Errorf("s3:x-amz-storage-class = %q, stored %q", got, want)
				}
			}
		})
	}
}

// CopyObject's condition must match the storage class getCpObjMetadataFromHeader
// writes from the request (none: the source's class is kept).
func TestCopyObjectStorageClassConditionMatchesMetadata(t *testing.T) {
	const rrs = storageclass.RRS
	replace := [2]string{xhttp.AmzMetadataDirective, "REPLACE"}
	for _, tc := range []struct {
		name   string
		query  string
		header [][2]string
	}{
		{name: "none"},
		{name: "header", header: [][2]string{{xhttp.AmzStorageClass, rrs}}},
		{name: "header-duplicate", header: [][2]string{{xhttp.AmzStorageClass, rrs}, {xhttp.AmzStorageClass, "STANDARD"}}},
		{name: "query-lower", query: "x-amz-storage-class=" + rrs},
		{name: "query-canonical", query: "X-Amz-Storage-Class=" + rrs},
		{name: "query-canonical-replace", query: "X-Amz-Storage-Class=" + rrs, header: [][2]string{replace}},
		{name: "query-case-variants-replace", query: "X-Amz-Storage-Class=STANDARD&x-amz-storage-class=&X-AMZ-STORAGE-CLASS=" + rrs, header: [][2]string{replace}},
		{name: "empty-header-replace", header: [][2]string{{xhttp.AmzStorageClass, ""}, replace}},
		{name: "empty-header-query-lower", query: "x-amz-storage-class=" + rrs, header: [][2]string{{xhttp.AmzStorageClass, ""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := conditionTestRequest(tc.query, tc.header)
			setStorageClassCondition(req, copyObjectStorageClassCondition)
			got := conditionLookup(getConditionValues(req, "", auth.AnonymousCredentials), condition.S3XAmzStorageClass)
			metadata, err := getCpObjMetadataFromHeader(t.Context(), req, map[string]string{})
			if err != nil {
				t.Fatal(err)
			}
			var want []string
			if value, ok := metadata[xhttp.AmzStorageClass]; ok {
				want = []string{value}
			}
			if fmt.Sprintf("%q", got) != fmt.Sprintf("%q", want) {
				t.Errorf("s3:x-amz-storage-class = %q, CopyObject writes %q", got, want)
			}
		})
	}
}

// storageClassPolicies are installed both as IAM policy (signed user) and as
// bucket policy (anonymous). Each one decides on the storage class only.
var storageClassPolicies = []struct {
	name, statements string
	allowed          func(effective string) bool
}{
	{
		name:       "deny-rrs",
		statements: `{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],"Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`,
		allowed:    func(effective string) bool { return effective != storageclass.RRS },
	},
	{
		name:       "allow-rrs",
		statements: `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`,
		allowed:    func(effective string) bool { return effective == storageclass.RRS },
	},
	{
		name:       "allow-unset",
		statements: `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"Null":{"s3:x-amz-storage-class":"true"}}}`,
		allowed:    func(effective string) bool { return effective == "" },
	},
}

// storedStorageClass is the storage class reported for an object written with
// the effective request value ("" when the request did not set one).
func storedStorageClass(effective string) string {
	if effective == "" {
		return storageclass.STANDARD
	}
	return effective
}

// The storage class condition must evaluate the value each write entry point
// applies: query aliases that PutObject/NewMultipartUpload store, CopyObject's
// own resolution, and PutObjectExtract's header and per-entry PAX metadata.
func TestAPIPolicyConditionStorageClassSources(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		repairTagFixture(t, obj, bucket, "copy-source", "", false)
		const rrs = storageclass.RRS

		type variant struct {
			name, api, query string
			header           http.Header
			pax              string // PutObjectExtract entry storage class (PAX record)
			effective        string // storage class the handler applies ("" = not set)
			multiple         bool   // several values: 400 whatever the policy says (#147)
		}
		variants := []variant{
			// PutObject: legitimate inputs, then query aliases extractMetadataFromReq stores.
			{name: "header-rrs", api: "put", header: http.Header{"X-Amz-Storage-Class": {rrs}}, effective: rrs},
			{name: "header-standard", api: "put", header: http.Header{"X-Amz-Storage-Class": {"STANDARD"}}, effective: "STANDARD"},
			{name: "unset", api: "put"},
			{name: "query-canonical", api: "put", query: "X-Amz-Storage-Class=" + rrs, effective: rrs},
			{name: "query-lower", api: "put", query: "x-amz-storage-class=" + rrs, effective: rrs},
			{name: "header-over-query", api: "put", query: "X-Amz-Storage-Class=" + rrs, header: http.Header{"X-Amz-Storage-Class": {"STANDARD"}}, multiple: true},
			// NewMultipartUpload uses the same metadata extraction.
			{name: "header-rrs", api: "multipart", header: http.Header{"X-Amz-Storage-Class": {rrs}}, effective: rrs},
			{name: "unset", api: "multipart"},
			{name: "query-canonical", api: "multipart", query: "X-Amz-Storage-Class=" + rrs, effective: rrs},
			// CopyObject: header, then the lower-case query parameter; with
			// REPLACE also the metadata extraction; otherwise the source's class.
			{name: "header-rrs", api: "copy", header: http.Header{"X-Amz-Storage-Class": {rrs}}, effective: rrs},
			{name: "unset", api: "copy"},
			{name: "query-lower", api: "copy", query: "x-amz-storage-class=" + rrs, effective: rrs},
			{name: "query-canonical-copy-directive", api: "copy", query: "X-Amz-Storage-Class=" + rrs},
			{name: "query-canonical-replace-directive", api: "copy", query: "X-Amz-Storage-Class=" + rrs, header: http.Header{xhttp.AmzMetadataDirective: {"REPLACE"}}, effective: rrs},
			{name: "header-duplicate", api: "copy", header: http.Header{"X-Amz-Storage-Class": {rrs, "STANDARD"}}, multiple: true},
			// PutObjectExtract: header value; PAX metadata per entry; no query.
			{name: "header-rrs", api: "extract", header: http.Header{"X-Amz-Storage-Class": {rrs}}, effective: rrs},
			{name: "unset", api: "extract"},
			{name: "query-lower-ignored", api: "extract", query: "x-amz-storage-class=" + rrs},
			{name: "header-duplicate", api: "extract", header: http.Header{"X-Amz-Storage-Class": {"STANDARD", rrs}}, multiple: true},
			{name: "pax-rrs", api: "extract", pax: rrs, effective: rrs},
		}

		for _, pol := range storageClassPolicies {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(pol.statements, bucket))
			for _, v := range variants {
				for _, identity := range []struct {
					name string
					cred auth.Credentials
				}{{"user", user}, {"anonymous", auth.AnonymousCredentials}} {
					name := strings.Join([]string{pol.name, v.api, v.name, identity.name}, "-")
					t.Run(instance+"/"+name, func(t *testing.T) {
						header := http.Header{}
						for k, values := range v.header {
							header[k] = values
						}
						method, target, body, object := http.MethodPut, getPutObjectURL("", bucket, name), "data", name
						switch v.api {
						case "multipart":
							method, target, body = http.MethodPost, getNewMultipartURL("", bucket, name), ""
						case "copy":
							header[xhttp.AmzCopySource] = []string{bucket + "/copy-source"}
							body = ""
						case "extract":
							header[xhttp.AmzSnowballExtract] = []string{"true"}
							header[xhttp.MinIOSnowballPrefix] = []string{name}
							body = storageClassTestTar(t, v.pax)
							object = name + "/entry"
						}
						if v.query != "" {
							separator := "?"
							if strings.Contains(target, "?") {
								separator = "&"
							}
							target += separator + v.query
						}
						rec := existingTagsTestRequest(t, router, method, target, body, header, identity.cred)
						if v.multiple {
							assertStorageClassResponse(t, rec, http.StatusBadRequest)
							if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
								t.Errorf("rejected request wrote %s: %v", object, err)
							}
							return
						}
						allowed := pol.allowed(v.effective)
						if v.api == "extract" {
							// The archive request itself is authorized first with the
							// storage class requested in its header (PAX metadata
							// applies to entries only).
							allowed = allowed && pol.allowed(v.header.Get(xhttp.AmzStorageClass))
						}
						if got := rec.Code == http.StatusOK; got != allowed || (!allowed && rec.Code != http.StatusForbidden) {
							t.Fatalf("HTTP %d %q, want allowed=%t (effective storage class %q)", rec.Code, rec.Body.String(), allowed, v.effective)
						}
						if !allowed || v.api == "multipart" {
							return
						}
						info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
						if err != nil {
							t.Fatal(err)
						}
						if info.StorageClass != storedStorageClass(v.effective) {
							t.Errorf("stored storage class %q, want %q", info.StorageClass, storedStorageClass(v.effective))
						}
					})
				}
			}
		}
	}})
}

// storageClassTestTar returns a one-entry tar archive; a non-empty class is
// recorded as PAX metadata, which PutObjectExtract applies to the entry.
func storageClassTestTar(t *testing.T, class string) string {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	hdr := &tar.Header{Name: "entry", Mode: 0o600, Size: 4, Format: tar.FormatPAX}
	if class != "" {
		hdr.PAXRecords = map[string]string{"minio.metadata." + xhttp.AmzStorageClass: class}
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.String()
}

// storageClassPostRequest builds a SigV4 browser POST upload of prefix/upload.txt
// whose signed policy admits the given form fields.
func storageClassPostRequest(t *testing.T, bucket, prefix string, cred auth.Credentials, fields []fanOutAuthField) *http.Request {
	t.Helper()
	now := UTCNow()
	var document map[string]any
	if err := json.Unmarshal(buildGenericPolicy(now, cred.AccessKey, "us-east-1", bucket, prefix, false), &document); err != nil {
		t.Fatal(err)
	}
	for _, field := range fields {
		if strings.EqualFold(field.name, xhttp.AmzStorageClass) {
			document["conditions"] = append(document["conditions"].([]any), []string{"starts-with", "$x-amz-storage-class", ""})
		}
		if field.name == "x-minio-fanout-list" {
			document["conditions"] = append(document["conditions"].([]any), []string{"starts-with", "$x-minio-fanout-list", ""})
		}
	}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	form := []fanOutAuthField{
		{"key", prefix + "/upload.txt"},
		{"policy", encoded},
		{"x-amz-credential", getCredentialString(cred.AccessKey, "us-east-1", now)},
		{"x-amz-signature", postPresignSignatureV4(encoded, now, cred.SecretKey, "us-east-1")},
		{"x-amz-date", now.Format(iso8601DateFormat)},
		{"x-amz-algorithm", "AWS4-HMAC-SHA256"},
		{"x-amz-meta-uuid", "1234"},
		{"Content-Encoding", "gzip"},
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
	if _, err = io.WriteString(file, "post payload"); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+bucket, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

// A browser POST upload writes the storage class from its multipart form (or,
// for fan-out, from each entry's metadata as fanOutEntryMetadata normalizes it),
// never from the HTTP header or URL query. IAM conditions must evaluate the
// value that is written. POST uploads are always signed, so only IAM users
// apply (no anonymous bucket policy path).
func TestPostPolicyStorageClassCondition(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		const rrs = storageclass.RRS
		policies := append(slices.Clone(storageClassPolicies), struct {
			name, statements string
			allowed          func(effective string) bool
		}{
			name:       "allow-standard",
			statements: `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"STANDARD"}}}`,
			allowed:    func(effective string) bool { return effective == storageclass.STANDARD },
		})
		for _, pol := range policies {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(pol.statements, bucket)+
				fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":"arn:aws:s3:::%s/*"}`, bucket))
			for index, tc := range []struct {
				name       string
				form       string // x-amz-storage-class form field
				header     string // X-Amz-Storage-Class HTTP header
				query      string
				fanOut     bool
				fanOutMeta map[string]string // fan-out entry metadata
				effective  string
				multiple   bool // several values: 400 whatever the policy says (#147)
			}{
				{name: "form-rrs", form: rrs, effective: rrs},
				{name: "form-standard", form: "STANDARD", effective: "STANDARD"},
				{name: "unset"},
				{name: "header-only", header: rrs},
				{name: "query-only", query: "x-amz-storage-class=" + rrs},
				{name: "header-standard-form-rrs", header: "STANDARD", form: rrs, multiple: true},
				{name: "header-rrs-form-standard", header: rrs, form: "STANDARD", multiple: true},
				{name: "fanout-entry-rrs", fanOut: true, fanOutMeta: map[string]string{xhttp.AmzStorageClass: rrs}, effective: rrs},
				{name: "fanout-entry-standard", fanOut: true, fanOutMeta: map[string]string{xhttp.AmzStorageClass: "STANDARD"}, effective: "STANDARD"},
				// fanOutEntryMetadata stores any case of the key under the
				// metadata key x-amz-storage-class, so these are written too.
				{name: "fanout-entry-canonical-key-rrs", fanOut: true, fanOutMeta: map[string]string{"X-Amz-Storage-Class": rrs}, effective: rrs},
				{name: "fanout-entry-upper-key-rrs", fanOut: true, fanOutMeta: map[string]string{"X-AMZ-STORAGE-CLASS": rrs}, effective: rrs},
				{name: "fanout-entry-case-variants", fanOut: true, fanOutMeta: map[string]string{"X-AMZ-STORAGE-CLASS": "STANDARD", "X-Amz-Storage-Class": rrs}, multiple: true},
				{name: "fanout-entry-case-variants-reversed", fanOut: true, fanOutMeta: map[string]string{"X-AMZ-STORAGE-CLASS": rrs, "X-Amz-Storage-Class": "STANDARD"}, multiple: true},
				{name: "fanout-entry-case-variants-lower", fanOut: true, fanOutMeta: map[string]string{"X-Amz-Storage-Class": "STANDARD", "x-amz-storage-class": rrs}, multiple: true},
				{name: "fanout-entry-unset-header-rrs", fanOut: true, header: rrs},
				{name: "fanout-form-ignored", fanOut: true, form: rrs},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", instance, pol.name, tc.name), func(t *testing.T) {
					prefix := fmt.Sprintf("%s-%d", pol.name, index)
					var fields []fanOutAuthField
					if tc.form != "" {
						fields = append(fields, fanOutAuthField{"x-amz-storage-class", tc.form})
					}
					object := prefix + "/upload.txt"
					if tc.fanOut {
						entry := map[string]any{"key": prefix + "/fanout"}
						if tc.fanOutMeta != nil {
							entry["metadata"] = tc.fanOutMeta
						}
						line, err := json.Marshal(entry)
						if err != nil {
							t.Fatal(err)
						}
						fields = append(fields, fanOutAuthField{"x-minio-fanout-list", string(line)})
						object = prefix + "/fanout"
					}
					req := storageClassPostRequest(t, bucket, prefix, user, fields)
					if tc.header != "" {
						req.Header.Set(xhttp.AmzStorageClass, tc.header)
					}
					req.URL.RawQuery = tc.query
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					if tc.multiple {
						assertStorageClassResponse(t, rec, http.StatusBadRequest)
						if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
							t.Errorf("rejected request wrote %s: %v", object, err)
						}
						return
					}
					allowed := pol.allowed(tc.effective)
					if got := rec.Code == http.StatusNoContent || rec.Code == http.StatusOK; got != allowed || (!allowed && rec.Code != http.StatusForbidden) {
						t.Fatalf("HTTP %d %q, want allowed=%t (effective storage class %q)", rec.Code, rec.Body.String(), allowed, tc.effective)
					}
					if !allowed {
						return
					}
					info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if info.StorageClass != storedStorageClass(tc.effective) {
						t.Errorf("stored storage class %q, want %q", info.StorageClass, storedStorageClass(tc.effective))
					}
				})
			}
		}
	}})
}

// The retain-until date a retention condition evaluates must keep the
// sub-second precision of the date that is stored (milliseconds).
func TestAPIPolicyConditionRetainUntilSubSecond(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		const boundary = "2040-01-01T00:00:00Z"
		for _, pol := range []struct {
			name, statement string
			allowed         func(after bool) bool
		}{
			{"allow-after", `{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"DateGreaterThan":{"s3:object-lock-retain-until-date":"` + boundary + `"}}}`, func(after bool) bool { return after }},
			{"deny-not-after", `{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Deny","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"DateLessThanEquals":{"s3:object-lock-retain-until-date":"` + boundary + `"}}}`, func(after bool) bool { return after }},
		} {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*"},`+pol.statement, bucket))
			for _, tc := range []struct {
				name, date string
				after      bool
			}{
				{"boundary", boundary, false},
				{"boundary-millis", "2040-01-01T00:00:00.000Z", false},
				{"half-second-after", "2040-01-01T00:00:00.500Z", true},
				{"one-milli-after", "2040-01-01T00:00:00.001Z", true},
				{"one-second-after", "2040-01-01T00:00:01Z", true},
				{"half-second-before", "2039-12-31T23:59:59.500Z", false},
			} {
				want := http.StatusForbidden
				if pol.allowed(tc.after) {
					want = http.StatusOK
				}
				t.Run(instance+"/"+pol.name+"/put-headers/"+tc.name, func(t *testing.T) {
					header := http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {tc.date}}
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, "sub-second-put-"+pol.name+"-"+tc.name), "data", header, user)
					if rec.Code != want {
						t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), want)
					}
				})
				t.Run(instance+"/"+pol.name+"/retention-api/"+tc.name, func(t *testing.T) {
					object := "sub-second-retention-" + pol.name + "-" + tc.name
					if rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object), "data", nil, user); rec.Code != http.StatusOK {
						t.Fatalf("fixture HTTP %d %q", rec.Code, rec.Body.String())
					}
					body := "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>" + tc.date + "</RetainUntilDate></Retention>"
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?retention", body, nil, user)
					if rec.Code != want {
						t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), want)
					}
				})
			}
		}
	}})
}
