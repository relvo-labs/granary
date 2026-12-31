// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/hash"
	xhttp "github.com/relvo-labs/granary/internal/http"
	xioutil "github.com/relvo-labs/granary/internal/ioutil"
)

func storageClassRequest(t *testing.T, router http.Handler, method, target string, body []byte, headers http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for key, values := range headers {
		req.Header[http.CanonicalHeaderKey(key)] = values
	}
	if cred.AccessKey != "" {
		if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func storageClassArchive(t *testing.T, metadata map[string]string, sizes ...int) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	size := 4
	if len(sizes) > 0 {
		size = sizes[0]
	}
	pax := make(map[string]string)
	for key, value := range metadata {
		pax["minio.metadata."+key] = value
	}
	if err := tw.WriteHeader(&tar.Header{Name: "entry", Mode: 0o600, Size: int64(size), PAXRecords: pax}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(bytes.Repeat([]byte("d"), size)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func assertStorageClassResponse(t *testing.T, rec *httptest.ResponseRecorder, want int) {
	t.Helper()
	if rec.Code != want {
		t.Errorf("HTTP %d, want %d: %s", rec.Code, want, rec.Body.String())
	}
	if want == http.StatusBadRequest || want == http.StatusForbidden {
		code := "InvalidStorageClass"
		if want == http.StatusForbidden {
			code = "AccessDenied"
		}
		var response APIErrorResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != code {
			t.Errorf("want %s, got %s", code, rec.Body.String())
		}
	}
}

func TestStorageClassWriteValidation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		if _, err := obj.PutObject(t.Context(), bucket, "source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		cases := []struct {
			name, query string
			values      []string
			valid       bool
		}{
			{name: "repeated-header", values: []string{"STANDARD", "REDUCED_REDUNDANCY"}},
			{name: "repeated-identical", values: []string{"STANDARD", "STANDARD"}},
			{name: "repeated-empty", values: []string{"", ""}},
			{name: "comma-header", values: []string{"STANDARD,REDUCED_REDUNDANCY"}},
			{name: "invalid-header", values: []string{"GLACIER"}},
			{name: "space-header", values: []string{" REDUCED_REDUNDANCY"}},
			{name: "lower-value", values: []string{"standard"}},
			{name: "invalid-query", query: "X-Amz-Storage-Class=GLACIER"},
			{name: "encoded-space-query", query: "X-Amz-Storage-Class=%20REDUCED_REDUNDANCY"},
			{name: "trailing-space-query", query: "X-Amz-Storage-Class=REDUCED_REDUNDANCY%20"},
			{name: "duplicate-query", query: "X-Amz-Storage-Class=STANDARD&X-Amz-Storage-Class=STANDARD"},
			{name: "alias-query", query: "X-Amz-Storage-Class=STANDARD&x-amz-storage-class=REDUCED_REDUNDANCY"},
			{name: "encoded-alias-query", query: "X-Amz-Storage-Class=STANDARD&%58-Amz-Storage-Class=STANDARD"},
			{name: "comma-query", query: "X-Amz-Storage-Class=STANDARD%2CREDUCED_REDUNDANCY"},
			{name: "header-and-query", values: []string{"STANDARD"}, query: "X-Amz-Storage-Class=STANDARD"},
			{name: "standard", values: []string{"STANDARD"}, valid: true},
			{name: "rrs", values: []string{"REDUCED_REDUNDANCY"}, valid: true},
			{name: "empty", values: []string{""}, valid: true},
			{name: "default", valid: true},
			{name: "query-rrs", query: "X-Amz-Storage-Class=REDUCED_REDUNDANCY", valid: true},
			{name: "query-lower-key", query: "x-amz-storage-class=REDUCED_REDUNDANCY", valid: true},
		}
		for _, path := range []string{"put", "multipart", "copy", "copy-replace", "extract"} {
			for i, tc := range cases {
				t.Run(instance+"/"+path+"/"+tc.name, func(t *testing.T) {
					key := fmt.Sprintf("sc-%s-%d", path, i)
					target, method, body := "/"+bucket+"/"+key, http.MethodPut, []byte("data")
					headers := make(http.Header)
					if tc.values != nil {
						headers[xhttp.AmzStorageClass] = tc.values
					}
					query := tc.query
					want := http.StatusOK
					switch path {
					case "multipart":
						method = http.MethodPost
						query += "&uploads="
					case "copy", "copy-replace":
						headers.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
						if path == "copy-replace" {
							headers.Set(xhttp.AmzMetadataDirective, "REPLACE")
						}
					case "extract":
						headers.Set(xhttp.AmzSnowballExtract, "true")
						headers.Set(xhttp.MinIOSnowballPrefix, key)
						body = storageClassArchive(t, nil)
					}
					if query != "" {
						target += "?" + query
					}
					if !tc.valid {
						want = http.StatusBadRequest
					}
					rec := storageClassRequest(t, router, method, target, body, headers, cred)
					assertStorageClassResponse(t, rec, want)
					if path == "extract" {
						key += "/entry"
					}
					if path == "multipart" {
						uploads, err := obj.ListMultipartUploads(t.Context(), bucket, key, "", "", "", 100)
						if err != nil {
							t.Fatal(err)
						}
						if !tc.valid && len(uploads.Uploads) != 0 {
							t.Error("rejected request created multipart upload")
						}
						if tc.valid && len(uploads.Uploads) != 1 {
							t.Error("valid multipart upload missing")
						}
					}
					info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if !tc.valid || path == "multipart" {
						if !isErrObjectNotFound(err) {
							t.Errorf("unexpected object, err=%v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					// Extract historically ignores query metadata; preserve its default class.
					queryApplies := path != "extract" && (path != "copy" || tc.name == "query-lower-key")
					rrs := (len(tc.values) == 1 && tc.values[0] == "REDUCED_REDUNDANCY") || (queryApplies && strings.Contains(tc.query, "REDUCED_REDUNDANCY"))
					if rrs && info.StorageClass != "REDUCED_REDUNDANCY" {
						t.Errorf("stored class %q, want RRS", info.StorageClass)
					}
				})
			}
		}
	}})
}

func TestStorageClassExtractPAXValidation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for _, size := range []int{4, xioutil.MediumBlock + 1} {
			for i, tc := range []struct {
				name     string
				metadata map[string]string
				valid    bool
				ignore   bool
			}{
				{"aliases", map[string]string{"X-Amz-Storage-Class": "STANDARD", "x-amz-storage-class": "REDUCED_REDUNDANCY"}, false, false},
				{"comma", map[string]string{"X-Amz-Storage-Class": "STANDARD,STANDARD"}, false, false},
				{"invalid", map[string]string{"X-Amz-Storage-Class": "GLACIER"}, false, false},
				{"whitespace", map[string]string{"X-Amz-Storage-Class": " REDUCED_REDUNDANCY"}, false, false},
				{"standard", map[string]string{"X-Amz-Storage-Class": "STANDARD"}, false, false},
				{"rrs", map[string]string{"x-amz-storage-class": "REDUCED_REDUNDANCY"}, false, false},
				{"empty", map[string]string{"X-Amz-Storage-Class": ""}, false, false},
				{"whitespace-ignore-errors", map[string]string{"X-Amz-Storage-Class": " REDUCED_REDUNDANCY"}, false, true},
				{"rrs-ignore-errors", map[string]string{"X-Amz-Storage-Class": "REDUCED_REDUNDANCY"}, false, true},
			} {
				t.Run(fmt.Sprintf("%s/%d/%s", instance, size, tc.name), func(t *testing.T) {
					prefix := fmt.Sprintf("pax-sc-%d-%d", size, i)
					headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}, xhttp.AmzStorageClass: {"STANDARD"}}
					if tc.ignore {
						headers.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
					}
					want := http.StatusBadRequest
					if tc.valid {
						want = http.StatusOK
					}
					rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+prefix, storageClassArchive(t, tc.metadata, size), headers, cred)
					assertStorageClassResponse(t, rec, want)
					info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/entry", ObjectOptions{})
					if !tc.valid {
						if !isErrObjectNotFound(err) {
							t.Errorf("invalid PAX wrote object: %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if strings.HasPrefix(tc.name, "rrs") && info.StorageClass != "REDUCED_REDUNDANCY" {
						t.Errorf("lost PAX class %q", info.StorageClass)
					}
				})
			}
		}
	}})
}

func TestStorageClassPostValidation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for _, fanout := range []bool{false, true} {
			for i, tc := range []struct {
				name, raw string
				values    []string
				valid     bool
			}{
				{name: "aliases", values: []string{"STANDARD", "REDUCED_REDUNDANCY"}, raw: `"X-Amz-Storage-Class":"STANDARD","x-amz-storage-class":"REDUCED_REDUNDANCY"`},
				{name: "duplicate", values: []string{"STANDARD", "STANDARD"}, raw: `"X-Amz-Storage-Class":"STANDARD","X-Amz-Storage-Class":"STANDARD"`},
				{name: "comma", values: []string{"STANDARD,STANDARD"}, raw: `"X-Amz-Storage-Class":"STANDARD,STANDARD"`},
				{name: "invalid", values: []string{"GLACIER"}, raw: `"X-Amz-Storage-Class":"GLACIER"`},
				{name: "whitespace", values: []string{" REDUCED_REDUNDANCY"}, raw: `"X-Amz-Storage-Class":" REDUCED_REDUNDANCY"`},
				{name: "standard", values: []string{"STANDARD"}, raw: `"X-Amz-Storage-Class":"STANDARD"`, valid: true},
				{name: "rrs", values: []string{"REDUCED_REDUNDANCY"}, raw: `"x-amz-storage-class":"REDUCED_REDUNDANCY"`, valid: true},
				{name: "empty", values: []string{""}, raw: `"X-Amz-Storage-Class":""`, valid: true},
			} {
				t.Run(fmt.Sprintf("%s/fanout=%v/%s", instance, fanout, tc.name), func(t *testing.T) {
					prefix := fmt.Sprintf("post-sc-%v-%d", fanout, i)
					keys := []string{prefix + "/upload.txt"}
					var req *http.Request
					if fanout {
						keys = []string{prefix + "/first", prefix + "/last"}
						list := fmt.Sprintf(`{"key":%q}`+"\n"+`{"key":%q,"metadata":{%s}}`, keys[0], keys[1], tc.raw)
						req = fanOutAuthRequest(t, bucket, prefix, "v4", cred, []fanOutAuthField{{"x-minio-fanout-list", list}})
					} else {
						fields := make([][2]string, 0, len(tc.values))
						for j, value := range tc.values {
							name := `name="X-Amz-Storage-Class"`
							if j == 1 && tc.name == "aliases" {
								name = `name="x-amz-storage-class"`
							}
							fields = append(fields, [2]string{name, value})
						}
						req = postReplicaRequest(t, bucket, keys[0], cred, []string{`["starts-with", "$x-amz-storage-class", ""]`}, fields)
					}
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					want := http.StatusBadRequest
					if tc.valid {
						want = http.StatusNoContent
						if fanout {
							want = http.StatusOK
						}
					}
					assertStorageClassResponse(t, rec, want)
					for _, key := range keys {
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if !tc.valid {
							if !isErrObjectNotFound(err) {
								t.Errorf("invalid batch wrote %s: %v", key, err)
							}
							continue
						}
						if err != nil {
							t.Fatal(err)
						}
						if tc.name == "rrs" && key == keys[len(keys)-1] && info.StorageClass != "REDUCED_REDUNDANCY" {
							t.Errorf("lost POST class %q", info.StorageClass)
						}
					}
				})
			}
		}
	}})
}

func TestStorageClassPolicyWhitespaceBypass(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::%s/*"},{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, bucket, bucket))
		for _, principal := range []struct {
			name string
			cred auth.Credentials
		}{{"iam", user}, {"anonymous", auth.AnonymousCredentials}} {
			for i, query := range []string{"X-Amz-Storage-Class=%20REDUCED_REDUNDANCY", "x-amz-storage-class=REDUCED_REDUNDANCY%20", "X-Amz-Storage-Class=REDUCED_REDUNDANCY", "X-Amz-Storage-Class=STANDARD"} {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, principal.name, i), func(t *testing.T) {
					key := fmt.Sprintf("policy-sc-%s-%d", principal.name, i)
					rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+key+"?"+query, []byte("data"), nil, principal.cred)
					want := http.StatusBadRequest
					if i == 2 {
						want = http.StatusForbidden
					}
					if i == 3 {
						want = http.StatusOK
					}
					assertStorageClassResponse(t, rec, want)
					_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if i != 3 && !isErrObjectNotFound(err) {
						t.Errorf("policy bypass wrote object: %v", err)
					}
					if i == 3 && err != nil {
						t.Fatal(err)
					}
				})
			}
		}
	}})
}

func TestStorageClassEffectivePolicy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::%s/*"},{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, bucket, bucket))
		for _, path := range []string{"pax-iam", "pax-anonymous", "post", "fanout"} {
			for i, value := range []string{"REDUCED_REDUNDANCY", "STANDARD", " REDUCED_REDUNDANCY"} {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, path, i), func(t *testing.T) {
					prefix := fmt.Sprintf("effective-sc-%s-%d", path, i)
					keys := []string{prefix + "/upload.txt"}
					var rec *httptest.ResponseRecorder
					switch path {
					case "post":
						req := postReplicaRequest(t, bucket, keys[0], user, []string{`["starts-with", "$x-amz-storage-class", ""]`}, [][2]string{{`name="x-amz-storage-class"`, value}})
						rec = httptest.NewRecorder()
						router.ServeHTTP(rec, req)
					case "fanout":
						keys = []string{prefix + "/first", prefix + "/last"}
						list := fmt.Sprintf(`{"key":%q}`+"\n"+`{"key":%q,"metadata":{"x-amz-storage-class":%q}}`, keys[0], keys[1], value)
						req := fanOutAuthRequest(t, bucket, prefix, "v4", user, []fanOutAuthField{{"x-minio-fanout-list", list}})
						rec = httptest.NewRecorder()
						router.ServeHTTP(rec, req)
					default:
						keys = []string{prefix + "/entry"}
						cred := user
						if path == "pax-anonymous" {
							cred = auth.AnonymousCredentials
						}
						headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
						rec = storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+prefix, storageClassArchive(t, map[string]string{xhttp.AmzStorageClass: value}), headers, cred)
					}
					want := http.StatusForbidden
					if i == 1 {
						want = http.StatusOK
						if path == "post" {
							want = http.StatusNoContent
						}
					}
					if i == 2 {
						want = http.StatusBadRequest
					}
					assertStorageClassResponse(t, rec, want)
					for _, key := range keys {
						_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if i != 1 && !isErrObjectNotFound(err) {
							t.Errorf("policy bypass wrote %s: %v", key, err)
						}
						if i == 1 && err != nil {
							t.Fatal(err)
						}
					}
				})
			}
		}
	}})
}

func TestStorageClassReplicationCompatibility(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
		if _, err := obj.PutObject(t.Context(), bucket, "source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		for _, path := range []string{"put", "multipart", "copy", "extract"} {
			for i, value := range []string{"", "STANDARD", "REDUCED_REDUNDANCY"} {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, path, i), func(t *testing.T) {
					key := fmt.Sprintf("replica-sc-%s-%d", path, i)
					target, method, body := "/"+bucket+"/"+key, http.MethodPut, []byte("data")
					headers := http.Header{xhttp.AmzStorageClass: {value}, xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
					switch path {
					case "multipart":
						method = http.MethodPost
						target += "?uploads="
					case "copy":
						headers.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
					case "extract":
						headers.Set(xhttp.AmzSnowballExtract, "true")
						headers.Set(xhttp.MinIOSnowballPrefix, key)
						body = storageClassArchive(t, nil)
					}
					rec := storageClassRequest(t, router, method, target, body, headers, cred)
					assertStorageClassResponse(t, rec, http.StatusOK)
					if path == "multipart" {
						return
					}
					if path == "extract" {
						key += "/entry"
					}
					info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if string(info.ReplicationStatus) != "REPLICA" {
						t.Errorf("lost replica status %q", info.ReplicationStatus)
					}
					if value == "REDUCED_REDUNDANCY" && info.StorageClass != value {
						t.Errorf("lost replica class %q", info.StorageClass)
					}
				})
			}
		}
	}})
}

// Build raw PAX records in order: tar.Writer and a metadata map would hide
// identical keys before they could reach the reader under test.
func storageClassRawPAXArchive(values ...string) []byte {
	records := make([][2]string, 0, len(values))
	for _, value := range values {
		records = append(records, [2]string{"minio.metadata.X-Amz-Storage-Class", value})
	}
	return storageClassRawPAXHeaders(records)
}

func storageClassRawPAXHeaders(headers ...[][2]string) []byte {
	var archive bytes.Buffer
	appendMember := func(name string, kind byte, body []byte) {
		header := make([]byte, 512)
		copy(header[:100], name)
		copy(header[100:108], "0000600\x00")
		copy(header[108:116], "0000000\x00")
		copy(header[116:124], "0000000\x00")
		copy(header[124:136], fmt.Sprintf("%011o\x00", len(body)))
		copy(header[136:148], "00000000000\x00")
		copy(header[148:156], "        ")
		header[156] = kind
		copy(header[257:263], "ustar\x00")
		copy(header[263:265], "00")
		checksum := 0
		for _, b := range header {
			checksum += int(b)
		}
		copy(header[148:156], fmt.Sprintf("%06o\x00 ", checksum))
		archive.Write(header)
		archive.Write(body)
		archive.Write(make([]byte, (512-len(body)%512)%512))
	}
	for _, records := range headers {
		var pax bytes.Buffer
		for _, record := range records {
			payload := record[0] + "=" + record[1] + "\n"
			length := len(payload) + 2
			for {
				encoded := fmt.Sprintf("%d %s", length, payload)
				if len(encoded) == length {
					pax.WriteString(encoded)
					break
				}
				length = len(encoded)
			}
		}
		appendMember("pax", tar.TypeXHeader, pax.Bytes())
	}
	appendMember("entry", tar.TypeReg, []byte("data"))
	archive.Write(make([]byte, 1024))
	return archive.Bytes()
}

func TestStorageClassExtractPAXLastValueWins(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		for i, values := range [][2]string{{"STANDARD", "REDUCED_REDUNDANCY"}, {"REDUCED_REDUNDANCY", "STANDARD"}} {
			prefix := fmt.Sprintf("pax-last-%d", i)
			// These entry-only Denies require the last value and forbid the first.
			// A 200 therefore proves the policy condition sees the last value alone,
			// while the stored object below must have that same storage class.
			resource := fmt.Sprintf("arn:aws:s3:::%s/%s/*/entry", bucket, prefix)
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"},
{"Effect":"Deny","Action":"s3:PutObject","Resource":%q,"Condition":{"StringNotEquals":{"s3:x-amz-storage-class":%q}}},
{"Effect":"Deny","Action":"s3:PutObject","Resource":%q,"Condition":{"StringEquals":{"s3:x-amz-storage-class":%q}}}`, bucket, resource, values[1], resource, values[0]))
			for _, principal := range []struct {
				name string
				cred auth.Credentials
			}{{"iam", user}, {"anonymous", auth.AnonymousCredentials}} {
				t.Run(fmt.Sprintf("%s/%s/%s", instance, principal.name, values[1]), func(t *testing.T) {
					destination := prefix + "/" + principal.name
					headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {destination}}
					rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+destination, storageClassRawPAXArchive(values[0], values[1]), headers, principal.cred)
					assertStorageClassResponse(t, rec, http.StatusOK)
					info, err := obj.GetObjectInfo(t.Context(), bucket, destination+"/entry", ObjectOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if info.StorageClass != values[1] {
						t.Errorf("stored class=%q, want policy-required last value %q", info.StorageClass, values[1])
					}
				})
			}
		}
	}})
}

// The condition resolver must replace every request spelling of the storage
// class with the value the entry stores, without touching signed inputs.
func TestStorageClassAuthRequestConditions(t *testing.T) {
	for _, value := range []struct {
		class   string
		present bool
	}{{"", false}, {"", true}, {"STANDARD", true}, {"REDUCED_REDUNDANCY", true}} {
		t.Run(fmt.Sprintf("%s/present=%v", value.class, value.present), func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/bucket/key?X-Amz-Storage-Class=REDUCED_REDUNDANCY&%78-amz-storage-class=STANDARD&keep=signed", nil)
			req.Header.Set(xhttp.AmzStorageClass, "REDUCED_REDUNDANCY")
			rawQuery := req.URL.RawQuery
			authReq := req.Clone(req.Context())
			setStorageClassCondition(authReq, func(*http.Request) []string {
				if !value.present {
					return nil
				}
				return []string{value.class}
			})
			conditions := getConditionValues(authReq, "", auth.AnonymousCredentials)
			count := 0
			for key, values := range conditions {
				if strings.EqualFold(key, xhttp.AmzStorageClass) {
					count++
					if !value.present || len(values) != 1 || values[0] != value.class {
						t.Errorf("untrusted condition %s=%q, want effective %q (present=%v)", key, values, value.class, value.present)
					}
				}
			}
			want := 0
			if value.present {
				want = 1
			}
			if count != want {
				t.Errorf("condition keys=%d, want %d", count, want)
			}
			if req.URL.RawQuery != rawQuery || authReq.URL.RawQuery != rawQuery || req.Header.Get(xhttp.AmzStorageClass) != "REDUCED_REDUNDANCY" {
				t.Error("authorization changed signed request inputs")
			}
		})
	}
}

func TestStorageClassQueryEffectivePolicy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		for _, path := range []string{"post", "fanout", "extract", "extract-presigned"} {
			for _, mode := range []string{"allow-rrs", "deny-rrs"} {
				for i, tc := range []struct{ name, query, class string }{
					{"query-only", "X-Amz-Storage-Class=REDUCED_REDUNDANCY", ""},
					{"query-only-alias", "%78-amz-storage-class=REDUCED_REDUNDANCY", ""},
					{"opposite-standard", "X-Amz-Storage-Class=REDUCED_REDUNDANCY", "STANDARD"},
					{"opposite-rrs", "x-amz-storage-class=STANDARD", "REDUCED_REDUNDANCY"},
				} {
					t.Run(instance+"/"+path+"/"+mode+"/"+tc.name, func(t *testing.T) {
						prefix := fmt.Sprintf("query-effective-%s-%s-%d", path, mode, i)
						key := prefix + "/entry"
						resource := "arn:aws:s3:::" + bucket + "/" + key
						actions := `"s3:PutObject"`
						statement := fmt.Sprintf(`{"Effect":"Allow","Action":%s,"Resource":%q,"Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, actions, resource)
						if mode == "deny-rrs" {
							statement = fmt.Sprintf(`{"Effect":"Allow","Action":%s,"Resource":%q},{"Effect":"Deny","Action":"s3:PutObject","Resource":%q,"Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, actions, resource, resource)
						}
						if path == "fanout" {
							// PutObjectFanOut does not support this condition key;
							// the entry's PutObject permission carries the condition.
							statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObjectFanOut","Resource":%q}`, resource)
						}
						if strings.HasPrefix(path, "extract") {
							// Prefix authorization has no entry metadata yet; only the entry
							// resource is subject to the storage-class policy under test.
							statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":[%q,%q]}`, "arn:aws:s3:::"+bucket+"/"+prefix, "arn:aws:s3:::"+bucket+"/"+prefix+"/")
						}
						setTaggingTestPolicy(t, bucket, user, statement)
						var req *http.Request
						wantOK := http.StatusOK
						switch path {
						case "post":
							var fields [][2]string
							var conditions []string
							if tc.class != "" {
								fields = [][2]string{{`name="x-amz-storage-class"`, tc.class}}
								conditions = []string{`["starts-with", "$x-amz-storage-class", ""]`}
							}
							req = postReplicaRequest(t, bucket, key, user, conditions, fields)
							wantOK = http.StatusNoContent
						case "fanout":
							metadata := ""
							if tc.class != "" {
								metadata = fmt.Sprintf(`,"metadata":{"x-amz-storage-class":%q}`, tc.class)
							}
							list := fmt.Sprintf(`{"key":%q%s}`, key, metadata)
							req = fanOutAuthRequest(t, bucket, prefix, "v4", user, []fanOutAuthField{{"x-minio-fanout-list", list}})
						default:
							metadata := map[string]string{}
							if tc.class != "" {
								metadata[xhttp.AmzStorageClass] = tc.class
							}
							body := storageClassArchive(t, metadata)
							req = mustNewRequest(http.MethodPut, "/"+bucket+"/"+prefix, int64(len(body)), bytes.NewReader(body), t)
							req.Header.Set(xhttp.AmzSnowballExtract, "true")
							req.Header.Set(xhttp.MinIOSnowballPrefix, prefix)
						}
						req.URL.RawQuery = tc.query
						if strings.HasPrefix(path, "extract") {
							var err error
							if path == "extract-presigned" {
								// Unlike the host-only preSignV4 test helper, sign all
								// received x-amz-* headers, including auto-extract.
								req.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
								req = signer.PreSignV4(*req, user.AccessKey, user.SecretKey, "", globalSite.Region(), 600)
							} else {
								err = signRequestV4(req, user.AccessKey, user.SecretKey)
							}
							if err != nil {
								t.Fatal(err)
							}
						}
						rec := httptest.NewRecorder()
						router.ServeHTTP(rec, req)
						want := wantOK
						if (mode == "allow-rrs") != (tc.class == "REDUCED_REDUNDANCY") {
							want = http.StatusForbidden
						}
						// POST's query+form multi-value validation precedes authorization.
						if path == "post" && tc.class != "" {
							want = http.StatusBadRequest
						}
						assertStorageClassResponse(t, rec, want)
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						switch {
						case want != wantOK:
							if !isErrObjectNotFound(err) {
								t.Errorf("rejected request wrote entry: %v", err)
							}
						case err != nil:
							t.Fatal(err)
						default:
							wantClass := tc.class
							if wantClass == "" {
								wantClass = "STANDARD"
							}
							if info.StorageClass != wantClass {
								t.Errorf("stored %q, want effective %q", info.StorageClass, wantClass)
							}
						}
					})
				}
			}
		}
	}})
}

func TestStorageClassExtractOuterPAXValidation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for i, tc := range []struct {
			name       string
			outer, pax []string
			valid      bool
			class      string
		}{
			{"different", []string{"STANDARD"}, []string{"REDUCED_REDUNDANCY"}, false, ""},
			{"same", []string{"STANDARD"}, []string{"STANDARD"}, false, ""},
			{"empty", []string{""}, []string{""}, false, ""},
			{"outer-empty", []string{""}, []string{"REDUCED_REDUNDANCY"}, false, ""},
			{"pax-only-rrs", nil, []string{"REDUCED_REDUNDANCY"}, true, "REDUCED_REDUNDANCY"},
			{"outer-only-rrs", []string{"REDUCED_REDUNDANCY"}, nil, true, "REDUCED_REDUNDANCY"},
			{"pax-only-standard", nil, []string{"STANDARD"}, true, "STANDARD"},
			{"pax-only-empty", nil, []string{""}, true, ""},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				prefix := fmt.Sprintf("outer-pax-%d", i)
				headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
				if tc.outer != nil {
					headers[xhttp.AmzStorageClass] = tc.outer
				}
				body := storageClassArchive(t, nil)
				if tc.pax != nil {
					body = storageClassRawPAXArchive(tc.pax...)
				}
				rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+prefix, body, headers, cred)
				want := http.StatusBadRequest
				if tc.valid {
					want = http.StatusOK
				}
				assertStorageClassResponse(t, rec, want)
				info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/entry", ObjectOptions{})
				switch {
				case !tc.valid:
					if !isErrObjectNotFound(err) {
						t.Errorf("multiple sources wrote entry: %v", err)
					}
				case err != nil:
					t.Fatal(err)
				default:
					if info.StorageClass != tc.class {
						t.Errorf("stored class=%q, want %q", info.StorageClass, tc.class)
					}
				}
			})
		}
	}})
}

func TestStorageClassExtractConsecutivePAX(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		for _, mode := range []string{"allow-rrs", "deny-rrs", "outer-and-pax", "same-map-aliases"} {
			t.Run(instance+"/"+mode, func(t *testing.T) {
				prefix := "consecutive-" + mode
				resource := "arn:aws:s3:::" + bucket + "/" + prefix + "/entry"
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":%q,"Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, resource)
				if mode == "deny-rrs" {
					statement = fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":%q},{"Effect":"Deny","Action":"s3:PutObject","Resource":%q,"Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}}`, resource, resource)
				}
				statement += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":[%q,%q]}`, "arn:aws:s3:::"+bucket+"/"+prefix, "arn:aws:s3:::"+bucket+"/"+prefix+"/")
				setTaggingTestPolicy(t, bucket, user, statement)
				body := storageClassRawPAXHeaders([][2]string{{"minio.metadata.X-Amz-Storage-Class", "STANDARD"}}, [][2]string{{"minio.metadata.x-amz-storage-class", "REDUCED_REDUNDANCY"}})
				if mode == "same-map-aliases" {
					// These aliases coexist in one surviving PAX map and must
					// be rejected independently of any outer storage class.
					body = storageClassRawPAXHeaders([][2]string{{"minio.metadata.X-Amz-Storage-Class", "STANDARD"}, {"minio.metadata.x-amz-storage-class", "REDUCED_REDUNDANCY"}})
				}
				headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
				if mode == "outer-and-pax" {
					headers[xhttp.AmzStorageClass] = []string{"STANDARD"}
				}
				rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+prefix, body, headers, user)
				want := http.StatusOK
				if mode == "deny-rrs" {
					want = http.StatusForbidden
				}
				if mode == "outer-and-pax" || mode == "same-map-aliases" {
					want = http.StatusBadRequest
				}
				assertStorageClassResponse(t, rec, want)
				info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/entry", ObjectOptions{})
				switch {
				case want != http.StatusOK:
					if !isErrObjectNotFound(err) {
						t.Errorf("rejected entry exists: %v", err)
					}
				case err != nil:
					t.Fatal(err)
				default:
					if info.StorageClass != "REDUCED_REDUNDANCY" {
						t.Errorf("stored class=%q", info.StorageClass)
					}
				}
			})
		}
	}})
}

// Every spelling of the storage-class input must authorize the class the entry
// point stores, or be rejected. Extraction for PUT, multipart and Copy REPLACE
// canonicalizes query names, while Copy COPY reads only the lower-case one.
func TestStorageClassQueryKeyPolicyMatrix(t *testing.T) {
	const rrs = "REDUCED_REDUNDANCY"
	const invalid = http.StatusBadRequest
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		if _, err := obj.PutObject(t.Context(), bucket, "source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		user := newTaggingTestUser(t)
		variants := []struct {
			name, query string
			header      []string
			class       string
			copyIgnores bool // Copy COPY does not read this query name
			status      int
		}{
			{name: "none"},
			{name: "header", header: []string{rrs}, class: rrs},
			{name: "lower", query: "x-amz-storage-class=" + rrs, class: rrs},
			{name: "canonical", query: "X-Amz-Storage-Class=" + rrs, class: rrs, copyIgnores: true},
			{name: "upper", query: "X-AMZ-STORAGE-CLASS=" + rrs, class: rrs, copyIgnores: true},
			{name: "mixed", query: "x-Amz-sToRaGe-cLaSs=" + rrs, class: rrs, copyIgnores: true},
			{name: "encoded-lower", query: "%78-amz-storage%2Dclass=" + rrs, class: rrs},
			{name: "upper-standard", query: "X-AMZ-STORAGE-CLASS=STANDARD", class: "STANDARD", copyIgnores: true},
			{name: "duplicate-upper", query: "X-AMZ-STORAGE-CLASS=STANDARD&X-AMZ-STORAGE-CLASS=" + rrs, status: invalid},
			{name: "duplicate-lower", query: "x-amz-storage-class=" + rrs + "&x-amz-storage-class=STANDARD", status: invalid},
			{name: "case-aliases", query: "X-AMZ-STORAGE-CLASS=STANDARD&x-amz-storage-class=" + rrs, status: invalid},
			{name: "case-aliases-reversed", query: "x-amz-storage-class=STANDARD&X-Amz-Storage-Class=" + rrs, status: invalid},
			{name: "encoded-alias", query: "x-amz-storage-class=STANDARD&%58-AMZ-STORAGE-CLASS=" + rrs, status: invalid},
			{name: "header-and-upper", query: "X-AMZ-STORAGE-CLASS=" + rrs, header: []string{"STANDARD"}, status: invalid},
			{name: "empty-header-and-lower", query: "x-amz-storage-class=" + rrs, header: []string{""}, status: invalid},
			{name: "upper-space", query: "X-AMZ-STORAGE-CLASS=%20" + rrs, status: invalid},
			{name: "upper-comma", query: "X-AMZ-STORAGE-CLASS=STANDARD%2C" + rrs, status: invalid},
		}
		for _, pol := range storageClassPolicies {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(pol.statements, bucket))
			for _, api := range []string{"put", "multipart", "copy", "copy-replace"} {
				for _, tc := range variants {
					for _, identity := range []string{"iam", "presigned", "anonymous"} {
						name := strings.Join([]string{pol.name, api, tc.name, identity}, "-")
						t.Run(instance+"/"+name, func(t *testing.T) {
							method, body, query := http.MethodPut, "data", tc.query
							header := http.Header{}
							if tc.header != nil {
								header[http.CanonicalHeaderKey(xhttp.AmzStorageClass)] = tc.header
							}
							class := tc.class
							switch api {
							case "multipart":
								method, body = http.MethodPost, ""
								query = strings.TrimPrefix(query+"&uploads=", "&")
							case "copy", "copy-replace":
								body = ""
								header.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
								if api == "copy-replace" {
									header.Set(xhttp.AmzMetadataDirective, "REPLACE")
								} else if tc.copyIgnores {
									class = ""
								}
							}
							target := "/" + bucket + "/" + name
							if query != "" {
								target += "?" + query
							}
							var rec *httptest.ResponseRecorder
							switch identity {
							case "iam":
								rec = existingTagsTestRequest(t, router, method, target, body, header, user)
							case "anonymous":
								rec = existingTagsTestRequest(t, router, method, target, body, header, auth.AnonymousCredentials)
							case "presigned":
								req := mustNewRequest(method, target, int64(len(body)), strings.NewReader(body), t)
								for key, values := range header {
									req.Header[key] = values
								}
								req.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
								req = signer.PreSignV4(*req, user.AccessKey, user.SecretKey, "", globalSite.Region(), 600)
								rec = httptest.NewRecorder()
								router.ServeHTTP(rec, req)
							}
							want := http.StatusOK
							switch {
							case tc.status != 0:
								want = tc.status
							case !pol.allowed(class):
								want = http.StatusForbidden
							}
							assertStorageClassResponse(t, rec, want)

							uploads, err := obj.ListMultipartUploads(t.Context(), bucket, name, "", "", "", 10)
							if err != nil {
								t.Fatal(err)
							}
							info, err := obj.GetObjectInfo(t.Context(), bucket, name, ObjectOptions{})
							if want != http.StatusOK || api == "multipart" {
								if !isErrObjectNotFound(err) {
									t.Errorf("unexpected object: %v", err)
								}
							}
							if want != http.StatusOK {
								if len(uploads.Uploads) != 0 {
									t.Error("rejected request created a multipart upload")
								}
								return
							}
							if api != "multipart" {
								if err != nil {
									t.Fatal(err)
								}
								if info.StorageClass != storedStorageClass(class) {
									t.Errorf("stored class %q, authorized %q", info.StorageClass, class)
								}
								return
							}
							if len(uploads.Uploads) != 1 {
								t.Fatalf("got %d uploads, want 1", len(uploads.Uploads))
							}
							upload, err := obj.GetMultipartInfo(t.Context(), bucket, name, uploads.Uploads[0].UploadID, ObjectOptions{})
							if err != nil {
								t.Fatal(err)
							}
							if stored := storedStorageClass(upload.UserDefined[xhttp.AmzStorageClass]); stored != storedStorageClass(class) {
								t.Errorf("upload class %q, authorized %q", stored, class)
							}
						})
					}
				}
			}
		}
	}})
}

// An in-place copy that changes the class must rewrite the data with the parity
// of the authorized class, whichever source supplied it. Otherwise only the
// recorded name changes and the object keeps its old redundancy.
func TestStorageClassInPlaceCopyAppliesAuthorizedClass(t *testing.T) {
	const rrs = "REDUCED_REDUNDANCY"
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		saved := storageclass.Config{Standard: globalStorageClass.Standard, RRS: globalStorageClass.RRS}
		globalStorageClass.Update(storageclass.Config{Standard: storageclass.StorageClass{Parity: 4}, RRS: storageclass.StorageClass{Parity: 2}})
		defer globalStorageClass.Update(saved)

		user := newTaggingTestUser(t)
		put := func(key, class string) ObjectInfo {
			t.Helper()
			info, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
				UserDefined: map[string]string{xhttp.AmzStorageClass: class},
				// Copying an object without a checksum always rewrites it to add
				// one, which would hide a copy that only updates metadata.
				WantChecksum: hash.NewChecksumFromData(hash.ChecksumCRC32C, []byte("data")),
			})
			if err != nil {
				t.Fatal(err)
			}
			return info
		}
		parity := map[string]int{"STANDARD": put("parity-standard", "STANDARD").ParityBlocks, rrs: put("parity-rrs", rrs).ParityBlocks}
		if instance != ErasureSDStr && parity["STANDARD"] == parity[rrs] {
			t.Fatal("fixture classes have the same parity")
		}

		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::%s/*"}`, bucket))
		for _, classes := range [][2]string{{"STANDARD", rrs}, {rrs, "STANDARD"}} {
			from, to := classes[0], classes[1]
			for _, tc := range []struct {
				name, query string
				header      bool
				replaceOnly bool // Copy COPY does not read this query name
			}{
				{name: "header", header: true},
				{name: "lower", query: "x-amz-storage-class=" + to},
				{name: "canonical", query: "X-Amz-Storage-Class=" + to, replaceOnly: true},
				{name: "upper", query: "X-AMZ-STORAGE-CLASS=" + to, replaceOnly: true},
			} {
				for _, directive := range []string{"COPY", "REPLACE"} {
					if tc.replaceOnly && directive == "COPY" {
						continue
					}
					t.Run(strings.Join([]string{instance, to, tc.name, directive}, "/"), func(t *testing.T) {
						key := strings.Join([]string{"in-place", to, tc.name, directive}, "-")
						put(key, from)
						header := http.Header{}
						header.Set(xhttp.AmzCopySource, "/"+bucket+"/"+key)
						header.Set(xhttp.AmzMetadataDirective, directive)
						if tc.header {
							header.Set(xhttp.AmzStorageClass, to)
						}
						rec := existingTagsTestRequest(t, router, http.MethodPut, "/"+bucket+"/"+key+"?"+tc.query, "", header, user)
						assertStorageClassResponse(t, rec, http.StatusOK)
						info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
						if err != nil {
							t.Fatal(err)
						}
						if info.StorageClass != to || info.ParityBlocks != parity[to] {
							t.Errorf("class %q with parity %d, want %q with parity %d", info.StorageClass, info.ParityBlocks, to, parity[to])
						}
					})
				}
			}
		}
	}})
}

// storageClassBarrierLayer holds the first entries before authorization until
// want of them have selected their storage class, so that they overlap.
type storageClassBarrierLayer struct {
	ObjectLayer
	want    int
	reached chan struct{}
	mu      sync.Mutex
	seen    map[string]bool
}

func (l *storageClassBarrierLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if strings.Contains(object, "/class-") {
		l.mu.Lock()
		if !l.seen[object] {
			l.seen[object] = true
			if len(l.seen) == l.want {
				close(l.reached)
			}
		}
		l.mu.Unlock()
		select {
		case <-l.reached:
		case <-time.After(20 * time.Second):
		}
	}
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

// Entries written concurrently must each authorize and store their own class.
// The policy denies every entry whose condition value is not the class its name
// calls for. Invalid entries between them must not be written or affect others.
func TestStorageClassExtractConcurrentEntries(t *testing.T) {
	const rrs = "REDUCED_REDUNDANCY"
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, strings.ReplaceAll(`
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::BUCKET/*"},
			{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::BUCKET/*/class-rrs-*","Condition":{"StringNotEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}},
			{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::BUCKET/*/class-standard-*","Condition":{"StringNotEquals":{"s3:x-amz-storage-class":"STANDARD"}}},
			{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::BUCKET/*/class-default-*","Condition":{"Null":{"s3:x-amz-storage-class":"false"}}}`, "BUCKET", bucket))
		const classKey = "minio.metadata." + xhttp.AmzStorageClass
		for _, invalid := range []bool{false, true} {
			for _, principal := range []struct {
				name string
				cred auth.Credentials
			}{{"iam", user}, {"anonymous", auth.AnonymousCredentials}} {
				t.Run(fmt.Sprintf("%s/%s/invalid=%v", instance, principal.name, invalid), func(t *testing.T) {
					prefix := fmt.Sprintf("concurrent-%s-%v", principal.name, invalid)
					var entries []extractTestEntry
					want := map[string]string{}
					for i := range 24 {
						entry := extractTestEntry{content: fmt.Appendf(nil, "content %02d", i), pax: map[string]string{"minio.metadata.X-Amz-Meta-Entry": fmt.Sprint(i)}}
						class := "STANDARD"
						switch i % 4 {
						case 0:
							entry.name, class = fmt.Sprintf("class-rrs-%02d", i), rrs
							entry.pax[classKey] = rrs
						case 1:
							entry.name = fmt.Sprintf("class-standard-%02d", i)
							entry.pax[classKey] = "STANDARD"
						case 2:
							entry.name = fmt.Sprintf("class-default-%02d", i)
						case 3:
							entry.name, entry.pax = fmt.Sprintf("class-default-%02d", i), nil
						}
						want[entry.name] = class
						entries = append(entries, entry)
						if invalid && i%4 == 1 {
							bad := map[string]string{classKey: " " + rrs}
							if i%8 == 1 {
								bad = map[string]string{classKey: rrs, "minio.metadata.X-Amz-Storage-Class": "STANDARD"}
							}
							entries = append(entries, extractTestEntry{name: fmt.Sprintf("invalid-%02d", i), content: []byte("bad"), pax: bad})
						}
					}
					layer := &storageClassBarrierLayer{ObjectLayer: obj, want: 8, reached: make(chan struct{}), seen: map[string]bool{}}
					setObjectLayer(layer)
					defer setObjectLayer(obj)
					headers := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
					status := http.StatusOK
					if invalid {
						headers.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
						status = http.StatusBadRequest
					}
					rec := storageClassRequest(t, router, http.MethodPut, "/"+bucket+"/"+prefix, extractTestArchive(t, entries), headers, principal.cred)
					assertStorageClassResponse(t, rec, status)
					select {
					case <-layer.reached:
					default:
						t.Error("entries did not overlap")
					}
					for i, entry := range entries {
						info, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/"+entry.name, ObjectOptions{})
						class, valid := want[entry.name]
						if !valid {
							if !isErrObjectNotFound(err) {
								t.Errorf("invalid entry %s was written: %v", entry.name, err)
							}
							continue
						}
						if err != nil {
							// Which valid entries are written next to an invalid
							// one is not fixed here; see issue #237.
							if !invalid || !isErrObjectNotFound(err) {
								t.Errorf("entry %d %s: %v", i, entry.name, err)
							}
							continue
						}
						if info.StorageClass != class {
							t.Errorf("entry %s has class %q, want %q", entry.name, info.StorageClass, class)
						}
						if got, _ := sseReplTestLookup(info.UserDefined, "X-Amz-Meta-Entry"); got != entry.pax["minio.metadata.X-Amz-Meta-Entry"] {
							t.Errorf("entry %s has metadata %q", entry.name, got)
						}
					}
				})
			}
		}
	}})
}

// An SDK repeats signed headers in a presigned V2 query. Only that exact copy
// isn't counted as a second class (#248).
func TestStorageClassPresignedV2SignedHeaderCopy(t *testing.T) {
	const (
		v2  = "AWSAccessKeyId=key&Expires=1&Signature=sig&"
		rrs = "REDUCED_REDUNDANCY"
	)
	for name, tc := range map[string]struct {
		query  string
		header []string
		ok     bool
	}{
		"copy":              {v2 + "x-amz-storage-class=" + rrs, []string{rrs}, true},
		"copy-canonical":    {v2 + "X-Amz-Storage-Class=" + rrs, []string{rrs}, true},
		"other-value":       {v2 + "x-amz-storage-class=STANDARD", []string{rrs}, false},
		"invalid":           {v2 + "x-amz-storage-class=GLACIER", []string{"GLACIER"}, false},
		"space":             {v2 + "x-amz-storage-class=+" + rrs, []string{" " + rrs}, false},
		"repeated-query":    {v2 + "x-amz-storage-class=" + rrs + "&x-amz-storage-class=" + rrs, []string{rrs}, false},
		"two-letter-cases":  {v2 + "x-amz-storage-class=" + rrs + "&X-Amz-Storage-Class=" + rrs, []string{rrs}, false},
		"repeated-header":   {v2 + "x-amz-storage-class=" + rrs, []string{rrs, rrs}, false},
		"unsigned":          {"x-amz-storage-class=" + rrs, []string{rrs}, false},
		"presigned-v4":      {"X-Amz-Credential=key&X-Amz-Signature=sig&x-amz-storage-class=" + rrs, []string{rrs}, false},
		"other-name-casing": {"awsaccesskeyid=key&x-amz-storage-class=" + rrs, []string{rrs}, false},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPut, "/bucket/object?"+tc.query, nil)
			r.Header["X-Amz-Storage-Class"] = tc.header
			if err := validateRequestStorageClass(r); (err == nil) != tc.ok {
				t.Fatalf("validation error = %v, want accepted = %v", err, tc.ok)
			}
		})
	}
}
