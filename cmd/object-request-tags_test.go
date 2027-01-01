// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	miniogo "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/tags"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// requestTagPolicies are installed both as IAM policy (signed user) and as
// bucket policy (anonymous). allowed reports the decision for the stored tags.
var requestTagPolicies = []struct {
	name, statements string
	allowed          func(class string) bool
}{
	{
		name: "allow-requires-tag",
		statements: `{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/ex/"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:RequestObjectTag/class":"public"}}}`,
		allowed: func(class string) bool { return class == "public" },
	},
	{
		name: "deny-forbids-tag",
		statements: `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:RequestObjectTag/class":"secret"}}}`,
		allowed: func(class string) bool { return class != "secret" },
	},
	{
		name: "deny-forbids-tag-key",
		statements: `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Deny","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"ForAnyValue:StringEquals":{"s3:RequestObjectTagKeys":"class"}}}`,
		allowed: func(class string) bool { return class == "" },
	},
}

// requestTagInputs are the ways a request can carry tags. class is the value of
// the only tag in the effective tags; code is the error of a request that does
// not have a single valid value.
var requestTagInputs = []struct {
	name, query string
	header      []string
	tags, class string
	code        string
}{
	{name: "none"},
	{name: "header-public", header: []string{"class=public"}, tags: "class=public", class: "public"},
	{name: "header-secret", header: []string{"class=secret"}, tags: "class=secret", class: "secret"},
	{name: "header-empty", header: []string{""}},
	{name: "query-public", query: "x-amz-tagging=class%3Dpublic", tags: "class=public", class: "public"},
	{name: "query-secret", query: "x-amz-tagging=class%3Dsecret", tags: "class=secret", class: "secret"},
	{name: "query-canonical", query: "X-Amz-Tagging=class%3Dsecret", tags: "class=secret", class: "secret"},
	{name: "query-upper", query: "X-AMZ-TAGGING=class%3Dsecret", tags: "class=secret", class: "secret"},
	{name: "query-encoded-name", query: "x%2Damz%2Dtagging=class%3Dsecret", tags: "class=secret", class: "secret"},
	{name: "query-encoded-tag", query: "x-amz-tagging=%2563lass%3Dsecre%2574", tags: "%63lass=secre%74", class: "secret"},
	{name: "query-empty", query: "x-amz-tagging="},
	{name: "both-equal", query: "x-amz-tagging=class%3Dsecret", header: []string{"class=secret"}, tags: "class=secret", class: "secret"},
	{name: "both-equal-public", query: "x-amz-tagging=class%3Dpublic", header: []string{"class=public"}, tags: "class=public", class: "public"},
	{name: "both-differ", query: "x-amz-tagging=class%3Dsecret", header: []string{"class=public"}, code: "InvalidTag"},
	{name: "both-differ-reversed", query: "x-amz-tagging=class%3Dpublic", header: []string{"class=secret"}, code: "InvalidTag"},
	{name: "empty-header-query-secret", query: "x-amz-tagging=class%3Dsecret", header: []string{""}, code: "InvalidTag"},
	{name: "header-repeated", header: []string{"class=public", "class=secret"}, code: "InvalidTag"},
	{name: "header-repeated-equal", header: []string{"class=public", "class=public"}, code: "InvalidTag"},
	{name: "header-repeated-empty", header: []string{"", "class=secret"}, code: "InvalidTag"},
	{name: "query-repeated", query: "x-amz-tagging=class%3Dpublic&x-amz-tagging=class%3Dsecret", code: "InvalidTag"},
	{name: "query-repeated-case", query: "X-Amz-Tagging=class%3Dpublic&x-amz-tagging=class%3Dsecret", code: "InvalidTag"},
	{name: "query-repeated-equal", query: "X-Amz-Tagging=class%3Dpublic&x-amz-tagging=class%3Dpublic", code: "InvalidTag"},
	{name: "header-duplicate-key", header: []string{"class=public&class=secret"}, code: "InvalidTag"},
	{name: "query-duplicate-key", query: "x-amz-tagging=class%3Dpublic%26class%3Dsecret", code: "InvalidTag"},
	{name: "query-invalid-value", query: "x-amz-tagging=class%3Dsecret%2521", code: "InvalidTag"},
	{name: "query-empty-key", query: "x-amz-tagging=%3Dsecret", code: "InvalidTag"},
	{name: "header-undecodable", header: []string{"class=%zz"}, code: "InvalidTag"},
	{name: "query-undecodable", query: "x-amz-tagging=class%3D%25zz", code: "InvalidTag"},
	{name: "header-undecodable-first", header: []string{"class=secret%zz&team=a"}, code: "InvalidTag"},
	{name: "header-undecodable-last", header: []string{"team=a&class=secret%zz"}, code: "InvalidTag"},
	{name: "header-undecodable-middle", header: []string{"team=a&class=secret%&other=b"}, code: "InvalidTag"},
	{name: "header-undecodable-key", header: []string{"%zzclass=secret&class=public"}, code: "InvalidTag"},
	{name: "query-undecodable-first", query: "x-amz-tagging=" + url.QueryEscape("class=secret%zz&team=a"), code: "InvalidTag"},
	{name: "both-undecodable-first", query: "x-amz-tagging=" + url.QueryEscape("class=secret%zz&team=a"), header: []string{"class=secret%zz&team=a"}, code: "InvalidTag"},
	// Empty pairs are accepted, as before.
	{name: "header-empty-pairs", header: []string{"&class=public&&"}, tags: "&class=public&&", class: "public"},
	// tags.ParseObjectTags has its own code for the number of tags.
	{name: "query-too-many", query: "x-amz-tagging=" + url.QueryEscape("class=secret&a=&b=&c=&d=&e=&f=&g=&h=&i=&j="), code: "BadRequest"},
}

// requestTagDo sends a request the way a client does, so that header names and
// repeated values reach the handler as they do from the network.
func requestTagDo(t *testing.T, router http.Handler, method, target, body string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for name, values := range header {
		req.Header[name] = append([]string(nil), values...)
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

func requestTagErrorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	if rec.Code == http.StatusOK {
		return ""
	}
	var response APIErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Fatalf("HTTP %d with invalid error response: %v", rec.Code, err)
	}
	if response.Code != "AccessDenied" && rec.Code != http.StatusBadRequest {
		t.Errorf("HTTP %d for %s, want 400", rec.Code, response.Code)
	}
	return response.Code
}

// requestTagStored returns the tags of an object, or false if there is none.
func requestTagStored(t *testing.T, obj ObjectLayer, bucket, object string) (string, bool) {
	t.Helper()
	oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
	if isErrObjectNotFound(err) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return oi.UserTags, true
}

func requestTagIdentities(t *testing.T, bucket, statements string) map[string]auth.Credentials {
	t.Helper()
	user := newTaggingTestUser(t)
	setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(statements, bucket))
	return map[string]auth.Credentials{"user": user, "anonymous": auth.AnonymousCredentials}
}

// s3:RequestObjectTag conditions must evaluate the tags that PutObject and
// CreateMultipartUpload store, whether they come from the header or from the
// query, and nothing is stored if the value is ambiguous or invalid (issue #197).
func TestAPIRequestObjectTagSources(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		for _, pol := range requestTagPolicies {
			for identity, cred := range requestTagIdentities(t, bucket, pol.statements) {
				for _, input := range requestTagInputs {
					want := input.code
					if want == "" && !pol.allowed(input.class) {
						want = "AccessDenied"
					}
					header := http.Header{}
					if input.header != nil {
						header[xhttp.AmzObjectTagging] = input.header
					}
					name := strings.Join([]string{pol.name, identity, input.name}, "-")
					t.Run(instance+"/put/"+name, func(t *testing.T) {
						rec := requestTagDo(t, router, http.MethodPut, getPutObjectURL("", bucket, name)+"?"+input.query, "data", header, cred)
						if got := requestTagErrorCode(t, rec); got != want {
							t.Errorf("HTTP %d %q, want %q", rec.Code, got, want)
						}
						stored, written := requestTagStored(t, obj, bucket, name)
						if written != (want == "") {
							t.Errorf("written = %t with tags %q", written, stored)
						}
						if want == "" && stored != input.tags {
							t.Errorf("stored tags %q, want %q", stored, input.tags)
						}
					})
					t.Run(instance+"/multipart/"+name, func(t *testing.T) {
						object := "mp-" + name
						rec := requestTagDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, object)+"&"+input.query, "", header, cred)
						if got := requestTagErrorCode(t, rec); got != want {
							t.Errorf("HTTP %d %q, want %q", rec.Code, got, want)
						}
						uploads, err := obj.ListMultipartUploads(t.Context(), bucket, object, "", "", "", 10)
						if err != nil {
							t.Fatal(err)
						}
						if started := len(uploads.Uploads) != 0; started != (want == "") {
							t.Errorf("upload started = %t", started)
						}
						for _, upload := range uploads.Uploads {
							mi, err := obj.GetMultipartInfo(t.Context(), bucket, object, upload.UploadID, ObjectOptions{})
							if err != nil {
								t.Fatal(err)
							}
							if stored := mi.UserDefined[xhttp.AmzObjectTagging]; want == "" && stored != input.tags {
								t.Errorf("stored tags %q, want %q", stored, input.tags)
							}
							if err = obj.AbortMultipartUpload(t.Context(), bucket, object, upload.UploadID, ObjectOptions{}); err != nil {
								t.Fatal(err)
							}
						}
					})
				}
			}
		}
	}})
}

// The tags come from the same sources with every kind of signature. A presigned
// V2 URL doesn't cover the query parameter, so it only counts as a repetition of
// the signed header (#248).
func TestAPIRequestObjectTagSignatures(t *testing.T) {
	signatures := map[string]func(t *testing.T, target string, header http.Header, cred auth.Credentials) *http.Request{
		"chunked-v4": func(t *testing.T, target string, header http.Header, cred auth.Credentials) *http.Request {
			body := strings.NewReader("data")
			req, err := newTestStreamingRequest(http.MethodPut, target, 4, 4, body)
			if err != nil {
				t.Fatal(err)
			}
			maps.Copy(req.Header, header)
			now := UTCNow()
			signature, err := signStreamingRequest(req, cred.AccessKey, cred.SecretKey, now)
			if err != nil {
				t.Fatal(err)
			}
			if req, err = assembleStreamingChunks(req, body, 4, cred.SecretKey, signature, now); err != nil {
				t.Fatal(err)
			}
			return req
		},
		"header-v2": func(t *testing.T, target string, header http.Header, cred auth.Credentials) *http.Request {
			req := httptest.NewRequest(http.MethodPut, target, strings.NewReader("data"))
			maps.Copy(req.Header, header)
			if err := signRequestV2(req, cred.AccessKey, cred.SecretKey); err != nil {
				t.Fatal(err)
			}
			return req
		},
		"presigned-v2": func(t *testing.T, target string, header http.Header, cred auth.Credentials) *http.Request {
			req := httptest.NewRequest(http.MethodPut, target, strings.NewReader("data"))
			maps.Copy(req.Header, header)
			if err := preSignV2(req, cred.AccessKey, cred.SecretKey, 60); err != nil {
				t.Fatal(err)
			}
			return req
		},
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		for _, pol := range requestTagPolicies {
			user := requestTagIdentities(t, bucket, pol.statements)["user"]
			for signature, sign := range signatures {
				for _, class := range []string{"public", "secret"} {
					tags := "class=" + class
					query := "?x-amz-tagging=" + url.QueryEscape(tags)
					for _, input := range []struct {
						name, query, header, code string
					}{
						{name: "header", header: tags},
						{name: "query", query: query},
						{name: "equal", query: query, header: tags},
						{name: "different", query: query, header: "class=other", code: "InvalidTag"},
					} {
						want := input.code
						if want == "" && !pol.allowed(class) {
							want = "AccessDenied"
						}
						if signature == "presigned-v2" && (input.name == "query" || input.name == "different") {
							want = "SignatureDoesNotMatch"
						}
						object := strings.Join([]string{pol.name, signature, class, input.name}, "-")
						t.Run(instance+"/"+object, func(t *testing.T) {
							header := http.Header{}
							if input.header != "" {
								header.Set(xhttp.AmzObjectTagging, input.header)
							}
							rec := httptest.NewRecorder()
							router.ServeHTTP(rec, sign(t, getPutObjectURL("http://127.0.0.1:9000", bucket, object)+input.query, header, user))
							var got string
							if rec.Code != http.StatusOK {
								var response APIErrorResponse
								if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
									t.Fatal(err)
								}
								got = response.Code
							}
							if got != want {
								t.Errorf("HTTP %d %q, want %q", rec.Code, got, want)
							}
							stored, written := requestTagStored(t, obj, bucket, object)
							if written != (want == "") || written && stored != tags {
								t.Errorf("written = %t with tags %q", written, stored)
							}
						})
					}
				}
			}
		}
	}})
}

// CopyObject takes the tags of the request only if x-amz-tagging-directive is
// REPLACE. Otherwise it keeps the tags of the source and ignores those of the
// request, also if the metadata is replaced (issue #197).
func TestAPIRequestObjectTagCopySources(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		sources := map[string]string{"plain": "", "tagged": "class=source&team=a"}
		for source, stored := range sources {
			repairTagFixture(t, obj, bucket, source, stored, false)
		}
		for _, pol := range requestTagPolicies {
			for identity, cred := range requestTagIdentities(t, bucket, pol.statements) {
				for _, directive := range []string{"", "COPY", "REPLACE"} {
					for _, metadata := range []string{"", "COPY", "REPLACE"} {
						for source, sourceTags := range sources {
							for _, input := range requestTagInputs {
								name := strings.Join([]string{pol.name, identity, "tags" + directive, "metadata" + metadata, source, input.name}, "-")
								t.Run(instance+"/"+name, func(t *testing.T) {
									wantTags, class, want := sourceTags, "", ""
									if directive == "REPLACE" {
										wantTags, class, want = input.tags, input.class, input.code
									}
									if want == "" && !pol.allowed(class) {
										want = "AccessDenied"
									}
									header := http.Header{xhttp.AmzCopySource: {"/" + bucket + "/" + source}}
									if input.header != nil {
										header[xhttp.AmzObjectTagging] = input.header
									}
									if directive != "" {
										header.Set(xhttp.AmzTagDirective, directive)
									}
									if metadata != "" {
										header.Set(xhttp.AmzMetadataDirective, metadata)
									}
									rec := requestTagDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, name)+"?"+input.query, "", header, cred)
									if got := requestTagErrorCode(t, rec); got != want {
										t.Errorf("HTTP %d %q, want %q", rec.Code, got, want)
									}
									got, written := requestTagStored(t, obj, bucket, name)
									if written != (want == "") {
										t.Errorf("written = %t with tags %q", written, got)
									}
									if want == "" && got != wantTags {
										t.Errorf("stored tags %q, want %q", got, wantTags)
									}
								})
							}
						}
					}
				}
			}
		}
	}})
}

// Replacing the metadata of an object in place keeps its tags.
func TestAPIRequestObjectTagSelfCopy(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		cred := requestTagIdentities(t, bucket, requestTagPolicies[1].statements)["user"]
		for _, stored := range []string{"", "class=source"} {
			t.Run(instance+"/"+stored, func(t *testing.T) {
				repairTagFixture(t, obj, bucket, "self", stored, false)
				rec := requestTagDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, "self"), "", http.Header{
					xhttp.AmzCopySource: {"/" + bucket + "/self"}, xhttp.AmzMetadataDirective: {"REPLACE"},
					xhttp.AmzObjectTagging: {"class=secret"}, "X-Amz-Meta-Owner": {"new"},
				}, cred)
				if rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, "self", ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if oi.UserTags != stored || oi.UserDefined["X-Amz-Meta-Owner"] != "new" {
					t.Errorf("stored tags %q and metadata %v", oi.UserTags, oi.UserDefined)
				}
			})
		}
	}})
}

type requestTagEntry struct {
	name string
	pax  map[string]string
}

func requestTagArchive(t *testing.T, entries ...requestTagEntry) string {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, entry := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: entry.name, Mode: 0o600, Size: 4, PAXRecords: entry.pax}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte("data")); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.String()
}

// Every Extract entry is authorized with the tags it stores: those in its PAX
// records. Tags of the request itself are neither stored nor evaluated.
func TestAPIRequestObjectTagExtractSources(t *testing.T) {
	const pax = "minio.metadata."
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		for _, pol := range requestTagPolicies {
			for identity, cred := range requestTagIdentities(t, bucket, pol.statements) {
				for _, tc := range []struct {
					name        string
					pax         map[string]string
					tags, class string
					code        string
				}{
					{name: "none"},
					{name: "other-pax", pax: map[string]string{pax + "X-Amz-Meta-Owner": "a"}},
					{name: "public", pax: map[string]string{pax + "X-Amz-Tagging": "class=public"}, tags: "class=public", class: "public"},
					{name: "secret", pax: map[string]string{pax + "X-Amz-Tagging": "class=secret"}, tags: "class=secret", class: "secret"},
					{name: "secret-lower", pax: map[string]string{pax + "x-amz-tagging": "class=secret"}, tags: "class=secret", class: "secret"},
					{name: "secret-upper", pax: map[string]string{pax + "X-AMZ-TAGGING": "class=secret"}, tags: "class=secret", class: "secret"},
					{name: "secret-encoded", pax: map[string]string{pax + "X-Amz-Tagging": "%63lass=secret"}, tags: "%63lass=secret", class: "secret"},
					{name: "aliases", pax: map[string]string{pax + "X-Amz-Tagging": "class=public", pax + "x-amz-tagging": "class=secret"}, code: "InvalidTag"},
					{name: "duplicate-key", pax: map[string]string{pax + "X-Amz-Tagging": "class=public&class=secret"}, code: "InvalidTag"},
					{name: "invalid-value", pax: map[string]string{pax + "X-Amz-Tagging": "class=secret%21"}, code: "InvalidTag"},
					{name: "undecodable", pax: map[string]string{pax + "X-Amz-Tagging": "class=%zz"}, code: "InvalidTag"},
				} {
					for _, outer := range []string{"", "public", "secret"} {
						for _, ignoreErrors := range []bool{false, true} {
							name := fmt.Sprintf("%s-%s-%s-outer%s-ignore%t", pol.name, identity, tc.name, outer, ignoreErrors)
							t.Run(instance+"/"+name, func(t *testing.T) {
								if outer != "" && pol.name == "deny-forbids-tag-key" {
									t.Skip("covered by the other policies")
								}
								entry := name + "/entry"
								denied := tc.code == "" && !pol.allowed(tc.class)
								want := tc.code
								if ignoreErrors {
									want = "" // the entry is skipped
								}
								if denied {
									want = "AccessDenied" // also if errors are ignored
								}
								header := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {"ex"}}
								if pol.name == "deny-forbids-tag-key" {
									header.Set(xhttp.MinIOSnowballPrefix, "keys")
								}
								if outer != "" {
									header.Set(xhttp.AmzObjectTagging, "class="+outer)
								}
								if ignoreErrors {
									header.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
								}
								rec := requestTagDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"),
									requestTagArchive(t, requestTagEntry{entry, tc.pax}), header, cred)
								if got := requestTagErrorCode(t, rec); got != want {
									t.Errorf("HTTP %d %q, want %q", rec.Code, got, want)
								}
								stored, written := requestTagStored(t, obj, bucket, header.Get(xhttp.MinIOSnowballPrefix)+"/"+entry)
								if written != (tc.code == "" && !denied) {
									t.Errorf("written = %t with tags %q", written, stored)
								}
								if written && stored != tc.tags {
									t.Errorf("stored tags %q, want %q", stored, tc.tags)
								}
							})
						}
					}
				}
			}
		}
	}})
}

// The entries of one archive do not share their tags or the decision on them.
func TestAPIRequestObjectTagExtractEntries(t *testing.T) {
	const pax = "minio.metadata.X-Amz-Tagging"
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		cred := requestTagIdentities(t, bucket, requestTagPolicies[1].statements)["user"]
		for _, tc := range []struct {
			name, code string
			entries    map[string]string
		}{
			{name: "valid", entries: map[string]string{"a": "class=public", "b": "", "c": "class=other&team=a"}},
			{name: "invalid", entries: map[string]string{"a": "class=public", "b": "a=1&a=2", "c": "class=other"}},
			{name: "denied", code: "AccessDenied", entries: map[string]string{"a": "class=public", "b": "class=secret", "c": "class=other"}},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				var entries []requestTagEntry
				for _, name := range []string{"a", "b", "c"} {
					entry := requestTagEntry{name: name}
					if value := tc.entries[name]; value != "" {
						entry.pax = map[string]string{pax: value}
					}
					entries = append(entries, entry)
				}
				rec := requestTagDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"), requestTagArchive(t, entries...), http.Header{
					xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {tc.name}, xhttp.MinIOSnowballIgnoreErrors: {"true"},
				}, cred)
				if got := requestTagErrorCode(t, rec); got != tc.code {
					t.Errorf("HTTP %d %q, want %q", rec.Code, got, tc.code)
				}
				for name, want := range tc.entries {
					got, written := requestTagStored(t, obj, bucket, tc.name+"/"+name)
					if skipped := name == "b" && tc.name != "valid"; written == skipped || written && got != want {
						t.Errorf("entry %s: written = %t with tags %q, want %q", name, written, got, want)
					}
				}
			})
		}
	}})
}

// minio-go clients keep working: tags in the header of an upload, in the header
// or query of a presigned URL, and copies with and without new tags.
func TestAPIRequestObjectTagClients(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:GetObject","s3:GetObjectTagging"],"Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/copy-keep"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:RequestObjectTag/class":"a b+c"}}}`, bucket))
		server := httptest.NewServer(router)
		defer server.Close()
		client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{
			Creds: credentials.NewStaticV4(user.AccessKey, user.SecretKey, ""), Region: globalSite.Region(),
		})
		if err != nil {
			t.Fatal(err)
		}
		core := miniogo.Core{Client: client}
		userTags := map[string]string{"class": "a b+c", "team": "x/y"}
		tagSet, err := tags.MapToObjectTags(userTags)
		if err != nil {
			t.Fatal(err)
		}
		check := func(t *testing.T, object string) {
			t.Helper()
			got, err := client.GetObjectTagging(t.Context(), bucket, object, miniogo.GetObjectTaggingOptions{})
			if err != nil || got.String() != tagSet.String() {
				t.Errorf("tags of %s: %v (%v), want %s", object, got, err, tagSet)
			}
		}
		t.Run(instance+"/put", func(t *testing.T) {
			if _, err := client.PutObject(t.Context(), bucket, "put", strings.NewReader("data"), 4, miniogo.PutObjectOptions{UserTags: userTags}); err != nil {
				t.Fatal(err)
			}
			check(t, "put")
		})
		t.Run(instance+"/multipart", func(t *testing.T) {
			upload, err := core.NewMultipartUpload(t.Context(), bucket, "multipart", miniogo.PutObjectOptions{UserTags: userTags})
			if err != nil {
				t.Fatal(err)
			}
			part, err := obj.PutObjectPart(t.Context(), bucket, "multipart", upload, 1, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err = obj.CompleteMultipartUpload(t.Context(), bucket, "multipart", upload, []CompletePart{{PartNumber: 1, ETag: part.ETag}}, ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			check(t, "multipart")
		})
		for name, params := range map[string]struct {
			query  url.Values
			header http.Header
		}{
			"query":  {query: url.Values{"X-Amz-Tagging": {tagSet.String()}}},
			"header": {header: http.Header{xhttp.AmzObjectTagging: {tagSet.String()}}},
			"both":   {query: url.Values{"x-amz-tagging": {tagSet.String()}}, header: http.Header{xhttp.AmzObjectTagging: {tagSet.String()}}},
		} {
			t.Run(instance+"/presigned-"+name, func(t *testing.T) {
				object := "presigned-" + name
				u, err := client.PresignHeader(t.Context(), http.MethodPut, bucket, object, time.Minute, params.query, params.header)
				if err != nil {
					t.Fatal(err)
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodPut, u.String(), strings.NewReader("data"))
				if err != nil {
					t.Fatal(err)
				}
				for k, v := range params.header {
					req.Header[k] = v
				}
				resp, err := server.Client().Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("HTTP %d", resp.StatusCode)
				}
				check(t, object)
			})
		}
		repairTagFixture(t, obj, bucket, "tagged", tagSet.String(), false)
		repairTagFixture(t, obj, bucket, "other", "class=other", false)
		t.Run(instance+"/copy", func(t *testing.T) {
			if _, err := client.CopyObject(t.Context(), miniogo.CopyDestOptions{Bucket: bucket, Object: "copy-keep"},
				miniogo.CopySrcOptions{Bucket: bucket, Object: "tagged"}); err != nil {
				t.Fatal(err)
			}
			check(t, "copy-keep")
		})
		for _, replaceMetadata := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/copy-replace/metadata=%t", instance, replaceMetadata), func(t *testing.T) {
				if _, err := client.CopyObject(t.Context(), miniogo.CopyDestOptions{
					Bucket: bucket, Object: "copy-replace", UserTags: userTags, ReplaceTags: true,
					UserMetadata: map[string]string{"owner": "a"}, ReplaceMetadata: replaceMetadata,
				}, miniogo.CopySrcOptions{Bucket: bucket, Object: "other"}); err != nil {
					t.Fatal(err)
				}
				check(t, "copy-replace")
			})
		}
	}})
}

// Replication sends the tags of the source with every write, and must be able to
// create, update and remove them.
func TestAPIRequestObjectTagReplication(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject")
		server := httptest.NewServer(router)
		defer server.Close()
		client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{
			Creds: credentials.NewStaticV4(replicator.AccessKey, replicator.SecretKey, ""), Region: globalSite.Region(),
		})
		if err != nil {
			t.Fatal(err)
		}
		core := miniogo.Core{Client: client}
		for _, stored := range []string{"", "class=a+b&team=x%2Fy", "%63lass=a%20b"} {
			source := ObjectInfo{
				Name: "object", VersionID: mustGetUUID(), ModTime: UTCNow().Add(-time.Hour), UserTags: stored,
				UserDefined: map[string]string{"X-Amz-Meta-Owner": "a"},
			}
			parsed, err := tags.ParseObjectTags(stored)
			if err != nil {
				t.Fatal(err)
			}
			check := func(t *testing.T, version string, want *tags.Tags) {
				t.Helper()
				oi, err := obj.GetObjectInfo(t.Context(), bucket, source.Name, ObjectOptions{VersionID: version})
				if err != nil {
					t.Fatal(err)
				}
				got, err := tags.ParseObjectTags(oi.UserTags)
				if err != nil || got.String() != want.String() {
					t.Errorf("replicated tags %q (%v), want %q", oi.UserTags, err, want)
				}
			}
			t.Run(instance+"/put/"+stored, func(t *testing.T) {
				opts, _, err := putReplicationOpts(t.Context(), "", source)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = core.PutObject(t.Context(), bucket, source.Name, strings.NewReader("data"), 4, "", "", opts); err != nil {
					t.Fatal(err)
				}
				check(t, source.VersionID, parsed)

				// Metadata replication updates the version just written.
				for _, updated := range []string{"class=new", stored} {
					update := source
					update.UserTags = updated
					want, err := tags.ParseObjectTags(updated)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = core.CopyObject(t.Context(), bucket, source.Name, bucket, source.Name, getCopyObjMetadata(update, ""),
						miniogo.CopySrcOptions{Bucket: bucket, Object: source.Name, VersionID: source.VersionID},
						miniogo.PutObjectOptions{Internal: miniogo.AdvancedPutOptions{
							SourceVersionID: source.VersionID, ReplicationRequest: true, TaggingTimestamp: UTCNow(),
						}}); err != nil {
						t.Fatalf("metadata replication of %q: %v", updated, err)
					}
					check(t, source.VersionID, want)
				}
			})
			t.Run(instance+"/multipart/"+stored, func(t *testing.T) {
				source.VersionID = mustGetUUID()
				opts, _, err := putReplicationOpts(t.Context(), "", source)
				if err != nil {
					t.Fatal(err)
				}
				upload, err := core.NewMultipartUpload(t.Context(), bucket, source.Name, opts)
				if err != nil {
					t.Fatal(err)
				}
				mi, err := obj.GetMultipartInfo(t.Context(), bucket, source.Name, upload, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if got, err := tags.ParseObjectTags(mi.UserDefined[xhttp.AmzObjectTagging]); err != nil || got.String() != parsed.String() {
					t.Errorf("replicated tags %q (%v), want %q", mi.UserDefined[xhttp.AmzObjectTagging], err, parsed)
				}
			})
		}
	}})
}

// An ordinary POST stores and evaluates only the tagging field of its form.
func TestAPIRequestObjectTagPostSources(t *testing.T) {
	const document = "<Tagging><TagSet><Tag><Key>class</Key><Value>%s</Value></Tag></TagSet></Tagging>"
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		for _, pol := range requestTagPolicies {
			cred := requestTagIdentities(t, bucket, pol.statements)["user"]
			for name, tc := range map[string]struct {
				fields      map[string]string
				header      string
				query       string
				tags, class string
			}{
				"none":         {},
				"form-public":  {fields: map[string]string{"tagging": fmt.Sprintf(document, "public")}, tags: "class=public", class: "public"},
				"form-secret":  {fields: map[string]string{"tagging": fmt.Sprintf(document, "secret")}, tags: "class=secret", class: "secret"},
				"other-field":  {fields: map[string]string{"X-Amz-Tagging": "class=secret"}},
				"header":       {header: "class=secret"},
				"query":        {query: "x-amz-tagging=class%3Dsecret"},
				"form-over":    {fields: map[string]string{"tagging": fmt.Sprintf(document, "secret"), "X-Amz-Tagging": "class=public"}, header: "class=public", tags: "class=secret", class: "secret"},
				"other-public": {fields: map[string]string{"X-Amz-Tagging": "class=public"}, header: "class=public", query: "x-amz-tagging=class%3Dpublic"},
			} {
				t.Run(instance+"/"+pol.name+"/"+name, func(t *testing.T) {
					prefix := pol.name + "-" + name
					now := UTCNow()
					var postPolicy map[string]any
					if err := json.Unmarshal(buildGenericPolicy(now, cred.AccessKey, "us-east-1", bucket, prefix, false), &postPolicy); err != nil {
						t.Fatal(err)
					}
					for field, value := range tc.fields {
						postPolicy["conditions"] = append(postPolicy["conditions"].([]any), map[string]string{field: value})
					}
					signed, err := json.Marshal(postPolicy)
					if err != nil {
						t.Fatal(err)
					}
					req, err := newPostRequestV4Generic("", bucket, prefix, []byte("data"), cred.AccessKey, cred.SecretKey, "us-east-1", now, signed, tc.fields, false, false, false)
					if err != nil {
						t.Fatal(err)
					}
					if tc.header != "" {
						req.Header.Set(xhttp.AmzObjectTagging, tc.header)
					}
					req.URL.RawQuery = tc.query
					rec := httptest.NewRecorder()
					router.ServeHTTP(rec, req)
					allowed := pol.allowed(tc.class)
					if denied := rec.Code == http.StatusForbidden; denied == allowed || allowed && rec.Code >= http.StatusMultipleChoices {
						t.Errorf("HTTP %d: %s, allowed = %t", rec.Code, rec.Body, allowed)
					}
					stored, written := requestTagStored(t, obj, bucket, prefix+"/upload.txt")
					if written != allowed || stored != tc.tags && allowed {
						t.Errorf("written = %t with tags %q, want %q", written, stored, tc.tags)
					}
				})
			}
		}
	}})
}
