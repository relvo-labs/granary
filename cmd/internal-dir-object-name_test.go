// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/pkg/sftp"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/bandwidth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
	ftp "goftp.io/server/v2"
	"golang.org/x/crypto/ssh"
)

// Issue #269: the directory object "secret/" is stored as "secret" followed by
// globalDirSuffix. Requests with that name were authorized with it, but
// operated on "secret/".

const (
	internalDirMarker = "secret/"
	internalDirName   = "secret" + globalDirSuffix
)

// internalDirState describes the directory object and all names in the bucket.
func internalDirState(t *testing.T, obj ObjectLayer, bucket string) string {
	t.Helper()
	gr, err := obj.GetObjectNInfo(t.Context(), bucket, internalDirMarker, nil, nil, ObjectOptions{})
	if err != nil {
		return err.Error()
	}
	defer gr.Close()
	data, err := io.ReadAll(gr)
	if err != nil {
		t.Fatal(err)
	}
	var metadata []string
	for _, k := range slices.Sorted(maps.Keys(gr.ObjInfo.UserDefined)) {
		metadata = append(metadata, k+"="+gr.ObjInfo.UserDefined[k])
	}
	list, err := obj.ListObjectVersions(t.Context(), bucket, "", "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range list.Objects {
		names = append(names, o.Name)
	}
	return fmt.Sprintf("%q %s %s tags=%q %q objects=%q", data, gr.ObjInfo.ETag, gr.ObjInfo.ModTime, gr.ObjInfo.UserTags, metadata, names)
}

func internalDirPut(t *testing.T, obj ObjectLayer, bucket, object, content string, metadata map[string]string) {
	t.Helper()
	if _, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""),
		ObjectOptions{UserDefined: metadata}); err != nil {
		t.Fatal(err)
	}
}

// internalDirUser may do everything in the bucket, except for secret/.
func internalDirUser(t *testing.T, bucket string) auth.Credentials {
	t.Helper()
	user := newTaggingTestUser(t)
	setTaggingTestPolicy(t, bucket, user, strings.ReplaceAll(`
		{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::BUCKET","arn:aws:s3:::BUCKET/*"]},
		{"Effect":"Deny","Action":["s3:*"],"Resource":["arn:aws:s3:::BUCKET/secret/*"]}`, "BUCKET", bucket))
	return user
}

func internalDirRejected(t *testing.T, rec *httptest.ResponseRecorder, head bool) {
	t.Helper()
	code := rec.Header().Get(xMinIOErrCodeHeader)
	if !head {
		var resp APIErrorResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Errorf("HTTP %d with body %q: %v", rec.Code, rec.Body.String(), err)
			return
		}
		code = resp.Code
	}
	if rec.Code != http.StatusBadRequest || code != "XMinioInvalidObjectName" {
		t.Errorf("HTTP %d, code %q, want 400 XMinioInvalidObjectName: %s", rec.Code, code, rec.Body.String())
	}
}

type internalDirRequest struct {
	name, method, query, body string
	header                    http.Header
	// The name in the URL isn't authorized by itself.
	unauthorized bool
}

func internalDirRequests() []internalDirRequest {
	const upload = "uploadId=dXBsb2Fk"
	const retention = `<Retention xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Mode>GOVERNANCE</Mode><RetainUntilDate>2099-01-01T00:00:00Z</RetainUntilDate></Retention>`
	bypass := http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}}
	return []internalDirRequest{
		{name: "put", method: http.MethodPut, body: "replaced"},
		{name: "put-extract", method: http.MethodPut, header: http.Header{xhttp.AmzSnowballExtract: {"true"}}, body: "not an archive", unauthorized: true},
		{name: "get", method: http.MethodGet},
		{name: "head", method: http.MethodHead},
		{name: "get-version", method: http.MethodGet, query: "versionId=null"},
		{name: "attributes", method: http.MethodGet, query: "attributes", header: http.Header{xhttp.AmzObjectAttributes: {"ETag,ObjectSize"}}},
		{name: "select", method: http.MethodPost, query: "select&select-type=2", body: `<SelectObjectContentRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Expression>select * from S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>`},
		{name: "restore", method: http.MethodPost, query: "restore", body: `<RestoreRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Days>1</Days></RestoreRequest>`},
		{name: "lambda", method: http.MethodGet, query: "lambdaArn=arn:minio:s3-object-lambda::none:webhook"},
		{name: "get-acl", method: http.MethodGet, query: "acl", unauthorized: true},
		{name: "put-acl", method: http.MethodPut, query: "acl", header: http.Header{xhttp.AmzACL: {"private"}}, unauthorized: true},
		{name: "get-tagging", method: http.MethodGet, query: "tagging"},
		{name: "put-tagging", method: http.MethodPut, query: "tagging", body: `<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`},
		{name: "delete-tagging", method: http.MethodDelete, query: "tagging"},
		{name: "get-retention", method: http.MethodGet, query: "retention"},
		{name: "put-retention", method: http.MethodPut, query: "retention", header: bypass, body: retention},
		{name: "get-legal-hold", method: http.MethodGet, query: "legal-hold"},
		{name: "put-legal-hold", method: http.MethodPut, query: "legal-hold", body: `<LegalHold xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>ON</Status></LegalHold>`},
		{name: "copy", method: http.MethodPut, header: http.Header{xhttp.AmzCopySource: {"BUCKET/plain"}}},
		{name: "initiate", method: http.MethodPost, query: "uploads"},
		{name: "part", method: http.MethodPut, query: "partNumber=1&" + upload, body: "part"},
		{name: "part-copy", method: http.MethodPut, query: "partNumber=1&" + upload, header: http.Header{xhttp.AmzCopySource: {"BUCKET/plain"}}},
		{name: "list-parts", method: http.MethodGet, query: upload},
		{name: "complete", method: http.MethodPost, query: upload, body: `<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>x</ETag></Part></CompleteMultipartUpload>`},
		{name: "abort", method: http.MethodDelete, query: upload},
		{name: "delete-version", method: http.MethodDelete, query: "versionId=null", header: bypass},
		{name: "delete", method: http.MethodDelete, header: bypass},
	}
}

func execInternalDirTest(t *testing.T, test func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials)) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket) // enables versioning and object lock
		internalDirPut(t, obj, bucket, internalDirMarker, "original", map[string]string{
			"x-amz-meta-owner":             "admin",
			xhttp.AmzObjectTagging:         "class=protected",
			"x-amz-object-lock-legal-hold": "OFF",
		})
		internalDirPut(t, obj, bucket, "plain", "plain", nil)
		user := internalDirUser(t, bucket)
		t.Run(instance, func(t *testing.T) { test(t, obj, bucket, router, user) })
	}})
}

// TestAPIInternalDirObjectNamePath covers all requests with the name in the URL.
func TestAPIInternalDirObjectNamePath(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		for _, tc := range internalDirRequests() {
			t.Run(tc.name, func(t *testing.T) {
				want := internalDirState(t, obj, bucket)
				header := tc.header.Clone()
				if src := header.Get(xhttp.AmzCopySource); src != "" {
					header.Set(xhttp.AmzCopySource, strings.ReplaceAll(src, "BUCKET", bucket))
				}
				do := func(path string, cred auth.Credentials) *httptest.ResponseRecorder {
					return mpReplicaDo(t, router, tc.method, "/"+bucket+path+"?"+tc.query, []byte(tc.body), header, cred)
				}
				if rec := do("/"+internalDirMarker, user); !tc.unauthorized && rec.Code != http.StatusForbidden {
					t.Errorf("the policy doesn't deny %s: HTTP %d: %s", internalDirMarker, rec.Code, rec.Body.String())
				}
				head := tc.method == http.MethodHead
				for _, path := range []string{
					"/" + internalDirName,
					"//" + internalDirName,
					"/secret%5F%5FXLDIR%5F%5F",
					"/%73ecret__%58LDIR__",
				} {
					internalDirRejected(t, do(path, user), head)
					if got := internalDirState(t, obj, bucket); got != want {
						t.Fatalf("%s changed\n%s\nto\n%s", path, want, got)
					}
				}
				// The owner is not subject to policies, but has to use the same
				// names. The response doesn't depend on the existence.
				internalDirRejected(t, do("/"+internalDirName, globalActiveCred), head)
				internalDirRejected(t, do("/missing"+globalDirSuffix, user), head)
				if got := internalDirState(t, obj, bucket); got != want {
					t.Fatalf("changed\n%s\nto\n%s", want, got)
				}
			})
		}
	})
}

// TestAPIInternalDirObjectNameAuth covers the ways to authenticate other than
// signed headers.
func TestAPIInternalDirObjectNameAuth(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		want := internalDirState(t, obj, bucket)
		for name, sign := range map[string]func(*http.Request) error{
			"anonymous":    func(*http.Request) error { return nil },
			"presigned-v4": func(r *http.Request) error { return preSignV4(r, user.AccessKey, user.SecretKey, 60) },
			"presigned-v2": func(r *http.Request) error { return preSignV2(r, user.AccessKey, user.SecretKey, 60) },
			"signed-v2":    func(r *http.Request) error { return signRequestV2(r, user.AccessKey, user.SecretKey) },
		} {
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete} {
				t.Run(name+"/"+method, func(t *testing.T) {
					do := func(object string) *httptest.ResponseRecorder {
						req := httptest.NewRequest(method, "/"+bucket+"/"+object, strings.NewReader(""))
						if err := sign(req); err != nil {
							t.Fatal(err)
						}
						rec := httptest.NewRecorder()
						router.ServeHTTP(rec, req)
						return rec
					}
					if rec := do(internalDirMarker); rec.Code != http.StatusForbidden {
						t.Errorf("the policy doesn't deny %s: HTTP %d: %s", internalDirMarker, rec.Code, rec.Body.String())
					}
					internalDirRejected(t, do(internalDirName), method == http.MethodHead)
					if got := internalDirState(t, obj, bucket); got != want {
						t.Fatalf("changed\n%s\nto\n%s", want, got)
					}
				})
			}
		}
	})
}

// TestInternalDirObjectNameMiddleware covers virtual-host style requests, and
// that requests for the server itself are not affected.
func TestInternalDirObjectNameMiddleware(t *testing.T) {
	domains := globalDomainNames
	globalDomainNames = []string{"s3.example.com"}
	defer func() { globalDomainNames = domains }()
	h := setRequestValidityMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))
	for _, tc := range []struct {
		host, path string
		want       int
	}{
		{"bucket.s3.example.com", "/foo" + globalDirSuffix, http.StatusBadRequest},
		{"bucket.s3.example.com", "/dir/foo%5F%5FXLDIR__", http.StatusBadRequest},
		{"bucket.s3.example.com:9000", "/" + globalDirSuffix, http.StatusBadRequest},
		{"bucket.s3.example.com", "/foo/", http.StatusOK},
		{"localhost", "/bucket/dir/foo" + globalDirSuffix, http.StatusBadRequest},
		{"localhost", "/bucket/dir/foo/", http.StatusOK},
		{"localhost", adminPathPrefix + "/v3/heal/bucket/foo" + globalDirSuffix, http.StatusOK},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Host = tc.host
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.want {
			t.Errorf("%s%s: HTTP %d, want %d", tc.host, tc.path, rec.Code, tc.want)
		}
	}
}

func TestAPIInternalDirObjectNameCopySource(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		uploadID := mpReplicaInit(t, router, bucket, "upload", "", nil, user)
		want := internalDirState(t, obj, bucket)
		copyFrom := func(target, source string) *httptest.ResponseRecorder {
			return mpReplicaDo(t, router, http.MethodPut, target, nil, http.Header{xhttp.AmzCopySource: {source}}, user)
		}
		for name, target := range map[string]string{
			"object": getPutObjectURL("", bucket, "copied"),
			"part":   getCopyObjectPartURL("", bucket, "upload", uploadID, "1"),
		} {
			t.Run(name, func(t *testing.T) {
				if rec := copyFrom(target, bucket+"/"+internalDirMarker); rec.Code != http.StatusForbidden {
					t.Errorf("the policy doesn't deny %s: HTTP %d: %s", internalDirMarker, rec.Code, rec.Body.String())
				}
				for _, object := range []string{
					internalDirName,
					"/" + internalDirName,
					"secret%5F%5FXLDIR%5F%5F",
					internalDirName + "?versionId=null",
					"missing" + globalDirSuffix,
				} {
					internalDirRejected(t, copyFrom(target, bucket+"/"+object), false)
					internalDirRejected(t, copyFrom(target, "/"+bucket+"/"+object), false)
				}
				// Copying an object cleans names with a leading slash.
				for _, object := range []string{"/" + internalDirName + "/.", "/x/../" + internalDirName, "/x/%2E%2E/" + internalDirName} {
					if rec := copyFrom(target, bucket+"/"+object); rec.Code != http.StatusBadRequest {
						t.Errorf("source %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
					}
				}
				if got := internalDirState(t, obj, bucket); got != want {
					t.Fatalf("changed\n%s\nto\n%s", want, got)
				}
			})
		}
	})
}

func TestAPIInternalDirObjectNameMultiDelete(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		keys := []string{"other", "folder/", "other" + globalDirSuffix + "/nested", "last"}
		want := internalDirState(t, obj, bucket)
		for _, key := range keys {
			internalDirPut(t, obj, bucket, key, "data", nil)
		}
		rejected := []string{internalDirName, "/" + internalDirName, "/" + internalDirName + "/.", "missing" + globalDirSuffix}
		var request DeleteObjectsRequest
		// The other objects are before, between and after the rejected ones.
		for i, key := range keys {
			request.Objects = append(request.Objects,
				ObjectToDelete{ObjectV: ObjectV{ObjectName: key}},
				ObjectToDelete{ObjectV: ObjectV{ObjectName: rejected[i], VersionID: []string{"", nullVersionID}[i%2]}})
		}
		request.Objects = append(request.Objects, ObjectToDelete{ObjectV: ObjectV{ObjectName: internalDirMarker}})
		body, err := xml.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		rec := mpReplicaDo(t, router, http.MethodPost, getMultiDeleteObjectURL("", bucket), body, nil, user)
		var resp DeleteObjectsResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &resp); rec.Code != http.StatusOK || err != nil {
			t.Fatalf("HTTP %d: %s: %v", rec.Code, rec.Body.String(), err)
		}
		var invalid, denied []string
		for _, e := range resp.Errors {
			switch e.Code {
			case "XMinioInvalidObjectName":
				invalid = append(invalid, e.Key)
			case "AccessDenied":
				denied = append(denied, e.Key)
			}
		}
		if len(resp.DeletedObjects) != len(keys) || len(resp.Errors) != len(rejected)+1 {
			t.Errorf("%d deleted, %d failed: %s", len(resp.DeletedObjects), len(resp.Errors), rec.Body.String())
		}
		if want := []string{internalDirName, internalDirName, internalDirName, "missing" + globalDirSuffix}; !slices.Equal(invalid, want) {
			t.Errorf("rejected %q, want %q", invalid, want)
		}
		if !slices.Equal(denied, []string{internalDirMarker}) {
			t.Errorf("denied %q", denied)
		}
		for _, key := range keys {
			if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Errorf("%s is not deleted: %v", key, err)
			}
		}
		got := internalDirState(t, obj, bucket)
		if marker, _, _ := strings.Cut(want, " objects="); !strings.HasPrefix(got, marker) {
			t.Errorf("changed\n%s\nto\n%s", want, got)
		}
	})
}

// internalDirPost is a browser upload with exactly the given key.
func internalDirPost(t *testing.T, router http.Handler, bucket, key, filename string, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	now := UTCNow()
	credential := getCredentialString(cred.AccessKey, "us-east-1", now)
	document := fmt.Sprintf(`{"expiration":%q,"conditions":[{"bucket":%q},["starts-with","$key",""],{"x-amz-credential":%q},{"x-amz-date":%q},{"x-amz-algorithm":"AWS4-HMAC-SHA256"}]}`,
		now.Add(time.Minute).Format(iso8601TimeFormat), bucket, credential, now.Format(iso8601DateFormat))
	encoded := base64.StdEncoding.EncodeToString([]byte(document))
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for _, field := range [][2]string{
		{"key", key},
		{"policy", encoded},
		{"x-amz-credential", credential},
		{"x-amz-signature", postPresignSignatureV4(encoded, now, cred.SecretKey, "us-east-1")},
		{"x-amz-date", now.Format(iso8601DateFormat)},
		{"x-amz-algorithm", "AWS4-HMAC-SHA256"},
	} {
		if err := w.WriteField(field[0], field[1]); err != nil {
			t.Fatal(err)
		}
	}
	file, err := w.CreateFormFile("file", filename)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(file, "posted"); err != nil {
		t.Fatal(err)
	}
	if err = w.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+bucket, &body)
	req.Header.Set("Content-Type", w.FormDataContentType())
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

func TestAPIInternalDirObjectNamePostPolicy(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		want := internalDirState(t, obj, bucket)
		unchanged := func(t *testing.T) {
			t.Helper()
			if got := internalDirState(t, obj, bucket); got != want {
				t.Fatalf("changed\n%s\nto\n%s", want, got)
			}
		}
		t.Run("form", func(t *testing.T) {
			if rec := internalDirPost(t, router, bucket, internalDirMarker, "file", user); rec.Code != http.StatusForbidden {
				t.Errorf("the policy doesn't deny %s: HTTP %d: %s", internalDirMarker, rec.Code, rec.Body.String())
			}
			for _, tc := range [][2]string{
				{internalDirName, "file"},
				{"/" + internalDirName, "file"},
				{"/" + internalDirName + "/.", "file"},
				{"secret${filename}", globalDirSuffix},
				{"missing" + globalDirSuffix, "file"},
			} {
				internalDirRejected(t, internalDirPost(t, router, bucket, tc[0], tc[1], user), false)
				unchanged(t)
			}
		})
		t.Run("fan-out", func(t *testing.T) {
			fanOut := func(list string) *httptest.ResponseRecorder {
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, fanOutAuthRequest(t, bucket, "upload", "v4", user, []fanOutAuthField{{"x-minio-fanout-list", list}}))
				return rec
			}
			if rec := fanOut(`{"key":"secret/"}`); rec.Code != http.StatusForbidden {
				t.Errorf("the policy doesn't deny %s: HTTP %d: %s", internalDirMarker, rec.Code, rec.Body.String())
			}
			for _, list := range []string{
				`{"key":"first"}{"key":"` + internalDirName + `"}{"key":"last"}`,
				`{"key":"secret\u005f_XLDIR__"}`,
				`{"key":"missing` + globalDirSuffix + `"}`,
			} {
				internalDirRejected(t, fanOut(list), false)
				unchanged(t)
			}
		})
	})
}

func TestAPIInternalDirObjectNameExtract(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		// Larger entries are not written concurrently.
		large := strings.Repeat("large", 100<<10)
		for _, tc := range []struct{ name, entry, content, prefix string }{
			{"small", internalDirName, "extracted", ""},
			{"large", internalDirName, large, ""},
			{"unclean", "./x/../" + internalDirName + "/.", "extracted", ""},
			{"suffix-only", globalDirSuffix, "extracted", "dir"},
			{"nested-prefix", "secret" + globalDirSuffix, "extracted", "dir"},
			{"missing", "missing" + globalDirSuffix, "extracted", ""},
		} {
			for _, ignore := range []string{"", "true"} {
				t.Run(tc.name+"/ignore-errors="+ignore, func(t *testing.T) {
					want := internalDirState(t, obj, bucket)
					marker, _, _ := strings.Cut(want, " objects=")
					other := fmt.Sprintf("%s-%s-other", tc.name, ignore)
					archive := extractTestArchive(t, []extractTestEntry{
						{name: tc.entry, content: []byte(tc.content)},
						{name: other, content: []byte("other")},
					})
					rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"), archive, http.Header{
						xhttp.AmzSnowballExtract:                                 {"true"},
						http.CanonicalHeaderKey(xhttp.MinIOSnowballPrefix):       {tc.prefix},
						http.CanonicalHeaderKey(xhttp.MinIOSnowballIgnoreErrors): {ignore},
					}, user)
					if ignore == "" {
						internalDirRejected(t, rec, false)
					} else {
						if rec.Code != http.StatusOK {
							t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
						}
						replicaRepairContent(t, obj, bucket, pathJoin(tc.prefix, other), "", "other")
					}
					if got := internalDirState(t, obj, bucket); !strings.HasPrefix(got, marker) {
						t.Fatalf("changed\n%s\nto\n%s", want, got)
					}
					for _, name := range []string{"missing/", "dir/secret/"} {
						if _, err := obj.GetObjectInfo(t.Context(), bucket, name, ObjectOptions{}); !isErrObjectNotFound(err) {
							t.Errorf("%s was created: %v", name, err)
						}
					}
				})
			}
		}
	})
}

// TestAPIInternalDirObjectNameForceDelete covers force deletes, which don't
// translate names. Hence other names can also refer to the stored data.
func TestAPIInternalDirObjectNameForceDelete(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		user := internalDirUser(t, bucket)
		for _, name := range []string{internalDirMarker, "outer/inner/", "outer/object", "outer" + globalDirSuffix + "/nested"} {
			internalDirPut(t, obj, bucket, name, "original", nil)
		}
		want := internalDirState(t, obj, bucket)
		force := func(object, value string) *httptest.ResponseRecorder {
			return mpReplicaDo(t, router, http.MethodDelete, "/"+bucket+"/"+object, nil,
				http.Header{http.CanonicalHeaderKey(xhttp.MinIOForceDelete): {value}}, user)
		}
		for _, object := range []string{
			internalDirName,
			internalDirName + "/",
			internalDirName + "/" + xlStorageFormatFile,
			"secret%5F_XLDIR__/" + xlStorageFormatFile + "/",
			"/" + internalDirName + "/",
			"missing" + globalDirSuffix + "/",
		} {
			for _, value := range []string{"true", "1", "T"} {
				t.Run(instance+"/"+object+"="+value, func(t *testing.T) {
					internalDirRejected(t, force(object, value), false)
					if got := internalDirState(t, obj, bucket); got != want {
						t.Fatalf("changed\n%s\nto\n%s", want, got)
					}
				})
			}
		}
		t.Run(instance+"/allowed", func(t *testing.T) {
			// Without force, names that only contain the suffix are ordinary.
			if rec := force("outer"+globalDirSuffix+"/nested", "false"); rec.Code != http.StatusNoContent {
				t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if rec := force("outer/", "true"); rec.Code != http.StatusNoContent {
				t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
			}
			for _, name := range []string{"outer/inner/", "outer/object", "outer" + globalDirSuffix + "/nested"} {
				if _, err := obj.GetObjectInfo(t.Context(), bucket, name, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Errorf("%s is not deleted: %v", name, err)
				}
			}
			replicaRepairContent(t, obj, bucket, internalDirMarker, "", "original")
		})
	}})
}

// TestAPIInternalDirObjectNameAllowed verifies that directory objects and
// similar names keep working, and are different objects.
func TestAPIInternalDirObjectNameAllowed(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		do := func(method, object, body string, header http.Header) *httptest.ResponseRecorder {
			return mpReplicaDo(t, router, method, "/"+bucket+"/"+(&url.URL{Path: object}).EscapedPath(), []byte(body), header, user)
		}
		objects := []string{
			"foo/", "foo", "foo" + globalDirSuffix + "/", "foo" + globalDirSuffix + "/nested", "foo" + globalDirSuffix + "bar",
			"foo" + globalDirSuffix + ".txt", "foo__xldir__", "FOO__XLDIR_", "foo%5F%5FXLDIR%5F%5F", globalDirSuffix + "/foo", "dir/foo/",
		}
		for _, object := range objects {
			if rec := do(http.MethodPut, object, "content of "+object, nil); rec.Code != http.StatusOK {
				t.Errorf("put %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
			}
		}
		for i, object := range objects {
			if rec := do(http.MethodGet, object, "", nil); rec.Code != http.StatusOK || rec.Body.String() != "content of "+object {
				t.Errorf("get %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
			}
			if rec := do(http.MethodHead, object, "", nil); rec.Code != http.StatusOK {
				t.Errorf("head %s: HTTP %d", object, rec.Code)
			}
			copied := fmt.Sprintf("copy-%d/", i)
			if rec := do(http.MethodPut, copied, "", http.Header{xhttp.AmzCopySource: {bucket + "/" + url.PathEscape(object)}}); rec.Code != http.StatusOK {
				t.Errorf("copy %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
			}
			replicaRepairContent(t, obj, bucket, copied, "", "content of "+object)
		}
		// Deleting one doesn't affect the others.
		for i, object := range objects {
			if rec := do(http.MethodDelete, object, "", nil); rec.Code != http.StatusNoContent {
				t.Errorf("delete %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
			}
			for j, other := range objects {
				want := http.StatusOK
				if j <= i {
					want = http.StatusNotFound
				}
				if rec := do(http.MethodGet, other, "", nil); rec.Code != want {
					t.Errorf("%s after deleting %s: HTTP %d, want %d", other, object, rec.Code, want)
				}
			}
		}

		// Data that earlier releases stored with the internal name.
		internalDirPut(t, obj, bucket, "legacy"+globalDirSuffix, "legacy", nil)
		if rec := do(http.MethodGet, "legacy/", "", nil); rec.Code != http.StatusOK || rec.Body.String() != "legacy" {
			t.Errorf("legacy/: HTTP %d: %s", rec.Code, rec.Body.String())
		}

		// Listing with the internal name doesn't return the directory object.
		for _, query := range []string{"prefix=", "list-type=2&prefix=", "versions&prefix="} {
			for _, prefix := range []string{internalDirName, internalDirName + "/"} {
				rec := mpReplicaDo(t, router, http.MethodGet, "/"+bucket+"?"+query+prefix, nil, nil, user)
				if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "<Key>") {
					t.Errorf("list %s%s: HTTP %d: %s", query, prefix, rec.Code, rec.Body.String())
				}
			}
		}
	})
}

// TestAPIInternalDirObjectNameListing covers listing a single key, which looks
// up the prefix as an object first.
func TestAPIInternalDirObjectNameListing(t *testing.T) {
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, user auth.Credentials) {
		type listing struct {
			XMLName  xml.Name
			Contents []struct{ Key, ETag string }
			Version  []struct{ Key, ETag string }
		}
		list := func(t *testing.T, kind, prefix string, maxKeys, want int, cred auth.Credentials) (keys []string) {
			t.Helper()
			rec := mpReplicaDo(t, router, http.MethodGet, fmt.Sprintf("/%s?%s&max-keys=%d&prefix=%s", bucket, kind, maxKeys, url.QueryEscape(prefix)), nil, nil, cred)
			if rec.Code != want {
				t.Errorf("%s prefix=%s max-keys=%d: HTTP %d, want %d: %s", kind, prefix, maxKeys, rec.Code, want, rec.Body.String())
			}
			if rec.Code != http.StatusOK {
				return nil
			}
			var res listing
			if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil {
				t.Fatal(err)
			}
			for _, o := range append(res.Contents, res.Version...) {
				keys = append(keys, o.Key)
			}
			return keys
		}
		const v1, v2, v2m, versions = "encoding-type=url", "list-type=2", "list-type=2&metadata=true", "versions"
		kinds := []string{v1, v2, v2m, versions, v1 + "&delimiter=/", v2 + "&delimiter=/"}

		// The folder is not in the prefixes that this user may list.
		setTaggingTestPolicy(t, bucket, user, strings.ReplaceAll(`
			{"Effect":"Allow","Action":["s3:ListBucket","s3:ListBucketVersions"],"Resource":["arn:aws:s3:::BUCKET"],"Condition":{"StringLike":{"s3:prefix":["secret_*","missing_*"]}}}`, "BUCKET", bucket))
		for _, kind := range kinds {
			t.Run("restricted/"+kind, func(t *testing.T) {
				for _, prefix := range []string{"secret", internalDirMarker} {
					list(t, kind, prefix, 1, http.StatusForbidden, user)
				}
				for _, prefix := range []string{internalDirName, "secret__XLD", internalDirName + "/", internalDirName + "/x", "missing" + globalDirSuffix} {
					for _, maxKeys := range []int{1, 2, 1000} {
						if keys := list(t, kind, prefix, maxKeys, http.StatusOK, user); len(keys) != 0 {
							t.Errorf("prefix=%s max-keys=%d returned %q", prefix, maxKeys, keys)
						}
					}
				}
			})
		}

		for _, object := range []string{"both", "both/", "folder/", "similar" + globalDirSuffix + "/", "similar" + globalDirSuffix + ".txt"} {
			internalDirPut(t, obj, bucket, object, object, nil)
		}
		for _, kind := range []string{v1, v2, v2m, versions} {
			t.Run("allowed/"+kind, func(t *testing.T) {
				for prefix, want := range map[string]string{
					"":                                "both",
					"bo":                              "both",
					"both":                            "both",
					"both/":                           "both/",
					"fold":                            "folder/",
					"folder":                          "folder/",
					"folder/":                         "folder/",
					"plain":                           "plain",
					"similar" + globalDirSuffix:       "similar" + globalDirSuffix + ".txt",
					"similar" + globalDirSuffix + "/": "similar" + globalDirSuffix + "/",
				} {
					if keys := list(t, kind, prefix, 1, http.StatusOK, globalActiveCred); !slices.Equal(keys, []string{want}) {
						t.Errorf("prefix=%s returned %q, want %q", prefix, keys, want)
					}
				}
				if keys := list(t, kind, "none", 1, http.StatusOK, globalActiveCred); len(keys) != 0 {
					t.Errorf("prefix=none returned %q", keys)
				}
			})
		}
	})
}

// TestAPIInternalDirObjectNameReplication replicates a directory object and its
// deletion to a target that rejects internal names.
func TestAPIInternalDirObjectNameReplication(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, source string, router http.Handler, cred auth.Credentials, t *testing.T) {
		ctx := t.Context()
		target := getRandomBucketName()
		if err := obj.MakeBucket(ctx, target, MakeBucketOptions{VersioningEnabled: true}); err != nil {
			t.Fatal(err)
		}
		replicaRepairBucket(t, source)
		replicaRepairBucket(t, target)
		monitor, targets := globalBucketMonitor, globalBucketTargetSys
		globalBucketMonitor = bandwidth.NewMonitor(ctx, 1)
		globalBucketTargetSys = &BucketTargetSys{hc: make(map[string]epHealth)}
		defer func() { globalBucketMonitor, globalBucketTargetSys = monitor, targets }()
		server := httptest.NewServer(router)
		defer server.Close()
		client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
			Creds: credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""), Region: globalSite.Region(),
		})
		if err != nil {
			t.Fatal(err)
		}
		const arn = "arn:minio:replication::internal-dir:target"
		tgt := &TargetClient{Client: client, Bucket: target, ARN: arn}

		internalDirPut(t, obj, source, "folder/", "folder", nil)
		oi, err := obj.GetObjectInfo(ctx, source, "folder/", ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		got := ReplicateObjectInfo{
			Name: oi.Name, Bucket: source, VersionID: oi.VersionID, ETag: oi.ETag, Size: oi.Size,
			ActualSize: oi.Size, ModTime: oi.ModTime, OpType: replication.ObjectReplicationType,
		}.replicateObject(ctx, obj, tgt)
		if got.Err != nil || got.ReplicationStatus != replication.Completed {
			t.Fatalf("%s: status %q, error %v", instance, got.ReplicationStatus, got.Err)
		}
		replicaRepairContent(t, obj, target, "folder/", "", "folder")

		deleted, errs := obj.DeleteObjects(ctx, source, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: "folder/", VersionID: nullVersionID}}}, ObjectOptions{})
		if errs[0] != nil {
			t.Fatal(errs[0])
		}
		deleted[0].ReplicationState = ReplicationState{PurgeTargets: map[string]VersionPurgeStatusType{arn: replication.VersionPurgePending}}
		purge := DeletedObjectReplicationInfo{DeletedObject: deleted[0], Bucket: source, OpType: replication.DeleteReplicationType}
		if got := replicateDeleteToTarget(ctx, purge, tgt); got.Err != nil || got.VersionPurgeStatus != replication.VersionPurgeComplete {
			t.Fatalf("%s: delete: status %q, error %v", instance, got.VersionPurgeStatus, got.Err)
		}
		if _, err := obj.GetObjectInfo(ctx, target, "folder/", ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Errorf("%s: folder/ is not deleted: %v", instance, err)
		}
	}})
}

// TestAPIInternalDirObjectNameBatchReplicate covers objects that a batch job
// copies from another server, which can use the internal name for an object that
// is not a directory object.
func TestAPIInternalDirObjectNameBatchReplicate(t *testing.T) {
	const content = "replicated"
	source := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(xhttp.ETag, r.Header.Get("If-Match"))
		w.Header().Set(xhttp.LastModified, UTCNow().Format(http.TimeFormat))
		io.WriteString(w, content)
	}))
	defer source.Close()
	core, err := minio.NewCore(strings.TrimPrefix(source.URL, "http://"), &minio.Options{
		Creds: credentials.NewStaticV4("access", "secretkey", ""), Region: "us-east-1",
	})
	if err != nil {
		t.Fatal(err)
	}
	execInternalDirTest(t, func(t *testing.T, obj ObjectLayer, bucket string, _ http.Handler, _ auth.Credentials) {
		replicate := func(prefix, name, etag string, deleteMarker bool) error {
			job := &BatchJobReplicateV1{
				Source: BatchJobReplicateSource{Type: BatchJobReplicateResourceS3, Bucket: "remote"},
				Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: bucket, Prefix: prefix},
			}
			return job.ReplicateFromSource(t.Context(), obj, core, ObjectInfo{
				Bucket: "remote", Name: name, ETag: etag, Size: int64(len(content)), ModTime: UTCNow(), DeleteMarker: deleteMarker,
			}, false)
		}
		const single, multi = "d41d8cd98f00b204e9800998ecf8427e", "d41d8cd98f00b204e9800998ecf8427e-1"
		internalDirPut(t, obj, bucket, "dir/"+internalDirMarker, "original", nil)
		want := internalDirState(t, obj, bucket)
		for _, tc := range []struct {
			name, prefix, object, etag string
			deleteMarker               bool
		}{
			{name: "single", object: internalDirName, etag: single},
			{name: "multipart", object: internalDirName, etag: multi},
			{name: "delete-marker", object: internalDirName, deleteMarker: true},
			{name: "prefix", prefix: "dir", object: internalDirName, etag: single},
			{name: "unclean", prefix: "dir", object: "x/../" + internalDirName + "/.", etag: single},
			{name: "missing", object: "missing" + globalDirSuffix, etag: single},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var invalid ObjectNameInvalid
				if err := replicate(tc.prefix, tc.object, tc.etag, tc.deleteMarker); !errors.As(err, &invalid) {
					t.Errorf("got error %v, want an invalid object name", err)
				}
				if got := internalDirState(t, obj, bucket); got != want {
					t.Errorf("changed\n%s\nto\n%s", want, got)
				}
				replicaRepairContent(t, obj, bucket, "dir/"+internalDirMarker, "", "original")
			})
		}
		for _, name := range []string{"folder/", "folder", "other" + globalDirSuffix + "/nested"} {
			for _, prefix := range []string{"", "to"} {
				if err := replicate(prefix, name, single, false); err != nil {
					t.Errorf("%s: %v", name, err)
					continue
				}
				replicaRepairContent(t, obj, bucket, pathJoin(prefix, name), "", content)
			}
		}
	})
}

// internalDirFTP logs in and returns functions to send a command, and to send
// one that transfers data.
func internalDirFTP(t *testing.T, endpoint, accessKey, secretKey string) (cmd func(string) (int, string), transfer func(string, string) (int, string)) {
	t.Helper()
	driver := &ftpDriver{endpoint: endpoint}
	server, err := ftp.NewServer(&ftp.Options{
		Driver: driver, Auth: driver, Perm: ftp.NewSimplePerm("nobody", "nobody"), Logger: &ftp.DiscardLogger{},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = conn.SetDeadline(time.Now().Add(testDefaultTimeout)); err != nil {
		t.Fatal(err)
	}
	control := textproto.NewConn(conn)
	response := func() (int, string) {
		code, msg, err := control.ReadResponse(0)
		if err != nil {
			t.Fatal(err)
		}
		return code, msg
	}
	cmd = func(line string) (int, string) {
		if err := control.PrintfLine("%s", line); err != nil {
			t.Fatal(err)
		}
		return response()
	}
	response()
	cmd("USER " + accessKey)
	if code, msg := cmd("PASS " + secretKey); code != 230 {
		t.Fatalf("login: %d %s", code, msg)
	}
	transfer = func(line, send string) (int, string) {
		_, msg := cmd("EPSV")
		var port int
		if _, err := fmt.Sscanf(msg[strings.LastIndex(msg, "(")+1:], "|||%d|", &port); err != nil {
			t.Fatalf("EPSV: %q: %v", msg, err)
		}
		data, err := net.DialTimeout("tcp4", fmt.Sprintf("127.0.0.1:%d", port), 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer data.Close()
		code, msg := cmd(line)
		if code >= 400 {
			return code, msg
		}
		var received []byte
		if send != "" {
			if _, err = io.WriteString(data, send); err != nil {
				t.Fatal(err)
			}
			data.Close()
		} else if received, err = io.ReadAll(bufio.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		code, _ = response()
		return code, string(received)
	}
	return cmd, transfer
}

func TestFTPAndSFTPInternalDirObjectName(t *testing.T) {
	c := &check{t, "ErasureSD"}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })
	ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
	defer cancel()
	bucket := getRandomBucketName()
	if err := suite.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	obj := newObjectLayerFn()
	internalDirPut(t, obj, bucket, internalDirMarker, "original", map[string]string{"x-amz-meta-owner": "admin"})
	want := internalDirState(t, obj, bucket)
	unchanged := func(t *testing.T) {
		t.Helper()
		if got := internalDirState(t, obj, bucket); got != want {
			t.Fatalf("changed\n%s\nto\n%s", want, got)
		}
	}

	accessKey, secretKey := mustGenerateCredentials(c)
	if err := suite.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled); err != nil {
		t.Fatal(err)
	}
	policy := strings.ReplaceAll(`{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:*"],"Resource":["arn:aws:s3:::BUCKET","arn:aws:s3:::BUCKET/*"]},
		{"Effect":"Deny","Action":["s3:*"],"Resource":["arn:aws:s3:::BUCKET/secret/*"]}]}`, "BUCKET", bucket)
	if err := suite.adm.AddCannedPolicy(ctx, "internal-dir", []byte(policy)); err != nil {
		t.Fatal(err)
	}
	if _, err := suite.adm.AttachPolicy(ctx, madmin.PolicyAssociationReq{Policies: []string{"internal-dir"}, User: accessKey}); err != nil {
		t.Fatal(err)
	}

	internal, folder := "/"+bucket+"/"+internalDirName, "/"+bucket+"/new"
	t.Run("SFTP", func(t *testing.T) {
		driver := &sftpDriver{
			endpoint:    suite.endpoint,
			uploadCtx:   ctx,
			writeBudget: &sftpWriteBudget{limit: sftpConnectionBufferLimit},
			permissions: &ssh.Permissions{CriticalOptions: map[string]string{"AccessKey": accessKey, "SecretKey": secretKey}},
		}
		read := sftp.NewRequest("Get", internal)
		read.Flags = 1 // SSH_FXF_READ
		if _, err := driver.Fileread(read); minio.ToErrorResponse(err).StatusCode != http.StatusBadRequest {
			t.Errorf("get: %v", err)
		}
		if _, err := driver.Filelist(sftp.NewRequest("Stat", internal)); minio.ToErrorResponse(err).StatusCode != http.StatusBadRequest {
			t.Errorf("stat: %v", err)
		}
		if err := driver.Filecmd(sftp.NewRequest("Remove", internal)); minio.ToErrorResponse(err).Code != "XMinioInvalidObjectName" {
			t.Errorf("remove: %v", err)
		}
		unchanged(t)
		write := sftp.NewRequest("Put", internal)
		write.Flags = 2 // SSH_FXF_WRITE
		w, err := driver.Filewrite(write)
		if err != nil {
			t.Fatal(err)
		}
		_, werr := w.WriteAt([]byte("replaced"), 0)
		if err := w.(io.Closer).Close(); err == nil && werr == nil {
			t.Error("put succeeded")
		}
		unchanged(t)
		// These add a slash, so they are about another directory.
		if files, err := driver.Filelist(sftp.NewRequest("List", internal)); err != nil || len(files.(listerAt)) != 0 {
			t.Errorf("list: %v, %v", files, err)
		}
		if err := driver.Filecmd(sftp.NewRequest("Rmdir", internal)); err != nil {
			t.Errorf("rmdir: %v", err)
		}
		unchanged(t)

		if err := driver.Filecmd(sftp.NewRequest("Mkdir", folder)); err != nil {
			t.Errorf("mkdir: %v", err)
		}
		files, err := driver.Filelist(sftp.NewRequest("List", "/"+bucket))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(files.(listerAt), func(fi os.FileInfo) bool { return fi.Name() == "new" && fi.IsDir() }) {
			t.Error("the new directory is not listed")
		}
		if err := driver.Filecmd(sftp.NewRequest("Rmdir", folder)); err != nil {
			t.Errorf("rmdir: %v", err)
		}
	})
	t.Run("FTP", func(t *testing.T) {
		cmd, transfer := internalDirFTP(t, suite.endpoint, accessKey, secretKey)
		for _, line := range []string{"SIZE " + internal, "DELE " + internal} {
			if code, msg := cmd(line); code < 400 {
				t.Errorf("%s: %d %s", line, code, msg)
			}
			unchanged(t)
		}
		if code, msg := transfer("RETR "+internal, ""); code < 400 || strings.Contains(msg, "original") {
			t.Errorf("RETR: %d %s", code, msg)
		}
		if code, msg := transfer("STOR "+internal, "replaced"); code < 400 {
			t.Errorf("STOR: %d %s", code, msg)
		}
		unchanged(t)
		cmd("RMD " + internal)
		unchanged(t)

		if code, msg := cmd("MKD " + folder); code != 257 {
			t.Errorf("MKD: %d %s", code, msg)
		}
		if _, err := obj.GetObjectInfo(ctx, bucket, "new/", ObjectOptions{}); err != nil {
			t.Error(err)
		}
		if code, msg := cmd("RMD " + folder); code != 250 {
			t.Errorf("RMD: %d %s", code, msg)
		}
		if code, msg := transfer("STOR "+folder+".txt", "stored"); code != 226 {
			t.Errorf("STOR: %d %s", code, msg)
		}
		if code, msg := transfer("RETR "+folder+".txt", ""); code != 226 || msg != "stored" {
			t.Errorf("RETR: %d %s", code, msg)
		}
	})
}
