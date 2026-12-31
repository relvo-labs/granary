// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	miniogo "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// repeatedHeaderSigners sign a request with every way to authenticate it. The
// signature covers repeated values joined with ",", as the server calculates it.
var repeatedHeaderSigners = []struct {
	name string
	v2   bool
	sign func(t *testing.T, r *http.Request, cred auth.Credentials)
}{
	{"v2", true, func(t *testing.T, r *http.Request, cred auth.Credentials) {
		if err := signRequestV2(r, cred.AccessKey, cred.SecretKey); err != nil {
			t.Fatal(err)
		}
	}},
	{"v2-presigned", true, func(t *testing.T, r *http.Request, cred auth.Credentials) {
		if err := preSignV2(r, cred.AccessKey, cred.SecretKey, 600); err != nil {
			t.Fatal(err)
		}
		r.Header.Del(xhttp.Expires) // added by preSignV2
	}},
	{"v4", false, func(t *testing.T, r *http.Request, cred auth.Credentials) {
		if r.Header.Get(xhttp.AmzContentSha256) == "" {
			r.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
		}
		if err := signRequestV4(r, cred.AccessKey, cred.SecretKey); err != nil {
			t.Fatal(err)
		}
	}},
	{"v4-presigned", false, func(t *testing.T, r *http.Request, _ auth.Credentials) {
		signSelectedV4(t, r, true, unsignedPayload, r.Header)
	}},
}

// readCountingBody counts the bytes a handler reads from the request body.
type readCountingBody struct {
	io.ReadCloser
	n int
}

func (b *readCountingBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += n
	return n, err
}

// repeatedHeaderDo sends r as a client would put it on the wire, so that the
// server parses the header names and values, and returns the bytes read of the
// body.
func repeatedHeaderDo(t *testing.T, router http.Handler, r *http.Request) (*httptest.ResponseRecorder, int) {
	t.Helper()
	var wire bytes.Buffer
	if err := r.Write(&wire); err != nil {
		t.Fatal(err)
	}
	parsed, err := http.ReadRequest(bufio.NewReader(&wire))
	if err != nil {
		t.Fatal(err)
	}
	body := &readCountingBody{ReadCloser: parsed.Body}
	parsed.Body = body
	defer body.Close()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, parsed)
	return rec, body.n
}

func repeatedHeaderRejected(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var response APIErrorResponse
	_ = xml.Unmarshal(rec.Body.Bytes(), &response) // fails if the request succeeded
	if rec.Code != http.StatusForbidden || response.Code != "SignatureDoesNotMatch" {
		t.Errorf("HTTP %d %s, want HTTP 403 SignatureDoesNotMatch", rec.Code, response.Code)
	}
}

// The value that is signed must be the one that is used (#256): V2 signs only
// the first Content-Type, and both versions sign repeated x-amz-* headers as one
// joined value, of which handlers read only the first part.
func TestAPISignedRepeatedHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPISignedRepeatedHeaders})
}

func testAPISignedRepeatedHeaders(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	zipListTestEnableKMS(t)
	objectLockTestBucket(bucket, true)
	for _, object := range []string{"source", "source,other"} {
		repairTagFixture(t, obj, bucket, object, "", true)
	}
	until := UTCNow().Add(time.Hour).Format(time.RFC3339)
	operations := map[string]func(object string) (method, target, body string){
		"put": func(object string) (string, string, string) {
			return http.MethodPut, getPutObjectURL("", bucket, object), "data"
		},
		"copy": func(object string) (string, string, string) {
			return http.MethodPut, getPutObjectURL("", bucket, object), ""
		},
		"multipart": func(object string) (string, string, string) {
			return http.MethodPost, getNewMultipartURL("", bucket, object), ""
		},
	}
	for _, tc := range []struct {
		name, first, second string
		extra               http.Header
		v2Only              bool // V4 signs and stores all values
		copyOnly            bool
	}{
		{name: xhttp.ContentType, first: "image/png", second: "text/html", v2Only: true},
		{name: xhttp.AmzObjectLockLegalHold, first: "OFF", second: "ON"},
		{name: xhttp.AmzObjectLockMode, first: "GOVERNANCE", second: "COMPLIANCE", extra: http.Header{xhttp.AmzObjectLockRetainUntilDate: {until}}},
		{name: xhttp.AmzServerSideEncryption, first: "AES256", second: "aws:kms"},
		{name: xhttp.AmzCopySource, first: "/" + bucket + "/source", second: "other", copyOnly: true},
		{name: xhttp.AmzMetadataDirective, first: "COPY", second: "REPLACE", copyOnly: true},
		{name: xhttp.AmzTagDirective, first: "COPY", second: "REPLACE", copyOnly: true},
	} {
		for operation, request := range operations {
			if tc.copyOnly && operation != "copy" {
				continue
			}
			for _, signer := range repeatedHeaderSigners {
				if tc.v2Only && !signer.v2 {
					continue
				}
				canonical := http.CanonicalHeaderKey(tc.name)
				lower, upper := strings.ToLower(tc.name), strings.ToUpper(tc.name)
				for name, variant := range map[string]struct {
					signed, sent http.Header
					allowed      bool
				}{
					"single":           {signed: http.Header{canonical: {tc.first}}, sent: http.Header{canonical: {tc.first}}, allowed: true},
					"single-lowercase": {signed: http.Header{canonical: {tc.first}}, sent: http.Header{lower: {tc.first}}, allowed: true},
					"same":             {signed: http.Header{canonical: {tc.first, tc.first}}, sent: http.Header{canonical: {tc.first, tc.first}}},
					"different":        {signed: http.Header{canonical: {tc.first, tc.second}}, sent: http.Header{canonical: {tc.first, tc.second}}},
					"split":            {signed: http.Header{canonical: {tc.first + "," + tc.second}}, sent: http.Header{canonical: {tc.first, tc.second}}},
					"letter-case":      {signed: http.Header{canonical: {tc.first, tc.second}}, sent: http.Header{upper: {tc.first}, lower: {tc.second}}},
					"empty-second":     {signed: http.Header{canonical: {tc.first, ""}}, sent: http.Header{canonical: {tc.first, ""}}},
				} {
					if name == "split" && canonical == xhttp.ContentType {
						variant.signed = http.Header{canonical: {tc.first}} // V2 signs only the first one
					}
					t.Run(strings.Join([]string{instance, operation, signer.name, tc.name, name}, "/"), func(t *testing.T) {
						object := strings.Join([]string{"repeated", operation, signer.name, lower, name}, "-")
						method, target, body := request(object)
						r, err := http.NewRequest(method, target, strings.NewReader(body))
						if err != nil {
							t.Fatal(err)
						}
						maps.Copy(r.Header, tc.extra.Clone())
						if operation == "copy" && canonical != xhttp.AmzCopySource {
							r.Header.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
						}
						maps.Copy(r.Header, variant.signed)
						signer.sign(t, r, cred)
						r.Header.Del(canonical)
						maps.Copy(r.Header, variant.sent)
						rec, read := repeatedHeaderDo(t, router, r)
						if variant.allowed {
							if rec.Code != http.StatusOK {
								t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
							}
							return
						}
						repeatedHeaderRejected(t, rec)
						if read != 0 {
							t.Errorf("read %d bytes of the body", read)
						}
						if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
							t.Errorf("rejected request stored %v", got)
						}
						mpReplicaAssertNoUpload(t, obj, bucket, object)
					})
				}
			}
		}
	}

	// The signature of a chunked upload is verified separately.
	for name, holds := range map[string][]string{"single": {"OFF"}, "same": {"OFF", "OFF"}, "different": {"OFF", "ON"}} {
		t.Run(instance+"/put-chunked/"+name, func(t *testing.T) {
			object := "chunked-" + name
			rec := folderMarkerPutChunked(t, router, bucket, object, "data", 4, http.Header{xhttp.AmzObjectLockLegalHold: holds}, cred)
			if len(holds) == 1 {
				if rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
				}
				return
			}
			repeatedHeaderRejected(t, rec)
			if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
				t.Errorf("rejected request stored %v", got)
			}
		})
	}

	// Headers whose values are all used can still be repeated.
	stored := func(t *testing.T, rec *httptest.ResponseRecorder, object, name, want string) {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
		}
		oi, _ := minioHeaderObject(t, obj, bucket, object, "")
		got := oi.ContentType
		if name != xhttp.ContentType {
			got = oi.UserDefined[name]
		}
		if got != want {
			t.Errorf("stored %s %q, want %q", name, got, want)
		}
	}
	for _, signer := range repeatedHeaderSigners {
		for _, name := range []string{"X-Amz-Meta-Owner", xhttp.ContentType} {
			if signer.v2 && name == xhttp.ContentType {
				continue
			}
			t.Run(strings.Join([]string{instance, "all-values", signer.name, name}, "/"), func(t *testing.T) {
				object := strings.ToLower("all-values-" + signer.name + "-" + name)
				r, err := http.NewRequest(http.MethodPut, getPutObjectURL("", bucket, object), strings.NewReader("data"))
				if err != nil {
					t.Fatal(err)
				}
				r.Header[name] = []string{"a/b", "c/d"}
				signer.sign(t, r, cred)
				rec, _ := repeatedHeaderDo(t, router, r)
				stored(t, rec, object, name, "a/b,c/d")
			})
		}
	}

	// Without a signature there is nothing that the values could differ from.
	setTaggingTestPolicy(t, bucket, newTaggingTestUser(t), fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectLegalHold"],"Resource":"arn:aws:s3:::%s/*"}`, bucket))
	for name, header := range map[string]http.Header{
		"content-type": {xhttp.ContentType: {"image/png", "text/html"}},
		"legal-hold":   {xhttp.ContentType: {"image/png,text/html"}, xhttp.AmzObjectLockLegalHold: {"OFF", "OFF"}},
	} {
		t.Run(instance+"/anonymous/"+name, func(t *testing.T) {
			object := "anonymous-" + name
			r, err := http.NewRequest(http.MethodPut, getPutObjectURL("", bucket, object), strings.NewReader("data"))
			if err != nil {
				t.Fatal(err)
			}
			r.Header = header
			rec, _ := repeatedHeaderDo(t, router, r)
			stored(t, rec, object, xhttp.ContentType, "image/png,text/html")
		})
	}
}

// Every header of which only the first value is used is rejected if repeated, no
// matter what it is used for.
func TestSignedSingleValueHeaders(t *testing.T) {
	obj, dir, err := prepareFS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots([]string{dir})
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	verify := func(t *testing.T, signerName string, names []string, repeated bool, change func(*http.Request, string)) {
		for _, signer := range repeatedHeaderSigners {
			if signerName != "" && signer.name != signerName {
				continue
			}
			for _, name := range names {
				t.Run(signer.name+"/"+name, func(t *testing.T) {
					r, err := http.NewRequest(http.MethodPut, "http://localhost/bucket/object", http.NoBody)
					if err != nil {
						t.Fatal(err)
					}
					if change != nil {
						change(r, name)
					}
					signer.sign(t, r, globalActiveCred)
					if repeated && len(r.Header.Values(name)) == 1 { // set by the signer
						r.Header.Add(name, r.Header.Get(name))
					}
					r.RequestURI = r.URL.RequestURI()
					if err = r.ParseForm(); err != nil {
						t.Fatal(err)
					}
					check := func() APIErrorCode { return reqSignatureV4Verify(r, globalSite.Region(), serviceS3) }
					if signer.v2 {
						check = func() APIErrorCode { return isReqAuthenticatedV2(r) }
					}
					want := ErrNone
					if repeated {
						want = ErrSignatureDoesNotMatch
					}
					// Handlers can verify a request more than once.
					for range 2 {
						if got := check(); got != want {
							t.Fatalf("got %s, want %s", niceError(got), niceError(want))
						}
					}
				})
			}
		}
	}
	names := []string{
		"X-Amz-Bucket-Object-Lock-Enabled",
		"X-Amz-Bypass-Governance-Retention",
		"X-Amz-Checksum-Algorithm",
		"X-Amz-Checksum-Crc32",
		"X-Amz-Checksum-Crc32c",
		"X-Amz-Checksum-Crc64nvme",
		"X-Amz-Checksum-Sha1",
		"X-Amz-Checksum-Sha256",
		"X-Amz-Checksum-Type",
		"X-Amz-Content-Sha256",
		"X-Amz-Copy-Source",
		"X-Amz-Copy-Source-If-Match",
		"X-Amz-Copy-Source-If-Modified-Since",
		"X-Amz-Copy-Source-If-None-Match",
		"X-Amz-Copy-Source-If-Unmodified-Since",
		"X-Amz-Copy-Source-Range",
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Algorithm",
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key",
		"X-Amz-Copy-Source-Server-Side-Encryption-Customer-Key-Md5",
		"X-Amz-Decoded-Content-Length",
		"X-Amz-Meta-Minio-Snowball-Ignore-Dirs",
		"X-Amz-Meta-Minio-Snowball-Ignore-Errors",
		"X-Amz-Meta-Minio-Snowball-Prefix",
		"X-Amz-Metadata-Directive",
		"X-Amz-Object-Lock-Legal-Hold",
		"X-Amz-Object-Lock-Mode",
		"X-Amz-Object-Lock-Retain-Until-Date",
		"X-Amz-Replication-Status",
		"X-Amz-Server-Side-Encryption",
		"X-Amz-Server-Side-Encryption-Aws-Kms-Key-Id",
		"X-Amz-Server-Side-Encryption-Context",
		"X-Amz-Server-Side-Encryption-Customer-Algorithm",
		"X-Amz-Server-Side-Encryption-Customer-Key",
		"X-Amz-Server-Side-Encryption-Customer-Key-Md5",
		"X-Amz-Tagging-Directive",
	}
	set := func(values ...string) func(*http.Request, string) {
		return func(r *http.Request, name string) {
			if name == xhttp.AmzContentSha256 {
				values = slices.Repeat([]string{unsignedPayload}, len(values))
			}
			r.Header[name] = values
		}
	}
	t.Run("single", func(t *testing.T) { verify(t, "", names, false, set("value")) })
	t.Run("same", func(t *testing.T) { verify(t, "", names, true, set("value", "value")) })
	t.Run("empty-first", func(t *testing.T) { verify(t, "", names[:9], true, set("", "value")) })
	t.Run("content-type", func(t *testing.T) {
		for _, signer := range []string{"v2", "v2-presigned"} {
			verify(t, signer, []string{xhttp.ContentType}, false, set("image/png"))
			verify(t, signer, []string{xhttp.ContentType}, true, set("image/png", "text/html"))
			// The value in use is the signed one, the first.
			verify(t, signer, []string{xhttp.ContentMD5, xhttp.Date}, false, func(r *http.Request, name string) {
				value := "1B2M2Y8AsgTpgAmY7PhCfg=="
				if name == xhttp.Date {
					value = UTCNow().Format(http.TimeFormat)
				}
				r.Header[name] = []string{value, value}
			})
		}
	})
	// Used by handlers with all values, or handled by themselves (#147, #197).
	t.Run("several-values", func(t *testing.T) {
		verify(t, "", []string{"X-Amz-Meta-Test", "X-Amz-Object-Attributes", "X-Amz-Storage-Class", "X-Amz-Tagging", "X-Amz-Trailer"}, false, set("a", "b"))
	})
	// The date is set by the signer. Only V4 signs it.
	t.Run("date", func(t *testing.T) {
		verify(t, "v2", []string{xhttp.AmzDate}, true, set("20270101T000000Z", "20270102T000000Z"))
	})
	t.Run("date", func(t *testing.T) { verify(t, "v4", []string{xhttp.AmzDate}, true, nil) })
}

// A session token must not be repeated either.
func TestAPISignedRepeatedSessionToken(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket))
		sts := versionIDTestSTS(t, user, nil)
		for _, signer := range repeatedHeaderSigners[:3] {
			for count := range 3 {
				t.Run(fmt.Sprintf("%s/%s/%d", instance, signer.name, count), func(t *testing.T) {
					object := fmt.Sprintf("token-%s-%d", signer.name, count)
					r, err := http.NewRequest(http.MethodPut, getPutObjectURL("", bucket, object), strings.NewReader("data"))
					if err != nil {
						t.Fatal(err)
					}
					r.Header[xhttp.AmzSecurityToken] = slices.Repeat([]string{sts.SessionToken}, count)
					signer.sign(t, r, sts)
					rec, _ := repeatedHeaderDo(t, router, r)
					switch count {
					case 1:
						if rec.Code != http.StatusOK {
							t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
						}
						return
					case 2:
						repeatedHeaderRejected(t, rec)
					}
					if rec.Code == http.StatusOK {
						t.Errorf("HTTP %d", rec.Code)
					}
					if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
						t.Errorf("rejected request stored %v", got)
					}
				})
			}
		}
	}})
}

// minio-go signs these headers with V2 and V4 and sends each of them once.
func TestAPIMinIOGoSingleValueHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		server, _ := signedMinIOHeadersServer(t, router)
		for version, creds := range map[string]*credentials.Credentials{
			"v2": credentials.NewStaticV2(cred.AccessKey, cred.SecretKey, ""),
			"v4": credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""),
		} {
			t.Run(instance+"/"+version, func(t *testing.T) {
				client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{Creds: creds, Region: globalSite.Region()})
				if err != nil {
					t.Fatal(err)
				}
				objectLockTestBucket(bucket, true)
				object := "client-" + version
				mode, hold := miniogo.Governance, miniogo.LegalHoldEnabled
				until := UTCNow().Add(time.Hour).Truncate(time.Second)
				opts := miniogo.PutObjectOptions{
					ContentType: "image/png", UserMetadata: map[string]string{"owner": "alice"}, UserTags: map[string]string{"a": "1"},
					Mode: mode, RetainUntilDate: until, LegalHold: hold, SendContentMd5: true,
				}
				for name, size := range map[string]int64{"": 4, "-multipart": 6 << 20} {
					opts := opts
					opts.PartSize = 5 << 20
					if _, err = client.PutObject(t.Context(), bucket, object+name, bytes.NewReader(make([]byte, size)), size, opts); err != nil {
						t.Fatal(err)
					}
					if oi, _ := minioHeaderObject(t, obj, bucket, object+name, ""); oi.ContentType != "image/png" || oi.UserDefined["X-Amz-Meta-Owner"] != "alice" {
						t.Errorf("stored %q with metadata %v", oi.ContentType, oi.UserDefined)
					}
				}
				if _, err = client.CopyObject(t.Context(),
					miniogo.CopyDestOptions{
						Bucket: bucket, Object: object + "-copy", ReplaceMetadata: true, UserMetadata: map[string]string{"owner": "bob"},
						ReplaceTags: true, UserTags: map[string]string{"a": "2"}, Mode: mode, RetainUntilDate: until, LegalHold: hold,
					},
					miniogo.CopySrcOptions{Bucket: bucket, Object: object}); err != nil {
					t.Fatal(err)
				}
				if oi, _ := minioHeaderObject(t, obj, bucket, object+"-copy", ""); oi.UserDefined["X-Amz-Meta-Owner"] != "bob" || oi.UserTags != "a=2" {
					t.Errorf("copied with tags %q and metadata %v", oi.UserTags, oi.UserDefined)
				}
			})
		}
	}})
}
