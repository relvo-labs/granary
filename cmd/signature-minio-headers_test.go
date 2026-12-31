// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// mustSignTestHeaders are received x-minio-* headers that change a write, a
// delete or an authorization decision (#244).
func mustSignTestHeaders() []string {
	headers := []string{
		xhttp.MinIOForceDelete,
		xhttp.MinIOForceCreate,
		xhttp.MinIOSourceMTime,
		xhttp.MinIOSourceETag,
		xhttp.MinIOSourceDeleteMarker,
		xhttp.MinIOSourceDeleteMarkerDelete,
		xhttp.MinIOSourceProxyRequest,
		xhttp.MinIOSourceReplicationRequest,
		xhttp.MinIOSourceReplicationCheck,
		xhttp.MinIOSourceTaggingTimestamp,
		xhttp.MinIOSourceObjectRetentionTimestamp,
		xhttp.MinIOSourceObjectLegalHoldTimestamp,
		xhttp.MinIODeleteReplicationStatus,
		xhttp.MinIODeleteMarkerReplicationStatus,
		xhttp.MinIOReplicationResetStatus,
		"X-Minio-Source-Not-Yet-Known",
		"X-Minio-Replication-Not-Yet-Known",
		"X-Minio-Meta-Test",
	}
	for header := range replicationToInternalHeaders {
		headers = append(headers, header)
	}
	return headers
}

// readOnlyTestHeaders only select how a read is presented. Reads accept them
// without a signature, for example next to a presigned URL.
var readOnlyTestHeaders = []string{xMinIOExtract, xhttp.MinIOCheckDMReplicationReady}

func minioHeadersTestConfig(t *testing.T) {
	t.Helper()
	obj, dir, err := prepareFS(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
}

// minioHeaderV4Modes returns every SigV4 verification entry point.
func minioHeaderV4Modes() map[string]struct {
	presigned bool
	payload   string
	verify    func(*http.Request) APIErrorCode
} {
	type mode = struct {
		presigned bool
		payload   string
		verify    func(*http.Request) APIErrorCode
	}
	verify := func(r *http.Request) APIErrorCode {
		return reqSignatureV4Verify(r, globalSite.Region(), serviceS3)
	}
	seed := func(trailer bool) func(*http.Request) APIErrorCode {
		return func(r *http.Request) APIErrorCode {
			_, _, _, _, code := calculateSeedSignature(r, trailer)
			return code
		}
	}
	return map[string]mode{
		"header":           {false, emptySHA256, verify},
		"presigned":        {true, unsignedPayload, verify},
		"streaming":        {false, streamingContentSHA256, seed(false)},
		"streaming-signed": {false, streamingContentSHA256Trailer, seed(true)},
		"streaming-unsigned": {false, unsignedPayloadTrailer, func(r *http.Request) APIErrorCode {
			return doesSignatureMatch(unsignedPayloadTrailer, r, globalSite.Region(), serviceS3)
		}},
	}
}

func TestSigV4UnsignedMinIOHeaders(t *testing.T) {
	minioHeadersTestConfig(t)
	for name, mode := range minioHeaderV4Modes() {
		for _, header := range mustSignTestHeaders() {
			canonical := http.CanonicalHeaderKey(header)
			for _, tc := range []struct {
				name, key string
				values    []string
			}{
				{"value", canonical, []string{"true"}},
				{"lower-case", strings.ToLower(header), []string{"true"}},
				{"upper-case", strings.ToUpper(header), []string{"true"}},
				{"empty", canonical, []string{""}},
				{"no-values", canonical, nil},
				{"repeated", canonical, []string{"true", "true"}},
				{"empty-first", canonical, []string{"", "true"}},
			} {
				t.Run(name+"/"+canonical+"/"+tc.name, func(t *testing.T) {
					r, err := http.NewRequest(http.MethodPut, "http://localhost/bucket/object", nil)
					if err != nil {
						t.Fatal(err)
					}
					signSelectedV4(t, r, mode.presigned, mode.payload, http.Header{})
					if got := mode.verify(r); got != ErrNone {
						t.Fatalf("valid signature: %s", niceError(got))
					}
					r.Header[tc.key] = tc.values
					if got := mode.verify(r); got != ErrUnsignedHeaders {
						t.Errorf("got %s, want %s", niceError(got), niceError(ErrUnsignedHeaders))
					}
				})
			}
		}
	}
}

// Uploads with x-minio-extract also store an index, so only reads may leave the
// header unsigned.
func TestSigV4UnsignedExtractHeader(t *testing.T) {
	minioHeadersTestConfig(t)
	for name, mode := range minioHeaderV4Modes() {
		for method, want := range map[string]APIErrorCode{
			http.MethodPut:  ErrUnsignedHeaders,
			http.MethodPost: ErrUnsignedHeaders,
			http.MethodGet:  ErrNone,
			http.MethodHead: ErrNone,
		} {
			for key, values := range map[string][]string{
				"X-Minio-Extract": {"true"},
				"x-minio-extract": {""},
				"X-MINIO-EXTRACT": {"false", "true"},
				"x-Minio-extract": nil,
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", name, method, key), func(t *testing.T) {
					r, err := http.NewRequest(method, "http://localhost/bucket/object.zip", nil)
					if err != nil {
						t.Fatal(err)
					}
					signSelectedV4(t, r, mode.presigned, mode.payload, http.Header{})
					r.Header[key] = values
					if got := mode.verify(r); got != want {
						t.Errorf("unsigned: got %s, want %s", niceError(got), niceError(want))
					}
				})
			}
			t.Run(fmt.Sprintf("%s/%s/signed", name, method), func(t *testing.T) {
				r, err := http.NewRequest(method, "http://localhost/bucket/object.zip", nil)
				if err != nil {
					t.Fatal(err)
				}
				signSelectedV4(t, r, mode.presigned, mode.payload, http.Header{"X-Minio-Extract": {"true"}})
				for range 2 {
					if got := mode.verify(r); got != ErrNone {
						t.Errorf("signed: %s", niceError(got))
					}
				}
			})
		}
	}
}

func TestSigV4SignedMinIOHeaders(t *testing.T) {
	minioHeadersTestConfig(t)
	for name, mode := range minioHeaderV4Modes() {
		for _, header := range mustSignTestHeaders() {
			canonical := http.CanonicalHeaderKey(header)
			t.Run(name+"/"+canonical, func(t *testing.T) {
				r, err := http.NewRequest(http.MethodPut, "http://localhost/bucket/object", nil)
				if err != nil {
					t.Fatal(err)
				}
				signSelectedV4(t, r, mode.presigned, mode.payload, http.Header{canonical: {"false"}})
				for range 2 { // Handlers may verify a request more than once.
					if got := mode.verify(r); got != ErrNone {
						t.Fatalf("signed header: %s", niceError(got))
					}
				}
				for _, values := range [][]string{{"true"}, {"false", "true"}, {""}} {
					r.Header[canonical] = values
					if got := mode.verify(r); got != ErrSignatureDoesNotMatch {
						t.Errorf("signed header changed to %q: %s", values, niceError(got))
					}
				}
			})
		}
		for _, header := range readOnlyTestHeaders {
			t.Run(name+"/read-only/"+header, func(t *testing.T) {
				r, err := http.NewRequest(http.MethodGet, "http://localhost/bucket/object", nil)
				if err != nil {
					t.Fatal(err)
				}
				signSelectedV4(t, r, mode.presigned, mode.payload, http.Header{})
				r.Header.Set(header, "true")
				if got := mode.verify(r); got != ErrNone {
					t.Fatalf("unsigned read-only header: %s", niceError(got))
				}
			})
		}
	}
}

func TestSigV2MinIOHeaders(t *testing.T) {
	minioHeadersTestConfig(t)
	newRequest := func(t *testing.T, method string, presigned bool) *http.Request {
		r, err := newTestRequest(method, "http://localhost/bucket/object", 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		if presigned {
			err = preSignV2(r, globalActiveCred.AccessKey, globalActiveCred.SecretKey, 600)
		} else {
			err = signRequestV2(r, globalActiveCred.AccessKey, globalActiveCred.SecretKey)
		}
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	verify := func(t *testing.T, r *http.Request) APIErrorCode {
		// Verification consumes the parsed Expires parameter, so handlers
		// parse the form again before every check.
		r.RequestURI = r.URL.RequestURI()
		r.Form = nil
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return isReqAuthenticatedV2(r)
	}
	for _, header := range mustSignTestHeaders() {
		for key, values := range map[string][]string{
			http.CanonicalHeaderKey(header):                           {"true"},
			strings.ToLower(header):                                   {""},
			strings.ToUpper(header):                                   {"true", "true"},
			strings.ToUpper(header[:9]) + strings.ToLower(header[9:]): nil,
		} {
			t.Run(fmt.Sprintf("presigned/%s/%d", key, len(values)), func(t *testing.T) {
				r := newRequest(t, http.MethodPut, true)
				r.Header[key] = values
				if got := verify(t, r); got != ErrUnsignedHeaders {
					t.Errorf("got %s, want %s", niceError(got), niceError(ErrUnsignedHeaders))
				}
			})
		}
		// Known limitation: the V2 Authorization header can't cover x-minio-*
		// headers either, but its sender holds the credentials.
		t.Run("header/"+header, func(t *testing.T) {
			r := newRequest(t, http.MethodPut, false)
			r.Header.Set(header, "true")
			if got := verify(t, r); got != ErrNone {
				t.Errorf("V2 Authorization request: %s", niceError(got))
			}
		})
	}
	for _, method := range []string{http.MethodPut, http.MethodPost} {
		t.Run("presigned/extract/"+method, func(t *testing.T) {
			r := newRequest(t, method, true)
			r.Header["x-Minio-EXTRACT"] = []string{""}
			if got := verify(t, r); got != ErrUnsignedHeaders {
				t.Errorf("got %s, want %s", niceError(got), niceError(ErrUnsignedHeaders))
			}
		})
	}
	for _, header := range append([]string{"User-Agent"}, readOnlyTestHeaders...) {
		t.Run("presigned/allowed/"+header, func(t *testing.T) {
			r := newRequest(t, http.MethodGet, true)
			r.Header.Set(header, "true")
			for range 2 {
				if got := verify(t, r); got != ErrNone {
					t.Fatalf("presigned V2: %s", niceError(got))
				}
			}
		})
	}
}

// minioHeaderDo sends r through the HTTP parser with extra raw header lines
// that were not present when r was signed.
func minioHeaderDo(t *testing.T, router http.Handler, r *http.Request, unsigned ...string) *httptest.ResponseRecorder {
	t.Helper()
	var wire bytes.Buffer
	if err := r.Write(&wire); err != nil {
		t.Fatal(err)
	}
	requestLine, rest, ok := strings.Cut(wire.String(), "\r\n")
	if !ok {
		t.Fatal("malformed test request")
	}
	lines := append([]string{requestLine}, unsigned...)
	parsed, err := http.ReadRequest(bufio.NewReader(strings.NewReader(strings.Join(append(lines, rest), "\r\n"))))
	if err != nil {
		t.Fatal(err)
	}
	defer parsed.Body.Close()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, parsed)
	return rec
}

func minioHeaderRequest(t *testing.T, mode, method, target string, body []byte, cred auth.Credentials) *http.Request {
	t.Helper()
	r, err := newTestRequest(method, target, int64(len(body)), bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	switch mode {
	case "presigned-v4":
		r.Header.Del(xhttp.AmzContentSha256)
		err = preSignV4(r, cred.AccessKey, cred.SecretKey, 600)
	case "signed-v4":
		err = signRequestV4(r, cred.AccessKey, cred.SecretKey)
	case "presigned-v2":
		r.Header.Del(xhttp.AmzContentSha256)
		err = preSignV2(r, cred.AccessKey, cred.SecretKey, 600)
	case "signed-v2":
		err = signRequestV2(r, cred.AccessKey, cred.SecretKey)
	case "anonymous":
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func minioHeaderVersions(t *testing.T, obj ObjectLayer, bucket, prefix string) []string {
	t.Helper()
	res, err := obj.ListObjectVersions(t.Context(), bucket, prefix, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	versions := make([]string, 0, len(res.Objects))
	for _, oi := range res.Objects {
		versions = append(versions, fmt.Sprintf("%s@%s deleted=%t", oi.Name, oi.VersionID, oi.DeleteMarker))
	}
	slices.Sort(versions)
	return versions
}

// minioHeaderFixture stores two versions of one object and one of another.
func minioHeaderFixture(t *testing.T, obj ObjectLayer, bucket, prefix string) []string {
	t.Helper()
	for _, name := range []string{"a", "a", "nested/b"} {
		if _, err := obj.PutObject(t.Context(), bucket, prefix+name,
			mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
	}
	versions := minioHeaderVersions(t, obj, bucket, prefix)
	if len(versions) != 3 {
		t.Fatalf("fixture has versions %v", versions)
	}
	return versions
}

func minioHeaderRejected(t *testing.T, rec *httptest.ResponseRecorder, want APIErrorCode) {
	t.Helper()
	if apiErr := getAPIError(want); rec.Code != apiErr.HTTPStatusCode || !strings.Contains(rec.Body.String(), "<Code>"+apiErr.Code+"</Code>") {
		t.Errorf("got HTTP %d %q, want HTTP %d %s", rec.Code, rec.Body.String(), apiErr.HTTPStatusCode, apiErr.Code)
	}
}

func minioHeaderVersioning(bucket string, bp *policy.BucketPolicy) {
	// A successful bucket delete waits for the pool to be set.
	if !globalReplicationPool.IsSet() {
		globalReplicationPool.Set(nil)
	}
	meta := newBucketMetadata(bucket)
	meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
	meta.policyConfig = bp
	globalBucketMetadataSys.Set(bucket, meta)
}

func TestAPIUnsignedMinIOHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIUnsignedMinIOHeaders})
}

func testAPIUnsignedMinIOHeaders(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	minioHeaderVersioning(bucket, nil)
	modes := []string{"presigned-v4", "signed-v4", "presigned-v2"}
	for _, mode := range modes {
		for name, lines := range map[string][]string{
			"lower":       {"x-minio-force-delete: true"},
			"upper":       {"X-MINIO-FORCE-DELETE: true"},
			"mixed":       {"x-MiNiO-fOrCe-DeLeTe: 1"},
			"repeated":    {"x-minio-force-delete: true", "X-Minio-Force-Delete: true"},
			"false-first": {"x-minio-force-delete: false", "x-minio-force-delete: true"},
			"empty":       {"x-minio-force-delete:"},
		} {
			t.Run(instance+"/delete/"+mode+"/"+name, func(t *testing.T) {
				prefix := mode + "-" + name + "/"
				want := minioHeaderFixture(t, obj, bucket, prefix)
				r := minioHeaderRequest(t, mode, http.MethodDelete, getDeleteObjectURL("", bucket, prefix), nil, cred)
				minioHeaderRejected(t, minioHeaderDo(t, router, r, lines...), ErrUnsignedHeaders)
				if got := minioHeaderVersions(t, obj, bucket, prefix); !slices.Equal(got, want) {
					t.Errorf("rejected delete left %v, want %v", got, want)
				}
			})
		}

		t.Run(instance+"/bucket/"+mode, func(t *testing.T) {
			other := getRandomBucketName()
			if err := obj.MakeBucket(t.Context(), other, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			minioHeaderVersioning(other, nil)
			want := minioHeaderFixture(t, obj, other, "")
			r := minioHeaderRequest(t, mode, http.MethodDelete, getDeleteBucketURL("", other), nil, cred)
			minioHeaderRejected(t, minioHeaderDo(t, router, r, "x-minio-force-delete: true"), ErrUnsignedHeaders)
			if _, err := obj.GetBucketInfo(t.Context(), other, BucketOptions{}); err != nil {
				t.Fatalf("rejected bucket delete: %v", err)
			}
			if got := minioHeaderVersions(t, obj, other, ""); !slices.Equal(got, want) {
				t.Errorf("rejected bucket delete left %v, want %v", got, want)
			}
		})

		t.Run(instance+"/force-create/"+mode, func(t *testing.T) {
			existing, missing := getRandomBucketName(), getRandomBucketName()
			if err := obj.MakeBucket(t.Context(), existing, MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{existing, missing} {
				r := minioHeaderRequest(t, mode, http.MethodPut, getMakeBucketURL("", name), nil, cred)
				minioHeaderRejected(t, minioHeaderDo(t, router, r, "x-minio-force-create: true"), ErrUnsignedHeaders)
			}
			if _, err := obj.GetBucketInfo(t.Context(), missing, BucketOptions{}); !isErrBucketNotFound(err) {
				t.Errorf("rejected request created the bucket: %v", err)
			}
		})

		t.Run(instance+"/extract/"+mode, func(t *testing.T) {
			archive := zipListTestArchive(t)
			object := "extract-" + mode + ".zip"
			r := minioHeaderRequest(t, mode, http.MethodPut, getPutObjectURL("", bucket, object), archive, cred)
			minioHeaderRejected(t, minioHeaderDo(t, router, r, "x-minio-extract: true"), ErrUnsignedHeaders)

			uploadID := mpReplicaInit(t, router, bucket, object, "", nil, cred)
			part := mpReplicaPart(t, router, bucket, object, uploadID, archive, nil, cred)
			body := []byte(fmt.Sprintf("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>",
				strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`)))
			r = minioHeaderRequest(t, mode, http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, uploadID), body, cred)
			minioHeaderRejected(t, minioHeaderDo(t, router, r, "X-Minio-Extract: true"), ErrUnsignedHeaders)
			if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
				t.Fatalf("rejected uploads stored %v", got)
			}

			// The upload is intact and a signed header still stores the index.
			mpReplicaComplete(t, router, bucket, object, uploadID, part, http.Header{"X-Minio-Extract": {"true"}}, cred)
			if _, _, ok := zipListTestStoredIndex(t, obj, bucket, object); !ok {
				t.Error("signed x-minio-extract stored no index")
			}
		})

		for _, line := range []string{
			"X-Minio-Meta-Injected: value",
			"X-Minio-Source-Replication-Request: true",
			"X-Minio-Source-Mtime: 2001-02-03T04:05:06Z",
			"X-Minio-Replication-Actual-Object-Size: 1",
		} {
			header, _, _ := strings.Cut(line, ":")
			t.Run(instance+"/put/"+mode+"/"+header, func(t *testing.T) {
				object := "put-" + mode + "-" + strings.ToLower(header)
				r := minioHeaderRequest(t, mode, http.MethodPut, getPutObjectURL("", bucket, object), []byte("data"), cred)
				minioHeaderRejected(t, minioHeaderDo(t, router, r, line), ErrUnsignedHeaders)
				if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
					t.Errorf("rejected upload stored %v", got)
				}
			})
		}
	}

	t.Run(instance+"/put/streaming", func(t *testing.T) {
		for i, line := range []string{"", "X-Minio-Source-Replication-Request: true", "x-minio-source-etag:"} {
			object := fmt.Sprintf("put-streaming-%d", i)
			r, err := newTestStreamingSignedRequest(http.MethodPut, "http://127.0.0.1:9000"+getPutObjectURL("", bucket, object),
				4, 4, strings.NewReader("data"), cred.AccessKey, cred.SecretKey)
			if err != nil {
				t.Fatal(err)
			}
			if line == "" {
				if rec := minioHeaderDo(t, router, r); rec.Code != http.StatusOK {
					t.Fatalf("streaming upload: HTTP %d %s", rec.Code, rec.Body)
				}
				continue
			}
			minioHeaderRejected(t, minioHeaderDo(t, router, r, line), ErrUnsignedHeaders)
			if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
				t.Errorf("rejected streaming upload stored %v", got)
			}
		}
	})

	// Claiming the header as signed changes the signed query itself.
	for name, rewrite := range map[string]func(string) string{
		"replaced": func(q string) string {
			return strings.Replace(q, "SignedHeaders=host", "SignedHeaders=host%3Bx-minio-force-delete", 1)
		},
		"first": func(q string) string { return "X-Amz-SignedHeaders=host%3Bx-minio-force-delete&" + q },
		"last":  func(q string) string { return q + "&X-Amz-SignedHeaders=host%3Bx-minio-force-delete" },
	} {
		t.Run(instance+"/signed-headers/"+name, func(t *testing.T) {
			prefix := "signed-headers-" + name + "/"
			want := minioHeaderFixture(t, obj, bucket, prefix)
			r := minioHeaderRequest(t, "presigned-v4", http.MethodDelete, getDeleteObjectURL("", bucket, prefix), nil, cred)
			r.URL.RawQuery = rewrite(r.URL.RawQuery)
			if rec := minioHeaderDo(t, router, r, "x-minio-force-delete: true"); rec.Code/100 == 2 {
				t.Errorf("rewritten SignedHeaders accepted: HTTP %d", rec.Code)
			}
			if got := minioHeaderVersions(t, obj, bucket, prefix); !slices.Equal(got, want) {
				t.Errorf("rejected delete left %v, want %v", got, want)
			}
		})
	}
}

func TestAPIMinIOHeadersCompatibility(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIMinIOHeadersCompatibility})
}

func testAPIMinIOHeadersCompatibility(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	minioHeaderVersioning(bucket, nil)

	// Signed (or, for a V2 Authorization header, authenticated) requests.
	for _, mode := range []string{"signed-v4", "presigned-v4", "signed-v2"} {
		t.Run(instance+"/force-delete/"+mode, func(t *testing.T) {
			prefix := "signed-" + mode + "/"
			minioHeaderFixture(t, obj, bucket, prefix)
			r, err := http.NewRequest(http.MethodDelete, "http://127.0.0.1:9000"+getDeleteObjectURL("", bucket, prefix), nil)
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set(xhttp.MinIOForceDelete, "true")
			switch mode {
			case "signed-v4":
				r.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
				r = signer.SignV4(*r, cred.AccessKey, cred.SecretKey, "", globalSite.Region())
			case "presigned-v4":
				r = signer.PreSignV4(*r, cred.AccessKey, cred.SecretKey, "", globalSite.Region(), 600)
			case "signed-v2":
				r = signer.SignV2(*r, cred.AccessKey, cred.SecretKey, false)
			}
			if rec := minioHeaderDo(t, router, r); rec.Code != http.StatusNoContent {
				t.Fatalf("force delete: HTTP %d %s", rec.Code, rec.Body)
			}
			if got := minioHeaderVersions(t, obj, bucket, prefix); len(got) != 0 {
				t.Errorf("force delete left %v", got)
			}
		})
	}

	for _, mode := range []string{"signed-v4", "presigned-v4"} {
		t.Run(instance+"/force-create/"+mode, func(t *testing.T) {
			name := getRandomBucketName()
			for _, step := range []struct {
				force bool
				want  int
			}{
				{true, http.StatusOK},        // creates the bucket
				{false, http.StatusConflict}, // it exists
				{true, http.StatusOK},        // forced
			} {
				r, err := http.NewRequest(http.MethodPut, "http://127.0.0.1:9000"+getMakeBucketURL("", name), nil)
				if err != nil {
					t.Fatal(err)
				}
				if step.force {
					r.Header.Set(xhttp.MinIOForceCreate, "true")
				}
				if mode == "signed-v4" {
					r.Header.Set(xhttp.AmzContentSha256, unsignedPayload)
					r = signer.SignV4(*r, cred.AccessKey, cred.SecretKey, "", globalSite.Region())
				} else {
					r = signer.PreSignV4(*r, cred.AccessKey, cred.SecretKey, "", globalSite.Region(), 600)
				}
				if rec := minioHeaderDo(t, router, r); rec.Code != step.want {
					t.Fatalf("force %t: HTTP %d %s, want %d", step.force, rec.Code, rec.Body, step.want)
				}
			}
		})
	}

	for _, mode := range []string{"signed-v4", "presigned-v4", "signed-v2", "presigned-v2"} {
		t.Run(instance+"/ordinary/"+mode, func(t *testing.T) {
			object := "ordinary-" + mode
			for _, step := range []struct {
				method, body string
				status       int
			}{
				{http.MethodPut, "data", http.StatusOK},
				{http.MethodGet, "", http.StatusOK},
				{http.MethodDelete, "", http.StatusNoContent},
			} {
				r := minioHeaderRequest(t, mode, step.method, getPutObjectURL("", bucket, object), []byte(step.body), cred)
				rec := minioHeaderDo(t, router, r)
				if rec.Code != step.status {
					t.Fatalf("%s: HTTP %d %s", step.method, rec.Code, rec.Body)
				}
				if step.method == http.MethodGet && rec.Body.String() != "data" {
					t.Fatalf("GET returned %q", rec.Body)
				}
			}
		})
	}

	// Reading archive members from presigned URLs keeps working.
	t.Run(instance+"/extract", func(t *testing.T) {
		zipListTestPut(t, router, cred, bucket, "archive.zip", zipListTestArchive(t), nil)
		for _, mode := range []string{"presigned-v4", "presigned-v2"} {
			r := minioHeaderRequest(t, mode, http.MethodGet, getGetObjectURL("", bucket, "archive.zip/"+zipListTestMember), nil, cred)
			rec := minioHeaderDo(t, router, r, "x-minio-extract: true")
			if rec.Code != http.StatusOK || rec.Body.String() != zipListTestContent {
				t.Errorf("%s: HTTP %d %q", mode, rec.Code, rec.Body)
			}
			r = minioHeaderRequest(t, mode, http.MethodHead, getGetObjectURL("", bucket, "archive.zip/"+zipListTestMember), nil, cred)
			if rec = minioHeaderDo(t, router, r, "x-minio-extract: true"); rec.Code != http.StatusOK {
				t.Errorf("%s HEAD: HTTP %d", mode, rec.Code)
			}
			r = minioHeaderRequest(t, mode, http.MethodGet, zipListTestURL(bucket, url.Values{"prefix": {"archive.zip/"}}), nil, cred)
			rec = minioHeaderDo(t, router, r, "x-minio-extract: true")
			if rec.Code != http.StatusOK || !slices.Contains(zipListTestKeys(t, rec), "archive.zip/"+zipListTestMember) {
				t.Errorf("%s listing: HTTP %d %s", mode, rec.Code, rec.Body)
			}
		}
	})

	// Anonymous requests have no signature and are decided by policy alone.
	t.Run(instance+"/anonymous", func(t *testing.T) {
		prefix := "anonymous/"
		want := minioHeaderFixture(t, obj, bucket, prefix)
		do := func() *httptest.ResponseRecorder {
			r := minioHeaderRequest(t, "anonymous", http.MethodDelete, getDeleteObjectURL("", bucket, prefix), nil, cred)
			return minioHeaderDo(t, router, r, "x-minio-force-delete: true")
		}
		minioHeaderRejected(t, do(), ErrAccessDenied)
		if got := minioHeaderVersions(t, obj, bucket, prefix); !slices.Equal(got, want) {
			t.Errorf("denied anonymous delete left %v, want %v", got, want)
		}
		allow := func(statements string) {
			t.Helper()
			bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[`+statements+`]}`), bucket)
			if err != nil {
				t.Fatal(err)
			}
			minioHeaderVersioning(bucket, bp)
		}
		// A force-delete needs both permissions (#199).
		deleteObject := fmt.Sprintf(`{"Effect":"Allow","Principal":"*","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::%s/*"]}`, bucket)
		allow(deleteObject)
		minioHeaderRejected(t, do(), ErrAccessDenied)
		if got := minioHeaderVersions(t, obj, bucket, prefix); !slices.Equal(got, want) {
			t.Errorf("denied anonymous delete left %v, want %v", got, want)
		}
		allow(deleteObject + fmt.Sprintf(`,{"Effect":"Allow","Principal":"*","Action":["s3:ForceDeleteBucket"],"Resource":["arn:aws:s3:::%s"]}`, bucket))
		if rec := do(); rec.Code != http.StatusNoContent {
			t.Fatalf("allowed anonymous delete: HTTP %d %s", rec.Code, rec.Body)
		}
		if got := minioHeaderVersions(t, obj, bucket, prefix); len(got) != 0 {
			t.Errorf("allowed anonymous delete left %v", got)
		}
	})
}

// signedMinIOHeadersServer serves router and fails the test if a received
// x-minio-* header is missing from the V4 SignedHeaders. seen returns the
// names received so far.
func signedMinIOHeadersServer(t *testing.T, router http.Handler) (server *httptest.Server, seen func() map[string]bool) {
	t.Helper()
	names := make(chan string, 4096)
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, _ := url.ParseQuery(r.URL.RawQuery)
		signed := query.Get(xhttp.AmzSignedHeaders)
		if _, after, ok := strings.Cut(r.Header.Get(xhttp.Authorization), "SignedHeaders="); ok {
			signed, _, _ = strings.Cut(after, ",")
		}
		for name := range r.Header {
			name = strings.ToLower(name)
			if !strings.HasPrefix(name, "x-minio-") {
				continue
			}
			if !slices.Contains(strings.Split(signed, ";"), name) {
				t.Errorf("%s %s: client did not sign %s", r.Method, r.URL.Path, name)
			}
			names <- name
		}
		router.ServeHTTP(w, r)
	}))
	t.Cleanup(server.Close)
	all := map[string]bool{}
	return server, func() map[string]bool {
		for {
			select {
			case name := <-names:
				all[name] = true
			default:
				return all
			}
		}
	}
}

func minioHeaderObject(t *testing.T, obj ObjectLayer, bucket, object, versionID string) (ObjectInfo, []byte) {
	t.Helper()
	r, err := obj.GetObjectNInfo(t.Context(), bucket, object, nil, http.Header{}, ObjectOptions{VersionID: versionID, Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	data, err := io.ReadAll(r)
	if err != nil {
		t.Fatal(err)
	}
	return r.ObjInfo, data
}
