// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// presignV2Query presigns with the pinned minio-go, then lets rewrite change
// the raw query the way a holder of the URL could.
func presignV2Query(t *testing.T, method, target, body string, header http.Header, cred auth.Credentials, rewrite func(string) string) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, "http://127.0.0.1:9000"+target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		r.Header[k] = v
	}
	r = signer.PreSignV2(*r, cred.AccessKey, cred.SecretKey, 600, false)
	r.Header.Del(xhttp.Expires) // left behind by the signer, not part of the URL
	if rewrite != nil {
		r.URL.RawQuery = rewrite(r.URL.RawQuery)
	}
	return r
}

func addQuery(extra string) func(string) string {
	return func(query string) string { return query + "&" + extra }
}

// unsignedV2WriteQueries are added query parameters that would end up in the
// metadata of the written object (#248).
var unsignedV2WriteQueries = map[string]func(string) string{
	"meta":                addQuery("x-amz-meta-injected=1"),
	"meta-upper":          addQuery("X-AMZ-META-INJECTED=1"),
	"meta-empty":          addQuery("x-amz-meta-injected="),
	"meta-repeated":       addQuery("x-amz-meta-injected=&x-amz-meta-injected=1"),
	"meta-encoded-name":   addQuery("x%2Damz%2Dmeta%2Dinjected=1"),
	"meta-invalid-name":   addQuery("x-amz-meta-in%20jected=1"),
	"minio-meta":          addQuery("X-Minio-Meta-Injected=1"),
	"storage-class":       addQuery("X-Amz-Storage-Class=REDUCED_REDUNDANCY"),
	"storage-class-lower": addQuery("x-amz-storage-class=REDUCED_REDUNDANCY"),
	"tagging":             addQuery("x-amz-tagging=injected%3D1"),
	"replication-status":  addQuery("x-amz-replication-status=REPLICA"),
	"content-type":        addQuery("content-type=text/html"),
	"content-type-mixed":  addQuery("Content-TYPE=text/html"),
	"content-encoding":    addQuery("content-encoding=gzip"),
	"content-language":    addQuery("content-language=xx"),
	"content-disposition": addQuery("content-disposition=inline"),
	"cache-control":       addQuery("cache-control=no-store"),
	"expires-lower":       addQuery("expires=injected"),
	"expires-repeated":    func(query string) string { return "Expires=injected&" + query },
	"expires-hidden": func(query string) string {
		return "Expires=injected&" + strings.Replace(query, "Expires=", "Expires%3D", 1)
	},
}

func TestSigV2PresignedQuery(t *testing.T) {
	minioHeadersTestConfig(t)
	verify := func(t *testing.T, r *http.Request) APIErrorCode {
		t.Helper()
		r.RequestURI = r.URL.RequestURI()
		r.Form = nil
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return isReqAuthenticatedV2(r)
	}
	check := func(name, method, target string, rewrite func(string) string, want APIErrorCode) {
		t.Run(name+"/"+method, func(t *testing.T) {
			r := presignV2Query(t, method, target, "", nil, globalActiveCred, rewrite)
			for range 2 {
				if got := verify(t, r); got != want {
					t.Errorf("got %s, want %s", niceError(got), niceError(want))
				}
			}
		})
	}
	for name, rewrite := range unsignedV2WriteQueries {
		for _, method := range []string{http.MethodPut, http.MethodPost} {
			check(name, method, "/bucket/object", rewrite, ErrSignatureDoesNotMatch)
		}
	}
	for _, name := range supportedHeaders {
		check("supported/"+name, http.MethodPut, "/bucket/object", addQuery(strings.ToUpper(name)+"=1"), ErrSignatureDoesNotMatch)
	}
	// Subresources that turn one write into another, but that V2 doesn't sign.
	for _, name := range []string{"object-lock", "replication", "replication-reset", "restore"} {
		for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodDelete} {
			check("subresource/"+name, method, "/bucket/object", addQuery(name+"="), ErrSignatureDoesNotMatch)
		}
		check("subresource/"+name, http.MethodGet, "/bucket/object", addQuery(name+"="), ErrNone)
	}
	// Parameters V2 does sign must reach the handler with the signed value.
	for _, name := range resourceList {
		target := "/bucket/object?" + name + "=signed"
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodDelete} {
			check("signed/"+name, method, target, nil, ErrNone)
			check("repeated-first/"+name, method, target, func(q string) string { return name + "=other&" + q }, ErrSignatureDoesNotMatch)
			check("repeated-last/"+name, method, target, addQuery(name+"=signed"), ErrSignatureDoesNotMatch)
			check("hidden/"+name, method, target, func(q string) string {
				return strings.Replace(q, name+"=signed", name+"%3Dsigned", 1)
			}, ErrSignatureDoesNotMatch)
			check("hidden-in-value/"+name, method, target, func(q string) string {
				return name + "=other&" + strings.Replace(q, name+"=signed", "z=1%26"+name+"%3Dsigned", 1)
			}, ErrSignatureDoesNotMatch)
		}
	}
	// Harmless or read-only additions keep working.
	for _, extra := range []string{"x-id=PutObject", "x-amz-acl=private", "unknown=1&unknown=2"} {
		check("allowed/"+extra, http.MethodPut, "/bucket/object", addQuery(extra), ErrNone)
	}
	for name, rewrite := range unsignedV2WriteQueries {
		if !strings.HasPrefix(name, "expires-") {
			check("read/"+name, http.MethodGet, "/bucket/object", rewrite, ErrNone)
			check("read/"+name, http.MethodHead, "/bucket/object", rewrite, ErrNone)
		}
	}
	// The V2 Authorization header is unchanged.
	t.Run("authorization-header", func(t *testing.T) {
		r, err := newTestRequest(http.MethodPut, "http://localhost/bucket/object?x-amz-meta-test=1", 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err = signRequestV2(r, globalActiveCred.AccessKey, globalActiveCred.SecretKey); err != nil {
			t.Fatal(err)
		}
		if got := verify(t, r); got != ErrNone {
			t.Errorf("V2 Authorization request: %s", niceError(got))
		}
	})
}

func TestAPIPresignedV2Query(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPresignedV2Query})
}

func testAPIPresignedV2Query(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	minioHeaderVersioning(bucket, nil)
	put := func(t *testing.T, object, content string) ObjectInfo {
		t.Helper()
		oi, err := obj.PutObject(t.Context(), bucket, object,
			mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		return oi
	}
	do := func(t *testing.T, method, target, body string, header http.Header, rewrite func(string) string) *httptest.ResponseRecorder {
		t.Helper()
		return minioHeaderDo(t, router, presignV2Query(t, method, target, body, header, cred, rewrite))
	}

	put(t, "source", "source")
	for name, rewrite := range unsignedV2WriteQueries {
		t.Run(instance+"/write/"+name, func(t *testing.T) {
			target := "write-" + name + "/object" // no name is a prefix of another
			minioHeaderRejected(t, do(t, http.MethodPut, getPutObjectURL("", bucket, target), "data", nil, rewrite), ErrSignatureDoesNotMatch)
			copyHeader := http.Header{xhttp.AmzCopySource: {"/" + bucket + "/source"}, "X-Amz-Metadata-Directive": {"REPLACE"}}
			minioHeaderRejected(t, do(t, http.MethodPut, getPutObjectURL("", bucket, target), "", copyHeader, rewrite), ErrSignatureDoesNotMatch)
			minioHeaderRejected(t, do(t, http.MethodPost, getNewMultipartURL("", bucket, target), "", nil, rewrite), ErrSignatureDoesNotMatch)
			mpReplicaAssertNoUpload(t, obj, bucket, target)
			if got := minioHeaderVersions(t, obj, bucket, target); len(got) != 0 {
				t.Errorf("rejected writes stored %v", got)
			}
			// An existing object keeps its only version.
			put(t, target, "old")
			want := minioHeaderVersions(t, obj, bucket, target)
			minioHeaderRejected(t, do(t, http.MethodPut, getPutObjectURL("", bucket, target), "data", nil, rewrite), ErrSignatureDoesNotMatch)
			if got := minioHeaderVersions(t, obj, bucket, target); !slices.Equal(got, want) {
				t.Errorf("rejected overwrite left %v, want %v", got, want)
			}
		})
	}

	for name, rewrite := range map[string]func(query, signed, other string) string{
		"repeated": func(query, _, other string) string { return "versionId=" + other + "&" + query },
		"hidden":   func(query, _, _ string) string { return strings.Replace(query, "versionId=", "versionId%3D", 1) },
		"hidden-in-value": func(query, signed, other string) string {
			return "versionId=" + other + "&" + strings.Replace(query, "versionId="+signed, "z=1%26versionId%3D"+signed, 1)
		},
	} {
		t.Run(instance+"/version/"+name, func(t *testing.T) {
			object := "version-" + name + "/object" // no name is a prefix of another
			signed, other := put(t, object, "signed"), put(t, object, "other")
			want := minioHeaderVersions(t, obj, bucket, object)
			target := makeTestTargetURL("", bucket, object, url.Values{"versionId": {signed.VersionID}})
			change := func(query string) string { return rewrite(query, signed.VersionID, other.VersionID) }
			minioHeaderRejected(t, do(t, http.MethodDelete, target, "", nil, change), ErrSignatureDoesNotMatch)
			minioHeaderRejected(t, do(t, http.MethodGet, target, "", nil, change), ErrSignatureDoesNotMatch)
			if got := minioHeaderVersions(t, obj, bucket, object); !slices.Equal(got, want) {
				t.Errorf("rejected delete left %v, want %v", got, want)
			}
			// The unmodified URL reads and deletes exactly the signed version.
			if rec := do(t, http.MethodGet, target, "", nil, nil); rec.Code != http.StatusOK || rec.Body.String() != "signed" {
				t.Errorf("versioned GET: HTTP %d %q", rec.Code, rec.Body)
			}
			if rec := do(t, http.MethodDelete, target, "", nil, nil); rec.Code != http.StatusNoContent {
				t.Errorf("versioned DELETE: HTTP %d %s", rec.Code, rec.Body)
			}
			if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 1 || !strings.Contains(got[0], other.VersionID) {
				t.Errorf("versioned DELETE left %v", got)
			}
		})
	}

	t.Run(instance+"/bucket-replication", func(t *testing.T) {
		minioHeaderRejected(t, do(t, http.MethodDelete, getDeleteBucketURL("", bucket), "", nil, addQuery("replication=")), ErrSignatureDoesNotMatch)
	})

	t.Run(instance+"/response-parameters", func(t *testing.T) {
		disposition := `attachment; filename="a=b +c%2d.txt"`
		target := makeTestTargetURL("", bucket, "source", url.Values{
			"response-content-disposition": {disposition}, "response-content-type": {"text/x-test"},
		})
		rec := do(t, http.MethodGet, target, "", nil, nil)
		if rec.Code != http.StatusOK || rec.Body.String() != "source" ||
			rec.Header().Get("Content-Disposition") != disposition || rec.Header().Get("Content-Type") != "text/x-test" {
			t.Errorf("HTTP %d %q %v", rec.Code, rec.Body, rec.Header())
		}
	})

	t.Run(instance+"/multipart", func(t *testing.T) {
		rec := do(t, http.MethodPost, getNewMultipartURL("", bucket, "multipart"), "", nil, nil)
		var upload sseReplTestInitResult
		if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil || rec.Code != http.StatusOK {
			t.Fatalf("initiate: HTTP %d %s", rec.Code, rec.Body)
		}
		part := do(t, http.MethodPut, getPutObjectPartURL("", bucket, "multipart", upload.UploadID, "1"), "data", nil, nil)
		if part.Code != http.StatusOK {
			t.Fatalf("part: HTTP %d %s", part.Code, part.Body)
		}
		body := fmt.Sprintf("<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>",
			strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`))
		if rec = do(t, http.MethodPost, getCompleteMultipartUploadURL("", bucket, "multipart", upload.UploadID), body, nil, nil); rec.Code != http.StatusOK {
			t.Fatalf("complete: HTTP %d %s", rec.Code, rec.Body)
		}
	})

	// Metadata from the query keeps working where it is signed (V4), sent by
	// the holder of the credentials (V2 header) or unauthenticated by design.
	bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(fmt.Sprintf(
		`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)), bucket)
	if err != nil {
		t.Fatal(err)
	}
	minioHeaderVersioning(bucket, bp)
	for _, mode := range []string{"presigned-v4", "signed-v4", "signed-v2", "anonymous"} {
		t.Run(instance+"/query-metadata/"+mode, func(t *testing.T) {
			target := makeTestTargetURL("", bucket, "query-"+mode, url.Values{"x-amz-meta-test": {"value"}})
			rec := minioHeaderDo(t, router, minioHeaderRequest(t, mode, http.MethodPut, target, []byte("data"), cred))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
			}
			oi, err := obj.GetObjectInfo(t.Context(), bucket, "query-"+mode, ObjectOptions{})
			if err != nil || oi.UserDefined["x-amz-meta-test"] != "value" {
				t.Errorf("metadata %v, error %v", oi.UserDefined, err)
			}
		})
	}
}

// sdkPresignV2 presigns the way the AWS SDKs do: Content-Type, Content-MD5 and
// x-amz-* headers are signed, sent as headers and also copied to the query with
// lower-case names. It shares no code with the server's verification. The query
// of target may only have parameters that V2 signs.
func sdkPresignV2(t *testing.T, method, target, body string, header http.Header, cred auth.Credentials) *http.Request {
	t.Helper()
	r, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	expires := fmt.Sprint(time.Now().Add(10 * time.Minute).Unix())
	query := []string{
		"AWSAccessKeyId=" + url.QueryEscape(cred.AccessKey),
		"Expires=" + expires,
	}
	var amz []string // sorted by name, not by whole line
	signed := make(map[string]string)
	for name, values := range header {
		r.Header[name] = values
		lower, value := strings.ToLower(name), strings.Join(values, ",")
		if strings.HasPrefix(lower, "x-amz-") {
			amz = append(amz, lower)
			signed[lower] = value
		}
		if strings.HasPrefix(lower, "x-amz-") || lower == "content-type" || lower == "content-md5" {
			query = append(query, lower+"="+url.QueryEscape(value))
		}
	}
	sort.Strings(amz)
	for i, name := range amz {
		amz[i] = name + ":" + signed[name] + "\n"
	}
	resource := r.URL.EscapedPath()
	if r.URL.RawQuery != "" {
		resource += "?" + strings.TrimSuffix(r.URL.RawQuery, "=")
		query = append([]string{r.URL.RawQuery}, query...)
	}
	mac := hmac.New(sha1.New, []byte(cred.SecretKey))
	fmt.Fprintf(mac, "%s\n%s\n%s\n%s\n%s%s", method, header.Get("Content-MD5"), header.Get("Content-Type"), expires, strings.Join(amz, ""), resource)
	query = append(query, "Signature="+url.QueryEscape(base64.StdEncoding.EncodeToString(mac.Sum(nil))))
	r.URL.RawQuery = strings.Join(query, "&")
	return r
}

// Presigned V2 uploads may repeat signed headers in the query. The stored
// metadata comes from the headers only.
func TestAPIPresignedV2SignedHeaderQuery(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPresignedV2SignedHeaderQuery})
}

func testAPIPresignedV2SignedHeaderQuery(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	minioHeaderVersioning(bucket, nil)
	if _, err := obj.PutObject(t.Context(), bucket, "source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	check := func(t *testing.T, header http.Header, metadata map[string]string) {
		t.Helper()
		got := make(map[string]string)
		for k, v := range metadata {
			lower := strings.ToLower(k)
			if previous, ok := got[lower]; ok && lower != "x-amz-storage-class" {
				t.Errorf("%q is stored twice: %q and %q", k, previous, v)
			}
			got[lower] = v
		}
		if want := header.Get("Content-Type"); want != "" && got["content-type"] != want {
			t.Errorf("content type %q, want %q", got["content-type"], want)
		}
		for name := range header {
			if lower := strings.ToLower(name); strings.HasPrefix(lower, "x-amz-meta-") {
				if value, ok := metadata[name]; !ok || value != header.Get(name) {
					t.Errorf("%s: %q, want %q", name, value, header.Get(name))
				}
			}
		}
		for name := range got {
			if name == "expires" || strings.HasPrefix(name, "x-amz-meta-") && header.Get(name) == "" {
				t.Errorf("unexpected metadata %s", name)
			}
		}
	}
	headers := map[string]http.Header{
		"none":          {},
		"content-type":  {"Content-Type": {"image/png"}},
		"metadata":      {"X-Amz-Meta-Owner": {"alice, bob"}},
		"storage-class": {"X-Amz-Storage-Class": {"REDUCED_REDUNDANCY"}},
		"tagging":       {"X-Amz-Tagging": {"project=blue&team=a%20b"}},
		"acl":           {"X-Amz-Acl": {"private"}},
		"all": {
			"Content-Type": {"text/plain; charset=utf-8"}, "Content-Md5": {getMD5HashBase64([]byte("data"))},
			"X-Amz-Meta-Owner": {"alice"}, "X-Amz-Meta-Other": {"1+1=2 %41"}, "X-Amz-Storage-Class": {"REDUCED_REDUNDANCY"},
			"X-Amz-Tagging": {"project=blue"}, "X-Amz-Acl": {"private"},
		},
	}
	for name, header := range headers {
		class, objTags := header.Get(xhttp.AmzStorageClass), header.Get(xhttp.AmzObjectTagging)
		t.Run(instance+"/put/"+name, func(t *testing.T) {
			object := "put-" + name + "/object"
			rec := minioHeaderDo(t, router, sdkPresignV2(t, http.MethodPut, getPutObjectURL("", bucket, object), "data", header, cred))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
			}
			oi, content := minioHeaderObject(t, obj, bucket, object, "")
			check(t, header, oi.UserDefined)
			if want := header.Get("Content-Type"); want != "" && oi.ContentType != want {
				t.Errorf("content type %q, want %q", oi.ContentType, want)
			}
			if string(content) != "data" || oi.UserTags != objTags || class != "" && oi.StorageClass != class {
				t.Errorf("stored %q with tags %q and class %q", content, oi.UserTags, oi.StorageClass)
			}
		})
		t.Run(instance+"/copy/"+name, func(t *testing.T) {
			object := "copy-" + name + "/object"
			h := header.Clone()
			h.Del("Content-MD5")
			h.Set(xhttp.AmzCopySource, "/"+bucket+"/source")
			h.Set(xhttp.AmzMetadataDirective, replaceDirective)
			h.Set("X-Amz-Tagging-Directive", replaceDirective)
			rec := minioHeaderDo(t, router, sdkPresignV2(t, http.MethodPut, getPutObjectURL("", bucket, object), "", h, cred))
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
			}
			oi, _ := minioHeaderObject(t, obj, bucket, object, "")
			check(t, header, oi.UserDefined)
			if oi.UserTags != objTags || class != "" && oi.StorageClass != class {
				t.Errorf("stored tags %q and class %q", oi.UserTags, oi.StorageClass)
			}
		})
		t.Run(instance+"/multipart/"+name, func(t *testing.T) {
			object := "multipart-" + name + "/object"
			h := header.Clone()
			h.Del("Content-MD5")
			rec := minioHeaderDo(t, router, sdkPresignV2(t, http.MethodPost, getNewMultipartURL("", bucket, object), "", h, cred))
			var upload sseReplTestInitResult
			if err := xml.Unmarshal(rec.Body.Bytes(), &upload); err != nil || rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
			}
			mi, err := obj.GetMultipartInfo(t.Context(), bucket, object, upload.UploadID, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			check(t, header, mi.UserDefined)
		})
	}

	owner := http.Header{"X-Amz-Meta-Owner": {"alice"}}
	image := http.Header{"Content-Type": {"image/png"}}
	query := func(old, updated string) func(*http.Request) {
		return func(r *http.Request) {
			if !strings.Contains(r.URL.RawQuery, old) {
				t.Fatalf("no %q in the query", old)
			}
			r.URL.RawQuery = strings.Replace(r.URL.RawQuery, old, updated, 1)
		}
	}
	extra := func(param string) func(*http.Request) {
		return func(r *http.Request) { r.URL.RawQuery += "&" + param }
	}
	remove := func(name string) func(*http.Request) { return func(r *http.Request) { r.Header.Del(name) } }
	repeat := func(name string) func(*http.Request) {
		return func(r *http.Request) { r.Header.Add(name, r.Header.Get(name)) }
	}
	type rejected struct {
		header http.Header
		change func(*http.Request)
	}
	cases := map[string]rejected{
		"metadata-other-query":       {owner, query("x-amz-meta-owner=alice", "x-amz-meta-owner=mallory")},
		"metadata-empty-query":       {owner, query("x-amz-meta-owner=alice", "x-amz-meta-owner=")},
		"metadata-letter-case-value": {owner, query("x-amz-meta-owner=alice", "x-amz-meta-owner=Alice")},
		"metadata-spaces":            {owner, query("x-amz-meta-owner=alice", "x-amz-meta-owner=alice%20")},
		"metadata-other-header":      {owner, func(r *http.Request) { r.Header.Set("X-Amz-Meta-Owner", "mallory") }},
		"metadata-no-header":         {owner, remove("X-Amz-Meta-Owner")},
		"metadata-unrelated":         {owner, extra("x-amz-meta-other=alice")},
		"metadata-repeated-query":    {owner, extra("x-amz-meta-owner=alice")},
		"metadata-repeated-case":     {owner, extra("X-Amz-Meta-Owner=alice")},
		"metadata-repeated-header":   {owner, repeat("X-Amz-Meta-Owner")},
		"metadata-joined-headers":    {http.Header{"X-Amz-Meta-Owner": {"alice", "bob"}}, nil},
		"metadata-first-of-headers":  {http.Header{"X-Amz-Meta-Owner": {"alice", "bob"}}, query("alice%2Cbob", "alice")},
		"content-type-other-query":   {image, query("image%2Fpng", "text%2Fhtml")},
		"content-type-other-header":  {image, func(r *http.Request) { r.Header.Set("Content-Type", "text/html") }},
		"content-type-no-header":     {image, remove("Content-Type")},
		"content-type-no-value":      {http.Header{}, extra("content-type=")},
		"content-type-repeated":      {image, repeat("Content-Type")},
		"content-type-second":        {image, func(r *http.Request) { r.Header.Add("Content-Type", "text/html") }},
		"content-type-query-case":    {image, extra("Content-Type=image%2Fpng")},
		"storage-class-no-header":    {http.Header{"X-Amz-Storage-Class": {"REDUCED_REDUNDANCY"}}, remove("X-Amz-Storage-Class")},
		"tagging-other-query":        {http.Header{"X-Amz-Tagging": {"a=1"}}, query("a%3D1", "a%3D2")},
	}
	// V2 doesn't sign these headers, so equal values prove nothing.
	for _, name := range []string{"Cache-Control", "Content-Disposition", "Content-Encoding", "Content-Language", "Expires", "X-Minio-Meta-Owner"} {
		cases["unsigned-"+strings.ToLower(name)] = rejected{http.Header{name: {"value"}}, extra(strings.ToLower(name) + "=value")}
	}
	for name, tc := range cases {
		t.Run(instance+"/rejected/"+name, func(t *testing.T) {
			object := "rejected-" + name + "/object"
			do := func(method, target, body string) *httptest.ResponseRecorder {
				r := sdkPresignV2(t, method, target, body, tc.header.Clone(), cred)
				if tc.change != nil {
					tc.change(r)
				}
				return minioHeaderDo(t, router, r)
			}
			for operation, rec := range map[string]*httptest.ResponseRecorder{
				"put":       do(http.MethodPut, getPutObjectURL("", bucket, object), "data"),
				"multipart": do(http.MethodPost, getNewMultipartURL("", bucket, object), ""),
			} {
				if rec.Code != http.StatusForbidden && rec.Code != http.StatusBadRequest {
					t.Errorf("%s: HTTP %d %s", operation, rec.Code, rec.Body)
				}
			}
			if got := minioHeaderVersions(t, obj, bucket, object); len(got) != 0 {
				t.Errorf("rejected request stored %v", got)
			}
			mpReplicaAssertNoUpload(t, obj, bucket, object)
		})
	}
}
