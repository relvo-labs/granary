// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/minio/zipindex"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
)

// Member names are deliberately "sensitive looking": the advisories describe
// tenant and customer identifiers leaking through archive listings.
const (
	zipListTestObject  = "dir/archive.zip"
	zipListTestMember  = "tenant-acme/2026-12-04/customer-report.txt"
	zipListTestMember2 = "tenant-acme/notes.txt"
	zipListTestSecret  = "tenant-acme"
	zipListTestContent = "member-content"
)

func zipListTestArchive(t *testing.T) []byte {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range []string{zipListTestMember, zipListTestMember2} {
		entry, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(entry, zipListTestContent); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

func zipListTestURL(bucket string, query url.Values) string {
	query.Set("list-type", "2")
	return makeTestTargetURL("", bucket, "", query)
}

func zipListTestKeys(t *testing.T, rec *httptest.ResponseRecorder) []string {
	t.Helper()
	var resp ListObjectsV2Response
	if err := xml.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode listing: %v: %s", err, rec.Body.String())
	}
	keys := make([]string, 0, len(resp.Contents))
	for _, c := range resp.Contents {
		keys = append(keys, c.Key)
	}
	return keys
}

func zipListTestAssertMembers(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("HTTP %d, want 200: %s", rec.Code, rec.Body.String())
	}
	keys := zipListTestKeys(t, rec)
	want := []string{zipListTestObject + "/" + zipListTestMember, zipListTestObject + "/" + zipListTestMember2}
	if strings.Join(keys, ",") != strings.Join(want, ",") {
		t.Fatalf("listed %q, want %q", keys, want)
	}
}

// zipListTestAssertNoDisclosure requires a response that carries nothing
// derived from the archive: no member names and, for a denial, the generic
// AccessDenied error used for every unauthorized archive.
func zipListTestAssertNoDisclosure(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int) {
	t.Helper()
	if rec.Code != wantStatus {
		t.Errorf("HTTP %d, want %d: %s", rec.Code, wantStatus, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), zipListTestSecret) {
		t.Errorf("response discloses archive member names: %s", rec.Body.String())
	}
	if wantStatus == http.StatusForbidden && !strings.Contains(rec.Body.String(), "<Code>AccessDenied</Code>") {
		t.Errorf("want AccessDenied error, got: %s", rec.Body.String())
	}
	if wantStatus == http.StatusOK {
		if keys := zipListTestKeys(t, rec); len(keys) != 0 {
			t.Errorf("unexpected keys %q", keys)
		}
	}
}

func zipListTestStoredIndex(t *testing.T, obj ObjectLayer, bucket, object string) (archiveType string, index string, ok bool) {
	t.Helper()
	oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	index, ok = oi.UserDefined[archiveInfoMetadataKey]
	return oi.UserDefined[archiveTypeMetadataKey], index, ok
}

// TestListObjectsInArchiveRequiresGetObject covers CVE-2026-55816: listing the
// members of a zip object must require s3:GetObject on that zip object, in
// addition to s3:ListBucket on the bucket.
func TestListObjectsInArchiveRequiresGetObject(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListObjectsInArchiveRequiresGetObject})
}

func testListObjectsInArchiveRequiresGetObject(obj ObjectLayer, instanceType, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
	user := newTaggingTestUser(t)
	archive := zipListTestArchive(t)

	listBucket := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::%s"}`, bucket)
	getAll := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
	policies := []struct {
		name       string
		statements string
		stored     string // tags stored on the zip object
		allowed    bool
	}{
		{"list-only", listBucket, "", false},
		{"get-only", getAll, "", false},
		{"list+get", listBucket + "," + getAll, "", true},
		{"list+get-dir", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/dir/*"}`, bucket), "", true},
		{"list+get-other-prefix", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/other/*"}`, bucket), "", false},
		// Read access to the virtual member paths is not read access to the archive.
		{"list+get-members-only", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/%s/*"}`, bucket, zipListTestObject), "", false},
		{"list+get+deny-zip", listBucket + "," + getAll + fmt.Sprintf(`,{"Effect":"Deny","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/%s"}`, bucket, zipListTestObject), "", false},
		{"list+get-tag-match", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"value"}}}`, bucket), "test=value", true},
		{"list+get-tag-mismatch", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"value"}}}`, bucket), "test=denied", false},
		// s3:versionid must describe the version actually listed (the latest),
		// not a versionId query parameter supplied with the listing request.
		{"list+get-versionid-spoof", listBucket + fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:versionid":"spoofed"}}}`, bucket), "", false},
	}

	type variant struct {
		name   string
		query  url.Values
		raw    string // raw query, overrides query when set
		header http.Header
		// extract reports whether the request takes the archive-listing path.
		extract bool
	}
	hdr := func(values ...string) http.Header {
		h := http.Header{}
		for _, v := range values {
			h.Add("x-MINIO-extract", v) // canonicalized as a server would.
		}
		return h
	}
	q := func(kv ...string) url.Values {
		v := url.Values{}
		for i := 0; i+1 < len(kv); i += 2 {
			v.Add(kv[i], kv[i+1])
		}
		return v
	}
	variants := []variant{
		{name: "header", query: q("prefix", zipListTestObject+"/"), header: hdr("true"), extract: true},
		{name: "header-subprefix", query: q("prefix", zipListTestObject+"/tenant-acme/", "delimiter", "/"), header: hdr("true"), extract: true},
		{name: "header-nested-zip", query: q("prefix", zipListTestObject+"/nested.zip/"), header: hdr("true"), extract: true},
		{name: "header-start-after", query: q("prefix", zipListTestObject+"/", "start-after", zipListTestObject+"/a"), header: hdr("true"), extract: true},
		{name: "header-metadata", query: q("prefix", zipListTestObject+"/", "metadata", "true"), header: hdr("true"), extract: true},
		{name: "header-duplicate-true-first", query: q("prefix", zipListTestObject+"/"), header: hdr("true", "false"), extract: true},
		{name: "header-versionid-query", query: q("prefix", zipListTestObject+"/", "versionId", "spoofed"), header: hdr("true"), extract: true},
		{name: "header-encoded-prefix", raw: "list-type=2&prefix=dir%2Farchive%2Ezip%2F", header: hdr("true"), extract: true},
		// Not archive-listing requests: these must be ordinary listings that
		// return nothing from inside the archive.
		{name: "header-duplicate-false-first", query: q("prefix", zipListTestObject+"/"), header: hdr("false", "true")},
		{name: "header-uppercase-value", query: q("prefix", zipListTestObject+"/"), header: hdr("TRUE")},
		{name: "query-param", query: q("prefix", zipListTestObject+"/", xMinIOExtract, "true")},
		{name: "query-param-mixed-case", query: q("prefix", zipListTestObject+"/", "X-Minio-Extract", "true")},
	}

	for _, pol := range policies {
		for _, v := range variants {
			for _, identity := range []struct {
				name string
				cred auth.Credentials
			}{{"signed-user", user}, {"anonymous", auth.AnonymousCredentials}} {
				t.Run(fmt.Sprintf("%s/%s/%s/%s", instanceType, identity.name, pol.name, v.name), func(t *testing.T) {
					// Fresh object for every case, so that no index from a
					// previous allowed listing is present.
					if _, err := obj.PutObject(t.Context(), bucket, zipListTestObject, mustGetPutObjReader(t, bytes.NewReader(archive), int64(len(archive)), "", ""),
						ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: pol.stored}}); err != nil {
						t.Fatal(err)
					}
					setTaggingTestPolicy(t, bucket, user, pol.statements)
					target := makeTestTargetURL("", bucket, "", nil)
					if v.raw != "" {
						target += "?" + v.raw
					} else {
						target = zipListTestURL(bucket, v.query)
					}
					rec := existingTagsTestRequest(t, router, http.MethodGet, target, "", v.header, identity.cred)
					switch {
					case !v.extract && strings.HasPrefix(pol.name, "list"):
						zipListTestAssertNoDisclosure(t, rec, http.StatusOK)
					case !pol.allowed || !v.extract:
						zipListTestAssertNoDisclosure(t, rec, http.StatusForbidden)
					case v.name == "header":
						zipListTestAssertMembers(t, rec)
					default:
						if rec.Code != http.StatusOK {
							t.Errorf("HTTP %d, want 200: %s", rec.Code, rec.Body.String())
						}
					}
					if !pol.allowed || !v.extract {
						// A rejected or non-archive request must not have
						// read the archive to build and persist its index.
						if _, _, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject); ok {
							t.Error("archive index was built for a request that may not read the archive")
						}
					}
				})
			}
		}
	}

	// Denial must not reveal whether the archive exists.
	for _, identity := range []struct {
		name string
		cred auth.Credentials
	}{{"signed-user", user}, {"anonymous", auth.AnonymousCredentials}} {
		t.Run(instanceType+"/"+identity.name+"/missing-archive", func(t *testing.T) {
			setTaggingTestPolicy(t, bucket, user, listBucket)
			rec := existingTagsTestRequest(t, router, http.MethodGet, zipListTestURL(bucket, url.Values{"prefix": {"dir/missing.zip/"}}), "", hdr("true"), identity.cred)
			zipListTestAssertNoDisclosure(t, rec, http.StatusForbidden)

			// With read access, a missing archive keeps the existing behavior: an empty listing.
			setTaggingTestPolicy(t, bucket, user, listBucket+","+getAll)
			rec = existingTagsTestRequest(t, router, http.MethodGet, zipListTestURL(bucket, url.Values{"prefix": {"dir/missing.zip/"}}), "", hdr("true"), identity.cred)
			zipListTestAssertNoDisclosure(t, rec, http.StatusOK)
		})
	}
}

// TestListObjectsInArchiveVersions checks that authorization uses the stored
// tags of the version that is listed (the latest), and that its index is
// stored on that version only.
func TestListObjectsInArchiveVersions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instanceType, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		archive := zipListTestArchive(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::%s"},
			{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"value"}}}`, bucket, bucket))
		extract := http.Header{}
		extract.Set(xMinIOExtract, "true")
		for _, tc := range []struct{ older, latest string }{{"test=value", "test=denied"}, {"test=denied", "test=value"}} {
			t.Run(fmt.Sprintf("%s/older=%s/latest=%s", instanceType, tc.older, tc.latest), func(t *testing.T) {
				var versions []string
				for _, tags := range []string{tc.older, tc.latest} {
					info, err := obj.PutObject(t.Context(), bucket, zipListTestObject, mustGetPutObjReader(t, bytes.NewReader(archive), int64(len(archive)), "", ""),
						ObjectOptions{Versioned: true, UserDefined: map[string]string{xhttp.AmzObjectTagging: tags}})
					if err != nil {
						t.Fatal(err)
					}
					versions = append(versions, info.VersionID)
				}
				query := url.Values{"prefix": {zipListTestObject + "/"}}
				if tc.latest != "test=value" {
					// A versionId naming the readable older version must not change the decision.
					query.Set("versionId", versions[0])
				}
				rec := existingTagsTestRequest(t, router, http.MethodGet, zipListTestURL(bucket, query), "", extract, user)
				if tc.latest == "test=value" {
					zipListTestAssertMembers(t, rec)
				} else {
					zipListTestAssertNoDisclosure(t, rec, http.StatusForbidden)
				}
				for i, vid := range versions {
					oi, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{VersionID: vid})
					if err != nil {
						t.Fatal(err)
					}
					// Listing never stores an index; only uploads do.
					if _, indexed := oi.UserDefined[archiveInfoMetadataKey]; indexed {
						t.Errorf("version %d was indexed by a listing", i)
					}
				}
			})
		}
	}})
}

func zipListTestSSECHeader() http.Header {
	key := bytes.Repeat([]byte{0x42}, 32)
	sum := md5.Sum(key)
	h := http.Header{}
	h.Set(xhttp.AmzServerSideEncryptionCustomerAlgorithm, xhttp.AmzEncryptionAES)
	h.Set(xhttp.AmzServerSideEncryptionCustomerKey, base64.StdEncoding.EncodeToString(key))
	h.Set(xhttp.AmzServerSideEncryptionCustomerKeyMD5, base64.StdEncoding.EncodeToString(sum[:]))
	return h
}

func zipListTestEnableKMS(t *testing.T) {
	t.Helper()
	KMS, err := kms.ParseSecretKey("my-minio-key:5lF+0pJM0OWwlQrvK2S/I7W9mO4a6rJJI7wzj7v09cw=")
	if err != nil {
		t.Fatal(err)
	}
	prevKMS, prevTLS := GlobalKMS, globalIsTLS
	GlobalKMS = KMS
	globalIsTLS = true // SSE-C is only accepted over TLS.
	t.Cleanup(func() { GlobalKMS, globalIsTLS = prevKMS, prevTLS })
}

func zipListTestPut(t *testing.T, router http.Handler, cred auth.Credentials, bucket, object string, data []byte, header http.Header) {
	t.Helper()
	rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object), string(data), header, cred)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT %s: HTTP %d: %s", object, rec.Code, rec.Body.String())
	}
}

func zipListTestGetMember(t *testing.T, router http.Handler, cred auth.Credentials, bucket, object string) {
	t.Helper()
	header := http.Header{}
	header.Set(xMinIOExtract, "true")
	rec := existingTagsTestRequest(t, router, http.MethodGet, getGetObjectURL("", bucket, object+"/"+zipListTestMember), "", header, cred)
	if rec.Code != http.StatusOK || rec.Body.String() != zipListTestContent {
		t.Fatalf("GET member: HTTP %d: %q", rec.Code, rec.Body.String())
	}
}

// TestListObjectsInArchiveSSEIndex covers CVE-2026-55817: reading an archive
// (listing, member GET/HEAD) never stores an index, so no index of an
// encrypted object is stored in plaintext; indexes stored earlier, sealed or
// legacy plaintext, stay readable.
func TestListObjectsInArchiveSSEIndex(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListObjectsInArchiveSSEIndex})
}

func zipListTestHeadMember(t *testing.T, router http.Handler, cred auth.Credentials, bucket, object string) {
	t.Helper()
	header := http.Header{}
	header.Set(xMinIOExtract, "true")
	rec := existingTagsTestRequest(t, router, http.MethodHead, getGetObjectURL("", bucket, object+"/"+zipListTestMember), "", header, cred)
	if rec.Code != http.StatusOK {
		t.Fatalf("HEAD member: HTTP %d", rec.Code)
	}
}

func testListObjectsInArchiveSSEIndex(obj ObjectLayer, instanceType, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
	zipListTestEnableKMS(t)
	archive := zipListTestArchive(t)
	extract := http.Header{}
	extract.Set(xMinIOExtract, "true")
	listURL := zipListTestURL(bucket, url.Values{"prefix": {zipListTestObject + "/"}})

	sseHeaders := map[string]http.Header{"SSE-S3": {}, "SSE-KMS": {}, "unencrypted": nil}
	sseHeaders["SSE-S3"].Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
	sseHeaders["SSE-KMS"].Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionKMS)
	sseHeaders["SSE-KMS"].Set(xhttp.AmzServerSideEncryptionKmsID, "my-minio-key")
	for name, header := range sseHeaders {
		t.Run(instanceType+"/"+name+"/reads-store-no-index", func(t *testing.T) {
			zipListTestPut(t, router, cred, bucket, zipListTestObject, archive, header)
			before, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			noIndex := func(after string) {
				t.Helper()
				if _, _, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject); ok {
					t.Errorf("an archive index was stored by %s", after)
				}
			}
			noIndex("the upload")
			zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, cred))
			noIndex("a listing")
			zipListTestGetMember(t, router, cred, bucket, zipListTestObject)
			noIndex("a member GET")
			zipListTestHeadMember(t, router, cred, bucket, zipListTestObject)
			noIndex("a member HEAD")
			zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, cred))
			after, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if !after.ModTime.Equal(before.ModTime) || after.ETag != before.ETag {
				t.Error("reads changed the archive object")
			}
		})
	}

	// Sealed indexes stored by earlier Granary releases (archive read path)
	// stay readable and unchanged.
	t.Run(instanceType+"/SSE-S3/existing-sealed-index-readable", func(t *testing.T) {
		zipListTestPut(t, router, cred, bucket, zipListTestObject, archive, sseHeaders["SSE-S3"])
		oi, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		encryptFn, err := oi.metadataEncryptFn(nil)
		if err != nil || encryptFn == nil {
			t.Fatalf("encryption function: %v", err)
		}
		if _, err = updateObjectMetadataWithZipInfo(t.Context(), obj, bucket, zipListTestObject, ObjectOptions{EncryptFn: encryptFn}); err != nil {
			t.Fatal(err)
		}
		typ, sealed, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject)
		if !ok || typ != archiveTypeEnc || strings.Contains(sealed, zipListTestSecret) {
			t.Fatalf("fixture index type %q (present %t)", typ, ok)
		}
		zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, cred))
		zipListTestGetMember(t, router, cred, bucket, zipListTestObject)
		if typ, index, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject); !ok || typ != archiveTypeEnc || index != sealed {
			t.Errorf("sealed index changed by a read (type %q, present %t)", typ, ok)
		}
	})

	// The server holds no SSE-C key, so it can neither seal an index nor
	// (without the client's key) read the archive. No plaintext index may be
	// persisted, whatever the listing returns.
	t.Run(instanceType+"/SSE-C/listing-never-persists-plaintext", func(t *testing.T) {
		zipListTestPut(t, router, cred, bucket, zipListTestObject, archive, zipListTestSSECHeader())
		listHeaders := []http.Header{extract, zipListTestSSECHeader()}
		listHeaders[1].Set(xMinIOExtract, "true")
		for _, h := range listHeaders {
			rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", h, cred)
			t.Logf("SSE-C listing (client key sent: %t): HTTP %d", h.Get(xhttp.AmzServerSideEncryptionCustomerKey) != "", rec.Code)
			if strings.Contains(rec.Body.String(), zipListTestSecret) && rec.Code != http.StatusOK {
				t.Errorf("error response discloses member names: %s", rec.Body.String())
			}
			typ, index, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject)
			if ok && (typ != archiveTypeEnc || strings.Contains(index, zipListTestSecret)) {
				t.Fatalf("SSE-C archive index persisted unsealed (type %q)", typ)
			}
		}
	})

	// Fail closed: a caller that supplies no encryption function must not
	// cause a plaintext index to be stored for an encrypted object.
	t.Run(instanceType+"/SSE-S3/index-without-encryptfn-not-persisted", func(t *testing.T) {
		zipListTestPut(t, router, cred, bucket, zipListTestObject, archive, sseHeaders["SSE-S3"])
		zipInfo, err := updateObjectMetadataWithZipInfo(t.Context(), obj, bucket, zipListTestObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if files, err := zipindex.DeserializeFiles(zipInfo); err != nil || len(files) != 2 {
			t.Fatalf("returned index: %d files, %v", len(files), err)
		}
		typ, index, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject)
		if ok && (typ != archiveTypeEnc || strings.Contains(index, zipListTestSecret)) {
			t.Fatalf("plaintext archive index persisted for an encrypted object (type %q)", typ)
		}
		zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, cred))
	})

	// Objects indexed by an affected release keep a plaintext index; they must
	// still list and extract after the fix.
	t.Run(instanceType+"/SSE-S3/legacy-plaintext-index-readable", func(t *testing.T) {
		zipListTestPut(t, router, cred, bucket, zipListTestObject, archive, sseHeaders["SSE-S3"])
		srcInfo, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		files, err := zipindex.ReadDir(archive, int64(len(archive)), nil)
		if err != nil {
			t.Fatal(err)
		}
		files.OptimizeSize()
		legacy, err := files.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = obj.PutObjectMetadata(t.Context(), bucket, zipListTestObject, ObjectOptions{
			MTime:     srcInfo.ModTime,
			VersionID: srcInfo.VersionID,
			EvalMetadataFn: func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
				oi.UserDefined[archiveTypeMetadataKey] = archiveType
				oi.UserDefined[archiveInfoMetadataKey] = string(legacy)
				return ReplicateDecision{}, nil
			},
		}); err != nil {
			t.Fatal(err)
		}

		zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, cred))
		zipListTestGetMember(t, router, cred, bucket, zipListTestObject)
		if typ, index, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject); !ok || typ != archiveType || index != string(legacy) {
			t.Errorf("legacy index changed by a read (type %q, present %t)", typ, ok)
		}
	})
}

// zipRaceObjectLayer runs a hook at a chosen point of an archive request to
// simulate a concurrent writer. Hooks fire once, for the archive object only.
type zipRaceObjectLayer struct {
	ObjectLayer
	object     string
	looked     bool
	beforeRead func() // after the first GetObjectInfo, before the first GetObjectNInfo
	// poolReread emulates erasureServerPools.GetObjectNInfo with several
	// pools: preconditions are checked against the latest object, then the
	// selected pool is read again without them (and without the same lock).
	// The hook runs between the two.
	poolReread func()
	beforeMeta func() // before the first PutObjectMetadata
}

func (z *zipRaceObjectLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	oi, err := z.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
	if object == z.object {
		z.looked = true
	}
	return oi, err
}

func (z *zipRaceObjectLayer) GetObjectNInfo(ctx context.Context, bucket, object string, rs *HTTPRangeSpec, h http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	if object == z.object && z.looked && z.beforeRead != nil {
		hook := z.beforeRead
		z.beforeRead = nil
		hook()
	}
	if object == z.object && z.looked && z.poolReread != nil {
		hook := z.poolReread
		z.poolReread = nil
		if opts.CheckPrecondFn != nil {
			oi, err := z.ObjectLayer.GetObjectInfo(ctx, bucket, object, ObjectOptions{VersionID: opts.VersionID})
			if err != nil {
				return nil, err
			}
			if opts.CheckPrecondFn(oi) {
				return nil, PreConditionFailed{}
			}
		}
		hook()
		opts.CheckPrecondFn = nil
	}
	return z.ObjectLayer.GetObjectNInfo(ctx, bucket, object, rs, h, opts)
}

func (z *zipRaceObjectLayer) PutObjectMetadata(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if object == z.object && z.beforeMeta != nil {
		hook := z.beforeMeta
		z.beforeMeta = nil
		hook()
	}
	return z.ObjectLayer.PutObjectMetadata(ctx, bucket, object, opts)
}

func zipListTestArchiveOf(t *testing.T, names ...string) []byte {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	for _, name := range names {
		entry, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(entry, zipListTestContent); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// TestListObjectsInArchiveConcurrentChange checks that only an object the
// caller may read is listed, whatever replaces or re-tags an unversioned zip
// during the request, and that a listing never stores an index that a later
// object could inherit.
func TestListObjectsInArchiveConcurrentChange(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testListObjectsInArchiveConcurrentChange})
}

func testListObjectsInArchiveConcurrentChange(obj ObjectLayer, instanceType, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
	globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
	zipListTestEnableKMS(t)
	user := newTaggingTestUser(t)
	setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:ListBucket","Resource":"arn:aws:s3:::%s"},
		{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"value"}}}`, bucket, bucket))

	const memberB = "tenant-other/secret-b.txt"
	archiveA := zipListTestArchive(t)
	archiveB := zipListTestArchiveOf(t, memberB)
	extract := http.Header{}
	extract.Set(xMinIOExtract, "true")
	listURL := zipListTestURL(bucket, url.Values{"prefix": {zipListTestObject + "/"}})

	put := func(t *testing.T, data []byte, tags string, sse bool) ObjectInfo {
		t.Helper()
		h := http.Header{}
		h.Set(xhttp.AmzObjectTagging, tags)
		if sse {
			h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		}
		zipListTestPut(t, router, cred, bucket, zipListTestObject, data, h)
		oi, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return oi
	}
	current := func(t *testing.T) ObjectInfo {
		t.Helper()
		oi, err := obj.GetObjectInfo(t.Context(), bucket, zipListTestObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return oi
	}
	assertNoIndex := func(t *testing.T) {
		t.Helper()
		if _, ok := current(t).UserDefined[archiveInfoMetadataKey]; ok {
			t.Error("a listing stored an archive index")
		}
	}
	assertListsB := func(t *testing.T) {
		t.Helper()
		rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d, want 200: %s", rec.Code, rec.Body.String())
		}
		if got := strings.Join(zipListTestKeys(t, rec), ","); got != zipListTestObject+"/"+memberB {
			t.Errorf("listed %q, want the replacement's members", got)
		}
	}
	assertDenied := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if strings.Contains(rec.Body.String(), "tenant-other") {
			t.Errorf("listing discloses the replacement's members: HTTP %d: %s", rec.Code, rec.Body.String())
		}
		zipListTestAssertNoDisclosure(t, rec, http.StatusForbidden)
	}
	race := &zipRaceObjectLayer{ObjectLayer: obj, object: zipListTestObject}
	setObjectLayer(race)
	defer setObjectLayer(obj)

	for _, sse := range []bool{false, true} {
		t.Run(fmt.Sprintf("%s/sse=%t/replaced-by-denied-before-read", instanceType, sse), func(t *testing.T) {
			put(t, archiveA, "test=value", sse)
			race.looked, race.beforeRead = false, func() { put(t, archiveB, "test=denied", sse) }
			rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
			if race.beforeRead != nil {
				t.Fatal("race hook did not run")
			}
			assertDenied(t, rec)
			assertNoIndex(t)
		})

		t.Run(fmt.Sprintf("%s/sse=%t/pool-reread-replaced-by-denied", instanceType, sse), func(t *testing.T) {
			put(t, archiveA, "test=value", sse)
			race.looked, race.poolReread = false, func() { put(t, archiveB, "test=denied", sse) }
			rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
			if race.poolReread != nil {
				t.Fatal("race hook did not run")
			}
			assertDenied(t, rec)
			assertNoIndex(t)
		})

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			t.Run(fmt.Sprintf("%s/sse=%t/member-%s-pool-reread-replaced-by-denied", instanceType, sse, method), func(t *testing.T) {
				put(t, archiveA, "test=value", sse)
				race.looked, race.poolReread = false, func() { put(t, archiveB, "test=denied", sse) }
				rec := existingTagsTestRequest(t, router, method, getGetObjectURL("", bucket, zipListTestObject+"/"+zipListTestMember), "", extract, user)
				if race.poolReread != nil {
					t.Fatal("race hook did not run")
				}
				// The index of the unreadable replacement must not decide
				// the answer (e.g. NoSuchKey for a member it lacks).
				if rec.Code != http.StatusForbidden {
					t.Errorf("HTTP %d, want 403: %s", rec.Code, rec.Body.String())
				}
				assertNoIndex(t)
			})
		}

		t.Run(fmt.Sprintf("%s/sse=%t/replaced-by-allowed-before-read", instanceType, sse), func(t *testing.T) {
			put(t, archiveA, "test=value", sse)
			race.looked, race.beforeRead = false, func() { put(t, archiveB, "test=value", sse) }
			rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
			if race.beforeRead != nil {
				t.Fatal("race hook did not run")
			}
			// Whatever is listed must be one consistent, authorized object.
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d, want 200: %s", rec.Code, rec.Body.String())
			}
			if keys := strings.Join(zipListTestKeys(t, rec), ","); keys != zipListTestObject+"/"+memberB {
				t.Errorf("listed %q, want the replacement's members", keys)
			}
			assertNoIndex(t)
			assertListsB(t)
		})

		t.Run(fmt.Sprintf("%s/sse=%t/retagged-denied-before-read", instanceType, sse), func(t *testing.T) {
			put(t, archiveA, "test=value", sse)
			race.looked, race.beforeRead = false, func() {
				if _, err := obj.PutObjectTags(t.Context(), bucket, zipListTestObject, "test=denied", ObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
			if race.beforeRead != nil {
				t.Fatal("race hook did not run")
			}
			assertDenied(t, rec)
			assertNoIndex(t)
		})
	}

	// A replacement may reuse the ETag and modification time of the object it
	// replaces (x-minio-source-etag / x-minio-source-mtime). It must never
	// end up with, or be listed through, the index of the earlier object.
	for _, tagsB := range []string{"test=value", "test=denied"} {
		t.Run(fmt.Sprintf("%s/replaced-with-same-etag-mtime/tagsB=%s", instanceType, tagsB), func(t *testing.T) {
			a, err := obj.PutObject(t.Context(), bucket, zipListTestObject, mustGetPutObjReader(t, bytes.NewReader(archiveA), int64(len(archiveA)), "", ""),
				ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: "test=value"}})
			if err != nil {
				t.Fatal(err)
			}
			replace := func() {
				if _, err := obj.PutObject(t.Context(), bucket, zipListTestObject, mustGetPutObjReader(t, bytes.NewReader(archiveB), int64(len(archiveB)), "", ""),
					ObjectOptions{MTime: a.ModTime, PreserveETag: a.ETag, UserDefined: map[string]string{xhttp.AmzObjectTagging: tagsB}}); err != nil {
					t.Fatal(err)
				}
			}
			// Replace between building and storing an index, if the
			// listing stores one; otherwise right after the listing.
			race.looked, race.beforeMeta = false, replace
			zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user))
			if race.beforeMeta != nil {
				race.beforeMeta = nil
				replace()
			}
			b := current(t)
			if b.ETag != a.ETag || !b.ModTime.Equal(a.ModTime) {
				t.Fatal("fixture: replacement does not reuse the ETag and modification time")
			}
			assertNoIndex(t)
			if tagsB == "test=value" {
				assertListsB(t)
			} else {
				rec := existingTagsTestRequest(t, router, http.MethodGet, listURL, "", extract, user)
				assertDenied(t, rec)
				if strings.Contains(rec.Body.String(), zipListTestSecret) {
					t.Error("listing of the replacement discloses the earlier object's members")
				}
			}
		})
	}
}

// TestPutObjectExtractStoresIndex: uploading an unencrypted zip with
// x-minio-extract stores its index, which later reads use unchanged.
func TestPutObjectExtractStoresIndex(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instanceType, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		header := http.Header{}
		header.Set(xMinIOExtract, "true")
		zipListTestPut(t, router, cred, bucket, zipListTestObject, zipListTestArchive(t), header)
		typ, index, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject)
		if !ok || typ != archiveType {
			t.Fatalf("%s: index type %q (present %t), want %q", instanceType, typ, ok, archiveType)
		}
		if files, err := zipindex.DeserializeFiles([]byte(index)); err != nil || len(files) != 2 {
			t.Fatalf("%s: stored index: %d files, %v", instanceType, len(files), err)
		}
		zipListTestGetMember(t, router, cred, bucket, zipListTestObject)
		// Listings use the upload-time index and leave it as is.
		zipListTestAssertMembers(t, existingTagsTestRequest(t, router, http.MethodGet, zipListTestURL(bucket, url.Values{"prefix": {zipListTestObject + "/"}}), "", header, cred))
		if typ2, index2, ok := zipListTestStoredIndex(t, obj, bucket, zipListTestObject); !ok || typ2 != typ || index2 != index {
			t.Errorf("%s: upload-time index changed by reads", instanceType)
		}
	}})
}
