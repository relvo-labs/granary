// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/crypto"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Exercise authorized replication through the HTTP handlers, with real stored
// versions. Metadata replication uses the same self-copy and timestamps as
// replicateObject's metadata branch (issue #178).
func TestAPIReplicaLockedContent(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIReplicaLockedContent})
}

func testAPIReplicaLockedContent(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	meta := newBucketMetadata(bucket)
	meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
	var err error
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:PutObjectTagging")
	bypass := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject", "s3:BypassGovernanceRetention")
	future := UTCNow().Add(48 * time.Hour).UTC().Truncate(time.Second)
	locks := []struct {
		name, mode, hold string
		date             time.Time
		locked           bool
	}{
		{name: "compliance", mode: "COMPLIANCE", date: future, locked: true},
		{name: "hold", hold: "ON", locked: true},
		{name: "governance", mode: "GOVERNANCE", date: future, locked: true},
		{name: "expired", mode: "COMPLIANCE", date: UTCNow().Add(-time.Hour)},
		{name: "unprotected"},
	}
	fixture := func(t *testing.T, object, version string, lock int) ObjectInfo {
		t.Helper()
		md := map[string]string{}
		l := locks[lock]
		if l.mode != "" {
			md[strings.ToLower(xhttp.AmzObjectLockMode)] = l.mode
			md[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = l.date.Format(time.RFC3339)
		}
		if l.hold != "" {
			md[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = l.hold
		}
		oi, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{Versioned: true, VersionID: version, UserDefined: md})
		if err != nil {
			t.Fatal(err)
		}
		return oi
	}
	assertContent := func(t *testing.T, object, version, want string) {
		t.Helper()
		gr, err := obj.GetObjectNInfo(t.Context(), bucket, object, nil, nil, ObjectOptions{VersionID: version})
		if err != nil {
			t.Fatal(err)
		}
		defer gr.Close()
		got, err := io.ReadAll(gr)
		if err != nil || string(got) != want {
			t.Errorf("stored content=%q, want %q (err=%v)", got, want, err)
		}
	}
	assertLocked := func(t *testing.T, rec *httptest.ResponseRecorder) {
		t.Helper()
		if rec.Code != http.StatusBadRequest || mpReplicaErrorCode(t, rec) != "InvalidRequest" || !strings.Contains(rec.Body.String(), "Object is WORM protected and cannot be overwritten") {
			t.Errorf("HTTP %d: %s, want 400 InvalidRequest (WORM protected)", rec.Code, rec.Body.String())
		}
	}
	headers := func() http.Header {
		return http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
	}
	for i, l := range locks {
		t.Run(instance+"/"+l.name, func(t *testing.T) {
			t.Run("put", func(t *testing.T) {
				object := "locked-put-" + l.name
				oi := fixture(t, object, "", i)
				rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?versionId="+oi.VersionID, []byte("replacement"), headers(), replicator)
				if l.locked {
					assertLocked(t, rec)
					assertContent(t, object, oi.VersionID, "original")
				} else {
					if rec.Code != http.StatusOK {
						t.Fatalf("PUT HTTP %d: %s", rec.Code, rec.Body.String())
					}
					assertContent(t, object, oi.VersionID, "replacement")
				}
			})
			t.Run("multipart-init", func(t *testing.T) {
				object := "locked-init-" + l.name
				oi := fixture(t, object, "", i)
				rec := mpReplicaDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, object)+"&versionId="+oi.VersionID, nil, headers(), replicator)
				if l.locked {
					assertLocked(t, rec)
					mpReplicaAssertNoUpload(t, obj, bucket, object)
				} else if rec.Code != http.StatusOK {
					t.Fatalf("init HTTP %d: %s", rec.Code, rec.Body.String())
				}
				assertContent(t, object, oi.VersionID, "original")
			})
			t.Run("multipart-complete", func(t *testing.T) {
				// An upload can be initiated while the version is absent, then complete
				// after a protected destination version appears. The SDK's completion
				// has uploadId but no versionId; the initiation's stored ID controls it.
				object := "locked-complete-" + l.name
				version := mustGetUUID()
				upload := mpReplicaInit(t, router, bucket, object, "versionId="+version, headers(), replicator)
				part := mpReplicaPart(t, router, bucket, object, upload, []byte("replacement"), headers(), replicator)
				if part.Code != http.StatusOK {
					t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
				}
				fixture(t, object, version, i)
				etag := strings.Trim(strings.Join(part.Header()[xhttp.ETag], ""), `"`)
				body := []byte(fmt.Sprintf(`<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>%s</ETag></Part></CompleteMultipartUpload>`, etag))
				rec := mpReplicaDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, upload), body, headers(), replicator)
				if l.locked {
					assertLocked(t, rec)
					assertContent(t, object, version, "original")
				} else {
					if rec.Code != http.StatusOK {
						t.Fatalf("complete HTTP %d: %s", rec.Code, rec.Body.String())
					}
					assertContent(t, object, version, "replacement")
				}
			})
			t.Run("metadata", func(t *testing.T) {
				object := "locked-meta-" + l.name
				oi := fixture(t, object, "", i)
				h := headers()
				h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+object+"?versionId="+oi.VersionID)
				h.Set(xhttp.AmzMetadataDirective, "REPLACE")
				h.Set(xhttp.AmzTagDirective, "REPLACE")
				h.Set(xhttp.AmzObjectTagging, "synced=yes")
				h.Set(xhttp.ContentType, "text/replicated")
				// Changing the mode of an active GOVERNANCE retention needs a
				// bypass; see TestAPIReplicaMetadataRetentionRules.
				mode := objectlock.RetCompliance
				if l.name == "governance" {
					mode = objectlock.RetGovernance
				}
				h.Set(xhttp.AmzObjectLockMode, string(mode))
				h.Set(xhttp.AmzObjectLockRetainUntilDate, future.Add(time.Hour).Format(time.RFC3339))
				h.Set(xhttp.AmzObjectLockLegalHold, "ON")
				for _, key := range []string{xhttp.MinIOSourceTaggingTimestamp, xhttp.MinIOSourceObjectRetentionTimestamp, xhttp.MinIOSourceObjectLegalHoldTimestamp} {
					h.Set(key, UTCNow().UTC().Format(time.RFC3339))
				}
				rec := mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, h, replicator)
				if rec.Code != http.StatusOK {
					t.Fatalf("metadata HTTP %d: %s", rec.Code, rec.Body.String())
				}
				// Selecting a version requires a server-side replication request (#160).
				withoutFlag := h.Clone()
				withoutFlag.Del(xhttp.MinIOSourceReplicationRequest)
				withoutFlag.Set(xhttp.AmzObjectTagging, "synced=no")
				rec = mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, withoutFlag, replicator)
				if rec.Code != http.StatusBadRequest || mpReplicaErrorCode(t, rec) != "InvalidArgument" {
					t.Errorf("metadata without replication request HTTP %d: %s", rec.Code, rec.Body.String())
				}
				assertContent(t, object, oi.VersionID, "original")
				after, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: oi.VersionID})
				if err != nil {
					t.Fatal(err)
				}
				ret := objectlock.GetObjectRetentionMeta(after.UserDefined)
				if after.UserTags != "synced=yes" || after.ContentType != "text/replicated" || ret.Mode != mode || !ret.RetainUntilDate.Equal(future.Add(time.Hour)) || objectlock.GetObjectLegalHoldMeta(after.UserDefined).Status != objectlock.LegalHoldOn {
					t.Errorf("metadata was not synchronized: tags=%q type=%q retention=%v hold=%v", after.UserTags, after.ContentType, ret, objectlock.GetObjectLegalHoldMeta(after.UserDefined))
				}
			})
		})
	}
	// Headers and queries must not turn a content PUT into a metadata update.
	for _, tc := range []struct {
		name, query string
		h           http.Header
	}{
		{"replace", "", http.Header{xhttp.AmzMetadataDirective: {"REPLACE"}}},
		{"mixed-case", "", http.Header{"x-aMz-rEpLiCaTiOn-sTaTuS": {"REPLICA"}}},
		{"duplicate-header", "", http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA", "REPLICA"}}},
		{"multi-header", "", http.Header{xhttp.AmzMetadataDirective: {"REPLACE", "COPY"}}},
		{"encoded-query", "&%58-Amz-Metadata-Directive=%52EPLACE", nil},
		{"duplicate-query", "&X-Amz-Metadata-Directive=REPLACE&X-Amz-Metadata-Directive=COPY", nil},
	} {
		t.Run(instance+"/disguise/"+tc.name, func(t *testing.T) {
			object := "disguise-" + tc.name
			oi := fixture(t, object, "", 0)
			h := headers()
			for k, v := range tc.h {
				h.Del(k)
				h[k] = v
			}
			rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?versionId="+oi.VersionID+tc.query, []byte("replacement"), h, replicator)
			if strings.HasSuffix(tc.name, "-header") { // repeated headers are not authenticated (#256)
				repeatedHeaderRejected(t, rec)
			} else {
				assertLocked(t, rec)
			}
			assertContent(t, object, oi.VersionID, "original")
		})
	}
	for _, kind := range []string{"other-object", "other-version", "storage-class", "checksum", "encryption"} {
		t.Run(instance+"/copy-content/"+kind, func(t *testing.T) {
			object := "copy-content-" + kind
			oi := fixture(t, object, "", 0)
			src := object
			sv := oi.VersionID
			h := headers()
			h.Set(xhttp.AmzMetadataDirective, "REPLACE")
			switch kind {
			case "other-object":
				src = "other-copy-source"
				sv = fixture(t, src, "", 4).VersionID
			case "other-version":
				sv = fixture(t, src, "", 4).VersionID
			case "storage-class":
				h.Set(xhttp.AmzStorageClass, "REDUCED_REDUNDANCY")
			case "checksum":
				h.Set(xhttp.AmzChecksumAlgo, "SHA256")
			case "encryption":
				zipListTestEnableKMS(t)
				h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
			}
			if kind == "other-object" || kind == "other-version" {
				if _, err := obj.PutObject(t.Context(), bucket, src, mustGetPutObjReader(t, strings.NewReader("replacement"), 11, "", ""), ObjectOptions{Versioned: true, VersionID: sv}); err != nil {
					t.Fatal(err)
				}
			}
			h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+src+"?versionId="+url.QueryEscape(sv))
			rec := mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, h, replicator)
			assertLocked(t, rec)
			assertContent(t, object, oi.VersionID, "original")
		})
	}
	for _, pax := range []bool{false, true} {
		t.Run(fmt.Sprintf("%s/extract/pax=%t", instance, pax), func(t *testing.T) {
			object := fmt.Sprintf("extract-lock-%t/entry", pax)
			oi := fixture(t, object, "", 0)
			var archive bytes.Buffer
			tw := tar.NewWriter(&archive)
			hdr := &tar.Header{Name: "entry", Mode: 0o600, Size: 11}
			query := "?versionId=" + oi.VersionID
			if pax {
				hdr.PAXRecords = map[string]string{"minio.versionId": oi.VersionID, "minio.metadata." + xhttp.AmzBucketReplicationStatus: "REPLICA"}
				query = ""
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte("replacement")); err != nil {
				t.Fatal(err)
			}
			if err := tw.Close(); err != nil {
				t.Fatal(err)
			}
			h := headers()
			h.Set(xhttp.AmzSnowballExtract, "true")
			h.Set(xhttp.MinIOSnowballPrefix, strings.TrimSuffix(object, "/entry"))
			rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar")+query, archive.Bytes(), h, replicator)
			assertLocked(t, rec)
			assertContent(t, object, oi.VersionID, "original")
		})
	}
	t.Run(instance+"/encrypted-metadata", func(t *testing.T) {
		zipListTestEnableKMS(t)
		object := "encrypted-metadata"
		h := http.Header{}
		h.Set(xhttp.AmzServerSideEncryption, xhttp.AmzEncryptionAES)
		h.Set(xhttp.AmzObjectLockMode, "COMPLIANCE")
		h.Set(xhttp.AmzObjectLockRetainUntilDate, future.Format(time.RFC3339))
		rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), []byte("original"), h, replicator)
		if rec.Code != http.StatusOK {
			t.Fatalf("encrypted PUT HTTP %d: %s", rec.Code, rec.Body.String())
		}
		oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		oi.ContentType = "text/replicated"
		oi.UserDefined[strings.ToLower(xhttp.ContentType)] = oi.ContentType
		oi.UserTags = "encrypted=yes"
		h = headers()
		for k, v := range getCopyObjMetadata(oi, "") {
			h.Set(k, v)
		}
		h.Set(xhttp.AmzMetadataDirective, "REPLACE")
		h.Set(xhttp.AmzCopySource, "/"+bucket+"/"+object+"?versionId="+oi.VersionID)
		h.Set(xhttp.MinIOSourceTaggingTimestamp, UTCNow().UTC().Format(time.RFC3339))
		h.Set(xhttp.MinIOSourceObjectRetentionTimestamp, UTCNow().UTC().Format(time.RFC3339))
		rec = mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, h, replicator)
		if rec.Code != http.StatusOK {
			t.Fatalf("encrypted metadata HTTP %d: %s", rec.Code, rec.Body.String())
		}
		rec = mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, nil, replicator)
		if rec.Code != http.StatusOK || rec.Body.String() != "original" {
			t.Fatalf("encrypted GET HTTP %d, %d bytes; content mismatch", rec.Code, rec.Body.Len())
		}
		// A server/bucket encryption default must not re-encrypt a metadata
		// update of the existing version (or force it into the content path).
		previousAutoEncryption := globalAutoEncryption
		globalAutoEncryption = true
		t.Cleanup(func() { globalAutoEncryption = previousAutoEncryption })
		rec = mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, h, replicator)
		if rec.Code != http.StatusOK {
			t.Fatalf("default-encryption metadata HTTP %d: %s", rec.Code, rec.Body.String())
		}
		rec = mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, object)+"?versionId="+oi.VersionID, nil, nil, replicator)
		if rec.Code != http.StatusOK || rec.Body.String() != "original" {
			t.Fatalf("default-encryption GET HTTP %d, %d bytes; content mismatch", rec.Code, rec.Body.Len())
		}
		after, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: oi.VersionID})
		if err != nil || after.UserTags != "encrypted=yes" || after.ContentType != "text/replicated" || !crypto.S3.IsEncrypted(after.UserDefined) {
			t.Errorf("encrypted metadata not synchronized: tags=%q type=%q err=%v", after.UserTags, after.ContentType, err)
		}
	})
	t.Run(instance+"/missing-version", func(t *testing.T) {
		version := mustGetUUID()
		rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "missing-version")+"?versionId="+version, []byte("replacement"), headers(), replicator)
		if rec.Code != http.StatusOK {
			t.Fatalf("PUT HTTP %d: %s", rec.Code, rec.Body.String())
		}
		assertContent(t, "missing-version", version, "replacement")
	})
	for _, tc := range []struct {
		name   string
		cred   auth.Credentials
		header bool
		want   int
	}{
		{"no-bypass", bypass, false, http.StatusBadRequest}, {"no-permission", replicator, true, http.StatusForbidden}, {"authorized", bypass, true, http.StatusOK},
	} {
		t.Run(instance+"/governance-bypass/"+tc.name, func(t *testing.T) {
			object := "gov-bypass-" + tc.name
			oi := fixture(t, object, "", 2)
			h := headers()
			if tc.header {
				h.Set(xhttp.AmzObjectLockBypassGovernance, "true")
			}
			rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?versionId="+oi.VersionID, []byte("replacement"), h, tc.cred)
			if rec.Code != tc.want {
				t.Errorf("HTTP %d: %s, want %d", rec.Code, rec.Body.String(), tc.want)
			}
			want := "original"
			if tc.want == http.StatusOK {
				want = "replacement"
			}
			assertContent(t, object, oi.VersionID, want)
		})
	}
}
