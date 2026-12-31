// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Directory objects are always written to their null version. The Object Lock
// check must look at that version, whichever request writes it (#178). While it
// is protected, ordinary writes of content are rejected like replicas. They used
// to replace it. An empty ordinary write, here extract, succeeds, but does not
// change it (#177, see also TestAPIFolderMarkerLock).
func TestAPIDirectoryNullVersionLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		replicaRepairBucket(t, bucket)
		const key = "dir/"
		var archive bytes.Buffer
		tw := tar.NewWriter(&archive)
		if err := tw.WriteHeader(&tar.Header{Name: "dir/", Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		type writer struct {
			name   string
			cred   auth.Credentials
			header http.Header
			query  string
		}
		ordinary := writer{"ordinary", newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"), http.Header{}, ""}
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:GetObjectVersion", "s3:ReplicateObject")
		replicas := []writer{
			{"replica", replicator, http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}, ""},
			{"status-only", replicator, http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}}, ""},
			{"request-only", replicator, http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}, ""},
			{"mixed-case", replicator, http.Header{"x-aMz-rEpLiCaTiOn-sTaTuS": {"REPLICA"}}, ""},
			{"status-query", replicator, http.Header{}, "%58-Amz-Replication-Status=REPLICA"},
		}
		// write overwrites the directory object.
		write := func(t *testing.T, operation, prefix string, w writer) *httptest.ResponseRecorder {
			t.Helper()
			name := prefix + "/" + key
			header := w.header.Clone()
			sep := func(target string) string {
				if w.query == "" {
					return target
				}
				if strings.Contains(target, "?") {
					return target + "&" + w.query
				}
				return target + "?" + w.query
			}
			switch operation {
			case "put":
				return mpReplicaDo(t, router, http.MethodPut, sep(getPutObjectURL("", bucket, name)), []byte("replacement"), header, w.cred)
			case "copy":
				header.Set(xhttp.AmzCopySource, "/"+bucket+"/copy-source")
				return mpReplicaDo(t, router, http.MethodPut, sep(getCopyObjectURL("", bucket, name)), nil, header, w.cred)
			case "extract":
				header.Set(xhttp.AmzSnowballExtract, "true")
				header.Set(xhttp.MinIOSnowballPrefix, prefix)
				return mpReplicaDo(t, router, http.MethodPut, sep(getPutObjectURL("", bucket, "archive.tar")), archive.Bytes(), header, w.cred)
			case "init":
				return mpReplicaDo(t, router, http.MethodPost, sep(getNewMultipartURL("", bucket, name)), nil, header, w.cred)
			default: // post
				var conds []string
				var fields [][2]string
				if w.name != "ordinary" {
					conds = []string{`["eq", "$x-amz-replication-status", "REPLICA"]`}
					fields = [][2]string{{`name="x-aMz-rEpLiCaTiOn-sTaTuS"`, "REPLICA"}}
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, postReplicaRequest(t, bucket, name, w.cred, conds, fields))
				return rec
			}
		}
		replicaLockFixture(t, obj, bucket, "copy-source", "", nil)
		locks := map[string]map[string]string{
			"compliance":  {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
			"governance":  {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
			"hold":        {lockHoldKey: "ON"},
			"expired":     {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(-time.Hour)},
			"unprotected": {},
			"missing":     nil,
		}
		for _, operation := range []string{"put", "copy", "extract", "init", "post"} {
			for _, w := range append([]writer{ordinary}, replicas...) {
				if w.name == "status-query" && (operation == "copy" || operation == "extract") {
					continue // these only take the status from headers or PAX records
				}
				if operation == "post" && w.name != "ordinary" && w.name != "replica" {
					continue // POST takes the status from its form
				}
				for lockName, lock := range locks {
					t.Run(strings.Join([]string{instance, operation, w.name, lockName}, "/"), func(t *testing.T) {
						prefix := strings.Join([]string{"null", operation, w.name, lockName}, "-")
						var before ObjectInfo
						if lock != nil {
							before = replicaLockFixture(t, obj, bucket, prefix+"/"+key, nullVersionID, lock)
						}
						rec := write(t, operation, prefix, w)
						protected := lockName == "compliance" || lockName == "governance" || lockName == "hold"
						if protected {
							if w.name == "ordinary" && operation == "extract" {
								replicaLockOK(t, rec)
							} else {
								replicaRepairLocked(t, rec)
							}
							replicaLockAssert(t, obj, before, lock)
							replicaRepairContent(t, obj, bucket, before.Name, nullVersionID, "original")
							return
						}
						if operation == "init" {
							// Multipart uploads cannot create directory objects.
							if rec.Code != http.StatusBadRequest || mpReplicaErrorCode(t, rec) != "XMinioInvalidObjectName" {
								t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
							}
							return
						}
						if rec.Code != http.StatusOK && rec.Code != http.StatusNoContent {
							t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
						}
						want := map[string]string{"put": "replacement", "copy": "original", "extract": "", "post": "post payload"}[operation]
						replicaRepairContent(t, obj, bucket, prefix+"/"+key, nullVersionID, want)
					})
				}
			}
		}
		t.Run(instance+"/post/governance-bypass", func(t *testing.T) {
			allowed := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:BypassGovernanceRetention")
			for _, tc := range []struct {
				name string
				cred auth.Credentials
				want int
			}{{"allowed", allowed, http.StatusNoContent}, {"denied", replicator, http.StatusForbidden}} {
				before := replicaLockFixture(t, obj, bucket, "post-bypass-"+tc.name+"/", nullVersionID, locks["governance"])
				req := postReplicaRequest(t, bucket, before.Name, tc.cred, []string{`["eq", "$x-amz-replication-status", "REPLICA"]`}, [][2]string{{`name="X-Amz-Replication-Status"`, "REPLICA"}})
				req.Header.Set(xhttp.AmzObjectLockBypassGovernance, "true")
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != tc.want {
					t.Errorf("%s: HTTP %d: %s, want %d", tc.name, rec.Code, rec.Body.String(), tc.want)
				}
				content := "original"
				if tc.want == http.StatusNoContent {
					content = "post payload"
				}
				replicaRepairContent(t, obj, bucket, before.Name, nullVersionID, content)
			}
		})
		t.Run(instance+"/metadata", func(t *testing.T) {
			before := replicaLockFixture(t, obj, bucket, "null-metadata/", nullVersionID, locks["compliance"])
			src := before
			src.UserTags = "a=1"
			src.UserDefined = nil
			for _, flag := range []bool{true, false} {
				h := replicaLockSync(src)
				query := "?versionId=null"
				if !flag {
					h.Del(xhttp.MinIOSourceReplicationRequest)
					query = "" // the null version is implied
				}
				replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", bucket, before.Name)+query, nil, h, replicator))
				replicaLockAssert(t, obj, before, locks["compliance"])
				replicaRepairContent(t, obj, bucket, before.Name, nullVersionID, "original")
			}
		})
	}})
}
