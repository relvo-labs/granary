// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// copyReplicaRequest passes signed headers through the HTTP parser so casing
// and repeated fields have the same representation as requests on the wire.
func copyReplicaRequest(t *testing.T, router http.Handler, target string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(http.MethodPut, target, 0, strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	for key, values := range header {
		req.Header[key] = append([]string(nil), values...)
	}
	if err = signRequestV4(req, cred.AccessKey, cred.SecretKey); err != nil {
		t.Fatal(err)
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

func TestAPICopyObjectReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPICopyObjectReplicaAuthorization})
}

func testAPICopyObjectReplicaAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
	meta := newBucketMetadata(bucket)
	var err error
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
	if _, err = obj.PutObject(t.Context(), bucket, "replica-copy-source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name   string
		key    string
		values []string
	}{
		{"replica", xhttp.AmzBucketReplicationStatus, []string{"REPLICA"}},
		{"lowercase-header", strings.ToLower(xhttp.AmzBucketReplicationStatus), []string{"REPLICA"}},
		{"mixed-case-header", "x-aMz-rEpLiCaTiOn-sTaTuS", []string{"REPLICA"}},
		{"lowercase-value", xhttp.AmzBucketReplicationStatus, []string{"replica"}},
		{"edge", xhttp.AmzBucketReplicationStatus, []string{"REPLICA-EDGE"}},
		{"arbitrary", xhttp.AmzBucketReplicationStatus, []string{"PENDING"}},
		{"encoded-value", xhttp.AmzBucketReplicationStatus, []string{"%52EPLICA"}},
		{"duplicate", xhttp.AmzBucketReplicationStatus, []string{"REPLICA", "REPLICA"}},
		{"invalid-first", xhttp.AmzBucketReplicationStatus, []string{"PENDING", "REPLICA"}},
		{"empty-first", xhttp.AmzBucketReplicationStatus, []string{"", "REPLICA"}},
		{"comma-values", xhttp.AmzBucketReplicationStatus, []string{"PENDING,REPLICA"}},
		{"empty", xhttp.AmzBucketReplicationStatus, []string{""}},
	}
	for _, tc := range cases {
		t.Run(instance+"/"+tc.name, func(t *testing.T) {
			object := "replica-copy-" + tc.name
			header := http.Header{xhttp.AmzCopySource: {"/" + bucket + "/replica-copy-source"}, tc.key: tc.values}
			target := getCopyObjectURL("", bucket, object)
			rec := copyReplicaRequest(t, router, target, header, regular)
			var response APIErrorResponse
			if rec.Code == http.StatusForbidden {
				if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
			}
			wantCode := "AccessDenied"
			if len(tc.values) > 1 { // not authenticated (#256)
				wantCode = "SignatureDoesNotMatch"
			}
			if rec.Code != http.StatusForbidden || response.Code != wantCode {
				t.Errorf("HTTP %d / %s, want 403 / %s", rec.Code, response.Code, wantCode)
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Errorf("rejected copy must not create destination: %v", err)
			}

			// The same principal can still copy after removing the header, with
			// bucket retention applied and no replica metadata carried over.
			header = http.Header{xhttp.AmzCopySource: {"/" + bucket + "/replica-copy-source"}}
			rec = copyReplicaRequest(t, router, target, header, regular)
			if rec.Code != http.StatusOK {
				t.Fatalf("ordinary copy HTTP %d: %s", rec.Code, rec.Body.String())
			}
			oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			assertCopyReplicaState(t, oi, false)
		})
	}

	for _, value := range []string{"REPLICA", "replica", "REPLICA-EDGE", "PENDING", "%52EPLICA"} {
		t.Run(instance+"/authorized/"+value, func(t *testing.T) {
			object := "authorized-copy-" + value
			header := http.Header{xhttp.AmzCopySource: {"/" + bucket + "/replica-copy-source"}, xhttp.AmzBucketReplicationStatus: {value}}
			rec := copyReplicaRequest(t, router, getCopyObjectURL("", bucket, object), header, replicator)
			if rec.Code != http.StatusOK {
				t.Fatalf("authorized copy HTTP %d: %s", rec.Code, rec.Body.String())
			}
			oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			assertCopyReplicaState(t, oi, value == replication.Replica.String())
		})
	}

	// Query parameters, including duplicates and percent-encoded names, are
	// not replication headers and must not suppress default retention.
	for i, query := range []string{
		"X-Amz-Replication-Status=REPLICA",
		"X-Amz-Replication-Status=PENDING&X-Amz-Replication-Status=REPLICA",
		"%58-Amz-Replication-Status=%52EPLICA",
	} {
		t.Run(instance+"/query/"+query, func(t *testing.T) {
			object := "query-copy-" + string(rune('a'+i))
			header := http.Header{xhttp.AmzCopySource: {"/" + bucket + "/replica-copy-source"}}
			rec := copyReplicaRequest(t, router, getCopyObjectURL("", bucket, object)+"?"+query, header, regular)
			if rec.Code != http.StatusOK {
				t.Fatalf("query copy HTTP %d: %s", rec.Code, rec.Body.String())
			}
			oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			assertCopyReplicaState(t, oi, false)
		})
	}
}

func assertCopyReplicaState(t *testing.T, oi ObjectInfo, replica bool) {
	t.Helper()
	status := oi.UserDefined[ReservedMetadataPrefixLower+ReplicaStatus]
	timestamp := oi.UserDefined[ReservedMetadataPrefixLower+ReplicaTimestamp]
	retention := objectlock.GetObjectRetentionMeta(oi.UserDefined)
	if replica {
		if status != replication.Replica.String() || timestamp == "" || oi.ReplicationStatus != replication.Replica {
			t.Errorf("missing replica state: status=%q timestamp=%q replication=%q", status, timestamp, oi.ReplicationStatus)
		}
		if retention.Mode != "" || !retention.RetainUntilDate.IsZero() {
			t.Error("replica unexpectedly inherited bucket default retention")
		}
		return
	}
	if status != "" || timestamp != "" || oi.ReplicationStatus == replication.Replica {
		t.Error("ordinary copy has replica state")
	}
	if retention.Mode != objectlock.RetGovernance || !retention.RetainUntilDate.After(UTCNow().Add(23*time.Hour)) {
		t.Errorf("ordinary copy missing bucket default retention: %v", retention)
	}
}

// Exercise the shared Object Lock guard independently of CopyObject's gate:
// every caller must prove ReplicateObject permission before skipping defaults.
func TestPutObjectLockReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		meta := newBucketMetadata(bucket)
		var err error
		meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
		if err != nil {
			t.Fatal(err)
		}
		globalBucketMetadataSys.Set(bucket, meta)
		regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		for _, tc := range []struct {
			name    string
			cred    auth.Credentials
			replica bool
		}{
			{"regular", regular, false},
			{"replicator", replicator, true},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", bucket, "lock-test"), 0, strings.NewReader(""), tc.cred.AccessKey, tc.cred.SecretKey, map[string]string{xhttp.AmzBucketReplicationStatus: "REPLICA"})
				if err != nil {
					t.Fatal(err)
				}
				ctx := newContext(req, httptest.NewRecorder(), "PutObject")
				mode, date, _, code := checkPutObjectLockAllowed(ctx, req, bucket, "lock-test", obj.GetObjectInfo, ErrNone, ErrNone)
				if code != ErrNone {
					t.Fatalf("Object Lock returned %v", code)
				}
				if tc.replica {
					if mode != "" || !date.IsZero() {
						t.Error("authorized replica inherited default retention")
					}
				} else if mode != objectlock.RetGovernance || !date.After(UTCNow().Add(23*time.Hour)) {
					t.Error("unauthorized replica skipped default retention")
				}
			})
		}
	}})
}
