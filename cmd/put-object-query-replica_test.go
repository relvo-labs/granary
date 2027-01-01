// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
	xioutil "github.com/relvo-labs/granary/internal/ioutil"
)

// Use the HTTP parser so header casing and repeated fields match wire requests.
func putQueryReplicaRequest(t *testing.T, router http.Handler, target string, body []byte, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(http.MethodPut, target, int64(len(body)), bytes.NewReader(body))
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

func assertQueryReplicaDenied(t *testing.T, rec *httptest.ResponseRecorder) {
	t.Helper()
	var response APIErrorResponse
	if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
		t.Errorf("invalid error response: %v", err)
	}
	if rec.Code != http.StatusForbidden || response.Code != "AccessDenied" {
		t.Errorf("HTTP %d / %s, want 403 / AccessDenied", rec.Code, response.Code)
	}
}

func TestAPIPutObjectQueryReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPutObjectQueryReplicaAuthorization})
}

func testAPIPutObjectQueryReplicaAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
	cases := []struct {
		name    string
		query   string
		header  http.Header
		require bool
		replica bool
	}{
		{"query", "X-Amz-Replication-Status=REPLICA", nil, true, true},
		{"lowercase-key", "x-amz-replication-status=REPLICA", nil, true, true},
		{"mixed-case-key", "x-aMz-rEpLiCaTiOn-sTaTuS=REPLICA", nil, true, true},
		{"encoded", "%58-Amz-Replication-Status=%52%45PLICA", nil, true, true},
		{"encoded-lowercase", "%78-amz-replication-status=REPLICA", nil, true, true},
		{"duplicate-casing", "X-Amz-Replication-Status=REPLICA&x-amz-replication-status=REPLICA", nil, true, true},
		{"header", "", http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}}, true, true},
		{"lowercase-header", "", http.Header{strings.ToLower(xhttp.AmzBucketReplicationStatus): {"REPLICA"}}, true, true},
		{"header-over-query", "X-Amz-Replication-Status=PENDING", http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}}, true, true},
		{"duplicate-query", "X-Amz-Replication-Status=REPLICA&X-Amz-Replication-Status=REPLICA", nil, false, false},
		{"multi-query", "X-Amz-Replication-Status=PENDING&X-Amz-Replication-Status=REPLICA", nil, false, false},
		{"empty-first-query", "X-Amz-Replication-Status=&X-Amz-Replication-Status=REPLICA", nil, false, false},
		{"comma-query", "X-Amz-Replication-Status=PENDING%2CREPLICA", nil, false, false},
		{"lowercase-value", "X-Amz-Replication-Status=replica", nil, false, false},
		{"double-encoded", "X-Amz-Replication-Status=%2552EPLICA", nil, false, false},
		{"query-overridden", "X-Amz-Replication-Status=REPLICA", http.Header{xhttp.AmzBucketReplicationStatus: {"PENDING"}}, false, false},
		{"ordinary-metadata", "ordinary=value&x-amz-meta-query=query-value", http.Header{"X-Amz-Meta-Header": {"header-value"}}, false, false},
	}
	// Repeated headers are not authenticated (#256).
	for name, cred := range map[string]auth.Credentials{"regular": regular, "replicator": replicator} {
		t.Run(instance+"/"+name+"/repeated-header", func(t *testing.T) {
			object := "query-replica-" + name + "-repeated-header"
			header := http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA", "PENDING"}}
			repeatedHeaderRejected(t, putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, object), []byte("content"), header, cred))
			if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
				t.Errorf("rejected PUT created destination: %v", err)
			}
		})
	}
	// Anonymous requests have no signature that covers the header, so the handler
	// decides. It uses the first value to select what a replica may send.
	setTaggingTestPolicy(t, bucket, newTaggingTestUser(t), fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket))
	for name, values := range map[string][]string{
		"replica-first": {"REPLICA", "PENDING"},
		"duplicate":     {"REPLICA", "REPLICA"},
		"empty-second":  {"REPLICA", ""},
		"single":        {"REPLICA"},
		"pending":       {"PENDING"},
	} {
		t.Run(instance+"/anonymous/"+name, func(t *testing.T) {
			object := "query-replica-anonymous-" + name
			rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object), "content", http.Header{xhttp.AmzBucketReplicationStatus: values}, auth.AnonymousCredentials)
			_, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
			if name == "pending" {
				if rec.Code != http.StatusOK || err != nil {
					t.Errorf("PUT HTTP %d %s, object error %v", rec.Code, rec.Body, err)
				}
				return
			}
			assertQueryReplicaDenied(t, rec)
			if !isErrObjectNotFound(err) {
				t.Errorf("rejected PUT created destination: %v", err)
			}
		})
	}
	for _, tc := range cases {
		for _, principal := range []struct {
			name string
			cred auth.Credentials
		}{
			{"regular", regular}, {"replicator", replicator},
		} {
			t.Run(instance+"/"+principal.name+"/"+tc.name, func(t *testing.T) {
				object := "query-replica-" + principal.name + "-" + tc.name
				target := getPutObjectURL("", bucket, object) + "?" + tc.query
				rec := putQueryReplicaRequest(t, router, target, []byte("content"), tc.header, principal.cred)
				denied := principal.name == "regular" && tc.require
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if denied {
					assertQueryReplicaDenied(t, rec)
					if !isErrObjectNotFound(err) {
						t.Errorf("rejected PUT created destination: %v", err)
					}
					// Rejection must also leave an existing object untouched.
					before, putErr := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{})
					if putErr != nil {
						t.Fatal(putErr)
					}
					assertQueryReplicaDenied(t, putQueryReplicaRequest(t, router, target, []byte("content"), tc.header, principal.cred))
					after, getErr := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
					if getErr != nil || after.ETag != before.ETag || after.Size != before.Size || after.ReplicationStatus == replication.Replica {
						t.Errorf("rejected PUT changed existing object: %v", getErr)
					}
					return
				}
				if rec.Code != http.StatusOK || err != nil {
					t.Fatalf("PUT HTTP %d, object error %v", rec.Code, err)
				}
				if got := oi.ReplicationStatus == replication.Replica; got != tc.replica {
					t.Errorf("replica = %v, want %v", got, tc.replica)
				}
				if tc.replica && oi.UserDefined[ReservedMetadataPrefixLower+ReplicaStatus] != replication.Replica.String() {
					t.Error("authorized replica missing internal replica status")
				}
				if tc.name == "ordinary-metadata" {
					for key, want := range map[string]string{"x-amz-meta-query": "query-value", "x-amz-meta-header": "header-value"} {
						if got, _ := sseReplTestLookup(oi.UserDefined, key); got != want {
							t.Errorf("metadata %s = %q, want %q", key, got, want)
						}
					}
				}
			})
		}
	}
}

func TestAPIPutObjectExtractReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPutObjectExtractReplicaAuthorization})
}

func testAPIPutObjectExtractReplicaAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
	for _, tc := range []struct {
		name   string
		paxKey string
		header string
		query  string
	}{
		{"pax", xhttp.AmzBucketReplicationStatus, "", ""},
		{"pax-lowercase", strings.ToLower(xhttp.AmzBucketReplicationStatus), "", ""},
		{"pax-mixed-case", "x-aMz-rEpLiCaTiOn-sTaTuS", "", ""},
		{"pax-header-conflict", xhttp.AmzBucketReplicationStatus, "PENDING", ""},
		{"header", "", "REPLICA", ""},
		// Extract does not merge request query metadata into archive entries.
		{"ordinary-query", "", "", "X-Amz-Replication-Status=REPLICA&x-amz-meta-query=value"},
	} {
		for _, principal := range []struct {
			name string
			cred auth.Credentials
		}{
			{"regular", regular}, {"replicator", replicator},
		} {
			// One entry per archive, to cover the async (small) and sync (large)
			// write paths separately.
			for _, size := range []int{7, xioutil.MediumBlock + 1} {
				t.Run(fmt.Sprintf("%s/%s/%s/%d", instance, principal.name, tc.name, size), func(t *testing.T) {
					prefix := fmt.Sprintf("extract-replica-%s-%s-%d", principal.name, tc.name, size)
					var archive bytes.Buffer
					tw := tar.NewWriter(&archive)
					pax := map[string]string{"minio.metadata.X-Amz-Meta-Archive": "archive-value"}
					if tc.paxKey != "" {
						pax["minio.metadata."+tc.paxKey] = "REPLICA"
					}
					if err := tw.WriteHeader(&tar.Header{Name: "entry", Mode: 0o600, Size: int64(size), PAXRecords: pax}); err != nil {
						t.Fatal(err)
					}
					if _, err := tw.Write(bytes.Repeat([]byte("c"), size)); err != nil {
						t.Fatal(err)
					}
					if err := tw.Close(); err != nil {
						t.Fatal(err)
					}
					header := http.Header{xhttp.AmzSnowballExtract: {"true"}, xhttp.MinIOSnowballPrefix: {prefix}}
					if tc.header != "" {
						header.Set(xhttp.AmzBucketReplicationStatus, tc.header)
					}
					rec := putQueryReplicaRequest(t, router, getPutObjectURL("", bucket, prefix)+"?"+tc.query, archive.Bytes(), header, principal.cred)
					replica := tc.paxKey != "" || tc.header == "REPLICA"
					denied := replica && principal.name == "regular"
					if denied {
						assertQueryReplicaDenied(t, rec)
					} else if rec.Code != http.StatusOK {
						t.Fatalf("extract HTTP %d: %s", rec.Code, rec.Body.String())
					}
					oi, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/entry", ObjectOptions{})
					if denied {
						if !isErrObjectNotFound(err) {
							t.Errorf("rejected extract wrote the entry: %v", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if got := oi.ReplicationStatus == replication.Replica; got != replica {
						t.Errorf("replica = %v, want %v", got, replica)
					}
					if got, _ := sseReplTestLookup(oi.UserDefined, "X-Amz-Meta-Archive"); got != "archive-value" {
						t.Errorf("archive user metadata = %q", got)
					}
				})
			}
		}
	}
}

// CopyObject with REPLACE merges query metadata too; it must drop query-only
// replica status rather than record it, for every principal.
func TestAPICopyObjectReplaceQueryReplica(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPICopyObjectReplaceQueryReplica})
}

func testAPICopyObjectReplaceQueryReplica(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
	if _, err := obj.PutObject(t.Context(), bucket, "query-replace-source", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	for i, query := range []string{
		"X-Amz-Replication-Status=REPLICA",
		"x-amz-replication-status=REPLICA",
		"%58-Amz-Replication-Status=%52EPLICA",
	} {
		for _, principal := range []struct {
			name string
			cred auth.Credentials
		}{
			{"regular", regular}, {"replicator", replicator},
		} {
			t.Run(instance+"/"+principal.name+"/"+query, func(t *testing.T) {
				object := "query-replace-" + principal.name + "-" + string(rune('a'+i))
				header := http.Header{
					xhttp.AmzCopySource:        {"/" + bucket + "/query-replace-source"},
					xhttp.AmzMetadataDirective: {replaceDirective},
				}
				rec := copyReplicaRequest(t, router, getCopyObjectURL("", bucket, object)+"?"+query, header, principal.cred)
				if rec.Code != http.StatusOK {
					t.Fatalf("copy HTTP %d: %s", rec.Code, rec.Body.String())
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if oi.ReplicationStatus == replication.Replica || oi.UserDefined[ReservedMetadataPrefixLower+ReplicaStatus] != "" {
					t.Errorf("query-only status recorded a replica: %q", oi.ReplicationStatus)
				}
				if _, ok := sseReplTestLookup(oi.UserDefined, xhttp.AmzBucketReplicationStatus); ok {
					t.Error("query-only status stored in object metadata")
				}
			})
		}
	}
}
