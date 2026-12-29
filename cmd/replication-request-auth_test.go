// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/minio/mux"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/pubsub"
)

// Issue #139: a source flag is a claim, not permission to bypass outbound
// replication. Exercise the actual handlers and their shared options boundary.
func TestAPIReplicationRequestAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIReplicationRequestAuthorization})
}

func testAPIReplicationRequestAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	// No replication workers or remote endpoints are needed to verify pending
	// status. Match the test server's initialization of the queue singleton.
	if !globalReplicationPool.IsSet() {
		globalReplicationPool.Set(nil)
	}
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	copier := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject")
	meta := newBucketMetadata(bucket)
	meta.versioningConfig.Status = versioning.Enabled
	var err error
	meta.replicationConfig, err = replication.ParseConfig(strings.NewReader(`<ReplicationConfiguration><Rule><Priority>1</Priority><Status>Enabled</Status><Filter><Prefix></Prefix></Filter><Destination><Bucket>arn:minio:replication::test:remote-bucket</Bucket></Destination></Rule></ReplicationConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
	data := []byte("granary issue 139 regression")
	if _, err := obj.PutObject(t.Context(), bucket, "copy-source", mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	stats := &ReplicationStats{Cache: make(map[string]*BucketReplicationStats), srStats: newSRStats()}
	previousStats := globalReplicationStats.Swap(stats)
	defer globalReplicationStats.Store(previousStats)
	source := xhttp.MinIOSourceReplicationRequest
	cases := []struct {
		name       string
		header     http.Header
		query      string
		authorized bool
	}{
		{name: "ordinary"},
		{name: "source-flag", header: http.Header{source: {"true"}}},
		{name: "lowercase", header: http.Header{strings.ToLower(source): {"true"}}},
		{name: "mixed-case", header: http.Header{"x-mInIo-SoUrCe-RePlIcAtIoN-ReQuEsT": {"true"}}},
		{name: "empty", header: http.Header{source: {""}}},
		{name: "false", header: http.Header{source: {"false"}}},
		{name: "duplicate", header: http.Header{source: {"true", "true"}}},
		{name: "multiple", header: http.Header{source: {"false", "true"}}},
		{name: "comma-values", header: http.Header{source: {"true,false"}}},
		{name: "encoded-value", header: http.Header{source: {"%74rue"}}},
		{name: "encoded-name", header: http.Header{"%58-Minio-Source-Replication-Request": {"true"}}},
		{name: "query", query: "%58-Minio-Source-Replication-Request=%74rue&X-Minio-Source-Replication-Request=false"},
		{name: "replicator-without-flag", authorized: true},
		{name: "replicator-query", query: "%58-Minio-Source-Replication-Request=true&X-Minio-Source-Replication-Request=true", authorized: true},
		{name: "replication", header: http.Header{source: {"true"}}, authorized: true},
		{name: "replication-lowercase", header: http.Header{strings.ToLower(source): {"true"}}, authorized: true},
	}
	for _, operation := range []string{"put", "multipart", "copy"} {
		for _, tc := range cases {
			t.Run(instance+"/"+operation+"/"+tc.name, func(t *testing.T) {
				cred := regular
				if operation == "copy" {
					cred = copier
				}
				if tc.authorized {
					cred = replicator
				}
				h := tc.header.Clone()
				if h == nil {
					h = make(http.Header)
				}
				object := "request-" + operation + "-" + tc.name
				withQuery := func(target string) string {
					if tc.query == "" {
						return target
					}
					sep := "?"
					if strings.Contains(target, "?") {
						sep = "&"
					}
					return target + sep + tc.query
				}
				wantReplication := tc.authorized && len(tc.header) > 0
				// Assert the options decision independently of persisted status, since
				// multipart completion schedules replication after writing the object.
				req := sourceIdentityRequest(t, http.MethodPut, withQuery(getPutObjectURL("", bucket, object)), nil, h, cred)
				req = mux.SetURLVars(req, map[string]string{"bucket": bucket, "object": object})
				ctx := newContext(req, httptest.NewRecorder(), "PutObject")
				var opts ObjectOptions
				var err error
				switch operation {
				case "put":
					opts, err = putOptsFromReq(ctx, req, bucket, object, nil)
				case "copy":
					opts, err = copyDstOpts(ctx, req, bucket, object, nil)
				case "multipart":
					opts, err = completeMultipartOpts(ctx, req, bucket, object)
				}
				if err != nil {
					t.Fatal(err)
				}
				if opts.ReplicationRequest != wantReplication {
					t.Errorf("ReplicationRequest = %t, want %t", opts.ReplicationRequest, wantReplication)
				}
				dsc := mustReplicate(ctx, bucket, object, getMustReplicateOptions(nil, "", "", replication.ObjectReplicationType, opts))
				if dsc.ReplicateAny() == wantReplication {
					t.Errorf("outbound replication = %t, want %t", dsc.ReplicateAny(), !wantReplication)
				}
				if !wantReplication {
					if _, suppressed := extractReqParams(req)[source]; suppressed {
						t.Error("ordinary write would suppress its event")
					}
				}
				beforeStats := stats.Get(bucket)
				events := make(chan event.Event, 1)
				done := make(chan struct{})
				defer close(done)
				if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectCreatedAll), events, done, func(e event.Event) bool { return e.S3.Object.Key == object }); err != nil {
					t.Fatal(err)
				}
				switch operation {
				case "put":
					sourceIdentityDo(t, router, http.MethodPut, withQuery(getPutObjectURL("", bucket, object)), data, h, cred)
				case "copy":
					h.Set(xhttp.AmzCopySource, "/"+bucket+"/copy-source")
					sourceIdentityDo(t, router, http.MethodPut, withQuery(getCopyObjectURL("", bucket, object)), nil, h, cred)
				case "multipart":
					upload := mpReplicaInit(t, router, bucket, object, "", nil, cred)
					part := mpReplicaPart(t, router, bucket, object, upload, data, nil, cred)
					if part.Code != http.StatusOK {
						t.Fatalf("part HTTP %d: %s", part.Code, part.Body.String())
					}
					// mpReplicaComplete has no query argument; query-only cases are
					// covered at the shared options boundary above.
					mpReplicaComplete(t, router, bucket, object, upload, part, h, cred)
				}
				// sendEvent publishes synchronously to this buffered subscription.
				select {
				case <-events:
					if wantReplication {
						t.Error("authorized replication emitted a creation event")
					}
				default:
					if !wantReplication {
						t.Error("ordinary write suppressed its creation event")
					}
				}
				if operation == "multipart" {
					wantCount := int64(0)
					if wantReplication {
						wantCount = 1
					}
					afterStats := stats.Get(bucket)
					if got := afterStats.ReplicaCount - beforeStats.ReplicaCount; got != wantCount {
						t.Errorf("replica count delta = %d, want %d", got, wantCount)
					}
				}
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if operation != "multipart" {
					if got := oi.ReplicationStatus == replication.Pending; got == wantReplication {
						t.Errorf("stored pending status = %t, want %t", got, !wantReplication)
					}
				} else if !wantReplication {
					if size, ok := sseReplTestLookup(oi.UserDefined, ReservedMetadataPrefix+"actual-size"); !ok || size == "" {
						t.Error("ordinary multipart completion lost actual-size metadata")
					}
				}
			})
		}
	}
	// The separate SSE-KMS return path must preserve authorized replication,
	// just like unencrypted and SSE-S3 options (bucket/site/batch all use it).
	for _, mode := range []string{"plain", xhttp.AmzEncryptionAES, xhttp.AmzEncryptionKMS} {
		for _, authorized := range []bool{false, true} {
			t.Run(instance+"/encryption-options/"+mode+"/"+map[bool]string{false: "ordinary", true: "replication"}[authorized], func(t *testing.T) {
				h := http.Header{source: {"true"}}
				if mode != "plain" {
					h.Set(xhttp.AmzServerSideEncryption, mode)
				}
				cred := regular
				if authorized {
					cred = replicator
				}
				req := sourceIdentityRequest(t, http.MethodPut, getPutObjectURL("", bucket, "options"), nil, h, cred)
				opts, err := putOptsFromReq(newContext(req, httptest.NewRecorder(), "PutObject"), req, bucket, "options", nil)
				if err != nil {
					t.Fatal(err)
				}
				if opts.ReplicationRequest != authorized {
					t.Errorf("ReplicationRequest = %t, want %t", opts.ReplicationRequest, authorized)
				}
				if mode != "plain" && opts.ServerSideEncryption == nil {
					t.Error("lost encryption options")
				}
			})
		}
	}
}

// Writes that share getOpts must not inherit the read-only source flag, and
// DeleteObject must use ReplicateDelete rather than ReplicateObject authority.
func TestAPIReplicationRequestMutationOptions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIReplicationRequestMutationOptions})
}

func testAPIReplicationRequestMutationOptions(_ ObjectLayer, instance, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:DeleteObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:DeleteObject", "s3:ReplicateObject")
	deleteReplicator := newSSEReplTestUser(t, bucket, "s3:DeleteObject", "s3:ReplicateDelete")
	for _, tc := range []struct {
		name       string
		cred       auth.Credentials
		flag       bool
		wantWrite  bool
		wantDelete bool
	}{
		{name: "ordinary", cred: regular},
		{name: "forged", cred: regular, flag: true},
		{name: "object-replicator", cred: replicator, flag: true, wantWrite: true},
		{name: "delete-replicator", cred: deleteReplicator, flag: true, wantDelete: true},
		{name: "replicator-without-flag", cred: replicator},
		{name: "delete-replicator-without-flag", cred: deleteReplicator},
	} {
		t.Run(instance+"/"+tc.name, func(t *testing.T) {
			h := make(http.Header)
			if tc.flag {
				h.Set(xhttp.MinIOSourceReplicationRequest, "true")
			}
			for _, method := range []string{http.MethodPut, http.MethodPost, http.MethodDelete, http.MethodGet, http.MethodHead} {
				req := sourceIdentityRequest(t, method, getPutObjectURL("", bucket, "options"), nil, h, tc.cred)
				req = mux.SetURLVars(req, map[string]string{"bucket": bucket, "object": "options"})
				ctx := newContext(req, httptest.NewRecorder(), "ObjectOptions")
				if err := authenticateRequest(ctx, req, policy.DeleteObjectAction); err != ErrNone {
					t.Fatalf("authenticate: %v", err)
				}
				if method == http.MethodDelete {
					opts, err := delOpts(ctx, req, bucket, "options")
					if err != nil {
						t.Fatal(err)
					}
					if err := setDeleteReplicationSourceOpts(ctx, req, bucket, "options", &opts); err != nil {
						t.Fatal(err)
					}
					if opts.ReplicationRequest != tc.wantDelete {
						t.Errorf("DELETE ReplicationRequest = %t, want %t", opts.ReplicationRequest, tc.wantDelete)
					}
				} else {
					opts, err := getOpts(ctx, req, bucket, "options")
					if err != nil {
						t.Fatal(err)
					}
					want := tc.wantWrite
					if method == http.MethodGet || method == http.MethodHead {
						want = tc.flag
					}
					if opts.ReplicationRequest != want {
						t.Errorf("%s ReplicationRequest = %t, want %t", method, opts.ReplicationRequest, want)
					}
				}
			}
		})
	}
}
