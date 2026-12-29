// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// A batch job that replicates from a remote source stores the metadata that
// the source lists. An object whose retention could not be read back must fail
// on its own, without a destination version, while the job copies the other
// objects (issue #193). The remote source is a second bucket served over HTTP.
func TestBatchReplicateFromSourceRetention(t *testing.T) {
	const data = "batch replicated data"
	mode, date := strings.ToLower(xhttp.AmzObjectLockMode), strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)
	cases := []struct {
		name     string
		metadata map[string]string
		fails    bool
		wantDate string
	}{
		{name: "none", metadata: map[string]string{}},
		{name: "cleared", metadata: map[string]string{mode: "", date: ""}},
		{name: "active", metadata: map[string]string{mode: "COMPLIANCE", date: "2099-01-01T00:00:00.000Z"}, wantDate: "2099-01-01T00:00:00.000Z"},
		{name: "expired", metadata: map[string]string{mode: "GOVERNANCE", date: "2001-01-01T00:00:00.000Z"}, wantDate: "2001-01-01T00:00:00.000Z"},
		{name: "last-date", metadata: map[string]string{mode: "COMPLIANCE", date: "9999-12-31T23:59:59.999Z"}, wantDate: "9999-12-31T23:59:59.999Z"},
		{name: "other-format", metadata: map[string]string{mode: "COMPLIANCE", date: "2099-01-01T08:00:00.000999+08:00"}, wantDate: "2099-01-01T00:00:00.000Z"},
		{name: "unstorable", metadata: map[string]string{mode: "COMPLIANCE", date: "10000-01-01T00:59:59.000Z"}, fails: true},
		{name: "unstorable-offset", metadata: map[string]string{mode: "GOVERNANCE", date: unstorableRetentionDate}, fails: true},
		{name: "unstorable-header-case", metadata: map[string]string{xhttp.AmzObjectLockMode: "COMPLIANCE", xhttp.AmzObjectLockRetainUntilDate: "10000-01-01T00:59:59.000Z"}, fails: true},
		{name: "invalid", metadata: map[string]string{mode: "COMPLIANCE", date: "2099-01-01"}, fails: true},
		{name: "mode-without-date", metadata: map[string]string{mode: "COMPLIANCE"}, fails: true},
	}
	globalBatchJobsMetrics.Lock()
	if globalBatchJobsMetrics.metrics == nil {
		globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	}
	globalBatchJobsMetrics.Unlock()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		remote := httptest.NewServer(router)
		defer remote.Close()

		for _, multipart := range []bool{false, true} {
			kind := "single"
			if multipart {
				kind = "multipart"
			}
			source := getRandomBucketName()
			if err := obj.MakeBucket(t.Context(), source, MakeBucketOptions{LockEnabled: true}); err != nil {
				t.Fatal(err)
			}
			objectLockTestBucket(source, true)
			var failures int64
			versions := make(map[string]string)
			for _, tc := range cases {
				if tc.fails {
					failures++
				}
				// The object layer stores the metadata as an older source may hold it.
				object, opts := kind+"/"+tc.name, ObjectOptions{Versioned: true, UserDefined: cloneMSS(tc.metadata)}
				reader := mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", "")
				var info ObjectInfo
				var err error
				if multipart {
					upload, uerr := obj.NewMultipartUpload(t.Context(), source, object, opts)
					if uerr != nil {
						t.Fatal(uerr)
					}
					part, perr := obj.PutObjectPart(t.Context(), source, object, upload.UploadID, 1, reader, ObjectOptions{})
					if perr != nil {
						t.Fatal(perr)
					}
					info, err = obj.CompleteMultipartUpload(t.Context(), source, object, upload.UploadID, []CompletePart{{PartNumber: 1, ETag: part.ETag}}, ObjectOptions{Versioned: true})
				} else {
					info, err = obj.PutObject(t.Context(), source, object, reader, opts)
				}
				if err != nil {
					t.Fatal(err)
				}
				if strings.HasSuffix(info.ETag, "-1") != multipart {
					t.Fatalf("source ETag %q does not select the %s path", info.ETag, kind)
				}
				versions[tc.name] = info.VersionID
			}

			job := BatchJobRequest{
				ID: mustGetUUID(), User: root.AccessKey, Started: time.Now(),
				Replicate: &BatchJobReplicateV1{
					APIVersion: batchReplJobAPIVersion,
					Flags:      BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
					Source: BatchJobReplicateSource{
						Type: BatchJobReplicateResourceMinIO, Bucket: source, Endpoint: remote.URL, Path: "on",
						Creds: BatchJobReplicateCredentials{AccessKey: root.AccessKey, SecretKey: root.SecretKey},
					},
					Target: BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: bucket},
				},
			}
			if err := job.Replicate.StartFromSource(t.Context(), obj, job); err != nil {
				t.Fatalf("%s/%s: job stopped: %v", instance, kind, err)
			}
			var status batchJobInfo
			if err := status.load(t.Context(), obj, job); err != nil {
				t.Fatal(err)
			}
			if copied := int64(len(cases)) - failures; status.Objects != copied || status.ObjectsFailed != failures || !status.Failed || status.Complete {
				t.Errorf("%s/%s: copied %d, failed %d, Failed=%t, Complete=%t; want %d, %d, true, false", instance, kind,
					status.Objects, status.ObjectsFailed, status.Failed, status.Complete, copied, failures)
			}

			for _, tc := range cases {
				t.Run(instance+"/"+kind+"/"+tc.name, func(t *testing.T) {
					object := kind + "/" + tc.name
					listed, err := obj.ListObjectVersions(t.Context(), bucket, object, "", "", "", 1000)
					if err != nil {
						t.Fatal(err)
					}
					var found []ObjectInfo
					for _, info := range listed.Objects {
						if info.Name == object {
							found = append(found, info)
						}
					}
					uploads, err := obj.ListMultipartUploads(t.Context(), bucket, object, "", "", "", 10)
					if err != nil {
						t.Fatal(err)
					}
					if len(uploads.Uploads) != 0 {
						t.Errorf("%d multipart uploads left", len(uploads.Uploads))
					}
					if tc.fails {
						if len(found) != 0 {
							t.Errorf("destination version created with %v", found[0].UserDefined)
						}
						return
					}
					if len(found) != 1 || found[0].VersionID != versions[tc.name] || found[0].Size != int64(len(data)) {
						t.Fatalf("destination versions %v, want version %s", found, versions[tc.name])
					}
					if got := found[0].UserDefined[date]; got != tc.wantDate {
						t.Errorf("stored date %q, want %q", got, tc.wantDate)
					}
					if got := found[0].UserDefined[mode]; got != tc.metadata[mode] {
						t.Errorf("stored mode %q, want %q", got, tc.metadata[mode])
					}
				})
			}
		}
	}})
}
