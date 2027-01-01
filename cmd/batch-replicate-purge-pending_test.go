// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// batchTarget is a server to which batch jobs replicate. It records the requests that
// change objects as "<method> <version ID>", where PUT has the version that is sent.
type batchTarget struct {
	*httptest.Server
	mu       sync.Mutex
	requests []string
}

func newBatchTarget(t *testing.T) *batchTarget {
	t.Helper()
	target := &batchTarget{}
	target.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		switch r.Method {
		case http.MethodPut:
			target.add("PUT " + r.Header.Get("x-amz-meta-version"))
			w.Header().Set("ETag", `"00000000000000000000000000000000"`)
		case http.MethodDelete:
			target.add("DELETE " + r.URL.Query().Get("versionId"))
			w.WriteHeader(http.StatusNoContent)
		case http.MethodGet: // the region, before anything else
			io.WriteString(w, `<LocationConstraint xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></LocationConstraint>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(target.Close)
	return target
}

func (b *batchTarget) add(request string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.requests = append(b.requests, request)
}

// A job for a target that isn't MinIO sends the current version of each object, and
// nothing if that is a delete marker. A version whose deletion waits to be replicated
// is neither (#294). Between MinIO servers, all versions and deletions are sent.
func TestBatchReplicatePurgePending(t *testing.T) {
	prev := globalBatchJobsMetrics.metrics
	t.Cleanup(func() { globalBatchJobsMetrics.metrics = prev })
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	b := newNoncurrentLockBackend(t)
	for _, test := range []struct {
		kinds []string
		s3    []string // method and index of the version
		minio []string
	}{
		{[]string{"local", "local"}, []string{"PUT 1"}, []string{"PUT 0", "PUT 1"}},
		{[]string{"local", "marker"}, nil, []string{"PUT 0", "DELETE 1"}},
		{[]string{"local", "~local"}, []string{"PUT 0"}, []string{"PUT 0", "DELETE 1"}},
		{[]string{"local", "!local"}, []string{"PUT 0"}, []string{"PUT 0", "DELETE 1"}},
		{[]string{"local", "~marker"}, []string{"PUT 0"}, []string{"PUT 0", "DELETE 1"}},
		{[]string{"local", "local", "~local", "!marker"}, []string{"PUT 1"}, []string{"PUT 0", "PUT 1", "DELETE 2", "DELETE 3"}},
		{[]string{"local", "marker", "~local"}, nil, []string{"PUT 0", "DELETE 1", "DELETE 2"}},
		{[]string{"local", "~marker", "local"}, []string{"PUT 2"}, []string{"PUT 0", "DELETE 1", "PUT 2"}},
		{[]string{"~local"}, nil, []string{"DELETE 0"}},
		{[]string{"~local", "!marker"}, nil, []string{"DELETE 0", "DELETE 1"}},
	} {
		for _, resource := range []BatchJobReplicateResourceType{BatchJobReplicateResourceS3, BatchJobReplicateResourceMinIO} {
			t.Run(fmt.Sprintf("%s/%v", resource, test.kinds), func(t *testing.T) {
				f := b.newFixture(t, false)
				var ids []string
				for i, kind := range test.kinds {
					if strings.HasSuffix(kind, "marker") {
						ids = append(ids, f.putMarker(t))
						continue
					}
					opts := f.nextOpts()
					opts.UserDefined = map[string]string{"x-amz-meta-version": fmt.Sprint(i)}
					id, _ := f.put(t, opts)
					ids = append(ids, id)
				}
				for i, kind := range test.kinds {
					state := map[byte]string{'~': "arn:a=PENDING;", '!': "arn:a=FAILED;"}[kind[0]]
					if state == "" {
						continue
					}
					if _, err := f.obj.DeleteObject(t.Context(), f.bucket, noncurrentLockObject, ObjectOptions{
						VersionID: ids[i], Versioned: true,
						DeleteReplication: ReplicationState{VersionPurgeStatusInternal: state, PurgeTargets: versionPurgeStatusesMap(state)},
					}); err != nil {
						t.Fatal(err)
					}
				}
				target := newBatchTarget(t)
				job := BatchJobRequest{ID: "replicate-" + mustGetUUID(), Started: time.Now(), Replicate: &BatchJobReplicateV1{
					APIVersion: batchReplJobAPIVersion,
					Flags:      BatchJobReplicateFlags{Retry: BatchJobRetry{Attempts: 1, Delay: time.Millisecond}},
					Source:     BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: f.bucket},
					Target: BatchJobReplicateTarget{
						Type: resource, Bucket: "target", Endpoint: target.URL, Path: "on",
						Creds: BatchJobReplicateCredentials{AccessKey: "accesskey", SecretKey: "secretkey"},
					},
				}}
				if err := job.Replicate.Start(t.Context(), f.obj, job); err != nil {
					t.Fatal(err)
				}
				if ri := globalBatchJobsMetrics.metrics[job.ID]; !ri.Complete || ri.Failed {
					t.Errorf("the job has failed: %+v", ri)
				}
				want := slices.Clone(test.s3)
				if resource == BatchJobReplicateResourceMinIO {
					want = slices.Clone(test.minio)
					for i, request := range want {
						if idx, ok := strings.CutPrefix(request, "DELETE "); ok {
							want[i] = "DELETE " + ids[idx[0]-'0']
						}
					}
				}
				slices.Sort(want)
				slices.Sort(target.requests)
				if !slices.Equal(target.requests, want) {
					t.Errorf("sent %q, want %q", target.requests, want)
				}
			})
		}
	}
}
