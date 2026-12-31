// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"net/http"
	"strings"
	"testing"
	"time"

	miniogo "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/bandwidth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// TestAPIReplicationWorkerSignsMinIOHeaders runs the bucket replication worker
// against a real server with the pinned minio-go, whose signatures must cover
// the headers required since #244.
func TestAPIReplicationWorkerSignsMinIOHeaders(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIReplicationWorkerSignsMinIOHeaders})
}

func testAPIReplicationWorkerSignsMinIOHeaders(obj ObjectLayer, instance, source string, router http.Handler, cred auth.Credentials, t *testing.T) {
	ctx := t.Context()
	target := getRandomBucketName()
	if err := obj.MakeBucket(ctx, target, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	minioHeaderVersioning(source, nil)
	minioHeaderVersioning(target, nil)
	// Without the heartbeat of the global target system: the test router has no
	// health endpoint, so it would mark the target offline.
	monitor, targets := globalBucketMonitor, globalBucketTargetSys
	globalBucketMonitor = bandwidth.NewMonitor(ctx, 1)
	globalBucketTargetSys = &BucketTargetSys{hc: make(map[string]epHealth)}
	defer func() { globalBucketMonitor, globalBucketTargetSys = monitor, targets }()

	server, seen := signedMinIOHeadersServer(t, router)
	client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{
		Creds:  credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""),
		Region: globalSite.Region(),
	})
	if err != nil {
		t.Fatal(err)
	}
	const arn = "arn:minio:replication::signed-headers:target"
	tgt := &TargetClient{Client: client, Bucket: target, ARN: arn}
	info := func(oi ObjectInfo) ReplicateObjectInfo {
		size, err := oi.GetActualSize()
		if err != nil {
			t.Fatal(err)
		}
		return ReplicateObjectInfo{
			Name: oi.Name, Bucket: source, VersionID: oi.VersionID, ETag: oi.ETag, Size: oi.Size,
			ActualSize: size, ModTime: oi.ModTime, OpType: replication.ObjectReplicationType,
		}
	}
	completed := func(t *testing.T, got replicatedTargetInfo, action replicationAction) {
		t.Helper()
		if got.Err != nil || got.ReplicationStatus != replication.Completed || got.ReplicationAction != action {
			t.Fatalf("replication: status %q, action %q, error %v", got.ReplicationStatus, got.ReplicationAction, got.Err)
		}
	}

	small, err := obj.PutObject(ctx, source, "small", mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""),
		ObjectOptions{Versioned: true, UserDefined: map[string]string{"x-minio-meta-test": "value", "X-Amz-Meta-Test": "value"}})
	if err != nil {
		t.Fatal(err)
	}
	t.Run(instance+"/put", func(t *testing.T) {
		completed(t, info(small).replicateObject(ctx, obj, tgt), replicateAll)
		oi, data := minioHeaderObject(t, obj, target, "small", small.VersionID)
		if string(data) != "data" || !oi.ModTime.Equal(small.ModTime) || oi.ETag != small.ETag {
			t.Errorf("replica differs: %q, %s, %s", data, oi.ModTime, oi.ETag)
		}
	})

	t.Run(instance+"/metadata-copy", func(t *testing.T) {
		if _, err := obj.PutObjectTags(ctx, source, "small", "test=updated", ObjectOptions{VersionID: small.VersionID, Versioned: true}); err != nil {
			t.Fatal(err)
		}
		completed(t, info(small).replicateAll(ctx, obj, tgt), replicateMetadata)
		if oi, data := minioHeaderObject(t, obj, target, "small", small.VersionID); oi.UserTags != "test=updated" || string(data) != "data" {
			t.Errorf("replica has tags %q and content %q", oi.UserTags, data)
		}
	})

	t.Run(instance+"/multipart", func(t *testing.T) {
		first, second := bytes.Repeat([]byte("m"), 5<<20), []byte("tail")
		upload, err := obj.NewMultipartUpload(ctx, source, "large", ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		var parts []CompletePart
		for i, data := range [][]byte{first, second} {
			part, err := obj.PutObjectPart(ctx, source, "large", upload.UploadID, i+1,
				mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			parts = append(parts, CompletePart{PartNumber: i + 1, ETag: part.ETag})
		}
		large, err := obj.CompleteMultipartUpload(ctx, source, "large", upload.UploadID, parts, ObjectOptions{Versioned: true})
		if err != nil {
			t.Fatal(err)
		}
		completed(t, info(large).replicateObject(ctx, obj, tgt), replicateAll)
		if oi, data := minioHeaderObject(t, obj, target, "large", large.VersionID); !bytes.Equal(data, append(first, second...)) || len(oi.Parts) != 2 {
			t.Errorf("replica has %d bytes in %d parts", len(data), len(oi.Parts))
		}
	})

	t.Run(instance+"/delete", func(t *testing.T) {
		marker := DeletedObjectReplicationInfo{
			DeletedObject: DeletedObject{
				ObjectName: "small", DeleteMarker: true, DeleteMarkerVersionID: mustGetUUID(),
				DeleteMarkerMTime: DeleteMarkerMTime{UTCNow().Truncate(time.Second)},
			},
			Bucket: source, OpType: replication.DeleteReplicationType,
		}
		if got := replicateDeleteToTarget(ctx, marker, tgt); got.Err != nil || got.ReplicationStatus != replication.Completed {
			t.Fatalf("delete marker: status %q, error %v", got.ReplicationStatus, got.Err)
		}
		markers := sourceIdentityDeleteMarkers(t, obj, target, "small")
		if len(markers) != 1 || markers[0].VersionID != marker.DeleteMarkerVersionID || !markers[0].ModTime.Equal(marker.DeleteMarkerMTime.Time) {
			t.Errorf("replicated delete markers: %+v", markers)
		}
		purge := DeletedObjectReplicationInfo{
			DeletedObject: DeletedObject{
				ObjectName: "small", VersionID: small.VersionID,
				ReplicationState: ReplicationState{PurgeTargets: map[string]VersionPurgeStatusType{arn: replication.VersionPurgePending}},
			},
			Bucket: source, OpType: replication.DeleteReplicationType,
		}
		if got := replicateDeleteToTarget(ctx, purge, tgt); got.Err != nil || got.VersionPurgeStatus != replication.VersionPurgeComplete {
			t.Fatalf("version purge: status %q, error %v", got.VersionPurgeStatus, got.Err)
		}
		if _, err := obj.GetObjectInfo(ctx, target, "small", ObjectOptions{VersionID: small.VersionID, Versioned: true}); !isErrVersionNotFound(err) {
			t.Errorf("purged version: %v", err)
		}
	})

	names := seen()
	for _, name := range []string{
		xhttp.MinIOSourceReplicationRequest, xhttp.MinIOSourceMTime, xhttp.MinIOSourceETag, xhttp.MinIOSourceDeleteMarker,
		xhttp.MinIOSourceProxyRequest, xhttp.MinIOSourceTaggingTimestamp, xhttp.MinIOReplicationActualObjectSize,
		xhttp.MinIOCheckDMReplicationReady, "x-minio-meta-test",
	} {
		if !names[strings.ToLower(name)] {
			t.Errorf("the replication worker never sent %s", name)
		}
	}
}

// TestAPIMinIOGoSignsForceDelete covers the client calls behind mc rm and
// mc rb with --force, for each way minio-go signs a V4 request.
func TestAPIMinIOGoSignsForceDelete(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIMinIOGoSignsForceDelete})
}

func testAPIMinIOGoSignsForceDelete(obj ObjectLayer, instance, _ string, router http.Handler, cred auth.Credentials, t *testing.T) {
	ctx := t.Context()
	server, seen := signedMinIOHeadersServer(t, router)
	for _, trailing := range []bool{false, true} {
		name := instance + "/plain"
		if trailing {
			name = instance + "/trailing-headers"
		}
		t.Run(name, func(t *testing.T) {
			client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{
				Creds: credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""), Region: globalSite.Region(), TrailingHeaders: trailing,
			})
			if err != nil {
				t.Fatal(err)
			}
			bucket := getRandomBucketName()
			if err = client.MakeBucket(ctx, bucket, miniogo.MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			minioHeaderVersioning(bucket, nil)
			minioHeaderFixture(t, obj, bucket, "keep/")
			minioHeaderFixture(t, obj, bucket, "drop/")

			// A replication PUT uses the streaming or trailer signature.
			version := mustGetUUID()
			if _, err = client.PutObject(ctx, bucket, "streamed", strings.NewReader("data"), 4, miniogo.PutObjectOptions{
				Internal: miniogo.AdvancedPutOptions{SourceVersionID: version, SourceMTime: UTCNow(), ReplicationRequest: true},
			}); err != nil {
				t.Fatal(err)
			}
			if _, data := minioHeaderObject(t, obj, bucket, "streamed", version); string(data) != "data" {
				t.Errorf("streamed object has content %q", data)
			}

			if err = client.RemoveObject(ctx, bucket, "drop/", miniogo.RemoveObjectOptions{ForceDelete: true}); err != nil {
				t.Fatal(err)
			}
			if got := minioHeaderVersions(t, obj, bucket, "drop/"); len(got) != 0 {
				t.Errorf("force delete left %v", got)
			}
			if got := minioHeaderVersions(t, obj, bucket, "keep/"); len(got) != 3 {
				t.Errorf("unrelated versions: %v", got)
			}
			if err = client.RemoveBucketWithOptions(ctx, bucket, miniogo.RemoveBucketOptions{ForceDelete: true}); err != nil {
				t.Fatal(err)
			}
			if _, err = obj.GetBucketInfo(ctx, bucket, BucketOptions{}); !isErrBucketNotFound(err) {
				t.Errorf("force-deleted bucket: %v", err)
			}
		})
	}

	t.Run(instance+"/presigned", func(t *testing.T) {
		client, err := miniogo.New(strings.TrimPrefix(server.URL, "http://"), &miniogo.Options{
			Creds: credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""), Region: globalSite.Region(),
		})
		if err != nil {
			t.Fatal(err)
		}
		bucket := getRandomBucketName()
		if err = obj.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
		minioHeaderVersioning(bucket, nil)
		minioHeaderFixture(t, obj, bucket, "drop/")
		header := http.Header{}
		header.Set(xhttp.MinIOForceDelete, "true")
		u, err := client.PresignHeader(ctx, http.MethodDelete, bucket, "drop/", time.Minute, nil, header)
		if err != nil {
			t.Fatal(err)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u.String(), nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header = header
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNoContent {
			t.Fatalf("presigned force delete: HTTP %d", resp.StatusCode)
		}
		if got := minioHeaderVersions(t, obj, bucket, "drop/"); len(got) != 0 {
			t.Errorf("presigned force delete left %v", got)
		}
	})
	if !seen()[xhttp.MinIOForceDelete] {
		t.Error("minio-go never sent the force-delete header")
	}
}
