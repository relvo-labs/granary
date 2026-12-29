// Copyright (c) 2015-2023 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"github.com/minio/madmin-go/v3"
)

// exportedTargets returns the bucket targets entry of an exported archive.
func exportedTargets(t *testing.T, archive []byte, bucket string) []byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
	if err != nil {
		t.Fatal(err)
	}
	f, err := zr.Open(bucket + "/" + bucketTargetsFile)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ExportBucketMetadata must not return remote credentials, and must not change
// the targets that bucket replication uses.
func TestExportBucketMetadataOmitsTargetSecrets(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	const bucket = "export-bucket"
	if err := bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const arn = "arn:minio:replication::fake-id:remote-bucket"
	config, err := json.Marshal(madmin.BucketTargets{Targets: []madmin.BucketTarget{{
		SourceBucket: bucket,
		Endpoint:     "target.example.com:9000",
		TargetBucket: "remote-bucket",
		Region:       "us-east-1",
		Arn:          arn,
		Type:         madmin.ReplicationService,
		Credentials: &madmin.Credentials{
			AccessKey:    "fake-target-access",
			SecretKey:    "FAKE-target-secret",
			SessionToken: "FAKE-target-session",
		},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := globalBucketMetadataSys.Update(ctx, bucket, bucketTargetsFile, config); err != nil {
		t.Fatal(err)
	}
	targets, err := globalBucketMetadataSys.GetBucketTargetsConfig(bucket)
	if err != nil {
		t.Fatal(err)
	}
	globalBucketTargetSys.UpdateAllTargets(bucket, targets)

	checkUnchanged := func(when string) {
		t.Helper()
		creds := map[string]*madmin.Credentials{
			"replication target": globalBucketTargetSys.GetRemoteBucketTargetByArn(ctx, bucket, arn).Credentials,
		}
		cached, err := globalBucketMetadataSys.GetBucketTargetsConfig(bucket)
		if err != nil || len(cached.Targets) != 1 {
			t.Fatalf("%s: cached targets %v, err %v", when, cached, err)
		}
		creds["cached metadata"] = cached.Targets[0].Credentials
		disk, err := loadBucketMetadata(ctx, bed.objLayer, bucket)
		if err != nil || len(disk.bucketTargetConfig.Targets) != 1 {
			t.Fatalf("%s: stored targets %v, err %v", when, disk.bucketTargetConfig, err)
		}
		creds["stored metadata"] = disk.bucketTargetConfig.Targets[0].Credentials
		for name, c := range creds {
			if c == nil || c.AccessKey != "fake-target-access" || c.SecretKey != "FAKE-target-secret" || c.SessionToken != "FAKE-target-session" {
				t.Errorf("%s: credentials of %s changed", when, name)
			}
		}
		client := globalBucketTargetSys.GetRemoteTargetClient(bucket, arn)
		if client == nil {
			t.Fatalf("%s: no replication client", when)
		}
		if v, err := client.GetCreds(); err != nil || v.SecretAccessKey != "FAKE-target-secret" {
			t.Errorf("%s: replication client lost its credentials (err %v)", when, err)
		}
	}
	checkUnchanged("before export")

	var archive []byte
	for _, query := range []string{"bucket=" + bucket, "", "bucket=" + bucket + "&bucket=other&secrets=true"} {
		rec := adminTestRequest(t, bed, http.MethodGet, "/export-bucket-metadata", query, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("query %q: HTTP %d: %s", query, rec.Code, rec.Body)
		}
		archive = rec.Body.Bytes()
		data := string(exportedTargets(t, archive, bucket))
		if strings.Contains(data, "FAKE-") {
			t.Errorf("query %q: export contains credentials: %s", query, data)
		}
		for _, want := range []string{"fake-target-access", "target.example.com:9000", "remote-bucket", arn} {
			if !strings.Contains(data, want) {
				t.Errorf("query %q: export lacks %q: %s", query, want, data)
			}
		}
	}
	checkUnchanged("after export")

	// Import ignores the targets file, so it cannot erase the credentials.
	rec := adminTestRequest(t, bed, http.MethodPut, "/import-bucket-metadata", "", archive)
	if rec.Code != http.StatusOK {
		t.Fatalf("import: HTTP %d: %s", rec.Code, rec.Body)
	}
	var report madmin.BucketMetaImportErrs
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if st, ok := report.Buckets[bucket]; !ok || st.Err != "" {
		t.Errorf("import report %+v", report)
	}
	checkUnchanged("after import")
}

// Any credential added to madmin.BucketTarget must be left out of the export,
// and every other field must still be exported.
func TestExportBucketMetadataTargetFields(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	const bucket = "export-bucket"
	if err := bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	export := func(targets ...madmin.BucketTarget) string {
		t.Helper()
		meta := newBucketMetadata(bucket)
		meta.bucketTargetConfig = &madmin.BucketTargets{Targets: targets}
		globalBucketMetadataSys.Set(bucket, meta)
		rec := adminTestRequest(t, bed, http.MethodGet, "/export-bucket-metadata", "bucket="+bucket, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
		}
		return string(exportedTargets(t, rec.Body.Bytes(), bucket))
	}
	marshal := func(targets ...madmin.BucketTarget) string {
		t.Helper()
		data, err := xml.Marshal(&madmin.BucketTargets{Targets: targets})
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}

	var full madmin.BucketTarget
	fields := walkStringFields(t, reflect.ValueOf(&full).Elem(), true)
	got := export(full)
	for _, f := range fields {
		if f.sensitive && f.path != "Credentials.AccessKey" && strings.Contains(got, f.value.String()) {
			t.Errorf("export contains %s", f.path)
		}
	}
	redacted := full
	redacted.Credentials = &madmin.Credentials{AccessKey: full.Credentials.AccessKey}
	if want := marshal(redacted); got != want {
		t.Errorf("export\n%s\nwant\n%s", got, want)
	}

	// Buckets without targets, and targets without credentials, are unchanged.
	if got, want := export(), marshal(); got != want {
		t.Errorf("export without targets %q, want %q", got, want)
	}
	bare := madmin.BucketTarget{Endpoint: "target.example.com", TargetBucket: "remote-bucket"}
	if got, want := export(bare), marshal(bare); got != want {
		t.Errorf("export without credentials %q, want %q", got, want)
	}
}
