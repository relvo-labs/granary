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
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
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

// bucketTargetFields lists every field of a replication target.
var bucketTargetFields = fieldClasses(`
	SourceBucket TargetBucket Credentials.AccessKey Secure Path API Arn Type Region
	BandwidthLimit ReplicationSync StorageClass HealthCheckDuration DisableProxy
	ResetBeforeDate ResetID TotalDowntime LastOnline Online
	Latency.Curr Latency.Avg Latency.Max
	DeploymentID Edge EdgeSyncBeforeExpiry OfflineCount
`, `
	Credentials.SecretKey Credentials.SessionToken Credentials.Expiration
`, `
	Endpoint
`)

// Every field of a target must be classified, and the export and the list of
// remote targets must treat it as classified. A field of any type added to
// madmin.BucketTarget fails this test.
func TestBucketTargetResponseFields(t *testing.T) {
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
	// install makes targets current without requiring a reachable remote.
	install := func(targets ...madmin.BucketTarget) {
		meta := newBucketMetadata(bucket)
		meta.bucketTargetConfig = &madmin.BucketTargets{Targets: targets}
		globalBucketMetadataSys.Set(bucket, meta)
		globalBucketTargetSys.Lock()
		globalBucketTargetSys.targetsMap[bucket] = targets
		globalBucketTargetSys.Unlock()
	}
	export := func() (string, []madmin.BucketTarget) {
		t.Helper()
		rec := adminTestRequest(t, bed, http.MethodGet, "/export-bucket-metadata", "bucket="+bucket, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("export: HTTP %d: %s", rec.Code, rec.Body)
		}
		data := exportedTargets(t, rec.Body.Bytes(), bucket)
		var targets madmin.BucketTargets
		if err := xml.Unmarshal(data, &targets); err != nil {
			t.Fatal(err)
		}
		return string(data), targets.Targets
	}
	list := func(query string) (string, []madmin.BucketTarget) {
		t.Helper()
		rec := adminTestRequest(t, bed, http.MethodGet, "/list-remote-targets", query, nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("list: HTTP %d: %s", rec.Code, rec.Body)
		}
		var targets []madmin.BucketTarget
		if err := json.Unmarshal(rec.Body.Bytes(), &targets); err != nil {
			t.Fatal(err)
		}
		return rec.Body.String(), targets
	}
	responses := map[string]func() (string, []madmin.BucketTarget){
		"export":           export,
		"list bucket":      func() (string, []madmin.BucketTarget) { return list("bucket=" + bucket + "&type=") },
		"list all buckets": func() (string, []madmin.BucketTarget) { return list("bucket=&type=") },
	}

	var full madmin.BucketTarget
	values, problems := fillFields(reflect.ValueOf(&full).Elem(), bucketTargetFields, "FAKE-token:x@h.example.com:9000")
	for _, problem := range problems {
		t.Error(problem)
	}
	install(full)
	for name, response := range responses {
		_, targets := response()
		if len(targets) != 1 {
			t.Errorf("%s: %d targets, want 1", name, len(targets))
			continue
		}
		walkFields(reflect.ValueOf(&targets[0]).Elem(), "", false, func(path string, v reflect.Value) {
			want := values[path]
			switch bucketTargetFields[path] {
			case fieldRedacted:
				want = reflect.Zero(v.Type()).Interface()
			case fieldEndpoint:
				want = redactedText + "@h.example.com:9000"
			}
			if got := v.Interface(); !reflect.DeepEqual(got, want) {
				t.Errorf("%s: %s = %v, want %v", name, path, got, want)
			}
		})
	}

	targets := make([]madmin.BucketTarget, len(endpointTests))
	for i, tc := range endpointTests {
		targets[i] = madmin.BucketTarget{Endpoint: tc.endpoint, Credentials: &madmin.Credentials{SecretKey: "FAKE-secret"}}
	}
	install(targets...)
	for name, response := range responses {
		text, targets := response()
		if strings.Contains(text, "FAKE") {
			t.Errorf("%s contains credentials: %s", name, text)
		}
		if len(targets) != len(endpointTests) {
			t.Errorf("%s: %d targets, want %d", name, len(targets), len(endpointTests))
			continue
		}
		for i, tc := range endpointTests {
			if got := targets[i].Endpoint; got != tc.want {
				t.Errorf("%s: endpoint %q returned as %q, want %q", name, tc.endpoint, got, tc.want)
			}
		}
	}
	shared, err := globalBucketMetadataSys.GetBucketTargetsConfig(bucket)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range endpointTests {
		if got := shared.Targets[i]; got.Endpoint != tc.endpoint || got.Credentials.SecretKey != "FAKE-secret" {
			t.Errorf("shared target %q changed to %q", tc.endpoint, got.Endpoint)
		}
	}

	// Buckets without targets, and targets without credentials.
	install()
	if got, want := first(export()), "<BucketTargets></BucketTargets>"; got != want {
		t.Errorf("export without targets %q, want %q", got, want)
	}
	install(madmin.BucketTarget{Endpoint: "FAKE-token:x@h.example.com", TargetBucket: "remote-bucket"})
	if _, got := export(); len(got) != 1 || got[0].Credentials != nil || got[0].Endpoint != redactedText+"@h.example.com" || got[0].TargetBucket != "remote-bucket" {
		t.Errorf("export of target without credentials: %+v", got)
	}
}

func first[A, B any](a A, _ B) A { return a }

// fakeRemote is a minimal replication target that can be made to fail.
type fakeRemote struct {
	*httptest.Server
	fail atomic.Pointer[http.HandlerFunc] // handles all requests if set
}

func newFakeRemote(t *testing.T) *fakeRemote {
	t.Helper()
	remote := &fakeRemote{}
	remote.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail := remote.fail.Load(); fail != nil {
			(*fail)(w, r)
			return
		}
		serveFakeRemote(w, r)
	}))
	t.Cleanup(remote.Close)
	return remote
}

func serveFakeRemote(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Query().Has("location"):
		io.WriteString(w, "<LocationConstraint></LocationConstraint>")
	case r.URL.Query().Has("versioning"):
		io.WriteString(w, "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>")
	}
}

func (f *fakeRemote) host() string {
	return strings.TrimPrefix(f.URL, "http://")
}

// setRemoteTarget sends a set-remote-target request.
func setRemoteTarget(t *testing.T, bed *adminErasureTestBed, query string, target madmin.BucketTarget) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(target)
	if err != nil {
		t.Fatal(err)
	}
	if data, err = madmin.EncryptData(globalActiveCred.SecretKey, data); err != nil {
		t.Fatal(err)
	}
	return adminTestRequest(t, bed, http.MethodPut, "/set-remote-target", query, data)
}

func fakeRemoteTarget(endpoint string) madmin.BucketTarget {
	return madmin.BucketTarget{
		Endpoint:     endpoint,
		TargetBucket: "remote-bucket",
		Type:         madmin.ReplicationService,
		Credentials:  &madmin.Credentials{AccessKey: "fake-target-access", SecretKey: "FAKE-target-secret"},
	}
}

// A target whose endpoint contains credentials is accepted, keeps working
// after its configuration was returned, and is never returned unredacted, not
// even by a failing update.
func TestRemoteTargetEndpointCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	closeConnection := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	for i, userinfo := range []string{
		"FAKE-token:FAKE-password",
		"FAKE-token",
		":FAKE-password",
		// Go decodes the user name when it quotes a URL in an error.
		"FAKE1%2FFAKE2:FAKE3%2FFAKE4",
		"FAKE1%3FFAKE2:FAKE3%3FFAKE4",
		"FAKE1%23FAKE2:FAKE3%23FAKE4",
		"FAKE1%40FAKE2:FAKE3%40FAKE4",
		"FAKE1%20FAKE2:FAKE3%20FAKE4",
		"FAKE1%22FAKE2:FAKE3%22FAKE4",
		"FAKE1%2F%3F%23%40%20%22%0A%5CFAKE2:x",
	} {
		t.Run(userinfo, func(t *testing.T) {
			bucket := fmt.Sprintf("source-bucket-%d", i)
			if err := bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
				t.Fatal(err)
			}
			remote := newFakeRemote(t)
			target := fakeRemoteTarget(userinfo + "@" + remote.host())
			set := setRemoteTarget(t, bed, "bucket="+bucket, target)
			if set.Code != http.StatusOK {
				t.Fatalf("set target: HTTP %d: %s", set.Code, set.Body)
			}
			if err := json.Unmarshal(set.Body.Bytes(), &target.Arn); err != nil {
				t.Fatal(err)
			}
			list := adminTestRequest(t, bed, http.MethodGet, "/list-remote-targets", "bucket="+bucket+"&type=replication", nil)
			export := adminTestRequest(t, bed, http.MethodGet, "/export-bucket-metadata", "bucket="+bucket, nil)

			// The caller does not send, and may not know, the stored endpoint.
			remote.fail.Store(&closeConnection)
			update := setRemoteTarget(t, bed, "bucket="+bucket+"&update=true&sync=true", madmin.BucketTarget{Arn: target.Arn, Type: target.Type})
			remote.fail.Store(nil)
			checkRemoteConnectionError(t, update, "Remote service endpoint offline, target bucket: remote-bucket or remote service credentials: "+
				"fake-target-access invalid \n\t"+redactedText+"@"+remote.host()+": connection failed")

			for name, body := range map[string]string{
				"set target":    set.Body.String(),
				"list targets":  list.Body.String(),
				"export":        string(exportedTargets(t, export.Body.Bytes(), bucket)),
				"failed update": update.Body.String(),
			} {
				if strings.Contains(body, "FAKE") {
					t.Errorf("%s contains credentials: %s", name, body)
				}
			}

			disk, err := loadBucketMetadata(ctx, bed.objLayer, bucket)
			if err != nil || len(disk.bucketTargetConfig.Targets) != 1 {
				t.Fatalf("stored targets %v, err %v", disk.bucketTargetConfig, err)
			}
			for name, got := range map[string]madmin.BucketTarget{
				"stored":      disk.bucketTargetConfig.Targets[0],
				"replication": globalBucketTargetSys.GetRemoteBucketTargetByArn(ctx, bucket, target.Arn),
			} {
				if got.Endpoint != target.Endpoint || got.Credentials == nil || got.Credentials.SecretKey != "FAKE-target-secret" {
					t.Errorf("%s target changed", name)
				}
			}
			client := globalBucketTargetSys.GetRemoteTargetClient(bucket, target.Arn)
			if client == nil {
				t.Fatal("no replication client")
			}
			if ok, err := client.BucketExists(ctx, target.TargetBucket); err != nil || !ok {
				t.Errorf("replication client no longer works: %v", err)
			}
		})
	}
}

// checkRemoteConnectionError requires the complete error response for a failed
// connection to a remote target.
func checkRemoteConnectionError(t *testing.T, rec *httptest.ResponseRecorder, detail string) {
	t.Helper()
	var got APIErrorResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if want := "XMinioAdminReplicationRemoteConnectionError"; rec.Code != http.StatusServiceUnavailable || got.Code != want {
		t.Errorf("HTTP %d %s, want 503 %s", rec.Code, got.Code, want)
	}
	if want := "Remote service connection error (" + detail + ")"; got.Message != want {
		t.Errorf("message %q, want %q", got.Message, want)
	}
}

// Errors from setting a target name the kind of failure, but never quote the
// original error, except for texts that Granary itself defines.
func TestSetRemoteTargetErrors(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	const bucket, unversioned = "source-bucket", "unversioned-bucket"
	if err := bed.objLayer.MakeBucket(ctx, bucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	if err := bed.objLayer.MakeBucket(ctx, unversioned, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const offline = "Remote service endpoint offline, target bucket: remote-bucket or remote service credentials: fake-target-access invalid \n\t"
	remote := newFakeRemote(t)
	endpoint := "FAKE%2Ftoken:FAKE-password@" + remote.host()
	redacted := redactedText + "@" + remote.host()

	// status answers requests selected by match with an S3 error.
	status := func(match func(r *http.Request) bool, status int, code string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !match(r) {
				serveFakeRemote(w, r)
				return
			}
			w.WriteHeader(status)
			if r.Method != http.MethodHead {
				fmt.Fprintf(w, "<Error><Code>%s</Code><Message>FAKE remote message</Message></Error>", code)
			}
		}
	}
	location := func(r *http.Request) bool { return r.URL.Query().Has("location") }
	versioning := func(r *http.Request) bool { return r.URL.Query().Has("versioning") }
	head := func(r *http.Request) bool { return r.Method == http.MethodHead }
	health := func(r *http.Request) bool { return strings.HasPrefix(r.URL.Path, "/minio/health/") }

	for _, tc := range []struct {
		name   string
		fail   http.HandlerFunc
		detail string
	}{
		{"access denied", status(head, http.StatusForbidden, ""), offline + redacted + ": AccessDenied (HTTP 403)"},
		{"bad key", status(versioning, http.StatusForbidden, "InvalidAccessKeyId"), offline + redacted + ": InvalidAccessKeyId (HTTP 403)"},
		{"unknown code", status(versioning, http.StatusBadRequest, "FAKE"), offline + redacted + ": HTTP 400"},
		{"region lookup", status(location, http.StatusForbidden, "SignatureDoesNotMatch"), offline + redacted + ": SignatureDoesNotMatch (HTTP 403)"},
		{"health check closed", func(w http.ResponseWriter, r *http.Request) {
			if health(r) {
				panic(http.ErrAbortHandler)
			}
			serveFakeRemote(w, r)
		}, offline + redacted + ": connection failed"},
		// This description never contained the endpoint, and is kept.
		{"unhealthy", status(health, http.StatusServiceUnavailable, ""), "Remote service endpoint  not available\n\tHealth check timed out after 3 seconds"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			remote.fail.Store(&tc.fail)
			defer remote.fail.Store(nil)
			rec := setRemoteTarget(t, bed, "bucket="+bucket, fakeRemoteTarget(endpoint))
			checkRemoteConnectionError(t, rec, tc.detail)
			if strings.Contains(rec.Body.String(), "FAKE") {
				t.Errorf("response quotes the original error: %s", rec.Body)
			}
		})
	}
	t.Run("refused", func(t *testing.T) {
		closed := httptest.NewServer(nil)
		closed.Close()
		host := strings.TrimPrefix(closed.URL, "http://")
		rec := setRemoteTarget(t, bed, "bucket="+bucket, fakeRemoteTarget("FAKE%2Ftoken@"+host))
		checkRemoteConnectionError(t, rec, offline+redactedText+"@"+host+": connection refused")
	})

	// All other errors have fixed descriptions, which must not change.
	notVersioned := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if versioning(r) {
			io.WriteString(w, "<VersioningConfiguration></VersioningConfiguration>")
			return
		}
		serveFakeRemote(w, r)
	})
	noBucket := status(func(r *http.Request) bool { return head(r) || location(r) }, http.StatusNotFound, "NoSuchBucket")
	target := fakeRemoteTarget(endpoint)
	for _, tc := range []struct {
		name, bucket string
		target       madmin.BucketTarget
		fail         http.HandlerFunc
		code         APIErrorCode
	}{
		{"invalid endpoint", bucket, fakeRemoteTarget("FAKE%2Ftoken@h.example.com/path"), nil, ErrRemoteTargetNotFoundError},
		{"no remote bucket", bucket, target, noBucket, ErrRemoteTargetNotFoundError},
		{"remote not versioned", bucket, target, notVersioned, ErrRemoteTargetNotVersionedError},
		{"source not versioned", unversioned, target, nil, ErrReplicationSourceNotVersionedError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.fail != nil {
				remote.fail.Store(&tc.fail)
				defer remote.fail.Store(nil)
			}
			rec := setRemoteTarget(t, bed, "bucket="+tc.bucket, tc.target)
			var got APIErrorResponse
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			want := errorCodes.ToAPIErr(tc.code)
			if rec.Code != want.HTTPStatusCode || got.Code != want.Code || got.Message != want.Description {
				t.Errorf("HTTP %d %s %q, want %d %s %q", rec.Code, got.Code, got.Message, want.HTTPStatusCode, want.Code, want.Description)
			}
		})
	}
}
