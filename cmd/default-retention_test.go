// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/mux"
	"github.com/pkg/sftp"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	"github.com/relvo-labs/granary/internal/config/dns"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/kms"
	"golang.org/x/crypto/ssh"
)

const defaultRetentionContent = "default retention"

// setDefaultRetention enables Object Lock on bucket, with a default retention
// of one day unless mode is empty.
func setDefaultRetention(t *testing.T, bucket, mode string) {
	t.Helper()
	replicaRepairBucket(t, bucket)
	if mode == "" {
		return
	}
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.objectLockConfig, err = objectlock.ParseObjectLockConfig(strings.NewReader(`<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>` + mode + `</Mode><Days>1</Days></DefaultRetention></Rule></ObjectLockConfiguration>`))
	if err != nil {
		t.Fatal(err)
	}
	globalBucketMetadataSys.Set(bucket, meta)
}

// defaultRetentionOperations are the S3 requests that create an object. All but
// POST can ask for an Object Lock.
var defaultRetentionOperations = []string{"put", "put-chunked", "copy", "multipart", "fan-out", "extract", "post"}

// defaultRetentionWrite creates object with the Object Lock headers in lock.
// POST gets them as form fields, which its signed policy allows.
func defaultRetentionWrite(t *testing.T, router http.Handler, operation, bucket, object string, lock http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	switch operation {
	case "multipart":
		rec := mpReplicaDo(t, router, http.MethodPost, getNewMultipartURL("", bucket, object), nil, lock, cred)
		if rec.Code != http.StatusOK {
			return rec
		}
		var upload sseReplTestInitResult
		if err := xmlDecoder(rec.Body, &upload, int64(rec.Body.Len())); err != nil {
			t.Fatal(err)
		}
		part := mpReplicaPart(t, router, bucket, object, upload.UploadID, []byte(defaultRetentionContent), nil, cred)
		replicaLockOK(t, part)
		mpReplicaComplete(t, router, bucket, object, upload.UploadID, part, nil, cred)
		return part
	case "fan-out":
		entry := minio.PutObjectFanOutEntry{Key: object, UserMetadata: map[string]string{}}
		for key := range lock {
			entry.UserMetadata[key] = lock.Get(key)
		}
		list, err := json.Marshal(entry)
		if err != nil {
			t.Fatal(err)
		}
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, fanOutAuthRequest(t, bucket, "fan", "v4", cred, []fanOutAuthField{{"x-minio-fanout-list", string(list)}}))
		return rec
	case "extract":
		header := lock.Clone()
		if header == nil {
			header = http.Header{}
		}
		header.Set(xhttp.AmzSnowballExtract, "true")
		return mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, "archive.tar"), folderMarkerTar(t, object, defaultRetentionContent, nil), header, cred)
	case "post":
		var fields [][2]string
		for key := range lock {
			fields = append(fields, [2]string{fmt.Sprintf("name=%q", key), lock.Get(key)})
		}
		return defaultRetentionPost(t, router, bucket, object, fields, nil, "", cred)
	}
	return folderMarkerWriteRequest(t, router, operation, bucket, object, defaultRetentionContent, lock, cred)
}

func defaultRetentionPost(t *testing.T, router http.Handler, bucket, object string, fields [][2]string, header http.Header, query string, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	var conds []string
	for _, field := range fields {
		conds = append(conds, fmt.Sprintf(`["starts-with", "$%s", ""]`, strings.ToLower(strings.Trim(strings.TrimPrefix(field[0], "name="), `"`))))
	}
	req := postReplicaRequest(t, bucket, object, cred, conds, fields)
	maps.Copy(req.Header, header)
	req.URL.RawQuery = query
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// defaultRetentionAssert checks the complete Object Lock metadata of the latest
// version of object. The date is that of the default retention if date is empty.
func defaultRetentionAssert(t *testing.T, obj ObjectLayer, bucket, object, mode, date, hold string) ObjectInfo {
	t.Helper()
	oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for key, value := range oi.UserDefined {
		if stringsHasPrefixFold(key, "x-amz-object-lock-") {
			got[key] = value
		}
	}
	want := map[string]string{}
	if hold != "" {
		want[lockHoldKey] = hold
	}
	if mode != "" {
		want[lockModeKey], want[lockDateKey] = mode, date
		if until, err := amztime.ISO8601Parse(got[lockDateKey]); date == "" && err == nil {
			if left := time.Until(until); left > 24*time.Hour || left < 23*time.Hour {
				t.Errorf("retained for %v, want a day", left)
			}
			want[lockDateKey] = got[lockDateKey]
		}
	}
	if !maps.Equal(got, want) {
		t.Errorf("stored lock %v, want %v", got, want)
	}
	return oi
}

func defaultRetentionHolds() map[string]http.Header {
	holds := map[string]http.Header{"": nil}
	for _, hold := range []string{"ON", "OFF"} {
		holds[hold] = http.Header{xhttp.AmzObjectLockLegalHold: {hold}}
	}
	return holds
}

// storedHold is the legal hold that an operation asking for hold stores.
func storedHold(operation, hold string) string {
	if operation == "post" {
		return "" // not supported by its form
	}
	return hold
}

// Uploads that do not name a retention get the default of the bucket, also if
// they set a legal hold, and without s3:PutObjectRetention (#198, #144).
func TestAPIDefaultRetention(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		folderMarkerSources(t, obj, bucket)
		putOnly := newSSEReplTestUser(t, bucket, "s3:PutObject")
		// CopyObject reads its source, and a fan-out needs its own permission.
		other := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:PutObjectFanOut")
		holder := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:PutObjectFanOut", "s3:PutObjectLegalHold")
		for _, mode := range []string{"GOVERNANCE", "COMPLIANCE", ""} {
			setDefaultRetention(t, bucket, mode)
			for _, operation := range defaultRetentionOperations {
				for hold, header := range defaultRetentionHolds() {
					object := fmt.Sprintf("default-%s-%s-%s", mode, operation, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						cred := putOnly
						switch {
						case hold != "" && operation != "post":
							cred = holder
						case operation == "copy" || operation == "fan-out":
							cred = other
						}
						if rec := defaultRetentionWrite(t, router, operation, bucket, object, header, cred); !folderMarkerSuccess(rec) {
							t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
						}
						oi := defaultRetentionAssert(t, obj, bucket, object, mode, "", storedHold(operation, hold))
						if operation == "copy" {
							if (oi.UserDefined[ReservedMetadataPrefixLower+ObjectLockRetentionTimestamp] != "") != (mode != "") {
								t.Errorf("retention timestamp in %v", oi.UserDefined)
							}
						}
						// Releasing the legal hold leaves the retention.
						version := "versionId=" + oi.VersionID
						if storedHold(operation, hold) == "ON" {
							replicaRepairLocked(t, mpReplicaDo(t, router, http.MethodDelete, getPutObjectURL("", bucket, object)+"?"+version, nil, nil, globalActiveCred))
							replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?legal-hold&"+version, []byte(`<LegalHold><Status>OFF</Status></LegalHold>`), nil, globalActiveCred))
							defaultRetentionAssert(t, obj, bucket, object, mode, "", "OFF")
						}
						rec := mpReplicaDo(t, router, http.MethodDelete, getPutObjectURL("", bucket, object)+"?"+version, nil, nil, globalActiveCred)
						if mode != "" {
							replicaRepairLocked(t, rec)
							defaultRetentionAssert(t, obj, bucket, object, mode, "", strings.Replace(storedHold(operation, hold), "ON", "OFF", 1))
						} else if rec.Code != http.StatusNoContent {
							t.Errorf("delete: HTTP %d: %s", rec.Code, rec.Body)
						}
					})
				}
			}
		}
	}})
}

// An explicit retention takes precedence over the default. A request that names
// only its mode or date, in any spelling, is not completed from the default.
func TestAPIDefaultRetentionExplicit(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:PutObjectFanOut", "s3:PutObjectLegalHold", "s3:PutObjectRetention")
		date := amztime.ISO8601Format(UTCNow().Add(time.Hour).Truncate(time.Second)) // sooner than the default
		for _, modes := range [][2]string{{"GOVERNANCE", "COMPLIANCE"}, {"COMPLIANCE", "GOVERNANCE"}} {
			setDefaultRetention(t, bucket, modes[0])
			for _, operation := range defaultRetentionOperations {
				if operation == "post" {
					continue // see TestAPIPostDefaultRetention
				}
				for hold, header := range defaultRetentionHolds() {
					object := fmt.Sprintf("explicit-%s-%s-%s", modes[0], operation, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						lock := http.Header{xhttp.AmzObjectLockMode: {modes[1]}, xhttp.AmzObjectLockRetainUntilDate: {date}}
						maps.Copy(lock, header)
						replicaLockOK(t, defaultRetentionWrite(t, router, operation, bucket, object, lock, cred))
						defaultRetentionAssert(t, obj, bucket, object, modes[1], date, hold)
					})
					for name, incomplete := range map[string]http.Header{
						"mode":            {xhttp.AmzObjectLockMode: {modes[1]}},
						"date":            {xhttp.AmzObjectLockRetainUntilDate: {date}},
						"lowercase-mode":  {strings.ToLower(xhttp.AmzObjectLockMode): {modes[1]}},
						"empty-mode":      {xhttp.AmzObjectLockMode: {""}},
						"empty-first":     {xhttp.AmzObjectLockMode: {"", modes[1]}, xhttp.AmzObjectLockRetainUntilDate: {date}},
						"mode-empty-date": {xhttp.AmzObjectLockMode: {modes[1]}, xhttp.AmzObjectLockRetainUntilDate: {""}},
					} {
						t.Run(instance+"/"+object+"/"+name, func(t *testing.T) {
							lock := incomplete.Clone()
							maps.Copy(lock, header)
							want := http.StatusBadRequest
							// Repeated headers are not authenticated (#256). For
							// fan-out they are only metadata of an entry.
							if name == "empty-first" && operation != "fan-out" {
								want = http.StatusForbidden
							}
							if rec := defaultRetentionWrite(t, router, operation, bucket, object+name, lock, cred); rec.Code != want {
								t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
							}
							if _, err := obj.GetObjectInfo(t.Context(), bucket, object+name, ObjectOptions{}); !isErrObjectNotFound(err) {
								t.Errorf("object was created: %v", err)
							}
						})
					}
				}
			}
		}
	}})
}

// POST has no form fields for an Object Lock. Neither they nor headers or
// query parameters replace, shorten or suppress the default retention.
func TestAPIPostDefaultRetention(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		previousKMS := GlobalKMS
		GlobalKMS = kms.NewStub("default-retention-key")
		defer func() { GlobalKMS = previousKMS }()
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject")
		soon := replicaLockTime(time.Minute)
		for _, mode := range []string{"COMPLIANCE", ""} {
			setDefaultRetention(t, bucket, mode)
			for name, tc := range map[string]struct {
				fields [][2]string
				header http.Header
				query  string
			}{
				"canonical":  {fields: [][2]string{{`name="X-Amz-Object-Lock-Mode"`, "GOVERNANCE"}, {`name="X-Amz-Object-Lock-Retain-Until-Date"`, soon}, {`name="X-Amz-Object-Lock-Legal-Hold"`, "OFF"}}},
				"lowercase":  {fields: [][2]string{{`name="x-amz-object-lock-mode"`, "GOVERNANCE"}, {`name="x-amz-object-lock-retain-until-date"`, soon}, {`name="x-amz-object-lock-legal-hold"`, "OFF"}}},
				"mixed-case": {fields: [][2]string{{`name="x-aMz-oBjEcT-lOcK-mOdE"`, "GOVERNANCE"}}},
				"empty":      {fields: [][2]string{{`name="X-Amz-Object-Lock-Mode"`, ""}, {`name="X-Amz-Object-Lock-Retain-Until-Date"`, ""}}},
				"header": {header: http.Header{
					xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {soon}, xhttp.AmzObjectLockLegalHold: {"OFF", "ON"},
					xhttp.AmzObjectLockBypassGovernance: {"true"},
				}},
				// Only a form field makes a POST a replica.
				"replica-header": {header: http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}},
				"replica-query":  {query: "X-Amz-Replication-Status=REPLICA&%58-Amz-Replication-Status=%52EPLICA"},
				"replica-value":  {fields: [][2]string{{`name="X-Amz-Replication-Status"`, "replica"}}},
				"query":          {query: "X-Amz-Object-Lock-Mode=GOVERNANCE&x-amz-object-lock-mode=GOVERNANCE&%58-Amz-Object-Lock-Legal-Hold=OFF"},
				"encrypted":      {fields: [][2]string{{`name="x-amz-server-side-encryption"`, "AES256"}}},
			} {
				t.Run(fmt.Sprintf("%s/%s/%s", instance, mode, name), func(t *testing.T) {
					object := "post-" + mode + name
					if rec := defaultRetentionPost(t, router, bucket, object, tc.fields, tc.header, tc.query, cred); rec.Code != http.StatusNoContent {
						t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
					}
					defaultRetentionAssert(t, obj, bucket, object, mode, "", "")
				})
			}
		}
	}})
}

// Authorized replicas have only the lock of their source.
func TestAPIDefaultRetentionReplica(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		setDefaultRetention(t, bucket, "COMPLIANCE")
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:GetObject", "s3:ReplicateObject", "s3:PutObjectLegalHold", "s3:PutObjectRetention")
		date := replicaLockTime(time.Hour)
		for _, operation := range []string{"put", "put-chunked", "copy", "multipart", "extract"} {
			for hold, header := range defaultRetentionHolds() {
				for _, mode := range []string{"", "GOVERNANCE"} {
					object := fmt.Sprintf("replica-%s-%s-%s", operation, mode, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						lock := http.Header{xhttp.AmzBucketReplicationStatus: {"REPLICA"}, xhttp.MinIOSourceReplicationRequest: {"true"}}
						maps.Copy(lock, header)
						if hold != "" {
							lock.Set(xhttp.MinIOSourceObjectLegalHoldTimestamp, UTCNow().Format(time.RFC3339Nano))
						}
						until := ""
						if mode != "" {
							until = date
							lock[xhttp.AmzObjectLockMode], lock[xhttp.AmzObjectLockRetainUntilDate] = []string{mode}, []string{date}
							lock.Set(xhttp.MinIOSourceObjectRetentionTimestamp, UTCNow().Format(time.RFC3339Nano))
						}
						replicaLockOK(t, defaultRetentionWrite(t, router, operation, bucket, object, lock, cred))
						defaultRetentionAssert(t, obj, bucket, object, mode, until, hold)
					})
				}
			}
		}
		t.Run(instance+"/post", func(t *testing.T) {
			if rec := defaultRetentionPost(t, router, bucket, "replica-post", [][2]string{{`name="X-Amz-Replication-Status"`, "REPLICA"}}, nil, "", cred); rec.Code != http.StatusNoContent {
				t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
			}
			defaultRetentionAssert(t, obj, bucket, "replica-post", "", "", "")
		})
	}})
}

// Batch replication to a remote target sets the replication flag, but does not
// mark what it writes as replicas. The target's default retention applies to
// its uploads without a lock, and now also to those with a legal hold.
func TestAPIDefaultRetentionBatchPush(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		setDefaultRetention(t, bucket, "COMPLIANCE")
		cred := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject", "s3:PutObjectLegalHold", "s3:PutObjectRetention")
		date := replicaLockTime(time.Hour)
		for _, operation := range []string{"put", "multipart"} {
			for _, hold := range []string{"", "ON", "OFF"} {
				for _, mode := range []string{"", "GOVERNANCE"} {
					object := fmt.Sprintf("batch-%s-%s-%s", operation, mode, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						metadata := map[string]string{}
						if hold != "" {
							metadata[lockHoldKey] = hold
						}
						if mode != "" {
							metadata[lockModeKey], metadata[lockDateKey] = mode, date
						}
						opts, _, err := batchReplicationOpts(t.Context(), "", ObjectInfo{Bucket: bucket, Name: object, VersionID: mustGetUUID(), ModTime: UTCNow(), UserDefined: metadata})
						if err != nil {
							t.Fatal(err)
						}
						replicaLockOK(t, defaultRetentionWrite(t, router, operation, bucket, object, opts.Header(), cred))
						if mode != "" {
							defaultRetentionAssert(t, obj, bucket, object, mode, date, hold)
						} else {
							defaultRetentionAssert(t, obj, bucket, object, "COMPLIANCE", "", hold)
						}
					})
				}
			}
		}
	}})
}

// Without Object Lock, nothing is added, and asking for a lock fails as before.
func TestAPIDefaultRetentionNoObjectLock(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, false)
		folderMarkerSources(t, obj, bucket)
		for _, operation := range defaultRetentionOperations {
			for hold, header := range defaultRetentionHolds() {
				object := operation + "-" + hold
				t.Run(instance+"/"+object, func(t *testing.T) {
					rec := defaultRetentionWrite(t, router, operation, bucket, object, header, root)
					if storedHold(operation, hold) == "" {
						if !folderMarkerSuccess(rec) {
							t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
						}
						defaultRetentionAssert(t, obj, bucket, object, "", "", "")
						return
					}
					if rec.Code != http.StatusBadRequest {
						t.Errorf("HTTP %d: %s", rec.Code, rec.Body)
					}
					if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
						t.Errorf("object was created: %v", err)
					}
				})
			}
		}
	}})
}

// Writing a folder marker that is not protected any more is like any upload.
func TestAPIDefaultRetentionFolderMarker(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		setDefaultRetention(t, bucket, "COMPLIANCE")
		folderMarkerSources(t, obj, bucket)
		cred := newSSEReplTestUser(t, bucket, folderMarkerActions...)
		for lockName, stored := range map[string]map[string]string{
			"unprotected": {},
			"expired":     {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(-time.Hour), lockHoldKey: "OFF"},
		} {
			for _, operation := range folderMarkerOperations {
				for hold, header := range defaultRetentionHolds() {
					object := fmt.Sprintf("%s-%s-%s/", lockName, operation, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						folderMarkerPut(t, obj, bucket, object, "", stored)
						if rec := folderMarkerWriteRequest(t, router, operation, bucket, object, "", header, cred); !folderMarkerSuccess(rec) {
							t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
						}
						oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: nullVersionID})
						if err != nil {
							t.Fatal(err)
						}
						if retention := objectlock.GetObjectRetentionMeta(oi.UserDefined); retention.Mode != objectlock.RetCompliance || !retention.RetainUntilDate.After(UTCNow().Add(23*time.Hour)) {
							t.Errorf("stored retention %v", retention)
						}
						if hold != "" && operation != "post" && oi.UserDefined[lockHoldKey] != hold {
							t.Errorf("stored legal hold %q, want %q", oi.UserDefined[lockHoldKey], hold)
						}
					})
				}
			}
		}
	}})
}

// The default retention needs a trusted time. Uploads are rejected without one,
// instead of being stored without retention. The time server is read from the
// environment when the process starts.
func TestAPIDefaultRetentionTimeUnavailable(t *testing.T) {
	const childKey = "GRANARY_TEST_DEFAULT_RETENTION_NTP"
	if os.Getenv(childKey) == "" {
		// Nothing answers on a socket that is never read, but queries to a
		// closed port fail at once.
		conn, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		server := conn.LocalAddr().String()
		conn.Close()
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		child := exec.CommandContext(t.Context(), binary, "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v")
		child.Env = append(os.Environ(), childKey+"=1", "MINIO_NTP_SERVER="+server)
		if output, err := child.CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, output)
		}
		return
	}
	if _, err := objectlock.UTCNowNTP(); err == nil {
		t.Fatal("the time is available")
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		folderMarkerSources(t, obj, bucket)
		t.Run(instance+"/complete", func(t *testing.T) {
			// An upload got its retention when it was started.
			setDefaultRetention(t, bucket, "COMPLIANCE")
			const object = "time-complete"
			until := replicaLockTime(24 * time.Hour)
			upload, err := obj.NewMultipartUpload(t.Context(), bucket, object, ObjectOptions{Versioned: true, UserDefined: map[string]string{lockModeKey: "COMPLIANCE", lockDateKey: until}})
			if err != nil {
				t.Fatal(err)
			}
			part := mpReplicaPart(t, router, bucket, object, upload.UploadID, []byte(defaultRetentionContent), nil, root)
			replicaLockOK(t, part)
			mpReplicaComplete(t, router, bucket, object, upload.UploadID, part, nil, root)
			defaultRetentionAssert(t, obj, bucket, object, "COMPLIANCE", until, "")
		})
		for _, mode := range []string{"COMPLIANCE", ""} {
			setDefaultRetention(t, bucket, mode)
			for _, operation := range defaultRetentionOperations {
				for hold, header := range defaultRetentionHolds() {
					object := fmt.Sprintf("time-%s-%s-%s", mode, operation, hold)
					t.Run(instance+"/"+object, func(t *testing.T) {
						rec := defaultRetentionWrite(t, router, operation, bucket, object, header, root)
						if mode == "" {
							if !folderMarkerSuccess(rec) {
								t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
							}
							defaultRetentionAssert(t, obj, bucket, object, "", "", storedHold(operation, hold))
							return
						}
						replicaRepairLocked(t, rec)
						if _, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{}); !isErrObjectNotFound(err) {
							t.Errorf("object was created: %v", err)
						}
					})
				}
			}
		}
	}})
}

// The settings of a federated bucket are only known to its own deployment, which
// applies the default retention to a copy that it receives.
func TestAPIFederatedCopyDefaultRetention(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		previousDNS, previousFederation, previousClient := globalDNSConfig, globalBucketFederation, getRemoteInstanceClient
		defer func() {
			globalDNSConfig, globalBucketFederation, getRemoteInstanceClient = previousDNS, previousFederation, previousClient
		}()
		globalBucketFederation = true
		dstBucket := bucket[:32] + "-remote"
		if err := obj.MakeBucket(t.Context(), dstBucket, MakeBucketOptions{}); err != nil {
			t.Fatal(err)
		}
		folderMarkerSources(t, obj, bucket)
		source := objectAPIHandlers{ObjectAPI: func() ObjectLayer {
			return federationCopyTestLayer{ObjectLayer: obj, remoteBucket: dstBucket}
		}}
		peer := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return obj }}
		router := mux.NewRouter()
		router.HandleFunc("/{bucket}/{object:.+}", peer.PutObjectHandler).Methods(http.MethodPut)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			setDefaultRetention(t, dstBucket, "COMPLIANCE")
			setRequestLimitMiddleware(router).ServeHTTP(w, r)
		}))
		defer server.Close()
		host, port, err := net.SplitHostPort(server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		globalDNSConfig = federationCopyTestDNS{record: dns.SrvRecord{Host: host, Port: json.Number(port)}}
		core, err := minio.NewCore(server.Listener.Addr().String(), &minio.Options{
			Creds: credentials.NewStaticV4(root.AccessKey, root.SecretKey, ""), Region: "us-east-1",
		})
		if err != nil {
			t.Fatal(err)
		}
		getRemoteInstanceClient = func(*http.Request, string) (*minio.Core, error) { return core, nil }
		for hold, header := range defaultRetentionHolds() {
			t.Run(instance+"/"+hold, func(t *testing.T) {
				globalBucketMetadataSys.Set(dstBucket, newBucketMetadata(dstBucket))
				object := "federated-" + hold
				headers := map[string]string{xhttp.AmzCopySource: "/" + bucket + "/copy-source-data"}
				for key := range header {
					headers[key] = header.Get(key)
				}
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", dstBucket, object), 0, nil, root.AccessKey, root.SecretKey, headers)
				if err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				source.CopyObjectHandler(rec, mux.SetURLVars(req, map[string]string{"bucket": dstBucket, "object": object}))
				if hold != "" {
					// Rejected before the peer is asked, as an explicit retention is.
					if _, err := obj.GetObjectInfo(t.Context(), dstBucket, object, ObjectOptions{}); rec.Code != http.StatusBadRequest || !isErrObjectNotFound(err) {
						t.Errorf("HTTP %d: %s, object %v", rec.Code, rec.Body, err)
					}
					return
				}
				replicaLockOK(t, rec)
				defaultRetentionAssert(t, obj, dstBucket, object, "COMPLIANCE", "", "")
			})
		}
	}})
}

// FTP and SFTP upload with S3 requests of an SDK, as other clients do.
func TestDefaultRetentionClients(t *testing.T) {
	c := &check{t, "ErasureSD"}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })
	mode, days, unit := minio.Compliance, uint(1), minio.Days
	for _, lock := range []string{"COMPLIANCE", ""} {
		bucket := getRandomBucketName()
		if err := suite.client.MakeBucket(t.Context(), bucket, minio.MakeBucketOptions{ObjectLocking: true}); err != nil {
			t.Fatal(err)
		}
		if lock != "" {
			if err := suite.client.SetBucketObjectLockConfig(t.Context(), bucket, &mode, &days, &unit); err != nil {
				t.Fatal(err)
			}
		}
		for _, protocol := range []string{"FTP", "SFTP"} {
			t.Run(protocol+"/"+lock, func(t *testing.T) {
				_, create := newDirectoryDriver(t, suite, protocol, suite.accessKey, suite.secretKey)
				if err := create("/" + bucket + "/" + protocol + "/"); err != nil {
					t.Fatal(err)
				}
				oi, err := newObjectLayerFn().GetObjectInfo(t.Context(), bucket, protocol+"/", ObjectOptions{VersionID: nullVersionID})
				if err != nil {
					t.Fatal(err)
				}
				if got := objectlock.GetObjectRetentionMeta(oi.UserDefined).Mode; string(got) != lock {
					t.Errorf("folder has retention %q, want %q", got, lock)
				}
				object := protocol + "-file"
				if protocol == "FTP" {
					ftpTestUpload(t, suite, "/"+bucket+"/"+object, defaultRetentionContent)
				} else {
					driver := &sftpDriver{
						endpoint: suite.endpoint, uploadCtx: t.Context(),
						writeBudget: &sftpWriteBudget{limit: sftpConnectionBufferLimit},
						permissions: &ssh.Permissions{CriticalOptions: map[string]string{"AccessKey": suite.accessKey, "SecretKey": suite.secretKey}},
					}
					req := sftp.NewRequest("Put", "/"+bucket+"/"+object)
					req.Flags = 2 // SSH_FXF_WRITE
					w, err := driver.Filewrite(req)
					if err != nil {
						t.Fatal(err)
					}
					assertSFTPWrite(t, w.(*writerAt), []byte(defaultRetentionContent), 0)
					if err := w.(io.Closer).Close(); err != nil {
						t.Fatal(err)
					}
				}
				defaultRetentionAssert(t, newObjectLayerFn(), bucket, object, lock, "", "")
			})
		}
		for _, hold := range []minio.LegalHoldStatus{minio.LegalHoldEnabled, minio.LegalHoldDisabled} {
			for _, size := range []int64{int64(len(defaultRetentionContent)), -1} { // -1 is a multipart upload
				t.Run(fmt.Sprintf("SDK/%s/%s/%d", lock, hold, size), func(t *testing.T) {
					object := fmt.Sprintf("sdk-%s-%d", hold, size)
					if _, err := suite.client.PutObject(t.Context(), bucket, object, strings.NewReader(defaultRetentionContent), size, minio.PutObjectOptions{LegalHold: hold, PartSize: 5 << 20}); err != nil {
						t.Fatal(err)
					}
					defaultRetentionAssert(t, newObjectLayerFn(), bucket, object, lock, "", string(hold))
				})
			}
		}
	}
}
