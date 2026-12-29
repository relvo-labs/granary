// Copyright (c) 2026 Granary contributors
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3/logger/audit"
	"github.com/minio/minio-go/v7/pkg/signer"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
	loggerhttp "github.com/relvo-labs/granary/internal/logger/target/http"
)

type extractTestEntry struct {
	name    string
	content []byte
	pax     map[string]string
}

func extractTestArchive(t *testing.T, entries []extractTestEntry) []byte {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(len(e.content)), PAXRecords: e.pax}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(e.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// extractTestUser may write the bucket except keys below */denied*, entries
// stored as REDUCED_REDUNDANCY and objects tagged guard=on.
func extractTestUser(t *testing.T, bucket string) auth.Credentials {
	t.Helper()
	user := newTaggingTestUser(t)
	setTaggingTestPolicy(t, bucket, user, strings.ReplaceAll(`
		{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::BUCKET/*"]},
		{"Effect":"Deny","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::BUCKET/*/denied*"]},
		{"Effect":"Deny","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::BUCKET/*"],"Condition":{"StringEquals":{"s3:x-amz-storage-class":"REDUCED_REDUNDANCY"}}},
		{"Effect":"Deny","Action":["s3:PutObject*"],"Resource":["arn:aws:s3:::BUCKET/*"],"Condition":{"StringEquals":{"s3:ExistingObjectTag/guard":"on"}}}`, "BUCKET", bucket))
	return user
}

func extractTestRequest(t *testing.T, mode, target string, payload []byte, header http.Header, cred auth.Credentials) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, target, bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = append([]string(nil), v...)
	}
	req.Header.Set(xhttp.AmzSnowballExtract, "true")
	trailer := http.Header{"X-Amz-Checksum-Crc32": {unsignedTrailerCRC(payload)}}
	switch mode {
	case "signed":
		sum := sha256.Sum256(payload)
		req.Header.Set(xhttp.AmzContentSha256, fmt.Sprintf("%x", sum))
		return signer.SignV4(*req, cred.AccessKey, cred.SecretKey, "", globalSite.Region())
	case "unsigned-trailer":
		req.Header.Set(xhttp.AmzContentSha256, unsignedPayloadTrailer)
		req = signer.SignV4Trailer(*req, cred.AccessKey, cred.SecretKey, "", globalSite.Region(), trailer)
	case "signed-trailer", "signed-streaming":
		req.Header.Set("Content-Encoding", "aws-chunked")
		if mode == "signed-trailer" {
			req.Trailer = trailer
		}
		req = signer.StreamingSignV4(req, cred.AccessKey, cred.SecretKey, "", globalSite.Region(), int64(len(payload)), UTCNow(), trailerSHA256Hasher{sha256.New()})
	default:
		t.Fatalf("unknown mode %q", mode)
	}
	wire, err := io.ReadAll(req.Body)
	req.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = int64(len(wire))
	req.Body = io.NopCloser(bytes.NewReader(wire))
	return req
}

// Issue #95: entries of up to 128 KiB are written concurrently and must not
// share the request, its ReqInfo or the response. Under -race this reports
// every access that is still shared. Each entry is authorized with its own
// key, storage class and existing tags, and keeps its own metadata.
func TestAPIExtractConcurrentEntries(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		testAPIExtractConcurrentEntries(obj, instance, bucket, router, t, "signed", "signed-streaming", "signed-trailer", "unsigned-trailer")
	}})
}

// The same with versioning, compression and automatic encryption, which add
// per-entry metadata and read the SSE headers of the request.
func TestAPIExtractConcurrentEntriesTransformed(t *testing.T) {
	defer resetCompressEncryption()
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t, makeBucketOptions: MakeBucketOptions{VersioningEnabled: true},
		init: func() {
			resetCompressEncryption()
			enableCompression(t, true, []string{"*"}, []string{"*"})
		},
		objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
			testAPIExtractConcurrentEntries(obj, instance, bucket, router, t, "unsigned-trailer")
		},
	})
}

func testAPIExtractConcurrentEntries(obj ObjectLayer, instance, bucket string, router http.Handler, t *testing.T, modes ...string) {
	user := extractTestUser(t, bucket)
	const previous = "previous"
	for _, mode := range modes {
		for _, tt := range []struct {
			name           string
			denied, ignore bool
			want           APIErrorCode
		}{
			{name: "allowed"},
			{name: "denied", denied: true, want: ErrAccessDenied},
			// Permitted entries are extracted, and the response still
			// reports that others were denied.
			{name: "denied-ignore-errors", denied: true, ignore: true, want: ErrAccessDenied},
		} {
			t.Run(instance+"/"+mode+"/"+tt.name, func(t *testing.T) {
				prefix := "extract-" + mode + "-" + tt.name
				var entries []extractTestEntry
				denied := map[string]bool{}
				for i := range 8 {
					e := extractTestEntry{
						name:    fmt.Sprintf("entry-%02d", i),
						content: bytes.Repeat(fmt.Appendf(nil, "content of entry %02d\n", i), 300),
						pax:     map[string]string{"minio.metadata.X-Amz-Meta-Entry": fmt.Sprintf("%02d", i)},
					}
					tag, deny := "", false
					switch i {
					case 0:
						e.pax = nil
					case 1:
						e.pax["minio.metadata."+xhttp.AmzStorageClass] = storageclass.STANDARD
					case 2:
						tag = "guard=off"
					case 5:
						if tt.denied {
							e.name, deny = "denied-"+e.name, true
						}
					case 6:
						if tt.denied {
							e.pax["minio.metadata."+xhttp.AmzStorageClass], deny = storageclass.RRS, true
						}
					case 7:
						if tt.denied {
							tag, deny = "guard=on", true
						}
					}
					if tag != "" {
						if _, err := obj.PutObject(t.Context(), bucket, prefix+"/"+e.name, mustGetPutObjReader(t, strings.NewReader(previous), int64(len(previous)), "", ""), ObjectOptions{UserDefined: map[string]string{xhttp.AmzObjectTagging: tag}}); err != nil {
							t.Fatal(err)
						}
					}
					denied[e.name] = deny
					entries = append(entries, e)
				}
				header := http.Header{xhttp.MinIOSnowballPrefix: {prefix}}
				if tt.ignore {
					header.Set(xhttp.MinIOSnowballIgnoreErrors, "TRUE")
				}
				req := extractTestRequest(t, mode, getPutObjectURL("http://localhost", bucket, prefix+".tar"), extractTestArchive(t, entries), header, user)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if want := errorCodes.ToAPIErr(tt.want); tt.want != ErrNone {
					if n := strings.Count(rec.Body.String(), "<Error>"); n != 1 {
						t.Errorf("response has %d errors, want 1: %s", n, rec.Body.String())
					} else if rec.Code != want.HTTPStatusCode || apiErrorCode(t, rec) != want.Code {
						t.Errorf("HTTP %d %s, want %d %s", rec.Code, rec.Body.String(), want.HTTPStatusCode, want.Code)
					}
				} else if rec.Code != http.StatusOK || rec.Body.Len() != 0 {
					t.Errorf("HTTP %d %s, want 200", rec.Code, rec.Body.String())
				}
				for i, e := range entries {
					want, meta := string(e.content), ""
					if e.pax != nil {
						meta = fmt.Sprintf("%02d", i)
					}
					reader, err := obj.GetObjectNInfo(context.Background(), bucket, prefix+"/"+e.name, nil, nil, ObjectOptions{})
					if denied[e.name] {
						if err == nil {
							got, _ := io.ReadAll(reader)
							reader.Close()
							if string(got) != previous {
								t.Errorf("denied entry %s was written", e.name)
							}
						} else if !isErrObjectNotFound(err) {
							t.Error(err)
						}
						continue
					}
					if err != nil {
						// A failed upload may stop before later entries.
						if tt.want == ErrNone || tt.ignore {
							t.Errorf("entry %s: %v", e.name, err)
						}
						continue
					}
					got, err := io.ReadAll(reader)
					reader.Close()
					if err != nil {
						t.Errorf("entry %s: %v", e.name, err)
						continue
					}
					if string(got) == previous && tt.want != ErrNone && !tt.ignore {
						continue
					}
					if string(got) != want {
						t.Errorf("entry %s has other content (%d bytes)", e.name, len(got))
					}
					if got, _ := sseReplTestLookup(reader.ObjInfo.UserDefined, "X-Amz-Meta-Entry"); got != meta {
						t.Errorf("entry %s metadata = %q, want %q", e.name, got, meta)
					}
				}
			})
		}
	}
}

// extractWriterLayer blocks the PutObject call for "slow" and reports calls
// that overlap or follow the response.
type extractWriterLayer struct {
	ObjectLayer
	slowStarted chan struct{} // closed when "slow" is being written
	release     chan struct{} // lets "slow" finish
	looked      chan struct{} // closed when the failing entry is looked up
	lookOnce    sync.Once
	running     atomic.Int32
	responded   atomic.Bool
	late        atomic.Bool
}

func (l *extractWriterLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if strings.HasSuffix(object, "/denied") || strings.HasSuffix(object, "/fail") {
		defer l.lookOnce.Do(func() { close(l.looked) })
	}
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

func (l *extractWriterLayer) PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error) {
	l.running.Add(1)
	defer l.running.Add(-1)
	if l.responded.Load() {
		l.late.Store(true)
	}
	if strings.HasSuffix(object, "/slow") {
		close(l.slowStarted)
		<-l.release
	}
	return l.ObjectLayer.PutObject(ctx, bucket, object, data, opts)
}

type extractResponseRecorder struct {
	*httptest.ResponseRecorder
	layer   *extractWriterLayer
	headers atomic.Int32
	active  atomic.Int32 // writers running when the response started
}

func (r *extractResponseRecorder) WriteHeader(code int) {
	if r.headers.Add(1) == 1 {
		r.layer.responded.Store(true)
		r.active.Store(r.layer.running.Load())
	}
	r.ResponseRecorder.WriteHeader(code)
}

// An entry error must be answered once, by the handler, after every entry that
// was started has finished.
func TestAPIExtractRespondsAfterWriters(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := extractTestUser(t, bucket)
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		for _, tt := range []struct {
			name   string
			entry  string
			pax    string // minio.versionId of the entry; "locked" selects a locked version
			ignore bool
			want   APIErrorCode
		}{
			{name: "denied", entry: "denied", want: ErrAccessDenied},
			{name: "denied-ignore-errors", entry: "denied", ignore: true, want: ErrAccessDenied},
			{name: "object-locked", entry: "fail", pax: "locked", want: ErrObjectLocked},
			{name: "object-locked-ignore-errors", entry: "fail", pax: "locked", ignore: true},
			{name: "invalid-version", entry: "fail", pax: "not-a-uuid", want: ErrInvalidVersionID},
			{name: "complete", entry: "fail"},
		} {
			t.Run(instance+"/"+tt.name, func(t *testing.T) {
				prefix := "extract-response-" + tt.name
				cred, header := user, http.Header{xhttp.MinIOSnowballPrefix: {prefix}}
				failing := extractTestEntry{name: tt.entry, content: []byte("replaced")}
				if tt.pax != "" {
					cred = replicator
					header[xhttp.MinIOSourceReplicationRequest] = []string{"true"}
					failing.pax = map[string]string{"minio.versionId": tt.pax}
					if tt.pax == "locked" {
						failing.pax["minio.versionId"] = writeVersionFixture(t, obj, bucket, prefix+"/fail", "COMPLIANCE").VersionID
					}
				}
				if tt.ignore {
					header.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
				}
				slow := extractTestEntry{name: "slow", content: []byte("slow")}
				first := 2 * 512 // tar header and content of slow
				payload := extractTestArchive(t, []extractTestEntry{slow, failing, {name: "held", content: make([]byte, 64<<10)}, {name: "last", content: []byte("last")}})

				layer := &extractWriterLayer{ObjectLayer: obj, slowStarted: make(chan struct{}), release: make(chan struct{}), looked: make(chan struct{})}
				setObjectLayer(layer)
				defer setObjectLayer(obj)
				req := extractTestRequest(t, "signed", getPutObjectURL("http://localhost", bucket, prefix+".tar"), payload, header, cred)
				// The failing entry starts while slow is being written, and
				// the archive goes on once that entry was looked up.
				req.Body = io.NopCloser(io.MultiReader(
					bytes.NewReader(payload[:first]), untarGate{layer.slowStarted},
					bytes.NewReader(payload[first:len(payload)/2]), untarGate{layer.looked},
					bytes.NewReader(payload[len(payload)/2:])))
				go func() {
					<-layer.looked
					time.Sleep(200 * time.Millisecond)
					close(layer.release)
				}()
				rec := &extractResponseRecorder{ResponseRecorder: httptest.NewRecorder(), layer: layer}
				router.ServeHTTP(rec, req)
				active := layer.running.Load()
				<-layer.release
				if n := rec.headers.Load(); n != 1 {
					t.Errorf("response header written %d times", n)
				}
				if n := rec.active.Load(); n != 0 {
					t.Errorf("response written while %d entries were being written", n)
				}
				if active != 0 {
					t.Errorf("handler returned while %d entries were being written", active)
				}
				for deadline := time.Now().Add(10 * time.Second); layer.running.Load() != 0 && time.Now().Before(deadline); {
					time.Sleep(10 * time.Millisecond)
				}
				if layer.late.Load() {
					t.Error("entry written after the response")
				}
				want := errorCodes.ToAPIErr(tt.want)
				if tt.want == ErrNone {
					if rec.Code != http.StatusOK {
						t.Errorf("HTTP %d %s, want 200", rec.Code, rec.Body.String())
					}
				} else if rec.Code != want.HTTPStatusCode || strings.Count(rec.Body.String(), "<Error>") != 1 || apiErrorCode(t, rec.ResponseRecorder) != want.Code {
					t.Errorf("HTTP %d %s, want %d %s", rec.Code, rec.Body.String(), want.HTTPStatusCode, want.Code)
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/slow", ObjectOptions{}); err != nil {
					t.Errorf("started entry was not finished: %v", err)
				}
			})
		}
	}})
}

// The audit entry of an Extract request carries the caller, the request's own
// object and the erasure set tags its entries add.
func TestAPIExtractAuditLog(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		received := make(chan audit.Entry, 16)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var entry audit.Entry
			if json.NewDecoder(r.Body).Decode(&entry) == nil && entry.API.Name == "PutObjectExtract" {
				received <- entry
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		endpoint, err := xnet.ParseHTTPURL(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if errs := logger.UpdateAuditWebhooks(t.Context(), map[string]loggerhttp.Config{"extract": {
			Enabled: true, Name: "extract-" + instance, Endpoint: endpoint, BatchSize: 1, QueueSize: 100, Transport: http.DefaultTransport, HTTPTimeout: 10 * time.Second,
			LogOnceIf: func(_ context.Context, err error, _ string, _ ...any) { t.Log(err) },
		}}); len(errs) != 0 {
			t.Fatal(errs)
		}
		defer logger.UpdateAuditWebhooks(t.Context(), nil)

		user := extractTestUser(t, bucket)
		for _, tt := range []struct {
			name   string
			ignore bool
			want   int
		}{{"allowed", false, http.StatusOK}, {"denied", true, http.StatusForbidden}} {
			t.Run(instance+"/"+tt.name, func(t *testing.T) {
				prefix := "extract-audit-" + tt.name
				var entries []extractTestEntry
				for i := range 8 {
					entries = append(entries, extractTestEntry{name: fmt.Sprintf("%s-%d", tt.name, i%2*i), content: []byte("audit")})
				}
				entries = append(entries, extractTestEntry{name: "written", content: []byte("audit")})
				header := http.Header{xhttp.MinIOSnowballPrefix: {prefix}}
				if tt.ignore {
					header.Set(xhttp.MinIOSnowballIgnoreErrors, "true")
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, extractTestRequest(t, "signed", getPutObjectURL("http://localhost", bucket, prefix+".tar"), extractTestArchive(t, entries), header, user))
				if rec.Code != tt.want {
					t.Fatalf("HTTP %d %s, want %d", rec.Code, rec.Body.String(), tt.want)
				}
				select {
				case entry := <-received:
					if entry.AccessKey != user.AccessKey || entry.API.Bucket != bucket || entry.API.Object != prefix+".tar" || entry.API.StatusCode != tt.want {
						t.Errorf("audit entry: access key %q, %s/%s, status %d", entry.AccessKey, entry.API.Bucket, entry.API.Object, entry.API.StatusCode)
					}
					for _, key := range []string{"PutObject", "GetObjectInfo"} {
						if tag, _ := entry.Tags[key].(string); !strings.Contains(tag, "name="+prefix+"/") {
							t.Errorf("audit tag %s = %q", key, tag)
						}
					}
				case <-time.After(30 * time.Second):
					t.Fatal("no audit entry received")
				}
			})
		}
	}})
}
