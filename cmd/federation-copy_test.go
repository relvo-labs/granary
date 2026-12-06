// Copyright (c) 2015-2021 MinIO, Inc.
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
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	minio "github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/encrypt"
	"github.com/minio/mux"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/dns"
	"github.com/relvo-labs/granary/internal/crypto"
	"github.com/relvo-labs/granary/internal/kms"
)

// The destination exists at the test peer, but not at the source site.
type federationCopyTestLayer struct {
	ObjectLayer
	remoteBucket string
}

func (l federationCopyTestLayer) GetBucketInfo(ctx context.Context, bucket string, opts BucketOptions) (BucketInfo, error) {
	if bucket == l.remoteBucket {
		return BucketInfo{}, toObjectErr(errVolumeNotFound, bucket)
	}
	return l.ObjectLayer.GetBucketInfo(ctx, bucket, opts)
}

type federationCopyTestDNS struct {
	dns.Store
	record dns.SrvRecord
}

func (d federationCopyTestDNS) Get(string) ([]dns.SrvRecord, error) {
	return []dns.SrvRecord{d.record}, nil
}

// Exercise the actual federated COPY caller and a TLS S3 peer, including
// destination encryption and decrypted readback, without an etcd service.
func TestAPIFederatedCopyEncryption(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIFederatedCopyEncryption})
}

func testAPIFederatedCopyEncryption(obj ObjectLayer, instance, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
	previousDNS, previousFederation, previousTLS := globalDNSConfig, globalBucketFederation, globalIsTLS
	previousClient, previousKMS := getRemoteInstanceClient, GlobalKMS
	defer func() {
		globalDNSConfig, globalBucketFederation, globalIsTLS = previousDNS, previousFederation, previousTLS
		getRemoteInstanceClient, GlobalKMS = previousClient, previousKMS
	}()
	globalBucketFederation, globalIsTLS = true, true
	GlobalKMS = kms.NewStub("federation-test-key")
	dstBucket := bucket[:32] + "-remote"
	if err := obj.MakeBucket(t.Context(), dstBucket, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	sourceAPI := objectAPIHandlers{ObjectAPI: func() ObjectLayer {
		return federationCopyTestLayer{ObjectLayer: obj, remoteBucket: dstBucket}
	}}
	peerAPI := objectAPIHandlers{ObjectAPI: func() ObjectLayer { return obj }}
	peerRouter := mux.NewRouter()
	peerRouter.HandleFunc("/{bucket}/{object:.+}", peerAPI.PutObjectHandler).Methods(http.MethodPut)
	peerRouter.HandleFunc("/{bucket}/{object:.+}", peerAPI.GetObjectHandler).Methods(http.MethodGet)
	peer := setRequestLimitMiddleware(peerRouter)

	customer, err := encrypt.NewSSEC(bytes.Repeat([]byte{0x42}, 32))
	if err != nil {
		t.Fatal(err)
	}
	kmsEncryption, err := encrypt.NewSSEKMS("federation-test-key", map[string]string{"purpose": "copy-test"})
	if err != nil {
		t.Fatal(err)
	}
	kmsWithoutContext, err := encrypt.NewSSEKMS("federation-test-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name       string
		encryption encrypt.ServerSide
	}{
		{"plain", nil},
		{"SSE-C", customer},
		{"SSE-S3", encrypt.NewSSE()},
		{"SSE-KMS", kmsEncryption},
		{"SSE-KMS-no-context", kmsWithoutContext},
	} {
		for _, payload := range []string{"", strings.Repeat("federated-copy-payload", 4000)} {
			sizeName := "nonempty"
			if payload == "" {
				sizeName = "empty"
			}
			t.Run(instance+"/"+tc.name+"/"+sizeName, func(t *testing.T) {
				source, destination := tc.name+"-"+sizeName, tc.name+"-"+sizeName
				metadata := map[string]string{
					"X-Amz-Meta-Copy-Test":       "preserved",
					"content-type":               "text/plain",
					"X-Amz-Tagging":              "copy=test",
					"x-MiNiO-iNtErNaL-Copy-Test": "do-not-forward",
				}
				if _, err := obj.PutObject(t.Context(), bucket, source,
					mustGetPutObjReader(t, strings.NewReader(payload), int64(len(payload)), "", ""),
					ObjectOptions{UserDefined: metadata}); err != nil {
					t.Fatal(err)
				}
				var received atomic.Bool
				wantHeaders := http.Header{}
				if tc.encryption != nil {
					tc.encryption.Marshal(wantHeaders)
				}
				server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Method == http.MethodPut {
						received.Store(true)
						for key := range r.Header {
							if stringsHasPrefixFold(key, ReservedMetadataPrefix) {
								t.Errorf("federated PUT sent internal header %s", key)
							}
						}
						for key := range wantHeaders {
							if r.Header.Get(key) != wantHeaders.Get(key) {
								t.Errorf("remote PUT did not preserve encryption option %s", key)
							}
						}
						if r.ContentLength != int64(len(payload)) {
							t.Errorf("remote PUT length = %d, want plaintext length %d", r.ContentLength, len(payload))
						}
						data, err := io.ReadAll(r.Body)
						if err != nil {
							t.Errorf("reading remote PUT: %v", err)
						}
						if !bytes.Equal(data, []byte(payload)) {
							t.Errorf("remote PUT did not send plaintext")
						}
						r.Body = io.NopCloser(bytes.NewReader(data))
					}
					peer.ServeHTTP(w, r)
				}))
				defer server.Close()
				host, port, err := net.SplitHostPort(server.Listener.Addr().String())
				if err != nil {
					t.Fatal(err)
				}
				globalDNSConfig = federationCopyTestDNS{record: dns.SrvRecord{Host: host, Port: json.Number(port)}}
				core, err := minio.NewCore(server.Listener.Addr().String(), &minio.Options{
					Creds:  credentials.NewStaticV4(root.AccessKey, root.SecretKey, ""),
					Secure: true, Transport: server.Client().Transport, Region: "us-east-1",
				})
				if err != nil {
					t.Fatal(err)
				}
				getRemoteInstanceClient = func(*http.Request, string) (*minio.Core, error) { return core, nil }
				headers := http.Header{}
				if tc.encryption != nil {
					tc.encryption.Marshal(headers)
				}
				headers.Set("X-Amz-Copy-Source", "/"+bucket+"/"+source)
				signedHeaders := make(map[string]string)
				for key := range headers {
					signedHeaders[key] = headers.Get(key)
				}
				req, err := newTestSignedRequestV4(http.MethodPut, getPutObjectURL("", dstBucket, destination),
					0, nil, root.AccessKey, root.SecretKey, signedHeaders)
				if err != nil {
					t.Fatal(err)
				}
				req = mux.SetURLVars(req, map[string]string{"bucket": dstBucket, "object": destination})
				rec := httptest.NewRecorder()
				sourceAPI.CopyObjectHandler(rec, req)
				if !received.Load() || rec.Code != http.StatusOK {
					t.Fatalf("federated COPY reached peer=%v, HTTP %d: %s", received.Load(), rec.Code, rec.Body.String())
				}
				info, err := obj.GetObjectInfo(t.Context(), dstBucket, destination, ObjectOptions{})
				if err != nil {
					t.Fatal(err)
				}
				_, encrypted := crypto.IsEncrypted(info.UserDefined)
				if encrypted != (tc.encryption != nil) {
					t.Fatalf("destination encrypted=%v, want %v", encrypted, tc.encryption != nil)
				}
				value, _ := caseInsensitiveMap(info.UserDefined).Lookup("X-Amz-Meta-Copy-Test")
				if value != "preserved" || info.ContentType != "text/plain" || info.UserTags != "copy=test" {
					t.Errorf("ordinary metadata was not preserved: value=%q, content-type=%q, tags=%q", value, info.ContentType, info.UserTags)
				}
				getOpts := minio.GetObjectOptions{}
				if tc.name == "SSE-C" {
					getOpts.ServerSideEncryption = customer
				}
				got, err := core.Client.GetObject(t.Context(), dstBucket, destination, getOpts)
				if err != nil {
					t.Fatal(err)
				}
				defer got.Close()
				data, err := io.ReadAll(got)
				if err != nil || !bytes.Equal(data, []byte(payload)) {
					t.Fatalf("destination decrypted readback mismatch (read error: %v)", err)
				}
			})
		}
	}
}
