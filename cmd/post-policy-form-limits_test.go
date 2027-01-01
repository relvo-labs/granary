// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
)

type postFormCountingReader struct {
	io.ReadCloser
	n int64
}

func (r *postFormCountingReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	r.n += int64(n)
	return n, err
}

func TestPostPolicyFormResourceLimits(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		// Measure only handler work: payload construction is outside the sample.
		// A small local fixture is enough to distinguish per-entry allocation
		// before authentication from bounded retention of the encoded bytes.
		for _, signature := range []string{"unsigned", "v2"} {
			t.Run(instance+"/"+signature+"/fanout-allocation", func(t *testing.T) {
				invalid := cred
				invalid.SecretKey += "incorrect"
				measure := func(count int) float64 {
					req := fanOutAuthRequest(t, bucket, "allocation", signature, invalid, []fanOutAuthField{{"X-MiNiO-FaNoUt-LiSt", strings.Repeat("{}", count)}})
					body, err := io.ReadAll(req.Body)
					if err != nil {
						t.Fatal(err)
					}
					return testing.AllocsPerRun(3, func() {
						r := req.Clone(t.Context())
						r.Body = io.NopCloser(strings.NewReader(string(body)))
						rec := httptest.NewRecorder()
						router.ServeHTTP(rec, r)
						if rec.Code < 400 || rec.Code >= 500 {
							t.Fatalf("invalid signature accepted: HTTP %d", rec.Code)
						}
					})
				}
				small, large := measure(16), measure(2048)
				t.Logf("handler allocations: 16 entries=%.0f, 2048 entries=%.0f", small, large)
				if large-small > 128 {
					t.Errorf("fan-out entries allocated before signature validation: delta %.0f", large-small)
				}
			})

			for _, repeated := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/%s/aggregate/repeated=%t", instance, signature, repeated), func(t *testing.T) {
					fields := make([]fanOutAuthField, 24)
					for i := range fields {
						name := fmt.Sprintf("x-ignore-field-%d", i)
						if repeated {
							name = "X-IgNoRe-Repeated"
						}
						fields[i] = fanOutAuthField{name, strings.Repeat("x", 1<<20)}
					}
					invalid := cred
					invalid.SecretKey += "incorrect"
					for _, count := range []int{19, 24} {
						req := fanOutAuthRequest(t, bucket, "aggregate", signature, invalid, fields[:count])
						counter := &postFormCountingReader{ReadCloser: req.Body}
						req.Body = counter
						rec := httptest.NewRecorder()
						var before, after runtime.MemStats
						runtime.ReadMemStats(&before)
						router.ServeHTTP(rec, req)
						runtime.ReadMemStats(&after)
						t.Logf("%d fields: bytes read=%d, allocated=%d", count, counter.n, after.TotalAlloc-before.TotalAlloc)
						var response APIErrorResponse
						if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
							t.Fatal(err)
						}
						if count == 24 {
							if response.Code != "MalformedPOSTRequest" || counter.n > 21<<20 {
								t.Errorf("aggregate budget not enforced before authentication: HTTP %d / %s, read=%d", rec.Code, response.Code, counter.n)
							}
						} else if signature == "v2" && response.Code != "SignatureDoesNotMatch" {
							t.Errorf("under-budget form did not reach signature check: %s", response.Code)
						}
					}
				})
			}
		}
	}})
}

func TestPostPolicyFanOutFormLimits(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		large := strings.Repeat(" ", 11<<20)
		for _, tc := range []struct {
			name   string
			fields []fanOutAuthField
		}{
			{"entry-count", []fanOutAuthField{{"x-minio-fanout-list", strings.Repeat("{}", 1001)}}},
			{"entry-count-across-fields", []fanOutAuthField{{"x-minio-fanout-list", strings.Repeat("{}", 500)}, {"X-MiNiO-FaNoUt-LiSt", strings.Repeat("{}", 501)}}},
			{"bytes", []fanOutAuthField{{"x-minio-fanout-list", large + large}}},
			{"bytes-across-fields", []fanOutAuthField{{"x-minio-fanout-list", large}, {"X-MiNiO-FaNoUt-LiSt", large}}},
			{"shared-budget", []fanOutAuthField{{"x-minio-fanout-list", strings.Repeat(" ", 19<<20)}, {"x-ignore-large", strings.Repeat("x", 1<<20)}}},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				if tc.name == "entry-count-across-fields" {
					// Only the old behavior accepts a repeated list.
					t.Setenv("MINIO_API_POST_FANOUT_WITHOUT_POLICY", "on")
				}
				req := fanOutAuthRequest(t, bucket, "limit", "v4", cred, tc.fields)
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				var response APIErrorResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				if rec.Code != http.StatusBadRequest || response.Code != "MalformedPOSTRequest" {
					t.Errorf("HTTP %d / %s, want 400 / MalformedPOSTRequest", rec.Code, response.Code)
				}
			})
		}
		// Invalid JSON must not be decoded before a bad signature is rejected.
		invalid := cred
		invalid.SecretKey += "incorrect"
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, fanOutAuthRequest(t, bucket, "limit", "v4", invalid, []fanOutAuthField{{"x-minio-fanout-list", "invalid-json"}}))
		var response APIErrorResponse
		if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != "SignatureDoesNotMatch" {
			t.Errorf("fan-out decoded before authentication: HTTP %d / %s", rec.Code, response.Code)
		}
	}})
}
