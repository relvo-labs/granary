// Copyright (c) 2015-2026 MinIO, Inc.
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
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/handlers"
)

// TestForwardingHeadersEndToEnd sends anonymous requests through the full
// server handler chain to a bucket whose policy allows reads except from
// 203.0.113.0/24, with the test client's address (127.0.0.1) configured as
// a trusted proxy. Forwarding headers that cannot be parsed strictly must
// reject the request: falling back to any other address (such as the
// proxy's) would let a client behind the proxy escape the Deny
// (CVE-2026-55820, issue #108 review rounds 1 and 2).
func TestForwardingHeadersEndToEnd(t *testing.T) {
	ts := StartTestServer(t, "ErasureSD")
	defer ts.Stop()
	client := ts.Server.Client()

	bucket := getRandomBucketName()
	do := func(req *http.Request, err error) *http.Response {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	if resp := do(newTestSignedRequestV4(http.MethodPut, getMakeBucketURL(ts.Server.URL, bucket), 0, nil, ts.AccessKey, ts.SecretKey, nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("make bucket: %s", resp.Status)
	}
	data := []byte("hello")
	if resp := do(newTestSignedRequestV4(http.MethodPut, getPutObjectURL(ts.Server.URL, bucket, "object"), int64(len(data)), bytes.NewReader(data), ts.AccessKey, ts.SecretKey, nil)); resp.StatusCode != http.StatusOK {
		t.Fatalf("put object: %s", resp.Status)
	}
	policyJSON := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[`+
		`{"Effect":"Allow","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%[1]s/*"]},`+
		`{"Effect":"Deny","Principal":{"AWS":["*"]},"Action":["s3:GetObject"],"Resource":["arn:aws:s3:::%[1]s/*"],`+
		`"Condition":{"IpAddress":{"aws:SourceIp":"203.0.113.0/24"}}}]}`, bucket)
	if resp := do(newTestSignedRequestV4(http.MethodPut, getPutPolicyURL(ts.Server.URL, bucket), int64(len(policyJSON)), strings.NewReader(policyJSON), ts.AccessKey, ts.SecretKey, nil)); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("put policy: %s", resp.Status)
	}

	anonGet := func(h http.Header) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodGet, getGetObjectURL(ts.Server.URL, bucket, "object"), nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, vs := range h {
			for _, v := range vs {
				req.Header.Add(k, v)
			}
		}
		return do(req, nil).StatusCode
	}

	long := strings.Repeat("a", 600)
	cases := []struct {
		name   string
		header http.Header
		want   int // with 127.0.0.1 trusted
	}{
		// Well-formed headers keep working.
		{"no headers", http.Header{}, http.StatusOK},
		{"forwarded denied client", http.Header{"Forwarded": {"for=203.0.113.7"}}, http.StatusForbidden},
		{"forwarded allowed client", http.Header{"Forwarded": {"for=198.51.100.1"}}, http.StatusOK},
		{"forwarded escaped quote in valid element", http.Header{"Forwarded": {`for=203.0.113.7;ext="a\"b"`}}, http.StatusForbidden},
		{"forwarded long valid element", http.Header{"Forwarded": {`for=203.0.113.7;ext="` + long + `"`}}, http.StatusForbidden},
		{"forwarded many commas in quotes", http.Header{"Forwarded": {`for=203.0.113.7;ext="a,a,a,a,a,a,a,a,a"`}}, http.StatusForbidden},
		{"forwarded ipv6 port", http.Header{"Forwarded": {`for="[2001:db8::7]:443"`}}, http.StatusOK},
		{"forwarded multi line", http.Header{"Forwarded": {"for=198.51.100.1", "for=203.0.113.7"}}, http.StatusForbidden},
		{"forwarded unknown", http.Header{"Forwarded": {"for=unknown"}}, http.StatusOK},
		{"xff denied client", http.Header{"X-Forwarded-For": {"198.51.100.1, 203.0.113.7"}}, http.StatusForbidden},
		{"x-real-ip denied client", http.Header{"X-Real-Ip": {"203.0.113.7"}}, http.StatusForbidden},

		// Malformed headers from the trusted proxy are rejected.
		{"review r2: escaped quote after client prefix", http.Header{"Forwarded": {`for=", for=203.0.113.7;ext="a\"b"`}}, http.StatusBadRequest},
		{"review r2: commas exhaust recovery", http.Header{"Forwarded": {`for=", for=203.0.113.7;ext="a,a,a,a,a,a,a,a,a"`}}, http.StatusBadRequest},
		{"review r2: long element exhausts recovery", http.Header{"Forwarded": {`for=", for=203.0.113.7;ext="` + long + `"`}}, http.StatusBadRequest},
		{"review r1: unterminated quote prefix", http.Header{"Forwarded": {`for=", for=203.0.113.7`}}, http.StatusBadRequest},
		{"review r1: unterminated quote line", http.Header{"Forwarded": {`for="`, "for=203.0.113.7"}}, http.StatusBadRequest},
		{"forwarded host name", http.Header{"Forwarded": {"for=client.example, for=203.0.113.7"}}, http.StatusBadRequest},
		{"xff garbage", http.Header{"X-Forwarded-For": {"garbage, 203.0.113.7"}}, http.StatusBadRequest},
		{"xff quote", http.Header{"X-Forwarded-For": {`"1.1.1.1, 203.0.113.7`}}, http.StatusBadRequest},
		{"x-real-ip repeated", http.Header{"X-Real-Ip": {"198.51.100.1", "203.0.113.7"}}, http.StatusBadRequest},
		{"x-real-ip garbage", http.Header{"X-Real-Ip": {"garbage"}}, http.StatusBadRequest},
	}

	// Without a trusted proxy the headers are never parsed: no request is
	// rejected and the source is the TCP peer (127.0.0.1, not denied).
	handlers.SetTrustedProxies(nil)
	for _, tc := range cases {
		if got := anonGet(tc.header); got != http.StatusOK {
			t.Errorf("no trusted proxy, %s: status %d, want %d", tc.name, got, http.StatusOK)
		}
	}

	trusted, err := handlers.ParseTrustedProxies("127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	handlers.SetTrustedProxies(trusted)
	defer handlers.SetTrustedProxies(nil)
	for _, tc := range cases {
		if got := anonGet(tc.header); got != tc.want {
			t.Errorf("trusted proxy, %s: status %d, want %d", tc.name, got, tc.want)
		}
	}
}
