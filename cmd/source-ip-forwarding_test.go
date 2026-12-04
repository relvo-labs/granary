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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config/api"
	"github.com/relvo-labs/granary/internal/config/identity/ldap"
	"github.com/relvo-labs/granary/internal/handlers"
)

// sourceIPTestPolicy allows anonymous reads only from 10.1.0.0/16.
const sourceIPTestPolicy = `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": ["*"]},
    "Action": ["s3:GetObject"],
    "Resource": ["arn:aws:s3:::sourceip-bucket/*"],
    "Condition": {"IpAddress": {"aws:SourceIp": "10.1.0.0/16"}}
  }]
}`

// forgedSourceIPHeaders are the forwarding headers a client can send to claim
// an address inside 10.1.0.0/16 (CVE-2026-55820, issue #108).
var forgedSourceIPHeaders = []struct {
	name   string
	header http.Header
}{
	{"X-Forwarded-For", http.Header{"X-Forwarded-For": {"10.1.2.3"}}},
	{"X-Forwarded-For list", http.Header{"X-Forwarded-For": {"10.1.2.3, 10.1.4.5"}}},
	{"X-Forwarded-For repeated", http.Header{"X-Forwarded-For": {"10.1.2.3", "10.1.4.5"}}},
	{"X-Real-IP", http.Header{"X-Real-Ip": {"10.1.2.3"}}},
	{"Forwarded", http.Header{"Forwarded": {"for=10.1.2.3"}}},
	{"Forwarded upper case", http.Header{"Forwarded": {"FOR=10.1.2.3;proto=https"}}},
}

func sourceIPTestRequest(remoteAddr string, h http.Header) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/sourceip-bucket/object", nil)
	r.RemoteAddr = remoteAddr
	for k, vs := range h {
		for _, v := range vs {
			// Add canonicalizes the key like the HTTP server does.
			r.Header.Add(strings.ToLower(k), v)
		}
	}
	return r
}

func sourceIPPolicyAllows(t *testing.T, r *http.Request) bool {
	t.Helper()
	p, err := policy.ParseBucketPolicyConfig(strings.NewReader(sourceIPTestPolicy), "sourceip-bucket")
	if err != nil {
		t.Fatal(err)
	}
	return p.IsAllowed(policy.BucketPolicyArgs{
		Action:          policy.GetObjectAction,
		BucketName:      "sourceip-bucket",
		ObjectName:      "object",
		ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
	})
}

// TestSourceIPConditionIgnoresForgedHeaders checks that an anonymous
// aws:SourceIp allow condition is evaluated against the TCP peer when no
// trusted proxy is configured.
func TestSourceIPConditionIgnoresForgedHeaders(t *testing.T) {
	const outside = "203.0.113.7:51234"
	for _, tc := range forgedSourceIPHeaders {
		r := sourceIPTestRequest(outside, tc.header)
		if got := getConditionValues(r, "", auth.AnonymousCredentials)["SourceIp"]; len(got) != 1 || got[0] != "203.0.113.7" {
			t.Errorf("%s: SourceIp condition value = %q, want [203.0.113.7]", tc.name, got)
		}
		if sourceIPPolicyAllows(t, r) {
			t.Errorf("%s: forged header satisfied the aws:SourceIp condition", tc.name)
		}
	}

	// A request that really comes from inside the range is still allowed.
	if !sourceIPPolicyAllows(t, sourceIPTestRequest("10.1.9.9:40000", nil)) {
		t.Error("request from 10.1.9.9 was not allowed by the aws:SourceIp condition")
	}
}

// TestLDAPLoginIPLimiterIgnoresForgedHeaders checks that the per-IP LDAP
// failed-login limit (issue #93) cannot be avoided by rotating forged
// forwarding headers. The key is computed exactly as in
// AssumeRoleWithLDAPIdentity: handlers.GetSourceIPRaw(r).
func TestLDAPLoginIPLimiterIgnoresForgedHeaders(t *testing.T) {
	const ipLimit = 3
	limiter := ldap.NewLoginFailureLimiter(ldap.LoginLimitConfig{UserLimit: 1000, IPLimit: ipLimit, Window: time.Hour})

	headerFor := []func(i int) http.Header{
		func(i int) http.Header { return http.Header{"X-Forwarded-For": {fmt.Sprintf("10.9.0.%d", i)}} },
		func(i int) http.Header { return http.Header{"X-Real-Ip": {fmt.Sprintf("10.9.1.%d", i)}} },
		func(i int) http.Header { return http.Header{"Forwarded": {fmt.Sprintf("for=10.9.2.%d", i)}} },
	}
	throttled := false
	for i := range 10 {
		r := sourceIPTestRequest("203.0.113.7:51234", headerFor[i%len(headerFor)](i))
		sourceIP := handlers.GetSourceIPRaw(r)
		if sourceIP != "203.0.113.7" {
			t.Errorf("attempt %d: limiter key = %q, want 203.0.113.7", i, sourceIP)
		}
		attempt, ok := limiter.Reserve(fmt.Sprintf("user%d", i), sourceIP)
		if !ok {
			if i < ipLimit {
				t.Fatalf("attempt %d throttled before the per-IP limit", i)
			}
			throttled = true
			break
		}
		attempt.Finish(true)
	}
	if !throttled {
		t.Fatal("rotating forged forwarding headers avoided the per-IP LDAP login limit")
	}
}

// applyTrustedProxiesForTest applies an api configuration the way a config
// load or hot reload does (apiConfig.init) and restores no trust afterwards.
func applyTrustedProxiesForTest(t *testing.T, s string) {
	t.Helper()
	kvs := api.DefaultKVS.Clone()
	kvs.Set("trusted_upstream_proxies", s)
	t.Setenv(api.EnvAPITrustedUpstreamProxies, "")
	cfg, err := api.LookupConfig(kvs)
	if err != nil {
		t.Fatal(err)
	}
	var c apiConfig
	c.init(cfg, []int{4}, false)
	t.Cleanup(func() { handlers.SetTrustedProxies(nil) })
}

// TestSourceIPConditionTrustedProxy checks aws:SourceIp evaluation behind a
// configured trusted proxy.
func TestSourceIPConditionTrustedProxy(t *testing.T) {
	applyTrustedProxiesForTest(t, "192.0.2.0/24")
	cases := []struct {
		name       string
		remoteAddr string
		header     http.Header
		wantIP     string
		allowed    bool
	}{
		{"client inside range via proxy", "192.0.2.10:443", http.Header{"X-Forwarded-For": {"10.1.2.3"}}, "10.1.2.3", true},
		{"forged entry left of real client", "192.0.2.10:443", http.Header{"X-Forwarded-For": {"10.1.2.3, 203.0.113.7"}}, "203.0.113.7", false},
		{"forged repeated header", "192.0.2.10:443", http.Header{"X-Forwarded-For": {"10.1.2.3", "203.0.113.7"}}, "203.0.113.7", false},
		{"x-real-ip from proxy", "192.0.2.10:443", http.Header{"X-Real-Ip": {"10.1.2.3"}}, "10.1.2.3", true},
		{"forwarded from proxy", "192.0.2.10:443", http.Header{"Forwarded": {"for=10.1.2.3;proto=https"}}, "10.1.2.3", true},
		{"forwarded forged element", "192.0.2.10:443", http.Header{"Forwarded": {"for=10.1.2.3, for=203.0.113.7"}}, "203.0.113.7", false},
		{"invalid value from proxy", "192.0.2.10:443", http.Header{"X-Forwarded-For": {"10.1.2.3, bogus"}}, "192.0.2.10", false},
		{"untrusted peer", "203.0.113.7:443", http.Header{"X-Forwarded-For": {"10.1.2.3"}}, "203.0.113.7", false},
	}
	for _, tc := range cases {
		r := sourceIPTestRequest(tc.remoteAddr, tc.header)
		if got := getConditionValues(r, "", auth.AnonymousCredentials)["SourceIp"]; len(got) != 1 || got[0] != tc.wantIP {
			t.Errorf("%s: SourceIp = %q, want [%s]", tc.name, got, tc.wantIP)
		}
		if got := sourceIPPolicyAllows(t, r); got != tc.allowed {
			t.Errorf("%s: allowed = %v, want %v", tc.name, got, tc.allowed)
		}
	}

	// Reloading with an empty value trusts no proxy again.
	applyTrustedProxiesForTest(t, "")
	r := sourceIPTestRequest("192.0.2.10:443", http.Header{"X-Forwarded-For": {"10.1.2.3"}})
	if got := handlers.GetSourceIPRaw(r); got != "192.0.2.10" {
		t.Errorf("after reload without trusted proxies: source = %q, want 192.0.2.10", got)
	}
}

// TestLDAPLoginIPLimiterTrustedProxy checks that behind a trusted proxy the
// per-IP limit applies to the client address the proxy reports, and that
// rotating forged entries to the left of it does not avoid the limit.
func TestLDAPLoginIPLimiterTrustedProxy(t *testing.T) {
	applyTrustedProxiesForTest(t, "192.0.2.10")
	const ipLimit = 3
	limiter := ldap.NewLoginFailureLimiter(ldap.LoginLimitConfig{UserLimit: 1000, IPLimit: ipLimit, Window: time.Hour})
	throttled := false
	for i := range 10 {
		r := sourceIPTestRequest("192.0.2.10:443", http.Header{"X-Forwarded-For": {fmt.Sprintf("10.9.0.%d, 203.0.113.7", i)}})
		sourceIP := handlers.GetSourceIPRaw(r)
		if sourceIP != "203.0.113.7" {
			t.Errorf("attempt %d: limiter key = %q, want 203.0.113.7", i, sourceIP)
		}
		attempt, ok := limiter.Reserve(fmt.Sprintf("user%d", i), sourceIP)
		if !ok {
			if i < ipLimit {
				t.Fatalf("attempt %d throttled before the per-IP limit", i)
			}
			throttled = true
			break
		}
		attempt.Finish(true)
	}
	if !throttled {
		t.Fatal("rotating forged X-Forwarded-For entries avoided the per-IP LDAP login limit")
	}

	// Another client behind the same proxy is counted separately.
	r := sourceIPTestRequest("192.0.2.10:443", http.Header{"X-Forwarded-For": {"203.0.113.8"}})
	attempt, ok := limiter.Reserve("other", handlers.GetSourceIPRaw(r))
	if !ok {
		t.Fatal("a different client behind the trusted proxy was throttled")
	}
	attempt.Abort()
}

// sourceIPDenyTestPolicy allows anonymous reads except from 203.0.113.0/24.
const sourceIPDenyTestPolicy = `{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": {"AWS": ["*"]},
    "Action": ["s3:GetObject"],
    "Resource": ["arn:aws:s3:::sourceip-bucket/*"]
  }, {
    "Effect": "Deny",
    "Principal": {"AWS": ["*"]},
    "Action": ["s3:GetObject"],
    "Resource": ["arn:aws:s3:::sourceip-bucket/*"],
    "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}
  }]
}`

// TestSourceIPDenyPolicyMalformedClientPrefix checks that a client behind a
// trusted proxy cannot escape an aws:SourceIp Deny by sending a malformed
// forwarding header that the proxy then appends the real client to.
func TestSourceIPDenyPolicyMalformedClientPrefix(t *testing.T) {
	applyTrustedProxiesForTest(t, "192.0.2.10")
	p, err := policy.ParseBucketPolicyConfig(strings.NewReader(sourceIPDenyTestPolicy), "sourceip-bucket")
	if err != nil {
		t.Fatal(err)
	}
	allowed := func(r *http.Request) bool {
		return p.IsAllowed(policy.BucketPolicyArgs{
			Action:          policy.GetObjectAction,
			BucketName:      "sourceip-bucket",
			ObjectName:      "object",
			ConditionValues: getConditionValues(r, "", auth.AnonymousCredentials),
		})
	}

	cases := []struct {
		name   string
		header http.Header
	}{
		{"forwarded unterminated quote, appended line", http.Header{"Forwarded": {`for="`, "for=203.0.113.7"}}},
		{"forwarded unterminated quote, same line", http.Header{"Forwarded": {`for=", for=203.0.113.7`}}},
		{"forwarded quoted ipv4 appended", http.Header{"Forwarded": {`for="x, for="203.0.113.7:4711"`}}},
		{"forwarded escaped quote", http.Header{"Forwarded": {`for="\", for=203.0.113.7`}}},
		{"forwarded duplicate for prefix", http.Header{"Forwarded": {"for=1.1.1.1;for=2.2.2.2, for=203.0.113.7"}}},
		{"xff quote prefix", http.Header{"X-Forwarded-For": {`"1.1.1.1, 203.0.113.7`}}},
		{"xff garbage line", http.Header{"X-Forwarded-For": {"garbage", "203.0.113.7"}}},
	}
	// Malformed headers from the trusted proxy are rejected before any
	// policy is evaluated (setForwardingHeadersValidityMiddleware; the HTTP
	// status is checked in TestForwardingHeadersEndToEnd).
	for _, tc := range cases {
		r := sourceIPTestRequest("192.0.2.10:443", tc.header)
		if err := handlers.CheckForwardingHeaders(r); err == nil {
			t.Errorf("%s: accepted with source %q, want rejection", tc.name, handlers.GetSourceIPRaw(r))
		}
	}

	// Well-formed headers carrying the denied client are denied.
	wellFormed := []http.Header{
		{"Forwarded": {"for=198.51.100.1", "for=203.0.113.7"}},
		{"Forwarded": {`for=198.51.100.1;ext="a\", b", for="203.0.113.7:4711"`}},
		{"Forwarded": {`for=203.0.113.7;ext="` + strings.Repeat("a,", 600) + `"`}},
		{"X-Forwarded-For": {"198.51.100.1", "203.0.113.7"}},
		{"X-Real-Ip": {"203.0.113.7"}},
	}
	for _, h := range wellFormed {
		r := sourceIPTestRequest("192.0.2.10:443", h)
		if err := handlers.CheckForwardingHeaders(r); err != nil {
			t.Errorf("%q: unexpected rejection: %v", h, err)
		}
		if got := handlers.GetSourceIPRaw(r); got != "203.0.113.7" {
			t.Errorf("%q: source = %q, want 203.0.113.7", h, got)
		}
		if allowed(r) {
			t.Errorf("%q: request from 203.0.113.7 escaped the aws:SourceIp Deny", h)
		}
	}

	// Positive control: another client behind the proxy is allowed.
	if !allowed(sourceIPTestRequest("192.0.2.10:443", http.Header{"Forwarded": {"for=198.51.100.1"}})) {
		t.Error("request from 198.51.100.1 was denied")
	}
}
