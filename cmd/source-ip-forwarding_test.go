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
