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

package handlers

import (
	"net/http"
	"strings"
	"testing"
)

// malformedTrustedHeaders are forwarding headers, as received from a trusted
// proxy, that cannot be parsed strictly. A client controls the left part of
// each and the proxy appended the real client 203.0.113.7.
var malformedTrustedHeaders = []struct {
	name   string
	header http.Header
}{
	{"escaped quote in appended element", http.Header{forwarded: {`for=", for=203.0.113.7;ext="a\"b"`}}},
	{"commas in appended element", http.Header{forwarded: {`for=", for=203.0.113.7;ext="a,a,a,a,a,a,a,a,a"`}}},
	{"long appended element", http.Header{forwarded: {`for=", for=203.0.113.7;ext="` + strings.Repeat("a", 600) + `"`}}},
	{"unterminated quote same line", http.Header{forwarded: {`for=", for=203.0.113.7`}}},
	{"unterminated quote own line", http.Header{forwarded: {`for="`, "for=203.0.113.7"}}},
	{"stray quote", http.Header{forwarded: {`for=203.0.113.7"`}}},
	{"missing value", http.Header{forwarded: {"for=, for=203.0.113.7"}}},
	{"pair without value", http.Header{forwarded: {"for, for=203.0.113.7"}}},
	{"text after value", http.Header{forwarded: {"for=1.1.1.1 x, for=203.0.113.7"}}},
	{"duplicate for", http.Header{forwarded: {"for=1.1.1.1;for=2.2.2.2, for=203.0.113.7"}}},
	{"duplicate proto", http.Header{forwarded: {"for=203.0.113.7;proto=http;proto=https"}}},
	{"host name node", http.Header{forwarded: {"for=client.example, for=203.0.113.7"}}},
	{"url encoded node", http.Header{forwarded: {"for=%31.1.1.1, for=203.0.113.7"}}},
	{"bad port", http.Header{forwarded: {`for="203.0.113.7:99999999"`}}},
	{"xff garbage", http.Header{xForwardedFor: {"garbage, 203.0.113.7"}}},
	{"xff quote", http.Header{xForwardedFor: {`"1.1.1.1, 203.0.113.7`}}},
	{"xff space inside entry", http.Header{xForwardedFor: {"1.1.1.1 2.2.2.2, 203.0.113.7"}}},
	{"xff url encoded", http.Header{xForwardedFor: {"%31.1.1.1, 203.0.113.7"}}},
	{"xff garbage line", http.Header{xForwardedFor: {"garbage", "203.0.113.7"}}},
	{"x-real-ip repeated", http.Header{xRealIP: {"1.1.1.1", "203.0.113.7"}}},
	{"x-real-ip list", http.Header{xRealIP: {"1.1.1.1, 203.0.113.7"}}},
	{"x-real-ip garbage", http.Header{xRealIP: {"garbage"}}},
}

// TestMalformedForwardingHeadersAreNotResolved checks that malformed
// forwarding headers from a trusted proxy never resolve to an address, in
// particular not to the proxy's own address, which could satisfy or evade
// aws:SourceIp conditions (issue #108 review).
func TestMalformedForwardingHeadersAreNotResolved(t *testing.T) {
	setTrustedProxiesForTest(t, "192.0.2.10")
	for _, tc := range malformedTrustedHeaders {
		req := &http.Request{RemoteAddr: "192.0.2.10:443", Header: tc.header}
		if got := GetSourceIPFromHeaders(req); got != "" {
			t.Errorf("%s: GetSourceIPFromHeaders = %q, want no address", tc.name, got)
		}
	}
}

// TestCheckForwardingHeaders checks which headers from a trusted proxy are
// rejected, and that nothing is rejected when the peer is not trusted or no
// proxy is configured.
func TestCheckForwardingHeaders(t *testing.T) {
	pairs := func(n int) string {
		var b strings.Builder
		b.WriteString("for=203.0.113.7")
		for i := 1; i < n; i++ {
			b.WriteString(";p")
			b.WriteString(strings.Repeat("x", i))
			b.WriteString("=1")
		}
		return b.String()
	}
	valid := []struct {
		name   string
		header http.Header
		want   string
	}{
		{"xff", http.Header{xForwardedFor: {"198.51.100.1, 203.0.113.7"}}, "203.0.113.7"},
		{"xff empty elements", http.Header{xForwardedFor: {", 203.0.113.7,"}}, "192.0.2.10"},
		{"xff leading empty element", http.Header{xForwardedFor: {", 203.0.113.7"}}, "203.0.113.7"},
		{"xff unknown", http.Header{xForwardedFor: {"unknown, 203.0.113.7"}}, "203.0.113.7"},
		{"xff ipv6 port", http.Header{xForwardedFor: {"[2001:db8::7]:443"}}, "2001:db8::7"},
		{"x-real-ip", http.Header{xRealIP: {" 203.0.113.7 "}}, "203.0.113.7"},
		{"forwarded", http.Header{forwarded: {"for=203.0.113.7"}}, "203.0.113.7"},
		{"forwarded leading empty element", http.Header{forwarded: {", for=203.0.113.7"}}, "203.0.113.7"},
		{"forwarded empty pairs", http.Header{forwarded: {"for=203.0.113.7;;proto=https;"}}, "203.0.113.7"},
		{"forwarded escaped quote", http.Header{forwarded: {`for=203.0.113.7;ext="a\"b\\c"`}}, "203.0.113.7"},
		{"forwarded obs-text in quotes", http.Header{forwarded: {"for=203.0.113.7;ext=\"\xe2\x82\xac\""}}, "203.0.113.7"},
		{"forwarded tab in quotes", http.Header{forwarded: {"for=203.0.113.7;ext=\"a\tb\""}}, "203.0.113.7"},
		{"forwarded quoted ipv6", http.Header{forwarded: {`for="[2001:db8::7]"`}}, "2001:db8::7"},
		{"forwarded unquoted ipv6", http.Header{forwarded: {`for=2001:db8::7`}}, "2001:db8::7"},
		{"forwarded obfuscated port", http.Header{forwarded: {`for="203.0.113.7:_p1"`}}, "203.0.113.7"},
		{"forwarded obfuscated ipv6 port", http.Header{forwarded: {`for="[2001:db8::7]:_p1"`}}, "2001:db8::7"},
		{"forwarded unknown", http.Header{forwarded: {"for=unknown"}}, "192.0.2.10"},
		{"forwarded unknown port", http.Header{forwarded: {`for="unknown:80"`}}, "192.0.2.10"},
		{"forwarded obfuscated", http.Header{forwarded: {"for=_hidden.1-x"}}, "192.0.2.10"},
		{"forwarded no for", http.Header{forwarded: {"by=192.0.2.10;proto=https"}}, "192.0.2.10"},
		{"forwarded max pairs", http.Header{forwarded: {pairs(maxForwardedPairs)}}, "203.0.113.7"},
		{"lower precedence header ignored", http.Header{xForwardedFor: {"203.0.113.7"}, forwarded: {`for="`}, xRealIP: {"x", "y"}}, "203.0.113.7"},
	}
	invalid := append([]struct {
		name   string
		header http.Header
	}{
		{"forwarded too many pairs", http.Header{forwarded: {pairs(maxForwardedPairs + 1)}}},
		{"forwarded control char in quotes", http.Header{forwarded: {"for=203.0.113.7;ext=\"a\x01b\""}}},
		{"forwarded escaped control char", http.Header{forwarded: {"for=203.0.113.7;ext=\"a\\\x01\""}}},
		{"forwarded trailing backslash", http.Header{forwarded: {`for=203.0.113.7;ext="a\"`}}},
		{"forwarded quote inside token", http.Header{forwarded: {`for=203.0.113.7;ext=a"b"`}}},
		{"forwarded space before equals", http.Header{forwarded: {"for =203.0.113.7"}}},
		{"forwarded empty key", http.Header{forwarded: {"=203.0.113.7"}}},
		{"forwarded bad obfuscated", http.Header{forwarded: {"for=_"}}},
		{"forwarded ipv6 bracket in v4", http.Header{forwarded: {`for="[203.0.113.7]"`}}},
		{"forwarded unclosed bracket", http.Header{forwarded: {`for="[2001:db8::7"`}}},
		{"forwarded bad port", http.Header{forwarded: {`for="203.0.113.7:"`}}},
		{"forwarded duplicate key case", http.Header{forwarded: {"for=203.0.113.7;Proto=http;PROTO=https"}}},
		{"xff disabled falls to invalid x-real-ip", http.Header{xRealIP: {"bad"}}},
	}, malformedTrustedHeaders...)

	setTrustedProxiesForTest(t, "192.0.2.10")
	for _, tc := range valid {
		req := &http.Request{RemoteAddr: "192.0.2.10:443", Header: tc.header}
		if err := CheckForwardingHeaders(req); err != nil {
			t.Errorf("%s %q: unexpected rejection: %v", tc.name, tc.header, err)
		}
		if got := GetSourceIPRaw(req); got != tc.want {
			t.Errorf("%s %q: source = %q, want %q", tc.name, tc.header, got, tc.want)
		}
	}
	for _, tc := range invalid {
		req := &http.Request{RemoteAddr: "192.0.2.10:443", Header: tc.header}
		if err := CheckForwardingHeaders(req); err == nil {
			t.Errorf("%s %q: accepted, source %q; want rejection", tc.name, tc.header, GetSourceIPRaw(req))
		}
		// The same headers from a peer that is not trusted are ignored.
		req.RemoteAddr = "198.51.100.9:443"
		if err := CheckForwardingHeaders(req); err != nil {
			t.Errorf("%s: rejected from an untrusted peer: %v", tc.name, err)
		}
		if got := GetSourceIPRaw(req); got != "198.51.100.9" {
			t.Errorf("%s: untrusted peer source = %q", tc.name, got)
		}
	}

	// With no trusted proxy nothing is parsed or rejected.
	SetTrustedProxies(nil)
	for _, tc := range invalid {
		req := &http.Request{RemoteAddr: "192.0.2.10:443", Header: tc.header}
		if err := CheckForwardingHeaders(req); err != nil {
			t.Errorf("%s: rejected without trusted proxies: %v", tc.name, err)
		}
		if got := GetSourceIPRaw(req); got != "192.0.2.10" {
			t.Errorf("%s: source without trusted proxies = %q", tc.name, got)
		}
	}
}

// TestCheckForwardingHeadersXFFDisabled checks that with
// _MINIO_API_XFF_HEADER=off X-Forwarded-For is neither used nor validated.
func TestCheckForwardingHeadersXFFDisabled(t *testing.T) {
	setTrustedProxiesForTest(t, "192.0.2.10")
	enableXFFHeader = false
	defer func() { enableXFFHeader = true }()
	req := &http.Request{RemoteAddr: "192.0.2.10:443", Header: http.Header{
		xForwardedFor: {"garbage"},
		forwarded:     {"for=203.0.113.7"},
	}}
	if err := CheckForwardingHeaders(req); err != nil {
		t.Fatalf("unexpected rejection: %v", err)
	}
	if got := GetSourceIPRaw(req); got != "203.0.113.7" {
		t.Fatalf("source = %q, want 203.0.113.7", got)
	}
	req.Header.Set(forwarded, `for="`)
	if CheckForwardingHeaders(req) == nil {
		t.Fatal("malformed Forwarded accepted with X-Forwarded-For disabled")
	}
}
