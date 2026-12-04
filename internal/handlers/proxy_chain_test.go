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
	"time"
)

// TestForwardingChainClientPrefixCannotHideAppendedHop checks that content
// a client puts in a forwarding header can never change the result to
// anything but the client the trusted proxy appended (192.0.2.10 reports
// 203.0.113.7): the request is either rejected as malformed or resolves to
// that client, never to the proxy or a client-chosen address (review of #108,
// rounds 1 and 2).
func TestForwardingChainClientPrefixCannotHideAppendedHop(t *testing.T) {
	setTrustedProxiesForTest(t, "192.0.2.10")
	const proxy = "192.0.2.10:443"
	const client = "203.0.113.7"

	check := func(name string, h http.Header, want string, mustReject bool) {
		t.Helper()
		req := &http.Request{RemoteAddr: proxy, Header: h}
		err := CheckForwardingHeaders(req)
		if err != nil {
			if got := GetSourceIPFromHeaders(req); got != "" {
				t.Errorf("%s %q: rejected but GetSourceIPFromHeaders = %q", name, h, got)
			}
			return
		}
		if mustReject {
			t.Errorf("%s %q: accepted, want rejection", name, h)
		}
		if got := GetSourceIPRaw(req); got != want {
			t.Errorf("%s %q: source = %q, want %q or rejection", name, h, got, want)
		}
	}

	// Client-controlled prefixes, followed by the element the proxy appends
	// either as a new header line or on the same line after ", ".
	forwardedPrefixes := []struct {
		prefix  string
		invalid bool
	}{
		{`for="`, true},
		{`for="1.1.1.1`, true},
		{`for="1.1.1.1, for=10.9.9.9`, true},
		{`for="\`, true},
		{`for="a\"`, true},
		{`for=1.1.1.1;x="`, true},
		{`"`, true},
		{`for=1.1.1.1;ext="a,b`, true},
		{`for=1.1.1.1;for=2.2.2.2`, true},
		{`garbage`, true},
		{`for=client.example`, true},
		{`for=1.1.1.1 x`, true},
		{strings.Repeat(`,"`, 1000), true},
		{`for=_hidden`, false},
		{`for=unknown`, false},
		{`for=1.1.1.1 ;; ,`, false},
		{`for=1.1.1.1;ext="a\", for=6.6.6.6"`, false},
	}
	appended := []string{
		"for=" + client,
		`for="` + client + `:4711"`,
		"for=" + client + ";proto=https;by=192.0.2.10",
		`for=` + client + `;host="a,b.example"`,
		`for=` + client + `;ext="a\"b"`,
		`for=` + client + `;ext="a,a,a,a,a,a,a,a,a,a,a,a"`,
		`for=` + client + `;ext="` + strings.Repeat("a", 2000) + `"`,
	}
	for _, p := range forwardedPrefixes {
		for _, elem := range appended {
			check("Forwarded same line", http.Header{forwarded: {p.prefix + ", " + elem}}, client, p.invalid)
			check("Forwarded new line", http.Header{forwarded: {p.prefix, elem}}, client, p.invalid)
		}
	}
	for _, elem := range appended {
		check("Forwarded appended alone", http.Header{forwarded: {elem}}, client, false)
	}

	// IPv6 client appended by the proxy.
	check("Forwarded ipv6", http.Header{forwarded: {`for=1.1.1.1, for="[2001:db8::7]:443"`}}, "2001:db8::7", false)
	check("Forwarded ipv6 bad prefix", http.Header{forwarded: {`for="x, for="[2001:db8::7]:443"`}}, "2001:db8::7", true)

	// X-Forwarded-For has no quoting; the same must hold for it.
	xffPrefixes := []struct {
		prefix  string
		invalid bool
	}{
		{`"`, true},
		{`1.1.1.1"`, true},
		{`"1.1.1.1, 10.9.9.9`, true},
		{`1.1.1.1 2.2.2.2`, true},
		{`;`, true},
		{`\`, true},
		{`[`, true},
		{`,`, false},
		{`1.1.1.1,`, false},
		{" \t", false},
		{"unknown", false},
		{"10.9.9.9", false},
	}
	for _, p := range xffPrefixes {
		check("X-Forwarded-For same line", http.Header{xForwardedFor: {p.prefix + ", " + client}}, client, p.invalid)
		check("X-Forwarded-For new line", http.Header{xForwardedFor: {p.prefix, client}}, client, p.invalid)
	}
}

// TestForwardingChainParsingIsBounded checks that large malformed headers
// from a trusted proxy are parsed in bounded time.
func TestForwardingChainParsingIsBounded(t *testing.T) {
	setTrustedProxiesForTest(t, "192.0.2.10, 10.0.0.0/8")
	const proxy = "192.0.2.10:443"
	headers := []http.Header{
		{forwarded: {`for="` + strings.Repeat(`a,`, 400<<10)}},
		{forwarded: {strings.Repeat(`for=10.0.0.1;x="a,b,c,d,e,f,g",`, 20<<10) + `for="`}},
		{forwarded: {strings.Repeat(`,`, 800<<10) + `"`}},
		{forwarded: strings.Split(strings.Repeat(`for="a,b,c,d,e,f,g,h,i|`, 20<<10), "|")},
		{xForwardedFor: {strings.Repeat("10.0.0.1,", 100<<10)}},
	}
	for i, h := range headers {
		req := &http.Request{RemoteAddr: proxy, Header: h}
		start := time.Now()
		_ = GetSourceIPRaw(req)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("header set %d took %v", i, d)
		}
	}
}
