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
// a client puts in a forwarding header cannot make the parser lose the hop
// that a trusted proxy appended after it (review of #108). The trusted proxy
// 192.0.2.10 reports the real client 203.0.113.7.
func TestForwardingChainClientPrefixCannotHideAppendedHop(t *testing.T) {
	setTrustedProxiesForTest(t, "192.0.2.10")
	const proxy = "192.0.2.10:443"
	const client = "203.0.113.7"

	// Client-controlled prefixes, followed by the element the proxy appends
	// either as a new header line or on the same line after ", ".
	forwardedPrefixes := []string{
		`for="`,
		`for="1.1.1.1`,
		`for="1.1.1.1, for=10.9.9.9`,
		`for="\`,
		`for="a\"`,
		`for=1.1.1.1;x="`,
		`"`,
		`for=1.1.1.1;ext="a,b`,
		`for=1.1.1.1;for=2.2.2.2`,
		`garbage`,
		`for=_hidden`,
		`for=unknown`,
		`for=1.1.1.1 ;; ,`,
		strings.Repeat(`,"`, 1000),
	}
	appended := []string{
		"for=" + client,
		`for="` + client + `:4711"`,
		"for=" + client + ";proto=https;by=192.0.2.10",
		`for=` + client + `;host="a,b.example"`,
	}
	for _, prefix := range forwardedPrefixes {
		for _, elem := range appended {
			for _, sameLine := range []bool{false, true} {
				h := http.Header{}
				if sameLine {
					h.Add(forwarded, prefix+", "+elem)
				} else {
					h.Add(forwarded, prefix)
					h.Add(forwarded, elem)
				}
				req := &http.Request{RemoteAddr: proxy, Header: h}
				if got := GetSourceIPRaw(req); got != client {
					t.Errorf("Forwarded %q (same line=%v): source = %q, want %q", h.Values(forwarded), sameLine, got, client)
				}
			}
		}
	}

	// IPv6 client appended by the proxy.
	for _, sameLine := range []bool{false, true} {
		h := http.Header{}
		elem := `for="[2001:db8::7]:443"`
		if sameLine {
			h.Add(forwarded, `for="x, `+elem)
		} else {
			h.Add(forwarded, `for="x`)
			h.Add(forwarded, elem)
		}
		req := &http.Request{RemoteAddr: proxy, Header: h}
		if got := GetSourceIPRaw(req); got != "2001:db8::7" {
			t.Errorf("Forwarded %q: source = %q, want 2001:db8::7", h.Values(forwarded), got)
		}
	}

	// X-Forwarded-For has no quoting; the same must hold for it.
	xffPrefixes := []string{`"`, `1.1.1.1"`, `"1.1.1.1, 10.9.9.9`, `1.1.1.1 2.2.2.2`, `,`, `;`, `\`, `[`, `1.1.1.1,`, " \t"}
	for _, prefix := range xffPrefixes {
		for _, sameLine := range []bool{false, true} {
			h := http.Header{}
			if sameLine {
				h.Add(xForwardedFor, prefix+", "+client)
			} else {
				h.Add(xForwardedFor, prefix)
				h.Add(xForwardedFor, client)
			}
			req := &http.Request{RemoteAddr: proxy, Header: h}
			if got := GetSourceIPRaw(req); got != client {
				t.Errorf("X-Forwarded-For %q (same line=%v): source = %q, want %q", h.Values(xForwardedFor), sameLine, got, client)
			}
		}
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
