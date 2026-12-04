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
	"testing"
)

// forgedForwardingHeaders are header sets a client can send directly to the
// server to claim another source address (CVE-2026-55820, issue #108).
var forgedForwardingHeaders = []struct {
	name   string
	header http.Header
}{
	{"xff single", http.Header{xForwardedFor: {"10.1.2.3"}}},
	{"xff list", http.Header{xForwardedFor: {"10.1.2.3, 10.4.5.6"}}},
	{"xff list without space", http.Header{xForwardedFor: {"10.1.2.3,10.4.5.6"}}},
	{"xff repeated header", http.Header{xForwardedFor: {"10.1.2.3", "10.4.5.6"}}},
	{"xff with port", http.Header{xForwardedFor: {"10.1.2.3:443"}}},
	{"xff ipv6", http.Header{xForwardedFor: {"2001:db8::1"}}},
	{"xff bracketed ipv6", http.Header{xForwardedFor: {"[2001:db8::1]:443"}}},
	{"xff url encoded", http.Header{xForwardedFor: {"%31%30.1.2.3"}}},
	{"xff garbage", http.Header{xForwardedFor: {"not-an-ip"}}},
	{"x-real-ip", http.Header{xRealIP: {"10.1.2.3"}}},
	{"x-real-ip repeated", http.Header{xRealIP: {"10.1.2.3", "10.4.5.6"}}},
	{"x-real-ip ipv6 port", http.Header{xRealIP: {"[2001:db8:cafe::17]:4711"}}},
	{"forwarded", http.Header{forwarded: {"for=10.1.2.3"}}},
	{"forwarded upper case param", http.Header{forwarded: {"FOR=10.1.2.3;PROTO=https"}}},
	{"forwarded list", http.Header{forwarded: {"for=10.1.2.3, for=10.4.5.6"}}},
	{"forwarded repeated header", http.Header{forwarded: {"for=10.1.2.3", "for=10.4.5.6"}}},
	{"forwarded ipv6", http.Header{forwarded: {`for="[2001:db8:cafe::17]:4711"`}}},
	{"forwarded obfuscated", http.Header{forwarded: {`for="_gazonk"`}}},
	{"all headers", http.Header{
		xForwardedFor: {"10.1.2.3"},
		xRealIP:       {"10.4.5.6"},
		forwarded:     {"for=10.7.8.9"},
	}},
}

// newRequestWithHeaderKeys builds a request whose header keys are set as
// received on the wire (any case); net/http canonicalizes incoming keys.
func newRequestWithHeaderKeys(remoteAddr string, h http.Header, lowerCase bool) *http.Request {
	req := &http.Request{RemoteAddr: remoteAddr, Header: http.Header{}}
	for k, vs := range h {
		for _, v := range vs {
			if lowerCase {
				// Header.Add canonicalizes, exactly as the HTTP server does
				// for "x-forwarded-for: ..." on the wire.
				req.Header.Add(lowerASCII(k), v)
			} else {
				req.Header.Add(k, v)
			}
		}
	}
	return req
}

func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// TestSourceIPIgnoresForwardingHeadersByDefault checks that, with no trusted
// proxy configured, the source address is always the TCP peer and forwarding
// headers cannot change it.
func TestSourceIPIgnoresForwardingHeadersByDefault(t *testing.T) {
	peers := []struct {
		remoteAddr string
		raw        string
		bracketed  string
	}{
		{"203.0.113.7:51234", "203.0.113.7", "203.0.113.7"},
		{"[2001:db8::7]:443", "2001:db8::7", "[2001:db8::7]"},
	}
	for _, peer := range peers {
		for _, tc := range forgedForwardingHeaders {
			for _, lower := range []bool{false, true} {
				req := newRequestWithHeaderKeys(peer.remoteAddr, tc.header, lower)
				if got := GetSourceIPRaw(req); got != peer.raw {
					t.Errorf("%s (peer %s, lower=%v): GetSourceIPRaw = %q, want TCP peer %q",
						tc.name, peer.remoteAddr, lower, got, peer.raw)
				}
				if got := GetSourceIP(req); got != peer.bracketed {
					t.Errorf("%s (peer %s, lower=%v): GetSourceIP = %q, want TCP peer %q",
						tc.name, peer.remoteAddr, lower, got, peer.bracketed)
				}
				if got := GetSourceIPFromHeaders(req); got != "" {
					t.Errorf("%s (peer %s, lower=%v): GetSourceIPFromHeaders = %q, want empty for an untrusted peer",
						tc.name, peer.remoteAddr, lower, got)
				}
			}
		}
	}
}

// TestSourceIPWithoutHeaders keeps the existing RemoteAddr fallback.
func TestSourceIPWithoutHeaders(t *testing.T) {
	cases := []struct {
		remoteAddr, raw, bracketed string
	}{
		{"203.0.113.7:51234", "203.0.113.7", "203.0.113.7"},
		{"[2001:db8::7]:443", "2001:db8::7", "[2001:db8::7]"},
		{"203.0.113.7", "203.0.113.7", "203.0.113.7"},
		{"", "", ""},
	}
	for _, tc := range cases {
		req := &http.Request{RemoteAddr: tc.remoteAddr, Header: http.Header{}}
		if got := GetSourceIPRaw(req); got != tc.raw {
			t.Errorf("GetSourceIPRaw(%q) = %q, want %q", tc.remoteAddr, got, tc.raw)
		}
		if got := GetSourceIP(req); got != tc.bracketed {
			t.Errorf("GetSourceIP(%q) = %q, want %q", tc.remoteAddr, got, tc.bracketed)
		}
	}
}
