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
	"net/netip"
	"slices"
	"sync"
	"testing"
)

// reject marks test cases whose forwarding headers must be rejected.
const reject = "reject"

const testTrustedProxies = "10.0.0.0/8, fd00::/8,192.0.2.10,fe80::/10"

// TestSourceIPFromTrustedProxies covers forwarding header parsing when the
// TCP peer is a trusted proxy (issue #108).
func TestSourceIPFromTrustedProxies(t *testing.T) {
	setTrustedProxiesForTest(t, testTrustedProxies)

	const proxy = "10.0.0.1:41234"
	cases := []struct {
		name       string
		remoteAddr string
		header     http.Header
		want       string // GetSourceIPRaw, or reject for ErrInvalidForwardingHeader
	}{
		// Peer not trusted: headers are ignored.
		{"untrusted peer xff", "203.0.113.7:1", http.Header{xForwardedFor: {"198.51.100.1"}}, "203.0.113.7"},
		{"untrusted peer x-real-ip", "203.0.113.7:1", http.Header{xRealIP: {"198.51.100.1"}}, "203.0.113.7"},
		{"untrusted peer forwarded", "203.0.113.7:1", http.Header{forwarded: {"for=198.51.100.1"}}, "203.0.113.7"},
		{"adjacent to trusted single ip", "192.0.2.11:1", http.Header{xForwardedFor: {"198.51.100.1"}}, "192.0.2.11"},
		{"untrusted ipv6 peer", "[2001:db8::7]:1", http.Header{xForwardedFor: {"198.51.100.1"}}, "2001:db8::7"},

		// Trusted peer without headers.
		{"trusted peer no headers", proxy, http.Header{}, "10.0.0.1"},
		{"trusted peer empty xff", proxy, http.Header{xForwardedFor: {""}}, "10.0.0.1"},

		// X-Forwarded-For.
		{"xff single", proxy, http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"xff spoofed leftmost ignored", proxy, http.Header{xForwardedFor: {"1.1.1.1, 198.51.100.1"}}, "198.51.100.1"},
		{"xff trusted chain skipped", proxy, http.Header{xForwardedFor: {"1.1.1.1, 198.51.100.1, 10.0.0.5, 192.0.2.10"}}, "198.51.100.1"},
		{"xff all trusted uses leftmost", proxy, http.Header{xForwardedFor: {"10.1.1.1, 10.0.0.5"}}, "10.1.1.1"},
		{"xff repeated headers", proxy, http.Header{xForwardedFor: {"1.1.1.1", "198.51.100.1"}}, "198.51.100.1"},
		{"xff repeated headers trusted last", proxy, http.Header{xForwardedFor: {"1.1.1.1, 198.51.100.1", "10.0.0.5"}}, "198.51.100.1"},
		{"xff whitespace", proxy, http.Header{xForwardedFor: {"  198.51.100.1\t,10.0.0.5 "}}, "198.51.100.1"},
		{"xff ipv4 with port", proxy, http.Header{xForwardedFor: {"198.51.100.1:5555"}}, "198.51.100.1"},
		{"xff ipv6", proxy, http.Header{xForwardedFor: {"2001:db8::1"}}, "2001:db8::1"},
		{"xff bracketed ipv6", proxy, http.Header{xForwardedFor: {"[2001:db8::1]"}}, "2001:db8::1"},
		{"xff bracketed ipv6 with port", proxy, http.Header{xForwardedFor: {"[2001:db8::1]:443"}}, "2001:db8::1"},
		{"xff ipv4-mapped ipv6", proxy, http.Header{xForwardedFor: {"::ffff:198.51.100.1"}}, "198.51.100.1"},
		{"xff ipv4-mapped trusted is skipped", proxy, http.Header{xForwardedFor: {"198.51.100.1, ::ffff:10.0.0.5"}}, "198.51.100.1"},
		{"xff invalid rightmost", proxy, http.Header{xForwardedFor: {"1.1.1.1, garbage"}}, reject},
		{"xff invalid after trusted hop", proxy, http.Header{xForwardedFor: {"1.1.1.1, garbage, 10.0.0.5"}}, reject},
		{"xff invalid left of client", proxy, http.Header{xForwardedFor: {"garbage, 198.51.100.1"}}, reject},
		{"xff url encoded", proxy, http.Header{xForwardedFor: {"%31%39%38.51.100.1"}}, reject},
		{"xff empty element", proxy, http.Header{xForwardedFor: {"1.1.1.1,,10.0.0.5"}}, "10.0.0.5"},
		{"xff unknown", proxy, http.Header{xForwardedFor: {"unknown"}}, "10.0.0.1"},
		{"xff host name", proxy, http.Header{xForwardedFor: {"client.example"}}, reject},
		{"xff leading zeros", proxy, http.Header{xForwardedFor: {"010.1.2.3"}}, reject},
		{"xff bad port", proxy, http.Header{xForwardedFor: {"198.51.100.1:99999"}}, reject},
		{"xff bracketed ipv4", proxy, http.Header{xForwardedFor: {"[198.51.100.1]"}}, reject},
		{"xff zone dropped", proxy, http.Header{xForwardedFor: {"fe80::1%eth0, 198.51.100.1, fe80::2%25eth0"}}, "198.51.100.1"},
		{"xff zoned client", proxy, http.Header{xForwardedFor: {"2001:db8::1%eth0"}}, "2001:db8::1"},
		{"xff precedes x-real-ip", proxy, http.Header{xForwardedFor: {"198.51.100.1"}, xRealIP: {"198.51.100.2"}}, "198.51.100.1"},
		{"invalid xff does not fall through", proxy, http.Header{xForwardedFor: {"garbage"}, xRealIP: {"198.51.100.2"}}, reject},

		// X-Real-IP.
		{"x-real-ip", proxy, http.Header{xRealIP: {"198.51.100.1"}}, "198.51.100.1"},
		{"x-real-ip whitespace", proxy, http.Header{xRealIP: {" 198.51.100.1 "}}, "198.51.100.1"},
		{"x-real-ip ipv6 port", proxy, http.Header{xRealIP: {"[2001:db8:cafe::17]:4711"}}, "2001:db8:cafe::17"},
		{"x-real-ip repeated", proxy, http.Header{xRealIP: {"198.51.100.1", "198.51.100.2"}}, reject},
		{"x-real-ip list", proxy, http.Header{xRealIP: {"198.51.100.1, 198.51.100.2"}}, reject},
		{"x-real-ip garbage", proxy, http.Header{xRealIP: {"garbage"}}, reject},
		{"x-real-ip precedes forwarded", proxy, http.Header{xRealIP: {"198.51.100.1"}, forwarded: {"for=198.51.100.2"}}, "198.51.100.1"},

		// RFC 7239 Forwarded.
		{"forwarded", proxy, http.Header{forwarded: {"for=198.51.100.1"}}, "198.51.100.1"},
		{"forwarded upper case", proxy, http.Header{forwarded: {"FOR=198.51.100.1;PROTO=https"}}, "198.51.100.1"},
		{"forwarded mixed case", proxy, http.Header{forwarded: {"For=198.51.100.1"}}, "198.51.100.1"},
		{"forwarded params", proxy, http.Header{forwarded: {"by=10.0.0.1;for=198.51.100.1;proto=http"}}, "198.51.100.1"},
		{"forwarded spaces", proxy, http.Header{forwarded: {" for=198.51.100.1 ; proto=https , for=10.0.0.5 "}}, "198.51.100.1"},
		{"forwarded ipv6", proxy, http.Header{forwarded: {`for="[2001:db8:cafe::17]:4711"`}}, "2001:db8:cafe::17"},
		{"forwarded ipv6 no port", proxy, http.Header{forwarded: {`for="[2001:db8:cafe::17]"`}}, "2001:db8:cafe::17"},
		{"forwarded ipv4 port", proxy, http.Header{forwarded: {`for="198.51.100.1:4711"`}}, "198.51.100.1"},
		{"forwarded list", proxy, http.Header{forwarded: {"for=1.1.1.1, for=198.51.100.1"}}, "198.51.100.1"},
		{"forwarded chain", proxy, http.Header{forwarded: {"for=1.1.1.1, for=198.51.100.1, for=10.0.0.5"}}, "198.51.100.1"},
		{"forwarded all trusted", proxy, http.Header{forwarded: {"for=10.1.1.1, for=10.0.0.5"}}, "10.1.1.1"},
		{"forwarded repeated headers", proxy, http.Header{forwarded: {"for=1.1.1.1", "for=198.51.100.1"}}, "198.51.100.1"},
		{"forwarded quoted comma", proxy, http.Header{forwarded: {`for=198.51.100.1;ext="a, for=1.1.1.1"`}}, "198.51.100.1"},
		{"forwarded escaped quote", proxy, http.Header{forwarded: {`for=198.51.100.1;ext="a\", for=1.1.1.1"`}}, "198.51.100.1"},
		{"forwarded obfuscated", proxy, http.Header{forwarded: {`for=1.1.1.1, for="_gazonk"`}}, "10.0.0.1"},
		{"forwarded unknown", proxy, http.Header{forwarded: {"for=unknown"}}, "10.0.0.1"},
		{"forwarded missing for", proxy, http.Header{forwarded: {"for=1.1.1.1, by=10.0.0.1;proto=https"}}, "10.0.0.1"},
		{"forwarded duplicate for", proxy, http.Header{forwarded: {"for=1.1.1.1;for=198.51.100.1"}}, reject},
		{"forwarded unterminated quote", proxy, http.Header{forwarded: {`for="198.51.100.1`}}, reject},
		{"forwarded stray quote", proxy, http.Header{forwarded: {`for=198.51.100.1"`}}, reject},
		{"forwarded url encoded", proxy, http.Header{forwarded: {"for=%31%39%38.51.100.1"}}, reject},
		{"forwarded empty element", proxy, http.Header{forwarded: {"for=1.1.1.1,,for=10.0.0.5"}}, "10.0.0.5"},

		// Trusted peer forms.
		{"trusted ipv6 peer", "[fd00::1]:9000", http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"trusted ipv4-mapped peer", "[::ffff:10.0.0.1]:9000", http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"trusted zoned peer", "[fe80::1%eth0]:9000", http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"trusted single ip peer", "192.0.2.10:9000", http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"peer without port", "10.0.0.1", http.Header{xForwardedFor: {"198.51.100.1"}}, "198.51.100.1"},
		{"unparsable peer", "@", http.Header{xForwardedFor: {"198.51.100.1"}}, "@"},
	}
	for _, tc := range cases {
		for _, lower := range []bool{false, true} {
			req := newRequestWithHeaderKeys(tc.remoteAddr, tc.header, lower)
			err := CheckForwardingHeaders(req)
			if tc.want == reject {
				if err == nil {
					t.Errorf("%s (lower=%v): accepted, source %q; want rejection", tc.name, lower, GetSourceIPRaw(req))
				}
				if got := GetSourceIPFromHeaders(req); got != "" {
					t.Errorf("%s (lower=%v): GetSourceIPFromHeaders = %q for a rejected request", tc.name, lower, got)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s (lower=%v): unexpected rejection: %v", tc.name, lower, err)
			}
			if got := GetSourceIPRaw(req); got != tc.want {
				t.Errorf("%s (lower=%v): GetSourceIPRaw = %q, want %q", tc.name, lower, got, tc.want)
			}
		}
	}
}

// TestSourceIPTrustedProxiesReload checks that changing the setting takes
// effect for the next request and that clearing it trusts no proxy again.
func TestSourceIPTrustedProxiesReload(t *testing.T) {
	setTrustedProxiesForTest(t, "")
	req := &http.Request{RemoteAddr: "10.0.0.1:1", Header: http.Header{xForwardedFor: {"198.51.100.1"}}}
	if got := GetSourceIPRaw(req); got != "10.0.0.1" {
		t.Fatalf("no trusted proxy: got %q, want 10.0.0.1", got)
	}
	setTrustedProxiesForTest(t, "10.0.0.0/8")
	if got := GetSourceIPRaw(req); got != "198.51.100.1" {
		t.Fatalf("trusted proxy: got %q, want 198.51.100.1", got)
	}
	SetTrustedProxies(nil)
	if got := GetSourceIPRaw(req); got != "10.0.0.1" {
		t.Fatalf("cleared: got %q, want 10.0.0.1", got)
	}
	SetTrustedProxies([]netip.Prefix{})
	if got := GetSourceIPRaw(req); got != "10.0.0.1" {
		t.Fatalf("empty: got %q, want 10.0.0.1", got)
	}
}

// TestSourceIPTrustedProxiesConcurrent exercises reloads during lookups for
// the race detector.
func TestSourceIPTrustedProxiesConcurrent(t *testing.T) {
	setTrustedProxiesForTest(t, "")
	a, _ := ParseTrustedProxies("10.0.0.0/8")
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := range 1000 {
			if i%2 == 0 {
				SetTrustedProxies(a)
			} else {
				SetTrustedProxies(nil)
			}
		}
	}()
	go func() {
		defer wg.Done()
		req := &http.Request{RemoteAddr: "10.0.0.1:1", Header: http.Header{xForwardedFor: {"198.51.100.1"}}}
		for range 1000 {
			if got := GetSourceIPRaw(req); got != "10.0.0.1" && got != "198.51.100.1" {
				t.Errorf("unexpected source %q", got)
				return
			}
		}
	}()
	wg.Wait()
}

func TestParseTrustedProxies(t *testing.T) {
	valid := []struct {
		in   string
		want []string
	}{
		{"", nil},
		{"   ", nil},
		{"-", nil},
		{" - ", nil},
		{"10.0.0.0/8", []string{"10.0.0.0/8"}},
		{"10.1.2.3/8", []string{"10.0.0.0/8"}},
		{"127.0.0.1", []string{"127.0.0.1/32"}},
		{"::1", []string{"::1/128"}},
		{"fd00::/8, 192.0.2.0/24 ,198.51.100.7", []string{"fd00::/8", "192.0.2.0/24", "198.51.100.7/32"}},
		{"::ffff:10.0.0.0/104", []string{"10.0.0.0/8"}},
		{"::ffff:10.0.0.1", []string{"10.0.0.1/32"}},
		{"0.0.0.0/0", []string{"0.0.0.0/0"}},
	}
	for _, tc := range valid {
		got, err := ParseTrustedProxies(tc.in)
		if err != nil {
			t.Errorf("ParseTrustedProxies(%q): unexpected error %v", tc.in, err)
			continue
		}
		var gotStr []string
		for _, p := range got {
			gotStr = append(gotStr, p.String())
		}
		if !slices.Equal(gotStr, tc.want) {
			t.Errorf("ParseTrustedProxies(%q) = %q, want %q", tc.in, gotStr, tc.want)
		}
	}

	invalid := []string{
		"10.0.0.0/33",
		"10.0.0.0/",
		"/8",
		"abc",
		"*",
		"all",
		"10.0.0.0/8,",
		",10.0.0.0/8",
		"10.0.0.0/8,,fd00::/8",
		"10.0.0.0/8;fd00::/8",
		"10.0.0.0/8 fd00::/8",
		"10.0.0.1:9000",
		"[::1]",
		"fe80::1%eth0",
		"fe80::%eth0/64",
		"localhost",
		"10.0.0.0-10.0.0.255",
		"-,10.0.0.0/8",
		"%31%30.0.0.0/8",
	}
	for _, in := range invalid {
		if got, err := ParseTrustedProxies(in); err == nil {
			t.Errorf("ParseTrustedProxies(%q) = %v, want error", in, got)
		}
	}
}
