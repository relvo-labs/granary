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
