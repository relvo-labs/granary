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
	"net/http/httptest"
	"slices"
	"testing"
)

// TestForwarderEndToEndSourceIP proxies requests through a Forwarder (the
// sending node) to a receiving server that trusts the sending node, and
// checks the source IP the receiver resolves. Client-supplied forwarding
// headers, including ones named in Connection to have the sending node's
// values removed as hop-by-hop headers, must not reach the receiver.
func TestForwarderEndToEndSourceIP(t *testing.T) {
	// The sending node reaches the receiver from 127.0.0.1; 192.0.2.10 is a
	// load balancer in front of the sending node.
	setTrustedProxiesForTest(t, "127.0.0.1, 192.0.2.10")

	type received struct {
		source            string
		xff, realIP, fwd  []string
		connection, proto []string
	}
	var got received
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = received{
			source:     GetSourceIPRaw(r),
			xff:        r.Header.Values(xForwardedFor),
			realIP:     r.Header.Values(xRealIP),
			fwd:        r.Header.Values(forwarded),
			connection: r.Header.Values("Connection"),
			proto:      r.Header.Values(xForwardedProto),
		}
	}))
	defer backend.Close()

	const client = "198.51.100.9"
	cases := []struct {
		name       string
		remoteAddr string
		header     http.Header
		want       string
	}{
		{"no client headers", client + ":1234", http.Header{}, client},
		{"forged xff", client + ":1234", http.Header{xForwardedFor: {"10.1.2.3"}}, client},
		{"forged x-real-ip", client + ":1234", http.Header{xRealIP: {"10.1.2.3"}}, client},
		{"forged forwarded", client + ":1234", http.Header{forwarded: {"for=10.1.2.3"}}, client},
		{"forged everything", client + ":1234", http.Header{
			xForwardedFor: {"10.1.2.3"}, xRealIP: {"10.1.2.4"}, forwarded: {"for=10.1.2.5"},
		}, client},
		{"connection removes x-real-ip", client + ":1234", http.Header{
			"Connection": {"X-Real-IP"}, forwarded: {"for=10.1.2.3"},
		}, client},
		{"connection removes x-real-ip lower case", client + ":1234", http.Header{
			"Connection": {"x-real-ip"}, forwarded: {"for=10.1.2.3"},
		}, client},
		{"connection removes xff", client + ":1234", http.Header{
			"Connection": {"X-Forwarded-For"}, xRealIP: {"10.1.2.4"}, forwarded: {"for=10.1.2.3"},
		}, client},
		{"connection removes all", client + ":1234", http.Header{
			"Connection": {"X-Real-IP, X-Forwarded-For", "Forwarded"},
			xRealIP:      {"10.1.2.4"}, xForwardedFor: {"10.1.2.5"}, forwarded: {"for=10.1.2.3"},
		}, client},
		{"connection keep-alive", client + ":1234", http.Header{
			"Connection": {"keep-alive"}, forwarded: {"for=10.1.2.3"},
		}, client},
		{"client behind trusted load balancer", "192.0.2.10:443", http.Header{
			xForwardedFor: {"10.1.2.3, 203.0.113.7"}, xRealIP: {"203.0.113.7"},
		}, "203.0.113.7"},
		{"ipv6 client", "[2001:db8::9]:1234", http.Header{
			"Connection": {"X-Real-IP"}, forwarded: {"for=10.1.2.3"},
		}, "2001:db8::9"},
	}

	defer func() { enableXFFHeader = true }()
	f := NewForwarder(&Forwarder{PassHost: true})
	for _, xff := range []bool{true, false} {
		enableXFFHeader = xff
		for _, tc := range cases {
			got = received{}
			req := httptest.NewRequest(http.MethodGet, backend.URL+"/bucket/object", nil)
			req.RemoteAddr = tc.remoteAddr
			req.RequestURI = ""
			req.Header = tc.header.Clone()
			req.Header.Set(xForwardedProto, "https")
			f.ServeHTTP(httptest.NewRecorder(), req)

			if got.source != tc.want {
				t.Errorf("%s (xff=%v): receiving node resolved source %q, want %q", tc.name, xff, got.source, tc.want)
			}
			if !slices.Equal(got.xff, []string{tc.want}) {
				t.Errorf("%s (xff=%v): X-Forwarded-For = %q, want [%q]", tc.name, xff, got.xff, tc.want)
			}
			if !slices.Equal(got.realIP, []string{tc.want}) {
				t.Errorf("%s (xff=%v): X-Real-IP = %q, want [%q]", tc.name, xff, got.realIP, tc.want)
			}
			if len(got.fwd) != 0 {
				t.Errorf("%s (xff=%v): client Forwarded %q reached the receiving node", tc.name, xff, got.fwd)
			}
			// Unrelated forwarding headers keep their previous behavior.
			if !slices.Equal(got.proto, []string{"https"}) {
				t.Errorf("%s (xff=%v): X-Forwarded-Proto = %q, want [https]", tc.name, xff, got.proto)
			}
		}
	}
}
