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

// TestForwarderForwardingHeaders checks that a request proxied to another
// node carries the address this node saw, not client-supplied values, so a
// receiving node that trusts this one as a proxy gets the real client.
func TestForwarderForwardingHeaders(t *testing.T) {
	var gotXFF, gotRealIP []string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotXFF = r.Header.Values(xForwardedFor)
		gotRealIP = r.Header.Values(xRealIP)
	}))
	defer backend.Close()

	cases := []struct {
		name       string
		remoteAddr string
		header     http.Header
		wantXFF    []string
		wantRealIP string
	}{
		{
			name:       "no client headers",
			remoteAddr: "198.51.100.9:1234",
			header:     http.Header{},
			wantXFF:    []string{"198.51.100.9"},
			wantRealIP: "198.51.100.9",
		},
		{
			name:       "forged headers are not passed through as the client",
			remoteAddr: "198.51.100.9:1234",
			header: http.Header{
				xForwardedFor: {"10.1.2.3"},
				xRealIP:       {"10.4.5.6"},
			},
			wantXFF:    []string{"10.1.2.3, 198.51.100.9"},
			wantRealIP: "198.51.100.9",
		},
		{
			name:       "repeated headers",
			remoteAddr: "198.51.100.9:1234",
			header: http.Header{
				xForwardedFor: {"10.1.2.3", "10.4.5.6"},
				xRealIP:       {"10.4.5.6", "10.7.8.9"},
			},
			wantXFF:    []string{"10.1.2.3, 10.4.5.6, 198.51.100.9"},
			wantRealIP: "198.51.100.9",
		},
		{
			name:       "ipv6 peer",
			remoteAddr: "[2001:db8::9]:1234",
			header:     http.Header{xRealIP: {"10.4.5.6"}},
			wantXFF:    []string{"2001:db8::9"},
			wantRealIP: "2001:db8::9",
		},
	}
	f := NewForwarder(&Forwarder{PassHost: true})
	for _, tc := range cases {
		gotXFF, gotRealIP = nil, nil
		req := httptest.NewRequest(http.MethodGet, backend.URL+"/bucket/object", nil)
		req.RemoteAddr = tc.remoteAddr
		req.RequestURI = ""
		req.Header = tc.header.Clone()
		f.ServeHTTP(httptest.NewRecorder(), req)
		if !slices.Equal(gotXFF, tc.wantXFF) {
			t.Errorf("%s: X-Forwarded-For = %q, want %q", tc.name, gotXFF, tc.wantXFF)
		}
		if !slices.Equal(gotRealIP, []string{tc.wantRealIP}) {
			t.Errorf("%s: X-Real-IP = %q, want [%q]", tc.name, gotRealIP, tc.wantRealIP)
		}
	}
}
