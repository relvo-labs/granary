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
	"slices"
	"testing"
)

// TestHeaderRewriterForwardingHeaders checks that a request proxied to another
// node carries the address this node saw, not client-supplied values, so a
// receiving node that trusts this one as a proxy gets the real client.
func TestHeaderRewriterForwardingHeaders(t *testing.T) {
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
			name:       "repeated xff headers are joined before appending",
			remoteAddr: "198.51.100.9:1234",
			header: http.Header{
				xForwardedFor: {"10.1.2.3", "10.4.5.6"},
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
	for _, tc := range cases {
		req := &http.Request{RemoteAddr: tc.remoteAddr, Header: tc.header.Clone(), Host: "node1:9000"}
		(&headerRewriter{}).Rewrite(req)
		if got := req.Header.Values(xForwardedFor); !slices.Equal(got, tc.wantXFF) {
			t.Errorf("%s: X-Forwarded-For = %q, want %q", tc.name, got, tc.wantXFF)
		}
		if got := req.Header.Values(xRealIP); !slices.Equal(got, []string{tc.wantRealIP}) {
			t.Errorf("%s: X-Real-IP = %q, want [%q]", tc.name, got, tc.wantRealIP)
		}
	}
}
