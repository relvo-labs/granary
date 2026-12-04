// Copyright (c) 2015-2021 MinIO, Inc.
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

// Originally from https://github.com/gorilla/handlers with following license
// https://raw.githubusercontent.com/gorilla/handlers/master/LICENSE, forked
// and heavily modified for MinIO's internal needs.

package handlers

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strings"
	"sync/atomic"

	"github.com/minio/pkg/v3/env"
	"github.com/relvo-labs/granary/internal/config"
)

var (
	// De-facto standard header keys.
	xForwardedFor    = http.CanonicalHeaderKey("X-Forwarded-For")
	xForwardedHost   = http.CanonicalHeaderKey("X-Forwarded-Host")
	xForwardedPort   = http.CanonicalHeaderKey("X-Forwarded-Port")
	xForwardedProto  = http.CanonicalHeaderKey("X-Forwarded-Proto")
	xForwardedScheme = http.CanonicalHeaderKey("X-Forwarded-Scheme")
	xRealIP          = http.CanonicalHeaderKey("X-Real-IP")
)

var (
	// RFC7239 defines a new "Forwarded: " header designed to replace the
	// existing use of X-Forwarded-* headers.
	// e.g. Forwarded: for=192.0.2.60;proto=https;by=203.0.113.43
	forwarded = http.CanonicalHeaderKey("Forwarded")
	// Allows for a sub-match of the first value after 'for=' to the next
	// comma, semi-colon or space. The match is case-insensitive.
	forRegex = regexp.MustCompile(`(?i)(?:for=)([^(;|,| )]+)(.*)`)
	// Allows for a sub-match for the first instance of scheme (http|https)
	// prefixed by 'proto='. The match is case-insensitive.
	protoRegex = regexp.MustCompile(`(?i)^(;|,| )+(?:proto=)(https|http)`)
)

// GetSourceScheme retrieves the scheme from the X-Forwarded-Proto and RFC7239
// Forwarded headers (in that order).
func GetSourceScheme(r *http.Request) string {
	var scheme string

	// Retrieve the scheme from X-Forwarded-Proto.
	if proto := r.Header.Get(xForwardedProto); proto != "" {
		scheme = strings.ToLower(proto)
	} else if proto = r.Header.Get(xForwardedScheme); proto != "" {
		scheme = strings.ToLower(proto)
	} else if proto := r.Header.Get(forwarded); proto != "" {
		// match should contain at least two elements if the protocol was
		// specified in the Forwarded header. The first element will always be
		// the 'for=', which we ignore, subsequently we proceed to look for
		// 'proto=' which should precede right after `for=` if not
		// we simply ignore the values and return empty. This is in line
		// with the approach we took for returning first ip from multiple
		// params.
		if match := forRegex.FindStringSubmatch(proto); len(match) > 1 {
			if match = protoRegex.FindStringSubmatch(match[2]); len(match) > 1 {
				scheme = strings.ToLower(match[2])
			}
		}
	}

	return scheme
}

// Used to disable all processing of the X-Forwarded-For header in source IP
// discovery. When enabled (the default) X-Forwarded-For is still only read
// from requests whose TCP peer is a trusted proxy.
var enableXFFHeader = env.Get("_MINIO_API_XFF_HEADER", config.EnableOn) == config.EnableOn

// trustedProxies holds the address ranges of the reverse proxies and load
// balancers whose forwarding headers (X-Forwarded-For, X-Real-IP, Forwarded)
// are honored. Nil or empty trusts no proxy: the source address is then
// always the TCP peer (CVE-2026-55820).
var trustedProxies atomic.Pointer[[]netip.Prefix]

// TrustedProxiesNone is the explicit value for "trust no proxy", equivalent
// to an empty setting.
const TrustedProxiesNone = "-"

// ParseTrustedProxies parses a comma separated list of IP addresses and CIDR
// ranges. An empty value or TrustedProxiesNone returns an empty list. Any
// invalid or empty entry is an error, so that a typo is never silently
// treated as a different set.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == TrustedProxiesNone {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for entry := range strings.SplitSeq(s, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			return nil, errors.New("invalid trusted proxy list: empty entry")
		}
		var (
			p   netip.Prefix
			err error
		)
		if strings.Contains(entry, "/") {
			p, err = netip.ParsePrefix(entry)
		} else {
			var a netip.Addr
			if a, err = netip.ParseAddr(entry); err == nil {
				if a.Zone() != "" {
					return nil, fmt.Errorf("invalid trusted proxy %q: IPv6 zones are not supported", entry)
				}
				p = netip.PrefixFrom(a, a.BitLen())
			}
		}
		if err != nil {
			return nil, fmt.Errorf("invalid trusted proxy %q: must be an IP address or CIDR range", entry)
		}
		prefixes = append(prefixes, normalizePrefix(p))
	}
	return prefixes, nil
}

// normalizePrefix masks p and turns an IPv4-mapped IPv6 range into the IPv4
// range it covers, because addresses are compared in unmapped form.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p.Masked()
}

// SetTrustedProxies replaces the set of trusted proxies. It is safe to call
// while requests are served; nil or empty trusts no proxy.
func SetTrustedProxies(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		trustedProxies.Store(nil)
		return
	}
	p := make([]netip.Prefix, len(prefixes))
	for i := range prefixes {
		p[i] = normalizePrefix(prefixes[i])
	}
	trustedProxies.Store(&p)
}

// GetTrustedProxies returns a copy of the trusted proxy ranges.
func GetTrustedProxies() []netip.Prefix {
	p := trustedProxies.Load()
	if p == nil {
		return nil
	}
	return append([]netip.Prefix(nil), (*p)...)
}

func isTrustedProxy(a netip.Addr) bool {
	p := trustedProxies.Load()
	if p == nil {
		return false
	}
	for _, prefix := range *p {
		if prefix.Contains(a) {
			return true
		}
	}
	return false
}

// normalizeAddr returns a in the form used for matching and reporting:
// IPv4-mapped IPv6 addresses are unmapped and IPv6 zones are dropped.
func normalizeAddr(a netip.Addr) netip.Addr {
	return a.Unmap().WithZone("")
}

// parseNode parses one address from a forwarding header: an IP address,
// optionally with a port, and IPv6 optionally in brackets. Anything else,
// including host names, "unknown", obfuscated identifiers and
// percent-encoded values, is rejected.
func parseNode(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, false
	}
	if a, err := netip.ParseAddr(s); err == nil {
		return normalizeAddr(a), true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return normalizeAddr(ap.Addr()), true
	}
	if len(s) > 2 && s[0] == '[' && s[len(s)-1] == ']' {
		if a, err := netip.ParseAddr(s[1 : len(s)-1]); err == nil && a.Is6() {
			return normalizeAddr(a), true
		}
	}
	return netip.Addr{}, false
}

// peerAddr returns the address of the TCP peer from r.RemoteAddr.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return normalizeAddr(a), true
}

// walkHops walks hop addresses, as appended by successive proxies, from the
// right; next returns the next hop to the left and false when none is left.
// Trusted proxies are skipped and the first address that is not a trusted
// proxy is the client. If every hop is trusted the leftmost is returned.
//
// A hop that is not an IP address ends the walk and the last verified hop
// (initially the TCP peer) is returned; nothing further left, which the
// client controls, is used. Each hop right of the client was written by a
// trusted proxy, and the parsers below keep those hops even when the
// client-supplied part on their left is malformed, so a client cannot cause
// this fallback: it is only reached when a trusted proxy itself reports a
// non-address (for example "unknown"), and then that proxy is the closest
// known address, exactly as if it were not configured as trusted.
func walkHops(peer netip.Addr, next func() (string, bool)) netip.Addr {
	last := peer
	for {
		hop, more := next()
		if !more {
			return last
		}
		a, ok := parseNode(hop)
		if !ok {
			return last
		}
		if !isTrustedProxy(a) {
			return a
		}
		last = a
	}
}

// xffHops returns the X-Forwarded-For entries of all header lines from the
// right. X-Forwarded-For has no quoting, so every comma separates entries
// and malformed client content cannot hide an entry appended after it.
func xffHops(values []string) func() (string, bool) {
	entries := strings.Split(strings.Join(values, ","), ",")
	i := len(entries)
	return func() (string, bool) {
		if i == 0 {
			return "", false
		}
		i--
		return entries[i], true
	}
}

// headerValues returns the non-empty values of all header lines named key.
func headerValues(h http.Header, key string) []string {
	var vals []string
	for _, v := range h.Values(key) {
		if strings.TrimSpace(v) != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// splitUnquoted splits s at sep, ignoring separators inside quoted strings
// (RFC 7230 quoted-string, with backslash escapes). ok is false if a quoted
// string is not terminated.
func splitUnquoted(s string, sep byte) (parts []string, ok bool) {
	inQuote, escaped := false, false
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case escaped:
			escaped = false
		case inQuote && c == '\\':
			escaped = true
		case c == '"':
			inQuote = !inQuote
		case !inQuote && c == sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	parts = append(parts, s[start:])
	return parts, !inQuote
}

// isToken reports whether s is an RFC 7230 token.
func isToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		case strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0:
		default:
			return false
		}
	}
	return true
}

// forwardedValue parses a Forwarded parameter value: a quoted-string, or an
// unquoted value without whitespace, control characters or the delimiters
// '"', '\\', ',', ';' and '='. Unquoted values may contain ':', '[' and ']',
// which RFC 7239 requires to be quoted but some proxies do not quote.
func forwardedValue(v string) (string, bool) {
	if v == "" {
		return "", false
	}
	if v[0] != '"' {
		for i := 0; i < len(v); i++ {
			if c := v[i]; c <= ' ' || c >= 0x7f || strings.IndexByte(`"\,;=`, c) >= 0 {
				return "", false
			}
		}
		return v, true
	}
	if len(v) < 2 || v[len(v)-1] != '"' {
		return "", false
	}
	inner := v[1 : len(v)-1]
	var b strings.Builder
	for i := 0; i < len(inner); i++ {
		switch inner[i] {
		case '\\':
			i++
			if i == len(inner) {
				return "", false
			}
		case '"':
			return "", false
		}
		b.WriteByte(inner[i])
	}
	return b.String(), true
}

// parseForwardedElement parses one element of a Forwarded header.
// wellFormed reports whether it is a ';' separated list of token=value
// pairs with at most one "for" parameter; node is the "for" value, or ""
// when there is none.
func parseForwardedElement(element string) (node string, wellFormed bool) {
	pairs, ok := splitUnquoted(element, ';')
	if !ok {
		return "", false
	}
	found := false
	for _, pair := range pairs {
		pair = strings.Trim(pair, " \t")
		if pair == "" {
			continue
		}
		key, value, ok := strings.Cut(pair, "=")
		if !ok || !isToken(key) {
			return "", false
		}
		v, ok := forwardedValue(value)
		if !ok {
			return "", false
		}
		if strings.EqualFold(key, "for") {
			if found {
				return "", false
			}
			found = true
			node = v
		}
	}
	return node, true
}

const (
	// maxForwardedElementLen bounds an element recovered from the right
	// of a Forwarded line that cannot be split from the left.
	maxForwardedElementLen = 512
	// maxForwardedElementCommas bounds the commas tried as the left
	// boundary of such an element (commas inside its quoted strings).
	maxForwardedElementCommas = 8
)

// lastForwardedElement finds the shortest well-formed element at the end of
// s that follows a comma. It returns the element's "for" node and the index
// of that comma.
func lastForwardedElement(s string) (node string, comma int, ok bool) {
	lowest := len(s) - maxForwardedElementLen - 1
	i := len(s)
	for range maxForwardedElementCommas {
		i = strings.LastIndexByte(s[:i], ',')
		if i < 0 || i < lowest {
			return "", 0, false
		}
		if node, wellFormed := parseForwardedElement(s[i+1:]); wellFormed {
			return node, i, true
		}
	}
	return "", 0, false
}

// forwardedLineHops returns the "for" node of each element of one Forwarded
// header line, left to right; "" marks an element that is malformed or has
// no "for". A line whose quoted strings are balanced is split at the commas
// outside them. Otherwise a client-supplied part on the left holds an
// unterminated quoted string and the line cannot be split from the left;
// the well-formed elements that proxies appended on the right are then
// recovered one at a time from the right, and the remainder, which cannot
// be split reliably, becomes a single invalid hop.
func forwardedLineHops(line string) []string {
	if elements, ok := splitUnquoted(line, ','); ok {
		hops := make([]string, len(elements))
		for i, element := range elements {
			if node, wellFormed := parseForwardedElement(element); wellFormed {
				hops[i] = node
			}
		}
		return hops
	}
	var recovered []string
	rest := line
	for {
		node, comma, ok := lastForwardedElement(rest)
		if !ok {
			break
		}
		recovered = append(recovered, node)
		rest = rest[:comma]
	}
	hops := make([]string, 0, len(recovered)+1)
	hops = append(hops, "")
	for i := len(recovered) - 1; i >= 0; i-- {
		hops = append(hops, recovered[i])
	}
	return hops
}

// forwardedHops returns the "for" nodes of RFC 7239 Forwarded header values
// from the right. Each header line is parsed on its own, and only when the
// walk reaches it, so a malformed line never affects the lines after it.
func forwardedHops(values []string) func() (string, bool) {
	line := len(values)
	var hops []string
	return func() (string, bool) {
		for len(hops) == 0 {
			if line == 0 {
				return "", false
			}
			line--
			hops = forwardedLineHops(values[line])
		}
		hop := hops[len(hops)-1]
		hops = hops[:len(hops)-1]
		return hop, true
	}
}

// sourceAddrFromHeaders returns the client address derived from forwarding
// headers. ok is false when the TCP peer is not a trusted proxy or none of
// the headers is present, and the caller must use the TCP peer.
//
// The headers are consulted in the order X-Forwarded-For (unless disabled by
// _MINIO_API_XFF_HEADER=off), X-Real-IP, Forwarded; the first one present
// decides. X-Forwarded-For and Forwarded are walked from the right, skipping
// trusted proxies. X-Real-IP must hold exactly one address. Unparsable values
// are never used; the last verified hop (at worst the TCP peer) is returned.
func sourceAddrFromHeaders(r *http.Request) (netip.Addr, bool) {
	if trustedProxies.Load() == nil {
		return netip.Addr{}, false
	}
	peer, ok := peerAddr(r)
	if !ok || !isTrustedProxy(peer) {
		return netip.Addr{}, false
	}

	if enableXFFHeader {
		if vals := headerValues(r.Header, xForwardedFor); len(vals) > 0 {
			return walkHops(peer, xffHops(vals)), true
		}
	}
	if vals := headerValues(r.Header, xRealIP); len(vals) > 0 {
		if len(vals) != 1 {
			return peer, true
		}
		a, ok := parseNode(vals[0])
		if !ok {
			return peer, true
		}
		return a, true
	}
	if vals := headerValues(r.Header, forwarded); len(vals) > 0 {
		return walkHops(peer, forwardedHops(vals)), true
	}
	return netip.Addr{}, false
}

// GetSourceIPFromHeaders returns the client IP derived from the
// X-Forwarded-For, X-Real-IP and RFC7239 Forwarded headers (in that order).
// The headers are only honored when the TCP peer is a configured trusted
// proxy; otherwise, or when none is present, it returns "".
func GetSourceIPFromHeaders(r *http.Request) string {
	if a, ok := sourceAddrFromHeaders(r); ok {
		return a.String()
	}
	return ""
}

// GetSourceIPRaw retrieves the client IP, from forwarding headers when the
// TCP peer is a trusted proxy and from r.RemoteAddr otherwise. IPv6
// addresses are returned without brackets.
func GetSourceIPRaw(r *http.Request) string {
	if addr := GetSourceIPFromHeaders(r); addr != "" {
		return addr
	}

	// Default to remote address if headers not set or not trusted.
	addr := r.RemoteAddr
	raddr, _, _ := net.SplitHostPort(addr)
	if raddr == "" {
		return addr
	}
	return raddr
}

// GetSourceIP retrieves the client IP like GetSourceIPRaw; IPv6 addresses
// are returned in brackets.
func GetSourceIP(r *http.Request) string {
	addr := GetSourceIPRaw(r)
	if strings.ContainsRune(addr, ':') {
		return "[" + addr + "]"
	}
	return addr
}
