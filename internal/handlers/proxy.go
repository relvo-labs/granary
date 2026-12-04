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

// ErrInvalidForwardingHeader is returned for a request from a trusted proxy
// whose deciding forwarding header cannot be parsed strictly. The client
// address cannot then be determined reliably, and using any other address
// instead, such as the proxy's, could satisfy or evade aws:SourceIp
// conditions, so the server rejects such requests (see CheckForwardingHeaders).
var ErrInvalidForwardingHeader = errors.New("forwarding header from a trusted proxy cannot be parsed")

// maxForwardedPairs bounds the parameters of one Forwarded element; RFC 7239
// defines four, and each may occur only once.
const maxForwardedPairs = 16

// hop is one entry of a forwarding chain. ok is false for entries that carry
// no address: empty list elements, "unknown", obfuscated identifiers and
// Forwarded elements without "for".
type hop struct {
	addr netip.Addr
	ok   bool
}

// walkHops walks a forwarding chain, as appended by successive proxies, from
// the right. Trusted proxies are skipped and the first address that is not a
// trusted proxy is the client. If every hop is trusted the leftmost is
// returned. A hop without an address ends the walk and the last verified hop
// (initially the TCP peer) is returned, since nothing further left can be
// attributed to a proxy; such hops are only valid when a proxy writes them
// (RFC 7239 "unknown" and obfuscated identifiers). Syntax errors never get
// here: the whole header is rejected.
func walkHops(peer netip.Addr, hops []hop) netip.Addr {
	last := peer
	for i := len(hops) - 1; i >= 0; i-- {
		h := hops[i]
		if !h.ok {
			return last
		}
		if !isTrustedProxy(h.addr) {
			return h.addr
		}
		last = h.addr
	}
	return last
}

// headerValues returns the non-empty values of all header lines named key.
func headerValues(h http.Header, key string) []string {
	var vals []string
	for _, v := range h.Values(key) {
		if trimOWS(v) != "" {
			vals = append(vals, v)
		}
	}
	return vals
}

// trimOWS removes RFC 7230 optional whitespace (spaces and tabs).
func trimOWS(s string) string {
	return strings.Trim(s, " \t")
}

// parseXFF parses all X-Forwarded-For header lines strictly. Entries are
// separated by commas; each must be an IP address (optionally with a port,
// IPv6 optionally in brackets), "unknown", or empty (an empty list element,
// which RFC 7230 asks recipients to accept). Anything else is an error.
func parseXFF(values []string) ([]hop, error) {
	var hops []hop
	for _, line := range values {
		for entry := range strings.SplitSeq(line, ",") {
			entry = trimOWS(entry)
			if entry == "" || strings.EqualFold(entry, "unknown") {
				hops = append(hops, hop{})
				continue
			}
			a, ok := parseNode(entry)
			if !ok {
				return nil, ErrInvalidForwardingHeader
			}
			hops = append(hops, hop{addr: a, ok: true})
		}
	}
	return hops, nil
}

// parseXRealIP parses X-Real-IP strictly: exactly one header line holding one
// IP address, optionally with a port.
func parseXRealIP(values []string) (netip.Addr, error) {
	if len(values) != 1 {
		return netip.Addr{}, ErrInvalidForwardingHeader
	}
	a, ok := parseNode(trimOWS(values[0]))
	if !ok {
		return netip.Addr{}, ErrInvalidForwardingHeader
	}
	return a, nil
}

func isTchar(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

// isUnquotedValueChar reports whether c may appear in an unquoted Forwarded
// value: a token character, or ':', '[' or ']', which RFC 7239 requires to be
// quoted but some proxies do not quote (for example a bare IPv6 address).
// None of them delimits elements, parameters or quoted strings.
func isUnquotedValueChar(c byte) bool {
	return isTchar(c) || c == ':' || c == '[' || c == ']'
}

// readForwardedValue reads a token or quoted-string value starting at s[i].
// It returns the unquoted value and the index after it.
func readForwardedValue(s string, i int) (string, int, bool) {
	n := len(s)
	if i < n && s[i] == '"' {
		var b strings.Builder
		for i++; i < n; i++ {
			c := s[i]
			switch {
			case c == '"':
				return b.String(), i + 1, true
			case c == '\\':
				// quoted-pair = "\" ( HTAB / SP / VCHAR / obs-text )
				if i+1 == n || (s[i+1] < ' ' && s[i+1] != '\t') || s[i+1] == 0x7f {
					return "", 0, false
				}
				i++
				b.WriteByte(s[i])
			case c == '\t' || c == ' ' || c >= 0x21 && c != 0x7f:
				// qdtext = HTAB / SP / %x21 / %x23-5B / %x5D-7E / obs-text
				b.WriteByte(c)
			default:
				return "", 0, false
			}
		}
		return "", 0, false // unterminated quoted-string
	}
	start := i
	for i < n && isUnquotedValueChar(s[i]) {
		i++
	}
	if i == start {
		return "", 0, false
	}
	return s[start:i], i, true
}

// isObfuscated reports whether s is an RFC 7239 obfnode or obfport:
// "_" 1*( ALPHA / DIGIT / "." / "_" / "-" ).
func isObfuscated(s string) bool {
	if len(s) < 2 || s[0] != '_' {
		return false
	}
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', c == '.', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// parseForwardedNode parses the value of a "for" parameter (RFC 7239
// section 6): an IP address with optional port (IPv6 in brackets; a bare
// IPv6 address is also accepted), "unknown" or an obfuscated identifier.
func parseForwardedNode(v string) (hop, error) {
	if a, ok := parseNode(v); ok {
		return hop{addr: a, ok: true}, nil
	}
	name, port := v, ""
	if strings.HasPrefix(v, "[") {
		end := strings.IndexByte(v, ']')
		if end < 0 {
			return hop{}, ErrInvalidForwardingHeader
		}
		name, port = v[:end+1], v[end+1:]
	} else if j := strings.IndexByte(v, ':'); j >= 0 {
		name, port = v[:j], v[j:]
	}
	if port != "" {
		p := port[1:]
		digits := len(p) >= 1 && len(p) <= 5 && strings.Trim(p, "0123456789") == ""
		if port[0] != ':' || (!digits && !isObfuscated(p)) {
			return hop{}, ErrInvalidForwardingHeader
		}
	}
	switch {
	case strings.EqualFold(name, "unknown") || isObfuscated(name):
		return hop{}, nil
	case strings.HasPrefix(name, "["):
		if a, err := netip.ParseAddr(name[1 : len(name)-1]); err == nil && a.Is6() {
			return hop{addr: normalizeAddr(a), ok: true}, nil
		}
	default:
		if a, err := netip.ParseAddr(name); err == nil && a.Is4() {
			return hop{addr: normalizeAddr(a), ok: true}, nil
		}
	}
	return hop{}, ErrInvalidForwardingHeader
}

// appendForwardedLine parses one Forwarded header line strictly, from left to
// right, and appends one hop per element:
//
//	Forwarded         = 1#forwarded-element
//	forwarded-element = [ forwarded-pair ] *( ";" [ forwarded-pair ] )
//	forwarded-pair    = token "=" value
//	value             = token / quoted-string
//
// Optional whitespace is allowed around "," and ";", and empty elements are
// accepted (RFC 7230 list rule) as hops without an address. A parameter may
// occur only once per element. Unterminated or stray quotes, invalid
// characters, missing values and invalid "for" nodes are errors.
func appendForwardedLine(hops []hop, s string) ([]hop, error) {
	i, n := 0, len(s)
	for {
		var (
			node   string
			hasFor bool
			keys   []string
		)
		for {
			i = skipOWS(s, i)
			if i < n && s[i] != ',' && s[i] != ';' {
				start := i
				for i < n && isTchar(s[i]) {
					i++
				}
				key := s[start:i]
				if key == "" || i == n || s[i] != '=' {
					return nil, ErrInvalidForwardingHeader
				}
				value, next, ok := readForwardedValue(s, i+1)
				if !ok || len(keys) == maxForwardedPairs {
					return nil, ErrInvalidForwardingHeader
				}
				for _, k := range keys {
					if strings.EqualFold(k, key) {
						return nil, ErrInvalidForwardingHeader
					}
				}
				keys = append(keys, key)
				if strings.EqualFold(key, "for") {
					node, hasFor = value, true
				}
				i = skipOWS(s, next)
			}
			if i == n || s[i] == ',' {
				break
			}
			if s[i] != ';' {
				return nil, ErrInvalidForwardingHeader
			}
			i++
		}
		h := hop{}
		if hasFor {
			var err error
			if h, err = parseForwardedNode(node); err != nil {
				return nil, err
			}
		}
		hops = append(hops, h)
		if i == n {
			return hops, nil
		}
		i++ // past ','
	}
}

func skipOWS(s string, i int) int {
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	return i
}

// parseForwarded parses all Forwarded header lines strictly, in order.
func parseForwarded(values []string) ([]hop, error) {
	var hops []hop
	for _, line := range values {
		var err error
		if hops, err = appendForwardedLine(hops, line); err != nil {
			return nil, err
		}
	}
	return hops, nil
}

// sourceAddrFromHeaders returns the client address derived from forwarding
// headers. ok is false when the TCP peer is not a trusted proxy or none of
// the headers is present, and the caller must use the TCP peer. err is
// ErrInvalidForwardingHeader when the peer is trusted but the deciding header
// cannot be parsed strictly.
//
// The headers are consulted in the order X-Forwarded-For (unless disabled by
// _MINIO_API_XFF_HEADER=off), X-Real-IP, Forwarded; the first one present
// decides and only that one is parsed. X-Forwarded-For and Forwarded are
// walked from the right, skipping trusted proxies (see walkHops). X-Real-IP
// must hold exactly one address.
func sourceAddrFromHeaders(r *http.Request) (addr netip.Addr, ok bool, err error) {
	if trustedProxies.Load() == nil {
		return netip.Addr{}, false, nil
	}
	peer, ok := peerAddr(r)
	if !ok || !isTrustedProxy(peer) {
		return netip.Addr{}, false, nil
	}

	if enableXFFHeader {
		if vals := headerValues(r.Header, xForwardedFor); len(vals) > 0 {
			hops, err := parseXFF(vals)
			if err != nil {
				return netip.Addr{}, false, err
			}
			return walkHops(peer, hops), true, nil
		}
	}
	if vals := headerValues(r.Header, xRealIP); len(vals) > 0 {
		a, err := parseXRealIP(vals)
		if err != nil {
			return netip.Addr{}, false, err
		}
		return a, true, nil
	}
	if vals := headerValues(r.Header, forwarded); len(vals) > 0 {
		hops, err := parseForwarded(vals)
		if err != nil {
			return netip.Addr{}, false, err
		}
		return walkHops(peer, hops), true, nil
	}
	return netip.Addr{}, false, nil
}

// CheckForwardingHeaders returns ErrInvalidForwardingHeader when the request
// comes from a trusted proxy and its deciding forwarding header cannot be
// parsed strictly. The server rejects such requests before any other
// processing. It returns nil when no proxy is trusted, the TCP peer is not
// trusted (the headers are then ignored) or the headers are valid.
func CheckForwardingHeaders(r *http.Request) error {
	_, _, err := sourceAddrFromHeaders(r)
	return err
}

// GetSourceIPFromHeaders returns the client IP derived from the
// X-Forwarded-For, X-Real-IP and RFC7239 Forwarded headers (in that order).
// The headers are only honored when the TCP peer is a configured trusted
// proxy. It returns "" when the peer is not trusted, none of the headers is
// present, or the deciding header is invalid; requests in the last case are
// rejected by the server (CheckForwardingHeaders) before authorization, so
// the TCP peer fallback of GetSourceIPRaw only reaches the trace and log
// records of that rejection.
func GetSourceIPFromHeaders(r *http.Request) string {
	if a, ok, err := sourceAddrFromHeaders(r); err == nil && ok {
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
