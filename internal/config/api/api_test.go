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

package api

import (
	"slices"
	"testing"

	"github.com/relvo-labs/granary/internal/config"
)

func prefixStrings(cfg Config) []string {
	var s []string
	for _, p := range cfg.TrustedUpstreamProxies {
		s = append(s, p.String())
	}
	return s
}

func TestLookupConfigTrustedUpstreamProxies(t *testing.T) {
	t.Setenv(EnvAPITrustedUpstreamProxies, "")

	kvsWith := func(v string) config.KVS {
		kvs := DefaultKVS.Clone()
		kvs.Set(apiTrustedUpstreamProxies, v)
		return kvs
	}

	// Default: no trusted proxy.
	cfg, err := LookupConfig(DefaultKVS.Clone())
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.TrustedUpstreamProxies) != 0 {
		t.Fatalf("default trusted proxies = %v, want none", prefixStrings(cfg))
	}

	// Stored config.
	cfg, err = LookupConfig(kvsWith("10.0.0.0/8, fd00::/8,127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := prefixStrings(cfg), []string{"10.0.0.0/8", "fd00::/8", "127.0.0.1/32"}; !slices.Equal(got, want) {
		t.Fatalf("trusted proxies = %q, want %q", got, want)
	}

	// Explicit none.
	cfg, err = LookupConfig(kvsWith("-"))
	if err != nil || len(cfg.TrustedUpstreamProxies) != 0 {
		t.Fatalf(`"-": got %v, %v; want none`, prefixStrings(cfg), err)
	}

	// Invalid stored values are rejected without trusting anything and
	// without dropping the other settings.
	for _, v := range []string{"10.0.0.0/33", "10.0.0.0/8,", "*", "proxy.example", "10.0.0.0/8 fd00::/8"} {
		cfg, err = LookupConfig(kvsWith(v))
		if err == nil {
			t.Errorf("%q: expected an error", v)
		}
		if len(cfg.TrustedUpstreamProxies) != 0 {
			t.Errorf("%q: trusted proxies = %v after an error, want none", v, prefixStrings(cfg))
		}
		if cfg.ListQuorum != "strict" || cfg.ReplicationMaxWorkers != 500 {
			t.Errorf("%q: other settings were not applied: %+v", v, cfg)
		}
	}

	// The environment variable overrides the stored config.
	t.Setenv(EnvAPITrustedUpstreamProxies, "192.0.2.0/24")
	cfg, err = LookupConfig(kvsWith("10.0.0.0/8"))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := prefixStrings(cfg), []string{"192.0.2.0/24"}; !slices.Equal(got, want) {
		t.Fatalf("env trusted proxies = %q, want %q", got, want)
	}

	t.Setenv(EnvAPITrustedUpstreamProxies, "not-a-cidr")
	cfg, err = LookupConfig(kvsWith("10.0.0.0/8"))
	if err == nil || len(cfg.TrustedUpstreamProxies) != 0 {
		t.Fatalf("invalid env: got %v, %v; want error and none", prefixStrings(cfg), err)
	}
}

func TestTrustedUpstreamProxiesHelp(t *testing.T) {
	if _, ok := DefaultKVS.Lookup(apiTrustedUpstreamProxies); !ok {
		t.Fatalf("%s missing from DefaultKVS", apiTrustedUpstreamProxies)
	}
	if _, ok := Help.Lookup(apiTrustedUpstreamProxies); !ok {
		t.Fatalf("%s missing from Help", apiTrustedUpstreamProxies)
	}
}
