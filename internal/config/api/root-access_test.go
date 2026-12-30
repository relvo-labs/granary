// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package api

import (
	"os"
	"testing"

	"github.com/relvo-labs/granary/internal/config"
)

// RootAccessEnabled is shared with the #161 startup check; it must keep
// matching the RootAccess value LookupConfig applies at runtime.
func TestRootAccessEnabledMatchesLookupConfig(t *testing.T) {
	envValues := []string{"<unset>", "", " ", "\t", "\n", "on", " on ", "ON", "off", "OFF", "true", "0n"}
	for _, stored := range []string{config.EnableOn, config.EnableOff, "OFF", ""} {
		for _, value := range envValues {
			t.Run("stored="+stored+"/env="+value, func(t *testing.T) {
				if value == "<unset>" {
					t.Setenv(EnvAPIRootAccess, "")
					os.Unsetenv(EnvAPIRootAccess)
				} else {
					t.Setenv(EnvAPIRootAccess, value)
				}
				kvs := DefaultKVS.Clone()
				kvs.Set(apiRootAccess, stored)
				cfg, err := LookupConfig(kvs)
				if err != nil {
					t.Fatal(err)
				}
				if got := RootAccessEnabled(stored); got != cfg.RootAccess {
					t.Fatalf("RootAccessEnabled(%q) = %v, LookupConfig RootAccess = %v", stored, got, cfg.RootAccess)
				}
			})
		}
	}
}
