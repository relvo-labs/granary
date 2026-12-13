// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"github.com/minio/pkg/v3/env"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/api"
)

// bootstrapRootCredentials resolves the root credentials used at startup:
// explicitly configured credentials first, then KMS derived credentials when
// root access is turned off, and finally the built-in default credentials.
// It refuses the default credentials when MINIO_API_ROOT_ACCESS turns root
// access off (issue #161).
func bootstrapRootCredentials() (auth.Credentials, error) {
	cred := loadRootCredentials()
	if !cred.IsValid() && (env.Get(api.EnvAPIRootAccess, config.EnableOn) == config.EnableOff) {
		// Generate KMS based credentials if root access is disabled
		// and no ENV is set.
		cred = autoGenerateRootCredentials()
	}

	if !cred.IsValid() {
		cred = auth.DefaultCredentials
	}
	if err := validateRootCredentialsPolicy(cred, rootAccessDisabledByEnv()); err != nil {
		return auth.Credentials{}, err
	}
	return cred, nil
}

// validateRootCredentialsForConfig refuses the default root credentials when
// the loaded server configuration, including MINIO_API_ROOT_ACCESS, turns
// root access off.
func validateRootCredentialsForConfig(cred auth.Credentials, s config.Config) error {
	return validateRootCredentialsPolicy(cred, rootAccessDisabledByConfig(s))
}

// validateRootCredentialsPolicy rejects the public default root credentials
// while root API access is disabled. The root secret also signs internode
// (storage, peer, lock, grid) and STS tokens, so the defaults would let
// anyone reaching the API port mint tokens the cluster accepts. With root
// access enabled the defaults keep starting with a warning.
func validateRootCredentialsPolicy(cred auth.Credentials, rootAccessDisabled bool) error {
	if rootAccessDisabled && cred.Equal(auth.DefaultCredentials) {
		return config.ErrRootAccessDisabledDefaultCredentials(nil)
	}
	return nil
}

// rootAccessDisabledByEnv reports whether MINIO_API_ROOT_ACCESS turns root
// access off. Like api.LookupConfig, any value other than "on" disables it.
func rootAccessDisabledByEnv() bool {
	v := env.Get(api.EnvAPIRootAccess, "")
	return v != "" && v != config.EnableOn
}

// rootAccessDisabledByConfig reports whether the 'api' configuration in s
// (with MINIO_API_ROOT_ACCESS taking precedence) turns root access off. When
// the api configuration is missing or invalid only the environment is used.
func rootAccessDisabledByConfig(s config.Config) bool {
	kvs, ok := s[config.APISubSys][config.Default]
	if !ok {
		return rootAccessDisabledByEnv()
	}
	cfg, err := api.LookupConfig(kvs)
	if err != nil {
		return rootAccessDisabledByEnv()
	}
	return !cfg.RootAccess
}
