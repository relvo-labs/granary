// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"crypto/subtle"

	"github.com/minio/pkg/v3/env"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/api"
)

// bootstrapRootCredentials resolves the root credentials used at startup:
// explicitly configured credentials first, then credentials from a local
// legacy config file, then KMS derived credentials when root access is
// turned off, and finally the built-in default credentials. It refuses the
// default credentials when MINIO_API_ROOT_ACCESS turns root access off
// (issue #161).
func bootstrapRootCredentials() (auth.Credentials, error) {
	cred := loadRootCredentials()
	if !cred.IsValid() {
		// readConfigWithoutMigrate activates these after the config is
		// loaded, replacing KMS derived or default credentials; use them
		// from the start so the internode token matches.
		cred = loadLegacyConfigRootCredentials()
	}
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

// loadLegacyConfigRootCredentials returns the valid root credentials of the
// local legacy config file that readConfigWithoutMigrate reads, if any.
// Legacy configs kept only in the backend can't be read before the server
// serves internode requests; validateLegacyRootCredentialsChange checks them
// when they are applied.
func loadLegacyConfigRootCredentials() auth.Credentials {
	cfg := &serverConfigV33{}
	data, err := loadLegacyLocalServerConfig(cfg)
	if err != nil || len(data) == 0 || !cfg.Credential.IsValid() {
		return auth.Credentials{}
	}
	return cfg.Credential
}

// validateRootCredentialsPolicy rejects the public default root key pair
// while root API access is disabled. The root secret also signs internode
// (storage, peer, lock, grid) and STS tokens, so the defaults would let
// anyone reaching the API port mint tokens the cluster accepts. With root
// access enabled the defaults keep starting with a warning.
func validateRootCredentialsPolicy(cred auth.Credentials, rootAccessDisabled bool) error {
	if rootAccessDisabled && isDefaultRootKeyPair(cred) {
		return config.ErrRootAccessDisabledDefaultCredentials(nil)
	}
	return nil
}

// validateLegacyRootCredentialsChange is called before readConfigWithoutMigrate
// replaces the active root credentials with those of a legacy config. While
// MINIO_API_ROOT_ACCESS turns root access off, the key pair resolved at
// bootstrap must stay in effect: globalNodeAuthToken is signed with it and
// internode requests are already being served, so a later change could only
// bring back the default key pair or leave signing and verification
// inconsistent.
func validateLegacyRootCredentialsChange(active, legacy auth.Credentials) error {
	if !rootAccessDisabledByEnv() {
		return nil
	}
	if isDefaultRootKeyPair(legacy) {
		return config.ErrRootAccessDisabledDefaultCredentials(nil)
	}
	if sameRootKeyPair(active, legacy) {
		return nil
	}
	return config.ErrRootAccessDisabledLateRootCredentials(nil)
}

// rootAccessDisabledByEnv reports whether MINIO_API_ROOT_ACCESS turns root
// access off whatever the stored root_access setting is, using the same
// rule as the running server (api.LookupConfig).
func rootAccessDisabledByEnv() bool {
	return !api.RootAccessEnabled(config.EnableOn)
}

// isDefaultRootKeyPair reports whether cred uses the public default access
// and secret key. Only this pair signs and verifies internode and STS
// tokens, so other fields such as a session token are ignored.
func isDefaultRootKeyPair(cred auth.Credentials) bool {
	return sameRootKeyPair(cred, auth.DefaultCredentials)
}

// sameRootKeyPair compares the access and secret key of a and b.
func sameRootKeyPair(a, b auth.Credentials) bool {
	return a.AccessKey == b.AccessKey &&
		subtle.ConstantTimeCompare([]byte(a.SecretKey), []byte(b.SecretKey)) == 1
}
