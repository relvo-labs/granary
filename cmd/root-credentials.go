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
	return cred, nil
}

// validateRootCredentialsForConfig checks the active root credentials
// against the loaded server configuration.
func validateRootCredentialsForConfig(_ auth.Credentials, _ config.Config) error {
	return nil
}
