// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"path"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/api"
	"github.com/relvo-labs/granary/internal/logger"
)

// Issue #161: credentials from a legacy (version 33) config stored only in
// the backend are activated by readConfigWithoutMigrate after the server
// already serves internode requests with the credentials resolved at
// bootstrap. While MINIO_API_ROOT_ACCESS turns root access off, that change
// must not bring back the default key pair nor leave globalNodeAuthToken
// signed with other credentials than the ones internode requests are
// verified with.

type testFatalExit struct{}

// runCapturingFatal runs fn and reports whether it called logger.Fatal.
func runCapturingFatal(t *testing.T, fn func()) (fatal bool) {
	t.Helper()
	prev := logger.ExitFunc
	logger.ExitFunc = func(int) { panic(testFatalExit{}) }
	defer func() {
		logger.ExitFunc = prev
		if r := recover(); r != nil {
			if _, ok := r.(testFatalExit); !ok {
				panic(r)
			}
			fatal = true
		}
	}()
	fn()
	return false
}

// newBackendLegacyConfigObjectLayer returns an object layer whose backend
// holds a legacy (version 33) config.json with the given credential JSON.
func newBackendLegacyConfigObjectLayer(t *testing.T, credentialJSON string) ObjectLayer {
	t.Helper()
	dirs, err := getRandomDisks(1)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { removeRoots(dirs) })
	obj, _, err := initObjectLayer(t.Context(), mustGetPoolEndpoints(0, dirs...))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { obj.Shutdown(t.Context()) })
	data := []byte(`{"version":"33","region":"us-east-1","credential":` + credentialJSON + `}`)
	if err := saveConfig(t.Context(), obj, path.Join(minioConfigPrefix, minioConfigFile), data); err != nil {
		t.Fatal(err)
	}
	return obj
}

// bootstrapForMigrationTest runs the startup credential resolution and
// installs its result like serverMain does.
func bootstrapForMigrationTest(t *testing.T) auth.Credentials {
	t.Helper()
	prevToken := globalNodeAuthToken
	t.Cleanup(func() { globalNodeAuthToken = prevToken })
	cred, err := bootstrapRootCredentials()
	if err != nil {
		t.Fatalf("bootstrap refused: %v", err)
	}
	globalNodeAuthToken, err = authenticateNode(cred.AccessKey, cred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	globalActiveCred = cred
	return cred
}

// assertNodeTokenConsistent checks that this node's internode token is
// accepted by its own verifier and that the default key pair is not.
func assertNodeTokenConsistent(t *testing.T) {
	t.Helper()
	if err := validateStorageRequestToken(globalNodeAuthToken); err != nil {
		t.Fatalf("globalNodeAuthToken no longer verifies against the active credentials: %v", err)
	}
	if defaultCredentialTokenAccepted(t, globalActiveCred) {
		t.Fatal("token signed with default credentials accepted")
	}
}

func TestLegacyBackendCredentialsWithKMSRootDisabled(t *testing.T) {
	cases := map[string]string{
		"default keys":               legacyCredentialJSON(auth.DefaultAccessKey, auth.DefaultSecretKey),
		"default keys with session":  `{"accessKey":"` + auth.DefaultAccessKey + `","secretKey":"` + auth.DefaultSecretKey + `","sessionToken":"legacy-test-session-token"}`,
		"non-default keys":           legacyCredentialJSON(testLegacyRootUser, testLegacyRootPassword),
		"non-default keys with exp.": `{"accessKey":"` + testLegacyRootUser + `","secretKey":"` + testLegacyRootPassword + `","expiration":"2999-01-01T00:00:00Z"}`,
	}
	for name, credentialJSON := range cases {
		t.Run(name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			GlobalKMS = newTestBuiltinKMS(t)
			t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
			obj := newBackendLegacyConfigObjectLayer(t, credentialJSON)
			kmsCred := bootstrapForMigrationTest(t)

			fatal := runCapturingFatal(t, func() {
				if _, err := readConfigWithoutMigrate(t.Context(), obj); err != nil {
					t.Errorf("readConfigWithoutMigrate: %v", err)
				}
			})
			if !fatal {
				t.Errorf("startup continued after the legacy backend config replaced the bootstrap credentials (active access key %q, default keys: %v)",
					globalActiveCred.AccessKey, globalActiveCred.AccessKey == auth.DefaultAccessKey && globalActiveCred.SecretKey == auth.DefaultSecretKey)
			}
			if globalActiveCred.AccessKey != kmsCred.AccessKey || globalActiveCred.SecretKey != kmsCred.SecretKey {
				t.Errorf("active credentials changed after bootstrap")
			}
			assertNodeTokenConsistent(t)
		})
	}
}

func TestLegacyBackendCredentialsKeepEnvCredentialsRootDisabled(t *testing.T) {
	setupRootCredentialBootstrap(t)
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	t.Setenv(config.EnvRootUser, testStrongRootUser)
	t.Setenv(config.EnvRootPassword, testStrongRootPassword)
	obj := newBackendLegacyConfigObjectLayer(t, legacyCredentialJSON(auth.DefaultAccessKey, auth.DefaultSecretKey))
	bootstrapForMigrationTest(t)
	fatal := runCapturingFatal(t, func() {
		if _, err := readConfigWithoutMigrate(t.Context(), obj); err != nil {
			t.Errorf("readConfigWithoutMigrate: %v", err)
		}
	})
	if fatal || globalActiveCred.AccessKey != testStrongRootUser {
		t.Fatalf("env credentials must stay in effect (fatal %v, access key %q)", fatal, globalActiveCred.AccessKey)
	}
	assertNodeTokenConsistent(t)
}

func TestLegacyBackendCredentialsRootEnabledUnchanged(t *testing.T) {
	// Root access on keeps the existing migration behavior.
	cases := map[string]auth.Credentials{
		"default keys":     auth.DefaultCredentials,
		"non-default keys": {AccessKey: testLegacyRootUser, SecretKey: testLegacyRootPassword},
	}
	for name, want := range cases {
		t.Run(name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			obj := newBackendLegacyConfigObjectLayer(t, legacyCredentialJSON(want.AccessKey, want.SecretKey))
			bootstrapForMigrationTest(t)
			fatal := runCapturingFatal(t, func() {
				if _, err := readConfigWithoutMigrate(t.Context(), obj); err != nil {
					t.Errorf("readConfigWithoutMigrate: %v", err)
				}
			})
			if fatal {
				t.Fatal("root access on must not refuse legacy backend credentials")
			}
			if globalActiveCred.AccessKey != want.AccessKey || globalActiveCred.SecretKey != want.SecretKey {
				t.Fatalf("expected the legacy backend credential, got access key %q", globalActiveCred.AccessKey)
			}
		})
	}
}
