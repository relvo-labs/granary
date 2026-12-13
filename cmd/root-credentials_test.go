// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/api"
	"github.com/relvo-labs/granary/internal/kms"
)

// Issue #161: the root secret also signs internode (storage, peer, lock and
// grid) and STS tokens. With root API access turned off and no root
// credentials configured, the server used to start with the public default
// credentials, so anyone reaching the API port could mint internode tokens.

// Synthetic test-only values; not used by any deployment.
const (
	testStrongRootUser     = "granary-test-root"
	testStrongRootPassword = "test-only-root-secret-0123456789"
)

// setupRootCredentialBootstrap clears every source of root credentials and
// restores the process state touched by bootstrapRootCredentials.
func setupRootCredentialBootstrap(t *testing.T) {
	t.Helper()
	for _, key := range []string{
		config.EnvRootUser, config.EnvRootPassword,
		config.EnvAccessKey, config.EnvSecretKey,
		api.EnvAPIRootAccess,
	} {
		t.Setenv(key, "")
	}
	prevKMS, prevCred, prevViaEnv := GlobalKMS, globalActiveCred, globalCredViaEnv
	prevUser, prevPwd := globalServerCtxt.RootUser, globalServerCtxt.RootPwd
	t.Cleanup(func() {
		GlobalKMS, globalActiveCred, globalCredViaEnv = prevKMS, prevCred, prevViaEnv
		globalServerCtxt.RootUser, globalServerCtxt.RootPwd = prevUser, prevPwd
	})
	setupEmptyConfigDir(t)
	// Bootstrap runs before any root credential is active.
	GlobalKMS, globalActiveCred = nil, auth.Credentials{}
	globalServerCtxt.RootUser, globalServerCtxt.RootPwd = "", ""
}

func newTestBuiltinKMS(t *testing.T) *kms.KMS {
	t.Helper()
	k, err := kms.NewBuiltin("root-credentials-test-key", bytes.Repeat([]byte{0x2a}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// defaultCredentialTokenAccepted reports whether an internode token signed
// with the public default credentials authenticates when cred is active.
func defaultCredentialTokenAccepted(t *testing.T, cred auth.Credentials) bool {
	t.Helper()
	prev := globalActiveCred
	defer func() { globalActiveCred = prev }()
	globalActiveCred = cred
	token, err := authenticateNode(auth.DefaultAccessKey, auth.DefaultSecretKey)
	if err != nil {
		t.Fatal(err)
	}
	return validateStorageRequestToken(token) == nil
}

// rootAccessDisabledAtRuntime mirrors how the running server interprets
// MINIO_API_ROOT_ACCESS: only the exact value "on" keeps root access.
func rootAccessDisabledAtRuntime(t *testing.T) bool {
	t.Helper()
	cfg, err := api.LookupConfig(api.DefaultKVS.Clone())
	if err != nil {
		t.Fatal(err)
	}
	return !cfg.RootAccess
}

func assertRefusedDefaultRootCredentials(t *testing.T, cred auth.Credentials, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("startup accepted root credentials equal to the public defaults while root access is disabled (forged internode token accepted: %v)",
			defaultCredentialTokenAccepted(t, cred))
	}
	var cerr config.Err
	if !errors.As(err, &cerr) {
		t.Fatalf("expected a config.Err, got %T: %v", err, err)
	}
	msg := err.Error()
	for _, want := range []string{config.EnvRootUser, config.EnvRootPassword} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q does not mention %s", msg, want)
		}
	}
	if strings.Contains(msg, auth.DefaultSecretKey) {
		t.Errorf("error %q must not contain the secret value", msg)
	}
}

func TestBootstrapRootCredentialsRefusesDefaultsWhenRootDisabled(t *testing.T) {
	// Every value except the exact "on" turns root access off at runtime.
	for _, value := range []string{"off", "OFF", "Off", " off ", "false", "no", "0", "disable", "ON", "On"} {
		t.Run("MINIO_API_ROOT_ACCESS="+value, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			t.Setenv(api.EnvAPIRootAccess, value)
			if !rootAccessDisabledAtRuntime(t) {
				t.Fatalf("test assumption: %q must disable root access at runtime", value)
			}
			cred, err := bootstrapRootCredentials()
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}

func TestBootstrapRootCredentialsRefusesExplicitDefaultsWhenRootDisabled(t *testing.T) {
	cases := map[string][2]string{
		"root":   {config.EnvRootUser, config.EnvRootPassword},
		"legacy": {config.EnvAccessKey, config.EnvSecretKey},
	}
	for name, keys := range cases {
		t.Run(name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
			t.Setenv(keys[0], auth.DefaultAccessKey)
			t.Setenv(keys[1], auth.DefaultSecretKey)
			cred, err := bootstrapRootCredentials()
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}

func TestBootstrapRootCredentialsRefusesPartialEnvWhenRootDisabled(t *testing.T) {
	// A lone user or password is not a configured credential.
	for _, key := range []string{config.EnvRootUser, config.EnvRootPassword} {
		t.Run(key, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
			t.Setenv(key, testStrongRootPassword)
			cred, err := bootstrapRootCredentials()
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}

func TestBootstrapRootCredentialsRefusesWhenKMSNotDerivingRootDisabled(t *testing.T) {
	// KMS derivation is only attempted for the documented value "off";
	// other disabling values must not fall back to the defaults either.
	setupRootCredentialBootstrap(t)
	GlobalKMS = newTestBuiltinKMS(t)
	t.Setenv(api.EnvAPIRootAccess, "OFF")
	cred, err := bootstrapRootCredentials()
	assertRefusedDefaultRootCredentials(t, cred, err)
}

func TestBootstrapRootCredentialsRootEnabledKeepsDefaults(t *testing.T) {
	for _, value := range []string{"", config.EnableOn} {
		t.Run("MINIO_API_ROOT_ACCESS="+value, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			t.Setenv(api.EnvAPIRootAccess, value)
			cred, err := bootstrapRootCredentials()
			if err != nil {
				t.Fatalf("root access enabled must keep starting with default credentials: %v", err)
			}
			if !cred.Equal(auth.DefaultCredentials) {
				t.Fatalf("expected default credentials, got access key %q", cred.AccessKey)
			}
		})
	}
}

func TestBootstrapRootCredentialsRootDisabledWithConfiguredCredentials(t *testing.T) {
	cases := map[string]func(t *testing.T){
		"root env": func(t *testing.T) {
			t.Setenv(config.EnvRootUser, testStrongRootUser)
			t.Setenv(config.EnvRootPassword, testStrongRootPassword)
		},
		"legacy env": func(t *testing.T) {
			t.Setenv(config.EnvAccessKey, testStrongRootUser)
			t.Setenv(config.EnvSecretKey, testStrongRootPassword)
		},
		"config file": func(_ *testing.T) {
			globalServerCtxt.RootUser, globalServerCtxt.RootPwd = testStrongRootUser, testStrongRootPassword
		},
	}
	for name, configure := range cases {
		for _, value := range []string{config.EnableOff, "OFF"} {
			t.Run(name+"/"+value, func(t *testing.T) {
				setupRootCredentialBootstrap(t)
				t.Setenv(api.EnvAPIRootAccess, value)
				configure(t)
				cred, err := bootstrapRootCredentials()
				if err != nil {
					t.Fatalf("configured root credentials must start: %v", err)
				}
				if cred.AccessKey != testStrongRootUser || cred.SecretKey != testStrongRootPassword {
					t.Fatalf("unexpected root access key %q", cred.AccessKey)
				}
				if defaultCredentialTokenAccepted(t, cred) {
					t.Fatal("token signed with default credentials accepted")
				}
			})
		}
	}
}

func TestBootstrapRootCredentialsRootDisabledWithKMSDerivedCredentials(t *testing.T) {
	setupRootCredentialBootstrap(t)
	GlobalKMS = newTestBuiltinKMS(t)
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	cred, err := bootstrapRootCredentials()
	if err != nil {
		t.Fatalf("KMS derived root credentials must start: %v", err)
	}
	if !cred.IsValid() || cred.Equal(auth.DefaultCredentials) {
		t.Fatal("expected valid, non-default KMS derived credentials")
	}
	again, err := bootstrapRootCredentials()
	if err != nil || !again.Equal(cred) {
		t.Fatal("KMS derived credentials must be deterministic across nodes")
	}
	if defaultCredentialTokenAccepted(t, cred) {
		t.Fatal("token signed with default credentials accepted")
	}
}

func TestBootstrapRootCredentialsConfiguredCredentialsWinOverKMS(t *testing.T) {
	setupRootCredentialBootstrap(t)
	GlobalKMS = newTestBuiltinKMS(t)
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	t.Setenv(config.EnvRootUser, testStrongRootUser)
	t.Setenv(config.EnvRootPassword, testStrongRootPassword)
	cred, err := bootstrapRootCredentials()
	if err != nil || cred.AccessKey != testStrongRootUser {
		t.Fatalf("configured credentials must be used: %v", err)
	}
}

// Synthetic test-only legacy credentials, distinct from the env ones.
const (
	testLegacyRootUser     = "granary-legacy-root"
	testLegacyRootPassword = "test-only-legacy-secret-0123456789"
)

// writeLegacyConfigFile points the config directory at a temporary
// directory and writes a legacy (version 33) config file named name
// containing the given credential JSON object (omitted when empty).
func writeLegacyConfigFile(t *testing.T, name, credentialJSON string) {
	t.Helper()
	dir := t.TempDir()
	prevDir := globalConfigDir
	globalConfigDir = &ConfigDir{path: dir}
	t.Cleanup(func() { globalConfigDir = prevDir })
	body := `{"version":"33","region":"us-east-1"`
	if credentialJSON != "" {
		body += `,"credential":` + credentialJSON
	}
	body += "}"
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func legacyCredentialJSON(user, password string) string {
	return `{"accessKey":"` + user + `","secretKey":"` + password + `"}`
}

// setupEmptyConfigDir points the config directory at an empty directory
// so no legacy config file from the environment is picked up.
func setupEmptyConfigDir(t *testing.T) {
	t.Helper()
	prevDir := globalConfigDir
	globalConfigDir = &ConfigDir{path: t.TempDir()}
	t.Cleanup(func() { globalConfigDir = prevDir })
}

// assertBootstrapMatchesLegacyMigration checks that the credential chosen at
// bootstrap is the one readConfigWithoutMigrate later activates, and that
// internode tokens are signed and verified with it.
func assertBootstrapMatchesLegacyMigration(t *testing.T, cred auth.Credentials) {
	t.Helper()
	globalActiveCred = cred
	if _, err := readConfigWithoutMigrate(t.Context(), nil); err != nil {
		t.Fatalf("legacy config migration failed: %v", err)
	}
	if !globalActiveCred.Equal(cred) {
		t.Fatalf("bootstrap credential %q differs from the migrated credential %q", cred.AccessKey, globalActiveCred.AccessKey)
	}
	token, err := authenticateNode(cred.AccessKey, cred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateStorageRequestToken(token); err != nil {
		t.Fatalf("internode token signed with the bootstrap credential rejected: %v", err)
	}
	if defaultCredentialTokenAccepted(t, cred) {
		t.Fatal("token signed with default credentials accepted")
	}
}

func TestBootstrapRootCredentialsRootDisabledWithLegacyConfigCredentials(t *testing.T) {
	for _, name := range []string{minioConfigFile, minioConfigFile + ".deprecated"} {
		for _, value := range []string{config.EnableOff, "OFF"} {
			t.Run(name+"/"+value, func(t *testing.T) {
				setupRootCredentialBootstrap(t)
				writeLegacyConfigFile(t, name, legacyCredentialJSON(testLegacyRootUser, testLegacyRootPassword))
				t.Setenv(api.EnvAPIRootAccess, value)
				cred, err := bootstrapRootCredentials()
				if err != nil {
					t.Fatalf("legacy config credentials must start: %v", err)
				}
				if cred.AccessKey != testLegacyRootUser || cred.SecretKey != testLegacyRootPassword {
					t.Fatalf("expected the legacy config credential, got access key %q", cred.AccessKey)
				}
				assertBootstrapMatchesLegacyMigration(t, cred)
			})
		}
	}
}

func TestBootstrapRootCredentialsLegacyConfigWinsOverKMS(t *testing.T) {
	// readConfigWithoutMigrate replaces KMS derived credentials with the
	// legacy ones, so bootstrap must already use them.
	setupRootCredentialBootstrap(t)
	GlobalKMS = newTestBuiltinKMS(t)
	writeLegacyConfigFile(t, minioConfigFile, legacyCredentialJSON(testLegacyRootUser, testLegacyRootPassword))
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	cred, err := bootstrapRootCredentials()
	if err != nil || cred.AccessKey != testLegacyRootUser {
		t.Fatalf("expected the legacy config credential: %v", err)
	}
	assertBootstrapMatchesLegacyMigration(t, cred)
}

func TestBootstrapRootCredentialsEnvWinsOverLegacyConfig(t *testing.T) {
	setupRootCredentialBootstrap(t)
	writeLegacyConfigFile(t, minioConfigFile, legacyCredentialJSON(testLegacyRootUser, testLegacyRootPassword))
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	t.Setenv(config.EnvRootUser, testStrongRootUser)
	t.Setenv(config.EnvRootPassword, testStrongRootPassword)
	cred, err := bootstrapRootCredentials()
	if err != nil || cred.AccessKey != testStrongRootUser {
		t.Fatalf("env credentials must win over the legacy config: %v", err)
	}
	assertBootstrapMatchesLegacyMigration(t, cred)
}

func TestBootstrapRootCredentialsRootEnabledWithLegacyConfigCredentials(t *testing.T) {
	setupRootCredentialBootstrap(t)
	writeLegacyConfigFile(t, minioConfigFile, legacyCredentialJSON(testLegacyRootUser, testLegacyRootPassword))
	cred, err := bootstrapRootCredentials()
	if err != nil || cred.AccessKey != testLegacyRootUser {
		t.Fatalf("expected the legacy config credential: %v", err)
	}
	assertBootstrapMatchesLegacyMigration(t, cred)
}

func TestBootstrapRootCredentialsRefusesUnusableLegacyConfigWhenRootDisabled(t *testing.T) {
	cases := map[string]string{
		"default credential": legacyCredentialJSON(auth.DefaultAccessKey, auth.DefaultSecretKey),
		"no credential":      "",
		"short secret":       legacyCredentialJSON(testLegacyRootUser, "short"),
		"empty credential":   legacyCredentialJSON("", ""),
	}
	for name, credentialJSON := range cases {
		t.Run(name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			writeLegacyConfigFile(t, minioConfigFile, credentialJSON)
			t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
			cred, err := bootstrapRootCredentials()
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}

func TestBootstrapRootCredentialsRefusesCorruptLegacyConfigWhenRootDisabled(t *testing.T) {
	setupRootCredentialBootstrap(t)
	dir := t.TempDir()
	prevDir := globalConfigDir
	globalConfigDir = &ConfigDir{path: dir}
	t.Cleanup(func() { globalConfigDir = prevDir })
	if err := os.WriteFile(filepath.Join(dir, minioConfigFile), []byte(`{"version":"33","credential":`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
	cred, err := bootstrapRootCredentials()
	assertRefusedDefaultRootCredentials(t, cred, err)
}

func TestBootstrapRootCredentialsRefusesWhitespaceRootAccessEnv(t *testing.T) {
	// env.Get trims a non-empty value, so whitespace only reads as "" and
	// the runtime turns root access off.
	for _, value := range []string{" ", "\t", "\n", " \t\n "} {
		t.Run("MINIO_API_ROOT_ACCESS="+strings.NewReplacer(" ", "SP", "\t", "TAB", "\n", "LF").Replace(value), func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			t.Setenv(api.EnvAPIRootAccess, value)
			if !rootAccessDisabledAtRuntime(t) {
				t.Fatalf("test assumption: %q must disable root access at runtime", value)
			}
			cred, err := bootstrapRootCredentials()
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}

func TestBootstrapRootCredentialsRefusalMatchesRuntimeRootAccess(t *testing.T) {
	// With the stored root_access at its default ("on"), startup must
	// refuse the default credentials exactly when the runtime turns root
	// access off. The stored setting itself is tracked in issue #185.
	values := []string{"", " ", "\t", "\n", " \t\n ", "on", " on ", "\ton\n", "ON", "On", "off", "OFF", "true", "1", "enable", "0n"}
	for _, value := range append([]string{"<unset>"}, values...) {
		name := strings.NewReplacer(" ", "SP", "\t", "TAB", "\n", "LF").Replace(value)
		t.Run("MINIO_API_ROOT_ACCESS="+name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			if value == "<unset>" {
				os.Unsetenv(api.EnvAPIRootAccess)
			} else {
				t.Setenv(api.EnvAPIRootAccess, value)
			}
			disabled := rootAccessDisabledAtRuntime(t)
			cred, err := bootstrapRootCredentials()
			if disabled {
				assertRefusedDefaultRootCredentials(t, cred, err)
				return
			}
			if err != nil {
				t.Fatalf("root access is on at runtime, startup must not be refused: %v", err)
			}
			if cred.AccessKey != auth.DefaultAccessKey || cred.SecretKey != auth.DefaultSecretKey {
				t.Fatalf("expected the default credentials, got access key %q", cred.AccessKey)
			}
		})
	}
}

func TestBootstrapRootCredentialsRefusesLegacyDefaultKeysWithExtraFields(t *testing.T) {
	// Only the access and secret key sign and verify internode tokens, so
	// a session token or expiration must not hide the default key pair.
	cases := map[string]string{
		"session token": `{"accessKey":"` + auth.DefaultAccessKey + `","secretKey":"` + auth.DefaultSecretKey + `","sessionToken":"legacy-test-session-token"}`,
		"expiration":    `{"accessKey":"` + auth.DefaultAccessKey + `","secretKey":"` + auth.DefaultSecretKey + `","expiration":"2999-01-01T00:00:00Z"}`,
		"both":          `{"accessKey":"` + auth.DefaultAccessKey + `","secretKey":"` + auth.DefaultSecretKey + `","sessionToken":"legacy-test-session-token","expiration":"2999-01-01T00:00:00Z"}`,
	}
	for name, credentialJSON := range cases {
		t.Run(name, func(t *testing.T) {
			setupRootCredentialBootstrap(t)
			writeLegacyConfigFile(t, minioConfigFile, credentialJSON)
			t.Setenv(api.EnvAPIRootAccess, config.EnableOff)
			cred, err := bootstrapRootCredentials()
			if err == nil {
				// The legacy credential must at least be the one in effect.
				if cred.AccessKey != auth.DefaultAccessKey {
					t.Fatalf("unexpected access key %q", cred.AccessKey)
				}
			}
			assertRefusedDefaultRootCredentials(t, cred, err)
		})
	}
}
