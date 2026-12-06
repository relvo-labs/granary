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

package openid

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v4"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/relvo-labs/granary/internal/arn"
)

type providerTestIDP struct {
	key      *rsa.PrivateKey
	server   *httptest.Server
	jwks     atomic.Value
	requests atomic.Int32
}

func newProviderTestIDP(t *testing.T, kid string) *providerTestIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &providerTestIDP{key: key}
	p.publish(t, kid, key)
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.requests.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write(p.jwks.Load().([]byte))
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *providerTestIDP) publish(t *testing.T, kid string, key *rsa.PrivateKey) {
	t.Helper()
	body, err := json.Marshal(map[string]any{"keys": []map[string]string{{
		"kty": "RSA", "kid": kid, "alg": "RS256",
		"n": b64url(key.N.Bytes()), "e": b64url(big.NewInt(int64(key.E)).Bytes()),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	p.jwks.Store(body)
}

func providerTestConfig(t *testing.T, providers map[arn.ARN]*providerTestIDP) *Config {
	t.Helper()
	cfg := &Config{
		Enabled:            true,
		pubKeys:            publicKeys{RWMutex: &sync.RWMutex{}, pkMap: map[arn.ARN]map[string]any{}},
		arnProviderCfgsMap: map[arn.ARN]*providerCfg{},
		closeRespFn:        func(rc io.ReadCloser) { rc.Close() },
	}
	for role, idp := range providers {
		u, err := xnet.ParseHTTPURL(idp.server.URL)
		if err != nil {
			t.Fatal(err)
		}
		p := &providerCfg{ClientID: role.String(), DiscoveryDoc: DiscoveryDoc{Issuer: idp.server.URL}}
		p.JWKS.URL = u
		cfg.arnProviderCfgsMap[role] = p
	}
	return cfg
}

func providerTestRole(t *testing.T, name string) arn.ARN {
	t.Helper()
	role, err := arn.NewIAMRoleARN(name, "")
	if err != nil {
		t.Fatal(err)
	}
	return role
}

func providerTestToken(t *testing.T, key *rsa.PrivateKey, kid string, role arn.ARN, issuer any) string {
	t.Helper()
	claims := jwtgo.MapClaims{"sub": "synthetic-user", "aud": role.String(), "exp": time.Now().Add(time.Hour).Unix(), "policy": "readwrite"}
	if issuer != nil {
		claims["iss"] = issuer
	}
	tok := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	token, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// CVE-2026-55802: even a token claiming A's issuer and audience must use A's key.
func TestValidateProviderKeyIsolation(t *testing.T) {
	a, b := newProviderTestIDP(t, "a-key"), newProviderTestIDP(t, "b-key")
	roleA, roleB := providerTestRole(t, "provider-a"), providerTestRole(t, "provider-b")
	cfg := providerTestConfig(t, map[arn.ARN]*providerTestIDP{roleA: a, roleB: b})
	for _, role := range []arn.ARN{roleA, roleB} {
		if err := cfg.PopulatePublicKey(role); err != nil {
			t.Fatal(err)
		}
	}
	for _, issuer := range []string{a.server.URL, b.server.URL} {
		token := providerTestToken(t, b.key, "b-key", roleA, issuer)
		if err := cfg.Validate(t.Context(), roleA, token, "", "", map[string]any{}); err == nil {
			t.Errorf("provider B key accepted for role A with issuer %q", issuer)
		}
	}
}

func TestValidateProviderSharedKid(t *testing.T) {
	a, b := newProviderTestIDP(t, "shared"), newProviderTestIDP(t, "shared")
	roleA, roleB := providerTestRole(t, "provider-a"), providerTestRole(t, "provider-b")
	cfg := providerTestConfig(t, map[arn.ARN]*providerTestIDP{roleA: a, roleB: b})
	for _, role := range []arn.ARN{roleA, roleB} {
		if err := cfg.PopulatePublicKey(role); err != nil {
			t.Fatal(err)
		}
	}
	// Clone is used when the configuration is handed to IAM.
	clone := cfg.Clone()
	for _, role := range []arn.ARN{roleA, roleB, roleA} {
		idp := map[arn.ARN]*providerTestIDP{roleA: a, roleB: b}[role]
		token := providerTestToken(t, idp.key, "shared", role, idp.server.URL)
		if err := clone.Validate(t.Context(), role, token, "", "", map[string]any{}); err != nil {
			t.Error(err)
		}
	}
	if a.requests.Load() != 1 || b.requests.Load() != 1 {
		t.Errorf("same kid overwrote another provider's key; JWKS requests A=%d B=%d", a.requests.Load(), b.requests.Load())
	}
	token := providerTestToken(t, b.key, "shared", roleA, a.server.URL)
	if err := clone.Validate(t.Context(), roleA, token, "", "", map[string]any{}); err == nil {
		t.Error("B key accepted with A issuer and shared kid")
	}
}

func TestValidateProviderIssuer(t *testing.T) {
	a := newProviderTestIDP(t, "a-key")
	for _, role := range []arn.ARN{DummyRoleARN, providerTestRole(t, "provider-a")} {
		cfg := providerTestConfig(t, map[arn.ARN]*providerTestIDP{role: a})
		issuer := "https://issuer.example.invalid/tenant"
		cfg.arnProviderCfgsMap[role].DiscoveryDoc.Issuer = issuer
		for _, tc := range []struct {
			name   string
			issuer any
			valid  bool
		}{
			{"exact", issuer, true},
			{"missing", nil, false},
			{"empty", "", false},
			{"wrong", "https://other.example.invalid/tenant", false},
			{"case", strings.ToUpper(issuer), false},
			{"encoded", "https://issuer.example.invalid/%74enant", false},
			{"trailing-slash", issuer + "/", false},
			{"multiple-slashes", issuer + "//", false},
			{"multi-value", []string{issuer, "https://other.example.invalid"}, false},
			{"number", 42, false},
		} {
			t.Run(role.ResourceID+"/"+tc.name, func(t *testing.T) {
				token := providerTestToken(t, a.key, "a-key", role, tc.issuer)
				claims := map[string]any{}
				err := cfg.Validate(t.Context(), role, token, "", "", claims)
				if (err == nil) != tc.valid {
					t.Errorf("valid=%v, error=%v", tc.valid, err)
				}
				if tc.valid && claims["policy"] != "readwrite" {
					t.Error("policy claim lost")
				}
			})
		}
	}
}

func TestValidateProviderKeyRotation(t *testing.T) {
	a, b := newProviderTestIDP(t, "old"), newProviderTestIDP(t, "old")
	for _, role := range []arn.ARN{DummyRoleARN, providerTestRole(t, "provider-a")} {
		roleB := providerTestRole(t, "provider-b")
		cfg := providerTestConfig(t, map[arn.ARN]*providerTestIDP{role: a, roleB: b})
		for _, r := range []arn.ARN{role, roleB} {
			if err := cfg.PopulatePublicKey(r); err != nil {
				t.Fatal(err)
			}
		}
		rotated, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		for _, kid := range []string{"new", "new"} {
			// Test a new kid, then replacement of a key while retaining its kid.
			a.publish(t, kid, rotated)
			token := providerTestToken(t, rotated, kid, role, a.server.URL)
			if err := cfg.Validate(t.Context(), role, token, "", "", map[string]any{}); err != nil {
				t.Fatal(err)
			}
			rotated, err = rsa.GenerateKey(rand.Reader, 2048)
			if err != nil {
				t.Fatal(err)
			}
		}
		before := b.requests.Load()
		token := providerTestToken(t, b.key, "old", roleB, b.server.URL)
		if err := cfg.Validate(t.Context(), roleB, token, "", "", map[string]any{}); err != nil {
			t.Fatal(err)
		}
		if b.requests.Load() != before {
			t.Error("refresh of A disturbed B")
		}
	}
}

func TestValidateProviderIssuerBeforeUserinfo(t *testing.T) {
	a := newProviderTestIDP(t, "a-key")
	role := DummyRoleARN
	cfg := providerTestConfig(t, map[arn.ARN]*providerTestIDP{role: a})
	var requests atomic.Int32
	userinfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		json.NewEncoder(w).Encode(map[string]string{"iss": a.server.URL, "policy": "readwrite"})
	}))
	defer userinfo.Close()
	cfg.arnProviderCfgsMap[role].ClaimUserinfo = true
	cfg.arnProviderCfgsMap[role].DiscoveryDoc.UserInfoEndpoint = userinfo.URL
	token := providerTestToken(t, a.key, "a-key", role, nil)
	if err := cfg.Validate(t.Context(), role, token, "synthetic-access-token", "", map[string]any{}); err == nil {
		t.Error("userinfo supplied missing token issuer")
	}
	if requests.Load() != 0 {
		t.Error("userinfo called before token issuer validation")
	}
}
