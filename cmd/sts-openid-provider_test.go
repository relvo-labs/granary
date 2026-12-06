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

package cmd

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	jwtgo "github.com/golang-jwt/jwt/v4"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/identity/openid"
)

type stsProviderIDP struct {
	key           *rsa.PrivateKey
	server        *httptest.Server
	kid, clientID string
}

func newSTSProviderIDP(t *testing.T, name string) *stsProviderIDP {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &stsProviderIDP{key: key, kid: name + "-key", clientID: name + "-client"}
	p.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/.well-known/openid-configuration" {
			json.NewEncoder(w).Encode(map[string]string{"issuer": p.server.URL, "jwks_uri": p.server.URL + "/keys"})
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": p.kid, "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(key.E)).Bytes()),
		}}})
	}))
	t.Cleanup(p.server.Close)
	return p
}

func (p *stsProviderIDP) token(t *testing.T, audience string, issuer any) string {
	t.Helper()
	claims := jwtgo.MapClaims{"sub": "synthetic-user", "aud": audience, "exp": time.Now().Add(time.Hour).Unix(), "policy": "readwrite"}
	if issuer != nil {
		claims["iss"] = issuer
	}
	tok := jwtgo.NewWithClaims(jwtgo.SigningMethodRS256, claims)
	tok.Header["kid"] = p.kid
	token, err := tok.SignedString(p.key)
	if err != nil {
		t.Fatal(err)
	}
	return token
}

// Exercise the real STS router using local discovery/JWKS servers and local IAM.
// No external IdP, credentials or service is needed.
func TestSTSOpenIDProviderBinding(t *testing.T) {
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	c := &check{t, suite.serverType}
	suite.SetUpSuite(c)
	defer suite.TearDownSuite(c)
	a, b := newSTSProviderIDP(t, "provider-a"), newSTSProviderIDP(t, "provider-b")
	for _, claimBased := range []bool{false, true} {
		mode := "role-policy"
		if claimBased {
			mode = "claim-policy"
		}
		t.Run(mode, func(t *testing.T) {
			// Check both a single provider and a multi-provider deployment.
			for _, multi := range []bool{false, true} {
				settings := config.New()
				settings[config.IdentityOpenIDSubSys] = map[string]config.KVS{}
				providers := []*stsProviderIDP{a}
				if multi {
					providers = append(providers, b)
				}
				for _, p := range providers {
					kvs := append(config.KVS(nil), openid.DefaultKVS...)
					kvs.Set(openid.ConfigURL, p.server.URL+"/.well-known/openid-configuration")
					kvs.Set(openid.ClientID, p.clientID)
					if !claimBased || p != a {
						kvs.Set(openid.RolePolicy, "readwrite")
					}
					settings[config.IdentityOpenIDSubSys][p.clientID] = kvs
				}
				cfg, err := openid.LookupConfig(settings, http.DefaultTransport, func(rc io.ReadCloser) { rc.Close() }, globalSite.Region())
				if err != nil {
					t.Fatal(err)
				}
				globalIAMSys.OpenIDConfig = cfg.Clone()
				globalIAMSys.rolesMap = cfg.GetRoleInfo()
				role := ""
				if !claimBased {
					info, err := cfg.GetConfigInfo(settings, a.clientID)
					if err != nil {
						t.Fatal(err)
					}
					for _, kv := range info {
						if kv.Key == "roleARN" {
							role = kv.Value
						}
					}
					if role == "" {
						t.Fatal("missing A role ARN")
					}
				}
				good := a.token(t, a.clientID, a.server.URL)
				bad := b.token(t, a.clientID, b.server.URL)
				tests := []struct {
					name, token, query string
					duplicate          bool
					valid              bool
				}{
					{name: "valid", token: good, valid: true},
					{name: "issuer-mismatch", token: a.token(t, a.clientID, b.server.URL)},
					{name: "issuer-missing", token: a.token(t, a.clientID, nil)},
					{name: "other-provider-key", token: bad},
					{name: "other-provider-key-claimed-A-issuer", token: b.token(t, a.clientID, a.server.URL)},
					{name: "duplicate-token-query", token: bad, query: "WebIdentityToken=" + url.QueryEscape(bad) + "&WebIdentityToken=" + url.QueryEscape(good)},
					{name: "encoded-query", token: bad, query: "%57ebIdentityToken=" + url.QueryEscape(bad)},
					{name: "case-query-and-multi-value-header", token: bad, query: "WebIdentityToken=" + url.QueryEscape(bad) + "&webidentitytoken=" + url.QueryEscape(good)},
					{name: "duplicate-token-form", token: bad, duplicate: true},
				}
				for _, tc := range tests {
					label := "single/"
					if multi {
						label = "multiple/"
					}
					t.Run(label+tc.name, func(t *testing.T) {
						form := url.Values{"Action": {webIdentity}, "Version": {stsAPIVersion}, stsWebIdentityToken: {tc.token}}
						if role != "" {
							form.Set(stsRoleArn, role)
						}
						if tc.duplicate {
							form.Add(stsWebIdentityToken, good)
						}
						query := tc.query
						if query != "" {
							query = "Action=" + webIdentity + "&Version=" + stsAPIVersion + "&" + query
							form.Del(stsWebIdentityToken)
						}
						req, err := http.NewRequest(http.MethodPost, suite.endPoint+"/?"+query, strings.NewReader(form.Encode()))
						if err != nil {
							t.Fatal(err)
						}
						req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
						req.Header["X-Openid-Issuer"] = []string{a.server.URL, b.server.URL}
						resp, err := suite.TestSuiteCommon.client.Do(req)
						if err != nil {
							t.Fatal(err)
						}
						defer resp.Body.Close()
						body, err := io.ReadAll(resp.Body)
						if err != nil {
							t.Fatal(err)
						}
						if tc.valid {
							var result AssumeRoleWithWebIdentityResponse
							if err := xml.Unmarshal(body, &result); err != nil {
								t.Fatal(err)
							}
							if resp.StatusCode != http.StatusOK || result.Result.Credentials.AccessKey == "" {
								t.Fatalf("valid token rejected: status=%d", resp.StatusCode)
							}
							return
						}
						if resp.StatusCode == http.StatusOK {
							t.Fatal("invalid token accepted and STS credentials issued")
						}
						var result STSErrorResponse
						if err := xml.Unmarshal(body, &result); err != nil {
							t.Fatal(err)
						}
						if resp.StatusCode != http.StatusBadRequest || result.Error.Code != "InvalidParameterValue" {
							t.Errorf("invalid token accepted or wrong rejection: status=%d code=%s", resp.StatusCode, result.Error.Code)
						}
					})
				}
			}
		})
	}
}
