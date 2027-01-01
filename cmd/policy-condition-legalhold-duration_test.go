// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/pkg/v3/policy"
	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	"github.com/relvo-labs/granary/internal/config/identity/openid"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

func TestAPILegalHoldBodyCondition(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, conditionalAllow := range []bool{false, true} {
			for _, status := range []string{"ON", "OFF"} {
				statement := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				if conditionalAllow {
					statement = fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:object-lock-legal-hold":%q}}}`, bucket, status)
				} else {
					statement += fmt.Sprintf(`,{"Effect":"Deny","Action":"s3:PutObjectLegalHold","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:object-lock-legal-hold":%q}}}`, bucket, status)
				}
				setTaggingTestPolicy(t, bucket, user, statement)
				other := "OFF"
				if status == other {
					other = "ON"
				}
				for _, tc := range []struct {
					name, query string
					header      http.Header
				}{
					{name: "no-header"},
					{name: "matching-header", header: http.Header{xhttp.AmzObjectLockLegalHold: {status}}},
					{name: "opposite-header", header: http.Header{xhttp.AmzObjectLockLegalHold: {other}}},
					{name: "duplicate-header", header: http.Header{xhttp.AmzObjectLockLegalHold: {other, status}}},
					{name: "case-alias", header: http.Header{"object-lock-legal-hold": {other}}},
					{name: "encoded-alias", query: "&s3%3Aobject-lock-legal-hold=" + other},
					{name: "header-and-query", query: "&Object-Lock-Legal-Hold=" + other + "&object-lock-legal-hold=" + other, header: http.Header{xhttp.AmzObjectLockLegalHold: {other}}},
				} {
					for _, identity := range []auth.Credentials{user, auth.AnonymousCredentials} {
						if identity.AccessKey == "" && tc.name != "no-header" && tc.name != "opposite-header" {
							continue
						}
						t.Run(fmt.Sprintf("%s/allow=%t/%s/%s/signed=%t", instance, conditionalAllow, status, tc.name, identity.AccessKey != ""), func(t *testing.T) {
							object := fmt.Sprintf("legal-hold-%t-%s-%s-%t", conditionalAllow, status, tc.name, identity.AccessKey != "")
							repairTagFixture(t, obj, bucket, object, "test=value", true)
							body := "<LegalHold><Status>" + status + "</Status></LegalHold>"
							header := http.Header{}
							for k, values := range tc.header {
								for _, v := range values {
									header.Add(k, v)
								}
							}
							rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, object)+"?legal-hold"+tc.query, body, header, identity)
							want := http.StatusForbidden
							wantCode := "AccessDenied"
							stored := conditionalAllow
							if tc.name == "duplicate-header" { // not authenticated (#256)
								wantCode = "SignatureDoesNotMatch"
								stored = false
							}
							if stored {
								want = http.StatusOK
							}
							if rec.Code != want {
								t.Errorf("HTTP %d, want %d", rec.Code, want)
							}
							if want == http.StatusForbidden && apiErrorCode(t, rec) != wantCode {
								t.Errorf("expected %s", wantCode)
							}
							info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
							if err != nil {
								t.Fatal(err)
							}
							if got := info.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)]; stored && got != status || !stored && got != "" {
								t.Errorf("stored legal hold %q after allow=%t", got, conditionalAllow)
							}
						})
					}
				}
			}
		}
	}})
}

func TestDurationSecondsReservedCondition(t *testing.T) {
	for _, name := range []string{"DurationSeconds", "durationseconds", "DURATIONSECONDS", "Durationseconds", "svc:DurationSeconds", "sts:DurationSeconds", "SVC:DURATIONSECONDS", "STS:durationseconds", "Duration%53econds", "svc%3ADurationSeconds", "sts%3ADuration%53econds"} {
		for _, expiration := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/expiration=%t", name, expiration), func(t *testing.T) {
				r := conditionTestRequest(url.QueryEscape(name)+"=60&"+url.QueryEscape(name)+"=120", [][2]string{{name, "60"}, {name, "120"}})
				if err := r.ParseForm(); err != nil {
					t.Fatal(err)
				}
				values := getConditionValues(r, "", auth.Credentials{})
				var exp *time.Time
				if expiration {
					e := UTCNow().Add(10 * time.Hour)
					exp = &e
				}
				if err := addExpirationToCondValues(exp, values); err != nil {
					t.Fatal(err)
				}
				got := conditionLookup(values, condition.SVCDurationSeconds)
				if !expiration {
					if len(got) != 0 {
						t.Errorf("unlimited service account imported duration %q", got)
					}
				} else if len(got) != 1 || got[0] != "35999" && got[0] != "36000" {
					t.Errorf("service account duration %q, want server-computed duration", got)
				}
				for key := range values {
					if reservedConditionName(key) == "durationseconds" && key != "DurationSeconds" {
						t.Errorf("imported duration alias %q", key)
					}
				}
			})
		}
	}
}

func TestSTSConditionIssuedDuration(t *testing.T) {
	for _, query := range []string{"", "DurationSeconds=60", "DurationSeconds=60&DurationSeconds=7200&sts%3ADurationSeconds=60"} {
		t.Run(query, func(t *testing.T) {
			r := conditionTestRequest(query, [][2]string{{"DurationSeconds", "60"}})
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			expiration := UTCNow().Add(2 * time.Hour).Truncate(time.Second)
			values := getSTSConditionValues(r, "", auth.Credentials{Expiration: expiration})
			got := conditionLookup(values, condition.STSDurationSeconds)
			if len(got) != 1 || got[0] != "7200" && got[0] != "7199" {
				t.Errorf("STS duration %q, want issued credential duration", got)
			}
		})
	}
}

func setDurationTestPolicy(t *testing.T, user auth.Credentials, statements string) {
	t.Helper()
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[` + statements + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	const name = "duration-test-policy"
	if _, err = globalIAMSys.SetPolicy(t.Context(), name, *p); err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.PolicyDBSet(t.Context(), user.AccessKey, name, regUser, false); err != nil {
		t.Fatal(err)
	}
}

func TestAPIDurationSecondsConditions(t *testing.T) {
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	c := &check{t, suite.serverType}
	suite.SetUpSuite(c)
	defer suite.TearDownSuite(c)
	user := newTaggingTestUser(t)
	setDurationTestPolicy(t, user, `{"Effect":"Deny","Action":"admin:CreateServiceAccount","Condition":{"NumericGreaterThan":{"svc:DurationSeconds":"3600"}}},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}`)
	for _, tc := range []struct {
		name, query string
		header      http.Header
	}{
		{name: "plain"},
		{name: "header", header: http.Header{"Durationseconds": {"60"}}},
		{name: "header-case", header: http.Header{"DURATIONSECONDS": {"60"}}},
		{name: "query", query: "DurationSeconds=60"},
		{name: "unlimited-query", query: "DurationSeconds=7200"},
		{name: "unlimited-header", header: http.Header{"Durationseconds": {"7200"}}},
		{name: "duplicate-both", query: "DurationSeconds=60&DurationSeconds=120", header: http.Header{"Durationseconds": {"60", "120"}}},
		{name: "encoded-prefix", query: "svc%3ADuration%53econds=60&sts%3ADurationSeconds=60"},
	} {
		for _, duration := range []time.Duration{0, 30 * time.Minute, 2 * time.Hour} {
			t.Run(fmt.Sprintf("svc/%s/%s", tc.name, duration), func(t *testing.T) {
				create := madmin.AddServiceAccountReq{}
				if duration != 0 {
					expiration := UTCNow().Add(duration)
					create.Expiration = &expiration
				}
				body, err := json.Marshal(create)
				if err != nil {
					t.Fatal(err)
				}
				body, err = madmin.EncryptData(user.SecretKey, body)
				if err != nil {
					t.Fatal(err)
				}
				r := conditionTestRequest(tc.query, nil)
				for k, values := range tc.header {
					for _, v := range values {
						r.Header.Add(k, v)
					}
				}
				rec := existingTagsTestRequest(t, suite.testServer.Server.Config.Handler, http.MethodPut, "/minio/admin/v3/add-service-account?"+tc.query, string(body), r.Header, user)
				want := http.StatusOK
				if duration > time.Hour {
					want = http.StatusForbidden
				}
				if rec.Code != want {
					t.Fatalf("HTTP %d, want %d", rec.Code, want)
				}
				if rec.Code == http.StatusOK {
					data, err := madmin.DecryptData(user.SecretKey, rec.Body)
					if err != nil {
						t.Fatal(err)
					}
					var response madmin.AddServiceAccountResp
					if err = json.Unmarshal(data, &response); err != nil {
						t.Fatal(err)
					}
					stored, _, err := globalIAMSys.GetServiceAccount(t.Context(), response.Credentials.AccessKey)
					if err != nil {
						t.Fatal("created service account was not stored")
					}
					if duration == 0 {
						if !stored.Expiration.Equal(timeSentinel) {
							t.Error("unlimited service account gained an expiration")
						}
					} else if !stored.Expiration.Equal(create.Expiration.Truncate(time.Second)) {
						t.Error("stored expiration differs from the requested expiration")
					}
				}
			})
		}
	}

	// AssumeRole still issues the parsed/default/configured lifetime. Its policy
	// action does not support DurationSeconds; WebIdentity below exercises that
	// condition with the same credential expiration used in the response.
	for _, tc := range []struct{ name, requested, configured string }{
		{"explicit", "900", ""}, {"default", "", ""}, {"configured", "900", "2h"},
	} {
		t.Run("assume-role/"+tc.name, func(t *testing.T) {
			t.Setenv(config.EnvMinioStsDuration, tc.configured)
			form := url.Values{stsAction: {assumeRole}, stsVersion: {stsAPIVersion}, stsDurationSeconds: {tc.requested}}
			body := form.Encode()
			req, err := newTestRequest(http.MethodPost, suite.endPoint+"/", int64(len(body)), strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req = signer.SignV4STS(*req, user.AccessKey, user.SecretKey, globalSite.Region())
			rec := httptest.NewRecorder()
			suite.testServer.Server.Config.Handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("AssumeRole HTTP %d", rec.Code)
			}
			var response AssumeRoleResponse
			if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
				t.Fatal(err)
			}
			expected, err := openid.GetDefaultExpiration(tc.requested)
			if err != nil {
				t.Fatal(err)
			}
			remaining := time.Until(response.Result.Credentials.Expiration)
			if remaining > expected || remaining < expected-5*time.Second {
				t.Errorf("issued lifetime %s, want %s", remaining, expected)
			}
		})
	}

	idp := newSTSProviderIDP(t, "duration")
	settings := config.New()
	kvs := append(config.KVS(nil), openid.DefaultKVS...)
	kvs.Set(openid.ConfigURL, idp.server.URL+"/.well-known/openid-configuration")
	kvs.Set(openid.ClientID, idp.clientID)
	settings[config.IdentityOpenIDSubSys] = map[string]config.KVS{"_": kvs}
	cfg, err := openid.LookupConfig(settings, http.DefaultTransport, func(rc io.ReadCloser) { rc.Close() }, globalSite.Region())
	if err != nil {
		t.Fatal(err)
	}
	globalIAMSys.OpenIDConfig = cfg.Clone()
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Action":"sts:AssumeRoleWithWebIdentity","Condition":{"NumericGreaterThan":{"sts:DurationSeconds":"1800"}}},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::*"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.SetPolicy(t.Context(), "readwrite", *p); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, requested, configured, query string
		want                               int
	}{
		{name: "explicit-allowed", requested: "900", want: http.StatusOK},
		{name: "explicit-denied", requested: "3600", want: http.StatusForbidden},
		{name: "token-expiry-denied", want: http.StatusForbidden},
		{name: "configured-denied", requested: "900", configured: "2h", want: http.StatusForbidden},
		{name: "duplicate-denied", requested: "3600", query: "&DurationSeconds=900&sts%3ADurationSeconds=900", want: http.StatusForbidden},
	} {
		t.Run("web-identity/"+tc.name, func(t *testing.T) {
			t.Setenv(config.EnvMinioStsDuration, tc.configured)
			form := url.Values{stsAction: {webIdentity}, stsVersion: {stsAPIVersion}, stsWebIdentityToken: {idp.token(t, idp.clientID, idp.server.URL)}}
			if tc.requested != "" {
				form.Set(stsDurationSeconds, tc.requested)
			}
			req := httptest.NewRequest(http.MethodPost, "/?"+form.Encode()+tc.query, nil)
			req.Header.Add("DurationSeconds", "900")
			rec := httptest.NewRecorder()
			suite.testServer.Server.Config.Handler.ServeHTTP(rec, req)
			if rec.Code != tc.want {
				t.Fatalf("WebIdentity HTTP %d, want %d", rec.Code, tc.want)
			}
			if rec.Code == http.StatusOK {
				var response AssumeRoleWithWebIdentityResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
					t.Fatal(err)
				}
				req.Form = req.URL.Query()
				values := getSTSConditionValues(req, "", auth.Credentials{Expiration: response.Result.Credentials.Expiration})
				got := values["DurationSeconds"]
				if len(got) != 1 {
					t.Fatal("missing issued duration condition")
				}
				seconds, err := strconv.Atoi(got[0])
				if err != nil || seconds > 900 || seconds < 895 {
					t.Errorf("issued/condition duration %d: %v", seconds, err)
				}
			}
		})
	}
}
