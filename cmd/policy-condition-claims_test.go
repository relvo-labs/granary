// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	xnet "github.com/minio/pkg/v3/net"
	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	polplugin "github.com/relvo-labs/granary/internal/config/policy/plugin"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const claimsTestValue = "value-of-the-claim"

// identityTestKeys are the condition keys that claims of an identity supply.
var identityTestKeys = append([]condition.KeyName{
	condition.AWSUsername, condition.AWSGroups,
	condition.LDAPUser, condition.LDAPUsername, condition.LDAPGroups,
}, condition.JWTKeys...)

// claimsTestKeys are all other condition keys: the server or the request
// supplies them (#241).
func claimsTestKeys() (keys []condition.Key) {
	for _, name := range condition.AllSupportedKeys {
		if slices.Contains(identityTestKeys, name) {
			continue
		}
		variable := ""
		if name == condition.ExistingObjectTag || name == condition.RequestObjectTag {
			variable = "test"
		}
		keys = append(keys, condition.NewKey(name, variable))
	}
	return keys
}

// claimsTestNames are the claim names that could supply the condition key.
func claimsTestNames(key condition.Key) []string {
	name, full := key.Name(), key.String()
	names := []string{
		name, strings.ToLower(name), strings.ToUpper(name), http.CanonicalHeaderKey(name),
		full, strings.ToLower(full), strings.ToUpper(full), url.QueryEscape(full), fmt.Sprintf("%%%x%s", name[0], name[1:]),
		"ldap" + name, "ldap" + strings.ToUpper(name), "ldap" + full,
	}
	for _, namespace := range []string{"aws", "s3", "jwt", "ldap", "sts", "svc"} {
		names = append(names, namespace+":"+name)
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// claimsTestValueFor returns a value for a claim that a condition on key accepts.
func claimsTestValueFor(key condition.Key) string {
	switch {
	case key.Is(condition.S3XAmzCopySource):
		return "bucket/" + claimsTestValue
	case key.Is(condition.S3XAmzMetadataDirective):
		return "COPY"
	case key.Is(condition.S3XAmzServerSideEncryption), key.Is(condition.S3XAmzServerSideEncryptionCustomerAlgorithm):
		return "AES256"
	}
	return claimsTestValue
}

// claimsTestRequest supplies a value for all conditions that a request can set.
func claimsTestRequest(presigned bool) *http.Request {
	r := httptest.NewRequest(http.MethodPut, "http://localhost/bucket/object?prefix=public/&delimiter=/&max-keys=10&versionId="+versionIDTestTarget, nil)
	r.Header.Set("Referer", "referer")
	r.Header.Set("User-Agent", "agent")
	for name, value := range map[string]string{
		xhttp.AmzCopySource:                            "bucket/source",
		xhttp.AmzMetadataDirective:                     "REPLACE",
		xhttp.AmzServerSideEncryption:                  "aws:kms",
		xhttp.AmzServerSideEncryptionKmsID:             "key",
		xhttp.AmzServerSideEncryptionCustomerAlgorithm: "AES256",
		xhttp.AmzStorageClass:                          "STANDARD",
		xhttp.AmzObjectLockMode:                        "GOVERNANCE",
		xhttp.AmzObjectLockRetainUntilDate:             "2040-01-01T00:00:00.000Z",
		xhttp.AmzObjectLockLegalHold:                   "ON",
		xhttp.AmzContentSha256:                         emptySHA256,
	} {
		r.Header.Set(name, value)
	}
	if presigned {
		r.URL.RawQuery += "&" + xhttp.AmzCredential + "=c"
	} else {
		r.Header.Set(xhttp.Authorization, signV4Algorithm)
	}
	setExistingObjectTags(r, "test=stored")
	setRequestObjectTags(r, "test=new")
	return r
}

// No claim supplies, replaces or hides a condition value of the server or the
// request, under any spelling of its name. The conditions compared here are
// also the ones that an external authorization plugin receives.
func TestPolicyConditionsNotFromClaims(t *testing.T) {
	functions := func(t *testing.T, operator string, key condition.Key, value string) condition.Functions {
		t.Helper()
		data, err := json.Marshal(map[string]any{operator: map[string]string{key.String(): value}})
		if err != nil {
			t.Fatal(err)
		}
		var f condition.Functions
		if err = json.Unmarshal(data, &f); err != nil {
			t.Fatal(err)
		}
		return f
	}
	for requestName, request := range map[string]func() *http.Request{
		"all-values":           func() *http.Request { return claimsTestRequest(false) },
		"all-values-presigned": func() *http.Request { return claimsTestRequest(true) },
		"no-values": func() *http.Request {
			return httptest.NewRequest(http.MethodGet, "http://localhost/bucket/object", nil)
		},
	} {
		values := func(claims map[string]any) map[string][]string {
			got := getConditionValues(request(), "region", auth.Credentials{AccessKey: "user", Claims: claims})
			for _, key := range []string{"CurrentTime", "EpochTime"} {
				if len(got[key]) != 1 || got[key][0] == claimsTestValue {
					t.Errorf("%s = %q", key, got[key])
				}
				delete(got, key) // differs between calls
			}
			return got
		}
		want := values(map[string]any{"unrelated": "value"})
		for _, key := range claimsTestKeys() {
			value := claimsTestValueFor(key)
			current := getValuesForTest(want, key)
			for _, claim := range claimsTestNames(key) {
				t.Run(requestName+"/"+key.String()+"/"+claim, func(t *testing.T) {
					got := values(map[string]any{"unrelated": "value", claim: value})
					if !reflect.DeepEqual(got, want) {
						for name := range got {
							if !reflect.DeepEqual(got[name], want[name]) {
								t.Errorf("claim sets %q = %q, want %q", name, got[name], want[name])
							}
						}
						for name := range want {
							if _, ok := got[name]; !ok {
								t.Errorf("claim removes %q", name)
							}
						}
					}
					if key.Is(condition.AWSCurrentTime) || key.Is(condition.AWSEpochTime) {
						return
					}
					// An Allow must not match the value of the claim, nor a Deny
					// be avoided because the value differs or is present.
					if !slices.Contains(current, value) && functions(t, "StringEquals", key, value).Evaluate(got) {
						t.Error("the value of the claim satisfies StringEquals")
					}
					if len(current) == 0 {
						if !functions(t, "Null", key, "true").Evaluate(got) {
							t.Error("the claim makes the key present")
						}
					} else if !functions(t, "StringEquals", key, current[0]).Evaluate(got) {
						t.Errorf("the claim hides the value %q", current[0])
					}
				})
			}
		}
	}
}

// getValuesForTest looks up key in the order of minio/pkg.
func getValuesForTest(values map[string][]string, key condition.Key) []string {
	if got, ok := values[http.CanonicalHeaderKey(key.Name())]; ok {
		return got
	}
	return values[key.Name()]
}

// Claims still supply jwt:*, ldap:*, aws:username and aws:groups, and names
// that are no condition keys, like before.
func TestPolicyConditionsFromIdentityClaims(t *testing.T) {
	groups := []any{"claim-group", "other-group"}
	for _, tc := range []struct {
		name   string
		claims map[string]any
		want   map[string][]string // by name in the conditions
	}{
		{"none", nil, map[string][]string{"username": {"parent"}, "groups": {"group"}, "userid": {"parent"}, "principaltype": {"User"}, "user": nil}},
		{"username", map[string]any{"username": "claim"}, map[string][]string{"username": {"claim"}, "groups": {"group"}, "userid": {"parent"}, "principaltype": {"AssumedRole"}}},
		{"username-case", map[string]any{"UserName": "claim"}, map[string][]string{"username": {"claim"}}},
		{"groups", map[string]any{"groups": groups}, map[string][]string{"groups": {"claim-group", "other-group"}}},
		{"group", map[string]any{"groups": "claim-group"}, map[string][]string{"groups": {"claim-group"}}},
		{"ldap", map[string]any{ldapUser: "dn", ldapActualUser: "actual", ldapUserN: "login", ldapAttribPrefix + "mail": "a@b"}, map[string][]string{
			"user": {"dn"}, "username": {"login"}, "groups": {"group"}, "userid": {"parent"}, "actualuser": {"actual"}, "attrib_mail": {"a@b"},
		}},
		{"alias", map[string]any{"aws:username": "a", "jwt:sub": "b", "ldap:user": "c"}, map[string][]string{
			"aws:username": {"a"}, "jwt:sub": {"b"}, ":user": {"c"}, "username": {"parent"}, "sub": nil, "user": nil,
		}},
		{"other", map[string]any{"department": "sales", "https://example.com/Role": "admin"}, map[string][]string{
			"department": {"sales"}, "https://example.com/role": {"admin"},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := claimsTestRequest(false)
			r.Header.Set("Username", "header")
			got := getConditionValues(r, "", auth.Credentials{
				AccessKey: "derived", SessionToken: "token", Expiration: UTCNow().AddDate(0, 0, 1), ParentUser: "parent", Groups: []string{"group"}, Claims: tc.claims,
			})
			for name, want := range tc.want {
				if !reflect.DeepEqual(got[name], want) {
					t.Errorf("%s = %q, want %q", name, got[name], want)
				}
			}
		})
	}
	for _, key := range condition.JWTKeys {
		if key == condition.JWTGroups {
			continue
		}
		got := getConditionValues(claimsTestRequest(false), "", auth.Credentials{AccessKey: "user", Claims: map[string]any{key.Name(): claimsTestValue}})
		if values := getValuesForTest(got, key.ToKey()); !slices.Equal(values, []string{claimsTestValue}) {
			t.Errorf("%s = %q", key, values)
		}
	}
}

// Requests of STS credentials and service accounts whose claims have the name
// of a condition are authorized with the value of the request, by the built-in
// policies and by an external authorization plugin.
func TestAPIPolicyConditionsNotFromClaims(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPolicyConditionsNotFromClaims})
}

func testAPIPolicyConditionsNotFromClaims(_ ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	zipListTestEnableKMS(t)
	objectLockTestBucket(bucket, true)
	user := newTaggingTestUser(t)
	list := getListObjectsV1URL("", bucket, "", "", "")
	put := getPutObjectURL("", bucket, "object")
	for _, tc := range []struct {
		key              condition.KeyName
		action           string
		method, target   string
		header           http.Header
		selected, unlike string // values of the request and of the claim
	}{
		{key: condition.S3Prefix, action: "s3:ListBucket", method: http.MethodGet, target: list + "?prefix=private/", selected: "private/", unlike: "public/"},
		{key: condition.S3Delimiter, action: "s3:ListBucket", method: http.MethodGet, target: list + "?delimiter=-", selected: "-", unlike: "/"},
		{key: condition.S3MaxKeys, action: "s3:ListBucket", method: http.MethodGet, target: list + "?max-keys=20", selected: "20", unlike: "10"},
		{key: condition.S3SignatureVersion, action: "s3:PutObject", method: http.MethodPut, target: put, selected: signV4Algorithm, unlike: signV2Algorithm},
		{key: condition.S3XAmzContentSha256, action: "s3:PutObject", method: http.MethodPut, target: put, selected: getSHA256Hash(nil), unlike: unsignedPayload},
		{key: condition.S3XAmzServerSideEncryption, action: "s3:PutObject", method: http.MethodPut, target: put, unlike: "aws:kms"},
		{key: condition.S3XAmzServerSideEncryption, action: "s3:PutObject", method: http.MethodPut, target: put, header: http.Header{xhttp.AmzServerSideEncryption: {"AES256"}}, selected: "AES256", unlike: "aws:kms"},
		{key: condition.S3XAmzServerSideEncryptionAwsKmsKeyID, action: "s3:PutObject", method: http.MethodPut, target: put, unlike: "key"},
		{key: condition.S3ObjectLockLegalHold, action: "s3:PutObject", method: http.MethodPut, target: put, unlike: "ON"},
		{key: condition.S3ObjectLockMode, action: "s3:PutObject", method: http.MethodPut, target: put, unlike: "GOVERNANCE"},
		{key: condition.AWSPrincipalType, action: "s3:PutObject", method: http.MethodPut, target: put, selected: "AssumedRole", unlike: "Account"},
		{key: condition.AWSUserID, action: "s3:PutObject", method: http.MethodPut, target: put, selected: user.AccessKey, unlike: "other-user"},
	} {
		statement := func(effect, operator, value string) string {
			resources := fmt.Sprintf(`["arn:aws:s3:::%[1]s","arn:aws:s3:::%[1]s/*"]`, bucket)
			if operator == "" {
				return fmt.Sprintf(`{"Effect":%q,"Action":%q,"Resource":%s}`, effect, tc.action, resources)
			}
			return fmt.Sprintf(`{"Effect":%q,"Action":%q,"Resource":%s,"Condition":{%q:{%q:%q}}}`, effect, tc.action, resources, operator, tc.key, value)
		}
		denySelected := statement("Deny", "StringEquals", tc.selected)
		if tc.selected == "" {
			denySelected = statement("Deny", "Null", "true")
		}
		for policyName, policy := range map[string]struct {
			statements string
			want       int
		}{
			"allow-claim":    {statement("Allow", "StringEquals", tc.unlike), http.StatusForbidden},
			"deny-request":   {statement("Allow", "", "") + "," + denySelected, http.StatusForbidden},
			"deny-claim":     {statement("Allow", "", "") + "," + statement("Deny", "StringEquals", tc.unlike), http.StatusOK},
			"allow-anything": {statement("Allow", "", ""), http.StatusOK},
		} {
			setTaggingTestPolicy(t, bucket, user, policy.statements)
			for _, claim := range []string{"unrelated", tc.key.Name(), "ldap" + strings.ToUpper(tc.key.Name()), string(tc.key)} {
				for kind, cred := range map[string]auth.Credentials{
					"sts":             versionIDTestSTS(t, user, map[string]any{claim: tc.unlike}),
					"service-account": versionIDTestServiceAccount(t, user, map[string]any{claim: tc.unlike}),
				} {
					t.Run(strings.Join([]string{instance, string(tc.key), "request=" + tc.selected, policyName, claim, kind}, "/"), func(t *testing.T) {
						header := tc.header.Clone()
						if header == nil {
							header = http.Header{}
						}
						if cred.SessionToken != "" {
							header.Set(xhttp.AmzSecurityToken, cred.SessionToken)
						}
						rec := existingTagsTestRequest(t, router, tc.method, tc.target, "", header, cred)
						if rec.Code != policy.want {
							t.Errorf("HTTP %d %s, want %d", rec.Code, rec.Body, policy.want)
						}
					})
				}
			}
		}
	}

	// The conditions an external authorization plugin receives.
	var conditions map[string][]string
	plugin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Input struct {
				Conditions map[string][]string `json:"conditions"`
				Claims     map[string]any      `json:"claims"`
			} `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		conditions = body.Input.Conditions
		if body.Input.Claims["custom"] != "custom" {
			t.Errorf("claims %v", body.Input.Claims)
		}
		fmt.Fprint(w, `{"result":true}`)
	}))
	defer plugin.Close()
	endpoint, err := xnet.ParseHTTPURL(plugin.URL)
	if err != nil {
		t.Fatal(err)
	}
	previous := newGlobalAuthZPluginFn()
	setGlobalAuthZPlugin(polplugin.New(polplugin.Args{
		URL: endpoint, Transport: plugin.Client().Transport,
		CloseRespFn: func(body io.ReadCloser) { body.Close() },
	}))
	defer setGlobalAuthZPlugin(previous)
	for _, key := range claimsTestKeys() {
		t.Run(instance+"/plugin/"+key.String(), func(t *testing.T) {
			claims := map[string]any{"custom": "custom", "preferred_username": "login", "aws:username": "alias"}
			for _, claim := range claimsTestNames(key) {
				claims[claim] = claimsTestValue
			}
			sts := versionIDTestSTS(t, user, claims)
			conditions = nil
			rec := existingTagsTestRequest(t, router, http.MethodGet, list+"?prefix=private/", "", http.Header{xhttp.AmzSecurityToken: {sts.SessionToken}}, sts)
			if rec.Code != http.StatusOK {
				t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
			}
			for name, want := range map[string]string{
				"prefix": "private/", "userid": user.AccessKey, "principaltype": "AssumedRole", "username": user.AccessKey, "signatureversion": signV4Algorithm,
				"custom": "custom", "preferred_username": "login", "aws:username": "alias",
			} {
				if !slices.Equal(conditions[name], []string{want}) {
					t.Errorf("%s = %q, want %q", name, conditions[name], want)
				}
			}
			for name, values := range conditions {
				if slices.Contains(values, claimsTestValue) {
					t.Errorf("claim sets %q", name)
				}
			}
		})
	}
}
