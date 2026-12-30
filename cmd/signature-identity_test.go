// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3/logger/audit"
	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/mux"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/event"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
	loggerhttp "github.com/relvo-labs/granary/internal/logger/target/http"
	"github.com/relvo-labs/granary/internal/pubsub"
)

// The account whose signature was verified must be the one that is authorized,
// audited and reported in events.

func identityTestSTS(t *testing.T, parent auth.Credentials) auth.Credentials {
	t.Helper()
	secret, err := getTokenSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	cred, err := auth.GetNewCredentialsWithMetadata(map[string]any{
		expClaim: UTCNow().Add(time.Hour).Unix(), parentClaim: parent.AccessKey,
	}, secret)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = parent.AccessKey
	if _, err = globalIAMSys.SetTempUser(t.Context(), cred.AccessKey, cred, ""); err != nil {
		t.Fatal(err)
	}
	return cred
}

// identityTestServiceAccount returns the credentials as a client sees them,
// that is without the internal session token.
func identityTestServiceAccount(t *testing.T, parent auth.Credentials, expires bool) auth.Credentials {
	t.Helper()
	var opts newServiceAccountOpts
	if expires {
		expiration := UTCNow().Add(time.Hour)
		opts.expiration = &expiration
	}
	cred, _, err := globalIAMSys.NewServiceAccount(t.Context(), parent.AccessKey, nil, opts)
	if err != nil {
		t.Fatal(err)
	}
	cred.SessionToken = ""
	return cred
}

var identityTestModes = []string{"signed-v2", "presigned-v2", "signed-v4", "presigned-v4"}

// identityTestRequest signs with the pinned minio-go, including the session
// token of temporary credentials.
func identityTestRequest(t *testing.T, mode, method, target, body string, header http.Header, cred auth.Credentials) *http.Request {
	t.Helper()
	r, err := newTestRequest(method, target, int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		r.Header[k] = v
	}
	if strings.HasSuffix(mode, "v2") && cred.SessionToken != "" {
		r.Header.Set(xhttp.AmzSecurityToken, cred.SessionToken)
	}
	switch mode {
	case "signed-v4":
		return signer.SignV4(*r, cred.AccessKey, cred.SecretKey, cred.SessionToken, globalSite.Region())
	case "presigned-v4":
		r.Header.Del(xhttp.AmzContentSha256)
		return signer.PreSignV4(*r, cred.AccessKey, cred.SecretKey, cred.SessionToken, globalSite.Region(), 600)
	case "signed-v2":
		return signer.SignV2(*r, cred.AccessKey, cred.SecretKey, false)
	case "presigned-v2":
		r = signer.PreSignV2(*r, cred.AccessKey, cred.SecretKey, 600, false)
		r.Header.Del(xhttp.Expires) // left behind by the signer, not part of the URL
		return r
	}
	t.Fatalf("unknown mode %q", mode)
	return nil
}

// identityTestParse returns r as the server's middleware hands it to handlers.
func identityTestParse(t *testing.T, r *http.Request, extra ...string) *http.Request {
	t.Helper()
	var parsed *http.Request
	minioHeaderDo(t, http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		getRequestAuthType(r)
		parsed = r
	}), r, extra...)
	return parsed
}

type identityTestRewrite struct {
	name    string
	rewrite func(query string) string
}

// ambiguousV2Queries changes the authentication parameters of a presigned V2
// query so that they no longer name exactly one account, signature and expiry.
func ambiguousV2Queries(signed, other string) []identityTestRewrite {
	const name = "AWSAccessKeyId"
	key := name + "=" + url.QueryEscape(other)
	hide := func(param string) func(string) string {
		return func(q string) string { return strings.Replace(q, param+"=", param+"%3D", 1) }
	}
	first := func(param string) func(string) string { return func(q string) string { return param + "&" + q } }
	rewrites := []identityTestRewrite{
		{"account-first", first(key)},
		{"account-last", addQuery(key)},
		{"account-around", func(q string) string { return key + "&" + q + "&" + key }},
		{"account-encoded-name", first("%41WSAccessKeyId=" + url.QueryEscape(other))},
		{"account-encoded-separator", addQuery(strings.Replace(key, "=", "%3D", 1))},
		{"account-signed-encoded", func(q string) string { return key + "&" + hide(name)(q) }},
		{"account-only-encoded", hide(name)},
		{"account-lower-case", addQuery("awsaccesskeyid=" + url.QueryEscape(other))},
		{"account-upper-case-first", first("AWSACCESSKEYID=" + url.QueryEscape(other))},
		{"account-lower-case-encoded", addQuery("awsaccesskeyid%3D" + url.QueryEscape(other))},
		{"account-empty-first", first(name + "=")},
		{"account-empty-last", addQuery(name + "=")},
		{"account-same", addQuery(name + "=" + url.QueryEscape(signed))},
	}
	for _, param := range []string{"Signature", "Expires"} {
		value := func(q string) string {
			values, _ := url.ParseQuery(q)
			return url.QueryEscape(values.Get(param))
		}
		rewrites = append(rewrites,
			identityTestRewrite{param + "-same", func(q string) string { return q + "&" + param + "=" + value(q) }},
			identityTestRewrite{param + "-first", first(param + "=1")},
			identityTestRewrite{param + "-empty-first", first(param + "=")},
			identityTestRewrite{param + "-encoded", hide(param)},
			identityTestRewrite{param + "-signed-encoded", func(q string) string { return param + "=" + value(q) + "&" + hide(param)(q) }},
			identityTestRewrite{param + "-lower-case", addQuery(strings.ToLower(param) + "=1")},
		)
	}
	return rewrites
}

// Verification and the identity used afterwards accept and reject the same
// presigned V2 requests.
func TestPresignedV2AuthParameters(t *testing.T) {
	minioHeadersTestConfig(t)
	cred := globalActiveCred
	check := func(name string, rewrite func(string) string, valid bool) {
		for _, method := range []string{http.MethodGet, http.MethodPut, http.MethodPost, http.MethodDelete} {
			t.Run(name+"/"+method, func(t *testing.T) {
				r := identityTestParse(t, presignV2Query(t, method, "/bucket/object?uploadId=1", "", nil, cred, rewrite))
				got, _, idErr := getReqAccessKeyV2(r)
				if code := isReqAuthenticatedV2(r); (code == ErrNone) != valid {
					t.Errorf("verification: %s", niceError(code))
				}
				if (idErr == ErrNone) != valid || valid && got.AccessKey != cred.AccessKey {
					t.Errorf("identity %q: %s", got.AccessKey, niceError(idErr))
				}
			})
		}
	}
	check("unmodified", nil, true)
	check("reordered", func(q string) string {
		params := strings.Split(q, "&")
		slices.Reverse(params)
		return strings.Join(params, "&")
	}, true)
	for _, tc := range ambiguousV2Queries(cred.AccessKey, "another-account") {
		check(tc.name, tc.rewrite, false)
	}
}

type identityTestOperation struct {
	name, method, target, body string
	header                     http.Header
}

func identityTestOperations(bucket string) []identityTestOperation {
	const body = `<Delete><Object><Key>private</Key></Object></Delete>`
	return []identityTestOperation{
		{name: "get", method: http.MethodGet, target: getGetObjectURL("", bucket, "private")},
		{name: "put", method: http.MethodPut, target: getPutObjectURL("", bucket, "new"), body: "changed"},
		{name: "overwrite", method: http.MethodPut, target: getPutObjectURL("", bucket, "private"), body: "changed"},
		{name: "delete", method: http.MethodDelete, target: getDeleteObjectURL("", bucket, "private")},
		{name: "list", method: http.MethodGet, target: getListObjectsV1URL("", bucket, "", "1000", "")},
		{
			name: "multi-delete", method: http.MethodPost, target: getMultiDeleteObjectURL("", bucket), body: body,
			header: http.Header{"Content-Md5": {getMD5HashBase64([]byte(body))}},
		},
	}
}

// identityTestDenied checks that a request was denied without returning data.
// A multi-delete reports errors per object in a successful response.
func identityTestDenied(t *testing.T, operation string, rec *httptest.ResponseRecorder) {
	t.Helper()
	body := rec.Body.String()
	if rec.Code < http.StatusBadRequest &&
		(operation != "multi-delete" || !strings.Contains(body, "<Error>") || strings.Contains(body, "<Deleted>")) {
		t.Errorf("HTTP %d %.200q, want an error", rec.Code, body)
	}
	if strings.Contains(body, "secret-content") || strings.Contains(body, "<ListBucketResult") {
		t.Errorf("HTTP %d returned data: %.200q", rec.Code, body)
	}
}

func identityTestObject(t *testing.T, obj ObjectLayer, bucket string) {
	t.Helper()
	minioHeaderVersioning(bucket, nil)
	const content = "secret-content"
	if _, err := obj.PutObject(t.Context(), bucket, "private",
		mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
}

func TestAPIPresignedV2SingleIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		identityTestObject(t, obj, bucket)
		user := newSSEReplTestUser(t, bucket, "s3:*")
		weak := newSSEReplTestUser(t, bucket, "s3:GetBucketLocation")
		want := minioHeaderVersions(t, obj, bucket, "")
		others := map[string]auth.Credentials{
			"root":                     root,
			"user":                     user,
			"root-service-account":     identityTestServiceAccount(t, root, false),
			"user-service-account":     identityTestServiceAccount(t, user, false),
			"expiring-service-account": identityTestServiceAccount(t, user, true),
			"sts":                      identityTestSTS(t, user),
		}
		for signerName, cred := range map[string]auth.Credentials{
			"user": weak, "sts": identityTestSTS(t, weak), "service-account": identityTestServiceAccount(t, weak, false),
		} {
			for _, op := range identityTestOperations(bucket) {
				rewrites := map[string][]identityTestRewrite{"none": {{"unmodified", nil}}}
				for name, other := range others {
					rewrites[name] = append(ambiguousV2Queries(cred.AccessKey, other.AccessKey),
						identityTestRewrite{"account-replaced", func(q string) string {
							return strings.Replace(q, url.QueryEscape(cred.AccessKey), url.QueryEscape(other.AccessKey), 1)
						}},
						identityTestRewrite{"account-in-value", addQuery("unknown=1%26AWSAccessKeyId%3D" + other.AccessKey)},
						identityTestRewrite{"other-token", addQuery(url.Values{
							xhttp.AmzSecurityToken: {other.SessionToken}, "AWSAccessKeyId": {other.AccessKey},
						}.Encode())})
				}
				for name, list := range rewrites {
					for _, tc := range list {
						t.Run(strings.Join([]string{instance, signerName, op.name, name, tc.name}, "/"), func(t *testing.T) {
							r := identityTestRequest(t, "presigned-v2", op.method, op.target, op.body, op.header, cred)
							if tc.rewrite != nil {
								r.URL.RawQuery = tc.rewrite(r.URL.RawQuery)
							}
							identityTestDenied(t, op.name, minioHeaderDo(t, router, r))
						})
					}
				}
			}
			if got := minioHeaderVersions(t, obj, bucket, ""); !slices.Equal(got, want) {
				t.Errorf("denied requests left %v, want %v", got, want)
				want = got
			}
		}
	}})
}

// Credentials next to an Authorization header, or repeated in a presigned V4
// query, never replace the verified ones.
func TestAPIAuthIdentityMixedCredentials(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		identityTestObject(t, obj, bucket)
		weak := newSSEReplTestUser(t, bucket, "s3:GetBucketLocation")
		user := newSSEReplTestUser(t, bucket, "s3:*")
		want := minioHeaderVersions(t, obj, bucket, "")
		for otherName, other := range map[string]auth.Credentials{
			"root": root, "user": user, "service-account": identityTestServiceAccount(t, user, true), "sts": identityTestSTS(t, user),
		} {
			v2 := "AWSAccessKeyId=" + url.QueryEscape(other.AccessKey)
			v4 := "X-Amz-Credential=" + url.QueryEscape(getCredentialString(other.AccessKey, globalSite.Region(), UTCNow()))
			for _, mode := range []string{"signed-v2", "signed-v4", "presigned-v4"} {
				for name, extra := range map[string]string{"v2": v2, "v4": v4, "v2-and-v4": v2 + "&" + v4} {
					for _, op := range identityTestOperations(bucket) {
						for position, rewrite := range map[string]func(string) string{
							"signed": nil,
							"first":  func(q string) string { return extra + "&" + q },
							"last":   func(q string) string { return strings.TrimPrefix(q+"&"+extra, "&") },
						} {
							t.Run(strings.Join([]string{instance, otherName, mode, name, op.name, position}, "/"), func(t *testing.T) {
								target := op.target
								if rewrite == nil {
									if mode == "presigned-v4" && name != "v2" {
										t.Skip("the signer sets this parameter itself")
									}
									target = strings.TrimSuffix(target, "?")
									if strings.Contains(target, "?") {
										target += "&" + extra
									} else {
										target += "?" + extra
									}
								}
								r := identityTestRequest(t, mode, op.method, target, op.body, op.header, weak)
								if rewrite != nil {
									r.URL.RawQuery = rewrite(r.URL.RawQuery)
								}
								identityTestDenied(t, op.name, minioHeaderDo(t, router, r))
								// Independent of the middleware, a verified request has the signer's identity.
								r.Body = io.NopCloser(strings.NewReader(op.body))
								parsed := identityTestParse(t, r)
								switch mode {
								case "signed-v2":
									if cred, _, code := getReqAccessKeyV2(parsed); code == ErrNone && cred.AccessKey != weak.AccessKey {
										t.Error("V2 identity isn't the signer")
									}
								case "signed-v4":
									if cred, _, code := getReqAccessKeyV4(parsed, globalSite.Region(), serviceS3); code == ErrNone && cred.AccessKey != weak.AccessKey {
										t.Error("V4 identity isn't the signer")
									}
								}
							})
						}
					}
				}
			}
		}
		if got := minioHeaderVersions(t, obj, bucket, ""); !slices.Equal(got, want) {
			t.Fatalf("denied requests left %v, want %v", got, want)
		}
	}})
}

// Streaming uploads verify the Authorization header, so it is their identity.
func TestSigV4StreamingIdentity(t *testing.T) {
	minioHeadersTestConfig(t)
	for name, mode := range minioHeaderV4Modes() {
		if mode.presigned {
			continue
		}
		t.Run(name, func(t *testing.T) {
			r, err := http.NewRequest(http.MethodPut, "http://localhost/bucket/object?X-Amz-Credential="+
				url.QueryEscape(getCredentialString("another-account", globalSite.Region(), UTCNow())), nil)
			if err != nil {
				t.Fatal(err)
			}
			signSelectedV4(t, r, false, mode.payload, http.Header{})
			if got := mode.verify(r); got != ErrNone {
				t.Fatal(niceError(got))
			}
			if cred, _, code := getReqAccessKeyV4(r, globalSite.Region(), serviceS3); code != ErrNone || cred.AccessKey != globalActiveCred.AccessKey {
				t.Errorf("identity %q, %s", cred.AccessKey, niceError(code))
			}
		})
	}
}

func identityTestPostPolicy(t *testing.T, mode, bucket, object string, account, signer auth.Credentials) *http.Request {
	t.Helper()
	var r *http.Request
	var err error
	if mode == "v2" {
		r, err = newPostRequestV2("", bucket, object, signer.SecretKey, map[string]string{"AWSAccessKeyId": account.AccessKey})
	} else {
		r, err = newPostRequestV4("", bucket, object, []byte("data"), account.AccessKey, signer.SecretKey)
	}
	if err != nil {
		t.Fatal(err)
	}
	r.URL.Host, r.URL.Scheme, r.Host = "localhost", "http", "localhost"
	return r
}

func TestAPIPostPolicyIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		minioHeaderVersioning(bucket, nil)
		weak := newSSEReplTestUser(t, bucket, "s3:GetBucketLocation")
		user := newSSEReplTestUser(t, bucket, "s3:PutObject")
		for _, mode := range []string{"v2", "v4"} {
			for name, tc := range map[string]struct {
				account, signer auth.Credentials
				query           string
				allowed         bool
			}{
				"allowed":         {account: user, signer: user, allowed: true},
				"no-permission":   {account: weak, signer: weak},
				"other-account":   {account: root, signer: weak},
				"other-user":      {account: user, signer: weak},
				"query-v2":        {account: weak, signer: weak, query: "AWSAccessKeyId=" + root.AccessKey},
				"query-v4":        {account: weak, signer: weak, query: "X-Amz-Credential=" + url.QueryEscape(getCredentialString(root.AccessKey, globalSite.Region(), UTCNow()))},
				"query-signature": {account: root, signer: weak, query: "Signature=1&X-Amz-Signature=1"},
			} {
				t.Run(instance+"/"+mode+"/"+name, func(t *testing.T) {
					object := "post-" + mode + "-" + name
					r := identityTestPostPolicy(t, mode, bucket, object, tc.account, tc.signer)
					r.URL.RawQuery = tc.query
					rec := minioHeaderDo(t, router, r)
					stored := len(minioHeaderVersions(t, obj, bucket, object)) != 0
					if (rec.Code < http.StatusBadRequest) != tc.allowed || stored != tc.allowed {
						t.Errorf("HTTP %d %.300q, stored %t, want allowed %t", rec.Code, rec.Body, stored, tc.allowed)
					}
				})
			}
		}
	}})
}

func TestSTSAssumeRoleIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		router := mux.NewRouter().SkipClean(true).UseEncodedPath()
		registerSTSRouter(router)
		router.Use(globalMiddlewares...)
		user := newSSEReplTestUser(t, bucket, "s3:GetObject")
		scope := getCredentialString(root.AccessKey, globalSite.Region(), UTCNow())
		do := func(t *testing.T, form url.Values, query string, change func(*http.Request)) *httptest.ResponseRecorder {
			t.Helper()
			form.Set(stsAction, assumeRole)
			form.Set(stsVersion, stsAPIVersion)
			body := form.Encode()
			r, err := http.NewRequest(http.MethodPost, "http://localhost/", strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			r.URL.RawQuery = query
			r.Header.Set(xhttp.ContentType, "application/x-www-form-urlencoded")
			r.Header.Set(xhttp.AmzContentSha256, getSHA256Hash([]byte(body)))
			r = signer.SignV4STS(*r, user.AccessKey, user.SecretKey, globalSite.Region())
			if change != nil {
				change(r)
			}
			return minioHeaderDo(t, router, r)
		}
		for name, form := range map[string]url.Values{
			"plain": {},
			"credentials-in-body": {
				xhttp.AmzCredential: {scope}, xhttp.AmzAccessKeyID: {root.AccessKey}, xhttp.AmzSecurityToken: {"token"},
			},
		} {
			t.Run(instance+"/"+name, func(t *testing.T) {
				rec := do(t, form, "", nil)
				var res AssumeRoleResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &res); err != nil || rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d %s", rec.Code, rec.Body)
				}
				u, ok := globalIAMSys.GetUser(t.Context(), res.Result.Credentials.AccessKey)
				if !ok || u.Credentials.ParentUser != user.AccessKey {
					t.Errorf("temporary credentials belong to %q", u.Credentials.ParentUser)
				}
			})
		}
		for name, tc := range map[string]struct {
			query  string
			change func(*http.Request)
		}{
			"other-account": {change: func(r *http.Request) {
				r.Header.Set(xhttp.Authorization, strings.Replace(r.Header.Get(xhttp.Authorization), user.AccessKey, root.AccessKey, 1))
			}},
			"query-v4": {query: "X-Amz-Credential=" + url.QueryEscape(scope)},
			"query-v2": {query: "AWSAccessKeyId=" + root.AccessKey},
		} {
			t.Run(instance+"/"+name, func(t *testing.T) {
				if rec := do(t, url.Values{}, tc.query, tc.change); rec.Code < http.StatusBadRequest || strings.Contains(rec.Body.String(), "SecretAccessKey") {
					t.Errorf("HTTP %d %.300q", rec.Code, rec.Body)
				}
			})
		}
	}})
}

func TestAdminIdentity(t *testing.T) {
	bed, err := prepareAdminErasureTestBed(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	router := mux.NewRouter().SkipClean(true).UseEncodedPath()
	registerAdminRouter(router, true)
	router.Use(globalMiddlewares...)

	root := globalActiveCred
	weak := newSSEReplTestUser(t, "bucket", "s3:GetObject")
	victim := newSSEReplTestUser(t, "bucket", "s3:GetObject")
	prefix := "http://localhost" + adminPathPrefix + adminAPIVersionPrefix
	list := prefix + "/list-users"
	disable := prefix + "/set-user-status?accessKey=" + victim.AccessKey + "&status=disabled"
	enabled := func() bool {
		u, ok := globalIAMSys.GetUser(t.Context(), victim.AccessKey)
		return ok && u.Credentials.Status != auth.AccountOff
	}
	credential := func(cred auth.Credentials) string {
		return "X-Amz-Credential=" + url.QueryEscape(getCredentialString(cred.AccessKey, globalSite.Region(), UTCNow()))
	}
	for _, mode := range identityTestModes {
		for method, target := range map[string]string{http.MethodGet: list, http.MethodPut: disable} {
			for name, extra := range map[string]string{
				"plain": "", "v2": "AWSAccessKeyId=" + root.AccessKey, "v4": credential(root),
				"service-account": credential(identityTestServiceAccount(t, root, false)),
			} {
				for _, position := range []string{"signed", "first", "last"} {
					t.Run(strings.Join([]string{mode, method, name, position}, "/"), func(t *testing.T) {
						signed := target
						// The signer itself sets the parameters of its own version.
						own := mode == "presigned-v4" && name != "v2" || mode == "presigned-v2" && name == "v2"
						if position == "signed" && extra != "" && !own {
							sep := "?"
							if strings.Contains(target, "?") {
								sep = "&"
							}
							signed += sep + extra
						}
						r := identityTestRequest(t, mode, method, signed, "", nil, weak)
						if extra != "" && position == "first" {
							r.URL.RawQuery = extra + "&" + r.URL.RawQuery
						}
						if extra != "" && position == "last" {
							r.URL.RawQuery = strings.TrimPrefix(r.URL.RawQuery+"&"+extra, "&")
						}
						if rec := minioHeaderDo(t, router, r); rec.Code < http.StatusBadRequest {
							t.Errorf("HTTP %d %.200q", rec.Code, rec.Body)
						}
						if !enabled() {
							t.Fatal("a denied request changed another user")
						}
						parsed := identityTestParse(t, r)
						ctx := newContext(parsed, httptest.NewRecorder(), "Admin")
						if cred, owner, code := validateAdminSignature(ctx, parsed, globalSite.Region()); code == ErrNone && (cred.AccessKey != weak.AccessKey || owner) {
							t.Error("admin identity isn't the signer")
						}
					})
				}
			}
		}
	}
	for _, cred := range []auth.Credentials{root, identityTestServiceAccount(t, root, false), identityTestSTS(t, root)} {
		if rec := minioHeaderDo(t, router, identityTestRequest(t, "signed-v4", http.MethodGet, list, "", nil, cred)); rec.Code != http.StatusOK {
			t.Errorf("administrator: HTTP %d %.200q", rec.Code, rec.Body)
		}
	}
	if rec := minioHeaderDo(t, router, identityTestRequest(t, "signed-v4", http.MethodPut, disable, "", nil, root)); rec.Code != http.StatusOK || enabled() {
		t.Errorf("administrator can't change a user: HTTP %d %.200q", rec.Code, rec.Body)
	}
}

// A session token belongs to one account. A service account that expires must
// not accept the token of another one, whose claims would then be recorded.
func TestSessionTokenIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		identityTestObject(t, obj, bucket)
		user, other := newSSEReplTestUser(t, bucket, "s3:GetObject"), newSSEReplTestUser(t, bucket, "s3:GetObject")
		foreign, own := identityTestSTS(t, other), identityTestSTS(t, user)
		target := getGetObjectURL("", bucket, "private")
		for name, cred := range map[string]auth.Credentials{
			"user": user, "service-account": identityTestServiceAccount(t, user, false),
			"expiring-service-account": identityTestServiceAccount(t, user, true), "sts": own,
		} {
			for _, mode := range identityTestModes {
				t.Run(instance+"/"+name+"/"+mode, func(t *testing.T) {
					if rec := minioHeaderDo(t, router, identityTestRequest(t, mode, http.MethodGet, target, "", nil, cred)); rec.Code != http.StatusOK {
						t.Errorf("own credentials: HTTP %d %.200q", rec.Code, rec.Body)
					}
					mixed := cred
					mixed.SessionToken = foreign.SessionToken
					r := identityTestRequest(t, mode, http.MethodGet, target, "", nil, mixed)
					identityTestDenied(t, "get", minioHeaderDo(t, router, r))
					if claims := mustGetClaimsFromToken(identityTestParse(t, r)); len(claims) != 0 {
						t.Error("recorded the claims of another account")
					}
				})
			}
		}
		t.Run(instance+"/claims", func(t *testing.T) {
			for _, mode := range identityTestModes {
				r := identityTestParse(t, identityTestRequest(t, mode, http.MethodGet, target, "", nil, own))
				if claims := mustGetClaimsFromToken(r); claims[parentClaim] != user.AccessKey {
					t.Errorf("%s: claims name parent %v", mode, claims[parentClaim])
				}
			}
			for name, r := range map[string]*http.Request{
				"anonymous":   minioHeaderRequest(t, "anonymous", http.MethodGet, target, nil, user),
				"post-policy": identityTestPostPolicy(t, "v4", bucket, "claims", user, user),
			} {
				if claims := mustGetClaimsFromToken(identityTestParse(t, r, xhttp.AmzSecurityToken+": "+foreign.SessionToken)); len(claims) != 0 {
					t.Errorf("%s: recorded the claims of an unverified token", name)
				}
			}
		})
	}})
}

// Events report the verified account, or none for anonymous requests, whatever
// else the request contains.
func TestAPIEventIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(fmt.Sprintf(
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}]}`, bucket)), bucket)
		if err != nil {
			t.Fatal(err)
		}
		minioHeaderVersioning(bucket, bp)
		user := newSSEReplTestUser(t, bucket, "s3:PutObject")
		accounts := map[string]auth.Credentials{
			"user": user, "sts": identityTestSTS(t, user), "root": root,
			"service-account": identityTestServiceAccount(t, user, false),
		}
		unrelated := map[string]string{
			"none":            "",
			"credential":      xhttp.Authorization + ": Credential=" + getCredentialString(root.AccessKey, globalSite.Region(), UTCNow()) + ", SignedHeaders=host, Signature=1",
			"bearer":          xhttp.Authorization + ": Bearer " + root.AccessKey + ":1",
			"unknown-account": xhttp.Authorization + ": Bearer unknown-account:1",
		}
		n := 0
		check := func(t *testing.T, r *http.Request, object, extra, want string, mayReject bool) {
			t.Helper()
			var lines []string
			if extra != "" {
				lines = append(lines, extra)
			}
			events, done := make(chan event.Event, 4), make(chan struct{})
			defer close(done)
			if err := globalHTTPListen.Subscribe(pubsub.MaskFromMaskable(event.ObjectCreatedAll), events, done, func(e event.Event) bool {
				name, _ := url.QueryUnescape(e.S3.Object.Key)
				return strings.HasPrefix(name, object)
			}); err != nil {
				t.Fatal(err)
			}
			var body []byte
			if r.Body != nil {
				if body, err = io.ReadAll(r.Body); err != nil {
					t.Fatal(err)
				}
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			rec := minioHeaderDo(t, router, r, lines...)
			if rec.Code >= http.StatusBadRequest {
				if !mayReject {
					t.Errorf("HTTP %d %.200q", rec.Code, rec.Body)
				}
			} else {
				select {
				case e := <-events:
					if e.UserIdentity.PrincipalID != want || e.RequestParameters["principalId"] != want {
						t.Errorf("event names %q, want %q", e.UserIdentity.PrincipalID, want)
					}
				default:
					t.Error("no event")
				}
			}
			if strings.HasPrefix(object, "post-") {
				return
			}
			// The same identity signs requests to other servers of a federation.
			r.Body = io.NopCloser(bytes.NewReader(body))
			cred := getReqAccessCred(identityTestParse(t, r, lines...), globalSite.Region())
			if principal := cred.ParentUser; cred.AccessKey != want && principal != want {
				t.Errorf("request credentials name %q, want %q", cred.AccessKey, want)
			}
		}
		for extraName, extra := range unrelated {
			for name, cred := range accounts {
				want := cred.AccessKey
				if cred.ParentUser != "" {
					want = cred.ParentUser
				}
				for _, mode := range identityTestModes {
					if extra != "" && !strings.HasPrefix(mode, "presigned") {
						continue
					}
					t.Run(strings.Join([]string{instance, mode, name, extraName}, "/"), func(t *testing.T) {
						n++
						object := fmt.Sprintf("event-%d-", n)
						r := identityTestRequest(t, mode, http.MethodPut, getPutObjectURL("", bucket, object), "data", nil, cred)
						check(t, r, object, extra, want, strings.Contains(extra, "Bearer"))
					})
				}
			}
			if extraName != "credential" { // rejected as an unknown signature version
				t.Run(instance+"/anonymous/"+extraName, func(t *testing.T) {
					n++
					object := fmt.Sprintf("event-%d-", n)
					check(t, minioHeaderRequest(t, "anonymous", http.MethodPut, getPutObjectURL("", bucket, object), []byte("data"), user), object, extra, "", false)
				})
			}
			for _, mode := range []string{"v2", "v4"} {
				t.Run(instance+"/post-policy-"+mode+"/"+extraName, func(t *testing.T) {
					n++
					object := fmt.Sprintf("post-%d-", n)
					check(t, identityTestPostPolicy(t, mode, bucket, object, user, user), object, extra, user.AccessKey, strings.Contains(extra, "Bearer"))
				})
			}
		}
	}})
}

func TestAPIAuditIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		received := make(chan audit.Entry, 64)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var entry audit.Entry
			if json.NewDecoder(r.Body).Decode(&entry) == nil && strings.HasPrefix(entry.UserAgent, "identity-test") {
				received <- entry
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		endpoint, err := xnet.ParseHTTPURL(srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		if errs := logger.UpdateAuditWebhooks(t.Context(), map[string]loggerhttp.Config{"identity": {
			Enabled: true, Name: "identity-" + instance, Endpoint: endpoint, BatchSize: 1, QueueSize: 1000, Transport: http.DefaultTransport, HTTPTimeout: 10 * time.Second,
			LogOnceIf: func(_ context.Context, err error, _ string, _ ...any) { t.Log(err) },
		}}); len(errs) != 0 {
			t.Fatal(errs)
		}
		defer logger.UpdateAuditWebhooks(t.Context(), nil)

		identityTestObject(t, obj, bucket)
		user := newSSEReplTestUser(t, bucket, "s3:GetObject", "s3:PutObject")
		weak := newSSEReplTestUser(t, bucket, "s3:GetBucketLocation")
		entry := func(t *testing.T, r *http.Request) (audit.Entry, int) {
			t.Helper()
			n := fmt.Sprintf("identity-test-%s-%d", instance, time.Now().UnixNano())
			r.Header.Set("User-Agent", n)
			rec := minioHeaderDo(t, router, r)
			timeout := time.After(30 * time.Second)
			for {
				select {
				case e := <-received:
					if e.UserAgent == n {
						return e, rec.Code
					}
				case <-timeout:
					t.Fatal("no audit entry received")
				}
			}
		}
		target := getGetObjectURL("", bucket, "private")
		for name, cred := range map[string]auth.Credentials{
			"root": root, "user": user, "sts": identityTestSTS(t, user), "denied": weak,
			"service-account": identityTestServiceAccount(t, user, false),
		} {
			for _, mode := range identityTestModes {
				t.Run(strings.Join([]string{instance, name, mode}, "/"), func(t *testing.T) {
					e, code := entry(t, identityTestRequest(t, mode, http.MethodGet, target, "", nil, cred))
					want := http.StatusOK
					if name == "denied" {
						want = http.StatusForbidden
					}
					if code != want || e.AccessKey != cred.AccessKey || e.ParentUser != cred.ParentUser {
						t.Errorf("HTTP %d, audit names %q with parent %q, want %q with parent %q", code, e.AccessKey, e.ParentUser, cred.AccessKey, cred.ParentUser)
					}
					if parent := e.ReqClaims[parentClaim]; name == "sts" && parent != user.AccessKey || name != "sts" && parent != nil {
						t.Errorf("audit claims name parent %v", parent)
					}
				})
			}
		}
		for _, mode := range []string{"v2", "v4"} {
			t.Run(instance+"/post-policy-"+mode, func(t *testing.T) {
				if e, code := entry(t, identityTestPostPolicy(t, mode, bucket, "audit-"+mode, user, user)); code >= http.StatusBadRequest || e.AccessKey != user.AccessKey {
					t.Errorf("HTTP %d, audit names %q, want %q", code, e.AccessKey, user.AccessKey)
				}
			})
		}
		// Replication headers aren't part of the policy. They neither replace the
		// account nor authorize replication, which the signer itself could do.
		replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
		for _, mode := range []string{"v2", "v4"} {
			for name, query := range map[string]string{"plain": "", "version": "versionId=" + mustGetUUID()} {
				t.Run(instance+"/post-policy-replication-"+mode+"/"+name, func(t *testing.T) {
					object := "audit-replication-" + mode + "-" + name
					r := identityTestPostPolicy(t, mode, bucket, object, replicator, replicator)
					r.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
					r.URL.RawQuery = query
					e, code := entry(t, r)
					if e.AccessKey != replicator.AccessKey {
						t.Errorf("HTTP %d, audit names %q, want %q", code, e.AccessKey, replicator.AccessKey)
					}
					// Only authorized replication may choose the version.
					stored := len(minioHeaderVersions(t, obj, bucket, object)) != 0
					if allowed := query == ""; (code < http.StatusBadRequest) != allowed || stored != allowed {
						t.Errorf("HTTP %d, stored %t, want allowed %t", code, stored, allowed)
					}
				})
			}
		}
		for _, tc := range ambiguousV2Queries(weak.AccessKey, root.AccessKey) {
			t.Run(instance+"/ambiguous/"+tc.name, func(t *testing.T) {
				r := identityTestRequest(t, "presigned-v2", http.MethodGet, target, "", nil, weak)
				r.URL.RawQuery = tc.rewrite(r.URL.RawQuery)
				if e, code := entry(t, r); code < http.StatusBadRequest || e.AccessKey == root.AccessKey {
					t.Errorf("HTTP %d, audit names %q", code, e.AccessKey)
				}
			})
		}
	}})
}

// Metrics take the account from the verified token only.
func TestMetricsRequestIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		weak := newSSEReplTestUser(t, bucket, "s3:GetBucketLocation")
		query := "http://localhost/minio/v2/metrics/cluster?AWSAccessKeyId=" + root.AccessKey + "&X-Amz-Credential=" +
			url.QueryEscape(getCredentialString(root.AccessKey, globalSite.Region(), UTCNow()))
		for name, tc := range map[string]struct {
			account, secret string
			valid           bool
		}{
			"signer":        {weak.AccessKey, weak.SecretKey, true},
			"other-account": {root.AccessKey, weak.SecretKey, false},
		} {
			t.Run(instance+"/"+name, func(t *testing.T) {
				token, err := auth.JWTSignWithAccessKey(tc.account, map[string]any{"exp": UTCNow().Add(time.Hour).Unix(), "sub": tc.account}, tc.secret)
				if err != nil {
					t.Fatal(err)
				}
				r := httptest.NewRequest(http.MethodGet, query, nil)
				r.Header.Set(xhttp.Authorization, "Bearer "+token)
				claims, _, owner, err := metricsRequestAuthenticate(r)
				if (err == nil) != tc.valid || tc.valid && (claims.AccessKey != weak.AccessKey || owner) {
					t.Errorf("claims %v, owner %t, error %v", claims, owner, err)
				}
			})
		}
	}})
}

// Checking replication permissions of a POST policy upload keeps the verified
// account, but doesn't use its permissions.
func TestPostPolicyReplicationIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(_ ObjectLayer, instance, bucket string, _ http.Handler, root auth.Credentials, t *testing.T) {
		bp, err := policy.ParseBucketPolicyConfig(strings.NewReader(fmt.Sprintf(
			`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":"*","Action":["s3:ReplicateObject"],"Resource":["arn:aws:s3:::%s/public/*"]}]}`, bucket)), bucket)
		if err != nil {
			t.Fatal(err)
		}
		minioHeaderVersioning(bucket, bp)
		for name, cred := range map[string]auth.Credentials{"root": root, "user": newSSEReplTestUser(t, bucket, "s3:*")} {
			for object, want := range map[string]bool{"private/object": false, "public/object": true} {
				t.Run(instance+"/"+name+"/"+object, func(t *testing.T) {
					r := identityTestPostPolicy(t, "v4", bucket, object, cred, cred)
					r.Header.Set(xhttp.MinIOSourceReplicationRequest, "true")
					r = identityTestParse(t, r)
					r = r.WithContext(context.WithValue(r.Context(), postPolicyCredKey{}, cred))
					ctx := newContext(r, httptest.NewRecorder(), "PostPolicyBucket")
					info := logger.GetReqInfo(ctx)
					info.Cred, info.Owner = cred, name == "root"
					if got := isAuthorizedReplicationRequest(ctx, r, bucket, object); got != want {
						t.Errorf("replication authorized %t, want the anonymous result %t", got, want)
					}
					if info.Cred.AccessKey != cred.AccessKey || info.Owner != (name == "root") {
						t.Errorf("identity is now %q, owner %t", info.Cred.AccessKey, info.Owner)
					}
				})
			}
		}
	}})
}
