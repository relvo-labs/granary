// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/auth"
	objectlock "github.com/relvo-labs/granary/internal/bucket/object/lock"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// unstorableRetentionDate is a valid RFC 3339 date whose year in UTC does not
// fit the format that retain-until dates are stored in (issue #193).
const unstorableRetentionDate = "9999-12-31T23:59:59-01:00"

// retentionAuthTest changes the retention of one stored version and checks both
// the response and the retention that is stored afterwards.
type retentionAuthTest struct {
	obj    ObjectLayer
	router http.Handler
	bucket string

	before, after objectlock.ObjectRetention
	body          string // sent instead of after if set
	tags          string
	cred          auth.Credentials
	header        http.Header
	query         string // appended to the request query as is
	want          APIErrorCode
}

func (tc retentionAuthTest) run(t *testing.T) {
	t.Helper()
	object := "retention-auth-" + mustGetUUID() // versions of one object would add up
	metadata := map[string]string{xhttp.AmzObjectTagging: tc.tags}
	if tc.before.Mode.Valid() {
		metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(tc.before.Mode)
		metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(tc.before.RetainUntilDate.UTC())
	}
	info, err := tc.obj.PutObject(t.Context(), tc.bucket, object, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
	if err != nil {
		t.Fatal(err)
	}
	body, err := xml.Marshal(tc.after)
	if err != nil {
		t.Fatal(err)
	}
	if tc.body != "" {
		body = []byte(tc.body)
	}
	query := url.Values{"retention": {""}, xhttp.VersionID: {info.VersionID}}
	target := getGetObjectURL("", tc.bucket, object) + "?" + query.Encode() + tc.query
	rec := existingTagsTestRequest(t, tc.router, http.MethodPut, target, string(body), tc.header, tc.cred)

	want := tc.after
	if tc.want == ErrNone {
		if rec.Code != http.StatusOK {
			t.Errorf("HTTP %d %q, want 200", rec.Code, apiErrorCode(t, rec))
		}
	} else {
		want = tc.before
		apiErr := errorCodes.ToAPIErr(tc.want)
		if code := apiErrorCode(t, rec); rec.Code != apiErr.HTTPStatusCode || code != apiErr.Code {
			t.Errorf("HTTP %d %q, want %d %q", rec.Code, code, apiErr.HTTPStatusCode, apiErr.Code)
		}
	}
	info, err = tc.obj.GetObjectInfo(t.Context(), tc.bucket, object, ObjectOptions{VersionID: info.VersionID})
	if err != nil {
		t.Fatal(err)
	}
	got := objectlock.GetObjectRetentionMeta(info.UserDefined)
	if got.Mode != want.Mode || !got.RetainUntilDate.Equal(want.RetainUntilDate.Time) {
		t.Errorf("stored retention %s, want %s", got.String(), want.String())
	}
}

// testRetentionIn returns a retention that ends the given number of days from
// now, less an hour so that the remaining retention days round up to days.
func testRetentionIn(mode objectlock.RetMode, days int) objectlock.ObjectRetention {
	until := UTCNow().Truncate(time.Second).Add(time.Duration(days)*24*time.Hour - time.Hour)
	return objectlock.ObjectRetention{Mode: mode, RetainUntilDate: objectlock.RetentionDate{Time: until}}
}

func bypassHeader(values ...string) http.Header {
	return http.Header{xhttp.AmzObjectLockBypassGovernance: values}
}

// PutObjectRetention always needs s3:PutObjectRetention. Weakening an active
// GOVERNANCE retention needs the bypass header and
// s3:BypassGovernanceRetention in addition; neither replaces the other
// (issue #187).
func TestAPIPutObjectRetentionPermissions(t *testing.T) {
	const (
		plain  = iota // needs s3:PutObjectRetention
		bypass        // also needs the bypass header and permission
		locked        // never allowed
	)
	var none objectlock.ObjectRetention
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	compliance := testRetentionIn(objectlock.RetCompliance, 20)
	expired := testRetentionIn(objectlock.RetGovernance, -2)
	transitions := []struct {
		name          string
		before, after objectlock.ObjectRetention
		needs         int
	}{
		{"none-to-compliance", none, compliance, plain},
		{"none-to-governance", none, governance, plain},
		{"none-to-none", none, none, plain},
		{"expired-to-none", expired, none, plain},
		{"expired-to-compliance", expired, compliance, plain},
		{"governance-remove", governance, none, bypass},
		{"governance-to-compliance", governance, compliance, bypass},
		{"governance-to-longer-compliance", governance, testRetentionIn(objectlock.RetCompliance, 30), bypass},
		{"governance-to-shorter-compliance", governance, testRetentionIn(objectlock.RetCompliance, 10), bypass},
		{"governance-shorten", governance, testRetentionIn(objectlock.RetGovernance, 10), bypass},
		{"governance-extend", governance, testRetentionIn(objectlock.RetGovernance, 30), plain},
		{"governance-same", governance, governance, plain},
		{"compliance-extend", compliance, testRetentionIn(objectlock.RetCompliance, 30), plain},
		{"compliance-shorten", compliance, testRetentionIn(objectlock.RetCompliance, 10), locked},
		{"compliance-remove", compliance, none, locked},
		{"compliance-to-governance", compliance, testRetentionIn(objectlock.RetGovernance, 30), locked},
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, identity := range []struct {
			name           string
			cred           auth.Credentials
			actions        string
			retain, bypass bool
		}{
			{"unrelated", user, `"s3:GetBucketLocation"`, false, false},
			{"retention-only", user, `"s3:PutObjectRetention"`, true, false},
			{"bypass-only", user, `"s3:BypassGovernanceRetention"`, false, true},
			{"both", user, `"s3:PutObjectRetention","s3:BypassGovernanceRetention"`, true, true},
			{"root", root, `"s3:GetBucketLocation"`, true, true},
			// The bucket policy allows both, but anonymous requests never change retention.
			{"anonymous", auth.AnonymousCredentials, `"s3:PutObjectRetention","s3:BypassGovernanceRetention"`, false, false},
		} {
			resource := bucket + "/*"
			if strings.Contains(identity.actions, "GetBucketLocation") {
				resource = bucket
			}
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":[%s],"Resource":"arn:aws:s3:::%s"}`, identity.actions, resource))
			for _, tr := range transitions {
				for _, header := range []http.Header{nil, bypassHeader("true")} {
					want := ErrNone
					switch {
					case tr.needs == locked, tr.needs == bypass && header == nil:
						want = ErrObjectLocked
					case !identity.retain, tr.needs == bypass && !identity.bypass:
						want = ErrAccessDenied
					}
					t.Run(fmt.Sprintf("%s/%s/%s/bypass=%t", instance, identity.name, tr.name, header != nil), func(t *testing.T) {
						retentionAuthTest{
							obj: obj, router: router, bucket: bucket,
							before: tr.before, after: tr.after,
							cred: identity.cred, header: header, want: want,
						}.run(t)
					})
				}
			}
		}
	}})
}

// Conditions and explicit denies on either action apply with the bypass header.
func TestAPIPutObjectRetentionConditions(t *testing.T) {
	var none objectlock.ObjectRetention
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	governanceShort := testRetentionIn(objectlock.RetGovernance, 10)
	governanceLong := testRetentionIn(objectlock.RetGovernance, 40)
	compliance := testRetentionIn(objectlock.RetCompliance, 20)

	const (
		allowBoth       = `{"Effect":"Allow","Action":["s3:PutObjectRetention","s3:BypassGovernanceRetention"],"Resource":"arn:aws:s3:::%[1]s/*"}`
		allowBypass     = `{"Effect":"Allow","Action":"s3:BypassGovernanceRetention","Resource":"arn:aws:s3:::%[1]s/*"}`
		denyCompliance  = allowBoth + `,{"Effect":"Deny","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-mode":"COMPLIANCE"}}}`
		denyRetention   = allowBoth + `,{"Effect":"Deny","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*"}`
		denyBypass      = allowBoth + `,{"Effect":"Deny","Action":"s3:BypassGovernanceRetention","Resource":"arn:aws:s3:::%[1]s/*"}`
		denyLong        = allowBoth + `,{"Effect":"Deny","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"NumericGreaterThan":{"s3:object-lock-remaining-retention-days":"30"}}}`
		allowGovernance = allowBypass + `,{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-mode":"GOVERNANCE"}}}`
		allow20Days     = allowBypass + `,{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"NumericEquals":{"s3:object-lock-remaining-retention-days":"20"}}}`
		// The policy parser accepts s3:ExistingObjectTag only with these wildcards.
		retentionTag = allowBypass + `,{"Effect":"Allow","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"ok"}}}`
		bypassTag    = `{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"ok"}}}`
	)
	allowDate := allowBypass + `,{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"DateLessThanEquals":{"s3:object-lock-retain-until-date":"` +
		governance.RetainUntilDate.Format(time.RFC3339) + `"}}}`

	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, tc := range []struct {
			name, policy  string
			before, after objectlock.ObjectRetention
			tags          string
			want          APIErrorCode
		}{
			{"deny-mode/set", denyCompliance, none, compliance, "", ErrAccessDenied},
			{"deny-mode/convert", denyCompliance, governance, compliance, "", ErrAccessDenied},
			{"deny-mode/other-mode", denyCompliance, none, governance, "", ErrNone},
			{"deny-mode/remove", denyCompliance, governance, none, "", ErrNone},
			{"deny-retention/shorten", denyRetention, governance, governanceShort, "", ErrAccessDenied},
			{"deny-retention/extend", denyRetention, governance, governanceLong, "", ErrAccessDenied},
			{"deny-retention/remove", denyRetention, governance, none, "", ErrAccessDenied},
			{"deny-bypass/shorten", denyBypass, governance, governanceShort, "", ErrAccessDenied},
			{"deny-bypass/convert", denyBypass, governance, compliance, "", ErrAccessDenied},
			{"deny-bypass/remove", denyBypass, governance, none, "", ErrAccessDenied},
			{"deny-bypass/extend", denyBypass, governance, governanceLong, "", ErrNone},
			{"deny-bypass/set", denyBypass, none, compliance, "", ErrNone},
			{"deny-days/extend", denyLong, governance, governanceLong, "", ErrAccessDenied},
			{"deny-days/shorten", denyLong, governance, governanceShort, "", ErrNone},
			// A maximum retention does not deny removing the retention.
			{"deny-days/remove", denyLong, governance, none, "", ErrNone},
			{"allow-mode/set", allowGovernance, none, governance, "", ErrNone},
			{"allow-mode/other-mode", allowGovernance, none, compliance, "", ErrAccessDenied},
			{"allow-mode/convert", allowGovernance, governance, compliance, "", ErrAccessDenied},
			{"allow-days/set", allow20Days, none, compliance, "", ErrNone},
			{"allow-days/other-days", allow20Days, none, governanceLong, "", ErrAccessDenied},
			{"allow-days/remove", allow20Days, governance, none, "", ErrAccessDenied},
			{"allow-date/set", allowDate, none, governance, "", ErrNone},
			{"allow-date/later", allowDate, none, governanceLong, "", ErrAccessDenied},
			{"retention-tag/match", retentionTag, governance, none, "test=ok", ErrNone},
			{"retention-tag/mismatch", retentionTag, governance, none, "test=no", ErrAccessDenied},
			{"bypass-tag/match", bypassTag, governance, none, "test=ok", ErrNone},
			{"bypass-tag/mismatch", bypassTag, governance, none, "test=no", ErrAccessDenied},
			{"bypass-tag/mismatch-extend", bypassTag, governance, governanceLong, "test=no", ErrNone},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(tc.policy, bucket))
				header := bypassHeader("true")
				// Client copies of condition values must not be used.
				header.Set(xhttp.AmzObjectTagging, "test=ok")
				header.Set("Object-Lock-Mode", "GOVERNANCE")
				retentionAuthTest{
					obj: obj, router: router, bucket: bucket,
					before: tc.before, after: tc.after, tags: tc.tags,
					cred: user, header: header, want: tc.want,
				}.run(t)
			})
		}
	}})
}

// The bypass header counts if it is true, compared without case. Repeated
// headers are not authenticated (#256).
func TestAPIPutObjectRetentionBypassHeader(t *testing.T) {
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	lower := strings.ToLower(xhttp.AmzObjectLockBypassGovernance)
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:GetBucketLocation","Resource":"arn:aws:s3:::%s"}`, bucket))
		for _, tc := range []struct {
			name   string
			header http.Header
			query  string
			set    bool
		}{
			{"true", bypassHeader("true"), "", true},
			{"mixed-case", bypassHeader("tRUE"), "", true},
			{"first-true", bypassHeader("true", "false"), "", false},
			{"first-false", bypassHeader("false", "true"), "", false},
			{"list", bypassHeader("false,true"), "", false},
			{"encoded", bypassHeader("%74rue"), "", false},
			{"number", bypassHeader("1"), "", false},
			{"empty", bypassHeader(""), "", false},
			{"query", nil, "&" + lower + "=true", false},
			{"encoded-query", nil, "&X-Amz-Bypass-Governance-Retentio%6E=true", false},
		} {
			for _, after := range []objectlock.ObjectRetention{{}, testRetentionIn(objectlock.RetCompliance, 30), testRetentionIn(objectlock.RetGovernance, 10)} {
				for _, identity := range []struct {
					name string
					cred auth.Credentials
					want APIErrorCode
				}{{"root", root, ErrNone}, {"unrelated", user, ErrAccessDenied}} {
					want := identity.want
					if !tc.set {
						want = ErrObjectLocked
					}
					if len(tc.header.Values(xhttp.AmzObjectLockBypassGovernance)) > 1 {
						want = ErrSignatureDoesNotMatch
					}
					t.Run(fmt.Sprintf("%s/%s/%s/to=%s", instance, tc.name, identity.name, after.Mode), func(t *testing.T) {
						retentionAuthTest{
							obj: obj, router: router, bucket: bucket,
							before: governance, after: after,
							cred: identity.cred, header: tc.header, query: tc.query, want: want,
						}.run(t)
					})
				}
			}
		}
	}})
}

// newRetentionTestSTS issues temporary credentials for user whose session token
// holds the given claims, as an identity provider can supply them.
func newRetentionTestSTS(t *testing.T, user auth.Credentials, claims map[string]any) auth.Credentials {
	t.Helper()
	claims[expClaim] = UTCNow().Add(time.Hour).Unix()
	claims[parentClaim] = user.AccessKey
	secret, err := getTokenSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	sts, err := auth.GetNewCredentialsWithMetadata(claims, secret)
	if err != nil {
		t.Fatal(err)
	}
	sts.ParentUser = user.AccessKey
	if _, err = globalIAMSys.SetTempUser(t.Context(), sts.AccessKey, sts, ""); err != nil {
		t.Fatal(err)
	}
	return sts
}

// Service accounts and temporary credentials are limited by both the parent
// policy and the session policy.
func TestAPIPutObjectRetentionDerivedCredentials(t *testing.T) {
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		const (
			retain = `"s3:PutObjectRetention"`
			bypass = `"s3:BypassGovernanceRetention"`
			both   = retain + "," + bypass
		)
		allow := func(actions string) string {
			return fmt.Sprintf(`{"Effect":"Allow","Action":[%s],"Resource":"arn:aws:s3:::%s/*"}`, actions, bucket)
		}
		for _, tc := range []struct {
			name, parent, session string
			want                  APIErrorCode
		}{
			{"inherited-both", both, "", ErrNone},
			{"inherited-retention", retain, "", ErrAccessDenied},
			{"inherited-bypass", bypass, "", ErrAccessDenied},
			{"session-both", both, both, ErrNone},
			{"session-retention", both, retain, ErrAccessDenied},
			{"session-bypass", both, bypass, ErrAccessDenied},
			{"parent-bypass-session-both", bypass, both, ErrAccessDenied},
		} {
			setTaggingTestPolicy(t, bucket, user, allow(tc.parent))
			var session string
			opts := newServiceAccountOpts{}
			if tc.session != "" {
				session = `{"Version":"2012-10-17","Statement":[` + allow(tc.session) + `]}`
				p, err := policy.ParseConfig(strings.NewReader(session))
				if err != nil {
					t.Fatal(err)
				}
				opts.sessionPolicy = p
			}
			svc, _, err := globalIAMSys.NewServiceAccount(t.Context(), user.AccessKey, nil, opts)
			if err != nil {
				t.Fatal(err)
			}
			claims := map[string]any{}
			if session != "" {
				claims[policy.SessionPolicyName] = base64.StdEncoding.EncodeToString([]byte(session))
			}
			sts := newRetentionTestSTS(t, user, claims)
			for _, identity := range []struct {
				name string
				cred auth.Credentials
			}{{"service-account", svc}, {"sts", sts}} {
				header := bypassHeader("true")
				if identity.cred.IsTemp() {
					header.Set(xhttp.AmzSecurityToken, identity.cred.SessionToken)
				}
				for _, after := range []objectlock.ObjectRetention{{}, testRetentionIn(objectlock.RetCompliance, 30), testRetentionIn(objectlock.RetGovernance, 10)} {
					t.Run(fmt.Sprintf("%s/%s/%s/to=%s", instance, identity.name, tc.name, after.Mode), func(t *testing.T) {
						retentionAuthTest{
							obj: obj, router: router, bucket: bucket,
							before: governance, after: after,
							cred: identity.cred, header: header, want: tc.want,
						}.run(t)
					})
				}
			}
		}
	}})
}

// Remaining retention days are those of the retention that is applied, 0 when
// it is removed. An identity claim of the same name must not replace them.
func TestAPIPutObjectRetentionRemainingDays(t *testing.T) {
	const (
		key       = "object-lock-remaining-retention-days"
		statement = `{"Effect":%q,"Action":[%s],"Resource":"arn:aws:s3:::%s/*"%s}`
		retain    = `"s3:PutObjectRetention"`
		bypass    = `"s3:BypassGovernanceRetention"`
	)
	var none objectlock.ObjectRetention
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	atLeast := func(days int) bool { return days >= 5 }
	atMost := func(days int) bool { return days <= 15 }
	policies := []struct {
		name, effect, operator, value string
		allowed                       func(days int) bool
	}{
		{"allow-min", "Allow", "NumericGreaterThanEquals", "5", atLeast},
		{"allow-max", "Allow", "NumericLessThanEquals", "15", atMost},
		{"deny-below-min", "Deny", "NumericLessThan", "5", atLeast},
		{"deny-above-max", "Deny", "NumericGreaterThan", "15", atMost},
		{"deny-removal", "Deny", "NumericEquals", "0", func(days int) bool { return days != 0 }},
	}
	changes := []struct {
		name          string
		before, after objectlock.ObjectRetention
		days          int
		weakens       bool
	}{
		{"remove-governance", governance, none, 0, true},
		{"remove-expired", testRetentionIn(objectlock.RetGovernance, -2), none, 0, false},
		{"remove-none", none, none, 0, false},
		{"shorten", governance, testRetentionIn(objectlock.RetGovernance, 10), 10, true},
		{"extend", governance, testRetentionIn(objectlock.RetGovernance, 40), 40, false},
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		identities := map[string]auth.Credentials{"user": user}
		for _, prefix := range []string{"", "ldap", "ldap-upper"} {
			for _, value := range []string{"0", "1000"} {
				name := prefix + key
				if prefix == "ldap-upper" {
					name = "ldap" + strings.ToUpper(key)
				}
				identities["claim/"+name+"="+value] = newRetentionTestSTS(t, user, map[string]any{name: value})
			}
		}
		for _, p := range policies {
			// Put the condition on one action and grant the other without it.
			for _, action := range []string{retain, bypass} {
				other := bypass
				if action == bypass {
					other = retain
				}
				condition := fmt.Sprintf(`,"Condition":{%q:{"s3:%s":%q}}`, p.operator, key, p.value)
				granted := other
				if p.effect == "Deny" {
					granted += "," + action
				}
				setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(statement+","+statement, "Allow", granted, bucket, "", p.effect, action, bucket, condition))
				for _, change := range changes {
					want := ErrNone
					if !p.allowed(change.days) && (action == retain || change.weakens) {
						want = ErrAccessDenied
					}
					for name, cred := range identities {
						header := bypassHeader("true")
						if cred.IsTemp() {
							header.Set(xhttp.AmzSecurityToken, cred.SessionToken)
						}
						t.Run(fmt.Sprintf("%s/%s/%s/%s/%s", instance, p.name, strings.Trim(action, `"`), change.name, name), func(t *testing.T) {
							retentionAuthTest{
								obj: obj, router: router, bucket: bucket,
								before: change.before, after: change.after,
								cred: cred, header: header, want: want,
							}.run(t)
						})
					}
				}
			}
		}
	}})
}

// Claims and headers must not supply the other Object Lock conditions either.
// PutObjectRetention applies no legal hold, so that condition has no value.
func TestAPIPutObjectRetentionLockConditionSources(t *testing.T) {
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	shorter := testRetentionIn(objectlock.RetGovernance, 10)
	date := amztime.ISO8601Format(governance.RetainUntilDate.UTC())
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, tc := range []struct{ key, header, spoof string }{
			{"object-lock-mode", xhttp.AmzObjectLockMode, "COMPLIANCE"},
			{"object-lock-retain-until-date", xhttp.AmzObjectLockRetainUntilDate, date},
			{"object-lock-legal-hold", xhttp.AmzObjectLockLegalHold, "ON"},
		} {
			for _, effect := range []string{"Allow", "Deny"} {
				// Only the spoofed value matches the condition.
				granted, want := `"s3:PutObjectRetention"`, ErrAccessDenied
				if effect == "Deny" {
					granted, want = granted+`,"s3:BypassGovernanceRetention"`, ErrNone
				}
				setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":[%[2]s],"Resource":"arn:aws:s3:::%[1]s/*"},
					{"Effect":%[3]q,"Action":"s3:BypassGovernanceRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:%[4]s":%[5]q}}}`,
					bucket, granted, effect, tc.key, tc.spoof))
				for _, source := range []string{"claim", "ldap-claim", "header"} {
					cred, header := user, bypassHeader("true")
					switch source {
					case "claim":
						cred = newRetentionTestSTS(t, user, map[string]any{tc.key: tc.spoof})
					case "ldap-claim":
						cred = newRetentionTestSTS(t, user, map[string]any{"ldap" + tc.key: tc.spoof})
					case "header":
						header.Set(tc.header, tc.spoof)
					}
					if cred.IsTemp() {
						header.Set(xhttp.AmzSecurityToken, cred.SessionToken)
					}
					t.Run(fmt.Sprintf("%s/%s/%s/%s", instance, tc.key, effect, source), func(t *testing.T) {
						retentionAuthTest{
							obj: obj, router: router, bucket: bucket,
							before: governance, after: shorter,
							cred: cred, header: header, want: want,
						}.run(t)
					})
				}
			}
		}
	}})
}

// A request that removes the retention has no mode and no date. Conditions must
// allow it both with these keys absent and with the empty mode and zero date
// that earlier releases evaluated, so neither form of a Deny is lost.
func TestAPIPutObjectRetentionRemovalConditions(t *testing.T) {
	const (
		statement = `{"Effect":%q,"Action":[%s],"Resource":"arn:aws:s3:::%s/*"%s}`
		retain    = `"s3:PutObjectRetention"`
		bypass    = `"s3:BypassGovernanceRetention"`
		mode      = "object-lock-mode"
		date      = "object-lock-retain-until-date"
	)
	var none objectlock.ObjectRetention
	governance := testRetentionIn(objectlock.RetGovernance, 20)
	policies := []struct {
		name, effect, operator, key, value string
		remove, set                        bool // whether the condition allows removing and setting GOVERNANCE
	}{
		{"deny-null-mode", "Deny", "Null", mode, "true", false, true},
		{"deny-null-date", "Deny", "Null", date, "true", false, true},
		{"deny-not-null-mode", "Deny", "Null", mode, "false", false, false},
		{"deny-not-null-date", "Deny", "Null", date, "false", false, false},
		{"allow-not-null-mode", "Allow", "Null", mode, "false", false, true},
		{"allow-not-null-date", "Allow", "Null", date, "false", false, true},
		{"allow-null-mode", "Allow", "Null", mode, "true", false, false},
		{"allow-null-date", "Allow", "Null", date, "true", false, false},
		{"deny-early-date", "Deny", "DateLessThan", date, "2020-01-01T00:00:00Z", false, true},
		{"deny-late-date", "Deny", "DateGreaterThan", date, "2020-01-01T00:00:00Z", true, false},
		{"allow-early-date", "Allow", "DateLessThan", date, "2020-01-01T00:00:00Z", false, false},
		{"deny-empty-mode", "Deny", "StringEquals", mode, "", false, true},
		{"deny-not-compliance", "Deny", "StringNotEquals", mode, "COMPLIANCE", false, false},
		{"deny-compliance", "Deny", "StringEquals", mode, "COMPLIANCE", true, true},
		{"allow-empty-mode", "Allow", "StringEquals", mode, "", false, false},
		{"allow-not-compliance", "Allow", "StringNotEquals", mode, "COMPLIANCE", true, true},
		{"allow-zero-days", "Allow", "NumericEquals", "object-lock-remaining-retention-days", "0", true, false},
	}
	changes := []struct {
		name          string
		before, after objectlock.ObjectRetention
		weakens       bool
	}{
		{"remove-governance", governance, none, true},
		{"remove-expired", testRetentionIn(objectlock.RetGovernance, -2), none, false},
		{"remove-none", none, none, false},
		{"set", none, governance, false},
		{"shorten", governance, testRetentionIn(objectlock.RetGovernance, 10), true},
		{"extend", governance, testRetentionIn(objectlock.RetGovernance, 40), false},
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		// Claims with the names of the keys must not make them present.
		claims := newRetentionTestSTS(t, user, map[string]any{mode: "GOVERNANCE", "ldap" + date: amztime.ISO8601Format(governance.RetainUntilDate.UTC())})
		run := func(name string, cred auth.Credentials, denied func(removes, weakens bool) bool) {
			for _, change := range changes {
				want := ErrNone
				if denied(!change.after.Mode.Valid(), change.weakens) {
					want = ErrAccessDenied
				}
				header := bypassHeader("true")
				if cred.IsTemp() {
					header.Set(xhttp.AmzSecurityToken, cred.SessionToken)
				} else {
					// Neither must headers.
					header.Set(xhttp.AmzObjectLockMode, "GOVERNANCE")
					header.Set("Object-Lock-Mode", "GOVERNANCE")
				}
				t.Run(instance+"/"+name+"/"+change.name, func(t *testing.T) {
					retentionAuthTest{
						obj: obj, router: router, bucket: bucket,
						before: change.before, after: change.after,
						cred: cred, header: header, want: want,
					}.run(t)
				})
			}
		}
		for _, p := range policies {
			// Put the condition on one action and grant the other without it.
			for _, action := range []string{retain, bypass} {
				granted := bypass
				if action == bypass {
					granted = retain
				}
				if p.effect == "Deny" {
					granted = retain + "," + bypass
				}
				condition := fmt.Sprintf(`,"Condition":{%q:{"s3:%s":%q}}`, p.operator, p.key, p.value)
				setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(statement+","+statement, "Allow", granted, bucket, "", p.effect, action, bucket, condition))
				denied := func(removes, weakens bool) bool {
					allowed := p.set
					if removes {
						allowed = p.remove
					}
					return !allowed && (action == retain || weakens)
				}
				run(p.name+"/"+strings.Trim(action, `"`)+"/user", user, denied)
				run(p.name+"/"+strings.Trim(action, `"`)+"/claims", claims, denied)
			}
		}
		allowed := func(_, _ bool) bool { return false }
		run("root", root, allowed)
		for name, actions := range map[string]string{"unconditional": retain + "," + bypass, "all-actions": `"s3:*"`} {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(statement, "Allow", actions, bucket, ""))
			run(name+"/user", user, allowed)
			run(name+"/claims", claims, allowed)
		}
	}})
}

// A date without a mode must not count as a request to remove the retention,
// even if nothing is left of the date in milliseconds.
func TestAPIPutObjectRetentionDateWithoutMode(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		for _, date := range []string{"0001-01-01T00:00:00Z", "0001-01-01T00:00:00.0009Z", "0001-01-01T00:00:00.001Z", "2099-01-01T00:00:00Z", ""} {
			t.Run(instance+"/date="+date, func(t *testing.T) {
				retentionAuthTest{
					obj: obj, router: router, bucket: bucket,
					before: testRetentionIn(objectlock.RetGovernance, 20),
					body:   "<Retention><RetainUntilDate>" + date + "</RetainUntilDate></Retention>",
					cred:   root, header: bypassHeader("true"), want: ErrMalformedXML,
				}.run(t)
			})
		}
	}})
}

// A maximum number of days applies to any date, however far away.
func TestAPIPutObjectRetentionFarDates(t *testing.T) {
	const maxDays = 110000
	now := UTCNow().Truncate(time.Second)
	compliance := func(until time.Time) objectlock.ObjectRetention {
		return objectlock.ObjectRetention{Mode: objectlock.RetCompliance, RetainUntilDate: objectlock.RetentionDate{Time: until}}
	}
	active := testRetentionIn(objectlock.RetCompliance, 20)
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, p := range []struct{ name, policy string }{
			{"deny", `{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*"},{"Effect":"Deny","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"NumericGreaterThan":{"s3:object-lock-remaining-retention-days":"%[2]d"}}}`},
			{"allow", `{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"NumericLessThanEquals":{"s3:object-lock-remaining-retention-days":"%[2]d"}}}`},
		} {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(p.policy, bucket, maxDays))
			for _, before := range []objectlock.ObjectRetention{{}, active} {
				for _, tc := range []struct {
					name  string
					until time.Time
					want  APIErrorCode
				}{
					{"below", now.AddDate(0, 0, maxDays), ErrNone},
					{"above", now.AddDate(0, 0, maxDays+2), ErrAccessDenied},
					{"last-date", time.Date(9999, time.December, 31, 23, 59, 59, 0, time.UTC), ErrAccessDenied},
				} {
					t.Run(fmt.Sprintf("%s/%s/from=%s/%s", instance, p.name, before.Mode, tc.name), func(t *testing.T) {
						retentionAuthTest{
							obj: obj, router: router, bucket: bucket,
							before: before, after: compliance(tc.until),
							cred: user, want: tc.want,
						}.run(t)
					})
				}
			}
		}
	}})
}

// A date that could not be read back after it is stored must be rejected: the
// stored retention would count as expired (issue #193).
func TestAPIPutObjectRetentionUnstorableDate(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%s/*"}`, bucket))
		for _, before := range []objectlock.ObjectRetention{
			{}, testRetentionIn(objectlock.RetGovernance, 20), testRetentionIn(objectlock.RetCompliance, 20),
		} {
			for _, identity := range []struct {
				name string
				cred auth.Credentials
			}{{"user", user}, {"root", root}} {
				t.Run(fmt.Sprintf("%s/from=%s/%s", instance, before.Mode, identity.name), func(t *testing.T) {
					object := "unstorable-" + mustGetUUID()
					metadata := map[string]string{}
					mode := objectlock.RetCompliance
					if before.Mode.Valid() {
						mode = before.Mode
						metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = string(mode)
						metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = amztime.ISO8601Format(before.RetainUntilDate.UTC())
					}
					info, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{Versioned: true, UserDefined: metadata})
					if err != nil {
						t.Fatal(err)
					}
					target := getGetObjectURL("", bucket, object) + "?versionId=" + info.VersionID
					body := fmt.Sprintf("<Retention><Mode>%s</Mode><RetainUntilDate>%s</RetainUntilDate></Retention>", mode, unstorableRetentionDate)
					rec := existingTagsTestRequest(t, router, http.MethodPut, target+"&retention", body, nil, identity.cred)
					if rec.Code != http.StatusBadRequest {
						t.Errorf("PutObjectRetention HTTP %d, want 400", rec.Code)
					}
					opts := ObjectOptions{VersionID: info.VersionID}
					stored, err := obj.GetObjectInfo(t.Context(), bucket, object, opts)
					if err != nil {
						t.Fatal(err)
					}
					got := objectlock.GetObjectRetentionMeta(stored.UserDefined)
					if got.Mode != before.Mode || !got.RetainUntilDate.Equal(before.RetainUntilDate.Time) {
						t.Errorf("stored retention %s, want %s", got.String(), before.String())
					}
					if !before.Mode.Valid() {
						return
					}
					// The version is still protected.
					rec = existingTagsTestRequest(t, router, http.MethodDelete, target, "", nil, root)
					if locked := errorCodes.ToAPIErr(ErrObjectLocked); rec.Code != locked.HTTPStatusCode || apiErrorCode(t, rec) != locked.Code {
						t.Errorf("DELETE HTTP %d %q, want %d %q", rec.Code, apiErrorCode(t, rec), locked.HTTPStatusCode, locked.Code)
					}
					if _, err = obj.GetObjectInfo(t.Context(), bucket, object, opts); err != nil {
						t.Errorf("retained version is gone: %v", err)
					}
				})
			}
		}
	}})
}

// The remaining days use the retain-until date as it is stored, in milliseconds.
func TestRemainingRetentionDays(t *testing.T) {
	const day = 24 * time.Hour
	now := time.Date(2030, time.January, 1, 12, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		name        string
		retainUntil time.Time
		now         time.Time
		want        int
	}{
		{"removed", time.Time{}, now, 0},
		{"now", now, now, 0},
		{"expired-just-now", now.Add(-time.Millisecond), now, 0},
		{"expired", now.Add(-10 * day), now, 0},
		{"first-millisecond", now.Add(time.Millisecond), now, 1},
		{"below-one-day", now.Add(day - time.Millisecond), now, 1},
		{"one-day", now.Add(day), now, 1},
		{"one-day-sub-millisecond", now.Add(day + time.Millisecond - time.Nanosecond), now, 1},
		{"above-one-day", now.Add(day + time.Millisecond), now, 2},
		{"thirty-days", now.Add(30 * day), now, 30},
		{"thirty-days-sub-millisecond", now.Add(30*day + 999*time.Microsecond), now, 30},
		{"above-thirty-days", now.Add(30*day + time.Millisecond), now, 31},
		{"sub-millisecond-only", now.Add(999 * time.Microsecond), now, 0},
		{"sub-millisecond-clock", now.Add(day), now.Add(999 * time.Microsecond), 1},
		{"hundred-years", now.AddDate(0, 0, 36525), now, 36525},
		// A time.Duration holds at most 106751 whole days.
		{"above-duration", now.AddDate(0, 0, 200000), now, 200000},
		{"above-duration-sub-millisecond", now.AddDate(0, 0, 200000).Add(999 * time.Microsecond), now, 200000},
		{"above-duration-next-day", now.AddDate(0, 0, 200000).Add(time.Millisecond), now, 200001},
		{"last-date", time.Date(9999, time.December, 31, 23, 59, 59, 999e6, time.UTC), now, 2910982},
		{"expired-above-duration", now.AddDate(0, 0, -200000), now, 0},
		{"other-zone", now.Add(day + 999*time.Microsecond).In(time.FixedZone("", 8*3600)), now, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := remainingRetentionDays(tc.retainUntil, tc.now); got != tc.want {
				t.Errorf("remaining days %d, want %d", got, tc.want)
			}
		})
	}
}
