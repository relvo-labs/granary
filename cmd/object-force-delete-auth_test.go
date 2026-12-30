// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bufio"
	"bytes"
	"context"
	"crypto/md5"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/mux"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/config"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// forceDeleteRecorder counts the object lookups and deletes of a request, to
// prove that a denied force-delete reaches neither.
type forceDeleteRecorder struct {
	ObjectLayer
	bucket string
	calls  atomic.Int32
}

func (l *forceDeleteRecorder) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == l.bucket {
		l.calls.Add(1)
	}
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

func (l *forceDeleteRecorder) DeleteObject(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	if bucket == l.bucket {
		l.calls.Add(1)
	}
	return l.ObjectLayer.DeleteObject(ctx, bucket, object, opts)
}

// DeleteBucket keeps the bucket: a bucket force-delete that passes
// authorization ends with BucketNotEmpty.
func (l *forceDeleteRecorder) DeleteBucket(_ context.Context, bucket string, _ DeleteBucketOptions) error {
	return BucketNotEmpty{Bucket: bucket}
}

func forceDeletePolicy(t *testing.T, statements ...string) *policy.Policy {
	t.Helper()
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func forceDeleteUser(t *testing.T, statements ...string) auth.Credentials {
	t.Helper()
	cred := newTaggingTestUser(t)
	name := "force-delete-" + strings.ToLower(cred.AccessKey)
	if _, err := globalIAMSys.SetPolicy(t.Context(), name, *forceDeletePolicy(t, statements...)); err != nil {
		t.Fatal(err)
	}
	if _, err := globalIAMSys.PolicyDBSet(t.Context(), cred.AccessKey, name, regUser, false); err != nil {
		t.Fatal(err)
	}
	return cred
}

// forceDeleteBucketPolicy sets the bucket policy that anonymous requests use.
func forceDeleteBucketPolicy(t *testing.T, bucket string, statements ...string) {
	t.Helper()
	config := `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
	config = strings.ReplaceAll(config, `"Effect":`, `"Principal":"*","Effect":`)
	p, err := policy.ParseBucketPolicyConfig(strings.NewReader(config), bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta, err := globalBucketMetadataSys.Get(bucket)
	if err != nil {
		t.Fatal(err)
	}
	meta.policyConfig = p
	globalBucketMetadataSys.Set(bucket, meta)
}

// forceDeleteDo sends a DELETE through the HTTP parser, so header casing
// and repetition are handled as on the wire. Requests without an
// access key are anonymous.
func forceDeleteDo(t *testing.T, router http.Handler, target string, h http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	if cred.SessionToken != "" {
		h = h.Clone()
		h.Set(xhttp.AmzSecurityToken, cred.SessionToken)
	}
	var r *http.Request
	if cred.AccessKey != "" {
		r = sourceIdentityRequest(t, http.MethodDelete, target, nil, h, cred)
	} else {
		req, err := newTestRequest(http.MethodDelete, target, 0, nil)
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range h {
			req.Header[k] = v
		}
		var wire bytes.Buffer
		if err = req.Write(&wire); err != nil {
			t.Fatal(err)
		}
		if r, err = http.ReadRequest(bufio.NewReader(&wire)); err != nil {
			t.Fatal(err)
		}
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, r)
	return rec
}

// forceDeleteFixture writes two versions of two objects under prefix, the
// second one hidden by a delete marker.
func forceDeleteFixture(t *testing.T, obj ObjectLayer, bucket, prefix string) []string {
	t.Helper()
	for _, key := range []string{prefix + "one", prefix + "two"} {
		writeVersionFixture(t, obj, bucket, key, "")
		writeVersionFixture(t, obj, bucket, key, "")
	}
	if _, err := obj.DeleteObject(t.Context(), bucket, prefix+"two", ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	versions := forceDeleteVersions(t, obj, bucket, prefix)
	if len(versions) != 5 {
		t.Fatalf("fixture has %d versions, want 5: %v", len(versions), versions)
	}
	return versions
}

func forceDeleteVersions(t *testing.T, obj ObjectLayer, bucket, prefix string) (versions []string) {
	t.Helper()
	res, err := obj.ListObjectVersions(t.Context(), bucket, prefix, "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	for _, oi := range res.Objects {
		versions = append(versions, fmt.Sprintf("%s %s marker=%t", oi.Name, oi.VersionID, oi.DeleteMarker))
	}
	return versions
}

// Issue #199: an object force-delete permanently removes every object and
// version under the name, so s3:DeleteObject alone must not allow it. It also
// needs s3:ForceDeleteBucket on the bucket, like a bucket force-delete.
func TestAPIForceDeleteObjectAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
			t.Run(instance, func(t *testing.T) {
				testAPIForceDeleteObjectAuthorization(t, obj, bucket, router, root)
			})
		},
	})
}

func testAPIForceDeleteObjectAuthorization(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, root auth.Credentials) {
	sourceIdentityEnableVersioning(t, router, bucket, root)

	statement := func(effect, action, resource string) string {
		return fmt.Sprintf(`{"Effect":%q,"Action":%q,"Resource":"arn:aws:s3:::%s"}`, effect, action, resource)
	}
	allowDelete := statement("Allow", "s3:DeleteObject", bucket+"/*")
	allowForce := statement("Allow", "s3:ForceDeleteBucket", bucket)
	denyForce := statement("Deny", "s3:ForceDeleteBucket", bucket)
	allowAll := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:*","Resource":["arn:aws:s3:::%s","arn:aws:s3:::%s/*"]}`, bucket, bucket)

	deleter := forceDeleteUser(t, allowDelete)
	both := forceDeleteUser(t, allowDelete, allowForce)
	wildcard := forceDeleteUser(t, allowAll)
	anonymous := auth.Credentials{}

	serviceAccount := func(parent auth.Credentials, session *policy.Policy) auth.Credentials {
		cred, _, err := globalIAMSys.NewServiceAccount(t.Context(), parent.AccessKey, nil, newServiceAccountOpts{sessionPolicy: session})
		if err != nil {
			t.Fatal(err)
		}
		cred.SessionToken = "" // service account requests carry no token
		return cred
	}
	stsRouter := mux.NewRouter()
	registerSTSRouter(stsRouter)
	stsServer := httptest.NewServer(stsRouter)
	defer stsServer.Close()
	assumeRole := func(parent auth.Credentials, statements ...string) auth.Credentials {
		opts := credentials.STSAssumeRoleOptions{AccessKey: parent.AccessKey, SecretKey: parent.SecretKey}
		if len(statements) > 0 {
			opts.Policy = `{"Version":"2012-10-17","Statement":[` + strings.Join(statements, ",") + `]}`
		}
		provider := credentials.STSAssumeRole{Client: stsServer.Client(), STSEndpoint: stsServer.URL, Options: opts}
		value, err := provider.Retrieve()
		if err != nil {
			t.Fatal(err)
		}
		return auth.Credentials{AccessKey: value.AccessKeyID, SecretKey: value.SecretAccessKey, SessionToken: value.SessionToken}
	}

	force := http.Header{http.CanonicalHeaderKey(xhttp.MinIOForceDelete): {"true"}}
	target := func(key string) string { return getDeleteObjectURL("", bucket, key) }

	// doDenied requires AccessDenied without any object lookup or delete.
	doDenied := func(t *testing.T, target string, h http.Header, cred auth.Credentials) APIErrorResponse {
		t.Helper()
		recorder := &forceDeleteRecorder{ObjectLayer: obj, bucket: bucket}
		setObjectLayer(recorder)
		defer setObjectLayer(obj)
		rec := forceDeleteDo(t, router, target, h, cred)
		var res APIErrorResponse
		if rec.Code != http.StatusForbidden {
			t.Errorf("HTTP %d, want 403: %s", rec.Code, rec.Body.String())
		} else if err := xmlDecoder(rec.Body, &res, int64(rec.Body.Len())); err != nil || res.Code != "AccessDenied" {
			t.Errorf("error code %q (%v), want AccessDenied", res.Code, err)
		}
		if calls := recorder.calls.Load(); calls != 0 {
			t.Errorf("denied force-delete made %d object layer calls, want 0", calls)
		}
		return res
	}
	assertVersions := func(t *testing.T, prefix string, want []string) {
		t.Helper()
		if got := forceDeleteVersions(t, obj, bucket, prefix); !slices.Equal(got, want) {
			t.Errorf("versions under %q changed:\n got %v\nwant %v", prefix, got, want)
		}
	}

	// The request form of a force-delete must not matter.
	replica := force.Clone()
	replica.Set(xhttp.AmzBucketReplicationStatus, "REPLICA")
	replica.Set(xhttp.MinIOSourceReplicationRequest, "true")
	replicator := forceDeleteUser(t, allowDelete, statement("Allow", "s3:ReplicateDelete", bucket+"/*"))
	for i, tc := range []struct {
		name   string
		header string
		values []string
		target func(prefix string) string
		extra  http.Header
		cred   auth.Credentials
	}{
		{name: "true"},
		{name: "1", values: []string{"1"}},
		{name: "t", values: []string{"t"}},
		{name: "T", values: []string{"T"}},
		{name: "TRUE", values: []string{"TRUE"}},
		{name: "True", values: []string{"True"}},
		{name: "header-upper", header: "X-MINIO-FORCE-DELETE"},
		{name: "header-mixed", header: "x-MiNiO-fOrCe-DeLeTe"},
		{name: "repeated-true-false", values: []string{"true", "false"}},
		{name: "repeated-true-true", values: []string{"true", "true"}},
		{name: "without-slash", target: func(p string) string { return target(strings.TrimSuffix(p, "/")) }},
		{name: "existing-object", target: func(p string) string { return target(p + "one") }},
		{name: "encoded-name", target: func(p string) string { return target("") + "%64" + p[1:] }},
		{name: "encoded-slash", target: func(p string) string { return target("") + strings.TrimSuffix(p, "/") + "%2F" }},
		{name: "version-id", target: func(p string) string {
			return makeTestTargetURL("", bucket, p+"one", url.Values{xhttp.VersionID: {nullVersionID}})
		}},
		{name: "replica", extra: replica, cred: replicator},
	} {
		t.Run("denied-form/"+tc.name, func(t *testing.T) {
			prefix := fmt.Sprintf("denied-form-%d/", i)
			before := forceDeleteFixture(t, obj, bucket, prefix)
			h := http.Header{}
			if tc.extra != nil {
				h = tc.extra.Clone()
			}
			name, values := http.CanonicalHeaderKey(xhttp.MinIOForceDelete), []string{"true"}
			if tc.header != "" {
				name = tc.header
			}
			if tc.values != nil {
				values = tc.values
			}
			h[name] = values
			u := target(prefix)
			if tc.target != nil {
				u = tc.target(prefix)
			}
			cred := tc.cred
			if cred.AccessKey == "" {
				cred = deleter
			}
			doDenied(t, u, h, cred)
			assertVersions(t, prefix, before)
		})
	}

	// Both permissions are needed, on the right resources and through every
	// kind of credential; an explicit Deny wins.
	for i, tc := range []struct {
		name string
		cred auth.Credentials
	}{
		{"explicit-deny", forceDeleteUser(t, allowDelete, allowForce, denyForce)},
		{"wildcard-explicit-deny", forceDeleteUser(t, allowAll, denyForce)},
		{"delete-bucket-only", forceDeleteUser(t, allowDelete, statement("Allow", "s3:DeleteBucket", bucket))},
		{"force-on-prefix-only", forceDeleteUser(t, allowDelete, statement("Allow", "s3:ForceDeleteBucket", bucket+"/denied-*"))},
		{"force-on-other-bucket", forceDeleteUser(t, allowDelete, statement("Allow", "s3:ForceDeleteBucket", bucket+"-other"))},
		{"service-account-inherited", serviceAccount(deleter, nil)},
		{"service-account-session-policy", serviceAccount(both, forceDeletePolicy(t, allowDelete))},
		{"service-account-session-deny", serviceAccount(both, forceDeletePolicy(t, allowDelete, allowForce, denyForce))},
		{"sts-inherited", assumeRole(deleter)},
		{"sts-session-policy", assumeRole(both, allowDelete)},
		{"sts-session-policy-wider-than-parent", assumeRole(deleter, allowAll)},
	} {
		t.Run("denied-identity/"+tc.name, func(t *testing.T) {
			prefix := fmt.Sprintf("denied-identity-%d/", i)
			// The identity is valid and may delete single objects.
			key := fmt.Sprintf("single-%d", i)
			first := writeVersionFixture(t, obj, bucket, key, "")
			if rec := forceDeleteDo(t, router, target(key), http.Header{}, tc.cred); rec.Code != http.StatusNoContent {
				t.Fatalf("ordinary DELETE HTTP %d: %s", rec.Code, rec.Body.String())
			}
			writeVersionUnchanged(t, obj, bucket, first, 2)

			before := forceDeleteFixture(t, obj, bucket, prefix)
			doDenied(t, target(prefix), force, tc.cred)
			assertVersions(t, prefix, before)
		})
	}

	t.Run("denied-without-delete-object", func(t *testing.T) {
		const prefix = "denied-force-only/"
		before := forceDeleteFixture(t, obj, bucket, prefix)
		rec := forceDeleteDo(t, router, target(prefix), force, forceDeleteUser(t, allowForce))
		if rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "AccessDenied" {
			t.Errorf("HTTP %d, want 403 AccessDenied", rec.Code)
		}
		assertVersions(t, prefix, before)
	})

	t.Run("denied-anonymous", func(t *testing.T) {
		for i, statements := range [][]string{
			{allowDelete},
			{allowDelete, allowForce, denyForce},
		} {
			prefix := fmt.Sprintf("denied-anonymous-%d/", i)
			before := forceDeleteFixture(t, obj, bucket, prefix)
			forceDeleteBucketPolicy(t, bucket, statements...)
			doDenied(t, target(prefix), force, anonymous)
			assertVersions(t, prefix, before)
		}
	})

	t.Run("denied-hides-existence", func(t *testing.T) {
		const prefix = "denied-existence/"
		before := forceDeleteFixture(t, obj, bucket, prefix)
		for _, key := range []string{prefix + "one", prefix + "missing", "missing/"} {
			res := doDenied(t, target(key), force, deleter)
			if want := errorCodes.ToAPIErr(ErrAccessDenied).Description; res.Message != want {
				t.Errorf("%q: message %q, want %q", key, res.Message, want)
			}
		}
		assertVersions(t, prefix, before)
	})

	for i, tc := range []struct {
		name string
		cred auth.Credentials
	}{
		{"root", root},
		{"wildcard", wildcard},
		{"both-permissions", both},
		{"service-account-inherited", serviceAccount(both, nil)},
		{"service-account-session-policy", serviceAccount(wildcard, forceDeletePolicy(t, allowDelete, allowForce))},
		{"sts-inherited", assumeRole(both)},
		{"sts-session-policy", assumeRole(wildcard, allowDelete, allowForce)},
		{"anonymous", anonymous},
	} {
		t.Run("allowed/"+tc.name, func(t *testing.T) {
			if tc.cred.AccessKey == "" {
				forceDeleteBucketPolicy(t, bucket, allowDelete, allowForce)
			}
			prefix, sibling := fmt.Sprintf("allowed-%d/", i), fmt.Sprintf("allowed-%d-sibling/", i)
			forceDeleteFixture(t, obj, bucket, prefix)
			before := forceDeleteFixture(t, obj, bucket, sibling)
			if rec := forceDeleteDo(t, router, target(prefix), force, tc.cred); rec.Code != http.StatusNoContent {
				t.Errorf("HTTP %d, want 204: %s", rec.Code, rec.Body.String())
			}
			assertVersions(t, prefix, nil)
			assertVersions(t, sibling, before)
		})
	}

	// Without an effective force-delete nothing changes, even for an identity
	// that is explicitly denied s3:ForceDeleteBucket.
	noForce := forceDeleteUser(t, allowDelete, denyForce)
	for i, tc := range []struct {
		name   string
		values []string
		query  url.Values
	}{
		{name: "absent"},
		{name: "false", values: []string{"false"}},
		{name: "0", values: []string{"0"}},
		{name: "FALSE", values: []string{"FALSE"}},
		{name: "empty", values: []string{""}},
		{name: "repeated-false-true", values: []string{"false", "true"}},
		{name: "query-only", query: url.Values{xhttp.MinIOForceDelete: {"true", "true"}}},
	} {
		t.Run("ordinary/"+tc.name, func(t *testing.T) {
			key := fmt.Sprintf("ordinary-%d", i)
			first := writeVersionFixture(t, obj, bucket, key, "")
			below := forceDeleteFixture(t, obj, bucket, key+"-below/")
			h := http.Header{}
			if tc.values != nil {
				h[http.CanonicalHeaderKey(xhttp.MinIOForceDelete)] = tc.values
			}
			rec := forceDeleteDo(t, router, makeTestTargetURL("", bucket, key, tc.query), h, noForce)
			if rec.Code != http.StatusNoContent || !slices.Equal(rec.Header()[xhttp.AmzDeleteMarker], []string{"true"}) {
				t.Fatalf("HTTP %d, delete marker %q, want a new delete marker: %s", rec.Code, rec.Header()[xhttp.AmzDeleteMarker], rec.Body.String())
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: first.VersionID}); err != nil {
				t.Errorf("ordinary DELETE removed the version: %v", err)
			}

			query := url.Values{xhttp.VersionID: {first.VersionID}}
			for k, v := range tc.query {
				query[k] = v
			}
			rec = forceDeleteDo(t, router, makeTestTargetURL("", bucket, key, query), h, noForce)
			if rec.Code != http.StatusNoContent || !slices.Equal(rec.Header()[xhttp.AmzVersionID], []string{first.VersionID}) {
				t.Fatalf("version DELETE HTTP %d: %s", rec.Code, rec.Body.String())
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: first.VersionID}); !isErrVersionNotFound(err) {
				t.Errorf("version DELETE kept the version: %v", err)
			}
			assertVersions(t, key+"-below/", below)
		})
	}

	t.Run("invalid-value", func(t *testing.T) {
		const prefix = "invalid/"
		before := forceDeleteFixture(t, obj, bucket, prefix)
		for _, value := range []string{"yes", "true,true", "%74rue", "tRuE"} {
			for _, cred := range []auth.Credentials{deleter, root} {
				h := http.Header{http.CanonicalHeaderKey(xhttp.MinIOForceDelete): {value}}
				if rec := forceDeleteDo(t, router, target(prefix), h, cred); rec.Code != http.StatusInternalServerError {
					t.Errorf("%q: HTTP %d, want the unchanged 500", value, rec.Code)
				}
			}
		}
		assertVersions(t, prefix, before)
	})

	// DeleteObjects ignores the header and deletes only the listed keys.
	t.Run("multi-delete", func(t *testing.T) {
		const prefix = "multi/"
		below := forceDeleteFixture(t, obj, bucket, prefix)
		first := writeVersionFixture(t, obj, bucket, "multi-single", "")
		body := []byte(`<Delete><Object><Key>multi-single</Key></Object></Delete>`)
		sum := md5.Sum(body)
		h := force.Clone()
		h.Set("Content-MD5", base64.StdEncoding.EncodeToString(sum[:]))
		rec := sourceIdentityDoStatus(t, router, http.MethodPost, getMultiDeleteObjectURL("", bucket), body, h, noForce, http.StatusOK)
		if strings.Contains(rec.Body.String(), "<Error>") || !strings.Contains(rec.Body.String(), "<DeleteMarker>true</DeleteMarker>") {
			t.Errorf("multi-delete did not write a delete marker: %s", rec.Body.String())
		}
		if _, err := obj.GetObjectInfo(t.Context(), bucket, "multi-single", ObjectOptions{VersionID: first.VersionID}); err != nil {
			t.Errorf("multi-delete removed the version: %v", err)
		}
		assertVersions(t, prefix, below)
	})

	// Last, because it turns Object Lock on for the bucket.
	t.Run("object-lock", func(t *testing.T) {
		const prefix = "locked/"
		before := forceDeleteFixture(t, obj, bucket, prefix)
		writeVersionBucket(bucket)
		for _, cred := range []auth.Credentials{root, wildcard, both} {
			rec := forceDeleteDo(t, router, target(prefix), force, cred)
			if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "force-delete is forbidden on Object Locking enabled buckets") {
				t.Errorf("HTTP %d, want the Object Lock rejection: %s", rec.Code, rec.Body.String())
			}
		}
		doDenied(t, target(prefix), force, deleter)
		assertVersions(t, prefix, before)
	})
}

// Issue #199: policy conditions on s3:ForceDeleteBucket must see the same
// values for an object force-delete as for a bucket force-delete. Replication
// headers make the option parser record the site region in the request info,
// which anonymous requests would expose as s3:LocationConstraint.
func TestAPIForceDeleteLocationCondition(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{
		t: t,
		objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
			t.Run(instance, func(t *testing.T) {
				testAPIForceDeleteLocationCondition(t, obj, bucket, router, root)
			})
		},
	})
}

func testAPIForceDeleteLocationCondition(t *testing.T, obj ObjectLayer, bucket string, router http.Handler, root auth.Credentials) {
	sourceIdentityEnableVersioning(t, router, bucket, root)

	const region = "us-west-2"
	setRegion := func(region string) {
		site, err := config.LookupSite(config.KVS{config.KV{Key: config.RegionKey, Value: region}}, config.KVS{})
		if err != nil {
			t.Fatal(err)
		}
		globalSite.Update(site)
	}
	oldRegion := globalSite.Region()
	setRegion(region)
	defer setRegion(oldRegion)
	if got := globalSite.Region(); got != region {
		t.Fatalf("site region %q, want %q", got, region)
	}

	allow := []string{
		fmt.Sprintf(`{"Effect":"Allow","Action":["s3:DeleteObject","s3:ReplicateDelete"],"Resource":"arn:aws:s3:::%s/*"}`, bucket),
		fmt.Sprintf(`{"Effect":"Allow","Action":["s3:DeleteBucket","s3:ForceDeleteBucket"],"Resource":"arn:aws:s3:::%s"}`, bucket),
	}
	for i, condition := range []struct {
		name, json string
		denied     bool
	}{
		{"absent", `{"Null":{"s3:LocationConstraint":"true"}}`, true},
		{"not-site-region", `{"StringNotEquals":{"s3:LocationConstraint":"` + region + `"}}`, true},
		{"present", `{"Null":{"s3:LocationConstraint":"false"}}`, false},
		{"site-region", `{"StringEquals":{"s3:LocationConstraint":"` + region + `"}}`, false},
	} {
		for j, form := range []struct {
			name  string
			extra map[string]string
		}{
			{"plain", nil},
			{"replication-request", map[string]string{xhttp.MinIOSourceReplicationRequest: "true"}},
			{"replication-request-false", map[string]string{xhttp.MinIOSourceReplicationRequest: "false"}},
			{"replica", map[string]string{xhttp.MinIOSourceReplicationRequest: "true", xhttp.AmzBucketReplicationStatus: "REPLICA"}},
		} {
			t.Run("deny-"+condition.name+"/"+form.name, func(t *testing.T) {
				prefix := fmt.Sprintf("location-%d-%d/", i, j)
				before := forceDeleteFixture(t, obj, bucket, prefix)
				forceDeleteBucketPolicy(t, bucket, append(slices.Clone(allow),
					fmt.Sprintf(`{"Effect":"Deny","Action":"s3:ForceDeleteBucket","Resource":"arn:aws:s3:::%s","Condition":%s}`, bucket, condition.json))...)

				h := http.Header{}
				h.Set(xhttp.MinIOForceDelete, "true")
				for k, v := range form.extra {
					h.Set(k, v)
				}
				recorder := &forceDeleteRecorder{ObjectLayer: obj, bucket: bucket}
				setObjectLayer(recorder)
				defer setObjectLayer(obj)
				bucketRec := forceDeleteDo(t, router, getDeleteBucketURL("", bucket), h, auth.Credentials{})
				objectRec := forceDeleteDo(t, router, getDeleteObjectURL("", bucket, prefix), h, auth.Credentials{})

				if condition.denied {
					for level, rec := range map[string]*httptest.ResponseRecorder{"bucket": bucketRec, "object": objectRec} {
						if rec.Code != http.StatusForbidden || apiErrorCode(t, rec) != "AccessDenied" {
							t.Errorf("%s force-delete HTTP %d, want 403 AccessDenied", level, rec.Code)
						}
					}
					if calls := recorder.calls.Load(); calls != 0 {
						t.Errorf("denied force-delete made %d object layer calls, want 0", calls)
					}
				} else {
					if bucketRec.Code != http.StatusConflict || apiErrorCode(t, bucketRec) != "BucketNotEmpty" {
						t.Errorf("bucket force-delete HTTP %d, want it to reach the object layer", bucketRec.Code)
					}
					if objectRec.Code != http.StatusNoContent {
						t.Errorf("object force-delete HTTP %d, want 204: %s", objectRec.Code, objectRec.Body.String())
					}
					before = nil
				}
				if got := forceDeleteVersions(t, obj, bucket, prefix); !slices.Equal(got, before) {
					t.Errorf("versions under %q:\n got %v\nwant %v", prefix, got, before)
				}
			})
		}
	}
}
