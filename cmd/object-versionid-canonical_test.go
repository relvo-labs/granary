// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	versionIDTestTarget = "abcdef12-3456-4789-abcd-ef1234567890"
	versionIDTestOther  = "fedcba98-7654-4321-bcde-f01234567890"
	versionIDTestNil    = "00000000-0000-0000-0000-000000000000"
)

// versionIDTestSpellings returns strings that select the same version as id,
// a UUID in standard form.
func versionIDTestSpellings(id string) map[string]string {
	return map[string]string{
		"standard":     id,
		"upper":        strings.ToUpper(id),
		"mixed":        strings.ToUpper(id[:8]) + id[8:],
		"spaces":       " " + id + " ",
		"tab-newline":  "\t" + id + "\n",
		"braces":       "{" + id + "}",
		"any-brackets": "x" + strings.ToUpper(id) + "y",
		"urn":          "urn:uuid:" + id,
		"urn-upper":    "URN:UUID:" + strings.ToUpper(id),
		"hex":          strings.ReplaceAll(id, "-", ""),
		"hex-upper":    strings.ToUpper(strings.ReplaceAll(id, "-", "")),
	}
}

// s3:versionid is the version the operation selects, in the form the server
// reports it, whichever source supplies it and however it is written (#238).
func TestVersionIDConditionValueCanonical(t *testing.T) {
	check := func(t *testing.T, r *http.Request, cred auth.Credentials, want string) {
		t.Helper()
		values := getConditionValues(r, "", cred)
		if got := conditionLookup(values, condition.S3VersionID); len(got) != 1 || got[0] != want {
			t.Errorf("s3:versionid = %q, want %q", got, want)
		}
		for key := range values {
			if reservedConditionName(key) == "versionid" && key != "versionid" {
				t.Errorf("imported version ID alias %q", key)
			}
		}
	}
	request := func(t *testing.T, query string, header [][2]string) *http.Request {
		t.Helper()
		r := conditionTestRequest(query, header)
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		return r
	}

	cases := map[string][2]string{
		"empty":       {"", ""},
		"blank":       {" \t", ""},
		"null":        {"null", "null"},
		"null-spaces": {" null ", "null"},
	}
	for name, spelling := range versionIDTestSpellings(versionIDTestTarget) {
		cases[name] = [2]string{spelling, versionIDTestTarget}
	}
	// The storage layer keeps the null version under the nil UUID.
	for name, spelling := range versionIDTestSpellings(versionIDTestNil) {
		cases["nil-"+name] = [2]string{spelling, "null"}
	}
	// Only multi-delete accepts these, because it does not trim.
	for name, spelling := range versionIDTestUntrimmed(versionIDTestTarget) {
		cases["untrimmed-"+name] = [2]string{spelling, versionIDTestTarget}
	}
	for name, spelling := range versionIDTestUntrimmed(versionIDTestNil) {
		cases["untrimmed-nil-"+name] = [2]string{spelling, "null"}
	}
	// Operations reject these. The condition keeps the value as received.
	for _, invalid := range []string{
		"NULL", "not-a-uuid", " " + versionIDTestTarget[1:], versionIDTestTarget + "0",
		"{" + versionIDTestTarget, versionIDTestTarget + "," + versionIDTestOther, " NULL ",
	} {
		cases["invalid-"+invalid] = [2]string{invalid, invalid}
	}
	for name, tc := range cases {
		t.Run("query/"+name, func(t *testing.T) {
			check(t, request(t, url.Values{xhttp.VersionID: {tc[0]}}.Encode(), nil), auth.Credentials{}, tc[1])
		})
		t.Run("selected/"+name, func(t *testing.T) {
			// A copy source or multi-delete entry wins over the query.
			r := request(t, "versionId="+versionIDTestOther, nil)
			setExistingObjectTagsForVersion(r, "", tc[0])
			check(t, r, auth.Credentials{}, tc[1])
		})
	}

	encoded := ""
	for _, c := range []byte(strings.ToUpper(versionIDTestTarget)) {
		encoded += fmt.Sprintf("%%%02X", c)
	}
	for _, tc := range []struct{ name, query, want string }{
		{"absent", "", ""},
		{"encoded", "versionId=" + encoded, versionIDTestTarget},
		{"encoded-name", "version%49d=" + versionIDTestTarget, versionIDTestTarget},
		{"repeated-first", "versionId=" + strings.ToUpper(versionIDTestTarget) + "&versionId=" + versionIDTestOther, versionIDTestTarget},
		{"repeated-other-first", "versionId=" + versionIDTestOther + "&versionId=" + versionIDTestTarget, versionIDTestOther},
		{"repeated-empty-first", "versionId=&versionId=" + versionIDTestTarget, ""},
		{"alias-only", "versionid=" + versionIDTestTarget + "&VersionId=" + versionIDTestTarget + "&s3%3Aversionid=" + versionIDTestTarget + "&version%2549d=" + versionIDTestTarget, ""},
		{"alias-with-selected", "versionid=" + versionIDTestTarget + "&versionId=" + versionIDTestOther + "&VERSIONID=" + versionIDTestTarget, versionIDTestOther},
	} {
		for _, header := range [][][2]string{
			nil,
			{{"versionId", versionIDTestTarget}, {"Versionid", versionIDTestTarget}, {"S3:versionid", versionIDTestTarget}, {xhttp.AmzVersionID, versionIDTestTarget}},
		} {
			t.Run(fmt.Sprintf("%s/header=%t", tc.name, header != nil), func(t *testing.T) {
				check(t, request(t, tc.query, header), auth.Credentials{}, tc.want)
			})
		}
	}

	for _, name := range []string{"versionid", "versionId", "VersionID", "VERSIONID", "ldapversionid", "ldapVersionId"} {
		cred := auth.Credentials{AccessKey: "fixture", Claims: map[string]any{name: versionIDTestTarget, "sub": "subject"}}
		t.Run("claim/"+name, func(t *testing.T) {
			check(t, request(t, "", nil), cred, "")
			check(t, request(t, "versionId="+strings.ToUpper(versionIDTestOther), nil), cred, versionIDTestOther)
			r := request(t, "", nil)
			setExistingObjectTagsForVersion(r, "", "null")
			check(t, r, cred, "null")
			if got := conditionLookup(getConditionValues(r, "", cred), condition.JWTSub); len(got) != 1 || got[0] != "subject" {
				t.Errorf("jwt:sub = %q, want the claim", got)
			}
		})
	}
}

// versionIDTestUntrimmed returns strings that uuid.Parse accepts only with their
// surrounding white space: it ignores the first and last of 38 bytes, and
// trimming one of them leaves an invalid length.
func versionIDTestUntrimmed(id string) map[string]string {
	return map[string]string{
		"space-brace":    " " + id + "}",
		"brace-space":    "{" + id + " ",
		"tab-letter":     "\t" + strings.ToUpper(id) + "x",
		"letter-newline": "x" + id + "\n",
		"return-digit":   "\r" + strings.ToUpper(id) + "0",
	}
}

// The condition has to resolve every value that an operation accepts, with or
// without trimming it first.
func TestVersionIDConditionMatchesParser(t *testing.T) {
	for _, tc := range []struct{ id, want string }{
		{versionIDTestTarget, versionIDTestTarget},
		{versionIDTestNil, nullVersionID},
	} {
		hex := strings.ReplaceAll(tc.id, "-", "")
		for _, form := range []string{tc.id, strings.ToUpper(tc.id), "urn:uuid:" + tc.id, hex} {
			for first := range 257 {
				for last := range 257 {
					// 256 stands for no byte.
					var value []byte
					if first < 256 {
						value = append(value, byte(first))
					}
					value = append(value, form...)
					if last < 256 {
						value = append(value, byte(last))
					}
					_, rawErr := uuid.Parse(string(value))
					_, trimmedErr := uuid.Parse(strings.TrimSpace(string(value)))
					want := tc.want
					if rawErr != nil && trimmedErr != nil {
						want = string(value)
					}
					if got := versionIDConditionValue(string(value)); got != want {
						t.Fatalf("versionIDConditionValue(%q) = %q, want %q", value, got, want)
					}
				}
			}
		}
	}
}

// Multi-delete does not trim version IDs, so it accepts values that other
// operations reject. A Deny on the version must still match them.
func TestAPIVersionIDConditionUntrimmedMultiDelete(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		identities := versionIDTestIdentities(t, user)
		op := versionIDTestOp{name: "bulk-delete", method: http.MethodPost, bulk: true, want: http.StatusOK}
		for _, version := range []struct{ id, uuid string }{
			{versionIDTestTarget, versionIDTestTarget},
			{nullVersionID, versionIDTestNil},
		} {
			key := "untrimmed-" + version.id[:4]
			versionIDTestFixture(t, obj, bucket, op, key, version.id)
			for _, effect := range []string{"Allow", "Deny"} {
				statements := fmt.Sprintf(`{"Effect":"%s","Action":"s3:DeleteObject*","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:versionid":"%s"}}}`, effect, bucket, version.id)
				if effect == "Deny" {
					statements += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:DeleteObject*","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				}
				setTaggingTestPolicy(t, bucket, user, statements)
				for _, id := range identities {
					for name, spelling := range versionIDTestUntrimmed(version.uuid) {
						t.Run(strings.Join([]string{instance, version.id[:4] + "-" + effect, id.name, name}, "/"), func(t *testing.T) {
							if denied := op.do(t, obj, router, id, bucket, key, spelling); denied != (effect == "Deny") {
								t.Errorf("%q: denied=%t, want %t", spelling, denied, !denied)
							}
							_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: version.id})
							exists := err == nil
							if exists != (effect == "Deny") {
								t.Errorf("%q: version exists=%t after a delete with %s: %v", spelling, exists, effect, err)
							}
							if _, err = obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: versionIDTestOther}); err != nil {
								t.Errorf("%q: delete changed another version: %v", spelling, err)
							}
							if !exists {
								versionIDTestFixture(t, obj, bucket, op, key, version.id)
							}
						})
					}
				}
			}
		}
	}})
}

type versionIDTestIdentity struct {
	name    string
	cred    auth.Credentials
	presign bool
}

// versionIDTestSTS returns temporary credentials of user with extra claims.
func versionIDTestSTS(t *testing.T, user auth.Credentials, claims map[string]any) auth.Credentials {
	t.Helper()
	m := map[string]any{expClaim: UTCNow().Add(time.Hour).Unix(), parentClaim: user.AccessKey}
	for k, v := range claims {
		m[k] = v
	}
	cred, err := auth.GetNewCredentialsWithMetadata(m, globalActiveCred.SecretKey)
	if err != nil {
		t.Fatal(err)
	}
	cred.ParentUser = user.AccessKey
	if _, err = globalIAMSys.SetTempUser(t.Context(), cred.AccessKey, cred, ""); err != nil {
		t.Fatal(err)
	}
	return cred
}

func versionIDTestServiceAccount(t *testing.T, user auth.Credentials, claims map[string]any) auth.Credentials {
	t.Helper()
	cred, _, err := globalIAMSys.NewServiceAccount(t.Context(), user.AccessKey, nil, newServiceAccountOpts{claims: claims})
	if err != nil {
		t.Fatal(err)
	}
	cred.SessionToken = "" // clients of a service account send no token
	return cred
}

func versionIDTestIdentities(t *testing.T, user auth.Credentials) []versionIDTestIdentity {
	t.Helper()
	sts := versionIDTestSTS(t, user, nil)
	svc := versionIDTestServiceAccount(t, user, nil)
	return []versionIDTestIdentity{
		{name: "user", cred: user},
		{name: "user-presigned", cred: user, presign: true},
		{name: "sts", cred: sts},
		{name: "sts-presigned", cred: sts, presign: true},
		{name: "service-account", cred: svc},
		{name: "service-account-presigned", cred: svc, presign: true},
		{name: "anonymous", cred: auth.AnonymousCredentials},
	}
}

func versionIDTestRequest(t *testing.T, router http.Handler, id versionIDTestIdentity, method, target, body string, header http.Header) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestRequest(method, target, int64(len(body)), strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, values := range header {
		req.Header[k] = slices.Clone(values)
	}
	switch {
	case id.cred.AccessKey == "":
	case id.presign:
		req.Header.Del(xhttp.AmzContentSha256)
		req = signer.PreSignV4(*req, id.cred.AccessKey, id.cred.SecretKey, id.cred.SessionToken, globalSite.Region(), 600)
	default:
		req = signer.SignV4(*req, id.cred.AccessKey, id.cred.SecretKey, id.cred.SessionToken, globalSite.Region())
	}
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// versionIDTestOp sends one operation on a version of key.
type versionIDTestOp struct {
	name, method, param, body string
	header                    http.Header
	want                      int
	content                   bool // the response is the object's content
	source                    bool // the version is selected by X-Amz-Copy-Source
	bulk, zip, part           bool
	signedOnly                bool
}

func versionIDTestOps() []versionIDTestOp {
	extract := http.Header{http.CanonicalHeaderKey(xMinIOExtract): {"true"}}
	until := UTCNow().Add(48 * time.Hour).Format(time.RFC3339)
	return []versionIDTestOp{
		{name: "get", method: http.MethodGet, want: 200, content: true},
		{name: "head", method: http.MethodHead, want: 200},
		{name: "attributes", method: http.MethodGet, param: "attributes", header: http.Header{xhttp.AmzObjectAttributes: {"ETag,ObjectSize"}}, want: 200},
		{name: "get-tagging", method: http.MethodGet, param: "tagging", want: 200},
		{name: "put-tagging", method: http.MethodPut, param: "tagging", body: "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>", want: 200},
		{name: "delete-tagging", method: http.MethodDelete, param: "tagging", want: 204},
		{name: "get-retention", method: http.MethodGet, param: "retention", want: 200},
		{name: "put-retention", method: http.MethodPut, param: "retention", body: "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>" + until + "</RetainUntilDate></Retention>", want: 200, signedOnly: true},
		{name: "get-legal-hold", method: http.MethodGet, param: "legal-hold", want: 200},
		{name: "put-legal-hold", method: http.MethodPut, param: "legal-hold", body: "<LegalHold><Status>OFF</Status></LegalHold>", want: 200},
		// An authorized restore of an object that is not transitioned fails
		// with InvalidObjectState, not AccessDenied.
		{name: "restore", method: http.MethodPost, param: "restore", body: "<RestoreRequest><Days>1</Days></RestoreRequest>", want: 403},
		{name: "delete", method: http.MethodDelete, want: 204},
		{name: "bulk-delete", method: http.MethodPost, bulk: true, want: 200},
		{name: "copy", method: http.MethodPut, source: true, want: 200},
		{name: "copy-part", method: http.MethodPut, source: true, part: true, want: 200},
		{name: "zip-get", method: http.MethodGet, zip: true, header: extract, want: 200, content: true},
		{name: "zip-head", method: http.MethodHead, zip: true, header: extract, want: 200},
	}
}

func (op versionIDTestOp) key(prefix string) string {
	if op.zip {
		return prefix + op.name + ".zip"
	}
	return prefix + op.name
}

func (op versionIDTestOp) deletes() bool { return op.name == "delete" || op.bulk }

// do reports whether the operation on the version was denied.
func (op versionIDTestOp) do(t *testing.T, obj ObjectLayer, router http.Handler, id versionIDTestIdentity, bucket, key, versionID string) (denied bool) {
	t.Helper()
	header := op.header.Clone()
	query := url.Values{}
	if op.param != "" {
		query.Set(op.param, "")
	}
	target, body := getGetObjectURL("", bucket, key), op.body
	switch {
	case op.bulk:
		var escaped bytes.Buffer
		if err := xml.EscapeText(&escaped, []byte(versionID)); err != nil {
			t.Fatal(err)
		}
		target = "/" + bucket
		query.Set("delete", "")
		body = "<Delete><Object><Key>" + key + "</Key><VersionId>" + escaped.String() + "</VersionId></Object></Delete>"
	case op.source:
		target = getGetObjectURL("", bucket, "copy-target")
		header = http.Header{xhttp.AmzCopySource: {"/" + bucket + "/" + key + "?" + url.Values{xhttp.VersionID: {versionID}}.Encode()}}
		if op.part {
			upload, err := obj.NewMultipartUpload(t.Context(), bucket, "copy-target", ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer obj.AbortMultipartUpload(t.Context(), bucket, "copy-target", upload.UploadID, ObjectOptions{})
			query.Set("partNumber", "1")
			query.Set("uploadId", upload.UploadID)
		}
	case op.zip:
		target += "/member"
		fallthrough
	default:
		query.Set(xhttp.VersionID, versionID)
	}
	rec := versionIDTestRequest(t, router, id, op.method, target+"?"+query.Encode(), body, header)
	code := ""
	switch {
	case op.bulk && rec.Code == http.StatusOK:
		var result struct {
			Deleted []struct{ Key string }  `xml:"Deleted"`
			Errors  []struct{ Code string } `xml:"Error"`
		}
		if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil {
			t.Fatal(err)
		}
		if len(result.Errors) == 1 {
			code = result.Errors[0].Code
		} else if len(result.Deleted) != 1 {
			t.Errorf("%q: unexpected bulk delete result %s", versionID, rec.Body)
		}
	case op.method == http.MethodHead:
		if rec.Code == http.StatusForbidden {
			code = "AccessDenied"
		}
	case rec.Code >= 300:
		code = apiErrorCode(t, rec)
	}
	if code == "AccessDenied" {
		return true
	}
	wantCode := ""
	if op.name == "restore" {
		wantCode = "InvalidObjectState"
	}
	if rec.Code != op.want || code != wantCode {
		t.Errorf("%q: HTTP %d %q, want %d %q", versionID, rec.Code, code, op.want, wantCode)
	}
	if op.content && rec.Code == http.StatusOK && rec.Body.String() != "selected" {
		t.Errorf("%q: read another version: %q", versionID, rec.Body)
	}
	return false
}

// versionIDTestFixture stores the version named by id with content "selected"
// and a newer version versionIDTestOther. An id of "null" stores the null
// version.
func versionIDTestFixture(t *testing.T, obj ObjectLayer, bucket string, op versionIDTestOp, key, id string) {
	t.Helper()
	for _, version := range []string{id, versionIDTestOther} {
		content := "latest"
		if version == id {
			content = "selected"
		}
		if op.zip {
			content = string(versionIDTestArchive(t, content))
		}
		metadata := map[string]string{}
		if strings.HasSuffix(op.name, "-retention") {
			metadata[strings.ToLower(xhttp.AmzObjectLockMode)] = "GOVERNANCE"
			metadata[strings.ToLower(xhttp.AmzObjectLockRetainUntilDate)] = UTCNow().Add(24 * time.Hour).Format(time.RFC3339)
		}
		if strings.HasSuffix(op.name, "-legal-hold") {
			metadata[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "ON"
		}
		opts := ObjectOptions{UserDefined: metadata}
		if version != nullVersionID {
			opts.Versioned, opts.VersionID = true, version
		}
		if _, err := obj.PutObject(t.Context(), bucket, key, mustGetPutObjReader(t, strings.NewReader(content), int64(len(content)), "", ""), opts); err != nil {
			t.Fatal(err)
		}
	}
}

// The authorization result must not depend on how the request writes the
// version ID that the operation resolves (#238).
func TestAPIVersionIDConditionEquivalentSpellings(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		identities := versionIDTestIdentities(t, user)
		nullSpellings := versionIDTestSpellings(versionIDTestNil)
		nullSpellings["null"] = nullVersionID
		nullSpellings["null-spaces"] = " null "
		for _, version := range []struct {
			id        string
			spellings map[string]string
		}{
			{versionIDTestTarget, versionIDTestSpellings(versionIDTestTarget)},
			{nullVersionID, nullSpellings},
		} {
			prefix := version.id[:4] + "-"
			for _, effect := range []string{"Allow", "Deny"} {
				statements := fmt.Sprintf(`{"Effect":"%s","Action":"s3:*","Resource":"arn:aws:s3:::%s/%s*","Condition":{"StringEquals":{"s3:versionid":"%s"}}},
					{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/copy-target"}`, effect, bucket, prefix, version.id, bucket)
				if effect == "Deny" {
					statements += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:*","Resource":"arn:aws:s3:::%s/%s*"}`, bucket, prefix)
				}
				setTaggingTestPolicy(t, bucket, user, statements)
				for _, op := range versionIDTestOps() {
					key := op.key(prefix)
					versionIDTestFixture(t, obj, bucket, op, key, version.id)
					for _, id := range identities {
						if op.signedOnly && id.cred.AccessKey == "" {
							continue
						}
						t.Run(strings.Join([]string{instance, prefix + effect, op.name, id.name}, "/"), func(t *testing.T) {
							for name, spelling := range version.spellings {
								if op.bulk && name == "null-spaces" {
									continue // multi-delete rejects it; see TestAPIVersionIDConditionUnchanged
								}
								if id.name != "user" && name != "upper" && name != "spaces" {
									continue // one identity covers every spelling
								}
								if denied := op.do(t, obj, router, id, bucket, key, spelling); denied != (effect == "Deny") {
									t.Errorf("%s (%q): denied=%t, want %t", name, spelling, denied, !denied)
								}
								if op.deletes() {
									_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: version.id})
									exists := err == nil
									if exists != (effect == "Deny") {
										t.Errorf("%s (%q): version exists=%t after a delete with %s: %v", name, spelling, exists, effect, err)
									}
									if _, err = obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: versionIDTestOther}); err != nil {
										t.Errorf("%s (%q): delete changed another version: %v", name, spelling, err)
									}
									if !exists { // restore it for the next spelling
										versionIDTestFixture(t, obj, bucket, op, key, version.id)
									}
								}
							}
							// The condition still describes only the selected version.
							if !op.content && !op.deletes() {
								if denied := op.do(t, obj, router, id, bucket, key, strings.ToUpper(versionIDTestOther)); denied != (effect == "Allow") {
									t.Errorf("other version: denied=%t, want %t", denied, !denied)
								}
							}
						})
					}
				}
			}
		}
	}})
}

func versionIDTestArchive(t *testing.T, content string) []byte {
	t.Helper()
	var archive bytes.Buffer
	zw := zip.NewWriter(&archive)
	entry, err := zw.Create("member")
	if err == nil {
		_, err = entry.Write([]byte(content))
	}
	if err == nil {
		err = zw.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// Authorized replication may write to a version ID from the query or from the
// PAX records of an Extract entry; Deny must match every spelling of it.
func TestAPIVersionIDConditionReplicaWriteSpellings(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		identities := versionIDTestIdentities(t, user)
		identities = identities[:len(identities)-1] // replication is signed
		for _, effect := range []string{"Allow", "Deny"} {
			statements := fmt.Sprintf(`{"Effect":"Allow","Action":"s3:ReplicateObject","Resource":"arn:aws:s3:::%[1]s/*"},
				{"Effect":"%[2]s","Action":"s3:PutObject","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:versionid":"%[3]s"}}}`, bucket, effect, versionIDTestTarget)
			if effect == "Deny" {
				statements += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
			} else {
				// Extract first authorizes the prefix it writes entries to.
				statements += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::%s/archive"}`, bucket)
			}
			setTaggingTestPolicy(t, bucket, user, statements)
			for _, entry := range []string{"put", "extract"} {
				key := "entry"
				if entry == "extract" {
					key = "archive/entry"
				}
				for _, id := range identities {
					if id.presign && entry == "extract" {
						continue
					}
					t.Run(strings.Join([]string{instance, effect, entry, id.name}, "/"), func(t *testing.T) {
						for name, spelling := range versionIDTestSpellings(versionIDTestTarget) {
							if id.name != "user" && name != "upper" && name != "spaces" {
								continue
							}
							if _, err := obj.DeleteObject(t.Context(), bucket, key, ObjectOptions{VersionID: versionIDTestTarget}); err != nil && !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
								t.Fatal(err)
							}
							header := http.Header{xhttp.MinIOSourceReplicationRequest: {"true"}}
							target, body := getPutObjectURL("", bucket, key), "replaced"
							if entry == "extract" {
								header.Set(xhttp.AmzSnowballExtract, "true")
								header.Set(xhttp.MinIOSnowballPrefix, "archive")
								target = getPutObjectURL("", bucket, "archive.tar")
								body = string(writeVersionArchive(t, map[string]string{"minio.versionId": spelling}))
							} else {
								target += "?" + url.Values{xhttp.VersionID: {spelling}}.Encode()
							}
							rec := versionIDTestRequest(t, router, id, http.MethodPut, target, body, header)
							want := http.StatusOK
							if effect == "Deny" {
								want = http.StatusForbidden
							}
							if rec.Code != want {
								t.Errorf("%s (%q): HTTP %d, want %d: %s", name, spelling, rec.Code, want, rec.Body)
							}
							_, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{VersionID: versionIDTestTarget})
							if stored := err == nil; stored != (effect == "Allow") {
								t.Errorf("%s (%q): stored=%t with %s: %v", name, spelling, stored, effect, err)
							}
						}
					})
				}
			}
		}
	}})
}

// Identity claims, headers and query aliases must not supply or replace the
// version ID that the operation uses.
func TestAPIVersionIDConditionNotFromClaims(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		op := versionIDTestOps()[0]
		versionIDTestFixture(t, obj, bucket, op, "object", versionIDTestTarget)
		aliasHeader := http.Header{"Versionid": {versionIDTestTarget, versionIDTestTarget}}
		for _, claim := range []string{"", "versionid", "VersionId", "ldapVersionID"} {
			// The claim names the version that the policy allows, or one that
			// the policy does not deny.
			for _, effect := range []string{"Allow", "Deny"} {
				claims := map[string]any{}
				if claim != "" {
					claims[claim] = versionIDTestTarget
					if effect == "Deny" {
						claims[claim] = versionIDTestOther
					}
				}
				statements := fmt.Sprintf(`{"Effect":"%s","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*","Condition":{"StringEquals":{"s3:versionid":"%s"}}}`, effect, bucket, versionIDTestTarget)
				if effect == "Deny" {
					statements += fmt.Sprintf(`,{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s/*"}`, bucket)
				}
				setTaggingTestPolicy(t, bucket, user, statements)
				for _, id := range []versionIDTestIdentity{
					{name: "sts", cred: versionIDTestSTS(t, user, claims)},
					{name: "service-account", cred: versionIDTestServiceAccount(t, user, claims)},
				} {
					for _, tc := range []struct {
						name, query string
						target      bool
					}{
						{"selected", "?versionId=" + versionIDTestTarget, true},
						{"repeated", "?versionId=" + versionIDTestTarget + "&versionId=" + versionIDTestOther, true},
						{"other", "?versionId=" + versionIDTestOther, false},
						{"other-repeated", "?versionId=" + versionIDTestOther + "&versionId=" + versionIDTestTarget, false},
						{"latest", "", false},
						{"latest-alias", "?versionid=" + versionIDTestTarget + "&s3%3Aversionid=" + versionIDTestTarget, false},
					} {
						t.Run(strings.Join([]string{instance, effect, "claim=" + claim, id.name, tc.name}, "/"), func(t *testing.T) {
							rec := versionIDTestRequest(t, router, id, http.MethodGet, getGetObjectURL("", bucket, "object")+tc.query, "", aliasHeader)
							want := http.StatusForbidden
							if tc.target == (effect == "Allow") {
								want = http.StatusOK
							}
							if rec.Code != want {
								t.Errorf("HTTP %d, want %d", rec.Code, want)
							}
						})
					}
				}
			}
		}
	}})
}

// Requests that do not depend on another spelling keep their result: root,
// policies without the condition, no version, and values no operation accepts.
func TestAPIVersionIDConditionUnchanged(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		user := newTaggingTestUser(t)
		userID := versionIDTestIdentity{name: "user", cred: user}
		rootID := versionIDTestIdentity{name: "root", cred: root}
		resource := fmt.Sprintf(`"Resource":"arn:aws:s3:::%s/*"`, bucket)
		allow := `{"Effect":"Allow","Action":"s3:*",` + resource + `}`
		deny := func(op, value string) string {
			return allow + `,{"Effect":"Deny","Action":"s3:*",` + resource + `,"Condition":{"` + op + `":{"s3:versionid":"` + value + `"}}}`
		}
		allowOnly := `{"Effect":"Allow","Action":"s3:*",` + resource + `,"Condition":{"StringEquals":{"s3:versionid":"` + versionIDTestTarget + `"}}}`

		for _, op := range versionIDTestOps() {
			if op.source || op.deletes() {
				continue
			}
			key := op.key("plain-")
			versionIDTestFixture(t, obj, bucket, op, key, versionIDTestTarget)
			for _, tc := range []struct {
				name, statements string
				id               versionIDTestIdentity
				denied           bool
			}{
				{"unconditional", allow, userID, false},
				{"deny-other", deny("StringEquals", versionIDTestOther), userID, false},
				{"deny-except-selected", deny("StringNotEquals", versionIDTestTarget), userID, false},
				{"deny-except-other", deny("StringNotEquals", versionIDTestOther), userID, true},
				{"root", deny("StringEquals", versionIDTestTarget), rootID, false},
			} {
				t.Run(strings.Join([]string{instance, op.name, tc.name}, "/"), func(t *testing.T) {
					setTaggingTestPolicy(t, bucket, user, tc.statements)
					for _, spelling := range []string{versionIDTestTarget, " " + versionIDTestTarget + " "} {
						if spelling != versionIDTestTarget && strings.HasPrefix(tc.name, "deny-except-") {
							continue // covered by the equivalent spellings test
						}
						if denied := op.do(t, obj, router, tc.id, bucket, key, spelling); denied != tc.denied {
							t.Errorf("%q: denied=%t, want %t", spelling, denied, tc.denied)
						}
					}
				})
			}
		}

		op := versionIDTestOps()[0]
		versionIDTestFixture(t, obj, bucket, op, "object", versionIDTestTarget)
		target := getGetObjectURL("", bucket, "object")
		for _, tc := range []struct {
			name, statements, method, query, body string
			want                                  int
			code                                  string
		}{
			{"latest/deny-selected", deny("StringEquals", versionIDTestTarget), http.MethodGet, "", "", 200, ""},
			{"latest/deny-latest-id", deny("StringEquals", versionIDTestOther), http.MethodGet, "", "", 200, ""},
			{"latest/deny-empty", deny("StringEquals", ""), http.MethodGet, "", "", 403, "AccessDenied"},
			{"latest/deny-null", deny("StringEquals", "null"), http.MethodGet, "", "", 200, ""},
			{"latest/allow-selected", allowOnly, http.MethodGet, "", "", 403, "AccessDenied"},
			// The operation rejects the value before or after authorization, as before.
			{"invalid/get-allow", allowOnly, http.MethodGet, "versionId=invalid", "", 400, "InvalidArgument"},
			{"invalid/get-deny", deny("StringEquals", versionIDTestTarget), http.MethodGet, "versionId=invalid", "", 400, "InvalidArgument"},
			{"invalid/delete-allow", allowOnly, http.MethodDelete, "versionId=NULL", "", 400, "InvalidArgument"},
			{"invalid/tagging-allow", allowOnly, http.MethodDelete, "tagging&versionId={" + versionIDTestTarget, "", 400, "InvalidArgument"},
			{"invalid/legal-hold-allow", allowOnly, http.MethodPut, "legal-hold&versionId=" + versionIDTestTarget + "0", "<LegalHold><Status>OFF</Status></LegalHold>", 403, "AccessDenied"},
			{"invalid/legal-hold-deny", deny("StringEquals", versionIDTestTarget), http.MethodPut, "legal-hold&versionId=" + versionIDTestTarget + "0", "<LegalHold><Status>OFF</Status></LegalHold>", 400, "InvalidArgument"},
			{"invalid/restore-allow", allowOnly, http.MethodPost, "restore&versionId=invalid", "<RestoreRequest><Days>1</Days></RestoreRequest>", 403, "AccessDenied"},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				setTaggingTestPolicy(t, bucket, user, tc.statements)
				rec := versionIDTestRequest(t, router, userID, tc.method, target+"?"+tc.query, tc.body, nil)
				code := ""
				if rec.Code >= 300 {
					code = apiErrorCode(t, rec)
				}
				if rec.Code != tc.want || code != tc.code {
					t.Errorf("HTTP %d %q, want %d %q", rec.Code, code, tc.want, tc.code)
				}
			})
		}

		// Multi-delete does not trim: it rejects these entries and deletes nothing.
		for _, entry := range []string{" null ", "  " + versionIDTestTarget + "  ", "invalid", versionIDTestTarget + "0"} {
			t.Run(fmt.Sprintf("%s/invalid/bulk/%q", instance, entry), func(t *testing.T) {
				setTaggingTestPolicy(t, bucket, user, allow)
				body := "<Delete><Object><Key>object</Key><VersionId>" + entry + "</VersionId></Object></Delete>"
				rec := versionIDTestRequest(t, router, userID, http.MethodPost, "/"+bucket+"?delete=", body, nil)
				var result struct {
					Errors []struct{ Code string } `xml:"Error"`
				}
				if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil {
					t.Fatal(err)
				}
				if rec.Code != http.StatusOK || len(result.Errors) != 1 || result.Errors[0].Code != "NoSuchVersion" {
					t.Errorf("HTTP %d: %s, want NoSuchVersion", rec.Code, rec.Body)
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, "object", ObjectOptions{VersionID: versionIDTestTarget}); err != nil {
					t.Errorf("version was removed: %v", err)
				}
			})
		}
	}})
}

// Policies must use the version IDs that writes and listings report, so these
// have to be in the form the condition uses.
func TestAPIVersionIDReportedCanonical(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		writeVersionBucket(bucket)
		id := versionIDTestIdentity{name: "root", cred: root}
		target := getGetObjectURL("", bucket, "object")
		canonical := func(t *testing.T, source, vid string) {
			t.Helper()
			r := conditionTestRequest(url.Values{xhttp.VersionID: {vid}}.Encode(), nil)
			if err := r.ParseForm(); err != nil {
				t.Fatal(err)
			}
			if got := conditionLookup(getConditionValues(r, "", root), condition.S3VersionID); vid == "" || len(got) != 1 || got[0] != vid {
				t.Errorf("%s reports version ID %q, but s3:versionid is %q", source, vid, got)
			}
		}
		t.Run(instance, func(t *testing.T) {
			if _, err := obj.PutObject(t.Context(), bucket, "object", mustGetPutObjReader(t, strings.NewReader("null"), 4, "", ""), ObjectOptions{}); err != nil {
				t.Fatal(err)
			}
			rec := versionIDTestRequest(t, router, id, http.MethodPut, target, "data", nil)
			if rec.Code != http.StatusOK {
				t.Fatalf("PUT HTTP %d", rec.Code)
			}
			reported := rec.Header()[xhttp.AmzVersionID]
			if len(reported) != 1 {
				t.Fatalf("PUT reports version ID %q", reported)
			}
			vid := reported[0]
			canonical(t, "PUT", vid)
			for _, method := range []string{http.MethodGet, http.MethodHead} {
				rec = versionIDTestRequest(t, router, id, method, target+"?versionId="+strings.ToUpper(vid), "", nil)
				if got := rec.Header()[xhttp.AmzVersionID]; rec.Code != http.StatusOK || len(got) != 1 || got[0] != vid {
					t.Errorf("%s HTTP %d reports version ID %q, want %q", method, rec.Code, got, vid)
				}
			}
			rec = versionIDTestRequest(t, router, id, http.MethodDelete, target, "", nil)
			if got := rec.Header()[xhttp.AmzVersionID]; rec.Code != http.StatusNoContent || len(got) != 1 {
				t.Fatalf("DELETE HTTP %d, version ID %q", rec.Code, got)
			} else {
				canonical(t, "delete marker", got[0])
			}
			rec = versionIDTestRequest(t, router, id, http.MethodGet, "/"+bucket+"?versions=", "", nil)
			var listing struct {
				Versions []struct {
					VersionID string `xml:"VersionId"`
				} `xml:"Version"`
				Markers []struct {
					VersionID string `xml:"VersionId"`
				} `xml:"DeleteMarker"`
			}
			if err := xml.Unmarshal(rec.Body.Bytes(), &listing); err != nil {
				t.Fatal(err)
			}
			if len(listing.Versions) != 2 || len(listing.Markers) != 1 || listing.Versions[1].VersionID != nullVersionID {
				t.Fatalf("unexpected listing: %+v", listing)
			}
			for _, v := range append(listing.Versions, listing.Markers...) {
				canonical(t, "listing", v.VersionID)
			}
		})
	}})
}
