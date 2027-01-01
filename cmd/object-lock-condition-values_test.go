// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/minio/pkg/v3/policy/condition"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// Object lock conditions evaluate the mode, legal-hold status and retain-until
// date that the write applies (first header value, canonical upper case,
// millisecond UTC), not the raw header text (issue #143).
func TestObjectLockConditionValuesNormalized(t *testing.T) {
	for _, tc := range []struct {
		name   string
		header [][2]string
		key    condition.KeyName
		want   []string
	}{
		{"mode-canonical", [][2]string{{xhttp.AmzObjectLockMode, "COMPLIANCE"}}, condition.S3ObjectLockMode, []string{"COMPLIANCE"}},
		{"mode-lower", [][2]string{{xhttp.AmzObjectLockMode, "compliance"}}, condition.S3ObjectLockMode, []string{"COMPLIANCE"}},
		{"mode-mixed", [][2]string{{xhttp.AmzObjectLockMode, "Governance"}}, condition.S3ObjectLockMode, []string{"GOVERNANCE"}},
		{"mode-header-name-case", [][2]string{{"x-amz-object-lock-mode", "compliance"}}, condition.S3ObjectLockMode, []string{"COMPLIANCE"}},
		{"mode-duplicate", [][2]string{{xhttp.AmzObjectLockMode, "compliance"}, {xhttp.AmzObjectLockMode, "GOVERNANCE"}}, condition.S3ObjectLockMode, []string{"COMPLIANCE"}},
		// Not a valid mode: the write is rejected, and the condition must not
		// see the value a Unicode case mapping would produce.
		{"mode-dotless-i", [][2]string{{xhttp.AmzObjectLockMode, "complıance"}}, condition.S3ObjectLockMode, []string{"complıance"}},
		{"hold-canonical", [][2]string{{xhttp.AmzObjectLockLegalHold, "ON"}}, condition.S3ObjectLockLegalHold, []string{"ON"}},
		{"hold-lower", [][2]string{{xhttp.AmzObjectLockLegalHold, "on"}}, condition.S3ObjectLockLegalHold, []string{"ON"}},
		{"hold-duplicate", [][2]string{{xhttp.AmzObjectLockLegalHold, "on"}, {xhttp.AmzObjectLockLegalHold, "OFF"}}, condition.S3ObjectLockLegalHold, []string{"ON"}},
		{"date-canonical", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01T00:00:00.000Z"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01T00:00:00.000Z"}},
		{"date-seconds", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01T00:00:00Z"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01T00:00:00.000Z"}},
		{"date-offset", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01T08:00:00+08:00"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01T00:00:00.000Z"}},
		{"date-micros", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01T00:00:00.123999Z"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01T00:00:00.123Z"}},
		{"date-duplicate", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01T08:00:00+08:00"}, {xhttp.AmzObjectLockRetainUntilDate, "2099-01-02T00:00:00Z"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01T00:00:00.000Z"}},
		{"date-invalid", [][2]string{{xhttp.AmzObjectLockRetainUntilDate, "2099-01-01"}}, condition.S3ObjectLockRetainUntilDate, []string{"2099-01-01"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := conditionTestRequest("", tc.header)
			if got := conditionLookup(getConditionValues(req, "", auth.AnonymousCredentials), tc.key); !slices.Equal(got, tc.want) {
				t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
			}
		})
	}
}

// Every write that applies Object Lock headers must authorize with the values
// it stores: a lower-case or Unicode variant must neither pass a Deny written
// for the canonical value nor be stored as it (issue #143).
func TestAPIObjectLockConditionValuesMatchStored(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		repairTagFixture(t, obj, bucket, "lock-copy-source", "", false)
		const (
			until     = "2099-01-01T00:00:00Z"
			untilNorm = "2099-01-01T00:00:00.000Z"
			later     = "2099-01-02T00:00:00Z"
		)
		type lockCase struct {
			name   string
			header http.Header
			want   int
			// Stored lock state when want is 200.
			mode, date, hold string
		}
		mode := func(values ...string) http.Header {
			return http.Header{xhttp.AmzObjectLockMode: values, xhttp.AmzObjectLockRetainUntilDate: {until}}
		}
		date := func(values ...string) http.Header {
			return http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: values}
		}
		hold := func(values ...string) http.Header {
			return http.Header{xhttp.AmzObjectLockLegalHold: values}
		}
		const allowAll = `{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject","s3:PutObjectRetention","s3:PutObjectLegalHold"],"Resource":"arn:aws:s3:::%[1]s/*"}`
		actionName := func(actions string) string {
			return strings.TrimSuffix(strings.TrimPrefix(actions, `"s3:`), `"`)
		}
		deny := func(actions, operator, key, value string) string {
			return allowAll + fmt.Sprintf(`,{"Effect":"Deny","Action":%s,"Resource":"arn:aws:s3:::%%[1]s/*","Condition":{%q:{%q:%q}}}`, actions, operator, key, value)
		}
		modeCases := []lockCase{
			{name: "canonical", header: mode("COMPLIANCE"), want: http.StatusForbidden},
			{name: "lower", header: mode("compliance"), want: http.StatusForbidden},
			{name: "mixed", header: mode("Compliance"), want: http.StatusForbidden},
			{name: "duplicate-first-denied", header: mode("compliance", "GOVERNANCE"), want: http.StatusForbidden},
			{name: "dotless-i", header: mode("complıance"), want: http.StatusBadRequest},
			{name: "dotless-i-upper", header: mode("COMPLıANCE"), want: http.StatusBadRequest},
			// Header values are not URL-decoded or split on commas.
			{name: "url-encoded", header: mode("%43OMPLIANCE"), want: http.StatusBadRequest},
			{name: "comma-joined", header: mode("COMPLIANCE,GOVERNANCE"), want: http.StatusBadRequest},
			// Repeated headers are not authenticated (#256).
			{name: "duplicate-first-allowed", header: mode("GOVERNANCE", "COMPLIANCE"), want: http.StatusForbidden},
			{name: "governance-lower", header: mode("governance"), want: http.StatusOK, mode: "GOVERNANCE", date: untilNorm},
		}
		holdCases := []lockCase{
			{name: "canonical", header: hold("ON"), want: http.StatusForbidden},
			{name: "lower", header: hold("on"), want: http.StatusForbidden},
			{name: "mixed", header: hold("On"), want: http.StatusForbidden},
			{name: "duplicate-first-denied", header: hold("on", "OFF"), want: http.StatusForbidden},
			{name: "fullwidth", header: hold("ＯＮ"), want: http.StatusBadRequest},
			{name: "url-encoded", header: hold("%4FN"), want: http.StatusBadRequest},
			{name: "comma-joined", header: hold("ON,OFF"), want: http.StatusBadRequest},
			{name: "off-lower", header: hold("off"), want: http.StatusOK, hold: "OFF"},
		}
		dateCases := []lockCase{
			{name: "canonical", header: date(untilNorm), want: http.StatusForbidden},
			{name: "seconds", header: date(until), want: http.StatusForbidden},
			{name: "offset", header: date("2099-01-01T08:00:00+08:00"), want: http.StatusForbidden},
			{name: "micros", header: date("2099-01-01T00:00:00.000999Z"), want: http.StatusForbidden},
			{name: "duplicate-first-denied", header: date("2099-01-01T08:00:00+08:00", later), want: http.StatusForbidden},
			{name: "later", header: date(later), want: http.StatusOK, mode: "GOVERNANCE", date: "2099-01-02T00:00:00.000Z"},
		}
		type policyCases struct {
			name, policy string
			cases        []lockCase
		}
		var policies []policyCases
		for _, actions := range []string{`"s3:PutObject"`, `"s3:PutObjectRetention"`} {
			for _, operator := range []string{"StringEquals", "StringEqualsIgnoreCase"} {
				policies = append(policies, policyCases{"deny-mode-" + actionName(actions) + "-" + operator, deny(actions, operator, "s3:object-lock-mode", "COMPLIANCE"), modeCases})
			}
			policies = append(policies, policyCases{"deny-date-" + actionName(actions), deny(actions, "StringEquals", "s3:object-lock-retain-until-date", untilNorm), dateCases})
		}
		for _, actions := range []string{`"s3:PutObject"`, `"s3:PutObjectLegalHold"`} {
			policies = append(policies, policyCases{"deny-hold-" + actionName(actions), deny(actions, "StringEquals", "s3:object-lock-legal-hold", "ON"), holdCases})
		}
		// Allow statements written for the canonical value admit every
		// spelling of it that the write accepts, and nothing else.
		policies = append(policies, policyCases{
			"allow-canonical",
			`{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"arn:aws:s3:::%[1]s/*"},
			{"Effect":"Allow","Action":"s3:PutObjectRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-mode":"GOVERNANCE"}}},
			{"Effect":"Allow","Action":"s3:PutObjectLegalHold","Resource":"arn:aws:s3:::%[1]s/*","Condition":{"StringEquals":{"s3:object-lock-legal-hold":"OFF"}}}`,
			[]lockCase{
				{name: "governance", header: mode("GOVERNANCE"), want: http.StatusOK, mode: "GOVERNANCE", date: untilNorm},
				{name: "governance-lower", header: mode("governance"), want: http.StatusOK, mode: "GOVERNANCE", date: untilNorm},
				{name: "compliance", header: mode("COMPLIANCE"), want: http.StatusForbidden},
				{name: "compliance-dotless-i", header: mode("complıance"), want: http.StatusBadRequest},
				{name: "hold-off", header: hold("OFF"), want: http.StatusOK, hold: "OFF"},
				{name: "hold-off-lower", header: hold("off"), want: http.StatusOK, hold: "OFF"},
				{name: "hold-on", header: hold("ON"), want: http.StatusForbidden},
			},
		})

		for _, pol := range policies {
			setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(pol.policy, bucket))
			for _, tc := range pol.cases {
				for _, api := range []string{"put", "copy", "multipart", "extract", "put-anonymous"} {
					cred := user
					if api == "put-anonymous" {
						// Bucket policy path; anonymous writes never set retention.
						if !strings.HasPrefix(pol.name, "deny-hold-") {
							continue
						}
						cred = auth.AnonymousCredentials
					}
					name := strings.Join([]string{"lock", pol.name, tc.name, api}, "-")
					t.Run(instance+"/"+name, func(t *testing.T) {
						header := http.Header{}
						for k, values := range tc.header {
							header[k] = values
						}
						method, target, body, object := http.MethodPut, getPutObjectURL("", bucket, name), "data", name
						switch api {
						case "copy":
							header[xhttp.AmzCopySource] = []string{bucket + "/lock-copy-source"}
							body = ""
						case "multipart":
							method, target, body = http.MethodPost, getNewMultipartURL("", bucket, name), ""
						case "extract":
							header[xhttp.AmzSnowballExtract] = []string{"true"}
							header[xhttp.MinIOSnowballPrefix] = []string{name}
							body = storageClassTestTar(t, "")
							object = name + "/entry"
						}
						rec := existingTagsTestRequest(t, router, method, target, body, header, cred)
						if rec.Code != tc.want {
							t.Errorf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), tc.want)
						}
						if tc.want == http.StatusBadRequest && apiErrorCode(t, rec) != "InvalidRequest" {
							t.Errorf("error code %q, want InvalidRequest", apiErrorCode(t, rec))
						}
						if tc.want == http.StatusForbidden {
							var repeated []string
							for _, values := range tc.header {
								if len(values) > 1 {
									repeated = values
								}
							}
							if api == "extract" && tc.name == "duplicate-first-denied" && slices.Contains(strings.Split(pol.name, "-"), "PutObject") {
								// Checked before the signature, with the first value.
								repeated = nil
							}
							assertRequestDenied(t, rec, cred, repeated)
						}
						if api == "multipart" {
							return
						}
						info, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
						if tc.want != http.StatusOK {
							if err == nil {
								t.Errorf("rejected request stored %s: %v", object, info.UserDefined)
							}
							return
						}
						if err != nil {
							t.Fatal(err)
						}
						for key, want := range map[string]string{
							xhttp.AmzObjectLockMode:            tc.mode,
							xhttp.AmzObjectLockRetainUntilDate: tc.date,
							xhttp.AmzObjectLockLegalHold:       tc.hold,
						} {
							if got := info.UserDefined[strings.ToLower(key)]; got != want {
								t.Errorf("stored %s = %q, want %q", key, got, want)
							}
						}
					})
				}
			}
		}
	}})
}

// An authorized replica may omit half of the retention pair (upstream #17332)
// and then stores no retention from headers. A retention or legal hold value
// that is present but invalid, such as the non-ASCII mode the ASCII-only
// parser rejects, must fail the write as it does for other requests: ignoring
// it would store the replica without its retention (issue #143).
func TestAPIObjectLockReplicaHeaderValues(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		repairTagFixture(t, obj, bucket, "replica-copy-source", "", false)
		cred := newSSEReplTestUser(t, bucket, "s3:GetObject", "s3:PutObject", "s3:ReplicateObject", "s3:PutObjectRetention", "s3:PutObjectLegalHold")
		const (
			until     = "2099-01-01T00:00:00Z"
			untilNorm = "2099-01-01T00:00:00.000Z"
		)
		for _, tc := range []struct {
			name   string
			header http.Header
			// want per request kind; mode, date and hold are the stored lock
			// state when the write succeeds.
			replicaWant, regularWant int
			mode, date, hold         string
		}{
			{name: "mode-dotless-i", header: http.Header{xhttp.AmzObjectLockMode: {"complıance"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "mode-dotless-i-upper", header: http.Header{xhttp.AmzObjectLockMode: {"COMPLıANCE"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "mode-unknown", header: http.Header{xhttp.AmzObjectLockMode: {"FOREVER"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "mode-dotless-i-duplicate", header: http.Header{xhttp.AmzObjectLockMode: {"complıance", "GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusForbidden, regularWant: http.StatusForbidden},
			{name: "mode-dotless-i-without-date", header: http.Header{xhttp.AmzObjectLockMode: {"complıance"}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "date-invalid", header: http.Header{xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {"2099-01-01"}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "date-invalid-without-mode", header: http.Header{xhttp.AmzObjectLockRetainUntilDate: {"2099-01-01"}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			// The date parses but could not be read back once stored in UTC (#193).
			{name: "date-unstorable", header: http.Header{xhttp.AmzObjectLockMode: {"COMPLIANCE"}, xhttp.AmzObjectLockRetainUntilDate: {unstorableRetentionDate}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "date-unstorable-without-mode", header: http.Header{xhttp.AmzObjectLockRetainUntilDate: {unstorableRetentionDate}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "hold-fullwidth", header: http.Header{xhttp.AmzObjectLockLegalHold: {"ＯＮ"}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			{name: "hold-dotless-i-with-mode", header: http.Header{xhttp.AmzObjectLockLegalHold: {"Oɴ"}, xhttp.AmzObjectLockMode: {"GOVERNANCE"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusBadRequest, regularWant: http.StatusBadRequest},
			// Incomplete pairs: a replica stores no retention, others fail.
			{name: "mode-empty", header: http.Header{xhttp.AmzObjectLockMode: {""}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusOK, regularWant: http.StatusBadRequest},
			{name: "date-empty", header: http.Header{xhttp.AmzObjectLockMode: {"COMPLIANCE"}, xhttp.AmzObjectLockRetainUntilDate: {""}}, replicaWant: http.StatusOK, regularWant: http.StatusBadRequest},
			{name: "date-only", header: http.Header{xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusOK, regularWant: http.StatusBadRequest},
			{name: "mode-only", header: http.Header{xhttp.AmzObjectLockMode: {"COMPLIANCE"}}, replicaWant: http.StatusOK, regularWant: http.StatusBadRequest},
			// Valid values are stored in canonical form for both.
			{name: "compliance", header: http.Header{xhttp.AmzObjectLockMode: {"COMPLIANCE"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusOK, regularWant: http.StatusOK, mode: "COMPLIANCE", date: untilNorm},
			{name: "governance-lower", header: http.Header{xhttp.AmzObjectLockMode: {"governance"}, xhttp.AmzObjectLockRetainUntilDate: {until}}, replicaWant: http.StatusOK, regularWant: http.StatusOK, mode: "GOVERNANCE", date: untilNorm},
			{name: "hold-lower", header: http.Header{xhttp.AmzObjectLockLegalHold: {"on"}}, replicaWant: http.StatusOK, regularWant: http.StatusOK, hold: "ON"},
		} {
			for _, replica := range []bool{true, false} {
				for _, api := range []string{"put", "copy", "multipart"} {
					kind, want := "regular", tc.regularWant
					if replica {
						kind, want = "replica", tc.replicaWant
					}
					name := strings.Join([]string{"replica-lock", kind, tc.name, api}, "-")
					t.Run(instance+"/"+name, func(t *testing.T) {
						header := http.Header{}
						for k, values := range tc.header {
							header[k] = values
						}
						if replica {
							header[xhttp.AmzBucketReplicationStatus] = []string{"REPLICA"}
						}
						method, target, body := http.MethodPut, getPutObjectURL("", bucket, name), "data"
						switch api {
						case "copy":
							header[xhttp.AmzCopySource] = []string{bucket + "/replica-copy-source"}
							body = ""
						case "multipart":
							method, target, body = http.MethodPost, getNewMultipartURL("", bucket, name), ""
						}
						rec := existingTagsTestRequest(t, router, method, target, body, header, cred)
						if rec.Code != want {
							t.Fatalf("HTTP %d %q, want %d", rec.Code, rec.Body.String(), want)
						}
						if want == http.StatusBadRequest && apiErrorCode(t, rec) != "InvalidRequest" {
							t.Errorf("error code %q, want InvalidRequest", apiErrorCode(t, rec))
						}
						if want == http.StatusForbidden {
							assertRequestDenied(t, rec, cred, tc.header[xhttp.AmzObjectLockMode])
						}
						var stored map[string]string
						if api == "multipart" {
							uploads, err := obj.ListMultipartUploads(t.Context(), bucket, name, "", "", "", 10)
							if err != nil {
								t.Fatal(err)
							}
							if want != http.StatusOK {
								if len(uploads.Uploads) != 0 {
									t.Errorf("rejected request created %d multipart uploads", len(uploads.Uploads))
								}
								return
							}
							var initiated struct {
								UploadID string `xml:"UploadId"`
							}
							if err := xml.Unmarshal(rec.Body.Bytes(), &initiated); err != nil {
								t.Fatal(err)
							}
							info, err := obj.GetMultipartInfo(t.Context(), bucket, name, initiated.UploadID, ObjectOptions{})
							if err != nil {
								t.Fatal(err)
							}
							stored = info.UserDefined
						} else {
							info, err := obj.GetObjectInfo(t.Context(), bucket, name, ObjectOptions{})
							if want != http.StatusOK {
								if err == nil {
									t.Errorf("rejected request stored %s: %v", name, info.UserDefined)
								}
								return
							}
							if err != nil {
								t.Fatal(err)
							}
							stored = info.UserDefined
						}
						for key, want := range map[string]string{
							xhttp.AmzObjectLockMode:            tc.mode,
							xhttp.AmzObjectLockRetainUntilDate: tc.date,
							xhttp.AmzObjectLockLegalHold:       tc.hold,
						} {
							if got := stored[strings.ToLower(key)]; got != want {
								t.Errorf("stored %s = %q, want %q", key, got, want)
							}
						}
					})
				}
			}
		}
	}})
}
