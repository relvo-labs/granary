// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"encoding/xml"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
	xioutil "github.com/relvo-labs/granary/internal/ioutil"
)

// unstorableLockDates are retain-until dates whose year in UTC does not fit the
// stored format (issue #193). The first two do parse with their own offset.
var unstorableLockDates = []string{
	"9999-12-31T23:59:59-01:00",
	"0000-01-01T00:00:00+01:00",
	"10000-01-01T00:00:00Z",
}

// Deletes evaluate s3:BypassGovernanceRetention with the retain-until date
// header, but never store the date, so nothing rejects it afterwards. A date
// that has no UTC form a policy can read must match no date condition; the raw
// header text must not be evaluated instead.
func TestAPIDeleteBypassUnstorableDateConditions(t *testing.T) {
	const limit = "2050-01-01T00:00:00Z"
	type dateCase struct{ date, matches string } // matches is the operator that is true for limit
	dates := []dateCase{
		{"2099-01-01T08:00:00+08:00", "DateGreaterThan"},
		{"2001-01-01T00:00:00Z", "DateLessThan"},
	}
	for _, date := range unstorableLockDates {
		dates = append(dates, dateCase{date, ""})
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		for _, effect := range []string{"Allow", "Deny"} {
			for _, operator := range []string{"DateGreaterThan", "DateLessThan"} {
				granted := `"s3:DeleteObject","s3:DeleteObjectVersion"`
				if effect == "Deny" {
					granted += `,"s3:BypassGovernanceRetention"`
				}
				setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":[%[2]s],"Resource":"arn:aws:s3:::%[1]s/*"},
					{"Effect":%[3]q,"Action":"s3:BypassGovernanceRetention","Resource":"arn:aws:s3:::%[1]s/*","Condition":{%[4]q:{"s3:object-lock-retain-until-date":%[5]q}}}`,
					bucket, granted, effect, operator, limit))
				for _, tc := range dates {
					deleted := (tc.matches == operator) == (effect == "Allow")
					for _, bulk := range []bool{false, true} {
						t.Run(fmt.Sprintf("%s/%s/%s/%s/bulk=%t", instance, effect, operator, tc.date, bulk), func(t *testing.T) {
							object := "delete-date-" + mustGetUUID()
							info, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader("data"), 4, "", ""), ObjectOptions{
								Versioned: true, UserDefined: map[string]string{
									strings.ToLower(xhttp.AmzObjectLockMode):            "GOVERNANCE",
									strings.ToLower(xhttp.AmzObjectLockRetainUntilDate): "2099-01-01T00:00:00.000Z",
								},
							})
							if err != nil {
								t.Fatal(err)
							}
							header := http.Header{
								xhttp.AmzObjectLockBypassGovernance: {"true"},
								xhttp.AmzObjectLockRetainUntilDate:  {tc.date},
							}
							if bulk {
								body := "<Delete><Object><Key>" + object + "</Key><VersionId>" + info.VersionID + "</VersionId></Object></Delete>"
								rec := existingTagsTestRequest(t, router, http.MethodPost, "/"+bucket+"?delete", body, header, user)
								var result struct {
									Deleted []struct{ Key string }  `xml:"Deleted"`
									Errors  []struct{ Code string } `xml:"Error"`
								}
								if err := xml.Unmarshal(rec.Body.Bytes(), &result); err != nil {
									t.Fatal(err)
								}
								if rec.Code != http.StatusOK || (len(result.Deleted) == 1) != deleted ||
									(!deleted && (len(result.Errors) != 1 || result.Errors[0].Code != "AccessDenied")) {
									t.Errorf("HTTP %d %+v, want deleted=%t", rec.Code, result, deleted)
								}
							} else {
								want := http.StatusForbidden
								if deleted {
									want = http.StatusNoContent
								}
								target := getGetObjectURL("", bucket, object) + "?" + url.Values{xhttp.VersionID: {info.VersionID}}.Encode()
								if rec := existingTagsTestRequest(t, router, http.MethodDelete, target, "", header, user); rec.Code != want {
									t.Errorf("HTTP %d %s, want %d", rec.Code, rec.Body.String(), want)
								}
							}
							_, err = obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{VersionID: info.VersionID})
							if deleted != isErrVersionNotFound(err) || (!deleted && err != nil) {
								t.Errorf("version lookup error %v, want deleted=%t", err, deleted)
							}
						})
					}
				}
			}
		}
	}})
}

// lockDateVersions returns the number of versions and uploads below prefix.
func lockDateVersions(t *testing.T, obj ObjectLayer, bucket, prefix string) int {
	t.Helper()
	versions, err := obj.ListObjectVersions(t.Context(), bucket, prefix, "", "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	uploads, err := obj.ListMultipartUploads(t.Context(), bucket, prefix, "", "", "", 100)
	if err != nil {
		t.Fatal(err)
	}
	return len(versions.Objects) + len(uploads.Uploads)
}

// Date conditions do not match an unstorable date, so they cannot be what
// rejects it: the write itself must fail, whatever the policy allows.
func TestAPIWriteUnstorableDateConditions(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		repairTagFixture(t, obj, bucket, "copy-source", "", false)
		for _, action := range []string{"s3:PutObject", "s3:PutObjectRetention"} {
			for _, effect := range []string{"Allow", "Deny"} {
				for _, operator := range []string{"DateGreaterThan", "DateLessThan"} {
					granted := `"s3:GetObject","s3:PutObject","s3:PutObjectRetention"`
					want := http.StatusBadRequest
					if effect == "Allow" {
						granted = strings.Replace(granted, `,"`+action+`"`, "", 1)
						if action == "s3:PutObject" {
							want = http.StatusForbidden // checked before the date
						}
					}
					setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":[%[2]s],"Resource":"arn:aws:s3:::%[1]s/*"},
						{"Effect":%[3]q,"Action":%[4]q,"Resource":"arn:aws:s3:::%[1]s/*","Condition":{%[5]q:{"s3:object-lock-retain-until-date":"2050-01-01T00:00:00Z"}}}`,
						bucket, granted, effect, action, operator))
					for _, date := range unstorableLockDates {
						for _, api := range []string{"put", "copy", "multipart", "extract"} {
							t.Run(strings.Join([]string{instance, action, effect, operator, date, api}, "/"), func(t *testing.T) {
								object := "write-date-" + mustGetUUID()
								header := http.Header{xhttp.AmzObjectLockMode: {"COMPLIANCE"}, xhttp.AmzObjectLockRetainUntilDate: {date}}
								method, target, body := http.MethodPut, getPutObjectURL("", bucket, object), "data"
								switch api {
								case "copy":
									header[xhttp.AmzCopySource] = []string{bucket + "/copy-source"}
									body = ""
								case "multipart":
									method, target, body = http.MethodPost, getNewMultipartURL("", bucket, object), ""
								case "extract":
									header[xhttp.AmzSnowballExtract] = []string{"true"}
									header[xhttp.MinIOSnowballPrefix] = []string{object}
									body = storageClassTestTar(t, "")
								}
								if rec := existingTagsTestRequest(t, router, method, target, body, header, user); rec.Code != want {
									t.Errorf("HTTP %d %s, want %d", rec.Code, rec.Body.String(), want)
								}
								if n := lockDateVersions(t, obj, bucket, object); n != 0 {
									t.Errorf("rejected request created %d versions or uploads", n)
								}
							})
						}
					}
				}
			}
		}
	}})
}

// With ignore-errors, Extract skips entries that fail and answers 200. An
// unstorable date fails every entry, so none may be written.
func TestAPIExtractUnstorableDateIgnoreErrors(t *testing.T) {
	archive := string(untarAsyncArchive(t,
		untarAsyncEntry{"small-1", 4}, untarAsyncEntry{"dir/small-2", 1024},
		untarAsyncEntry{"large", xioutil.MediumBlock + 1}, // written synchronously
		untarAsyncEntry{"last", 0}))
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		objectLockTestBucket(bucket, true)
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":["s3:PutObject","s3:PutObjectRetention"],"Resource":"arn:aws:s3:::%s/*"}`, bucket))
		for _, date := range append([]string{"2099-01-01T00:00:00Z"}, unstorableLockDates...) {
			for _, ignore := range []string{"", "true"} {
				t.Run(instance+"/"+date+"/ignore="+ignore, func(t *testing.T) {
					prefix := "extract-date-" + mustGetUUID()
					rec := existingTagsTestRequest(t, router, http.MethodPut, getPutObjectURL("", bucket, prefix+".tar"), archive, http.Header{
						xhttp.AmzSnowballExtract:           {"true"},
						xhttp.MinIOSnowballPrefix:          {prefix},
						xhttp.MinIOSnowballIgnoreErrors:    {ignore},
						xhttp.AmzObjectLockMode:            {"COMPLIANCE"},
						xhttp.AmzObjectLockRetainUntilDate: {date},
					}, user)
					want, entries := http.StatusOK, 0
					switch {
					case strings.HasPrefix(date, "2099"):
						entries = 4
					case ignore == "":
						want = http.StatusBadRequest
					}
					if rec.Code != want {
						t.Errorf("HTTP %d %s, want %d", rec.Code, rec.Body.String(), want)
					}
					if n := lockDateVersions(t, obj, bucket, prefix); n != entries {
						t.Errorf("%d entries written, want %d", n, entries)
					}
				})
			}
		}
	}})
}
