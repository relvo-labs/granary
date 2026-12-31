// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

const (
	fanOutListField        = "x-minio-fanout-list"
	fanOutWithoutPolicyEnv = "MINIO_API_POST_FANOUT_WITHOUT_POLICY"
	// The largest accepted size of one entry of the list.
	fanOutTestEntryLimit = 32 << 10
)

// allowAnyFanOutList is the policy condition that allows every list.
func allowAnyFanOutList() []any {
	return []any{[]string{"starts-with", "$" + fanOutListField, ""}}
}

func fanOutPost(t *testing.T, router http.Handler, req *http.Request) (*httptest.ResponseRecorder, APIErrorResponse) {
	t.Helper()
	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	var response APIErrorResponse
	if rec.Code >= 400 {
		if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil {
			t.Fatalf("HTTP %d: %v", rec.Code, err)
		}
	}
	return rec, response
}

func assertBucketEmpty(t *testing.T, obj ObjectLayer, bucket, prefix string) {
	t.Helper()
	res, err := obj.ListObjects(t.Context(), bucket, prefix, "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	for _, info := range res.Objects {
		t.Errorf("rejected form wrote %s", info.Name)
	}
}

// The fan-out list names the objects that are written, so it must be in the
// signed policy like the other fields of a form (#196).
func TestPostPolicyFanOutListCondition(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for _, signature := range []string{"v2", "v4"} {
			for index, tc := range []struct {
				name       string
				conditions func(list string) []any
				fields     func(list string) []fanOutAuthField // default: the list once
				env        string
				want       int
				ordinary   bool // writes the key of the form instead of the list
			}{
				{name: "no-condition", want: 403},
				{name: "no-condition/upper-case-field", fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{"X-MINIO-FANOUT-LIST", list}}
				}, want: 403},
				{name: "no-condition/mixed-case-field", fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{"x-MiNiO-fAnOuT-lIsT", list}}
				}, want: 403},
				{name: "no-condition/empty-list", fields: func(string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, ""}}
				}, want: 403},
				{name: "no-condition/repeated", fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, list}, {"X-Minio-Fanout-List", list}}
				}, want: 403},
				{name: "condition-on-other-fields", conditions: func(string) []any {
					return []any{
						[]string{"starts-with", "$x-ignore-minio-fanout-list", ""},
						[]string{"starts-with", "$x-minio-fanout-list ", ""},
						[]string{"starts-with", "$x-minio-fanout", ""},
						[]string{"starts-with", "$x-minio-fanout%2Dlist", ""},
					}
				}, want: 403},
				{name: "starts-with-any", conditions: func(string) []any { return allowAnyFanOutList() }, want: 200},
				{name: "starts-with-any/mixed-case", conditions: func(string) []any {
					return []any{[]string{"Starts-With", "$X-MiNiO-FaNoUt-LiSt", ""}}
				}, fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{"X-Minio-Fanout-List", list}}
				}, want: 200},
				{name: "starts-with-any/repeated", conditions: func(string) []any { return allowAnyFanOutList() }, fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, list}, {"X-Minio-Fanout-List", list}}
				}, want: 403},
				{name: "starts-with-any/repeated-empty", conditions: func(string) []any { return allowAnyFanOutList() }, fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, ""}, {fanOutListField, list}}
				}, want: 403},
				{name: "starts-with-any/empty-list", conditions: func(string) []any { return allowAnyFanOutList() }, fields: func(string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, ""}}
				}, want: 204, ordinary: true},
				{name: "starts-with-any/no-list", conditions: func(string) []any { return allowAnyFanOutList() }, fields: func(string) []fanOutAuthField {
					return nil
				}, want: 204, ordinary: true},
				{name: "starts-with-match", conditions: func(list string) []any {
					return []any{[]string{"starts-with", "$" + fanOutListField, list[:12]}}
				}, want: 200},
				{name: "starts-with-mismatch", conditions: func(string) []any {
					return []any{[]string{"starts-with", "$" + fanOutListField, `{"key":"other/`}}
				}, want: 403},
				{name: "eq-match", conditions: func(list string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, list}}
				}, want: 200},
				{name: "eq-match/object-form", conditions: func(list string) []any {
					return []any{map[string]string{"X-Minio-Fanout-List": list}}
				}, want: 200},
				{name: "eq-mismatch", conditions: func(list string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, list + " "}}
				}, want: 403},
				{name: "eq-empty", conditions: func(string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, ""}}
				}, want: 403},
				{name: "one-of-two-conditions", conditions: func(list string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, list + " "}, []string{"starts-with", "$" + fanOutListField, ""}}
				}, want: 403},
				{name: "env-on", env: "on", want: 200},
				{name: "env-on/repeated", env: "on", fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, list}, {"X-Minio-Fanout-List", list}}
				}, want: 200},
				// The setting only replaces a missing condition.
				{name: "env-on/condition-match", env: "on", conditions: func(list string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, list}}
				}, want: 200},
				{name: "env-on/condition-mismatch", env: "on", conditions: func(string) []any {
					return []any{[]string{"eq", "$X-Minio-Fanout-List", "other"}}
				}, want: 403},
				{name: "env-on/condition-mismatch-empty-list", env: "on", conditions: func(list string) []any {
					return []any{[]string{"eq", "$" + fanOutListField, list}}
				}, fields: func(string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, ""}}
				}, want: 403},
				{name: "env-on/condition-repeated", env: "on", conditions: func(string) []any { return allowAnyFanOutList() }, fields: func(list string) []fanOutAuthField {
					return []fanOutAuthField{{fanOutListField, list}, {"X-Minio-Fanout-List", list}}
				}, want: 403},
				{name: "env-off", env: "off", want: 403},
				{name: "env-invalid", env: "yes", want: 403},
			} {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					t.Setenv(fanOutWithoutPolicyEnv, tc.env)
					// The form may only write below allowed/, the list names another prefix.
					prefix := fmt.Sprintf("allowed/%s-%d", signature, index)
					outside := fmt.Sprintf("outside/%s-%d", signature, index)
					list := fmt.Sprintf("{\"key\":\"%s/a\"}\n{\"key\":\"%s/b\"}\n", outside, outside)
					var conditions []any
					if tc.conditions != nil {
						conditions = tc.conditions(list)
					}
					fields := []fanOutAuthField{{fanOutListField, list}}
					if tc.fields != nil {
						fields = tc.fields(list)
					}
					rec, response := fanOutPost(t, router, fanOutPolicyRequest(t, bucket, prefix, signature, cred, 5*time.Minute, conditions, fields))
					if rec.Code != tc.want {
						t.Errorf("HTTP %d %s, want %d", rec.Code, rec.Body, tc.want)
					}
					if tc.want == http.StatusForbidden {
						if response.Code != "AccessDenied" {
							t.Errorf("API code %s, want AccessDenied", response.Code)
						}
						if strings.Contains(response.Message, outside) {
							t.Errorf("error message contains the list: %s", response.Message)
						}
						assertBucketEmpty(t, obj, bucket, prefix)
						assertBucketEmpty(t, obj, bucket, outside)
						return
					}
					want := []string{outside + "/a", outside + "/b"}
					if tc.ordinary {
						want = []string{prefix + "/upload.txt"}
						assertBucketEmpty(t, obj, bucket, outside)
					}
					for _, key := range want {
						if _, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{}); err != nil {
							t.Errorf("%s: %v", key, err)
						}
					}
				})
			}
		}

		// The other conditions still apply to the form when the list is allowed.
		t.Run(instance+"/other-fields", func(t *testing.T) {
			list := `{"key":"other-fields/a"}`
			req := fanOutPolicyRequest(t, bucket, "other-fields", "v4", cred, 5*time.Minute, allowAnyFanOutList(),
				[]fanOutAuthField{{fanOutListField, list}, {"x-amz-meta-unlisted", "value"}})
			if rec, response := fanOutPost(t, router, req); response.Code != "AccessDenied" {
				t.Errorf("HTTP %d / %s, want AccessDenied", rec.Code, response.Code)
			}
			assertBucketEmpty(t, obj, bucket, "other-fields")
		})
	}})
}

// The policy is checked before the list is decoded (#175).
func TestPostPolicyFanOutCheckedBeforeDecoding(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for _, signature := range []string{"v2", "v4"} {
			for _, tc := range []struct {
				name       string
				expiry     time.Duration
				conditions []any
				env, want  string
			}{
				{"expired", -time.Minute, allowAnyFanOutList(), "", "AccessDenied"},
				{"expired-env-on", -time.Minute, nil, "on", "AccessDenied"},
				{"no-condition", 5 * time.Minute, nil, "", "AccessDenied"},
				{"invalid-policy", 5 * time.Minute, []any{"invalid"}, "", "PostPolicyInvalidKeyName"},
				{"valid", 5 * time.Minute, allowAnyFanOutList(), "", "MalformedPOSTRequest"},
				{"valid-env-on", 5 * time.Minute, nil, "on", "MalformedPOSTRequest"},
			} {
				t.Run(instance+"/"+signature+"/"+tc.name, func(t *testing.T) {
					t.Setenv(fanOutWithoutPolicyEnv, tc.env)
					req := fanOutPolicyRequest(t, bucket, "order", signature, cred, tc.expiry, tc.conditions, []fanOutAuthField{{fanOutListField, "invalid-json"}})
					rec, response := fanOutPost(t, router, req)
					if response.Code != tc.want {
						t.Errorf("HTTP %d / %s (%s), want %s", rec.Code, response.Code, response.Message, tc.want)
					}
					if tc.expiry < 0 && !strings.Contains(response.Message, "Policy expired") {
						t.Errorf("message %q does not name the expiration", response.Message)
					}
				})
			}
		}
	}})
}

// paddedFanOutEntry returns an entry of exactly size bytes.
func paddedFanOutEntry(key string, size int) string {
	const format = `{"key":%q,"metadata":{"x-amz-meta-pad":"%s"}}`
	return fmt.Sprintf(format, key, strings.Repeat("x", size-len(fmt.Sprintf(format, key, ""))))
}

func TestPostPolicyFanOutEntrySize(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		const small = `{"key":"%s/small"}`
		for index, tc := range []struct {
			name string
			list func(prefix string) string
			env  string
			want int
			keys int
		}{
			{name: "at-limit", list: func(p string) string { return paddedFanOutEntry(p+"/0", fanOutTestEntryLimit) }, want: 200, keys: 1},
			{name: "over-limit", list: func(p string) string { return paddedFanOutEntry(p+"/0", fanOutTestEntryLimit+1) }, want: 400},
			{name: "over-limit-env-on", env: "on", list: func(p string) string { return paddedFanOutEntry(p+"/0", fanOutTestEntryLimit+1) }, want: 400},
			// Whitespace between entries does not count.
			{name: "at-limit-surrounded", list: func(p string) string {
				space := strings.Repeat(" \r\n\t", fanOutTestEntryLimit)
				return space + paddedFanOutEntry(p+"/0", fanOutTestEntryLimit) + space + paddedFanOutEntry(p+"/1", fanOutTestEntryLimit) + space
			}, want: 200, keys: 2},
			// Without a separator, as earlier releases accept.
			{name: "at-limit-adjacent", list: func(p string) string {
				return paddedFanOutEntry(p+"/0", fanOutTestEntryLimit) + paddedFanOutEntry(p+"/1", fanOutTestEntryLimit) + fmt.Sprintf(small, p)
			}, want: 200, keys: 2},
			{name: "over-limit-last", list: func(p string) string {
				return fmt.Sprintf(small, p) + "\n" + paddedFanOutEntry(p+"/0", fanOutTestEntryLimit+1)
			}, want: 400},
			// Whitespace inside an entry does.
			{name: "over-limit-whitespace", list: func(p string) string {
				return fmt.Sprintf(`{"key":%q%s}`, p+"/0", strings.Repeat(" ", fanOutTestEntryLimit))
			}, want: 400},
			{name: "unterminated", list: func(p string) string { return fmt.Sprintf(small, p) + `{"key":"` }, want: 400},
			// 19 MiB leave room for the overhead of the other fields in the 20 MiB budget.
			{name: "form-near-budget", list: func(p string) string {
				var list strings.Builder
				for i := range 19 << 20 / fanOutTestEntryLimit {
					list.WriteString(paddedFanOutEntry(fmt.Sprintf("%s/%d", p, i), fanOutTestEntryLimit-1) + "\n")
				}
				return list.String()
			}, want: 200, keys: 19 << 20 / fanOutTestEntryLimit},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				t.Setenv(fanOutWithoutPolicyEnv, tc.env)
				prefix := fmt.Sprintf("size-%d", index)
				list := tc.list(prefix)
				rec, response := fanOutPost(t, router, fanOutAuthRequest(t, bucket, prefix, "v4", cred, []fanOutAuthField{{fanOutListField, list}}))
				if rec.Code != tc.want {
					t.Fatalf("HTTP %d / %s, want %d", rec.Code, response.Code, tc.want)
				}
				if tc.want != http.StatusOK {
					if response.Code != "MalformedPOSTRequest" {
						t.Errorf("API code %s, want MalformedPOSTRequest", response.Code)
					}
					if tooLarge := strings.HasPrefix(tc.name, "over-limit"); tooLarge != strings.Contains(response.Message, "message too large") {
						t.Errorf("message %q, want too large: %t", response.Message, tooLarge)
					}
					if len(response.Message) > 1024 {
						t.Errorf("message has %d bytes", len(response.Message))
					}
					assertBucketEmpty(t, obj, bucket, prefix)
				}
				if strings.Contains(rec.Body.String(), `"error"`) {
					t.Errorf("failed entries: %.500s", rec.Body)
				}
				for i := range tc.keys {
					if _, err := obj.GetObjectInfo(t.Context(), bucket, fmt.Sprintf("%s/%d", prefix, i), ObjectOptions{}); err != nil {
						t.Errorf("entry %d: %v", i, err)
					}
				}
			})
		}

		// The largest key and tags, and the 2 KiB of metadata S3 allows. The
		// characters are those that Go and other common encoders escape.
		t.Run(instance+"/largest-valid-entry", func(t *testing.T) {
			// Drives limit each path component to 255 bytes.
			key := strings.Repeat(strings.Repeat("&", 203)+"/", 5) + "last"
			entry := minio.PutObjectFanOutEntry{Key: key, UserTags: map[string]string{}, UserMetadata: map[string]string{
				"x-amz-meta-large": strings.Repeat("<", 2048-len("large")),
			}}
			for i := range 10 {
				entry.UserTags[strings.Repeat("/", 127)+fmt.Sprint(i)] = strings.Repeat("/", 256)
			}
			encoded, err := json.Marshal(entry)
			if err != nil {
				t.Fatal(err)
			}
			// PHP escapes slashes, Go doesn't.
			list := strings.ReplaceAll(string(encoded), "/", `\/`)
			t.Logf("key %d bytes, entry %d bytes", len(key), len(list))
			rec, _ := fanOutPost(t, router, fanOutAuthRequest(t, bucket, "largest", "v4", cred, []fanOutAuthField{{fanOutListField, list}}))
			if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"error"`) {
				t.Fatalf("HTTP %d: %.500s", rec.Code, rec.Body)
			}
			info, err := obj.GetObjectInfo(t.Context(), bucket, key, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			if len(info.UserDefined["x-amz-meta-large"])+len(info.UserDefined["X-Amz-Meta-Large"]) != 2048-len("large") || strings.Count(info.UserTags, "=") != 10 {
				t.Errorf("metadata or tags are incomplete")
			}
		})
	}})
}

func TestPostPolicyFanOutEntryCount(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		for _, count := range []int{1000, 1001} {
			t.Run(fmt.Sprintf("%s/%d", instance, count), func(t *testing.T) {
				prefix := fmt.Sprintf("count-%d", count)
				var list strings.Builder
				for i := range count {
					fmt.Fprintf(&list, "{\"key\":\"%s/%d\"}\n", prefix, i)
				}
				rec, response := fanOutPost(t, router, fanOutAuthRequest(t, bucket, prefix, "v4", cred, []fanOutAuthField{{fanOutListField, list.String()}}))
				if count > 1000 {
					if response.Code != "MalformedPOSTRequest" {
						t.Errorf("HTTP %d / %s, want MalformedPOSTRequest", rec.Code, response.Code)
					}
					assertBucketEmpty(t, obj, bucket, prefix)
					return
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body)
				}
				dec := json.NewDecoder(rec.Body)
				for i := range count {
					var result minio.PutObjectFanOutResponse
					if err := dec.Decode(&result); err != nil || result.Error != "" || result.Key != fmt.Sprintf("%s/%d", prefix, i) {
						t.Fatalf("result %d: %+v, %v", i, result, err)
					}
				}
				if _, err := obj.GetObjectInfo(t.Context(), bucket, prefix+"/999", ObjectOptions{}); err != nil {
					t.Error(err)
				}
			})
		}
	}})
}

// Entries are decoded one by one, each only if the ones before it are allowed.
// Nothing is written unless all of them are.
func TestPostPolicyFanOutEntryAuthorizationOrder(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		user := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, user, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%s/order/allowed/*"}`, bucket))
		const (
			allowed      = `{"key":"order/allowed/a"}`
			other        = `{"key":"order/allowed/b"}`
			denied       = `{"key":"order/denied"}`
			invalid      = `{"key":order/allowed/c}`
			invalidClass = `{"key":"order/allowed/d","metadata":{"x-amz-storage-class":"INVALID"}}`
			tooLarge     = `{"key":"order/allowed/e","tags":{`
		)
		for _, tc := range []struct{ name, list, want string }{
			{"denied-before-invalid", denied + invalid, "AccessDenied"},
			{"denied-before-unterminated", denied + `{"key":"order/allowed/c`, "AccessDenied"},
			{"denied-before-text", denied + "\ninvalid-json", "AccessDenied"},
			{"denied-before-storage-class", denied + invalidClass, "AccessDenied"},
			{"invalid-before-denied", allowed + invalid + denied, "MalformedPOSTRequest"},
			{"unterminated-last", allowed + `{"key":"order/allowed/c`, "MalformedPOSTRequest"},
			{"text-last", allowed + "\ninvalid-json", "MalformedPOSTRequest"},
			{"array-last", allowed + "[" + other + "]", "MalformedPOSTRequest"},
			{"storage-class-last", allowed + invalidClass, "InvalidStorageClass"},
			{"partly-denied-last", allowed + other + denied, "AccessDenied"},
			{"partly-denied-first", denied + allowed + other, "AccessDenied"},
			// Sizes and the number of entries are checked first.
			{"denied-before-too-large", denied + tooLarge + strings.Repeat(" ", fanOutTestEntryLimit) + "}}", "MalformedPOSTRequest"},
			{"denied-before-too-many", strings.Repeat(denied, 1001), "MalformedPOSTRequest"},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				rec, response := fanOutPost(t, router, fanOutAuthRequest(t, bucket, "order", "v4", user, []fanOutAuthField{{fanOutListField, tc.list}}))
				if response.Code != tc.want {
					t.Errorf("HTTP %d / %s (%s), want %s", rec.Code, response.Code, response.Message, tc.want)
				}
				assertBucketEmpty(t, obj, bucket, "order")
			})
		}
	}})
}

// The end of an entry must be found without mistaking the text of strings for it.
func TestPostPolicyFanOutEntryBoundaries(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		list := `{"key":"a}{b"}{"key":"c\"}","ignored":[{"x":"]"},[1,{}],null]}` + "\r\n\t" +
			`{ "key" : "d\\" }{"key":"\u007b\u0022e"}{"tags":{"t":"v"},"key":"f[","metadata":{"x-amz-meta-a":"}\\\"}"}}` +
			// Earlier releases ignore what follows a closing bracket.
			"\n]" + `{"key":"ignored"}`
		rec, _ := fanOutPost(t, router, fanOutAuthRequest(t, bucket, "boundaries", "v4", cred, []fanOutAuthField{{fanOutListField, list}}))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: HTTP %d: %s", instance, rec.Code, rec.Body)
		}
		var keys []string
		for dec := json.NewDecoder(rec.Body); dec.More(); {
			var result minio.PutObjectFanOutResponse
			if err := dec.Decode(&result); err != nil || result.Error != "" {
				t.Fatalf("%s: %+v, %v", instance, result, err)
			}
			keys = append(keys, result.Key)
		}
		if want := []string{"a}{b", `c"}`, `d\`, `{"e`, "f["}; !slices.Equal(keys, want) {
			t.Errorf("%s: keys %q, want %q", instance, keys, want)
		}
	}})
}

// Decoding a large list needs a multiple of its size, so a form that is going to
// be rejected must not be decoded. Reading such a form takes up to 90 MiB, with
// or without a valid signature, depending on whether the buffer pool has a large
// buffer. Decoding the list as well took more than 500 MiB. A fixed limit between
// them doesn't depend on the state of the pool.
func TestPostPolicyFanOutRejectedAllocation(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"PostPolicy"}, objAPITest: func(_ ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		const (
			size  = 19 << 20
			limit = 128 << 20
		)
		entry := func(size int) string {
			var b strings.Builder
			b.Grow(size)
			b.WriteString(`{"key":"allocation","metadata":{"":""`)
			for i := 0; b.Len() < size-16; i++ {
				fmt.Fprintf(&b, `,"%x":""`, i)
			}
			b.WriteString("}}\n")
			return b.String()
		}
		single := entry(size)
		many := strings.Repeat(entry(fanOutTestEntryLimit-8), size/fanOutTestEntryLimit)
		invalid := cred
		invalid.SecretKey += "incorrect"
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
		denied := newTaggingTestUser(t)
		setTaggingTestPolicy(t, bucket, denied, fmt.Sprintf(`{"Effect":"Allow","Action":"s3:PutObject*","Resource":"arn:aws:s3:::%s/other/*"}`, bucket))

		for _, tc := range []struct {
			name, list, want string
			cred             auth.Credentials
			expiry           time.Duration
		}{
			{"bad-signature", single, "SignatureDoesNotMatch", invalid, 5 * time.Minute},
			{"expired", single, "AccessDenied", cred, -time.Minute},
			{"expired-many", many, "AccessDenied", cred, -time.Minute},
			{"single-entry", single, "MalformedPOSTRequest", cred, 5 * time.Minute},
			{"denied-many", many, "AccessDenied", denied, 5 * time.Minute},
		} {
			req := fanOutPolicyRequest(t, bucket, "allocation", "v4", tc.cred, tc.expiry, allowAnyFanOutList(), []fanOutAuthField{{fanOutListField, tc.list}})
			body, err := io.ReadAll(req.Body)
			if err != nil {
				t.Fatal(err)
			}
			// The least of several runs, since other goroutines allocate too.
			least := ^uint64(0)
			for range 3 {
				r := req.Clone(t.Context())
				r.Body = io.NopCloser(strings.NewReader(string(body)))
				rec := httptest.NewRecorder()
				var before, after runtime.MemStats
				runtime.GC()
				runtime.ReadMemStats(&before)
				router.ServeHTTP(rec, r)
				runtime.ReadMemStats(&after)
				least = min(least, after.TotalAlloc-before.TotalAlloc)
				var response APIErrorResponse
				if err := xml.Unmarshal(rec.Body.Bytes(), &response); err != nil || response.Code != tc.want {
					t.Errorf("%s/%s: HTTP %d / %s, want %s", instance, tc.name, rec.Code, response.Code, tc.want)
				}
			}
			t.Logf("%s/%s: %d MiB allocated for a list of %d MiB", instance, tc.name, least>>20, len(tc.list)>>20)
			if least > limit {
				t.Errorf("%s/%s: %d MiB allocated, want at most %d MiB", instance, tc.name, least>>20, limit>>20)
			}
		}
	}})
}

// bufferingTransport sends requests with a Content-Length, like a reverse proxy
// that buffers them. minio-go streams the form of PutObjectFanOut without one,
// which the server rejects before it reads the form.
type bufferingTransport struct{ http.RoundTripper }

func (b bufferingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.Body != nil && req.ContentLength <= 0 {
		body, err := io.ReadAll(req.Body)
		req.Body.Close()
		if err != nil {
			return nil, err
		}
		req = req.Clone(req.Context())
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
	}
	return b.RoundTripper.RoundTrip(req)
}

// PutObjectFanOut of minio-go signs a policy without the list. A client that
// signs its own policy can add the condition.
func TestPostPolicyFanOutClients(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, cred auth.Credentials, t *testing.T) {
		server := httptest.NewServer(router)
		defer server.Close()
		client, err := minio.New(strings.TrimPrefix(server.URL, "http://"), &minio.Options{
			Creds:     credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, ""),
			Region:    "us-east-1",
			Transport: bufferingTransport{server.Client().Transport},
		})
		if err != nil {
			t.Fatal(err)
		}
		for _, env := range []string{"", "on"} {
			t.Run(fmt.Sprintf("%s/minio-go/env=%s", instance, env), func(t *testing.T) {
				t.Setenv(fanOutWithoutPolicyEnv, env)
				prefix := "minio-go-" + env
				results, err := client.PutObjectFanOut(t.Context(), bucket, strings.NewReader("data"), minio.PutObjectFanOutRequest{
					Entries: []minio.PutObjectFanOutEntry{{Key: prefix + "/a"}, {Key: prefix + "/b", UserTags: map[string]string{"role": "user"}}},
				})
				if env == "" {
					if minio.ToErrorResponse(err).Code != "AccessDenied" {
						t.Errorf("error %v, want AccessDenied", err)
					}
					assertBucketEmpty(t, obj, bucket, prefix)
					return
				}
				if err != nil || len(results) != 2 || results[0].Error != "" || results[1].Error != "" {
					t.Fatalf("results %+v, error %v", results, err)
				}
				for _, name := range []string{"/a", "/b"} {
					if _, err := obj.GetObjectInfo(t.Context(), bucket, prefix+name, ObjectOptions{}); err != nil {
						t.Error(err)
					}
				}
			})
		}
		t.Run(instance+"/own-policy", func(t *testing.T) {
			form := fanOutPolicyRequest(t, bucket, "own", "v4", cred, 5*time.Minute, allowAnyFanOutList(),
				[]fanOutAuthField{{fanOutListField, `{"key":"own/a"}` + "\n"}})
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/"+bucket, form.Body)
			if err != nil {
				t.Fatal(err)
			}
			req.ContentLength = form.ContentLength
			req.Header.Set(xhttp.ContentType, form.Header.Get(xhttp.ContentType))
			resp, err := server.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Errorf("HTTP %d", resp.StatusCode)
			}
			if _, err := obj.GetObjectInfo(t.Context(), bucket, "own/a", ObjectOptions{}); err != nil {
				t.Error(err)
			}
		})
	}})
}
