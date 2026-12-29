// Copyright (c) 2015-2023 MinIO, Inc.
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
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// sensitiveFieldName matches names of fields that may hold a credential. It is
// intentionally broad: a field that matches but is safe to return must be
// listed as an exception together with the reason.
var sensitiveFieldName = regexp.MustCompile(`(?i)secret|token|passw|pwd|cred|key|auth|private|signature`)

// stringField is a string found while walking a structure.
type stringField struct {
	path      string
	sensitive bool // any path element looks like a credential
	endpoint  bool // may carry user:password@
	value     reflect.Value
}

// walkStringFields visits every exported string reachable from v. With fill
// set, it first gives all exported fields a non-zero value, so that nothing is
// hidden behind a nil pointer or an empty slice.
func walkStringFields(t *testing.T, v reflect.Value, fill bool) (fields []stringField) {
	t.Helper()
	var walk func(v reflect.Value, path string, sensitive bool)
	walk = func(v reflect.Value, path string, sensitive bool) {
		if v.Type() == reflect.TypeFor[time.Time]() {
			if fill {
				v.Set(reflect.ValueOf(time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)))
			}
			return
		}
		switch v.Kind() {
		case reflect.String:
			endpoint := strings.HasSuffix(strings.ToLower(path), "endpoint")
			if fill {
				if endpoint {
					v.SetString("https://fake-user:fake-password@" + strings.ToLower(path) + ".example.com/hook?a=b")
				} else {
					v.SetString("fake:" + path)
				}
			}
			fields = append(fields, stringField{path, sensitive, endpoint, v})
		case reflect.Struct:
			for i := range v.NumField() {
				f := v.Type().Field(i)
				if !f.IsExported() {
					continue
				}
				name := strings.TrimPrefix(path+"."+f.Name, ".")
				tags := f.Tag.Get("yaml") + " " + f.Tag.Get("json") + " " + f.Tag.Get("xml")
				walk(v.Field(i), name, sensitive || sensitiveFieldName.MatchString(f.Name+" "+tags))
			}
		case reflect.Pointer:
			if fill {
				v.Set(reflect.New(v.Type().Elem()))
			}
			if !v.IsNil() {
				walk(v.Elem(), path, sensitive)
			}
		case reflect.Slice:
			if fill {
				v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			}
			for i := range v.Len() {
				walk(v.Index(i), path+"[]", sensitive)
			}
		case reflect.Bool:
			if fill {
				v.SetBool(true)
			}
		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			if fill {
				v.SetInt(7)
			}
		default:
			t.Fatalf("%s: extend walkStringFields to handle kind %s", path, v.Kind())
		}
	}
	walk(v, "", false)
	return fields
}

// Every string in a batch job definition whose name looks like a credential
// must be redacted. A new field fails this test until it is either redacted or
// listed below with a reason.
func TestBatchJobRedactSensitiveAllFields(t *testing.T) {
	const (
		accessKey = "identifies the account, is not a secret"
		kmsKeyID  = "KMS key name, not key material"
		filterKey = "name of an object tag or metadata entry"
	)
	for _, tc := range []struct {
		name string
		job  interface{ RedactSensitive() }
		safe map[string]string
	}{
		{"replicate", &BatchJobReplicateV1{}, map[string]string{
			"Source.Creds.AccessKey":      accessKey,
			"Target.Creds.AccessKey":      accessKey,
			"Flags.Filter.Tags[].Key":     filterKey,
			"Flags.Filter.Metadata[].Key": filterKey,
		}},
		{"keyrotate", &BatchJobKeyRotateV1{}, map[string]string{
			"Encryption.Key":              kmsKeyID,
			"Flags.Filter.KMSKeyID":       kmsKeyID,
			"Flags.Filter.Tags[].Key":     filterKey,
			"Flags.Filter.Metadata[].Key": filterKey,
		}},
		{"expire", &BatchJobExpire{}, map[string]string{
			"Rules[].Tags[].Key":     filterKey,
			"Rules[].Metadata[].Key": filterKey,
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := reflect.ValueOf(tc.job).Elem()
			before := make(map[string]string)
			for _, f := range walkStringFields(t, v, true) {
				before[f.path] = f.value.String()
			}

			tc.job.RedactSensitive()

			for _, f := range walkStringFields(t, v, false) {
				_, safe := tc.safe[f.path]
				delete(tc.safe, f.path)
				got, want := f.value.String(), before[f.path]
				switch {
				case f.sensitive && !safe:
					want = redactedText
				case f.endpoint:
					want = strings.Replace(want, "fake-password", redactedText, 1)
				}
				if got != want {
					t.Errorf("%s = %q, want %q", f.path, got, want)
				}
			}
			for path := range tc.safe {
				t.Errorf("exception for %s does not match any field", path)
			}
		})
	}

	// The three definitions above must be all there are.
	req := reflect.TypeFor[BatchJobRequest]()
	for i := range req.NumField() {
		f := req.Field(i)
		if !f.IsExported() || f.Tag.Get("yaml") == "-" {
			continue
		}
		switch f.Name {
		case "Replicate", "KeyRotate", "Expire":
		default:
			t.Errorf("BatchJobRequest.%s is returned by DescribeBatchJob but not covered here", f.Name)
		}
	}
}

func TestBatchJobRedactSensitiveEndpoint(t *testing.T) {
	for _, tc := range []struct{ endpoint, want string }{
		{"", ""},
		{"https://notify.example.com", "https://notify.example.com"},
		{"http://127.0.0.1:9000/a%2Fb/?x=1&x=2#frag", "http://127.0.0.1:9000/a%2Fb/?x=1&x=2#frag"},
		{"https://notify.example.com/user@example.com?to=a:b@example.com", "https://notify.example.com/user@example.com?to=a:b@example.com"},
		{"not a url", "not a url"},
		{"https://user:fake-password@h.example.com:8443/p?q=1#f", "https://user:" + redactedText + "@h.example.com:8443/p?q=1#f"},
		{"HTTPS://user:fake-password@h.example.com", "HTTPS://user:" + redactedText + "@h.example.com"},
		{"https://user:fake%2Dpassword@h.example.com", "https://user:" + redactedText + "@h.example.com"},
		{"https://user:fake:password@h.example.com?a@b", "https://user:" + redactedText + "@h.example.com?a@b"},
		// A lone name is the whole credential, as with API tokens.
		{"https://fake-token@h.example.com", "https://" + redactedText + "@h.example.com"},
		{"https://fake-token:@h.example.com", "https://" + redactedText + "@h.example.com"},
		{"https://:fake-password@h.example.com", "https://:" + redactedText + "@h.example.com"},
		// Not usable as a URL, but still stored and returned.
		{"https://user:fake/password@h.example.com", redactedText},
		{"user:fake-password@h.example.com", redactedText},
		{"https://user:fake%zzpassword@h.example.com", redactedText},
	} {
		job := BatchJobRequest{
			Replicate: &BatchJobReplicateV1{},
			KeyRotate: &BatchJobKeyRotateV1{},
			Expire:    &BatchJobExpire{},
		}
		endpoints := map[string]*string{
			"replicate source": &job.Replicate.Source.Endpoint,
			"replicate target": &job.Replicate.Target.Endpoint,
			"replicate notify": &job.Replicate.Flags.Notify.Endpoint,
			"keyrotate notify": &job.KeyRotate.Flags.Notify.Endpoint,
			"expire notify":    &job.Expire.NotificationCfg.Endpoint,
		}
		for _, endpoint := range endpoints {
			*endpoint = tc.endpoint
		}
		job.RedactSensitive()
		for name, endpoint := range endpoints {
			if *endpoint != tc.want {
				t.Errorf("%s: %q redacted to %q, want %q", name, tc.endpoint, *endpoint, tc.want)
			}
		}
	}
}

// Obviously fake credentials, one per place a job definition can hold them.
const redactTestJobs = `
replicate:
  apiVersion: v1
  source: {type: minio, bucket: src-bucket, prefix: [a/, b/], endpoint: "https://source.example.com", path: "on", credentials: {accessKey: fake-source-access, secretKey: FAKE-source-secret, sessionToken: FAKE-source-session}}
  target: {type: minio, bucket: dst-bucket, prefix: c/, endpoint: "https://target.example.com", credentials: {accessKey: fake-target-access, secretKey: FAKE-target-secret, sessionToken: FAKE-target-session}}
  flags:
    filter: {olderThan: 7d, tags: [{key: tag-key, value: tag-value}], metadata: [{key: content-type, value: image/*}]}
    notify: {endpoint: "https://notify.example.com/replicate", token: Bearer FAKE-replicate-token}
    retry: {attempts: 3, delay: 1s}
---
keyrotate:
  apiVersion: v1
  bucket: rotate-bucket
  prefix: d/
  encryption: {type: sse-kms, key: rotate-key-id, context: eyJhIjoiYiJ9}
  flags:
    filter: {kmskeyid: old-key-id}
    notify: {endpoint: "https://notify.example.com/keyrotate", token: Bearer FAKE-keyrotate-token}
---
expire:
  apiVersion: v1
  bucket: expire-bucket
  prefix: e/
  notify: {endpoint: "https://notify.example.com/expire", token: Bearer FAKE-expire-token}
  rules: [{type: object, name: "*.tmp", olderThan: 70h, size: {lessThan: 10MiB}, purge: {retainVersions: 1}}]
---
replicate:
  apiVersion: v1
  source: {type: minio, bucket: src-bucket}
  target: {type: minio, bucket: dst-bucket}
---
keyrotate:
  apiVersion: v1
  bucket: rotate-bucket
  encryption: {type: sse-s3}
---
expire:
  apiVersion: v1
  bucket: expire-bucket
  rules: [{type: deleted}]
`

// DescribeBatchJob must hide credentials in its response only. The stored job,
// the queued job and a job resumed after a restart keep the original ones.
func TestDescribeBatchJobRedactsCredentials(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	newPool := func() *BatchJobPool {
		// No workers, so queued jobs can be inspected instead of run.
		return &BatchJobPool{
			ctx:          ctx,
			objLayer:     bed.objLayer,
			jobCh:        make(chan *BatchJobRequest, 100),
			jobCancelers: make(map[string]context.CancelFunc),
		}
	}
	marshal := func(job *BatchJobRequest) []byte {
		t.Helper()
		buf, err := job.MarshalMsg(nil)
		if err != nil {
			t.Fatal(err)
		}
		return buf
	}

	pool := newPool()
	stored := make(map[string][]byte)
	fakeSecret := regexp.MustCompile(`(Bearer )?FAKE-[a-z-]+`)
	secrets := 0
	for i, def := range strings.Split(redactTestJobs, "\n---\n") {
		job := &BatchJobRequest{}
		if err := yaml.Unmarshal([]byte(def), job); err != nil {
			t.Fatal(err)
		}
		job.ID = string(job.Type()) + "-test" + string(rune('0'+i))
		job.Started = UTCNow()
		stored[job.ID] = marshal(job)
		// Skip save(), it validates against the remote cluster and KMS.
		if err := saveConfig(ctx, bed.objLayer, getJobPath(*job), stored[job.ID]); err != nil {
			t.Fatal(err)
		}
		if err := pool.queueJob(job); err != nil {
			t.Fatal(err)
		}

		plain, err := yaml.Marshal(job)
		if err != nil {
			t.Fatal(err)
		}
		secrets += len(fakeSecret.FindAll(plain, -1))
		// All other fields, and jobs without credentials, are unchanged.
		want := fakeSecret.ReplaceAllLiteralString(string(plain), yamlScalar(t, redactedText))

		for _, query := range []string{
			"jobId=" + job.ID,
			"jobId=" + job.ID + "&jobId=other",
			"jobId=" + strings.Replace(job.ID, "e", "%65", 1),
			"jobId=.%2F" + job.ID,
			"jobId=" + url.QueryEscape(job.ID) + "&JOBID=x&redact=false",
		} {
			rec := adminTestRequest(t, bed, http.MethodGet, "/describe-job", query, nil)
			if rec.Code != http.StatusOK {
				t.Errorf("%s: HTTP %d: %s", query, rec.Code, rec.Body)
				continue
			}
			if leaked := fakeSecret.FindAllString(rec.Body.String(), -1); len(leaked) != 0 {
				t.Errorf("%s: response contains credentials %q", query, leaked)
			}
			if got := rec.Body.String(); got != want {
				t.Errorf("%s: response\n%s\nwant\n%s", query, got, want)
			}
		}
	}
	if secrets != 7 {
		t.Fatalf("test jobs contain %d fake credentials, want 7", secrets)
	}

	check := func(source string, pool *BatchJobPool) {
		t.Helper()
		if len(pool.jobCh) != len(stored) {
			t.Fatalf("%s: %d jobs, want %d", source, len(pool.jobCh), len(stored))
		}
		for range len(stored) {
			job := <-pool.jobCh
			if !bytes.Equal(marshal(job), stored[job.ID]) {
				t.Errorf("%s: job %s changed after describe", source, job.ID)
			}
		}
	}
	check("queued", pool)
	for id, want := range stored {
		got, err := readConfig(ctx, bed.objLayer, pathJoin(batchJobPrefix, id))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("stored job %s changed after describe (err %v)", id, err)
		}
	}
	resumed := newPool()
	resumed.resume(func() time.Duration { return 0 })
	check("resumed", resumed)
}

func yamlScalar(t *testing.T, s string) string {
	t.Helper()
	buf, err := yaml.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(buf))
}

// adminTestRequest sends a signed admin request with rawQuery sent as is.
func adminTestRequest(t *testing.T, bed *adminErasureTestBed, method, path, rawQuery string, body []byte) *httptest.ResponseRecorder {
	t.Helper()
	req, err := newTestSignedRequestV4(method, adminPathPrefix+adminAPIVersionPrefix+path+"?"+rawQuery,
		int64(len(body)), bytes.NewReader(body), globalActiveCred.AccessKey, globalActiveCred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	bed.router.ServeHTTP(rec, req)
	return rec
}
