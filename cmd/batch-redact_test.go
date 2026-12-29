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
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// fieldClass states how an admin API response treats a field.
type fieldClass int

const (
	fieldReturned fieldClass = iota + 1 // not a secret, returned as is
	fieldRedacted                       // secret, never returned
	fieldEndpoint                       // returned without user:password@
)

// fieldClasses classifies fields by path. Slice elements have a [] suffix.
func fieldClasses(returned, redacted, endpoint string) map[string]fieldClass {
	classes := make(map[string]fieldClass)
	for class, paths := range map[fieldClass]string{
		fieldReturned: returned, fieldRedacted: redacted, fieldEndpoint: endpoint,
	} {
		for _, path := range strings.Fields(paths) {
			classes[path] = class
		}
	}
	return classes
}

// walkFields visits every exported field reachable from v that has no further
// exported fields to look at, whatever its type. With fill set, it first
// allocates pointers and slices, so that nothing stays hidden behind them.
func walkFields(v reflect.Value, path string, fill bool, visit func(path string, v reflect.Value)) {
	switch kind := v.Kind(); {
	case kind != reflect.Pointer && isOpaque(v.Type()):
		visit(path, v)
	case kind == reflect.Struct:
		for _, f := range marshaledFields(v.Type()) {
			walkFields(v.FieldByIndex(f.Index), strings.TrimPrefix(path+"."+f.Name, "."), fill, visit)
		}
	case fill && !v.CanSet(): // embedded and unexported
		visit(path, v)
	case kind == reflect.Pointer:
		if fill {
			v.Set(reflect.New(v.Type().Elem()))
		}
		if !v.IsNil() {
			walkFields(v.Elem(), path, fill, visit)
		}
	case kind == reflect.Slice:
		if fill {
			v.Set(reflect.MakeSlice(v.Type(), 1, 1))
		}
		for i := range v.Len() {
			walkFields(v.Index(i), path+"[]", fill, visit)
		}
	default:
		visit(path, v)
	}
}

// marshaledFields returns the exported fields of a structure, and embedded
// ones, since exported fields of an unexported embedded structure are
// marshaled as well.
func marshaledFields(typ reflect.Type) (fields []reflect.StructField) {
	for i := range typ.NumField() {
		if f := typ.Field(i); f.IsExported() || f.Anonymous {
			fields = append(fields, f)
		}
	}
	return fields
}

// isOpaque reports whether the exported fields of typ do not tell what is
// returned for it, because it has none or marshals itself.
func isOpaque(typ reflect.Type) bool {
	methods := reflect.PointerTo(typ) // includes the methods of typ
	for i := range methods.NumMethod() {
		// MarshalMsg is for storage only.
		if name := methods.Method(i).Name; strings.HasPrefix(name, "Marshal") && name != "MarshalMsg" {
			return true
		}
	}
	return typ.Kind() == reflect.Struct && len(marshaledFields(typ)) == 0
}

// fillFields sets all fields of the structure v to distinct non-zero values
// and returns them by path. Endpoints get the value of endpoint. It reports
// every field that classes does not list and every entry without a field.
func fillFields(v reflect.Value, classes map[string]fieldClass, endpoint string) (values map[string]any, problems []string) {
	values = make(map[string]any)
	walkFields(v, "", true, func(path string, v reflect.Value) {
		n := len(values) + 1
		switch {
		case classes[path] == 0:
			problems = append(problems, fmt.Sprintf("%s (%s) is not classified: decide whether an admin API may return it", path, v.Type()))
			return
		case !v.CanSet():
			problems = append(problems, fmt.Sprintf("%s (%s) cannot be set", path, v.Type()))
			return
		case classes[path] == fieldEndpoint && v.Kind() == reflect.String:
			v.SetString(endpoint)
		case v.Kind() == reflect.String:
			v.SetString("fake:" + path)
		case v.Kind() == reflect.Bool:
			v.SetBool(true)
		case v.CanInt():
			v.SetInt(int64(n))
		case v.Type() == reflect.TypeFor[time.Time]():
			v.Set(reflect.ValueOf(time.Date(2020, 1, 2, 3, 4, n, 0, time.UTC)))
		default:
			problems = append(problems, fmt.Sprintf("%s: extend fillFields to set a %s", path, v.Type()))
			return
		}
		values[path] = v.Interface()
	})
	for path := range classes {
		if _, ok := values[path]; !ok {
			problems = append(problems, path+" is classified but was not found")
		}
	}
	return values, problems
}

// Types whose content is not visible as exported fields.
type (
	opaqueState struct{ secret string }
	opaqueYAML  struct{ secret string }
	opaqueJSON  struct{ Public string }
	opaqueXML   struct{ Public string }
	opaqueText  []string
)

func (o opaqueState) String() string { return o.secret }

func (o opaqueYAML) MarshalYAML() (any, error) { return o.secret, nil }

func (o *opaqueJSON) MarshalJSON() ([]byte, error) { return json.Marshal("secret " + o.Public) }

func (o opaqueXML) MarshalXML(e *xml.Encoder, start xml.StartElement) error {
	return e.EncodeElement("secret "+o.Public, start)
}

func (o opaqueText) MarshalText() ([]byte, error) { return []byte(strings.Join(o, "")), nil }

// The structure tests below rely on fillFields to notice any new field.
func TestFillFieldsReportsUnclassified(t *testing.T) {
	type embedded struct{ Promoted string }
	type inner struct{ Value string }
	var v struct {
		embedded
		Known         string
		SessionCookie *string
		Names         []string
		Nested        struct{ List []*inner }
		Count         int
		Enabled       *bool
		Expires       time.Time
		Raw           []byte
		Headers       map[string]string
		Any           any
		State         opaqueState
		YAML          opaqueYAML
		JSON          []*opaqueJSON
		XML           *opaqueXML
		Text          opaqueText
		unexported    string
	}
	v.unexported = "not marshaled"
	_, problems := fillFields(reflect.ValueOf(&v).Elem(), fieldClasses("Known Removed", "", ""), "")
	got := make([]string, 0, len(problems))
	for _, problem := range problems {
		path, _, _ := strings.Cut(problem, " ")
		got = append(got, path)
	}
	slices.Sort(got)
	want := strings.Fields("Any Count Enabled Expires Headers JSON[] Names[] Nested.List[].Value Raw[] Removed SessionCookie State Text XML YAML embedded.Promoted")
	if !slices.Equal(got, want) {
		t.Errorf("reported %q, want %q", got, want)
	}
}

// batchJobFields lists every field of a batch job definition. Access keys
// identify an account, KMS keys are named by their ID, and the KMS context is
// authenticated but not secret; the keys and values of filters are object
// names, tags and metadata to match.
var batchJobFields = fieldClasses(`
	ID User Started

	Replicate.APIVersion
	Replicate.Source.Type Replicate.Source.Bucket Replicate.Source.Prefix[] Replicate.Source.Path
	Replicate.Source.Creds.AccessKey
	Replicate.Source.Snowball.Disable Replicate.Source.Snowball.Batch Replicate.Source.Snowball.InMemory
	Replicate.Source.Snowball.Compress Replicate.Source.Snowball.SmallerThan Replicate.Source.Snowball.SkipErrs
	Replicate.Target.Type Replicate.Target.Bucket Replicate.Target.Prefix Replicate.Target.Path
	Replicate.Target.Creds.AccessKey
	Replicate.Flags.Filter.NewerThan Replicate.Flags.Filter.OlderThan
	Replicate.Flags.Filter.CreatedAfter Replicate.Flags.Filter.CreatedBefore
	Replicate.Flags.Filter.Tags[].Key Replicate.Flags.Filter.Tags[].Value
	Replicate.Flags.Filter.Metadata[].Key Replicate.Flags.Filter.Metadata[].Value
	Replicate.Flags.Retry.Attempts Replicate.Flags.Retry.Delay

	KeyRotate.APIVersion KeyRotate.Bucket KeyRotate.Prefix
	KeyRotate.Encryption.Type KeyRotate.Encryption.Key KeyRotate.Encryption.Context
	KeyRotate.Flags.Filter.NewerThan KeyRotate.Flags.Filter.OlderThan
	KeyRotate.Flags.Filter.CreatedAfter KeyRotate.Flags.Filter.CreatedBefore
	KeyRotate.Flags.Filter.Tags[].Key KeyRotate.Flags.Filter.Tags[].Value
	KeyRotate.Flags.Filter.Metadata[].Key KeyRotate.Flags.Filter.Metadata[].Value
	KeyRotate.Flags.Filter.KMSKeyID
	KeyRotate.Flags.Retry.Attempts KeyRotate.Flags.Retry.Delay

	Expire.APIVersion Expire.Bucket Expire.Prefix[]
	Expire.Retry.Attempts Expire.Retry.Delay
	Expire.Rules[].OlderThan Expire.Rules[].CreatedBefore
	Expire.Rules[].Tags[].Key Expire.Rules[].Tags[].Value
	Expire.Rules[].Metadata[].Key Expire.Rules[].Metadata[].Value
	Expire.Rules[].Size.UpperBound Expire.Rules[].Size.LowerBound
	Expire.Rules[].Type Expire.Rules[].Name Expire.Rules[].Purge.RetainVersions
`, `
	Replicate.Source.Creds.SecretKey Replicate.Source.Creds.SessionToken
	Replicate.Target.Creds.SecretKey Replicate.Target.Creds.SessionToken
	Replicate.Flags.Notify.Token
	KeyRotate.Flags.Notify.Token
	Expire.NotificationCfg.Token
`, `
	Replicate.Source.Endpoint Replicate.Target.Endpoint
	Replicate.Flags.Notify.Endpoint
	KeyRotate.Flags.Notify.Endpoint
	Expire.NotificationCfg.Endpoint
`)

// Every field of a batch job definition must be classified, and treated by
// RedactSensitive as classified. A new field of any type fails this test.
func TestBatchJobRedactSensitiveAllFields(t *testing.T) {
	var job BatchJobRequest
	v := reflect.ValueOf(&job).Elem()
	values, problems := fillFields(v, batchJobFields, "https://FAKE-user:FAKE-password@h.example.com/hook?a=b")
	for _, problem := range problems {
		t.Error(problem)
	}

	job.RedactSensitive()

	walkFields(v, "", false, func(path string, v reflect.Value) {
		want := values[path]
		switch batchJobFields[path] {
		case fieldRedacted:
			want = redactedText
		case fieldEndpoint:
			want = "https://" + redactedText + "@h.example.com/hook?a=b"
		}
		if got := v.Interface(); !reflect.DeepEqual(got, want) {
			t.Errorf("%s = %v, want %v", path, got, want)
		}
	})
}

// endpointTests is used for all endpoints returned by admin APIs. Secrets in
// it start with FAKE.
var endpointTests = []struct{ endpoint, want string }{
	// No user information: unchanged, including any @ in a path or query.
	{"", ""},
	{"https://h.example.com", "https://h.example.com"},
	{"h.example.com", "h.example.com"},
	{"h.example.com:9000", "h.example.com:9000"},
	{"h.example.com:9000/", "h.example.com:9000/"},
	{"127.0.0.1:9000", "127.0.0.1:9000"},
	{"[2001:db8::1]:9000", "[2001:db8::1]:9000"},
	{"http://127.0.0.1:9000/a%2Fb/?x=1&x=2#frag", "http://127.0.0.1:9000/a%2Fb/?x=1&x=2#frag"},
	{"https://h.example.com/user@example.com?to=a:b@example.com#c@d", "https://h.example.com/user@example.com?to=a:b@example.com#c@d"},
	{"h.example.com:9000/user@example.com", "h.example.com:9000/user@example.com"},
	{"h.example.com:9000//a@b", "h.example.com:9000//a@b"},
	{"h.example.com//a@b", "h.example.com//a@b"},
	// A host that is named like a scheme.
	{"http://http:/hooks/user@example.com", "http://http:/hooks/user@example.com"},
	{"http://http:/user@example.com", "http://http:/user@example.com"},
	{"http://https:?to=a@b", "http://https:?to=a@b"},
	{"https://HTTPS:8443/a@b", "https://HTTPS:8443/a@b"},
	{"http:9000/a@b", "http:9000/a@b"},
	{"http:/hooks/user@example.com", "http:/hooks/user@example.com"},
	{"http://http://h.example.com/a@b", "http://http://h.example.com/a@b"},
	{"h.example.com:9000?to=a:b@example.com", "h.example.com:9000?to=a:b@example.com"},
	{"h.example.com:9000#a@b", "h.example.com:9000#a@b"},
	{"https://h.example.com/a%40b", "https://h.example.com/a%40b"},
	{"https://h.example.com/a//b@c", "https://h.example.com/a//b@c"},
	{"h.example.com?u=http://a@b", "h.example.com?u=http://a@b"},
	{"https://@h.example.com", "https://@h.example.com"},
	{"not a url", "not a url"},

	// A token may be in the user name, with a fixed or no password.
	{"https://FAKE-token:x-oauth-basic@h.example.com:8443/p?q=1#f", "https://" + redactedText + "@h.example.com:8443/p?q=1#f"},
	{"https://user:FAKE-password@h.example.com", "https://" + redactedText + "@h.example.com"},
	{"HTTPS://FAKE-token:x@h.example.com", "HTTPS://" + redactedText + "@h.example.com"},
	{"https://FAKE-token@h.example.com", "https://" + redactedText + "@h.example.com"},
	{"https://FAKE-token:@h.example.com", "https://" + redactedText + "@h.example.com"},
	{"https://:FAKE-password@h.example.com", "https://" + redactedText + "@h.example.com"},
	{"https://FAKE%2Dtoken:FAKE%40pass%2Fword@h.example.com/a%2Fb", "https://" + redactedText + "@h.example.com/a%2Fb"},
	{"https://user:FAKE:pass@word@h.example.com?a@b", "https://" + redactedText + "@h.example.com?a@b"},
	{"//FAKE-token:x@h.example.com", "//" + redactedText + "@h.example.com"},

	// Without a scheme, as in replication targets.
	{"FAKE-token:x@h.example.com:9000", redactedText + "@h.example.com:9000"},
	{"user:FAKE-password@h.example.com", redactedText + "@h.example.com"},
	{"FAKE-token@h.example.com:9000", redactedText + "@h.example.com:9000"},
	{"FAKE-token:@127.0.0.1:9000/", redactedText + "@127.0.0.1:9000/"},
	{":FAKE-password@[2001:db8::1]:9000", redactedText + "@[2001:db8::1]:9000"},
	{"FAKE%2Dtoken:FAKE%40password@h.example.com:9000", redactedText + "@h.example.com:9000"},
	{"FAKE-token:x@h.example.com?a=b@c", redactedText + "@h.example.com?a=b@c"},
	{"http:FAKE-token:x@h.example.com", redactedText + "@h.example.com"},

	// Not usable as an endpoint, but still stored and returned.
	{"FAKE-token://x@h.example.com", redactedText + "@h.example.com"},
	{"ftp://FAKE-token:x@h.example.com", redactedText + "@h.example.com"},
	{"https://user:FAKE/password@h.example.com", redactedText},
	{"user:FAKE/password@h.example.com", redactedText},
	{"https://user:FAKE%zzpassword@h.example.com", redactedText},
	{"https://user:FAKE pass\\word@h.example.com", redactedText},
	{"https://user:FAKE-password%40h.example.com", redactedText},
	{"https:/FAKE-token:x@h.example.com", "https:/" + redactedText + "@h.example.com"},
	{"https:///FAKE-token:x@h.example.com", "https:///" + redactedText + "@h.example.com"},
	{"http://https://FAKE-token:x@h.example.com", "http://https://" + redactedText + "@h.example.com"},
	{"http://HTTP:FAKE-token:x@h.example.com", "http://" + redactedText + "@h.example.com"},
}

// batchJobEndpoints returns a job of each type, by ID, with all endpoints set.
func batchJobEndpoints(endpoint string) map[string]*BatchJobRequest {
	repl, rotate, expire := &BatchJobReplicateV1{}, &BatchJobKeyRotateV1{}, &BatchJobExpire{}
	repl.Source.Endpoint, repl.Target.Endpoint, repl.Flags.Notify.Endpoint = endpoint, endpoint, endpoint
	rotate.Flags.Notify.Endpoint = endpoint
	expire.NotificationCfg.Endpoint = endpoint
	return map[string]*BatchJobRequest{
		"replicate-test": {ID: "replicate-test", Replicate: repl},
		"keyrotate-test": {ID: "keyrotate-test", KeyRotate: rotate},
		"expire-test":    {ID: "expire-test", Expire: expire},
	}
}

func TestBatchJobRedactSensitiveEndpoint(t *testing.T) {
	for _, tc := range endpointTests {
		want := batchJobEndpoints(tc.want)
		for id, job := range batchJobEndpoints(tc.endpoint) {
			job.RedactSensitive()
			if !reflect.DeepEqual(job, want[id]) {
				got, _ := yaml.Marshal(job)
				t.Errorf("%s with endpoint %q, want %q:\n%s", id, tc.endpoint, tc.want, got)
			}
			// Redacting twice changes nothing.
			job.RedactSensitive()
			if !reflect.DeepEqual(job, want[id]) {
				t.Errorf("%s with endpoint %q: second redaction differs", id, tc.endpoint)
			}
		}
	}
}

// DescribeBatchJob must not return credentials that are part of an endpoint.
// Storing jobs is slow, so this uses only some of endpointTests.
func TestDescribeBatchJobRedactsEndpoints(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()

	for _, tc := range []struct{ endpoint, want string }{
		{"https://h.example.com/a%2Fb/user@example.com?to=a:b@example.com", "https://h.example.com/a%2Fb/user@example.com?to=a:b@example.com"},
		{"https://FAKE-token:x-oauth-basic@h.example.com/hook", "https://" + redactedText + "@h.example.com/hook"},
		{"https://FAKE-token@h.example.com/hook", "https://" + redactedText + "@h.example.com/hook"},
		{"https://FAKE%2Dtoken:FAKE%40password@h.example.com/hook", "https://" + redactedText + "@h.example.com/hook"},
		{"FAKE-token:x@h.example.com:9000", redactedText + "@h.example.com:9000"},
	} {
		expected := batchJobEndpoints(tc.want)
		for id, job := range batchJobEndpoints(tc.endpoint) {
			stored, err := job.MarshalMsg(nil)
			if err != nil {
				t.Fatal(err)
			}
			if err := saveConfig(ctx, bed.objLayer, getJobPath(*job), stored); err != nil {
				t.Fatal(err)
			}
			want, err := yaml.Marshal(expected[id])
			if err != nil {
				t.Fatal(err)
			}
			rec := adminTestRequest(t, bed, http.MethodGet, "/describe-job", "jobId="+id, nil)
			if got := rec.Body.String(); rec.Code != http.StatusOK || got != string(want) || strings.Contains(got, "FAKE") {
				t.Errorf("%s with endpoint %q: HTTP %d\n%s\nwant\n%s", id, tc.endpoint, rec.Code, got, want)
			}
			if got, err := readConfig(ctx, bed.objLayer, getJobPath(*job)); err != nil || !bytes.Equal(got, stored) {
				t.Errorf("%s with endpoint %q: stored job changed (err %v)", id, tc.endpoint, err)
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
	// Some handlers read the form first. The global middlewares, which are not
	// part of the admin router, have parsed it by then.
	if err := req.ParseForm(); err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	bed.router.ServeHTTP(rec, req)
	return rec
}
