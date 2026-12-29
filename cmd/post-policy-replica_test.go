// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
)

// postReplicaRequest builds a V4 POST upload whose policy the caller signs
// itself. Each field carries a raw Content-Disposition so repeated fields and
// RFC 2231 encoded names reach the server exactly as written.
func postReplicaRequest(t *testing.T, bucket, object string, cred auth.Credentials, conds []string, fields [][2]string) *http.Request {
	t.Helper()
	now := UTCNow()
	region := globalSite.Region()
	credential := getCredentialString(cred.AccessKey, region, now)
	all := append([]string{
		fmt.Sprintf(`["eq", "$bucket", %q]`, bucket),
		fmt.Sprintf(`["eq", "$key", %q]`, object),
		`["eq", "$x-amz-algorithm", "AWS4-HMAC-SHA256"]`,
		fmt.Sprintf(`["eq", "$x-amz-date", %q]`, now.Format(iso8601DateFormat)),
		fmt.Sprintf(`["eq", "$x-amz-credential", %q]`, credential),
		`["eq", "$x-amz-meta-uuid", "1234"]`,
	}, conds...)
	document := fmt.Sprintf(`{"expiration": %q, "conditions": [%s]}`,
		now.Add(5*time.Minute).Format(iso8601TimeFormat), strings.Join(all, ", "))
	encoded := base64.StdEncoding.EncodeToString([]byte(document))
	form := append([][2]string{
		{`name="key"`, object},
		{`name="policy"`, encoded},
		{`name="x-amz-algorithm"`, "AWS4-HMAC-SHA256"},
		{`name="x-amz-credential"`, credential},
		{`name="x-amz-date"`, now.Format(iso8601DateFormat)},
		{`name="x-amz-signature"`, postPresignSignatureV4(encoded, now, cred.SecretKey, region)},
		{`name="x-amz-meta-uuid"`, "1234"},
	}, fields...)
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	for _, field := range form {
		part, err := writer.CreatePart(textproto.MIMEHeader{"Content-Disposition": {"form-data; " + field[0]}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = io.WriteString(part, field[1]); err != nil {
			t.Fatal(err)
		}
	}
	file, err := writer.CreateFormFile("file", "upload.txt")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = io.WriteString(file, "post payload"); err != nil {
		t.Fatal(err)
	}
	if err = writer.Close(); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/"+bucket, &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	return req
}

func TestAPIPostPolicyReplicaAuthorization(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: testAPIPostPolicyReplicaAuthorization})
}

func testAPIPostPolicyReplicaAuthorization(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
	regular := newSSEReplTestUser(t, bucket, "s3:PutObject")
	replicator := newSSEReplTestUser(t, bucket, "s3:PutObject", "s3:ReplicateObject")
	const (
		eqReplica  = `["eq", "$x-amz-replication-status", "REPLICA"]`
		anyStatus  = `["starts-with", "$x-amz-replication-status", ""]`
		statusName = `name="X-Amz-Replication-Status"`
	)
	cases := []struct {
		name    string
		conds   []string
		fields  [][2]string
		require bool // needs s3:ReplicateObject
		code    int  // expected status when allowed
		replica bool // stored as replica when allowed
	}{
		{"canonical", []string{eqReplica}, [][2]string{{statusName, "REPLICA"}}, true, http.StatusNoContent, true},
		{"lowercase-field", []string{eqReplica}, [][2]string{{`name="x-amz-replication-status"`, "REPLICA"}}, true, http.StatusNoContent, true},
		{"mixed-case-field", []string{eqReplica}, [][2]string{{`name="x-aMz-rEpLiCaTiOn-sTaTuS"`, "REPLICA"}}, true, http.StatusNoContent, true},
		{"starts-with-condition", []string{anyStatus}, [][2]string{{statusName, "REPLICA"}}, true, http.StatusNoContent, true},
		{"condition-key-case", []string{`["eq", "$X-Amz-Replication-Status", "REPLICA"]`}, [][2]string{{statusName, "REPLICA"}}, true, http.StatusNoContent, true},
		// Go 1.27.5+ ignores RFC 2231 name* parameters. The REPLICA policy
		// condition is unsatisfied, so neither principal may create an object.
		{"encoded-field-name", []string{eqReplica}, [][2]string{{`name*=UTF-8''%58-Amz-Replication-%53tatus`, "REPLICA"}}, false, http.StatusForbidden, false},
		// The POST policy rejects repeated fields; nothing is stored.
		{"repeated-field", []string{eqReplica}, [][2]string{{statusName, "REPLICA"}, {`name="x-amz-replication-status"`, "REPLICA"}}, false, http.StatusForbidden, false},
		{"lowercase-value", []string{anyStatus}, [][2]string{{statusName, "replica"}}, false, http.StatusNoContent, false},
		{"other-value", []string{anyStatus}, [][2]string{{statusName, "PENDING"}}, false, http.StatusNoContent, false},
		{"ordinary", nil, nil, false, http.StatusNoContent, false},
	}
	for _, tc := range cases {
		for _, principal := range []struct {
			name string
			cred auth.Credentials
		}{
			{"regular", regular}, {"replicator", replicator},
		} {
			t.Run(instance+"/"+principal.name+"/"+tc.name, func(t *testing.T) {
				object := "post-replica-" + principal.name + "-" + tc.name
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, postReplicaRequest(t, bucket, object, principal.cred, tc.conds, tc.fields))
				oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{})
				if tc.require && principal.name == "regular" {
					var response APIErrorResponse
					if xmlErr := xml.Unmarshal(rec.Body.Bytes(), &response); xmlErr != nil {
						t.Errorf("invalid error response: %v", xmlErr)
					}
					if rec.Code != http.StatusForbidden || response.Code != "AccessDenied" {
						t.Errorf("HTTP %d / %s, want 403 / AccessDenied", rec.Code, response.Code)
					}
					if !isErrObjectNotFound(err) {
						t.Errorf("rejected POST created object: %v", err)
					}
					return
				}
				if rec.Code != tc.code {
					t.Fatalf("HTTP %d, want %d: %s", rec.Code, tc.code, rec.Body.String())
				}
				if tc.code != http.StatusNoContent {
					if !isErrObjectNotFound(err) {
						t.Errorf("rejected POST created object: %v", err)
					}
					return
				}
				if err != nil {
					t.Fatal(err)
				}
				if got := oi.ReplicationStatus == replication.Replica; got != tc.replica {
					t.Errorf("replica = %v, want %v", got, tc.replica)
				}
				if got, _ := sseReplTestLookup(oi.UserDefined, "X-Amz-Meta-Uuid"); got != "1234" {
					t.Errorf("user metadata = %q, want 1234", got)
				}
			})
		}
	}
}
