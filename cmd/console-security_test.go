// Copyright (c) 2015-2021 MinIO, Inc.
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
	"crypto/sha1"
	"encoding/json"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"testing"

	consoletoken "github.com/minio/console/pkg/auth/token"
	"github.com/relvo-labs/granary/internal/auth"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/logger"
	"golang.org/x/crypto/pbkdf2"
)

// All identifiers and credentials in these regressions are synthetic.
const issue109DeploymentID = "synthetic-deployment-id-issue109"

func issue109Identity(t *testing.T) {
	t.Helper()
	deploymentID := globalDeploymentIDPtr.Load()
	node, hostID := globalLocalNodeName, globalLocalNodeNameHex
	t.Cleanup(func() {
		globalDeploymentIDPtr.Store(deploymentID)
		globalLocalNodeName, globalLocalNodeNameHex = node, hostID
	})
	id := issue109DeploymentID
	globalDeploymentIDPtr.Store(&id)
	globalLocalNodeName, globalLocalNodeNameHex = "synthetic-node", "synthetic-node-hash"
}

func issue109Console(t *testing.T) {
	t.Helper()
	issue109Identity(t)
	originalEnvironment := globalConsoleEnvironment
	globalConsoleEnvironment = &consoleEnvironment{}
	t.Cleanup(func() { globalConsoleEnvironment = originalEnvironment })
	cred, iam := globalActiveCred, globalIAMSys
	certs, cas := globalCertsDir, globalCertsCADir
	consoleHost := globalMinioConsoleHost
	t.Cleanup(func() {
		globalActiveCred, globalIAMSys = cred, iam
		globalCertsDir, globalCertsCADir = certs, cas
		globalMinioConsoleHost = consoleHost
	})
	globalActiveCred = auth.Credentials{AccessKey: "synthetic-root", SecretKey: "synthetic-root-secret-one"}
	globalIAMSys = &IAMSys{}
	globalCertsDir, globalCertsCADir = &ConfigDir{path: t.TempDir()}, &ConfigDir{path: t.TempDir()}
	globalMinioConsoleHost = "127.0.0.1"
	// Preserve ambient Console settings across initialization, including its cleanup.
	for _, entry := range os.Environ() {
		key, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(key, "CONSOLE_") {
			t.Setenv(key, value)
		}
	}
	for _, key := range []string{
		"CONSOLE_PBKDF_SALT", "CONSOLE_PBKDF_PASSPHRASE", "CONSOLE_MINIO_SERVER",
		"CONSOLE_ANIMATED_LOGIN", "CONSOLE_MINIO_SITE_NAME", "CONSOLE_MINIO_SITE_REGION",
		"CONSOLE_MINIO_REGION", "CONSOLE_CERT_PASSWD", "CONSOLE_STS_DURATION",
	} {
		t.Setenv(key, "")
	}
	// Populate an OpenID provider through its public configuration representation.
	if err := json.Unmarshal([]byte(`{"ProviderCfgs":{"synthetic":{"URL":"https://idp.example.invalid","ClientID":"synthetic-client","RedirectURI":"https://console.example.invalid/oauth_callback"}}}`), &globalIAMSys.OpenIDConfig); err != nil {
		t.Fatal(err)
	}
}

func TestConsoleSessionSecrets(t *testing.T) {
	issue109Console(t)
	read := func() [3]string {
		t.Helper()
		t.Setenv("CONSOLE_PBKDF_SALT", "")
		t.Setenv("CONSOLE_PBKDF_PASSPHRASE", "")
		minioConfigToConsoleFeatures()
		return [3]string{os.Getenv("CONSOLE_PBKDF_PASSPHRASE"), os.Getenv("CONSOLE_PBKDF_SALT"), buildOpenIDConsoleConfig()["synthetic"].HMACSalt}
	}
	first := read()
	for i, value := range first {
		if value == "" || value == issue109DeploymentID || value == globalActiveCred.SecretKey {
			t.Errorf("secret %d is empty, public, or the untransformed root secret", i)
		}
		for j := 0; j < i; j++ {
			if value == first[j] {
				t.Errorf("secrets %d and %d are not domain separated", i, j)
			}
		}
	}
	legacyKey := pbkdf2.Key([]byte(issue109DeploymentID), []byte(issue109DeploymentID), 4096, 32, sha1.New)
	sessionKey := pbkdf2.Key([]byte(first[0]), []byte(first[1]), 4096, 32, sha1.New)
	if bytes.Equal(sessionKey, legacyKey) {
		t.Error("session key can still be derived from the deployment ID")
	}
	// A different node/deployment must derive the same keys from shared credentials.
	globalLocalNodeName, globalLocalNodeNameHex = "other-node", "other-node-hash"
	id := "other-synthetic-deployment"
	globalDeploymentIDPtr.Store(&id)
	same := read()
	if same != first {
		t.Error("shared root secret did not produce identical keys on another node")
	}
	globalActiveCred.SecretKey = "synthetic-root-secret-two"
	rotated := read()
	for i := range first {
		if rotated[i] == same[i] {
			t.Errorf("secret %d did not change after root secret rotation", i)
		}
	}
}

func TestConsoleSessionSecretOverrides(t *testing.T) {
	for _, keys := range [][]string{{"CONSOLE_PBKDF_SALT"}, {"CONSOLE_PBKDF_PASSPHRASE"}, {"CONSOLE_PBKDF_SALT", "CONSOLE_PBKDF_PASSPHRASE"}} {
		t.Run(strings.Join(keys, "+"), func(t *testing.T) {
			issue109Console(t)
			t.Setenv("CONSOLE_PBKDF_SALT", "")
			t.Setenv("CONSOLE_PBKDF_PASSPHRASE", "")
			for _, key := range keys {
				t.Setenv(key, "synthetic-override-"+key)
			}
			if _, err := initConsoleServer(); err != nil {
				t.Fatal(err)
			}
			for _, key := range keys {
				if os.Getenv(key) != "synthetic-override-"+key {
					t.Errorf("explicit %s was overwritten during console initialization", key)
				}
			}
		})
	}
}

func TestCustomErrorHostID(t *testing.T) {
	issue109Identity(t)
	ctx := logger.SetReqInfo(t.Context(), &logger.ReqInfo{BucketName: "synthetic-bucket", ObjectName: "synthetic-object"})
	u, _ := url.Parse("/synthetic-bucket/synthetic-object")
	for _, custom := range []bool{false, true} {
		w := httptest.NewRecorder()
		h := addCustomHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if custom {
				writeCustomErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), "synthetic custom error", r.URL)
			} else {
				writeErrorResponseJSON(ctx, w, errorCodes.ToAPIErr(ErrInvalidRequest), r.URL)
			}
		}))
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, u.String(), nil))
		var response APIErrorResponse
		if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
			t.Fatal(err)
		}
		issue109CheckHostID(t, w, response.HostID)
		if response.Code != "InvalidRequest" || response.BucketName != "synthetic-bucket" || response.Key != "synthetic-object" {
			t.Error("error metadata changed")
		}
		if custom && response.Message != "synthetic custom error" {
			t.Error("custom message changed")
		}
	}
}

func issue109CheckHostID(t *testing.T, w *httptest.ResponseRecorder, bodyHostID string) {
	t.Helper()
	if strings.Contains(w.Body.String(), issue109DeploymentID) || strings.Contains(w.Header().Get(xhttp.AmzRequestHostID), issue109DeploymentID) {
		t.Error("error response leaks deployment ID")
	}
	if bodyHostID != globalLocalNodeNameHex || bodyHostID != w.Header().Get(xhttp.AmzRequestHostID) {
		t.Error("body HostId does not match the standard S3 host ID header")
	}
}

func TestSelectErrorHostID(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, endpoints: []string{"GetObject"}, objAPITest: testSelectErrorHostID})
}

func testSelectErrorHostID(obj ObjectLayer, instanceType, bucket string, _ http.Handler, _ auth.Credentials, t *testing.T) {
	issue109Identity(t)
	const object = "synthetic.csv"
	data := []byte("alpha,1\nbeta,2\n")
	if _, err := obj.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, bytes.NewReader(data), int64(len(data)), "", ""), ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	policyBytes, err := json.Marshal(getAnonReadOnlyObjectPolicy(bucket, "*"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = globalBucketMetadataSys.Update(t.Context(), bucket, bucketPolicyConfig, policyBytes); err != nil {
		t.Fatal(err)
	}
	// Exercise the production router and middleware, anonymously on a public bucket.
	router := initTestAPIEndPoints(obj, nil)
	valid := `<SelectObjectContentRequest><Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV><FileHeaderInfo>NONE</FileHeaderInfo></CSV></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>`
	for _, tc := range []struct {
		name, query, body string
		headers           http.Header
		success           bool
	}{
		{name: "parse-error", query: "select&select-type=2", body: strings.Replace(valid, "SELECT * FROM S3Object", "SELECT * FROM", 1)},
		{name: "encoded-query", query: "%73elect&select-type=%32", body: strings.Replace(valid, "SELECT * FROM S3Object", "SELECT * FROM", 1)},
		{name: "duplicate-query", query: "select&select=ignored&select-type=2&select-type=3", body: strings.Replace(valid, "SELECT * FROM S3Object", "SELECT * FROM", 1)},
		{name: "mixed-case-multivalue-headers", query: "select&select-type=2", body: strings.Replace(valid, "SELECT * FROM S3Object", "SELECT * FROM", 1), headers: http.Header{"x-AmZ-iD-2": {"attacker-one", "attacker-two"}, "Content-Type": {"application/xml", "text/plain"}}},
		{name: "open-error", query: "select&select-type=2", body: strings.Replace(valid, "<InputSerialization>", "<InputSerialization><CompressionType>GZIP</CompressionType>", 1)},
		{name: "valid-select", query: "select&select-type=2", body: valid, success: true},
	} {
		t.Run(instanceType+"/"+tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, "/"+bucket+"/synthetic%2Ecsv?"+tc.query, strings.NewReader(tc.body))
			if tc.headers != nil {
				r.Header = tc.headers
			}
			w := httptest.NewRecorder()
			router.ServeHTTP(w, r)
			if tc.success {
				if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "alpha,1") {
					t.Errorf("valid anonymous Select failed: status %d", w.Code)
				}
				return
			}
			var response APIErrorResponse
			if err := xml.Unmarshal(w.Body.Bytes(), &response); err != nil {
				t.Fatalf("expected XML Select error: %v (status %d)", err, w.Code)
			}
			if w.Code != http.StatusBadRequest {
				t.Errorf("expected Select parse/open error, got %d (%s)", w.Code, response.Code)
			}
			issue109CheckHostID(t, w, response.HostID)
		})
	}
}

func TestAdminHealErrorHostID(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	issue109Identity(t)
	previous := globalAllHealState
	defer func() { globalAllHealState = previous }()
	// A running heal with no buffered items takes the custom error-body branch.
	globalAllHealState = newHealState(ctx, false)
	globalAllHealState.healSeqMap[pathJoin("", "")] = &healSequence{clientToken: "synthetic-heal-token"}
	r, err := newTestSignedRequestV4(http.MethodPost, "/minio/admin/v3/heal/", 2, strings.NewReader("{}"), globalActiveCred.AccessKey, globalActiveCred.SecretKey, nil)
	if err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	addCustomHeadersMiddleware(bed.router).ServeHTTP(w, r)
	var response APIErrorResponse
	if err := json.Unmarshal(w.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.Code != errorCodes.ToAPIErr(ErrHealAlreadyRunning).Code {
		t.Fatalf("expected running heal error, got %d (%s)", w.Code, response.Code)
	}
	issue109CheckHostID(t, w, response.HostID)
}

// These tests cover inherited environments and use the Console package's actual
// getters so whitespace normalization cannot hide an empty encryption input.
func TestConsoleInheritedLegacyKeys(t *testing.T) {
	for _, value := range []string{issue109DeploymentID, " \t" + issue109DeploymentID + " \r"} {
		for _, keys := range [][]string{{"CONSOLE_PBKDF_SALT"}, {"CONSOLE_PBKDF_PASSPHRASE"}, {"CONSOLE_PBKDF_SALT", "CONSOLE_PBKDF_PASSPHRASE"}} {
			t.Run(strings.Join(keys, "+"), func(t *testing.T) {
				issue109Console(t)
				for _, key := range keys {
					t.Setenv(key, value)
				}
				if _, err := initConsoleServer(); err != nil {
					t.Fatal(err)
				}
				if consoletoken.GetPBKDFSalt() != deriveConsoleKey("pbkdf-salt") {
					t.Error("inherited legacy salt was retained")
				}
				if consoletoken.GetPBKDFPassphrase() != deriveConsoleKey("pbkdf-passphrase") {
					t.Error("inherited legacy passphrase was retained")
				}
			})
		}
	}
}

func TestConsoleWhitespaceOverrides(t *testing.T) {
	for _, value := range []string{" ", "\t\r\n", "\u2003"} {
		t.Run("blank", func(t *testing.T) {
			issue109Console(t)
			t.Setenv("CONSOLE_PBKDF_SALT", value)
			t.Setenv("CONSOLE_PBKDF_PASSPHRASE", value)
			if _, err := initConsoleServer(); err != nil {
				t.Fatal(err)
			}
			if consoletoken.GetPBKDFSalt() != deriveConsoleKey("pbkdf-salt") {
				t.Error("blank override prevented salt derivation")
			}
			if consoletoken.GetPBKDFPassphrase() != deriveConsoleKey("pbkdf-passphrase") {
				t.Error("blank override prevented passphrase derivation")
			}
		})
	}
}

func TestConsoleRootRotationWithoutReset(t *testing.T) {
	issue109Console(t)
	minioConfigToConsoleFeatures()
	firstSalt, firstPassphrase := consoletoken.GetPBKDFSalt(), consoletoken.GetPBKDFPassphrase()
	globalActiveCred.SecretKey = "synthetic-root-secret-two"
	// Leave the internally generated values in the environment, as in a restart.
	if _, err := initConsoleServer(); err != nil {
		t.Fatal(err)
	}
	if consoletoken.GetPBKDFSalt() == firstSalt || consoletoken.GetPBKDFSalt() != deriveConsoleKey("pbkdf-salt") {
		t.Error("salt was not rederived after root rotation")
	}
	if consoletoken.GetPBKDFPassphrase() == firstPassphrase || consoletoken.GetPBKDFPassphrase() != deriveConsoleKey("pbkdf-passphrase") {
		t.Error("passphrase was not rederived after root rotation")
	}
}

func TestConsoleRestartEnvironment(t *testing.T) {
	const stageKey = "GRANARY_TEST_CONSOLE_RESTART_STAGE"
	const modeKey = "GRANARY_TEST_CONSOLE_RESTART_MODE"
	stage := os.Getenv(stageKey)
	mode := os.Getenv(modeKey)
	if stage == "" {
		binary, err := os.Executable()
		if err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"derived", "overrides", "salt-only", "legacy", "blank"} {
			t.Run(mode, func(t *testing.T) {
				child := exec.CommandContext(t.Context(), binary, "-test.run=^TestConsoleRestartEnvironment$", "-test.count=1", "-test.v")
				child.Env = append(os.Environ(), stageKey+"=before", modeKey+"="+mode)
				if output, err := child.CombinedOutput(); err != nil {
					t.Fatalf("restart subprocess failed: %v\n%s", err, output)
				}
			})
		}
		return
	}
	expected := map[string]string{}
	if mode == "overrides" || mode == "salt-only" {
		expected["CONSOLE_PBKDF_SALT"] = "synthetic-user-salt"
	}
	if mode == "overrides" {
		expected["CONSOLE_PBKDF_PASSPHRASE"] = "synthetic-user-passphrase"
	}
	if stage == "after" {
		// Inspect exec's incoming environment before the fixture changes any values.
		for _, key := range []string{"CONSOLE_PBKDF_SALT", "CONSOLE_PBKDF_PASSPHRASE"} {
			value, present := os.LookupEnv(key)
			want, userProvided := expected[key]
			if present != userProvided || value != want {
				t.Errorf("restart did not restore only the original user value for %s", key)
			}
		}
		if _, present := os.LookupEnv("CONSOLE_CERT_PASSWD"); present {
			t.Error("restart inherited an internally copied Console secret")
		}
		if os.Getenv("CONSOLE_SYNTHETIC_ORIGINAL") != "synthetic-original" {
			t.Error("restart lost an original Console environment value")
		}
		if os.Getenv("MINIO_CERT_PASSWD") != "synthetic-certificate-password" {
			t.Error("restart changed the source environment")
		}
		if t.Failed() {
			return
		}
		issue109Console(t)
		for key, value := range expected {
			t.Setenv(key, value)
		}
		globalActiveCred.SecretKey = "synthetic-root-secret-two"
		if _, err := initConsoleServer(); err != nil {
			t.Fatal(err)
		}
		salt, passphrase := expected["CONSOLE_PBKDF_SALT"], expected["CONSOLE_PBKDF_PASSPHRASE"]
		if salt == "" {
			salt = deriveConsoleKey("pbkdf-salt")
		}
		if passphrase == "" {
			passphrase = deriveConsoleKey("pbkdf-passphrase")
		}
		if consoletoken.GetPBKDFSalt() != salt || consoletoken.GetPBKDFPassphrase() != passphrase {
			t.Error("restarted Console did not use the rotated root secret or original override")
		}
		return
	}
	if stage != "before" {
		t.Fatal("unexpected restart stage")
	}
	issue109Console(t)
	for key, value := range expected {
		t.Setenv(key, value)
	}
	if mode == "legacy" || mode == "blank" {
		value := issue109DeploymentID
		if mode == "blank" {
			value = " \t"
		}
		t.Setenv("CONSOLE_PBKDF_SALT", value)
		t.Setenv("CONSOLE_PBKDF_PASSPHRASE", value)
	}
	t.Setenv("CONSOLE_SYNTHETIC_ORIGINAL", "synthetic-original")
	t.Setenv("MINIO_CERT_PASSWD", "synthetic-certificate-password")
	// Model a missing original value rather than an explicitly empty override.
	for _, key := range []string{"CONSOLE_PBKDF_SALT", "CONSOLE_PBKDF_PASSPHRASE", "CONSOLE_CERT_PASSWD"} {
		if os.Getenv(key) == "" {
			if err := os.Unsetenv(key); err != nil {
				t.Fatal(err)
			}
		}
	}
	if _, err := initConsoleServer(); err != nil {
		t.Fatal(err)
	}
	t.Setenv(stageKey, "after")
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	os.Args = []string{binary, "-test.run=^TestConsoleRestartEnvironment$", "-test.count=1", "-test.v"}
	if err := restartProcess(); err != nil {
		t.Fatal(err)
	}
	t.Fatal("restart unexpectedly returned")
}
