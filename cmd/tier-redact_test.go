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
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/mux"
	"github.com/relvo-labs/granary/internal/auth"
)

const fakeTierSecretPrefix = "FAKE-TIER-PRIVATE-"

func tierRedactionFixtures() map[string]madmin.TierConfig {
	return map[string]madmin.TierConfig{
		"S3": {Version: madmin.TierConfigVer, Type: madmin.S3, Name: "S3", S3: &madmin.TierS3{
			Endpoint: "https://s3.example.invalid", AccessKey: "s3-access-id", SecretKey: fakeTierSecretPrefix + "S3",
			Bucket: "s3-bucket", Prefix: "s3-prefix", Region: "s3-region", StorageClass: "s3-class",
		}},
		"AZURE-KEY": {Version: madmin.TierConfigVer, Type: madmin.Azure, Name: "AZURE-KEY", Azure: &madmin.TierAzure{
			Endpoint: "https://azure.example.invalid", AccountName: "example", AccountKey: fakeTierSecretPrefix + "AZURE-KEY",
			Bucket: "azure-bucket", Prefix: "azure-prefix", Region: "azure-region", StorageClass: "azure-class",
		}},
		"AZURE-SP": {Version: madmin.TierConfigVer, Type: madmin.Azure, Name: "AZURE-SP", Azure: &madmin.TierAzure{
			Endpoint: "https://azure.example.invalid", AccountName: "example",
			Bucket: "azure-bucket", Prefix: "azure-prefix", Region: "azure-region", StorageClass: "azure-class",
			SPAuth: madmin.ServicePrincipalAuth{
				TenantID: "test-tenant", ClientID: "test-client", ClientSecret: fakeTierSecretPrefix + "AZURE-SP+/&<",
			},
		}},
		"GCS": {Version: madmin.TierConfigVer, Type: madmin.GCS, Name: "GCS", GCS: &madmin.TierGCS{
			Creds: fakeTierSecretPrefix + "GCS", Bucket: "gcs-bucket", Prefix: "gcs-prefix",
			Region: "gcs-region", StorageClass: "gcs-class",
		}},
		"MINIO": {Version: madmin.TierConfigVer, Type: madmin.MinIO, Name: "MINIO", MinIO: &madmin.TierMinIO{
			Endpoint: "https://minio.example.invalid", AccessKey: "minio-access-id", SecretKey: fakeTierSecretPrefix + "MINIO",
			Bucket: "minio-bucket", Prefix: "minio-prefix", Region: "minio-region",
		}},
	}
}

func newTierListTestRouter(t *testing.T, mgr *TierConfigMgr) *mux.Router {
	t.Helper()
	previousMgr, previousNotify := globalTierConfigMgr, globalNotificationSys
	previousCred, previousObj := globalActiveCred, newObjectLayerFn()
	previousRootAccess := globalAPIConfig.permitRootAccess()
	t.Cleanup(func() {
		globalTierConfigMgr, globalNotificationSys = previousMgr, previousNotify
		globalActiveCred = previousCred
		setObjectLayer(previousObj)
		globalAPIConfig.mu.Lock()
		globalAPIConfig.rootAccess = previousRootAccess
		globalAPIConfig.mu.Unlock()
	})

	globalTierConfigMgr, globalNotificationSys = mgr, &NotificationSys{}
	globalActiveCred = auth.Credentials{AccessKey: "fake-tier-admin", SecretKey: "fake-tier-admin-password"}
	setObjectLayer(&tierTestConfigStore{})
	globalAPIConfig.mu.Lock()
	globalAPIConfig.rootAccess = true
	globalAPIConfig.mu.Unlock()

	router := mux.NewRouter()
	registerAdminRouter(router, true)
	return router
}

func TestListTierHandlerRedactsCredentials(t *testing.T) {
	mgr := NewTierConfigMgr()
	mgr.Tiers = tierRedactionFixtures()
	mgr.lastRefreshedAt = time.Unix(1700000000, 0).UTC()
	router := newTierListTestRouter(t, mgr)

	expected := tierRedactionFixtures()
	expected["S3"].S3.SecretKey = "REDACTED"
	expected["AZURE-KEY"].Azure.AccountKey = "REDACTED"
	expected["AZURE-SP"].Azure.SPAuth.ClientSecret = "REDACTED"
	expected["GCS"].GCS.Creds = "REDACTED"
	expected["MINIO"].MinIO.SecretKey = "REDACTED"

	for _, tc := range []struct {
		name  string
		query string
	}{
		{name: "normal"},
		{name: "mixed-case-repeated-encoded-options", query: "?ReDaCt=false&redact=false&redact=true&%72edact=%66alse%2Ctrue"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, err := newTestRequest(http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/tier"+tc.query, 0, nil)
			if err != nil {
				t.Fatal(err)
			}
			if tc.query != "" {
				req.Header.Add("X-Minio-ReDaCt", "false")
				req.Header.Add("x-minio-redact", "false,true")
			}
			if err := signRequestV4(req, globalActiveCred.AccessKey, globalActiveCred.SecretKey); err != nil {
				t.Fatal(err)
			}
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("list tier status = %d, want %d", rec.Code, http.StatusOK)
			}
			if bytes.Contains(rec.Body.Bytes(), []byte(fakeTierSecretPrefix)) {
				t.Error("list tier body exposed a credential")
			}
			for header, values := range rec.Header() {
				for _, value := range values {
					if strings.Contains(value, fakeTierSecretPrefix) {
						t.Errorf("list tier header %s exposed a credential", header)
					}
				}
			}
			if rec.Header().Get(tierCfgRefreshAtHdr) != mgr.lastRefreshedAt.String() {
				t.Error("list tier response dropped the refresh timestamp")
			}
			var tiers []madmin.TierConfig
			if err := json.Unmarshal(rec.Body.Bytes(), &tiers); err != nil {
				t.Fatalf("decode list tier response: %T", err)
			}
			seen := make(map[string]bool)
			for _, tier := range tiers {
				if seen[tier.Name] {
					t.Errorf("list tier response duplicated tier %s", tier.Name)
				}
				seen[tier.Name] = true
				want, ok := expected[tier.Name]
				if !ok {
					t.Error("list tier response returned an unexpected tier")
					continue
				}
				// Compare the active backend and the top-level metadata. Clone
				// populates empty structs for the inactive backends on the wire.
				switch tier.Type {
				case madmin.S3:
					tier.Azure, tier.GCS, tier.MinIO = nil, nil, nil
				case madmin.Azure:
					tier.S3, tier.GCS, tier.MinIO = nil, nil, nil
				case madmin.GCS:
					tier.S3, tier.Azure, tier.MinIO = nil, nil, nil
				case madmin.MinIO:
					tier.S3, tier.Azure, tier.GCS = nil, nil, nil
				}
				if !reflect.DeepEqual(tier, want) {
					t.Errorf("%s tier response differs from the expected redacted configuration", want.Name)
				}
			}
			if len(seen) != len(expected) {
				t.Errorf("list tier response returned %d tiers, want %d", len(seen), len(expected))
			}
		})
	}

	if !reflect.DeepEqual(mgr.Tiers, tierRedactionFixtures()) {
		t.Error("listing tiers modified the stored configuration")
	}
}

func TestListTiersMalformedConfig(t *testing.T) {
	for _, tc := range []struct {
		name     string
		tierType madmin.TierType
	}{
		{name: "missing S3", tierType: madmin.S3},
		{name: "missing Azure", tierType: madmin.Azure},
		{name: "missing GCS", tierType: madmin.GCS},
		{name: "missing MinIO", tierType: madmin.MinIO},
		{name: "unknown type", tierType: madmin.TierType(99)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			want := madmin.TierConfig{Version: madmin.TierConfigVer, Name: "BROKEN", Type: tc.tierType}
			broken := want
			// An inactive backend may still contain credentials.
			if tc.tierType == madmin.Azure {
				broken.S3 = &madmin.TierS3{SecretKey: fakeTierSecretPrefix + "INACTIVE"}
			} else {
				broken.Azure = &madmin.TierAzure{AccountKey: fakeTierSecretPrefix + "INACTIVE"}
			}
			normal := tierRedactionFixtures()["S3"]
			mgr := NewTierConfigMgr()
			mgr.Tiers[broken.Name] = broken
			mgr.Tiers[normal.Name] = normal
			before, err := json.Marshal(mgr.Tiers)
			if err != nil {
				t.Fatal(err)
			}

			t.Run("ListTiers", func(t *testing.T) {
				defer failOnTierListPanic(t)
				listed := mgr.ListTiers()
				if len(listed) != 2 {
					t.Fatalf("listed %d tiers, want 2", len(listed))
				}
				got := make(map[string]madmin.TierConfig, len(listed))
				for _, tier := range listed {
					got[tier.Name] = tier
				}
				if !reflect.DeepEqual(got[broken.Name], want) {
					t.Error("malformed tier did not retain exactly its version, type, and name")
				}
				if tier := got[normal.Name]; tier.Type != normal.Type || tier.S3 == nil || tier.S3.SecretKey != "REDACTED" {
					t.Error("normal tier was missing or its credential was not masked")
				}
			})
			t.Run("Empty", func(t *testing.T) {
				defer failOnTierListPanic(t)
				// Keep only the malformed tier to check it still counts.
				malformedOnly := NewTierConfigMgr()
				malformedOnly.Tiers[broken.Name] = broken
				if malformedOnly.Empty() {
					t.Error("a manager with a malformed tier reported no tiers")
				}
			})
			t.Run("admin", func(t *testing.T) {
				defer failOnTierListPanic(t)
				router := newTierListTestRouter(t, mgr)
				req, err := newTestRequest(http.MethodGet, adminPathPrefix+adminAPIVersionPrefix+"/tier", 0, nil)
				if err != nil {
					t.Fatal(err)
				}
				if err := signRequestV4(req, globalActiveCred.AccessKey, globalActiveCred.SecretKey); err != nil {
					t.Fatal(err)
				}
				rec := httptest.NewRecorder()
				router.ServeHTTP(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("list tier status = %d, want %d", rec.Code, http.StatusOK)
				}
				if bytes.Contains(rec.Body.Bytes(), []byte(fakeTierSecretPrefix)) {
					t.Error("list tier body exposed a credential")
				}
				// Decode the wire shape without madmin's input validation,
				// which rejects a missing backend and unknown types.
				var rows []map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
					t.Fatalf("decode list tier response: %T", err)
				}
				if len(rows) != 2 {
					t.Fatalf("listed %d tiers, want 2", len(rows))
				}
				got := make(map[string]map[string]any, len(rows))
				for _, row := range rows {
					name, ok := row["Name"].(string)
					if !ok {
						t.Fatal("list tier entry is missing a name")
					}
					got[name] = row
				}
				wantRow := map[string]any{"Version": want.Version, "Type": want.Type.String(), "Name": want.Name}
				if !reflect.DeepEqual(got[broken.Name], wantRow) {
					t.Error("malformed tier JSON did not retain exactly its version, type, and name")
				}
				normalRow := got[normal.Name]
				backend, ok := normalRow["S3"].(map[string]any)
				if !ok || normalRow["Type"] != normal.Type.String() || backend["SecretKey"] != "REDACTED" {
					t.Error("normal tier was missing or its credential was not masked in JSON")
				}
			})
			after, err := json.Marshal(mgr.Tiers)
			if err != nil || !bytes.Equal(before, after) {
				t.Error("listing tiers modified the stored configuration")
			}
		})
	}
}

func failOnTierListPanic(t *testing.T) {
	if recover() != nil {
		t.Error("listing a malformed tier panicked")
	}
}

func TestListTiersCredentialFields(t *testing.T) {
	mgr := NewTierConfigMgr()
	redact := map[string]madmin.TierType{
		"S3.SecretKey": madmin.S3, "Azure.AccountKey": madmin.Azure,
		"Azure.SPAuth.ClientSecret": madmin.Azure, "GCS.Creds": madmin.GCS,
		"MinIO.SecretKey": madmin.MinIO,
	}
	// Classify every JSON field, including the known backend containers.
	// Credential-shaped names alone would miss future fields with other names.
	metadata := []string{
		"Version", "Type", "Name", "S3", "Azure", "GCS", "MinIO",
		"S3.Endpoint", "S3.AccessKey", "S3.Bucket", "S3.Prefix", "S3.Region", "S3.StorageClass",
		"S3.AWSRole", "S3.AWSRoleWebIdentityTokenFile", "S3.AWSRoleARN", "S3.AWSRoleSessionName", "S3.AWSRoleDurationSeconds",
		"Azure.Endpoint", "Azure.AccountName", "Azure.Bucket", "Azure.Prefix", "Azure.Region", "Azure.StorageClass",
		"Azure.SPAuth", "Azure.SPAuth.TenantID", "Azure.SPAuth.ClientID",
		"GCS.Endpoint", "GCS.Bucket", "GCS.Prefix", "GCS.Region", "GCS.StorageClass",
		"MinIO.Endpoint", "MinIO.AccessKey", "MinIO.Bucket", "MinIO.Prefix", "MinIO.Region",
	}
	allowed := make(map[string]bool, len(metadata))
	for _, field := range metadata {
		allowed[field] = true
	}

	var checkFields func(reflect.Type, string)
	checkFields = func(typ reflect.Type, prefix string) {
		for i := range typ.NumField() {
			field := typ.Field(i)
			fieldType := field.Type
			if fieldType.Kind() == reflect.Pointer {
				fieldType = fieldType.Elem()
			}
			embeddedStruct := field.Anonymous && fieldType.Kind() == reflect.Struct
			if field.Tag.Get("json") == "-" || (!field.IsExported() && !embeddedStruct) {
				continue
			}
			path := prefix + field.Name
			_, sensitive := redact[path]
			if allowed[path] == sensitive {
				t.Errorf("classify tier JSON field %s (%s) as either sensitive or non-sensitive", path, field.Type)
			}
			switch path {
			case "S3", "Azure", "GCS", "MinIO", "Azure.SPAuth":
				if fieldType.Kind() != reflect.Struct {
					t.Errorf("tier JSON container %s changed type to %s", path, field.Type)
					continue
				}
				checkFields(fieldType, path+".")
			}
		}
	}
	checkFields(reflect.TypeFor[madmin.TierConfig](), "")

	for path, tierType := range redact {
		t.Run(path, func(t *testing.T) {
			for _, value := range []string{"", fakeTierSecretPrefix + "FIELD"} {
				tier := madmin.TierConfig{Type: tierType}
				field := tierStringField(&tier, path)
				field.SetString(value)
				mgr.Tiers["TEST"] = tier

				data, err := json.Marshal(mgr.ListTiers())
				if err != nil {
					t.Fatal(err)
				}
				if bytes.Contains(data, []byte(fakeTierSecretPrefix)) {
					t.Error("list tier JSON exposed a credential")
				}
				var rows []map[string]any
				if err := json.Unmarshal(data, &rows); err != nil {
					t.Fatalf("decode list tier response: %T", err)
				}
				if len(rows) != 1 {
					t.Fatalf("listed %d tiers, want 1", len(rows))
				}
				parent := rows[0]
				parts := strings.Split(path, ".")
				for _, part := range parts[:len(parts)-1] {
					child, ok := parent[part].(map[string]any)
					if !ok {
						t.Fatalf("list tier JSON omitted the %s container", part)
					}
					parent = child
				}
				got, present := parent[parts[len(parts)-1]]
				if value == "" && present || value != "" && got != "REDACTED" {
					t.Errorf("%s had unexpected JSON redaction for empty=%t", path, value == "")
				}
				if field.String() != value {
					t.Errorf("listing modified %s in the source configuration", path)
				}
			}
		})
	}
}

func tierStringField(tier *madmin.TierConfig, path string) reflect.Value {
	value := reflect.ValueOf(tier).Elem()
	for _, name := range strings.Split(path, ".") {
		value = value.FieldByName(name)
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				value.Set(reflect.New(value.Type().Elem()))
			}
			value = value.Elem()
		}
	}
	return value
}

func TestTierEditSaveReloadAfterList(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Supply the Azure Blob responses used by the warm backend's credential
	// probe on loopback. No test credential is sent to a cloud provider.
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPut:
			w.WriteHeader(http.StatusCreated)
		case http.MethodGet:
			_, _ = io.WriteString(w, "MinIO")
		case http.MethodDelete:
			w.WriteHeader(http.StatusAccepted)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer server.Close()

	mgr := NewTierConfigMgr()
	mgr.Tiers = tierRedactionFixtures()
	mgr.Tiers["AZURE-KEY"].Azure.Endpoint = server.URL
	prevMgr, prevKMS := globalTierConfigMgr, GlobalKMS
	t.Cleanup(func() {
		globalTierConfigMgr, GlobalKMS = prevMgr, prevKMS
	})
	globalTierConfigMgr, GlobalKMS = mgr, nil

	mgr.ListTiers()
	updatedKey := base64.StdEncoding.EncodeToString([]byte(fakeTierSecretPrefix + "UPDATED"))
	if err := mgr.Edit(ctx, "AZURE-KEY", madmin.TierCreds{SecretKey: updatedKey}); err != nil {
		t.Fatalf("edit Azure account key: %v", err)
	}
	store := &tierTestConfigStore{}
	if err := mgr.Save(ctx, store); err != nil {
		t.Fatalf("save tier configuration: %v", err)
	}
	reloaded := NewTierConfigMgr()
	if err := reloaded.Reload(ctx, store); err != nil {
		t.Fatalf("reload tier configuration: %v", err)
	}

	want := tierRedactionFixtures()
	want["AZURE-KEY"].Azure.Endpoint = server.URL
	want["AZURE-KEY"].Azure.AccountKey = updatedKey
	if !reflect.DeepEqual(reloaded.Tiers, want) {
		t.Error("reloaded tiers differ from the expected configuration after editing the account key")
	}
}

type tierTestConfigStore struct {
	ObjectLayer
	data []byte
}

func (s *tierTestConfigStore) PutObject(_ context.Context, bucket, object string, reader *PutObjReader, _ ObjectOptions) (ObjectInfo, error) {
	if bucket != minioMetaBucket || object != tierConfigPath {
		return ObjectInfo{}, ObjectNotFound{Bucket: bucket, Object: object}
	}
	data, err := io.ReadAll(reader)
	s.data = data
	return ObjectInfo{}, err
}

func (s *tierTestConfigStore) GetObjectNInfo(_ context.Context, bucket, object string, _ *HTTPRangeSpec, _ http.Header, opts ObjectOptions) (*GetObjectReader, error) {
	if bucket != minioMetaBucket || object != tierConfigPath || s.data == nil {
		return nil, ObjectNotFound{Bucket: bucket, Object: object}
	}
	return NewGetObjectReaderFromReader(bytes.NewReader(s.data), ObjectInfo{}, opts)
}
