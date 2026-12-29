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

func TestListTierHandlerRedactsCredentials(t *testing.T) {
	mgr := NewTierConfigMgr()
	mgr.Tiers = tierRedactionFixtures()
	mgr.lastRefreshedAt = time.Unix(1700000000, 0).UTC()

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

func TestListTiersCredentialFields(t *testing.T) {
	mgr := NewTierConfigMgr()
	redact := map[string]madmin.TierType{
		"S3.SecretKey": madmin.S3, "Azure.AccountKey": madmin.Azure,
		"Azure.SPAuth.ClientSecret": madmin.Azure, "GCS.Creds": madmin.GCS,
		"MinIO.SecretKey": madmin.MinIO,
	}
	// Require classification of every new string, even if its name does not
	// include "secret", "password", "key", or "credential".
	metadata := []string{
		"Version", "Name",
		"S3.Endpoint", "S3.AccessKey", "S3.Bucket", "S3.Prefix", "S3.Region", "S3.StorageClass",
		"S3.AWSRoleWebIdentityTokenFile", "S3.AWSRoleARN", "S3.AWSRoleSessionName",
		"Azure.Endpoint", "Azure.AccountName", "Azure.Bucket", "Azure.Prefix", "Azure.Region", "Azure.StorageClass",
		"Azure.SPAuth.TenantID", "Azure.SPAuth.ClientID",
		"GCS.Endpoint", "GCS.Bucket", "GCS.Prefix", "GCS.Region", "GCS.StorageClass",
		"MinIO.Endpoint", "MinIO.AccessKey", "MinIO.Bucket", "MinIO.Prefix", "MinIO.Region",
	}
	allowed := make(map[string]bool, len(metadata))
	for _, field := range metadata {
		allowed[field] = true
	}

	var cfg madmin.TierConfig
	walkTierStrings(reflect.ValueOf(&cfg), "", func(path string) {
		tierType, sensitive := redact[path]
		if !sensitive {
			if !allowed[path] {
				t.Errorf("classify new tier string field %s and test its redaction if sensitive", path)
			}
			return
		}
		t.Run(path, func(t *testing.T) {
			for _, value := range []string{"", fakeTierSecretPrefix + "FIELD"} {
				tier := madmin.TierConfig{Type: tierType}
				field := tierStringField(&tier, path)
				field.SetString(value)
				mgr.Tiers["TEST"] = tier

				listed := mgr.ListTiers()
				if len(listed) != 1 {
					t.Fatalf("listed %d tiers, want 1", len(listed))
				}
				want := ""
				if value != "" {
					want = "REDACTED"
				}
				if tierStringField(&listed[0], path).String() != want {
					t.Errorf("%s did not have the expected redaction for empty=%t", path, value == "")
				}
				if field.String() != value {
					t.Errorf("listing modified %s in the source configuration", path)
				}
			}
		})
	})
}

func walkTierStrings(value reflect.Value, prefix string, visit func(string)) {
	if value.Kind() == reflect.Pointer {
		value = reflect.New(value.Type().Elem()).Elem()
	}
	switch value.Kind() {
	case reflect.Struct:
		for i := range value.NumField() {
			field := value.Type().Field(i)
			if field.IsExported() {
				walkTierStrings(value.Field(i), prefix+field.Name+".", visit)
			}
		}
	case reflect.String:
		visit(strings.TrimSuffix(prefix, "."))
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
