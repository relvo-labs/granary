// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"encoding/gob"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7/pkg/signer"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
)

func TestSiteReplicationPerf(t *testing.T) {
	ctx := context.Background()
	bed, err := prepareAdminErasureTestBed(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer bed.TearDown()
	oldState, oldEnabled := globalSiteReplicationSys.state, globalSiteReplicationSys.enabled
	globalSiteReplicationSys.state = srState{}
	globalSiteReplicationSys.enabled = false
	defer func() { globalSiteReplicationSys.state, globalSiteReplicationSys.enabled = oldState, oldEnabled }()

	newUser := func() auth.Credentials {
		t.Helper()
		ak, sk, err := auth.GenerateCredentials()
		if err != nil {
			t.Fatal(err)
		}
		if _, err = globalIAMSys.CreateUser(ctx, ak, madmin.AddOrUpdateUserReq{SecretKey: sk, Status: madmin.AccountEnabled}); err != nil {
			t.Fatal(err)
		}
		return auth.Credentials{AccessKey: ak, SecretKey: sk}
	}
	denied := newUser()
	allowed := newUser()
	// Site replication may be configured by a non-root administrator whose
	// policy explicitly denies diagnostics. Only the registered replicator,
	// not its parent or sibling service accounts, may bypass that policy.
	parentPolicy, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:*"],"Resource":["*"]},{"Effect":"Allow","Action":["s3:*"],"Resource":["*"]},{"Effect":"Deny","Action":["admin:OBDInfo"],"Resource":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.SetPolicy(ctx, "site-perf-parent", *parentPolicy); err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.PolicyDBSet(ctx, denied.AccessKey, "site-perf-parent", regUser, false); err != nil {
		t.Fatal(err)
	}
	otherSvc, _, err := globalIAMSys.NewServiceAccount(ctx, denied.AccessKey, nil, newServiceAccountOpts{})
	if err != nil {
		t.Fatal(err)
	}
	_, peerSecret, err := auth.GenerateCredentials()
	if err != nil {
		t.Fatal(err)
	}
	peerCred, _, err := globalIAMSys.NewServiceAccount(ctx, denied.AccessKey, nil, newServiceAccountOpts{
		accessKey: siteReplicatorSvcAcc, secretKey: peerSecret, allowSiteReplicatorAccount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	globalSiteReplicationSys.state.ServiceAccountAccessKey = peerCred.AccessKey
	globalSiteReplicatorCred.RLock()
	oldSecret := globalSiteReplicatorCred.secretKey
	globalSiteReplicatorCred.RUnlock()
	defer globalSiteReplicatorCred.Set(oldSecret)
	p, err := policy.ParseConfig(strings.NewReader(`{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["admin:OBDInfo"],"Resource":["*"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.SetPolicy(ctx, "site-perf-diagnostics", *p); err != nil {
		t.Fatal(err)
	}
	if _, err = globalIAMSys.PolicyDBSet(ctx, allowed.AccessKey, "site-perf-diagnostics", regUser, false); err != nil {
		t.Fatal(err)
	}

	// Do not let the vulnerable base run a long measurement. With no configured
	// sites its unguarded netperf panics; record that as a missing rejection.
	serve := func(t *testing.T, req *http.Request) (rec *httptest.ResponseRecorder) {
		t.Helper()
		rec = httptest.NewRecorder()
		defer func() {
			if v := recover(); v != nil {
				t.Errorf("request performed work before rejection: %v", v)
			}
		}()
		if err := req.ParseForm(); err != nil {
			t.Fatal(err)
		}
		bed.router.ServeHTTP(rec, req)
		return rec
	}
	request := func(path, query string, cred auth.Credentials) *http.Request {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, adminPathPrefix+adminAPIVersionPrefix+path+query, strings.NewReader("synthetic measurement payload"))
		if cred.AccessKey != "" {
			req.Header.Set("X-Amz-Content-Sha256", unsignedPayload)
			req = signer.SignV4(*req, cred.AccessKey, cred.SecretKey, "", "")
		}
		return req
	}
	for _, path := range []string{adminAPISiteReplicationDevNull, adminAPISiteReplicationNetPerf} {
		t.Run(path, func(t *testing.T) {
			cases := []struct {
				name, query string
				cred        auth.Credentials
				mutate      func(*http.Request)
			}{
				{name: "anonymous"},
				{name: "signed-no-permission", cred: denied},
				{name: "other-service-account-same-parent", cred: otherSvc},
				{name: "forged-lowercase-scheme", mutate: func(r *http.Request) { r.Header.Set("Authorization", "aws4-hmac-sha256 bogus") }},
				{name: "duplicate-header", mutate: func(r *http.Request) {
					r.Header.Add("Authorization", "AWS4-HMAC-SHA256 bogus")
					r.Header.Add("Authorization", "AWS4-HMAC-SHA256 bogus")
				}},
				{name: "duplicate-query", query: "?X-Amz-Credential=bogus&X-Amz-Credential=other&duration=10s&duration=24h"},
				{name: "encoded-query", query: "?X%2dAmz%2dCredential=bogus&duration=%32%34h"},
				{name: "tampered-signature", cred: allowed, mutate: func(r *http.Request) { r.Header.Set("Authorization", r.Header.Get("Authorization")+"0") }},
			}
			for _, tc := range cases {
				t.Run(tc.name, func(t *testing.T) {
					req := request(path, tc.query, tc.cred)
					if tc.mutate != nil {
						tc.mutate(req)
					}
					before := atomic.LoadUint64(&globalSiteNetPerfRX.RX)
					rec := serve(t, req)
					if rec.Code != http.StatusForbidden {
						t.Errorf("status = %d, want 403", rec.Code)
					}
					if got := atomic.LoadUint64(&globalSiteNetPerfRX.RX); got != before {
						t.Errorf("unauthorized body consumed: RX %d -> %d", before, got)
					}
				})
			}
		})
	}
	t.Run("authorized-disabled", func(t *testing.T) {
		for _, path := range []string{adminAPISiteReplicationDevNull, adminAPISiteReplicationNetPerf} {
			rec := serve(t, request(path, "", allowed))
			if rec.Code != http.StatusNotImplemented {
				t.Errorf("%s status = %d, want 501", path, rec.Code)
			}
		}
	})
	globalSiteReplicationSys.enabled = true
	t.Run("duration-limit", func(t *testing.T) {
		for _, query := range []string{"?duration=61s", "?duration=%36%31s", "?duration=61s&duration=10s", "?duration=10s&duration=61s"} {
			rec := serve(t, request(adminAPISiteReplicationNetPerf, query, allowed))
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%s status = %d, want 400", query, rec.Code)
			}
		}
		if _, err := globalSiteReplicationSys.Netperf(ctx, 61*time.Second); err == nil {
			t.Error("initiator accepted duration above one minute")
		}
	})
	t.Run("authorized-devnull", func(t *testing.T) {
		req := request(adminAPISiteReplicationDevNull, "", allowed)
		// HTTP field names are case insensitive, including over the peer transport.
		value := req.Header.Get("Authorization")
		req.Header.Del("Authorization")
		req.Header.Set("authorization", value)
		if rec := serve(t, req); rec.Code != http.StatusNoContent {
			t.Errorf("status = %d, want 204", rec.Code)
		}
	})
	t.Run("authorized-netperf", func(t *testing.T) {
		globalSiteReplicationSys.state.Peers = map[string]madmin.PeerInfo{"self": {DeploymentID: globalDeploymentID()}}
		rec := serve(t, request(adminAPISiteReplicationNetPerf, "?duration=1s", allowed))
		var result madmin.SiteNetPerfNodeResult
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if err := gob.NewDecoder(rec.Body).Decode(&result); err != nil {
			t.Fatal(err)
		}
		if result.TXTotalDuration != 10*time.Second {
			t.Errorf("duration = %v, want existing 10s minimum", result.TXTotalDuration)
		}
	})
	t.Run("nonroot-replication-service-account", func(t *testing.T) {
		globalSiteReplicationSys.state.Peers = map[string]madmin.PeerInfo{"self": {DeploymentID: globalDeploymentID()}}
		for _, path := range []string{adminAPISiteReplicationDevNull, adminAPISiteReplicationNetPerf} {
			t.Run(path, func(t *testing.T) {
				req := request(path, "?duration=1s", peerCred)
				if _, code := checkAdminRequestAuth(req.Context(), req, policy.HealthInfoAdminAction, ""); code != ErrAccessDenied {
					t.Fatalf("fixture must deny diagnostics to the replication service account, got %v", code)
				}
				rec := serve(t, req)
				if path == adminAPISiteReplicationDevNull {
					if rec.Code != http.StatusNoContent {
						t.Errorf("registered replication service account status = %d, want 204", rec.Code)
					}
					return
				}
				if rec.Code != http.StatusOK {
					t.Fatalf("registered replication service account status = %d, want 200", rec.Code)
				}
				var result madmin.SiteNetPerfNodeResult
				if err := gob.NewDecoder(rec.Body).Decode(&result); err != nil {
					t.Fatal(err)
				}
				if result.TXTotalDuration != 10*time.Second {
					t.Errorf("duration = %v, want existing 10s minimum", result.TXTotalDuration)
				}
			})
		}
	})
	t.Run("replicator-identity-cannot-be-forged", func(t *testing.T) {
		for _, path := range []string{adminAPISiteReplicationDevNull, adminAPISiteReplicationNetPerf} {
			req := request(path, "", peerCred)
			req.Header.Set("Authorization", req.Header.Get("Authorization")+"0")
			if rec := serve(t, req); rec.Code != http.StatusForbidden {
				t.Errorf("%s forged peer status = %d, want 403", path, rec.Code)
			}
		}
	})
	t.Run("unregistered-replicator", func(t *testing.T) {
		globalSiteReplicationSys.state.ServiceAccountAccessKey = otherSvc.AccessKey
		defer func() { globalSiteReplicationSys.state.ServiceAccountAccessKey = peerCred.AccessKey }()
		for _, path := range []string{adminAPISiteReplicationDevNull, adminAPISiteReplicationNetPerf} {
			if rec := serve(t, request(path, "", peerCred)); rec.Code != http.StatusForbidden {
				t.Errorf("%s unregistered replicator status = %d, want 403", path, rec.Code)
			}
			// A sibling account cannot become the reserved replicator merely
			// by matching the configured service-account access key.
			if rec := serve(t, request(path, "", otherSvc)); rec.Code != http.StatusForbidden {
				t.Errorf("%s non-replicator status = %d, want 403", path, rec.Code)
			}
		}
	})
	t.Run("signed-peer-requests", func(t *testing.T) {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				t.Error(err)
				w.WriteHeader(400)
				return
			}
			cred, _, code := validateAdminSignature(r.Context(), r, "")
			if code != ErrNone || cred.AccessKey != peerCred.AccessKey {
				t.Error("peer request did not authenticate as replication service account")
				w.WriteHeader(403)
				return
			}
			switch r.URL.Path {
			case adminPathPrefix + adminAPIVersionPrefix + adminAPISiteReplicationDevNull:
				adminAPIHandlers{}.SiteReplicationDevNull(w, r)
			case adminPathPrefix + adminAPIVersionPrefix + adminAPISiteReplicationNetPerf:
				if got := r.Form.Get(peerRESTDuration); got != "15s" {
					t.Errorf("peer duration = %q, want 15s", got)
				}
				if err := gob.NewEncoder(w).Encode(madmin.SiteNetPerfNodeResult{TX: 123}); err != nil {
					t.Error(err)
				}
			default:
				t.Error("unexpected peer path")
				w.WriteHeader(404)
			}
		}))
		defer server.Close()
		globalSiteReplicationSys.state.Peers = map[string]madmin.PeerInfo{"peer": {DeploymentID: "peer", Endpoint: server.URL}}
		result := perfNetRequest(ctx, "peer", adminPathPrefix+adminAPIVersionPrefix+adminAPISiteReplicationDevNull, io.LimitReader(strings.NewReader("peer payload"), 12))
		if result.Error != "" {
			t.Errorf("devnull peer failed: %s", result.Error)
		}
		results, err := globalSiteReplicationSys.Netperf(ctx, 15*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if len(results.NodeResults) != 1 || results.NodeResults[0].TX != 123 || results.NodeResults[0].Error != "" {
			t.Errorf("netperf peer result = %+v", results)
		}
	})
	t.Run("devnull-peer-errors", func(t *testing.T) {
		for _, status := range []int{http.StatusForbidden, http.StatusNotImplemented} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path != adminPathPrefix+adminAPIVersionPrefix+adminAPISiteReplicationDevNull {
						t.Error("unexpected peer path")
					}
					if err := r.ParseForm(); err != nil {
						t.Error(err)
					}
					cred, _, code := validateAdminSignature(r.Context(), r, "")
					if code != ErrNone || cred.AccessKey != peerCred.AccessKey {
						t.Error("rejected devnull request was not signed by the replicator")
					}
					w.WriteHeader(status)
					_, _ = io.WriteString(w, "response body must not appear in results")
				}))
				defer server.Close()
				globalSiteReplicationSys.state.Peers = map[string]madmin.PeerInfo{"peer": {DeploymentID: "peer", Endpoint: server.URL}}
				result := siteNetperf(ctx, time.Millisecond)
				want := server.URL + ": site netperf request failed: "
				if !strings.Contains(result.Error, want) || !strings.Contains(result.Error, http.StatusText(status)) {
					t.Errorf("peer rejection not reported: %q", result.Error)
				}
				if strings.Count(result.Error, want) != 1 {
					t.Errorf("expected one error per peer, got %q", result.Error)
				}
				for _, secret := range []string{peerCred.SecretKey, peerCred.SessionToken, "Authorization", "response body must not appear in results"} {
					if secret != "" && strings.Contains(result.Error, secret) {
						t.Error("peer error exposed credentials or response body")
					}
				}
			})
		}
	})

}
