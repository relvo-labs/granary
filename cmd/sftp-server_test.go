// Copyright (c) 2015-2024 MinIO, Inc.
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
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/auth"
	"golang.org/x/crypto/ssh"
)

type MockConnMeta struct {
	username string
}

func (m *MockConnMeta) User() string {
	return m.username
}

func (m *MockConnMeta) SessionID() []byte {
	return []byte{}
}

func (m *MockConnMeta) ClientVersion() []byte {
	return []byte{}
}

func (m *MockConnMeta) ServerVersion() []byte {
	return []byte{}
}

func (m *MockConnMeta) RemoteAddr() net.Addr {
	return nil
}

func (m *MockConnMeta) LocalAddr() net.Addr {
	return nil
}

func newSSHConnMock(username string) ssh.ConnMetadata {
	return &MockConnMeta{username: username}
}

func TestSFTPAuthentication(t *testing.T) {
	for i, testCase := range iamTestSuites {
		t.Run(
			fmt.Sprintf("Test: %d, ServerType: %s", i+1, testCase.ServerTypeDescription),
			func(t *testing.T) {
				c := &check{t, testCase.serverType}
				suite := testCase

				suite.SetUpSuite(c)

				suite.SFTPServiceAccountLogin(c)
				suite.SFTPInvalidServiceAccountPassword(c)

				// LDAP tests
				ldapServer := os.Getenv(EnvTestLDAPServer)
				if ldapServer == "" {
					c.Skipf("Skipping LDAP test as no LDAP server is provided via %s", EnvTestLDAPServer)
				}

				suite.SetUpLDAP(c, ldapServer)

				suite.SFTPFailedAuthDueToMissingPolicy(c)
				suite.SFTPFailedAuthDueToInvalidUser(c)
				suite.SFTPFailedForcedServiceAccountAuthOnLDAPUser(c)
				suite.SFTPFailedAuthDueToInvalidPassword(c)

				suite.SFTPValidLDAPLoginWithPassword(c)

				suite.SFTPPublicKeyAuthentication(c)
				suite.SFTPFailedPublicKeyAuthenticationInvalidKey(c)
				suite.SFTPPublicKeyAuthNoPubKey(c)

				suite.TearDownSuite(c)
			},
		)
	}
}

func (s *TestSuiteIAM) SFTPFailedPublicKeyAuthenticationInvalidKey(c *check) {
	keyBytes, err := os.ReadFile("./testdata/invalid_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	newSSHCon := newSSHConnMock("dillon=ldap")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}

	newSSHCon = newSSHConnMock("dillon")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPPublicKeyAuthentication(c *check) {
	keyBytes, err := os.ReadFile("./testdata/dillon_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	newSSHCon := newSSHConnMock("dillon=ldap")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err != nil {
		c.Fatalf("expected no error but got(%s)", err)
	}

	newSSHCon = newSSHConnMock("dillon")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err != nil {
		c.Fatalf("expected no error but got(%s)", err)
	}
}

// A user without an sshpubkey attribute in LDAP (here: fahim) should not be
// able to authenticate.
func (s *TestSuiteIAM) SFTPPublicKeyAuthNoPubKey(c *check) {
	keyBytes, err := os.ReadFile("./testdata/dillon_test_key.pub")
	if err != nil {
		c.Fatalf("could not read test key file: %s", err)
	}

	testKey, _, _, _, err := ssh.ParseAuthorizedKey(keyBytes)
	if err != nil {
		c.Fatalf("could not parse test key file: %s", err)
	}

	newSSHCon := newSSHConnMock("fahim=ldap")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil {
		c.Fatalf("expected error but got none")
	}

	newSSHCon = newSSHConnMock("fahim")
	_, err = sshPubKeyAuth(newSSHCon, testKey)
	if err == nil {
		c.Fatalf("expected error but got none")
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToMissingPolicy(c *check) {
	newSSHCon := newSSHConnMock("dillon=ldap")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errSFTPUserHasNoPolicies) {
		c.Fatalf("expected err(%s) but got (%s)", errSFTPUserHasNoPolicies, err)
	}

	newSSHCon = newSSHConnMock("dillon")
	_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToInvalidUser(c *check) {
	newSSHCon := newSSHConnMock("dillon_error")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon_error"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedForcedServiceAccountAuthOnLDAPUser(c *check) {
	newSSHCon := newSSHConnMock("dillon=svc")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPFailedAuthDueToInvalidPassword(c *check) {
	newSSHCon := newSSHConnMock("dillon")
	_, err := sshPasswordAuth(newSSHCon, []byte("dillon_error"))
	if err == nil || !errors.Is(err, errNoSuchUser) {
		c.Fatalf("expected err(%s) but got (%s)", errNoSuchUser, err)
	}
}

func (s *TestSuiteIAM) SFTPInvalidServiceAccountPassword(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	accessKey, secretKey := mustGenerateCredentials(c)
	err := s.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled)
	if err != nil {
		c.Fatalf("Unable to set user: %v", err)
	}

	userReq := madmin.PolicyAssociationReq{
		Policies: []string{"readwrite"},
		User:     accessKey,
	}
	if _, err := s.adm.AttachPolicy(ctx, userReq); err != nil {
		c.Fatalf("Unable to attach policy: %v", err)
	}

	newSSHCon := newSSHConnMock(accessKey + "=svc")
	_, err = sshPasswordAuth(newSSHCon, []byte("invalid"))
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}

	newSSHCon = newSSHConnMock(accessKey)
	_, err = sshPasswordAuth(newSSHCon, []byte("invalid"))
	if err == nil || !errors.Is(err, errAuthentication) {
		c.Fatalf("expected err(%s) but got (%s)", errAuthentication, err)
	}
}

func (s *TestSuiteIAM) SFTPServiceAccountLogin(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	accessKey, secretKey := mustGenerateCredentials(c)
	err := s.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled)
	if err != nil {
		c.Fatalf("Unable to set user: %v", err)
	}

	userReq := madmin.PolicyAssociationReq{
		Policies: []string{"readwrite"},
		User:     accessKey,
	}
	if _, err := s.adm.AttachPolicy(ctx, userReq); err != nil {
		c.Fatalf("Unable to attach policy: %v", err)
	}

	newSSHCon := newSSHConnMock(accessKey + "=svc")
	_, err = sshPasswordAuth(newSSHCon, []byte(secretKey))
	if err != nil {
		c.Fatalf("expected no error but got (%s)", err)
	}

	newSSHCon = newSSHConnMock(accessKey)
	_, err = sshPasswordAuth(newSSHCon, []byte(secretKey))
	if err != nil {
		c.Fatalf("expected no error but got (%s)", err)
	}
}

func (s *TestSuiteIAM) SFTPValidLDAPLoginWithPassword(c *check) {
	ctx, cancel := context.WithTimeout(context.Background(), testDefaultTimeout)
	defer cancel()

	// we need to do this so that the user has a policy before authentication.
	// ldap user accounts without policies are denied access in sftp.
	policy := "mypolicy"
	policyBytes := []byte(`{
 "Version": "2012-10-17",
 "Statement": [
  {
   "Effect": "Allow",
   "Action": [
    "s3:PutObject",
    "s3:GetObject",
    "s3:ListBucket"
   ],
   "Resource": [
    "arn:aws:s3:::BUCKET/*"
   ]
  }
 ]
}`)

	err := s.adm.AddCannedPolicy(ctx, policy, policyBytes)
	if err != nil {
		c.Fatalf("policy add error: %v", err)
	}

	{
		userDN := "uid=dillon,ou=people,ou=swengg,dc=min,dc=io"
		userReq := madmin.PolicyAssociationReq{
			Policies: []string{policy},
			User:     userDN,
		}
		if _, err := s.adm.AttachPolicyLDAP(ctx, userReq); err != nil {
			c.Fatalf("Unable to attach policy: %v", err)
		}

		newSSHCon := newSSHConnMock("dillon=ldap")
		_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
		if err != nil {
			c.Fatal("Password authentication failed for user (dillon):", err)
		}

		newSSHCon = newSSHConnMock("dillon")
		_, err = sshPasswordAuth(newSSHCon, []byte("dillon"))
		if err != nil {
			c.Fatal("Password authentication failed for user (dillon):", err)
		}
	}
	{
		userDN := "uid=fahim,ou=people,ou=swengg,dc=min,dc=io"
		userReq := madmin.PolicyAssociationReq{
			Policies: []string{policy},
			User:     userDN,
		}
		if _, err := s.adm.AttachPolicyLDAP(ctx, userReq); err != nil {
			c.Fatalf("Unable to attach policy: %v", err)
		}

		newSSHCon := newSSHConnMock("fahim=ldap")
		_, err = sshPasswordAuth(newSSHCon, []byte("fahim"))
		if err != nil {
			c.Fatal("Password authentication failed for user (fahim):", err)
		}

		newSSHCon = newSSHConnMock("fahim")
		_, err = sshPasswordAuth(newSSHCon, []byte("fahim"))
		if err != nil {
			c.Fatal("Password authentication failed for user (fahim):", err)
		}
	}
}

func newSFTPTestSigner(t *testing.T) ssh.Signer {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestSFTPCertificateSourceAddress(t *testing.T) {
	c := &check{t, "ErasureSD"}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })
	ca, key, host := newSFTPTestSigner(t), newSFTPTestSigner(t), newSFTPTestSigner(t)
	previousCA := globalSFTPTrustedCAPubkey
	globalSFTPTrustedCAPubkey = ca.PublicKey()
	t.Cleanup(func() { globalSFTPTrustedCAPubkey = previousCA })

	for _, tc := range []struct {
		name    string
		options map[string]string
		allowed bool
	}{
		{name: "outside", options: map[string]string{"source-address": "192.0.2.10/32"}},
		{name: "inside", options: map[string]string{"source-address": "127.0.0.1/32"}, allowed: true},
		{name: "multiple ranges", options: map[string]string{"source-address": "192.0.2.10/32,127.0.0.1/32"}, allowed: true},
		{name: "outside all ranges", options: map[string]string{"source-address": "192.0.2.10/32,198.51.100.10/32"}},
		{name: "empty restriction", options: map[string]string{"source-address": ""}},
		{name: "unrestricted", allowed: true},
		{name: "reserved critical option", options: map[string]string{"SessionToken": "certificate-field"}},
		{name: "case variant", options: map[string]string{"Source-Address": "127.0.0.1/32"}},
		{name: "encoded address", options: map[string]string{"source-address": "127%2E0%2E0%2E1/32"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert := &ssh.Certificate{
				Key:             key.PublicKey(),
				CertType:        ssh.UserCert,
				ValidPrincipals: []string{suite.accessKey},
				ValidBefore:     ssh.CertTimeInfinity,
				Permissions: ssh.Permissions{
					CriticalOptions: tc.options,
					Extensions: map[string]string{
						"AccessKey":    "certificate-field",
						"SecretKey":    "certificate-field",
						"SessionToken": "certificate-field",
					},
				},
			}
			if err := cert.SignCert(rand.Reader, ca); err != nil {
				t.Fatal(err)
			}
			certSigner, err := ssh.NewCertSigner(cert, key)
			if err != nil {
				t.Fatal(err)
			}
			perms, serverErr, clientErr := sftpTestSSHLogin(t, host, suite.accessKey, ssh.PublicKeys(certSigner))
			if !tc.allowed {
				var authErr *ssh.ServerAuthError
				if !errors.As(serverErr, &authErr) || clientErr == nil {
					t.Fatalf("wanted authentication rejection, client error = %v, server error = %v", clientErr, serverErr)
				}
				return
			}
			if clientErr != nil || serverErr != nil {
				t.Fatalf("wanted successful login, client error = %v, server error = %v", clientErr, serverErr)
			}
			opts := perms.CriticalOptions
			if opts["AccessKey"] != suite.accessKey || opts["SecretKey"] != suite.secretKey || opts["SessionToken"] != "" {
				t.Fatal("login did not use the account's credentials")
			}
		})
	}

	t.Run("password and service account", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
		defer cancel()
		serviceAccount, err := suite.adm.AddServiceAccount(ctx, madmin.AddServiceAccountReq{TargetUser: suite.accessKey})
		if err != nil {
			t.Fatal(err)
		}
		for _, account := range []struct {
			user, accessKey, secretKey string
		}{
			{suite.accessKey, suite.accessKey, suite.secretKey},
			{serviceAccount.AccessKey + "=svc", serviceAccount.AccessKey, serviceAccount.SecretKey},
		} {
			perms, serverErr, clientErr := sftpTestSSHLogin(t, host, account.user, ssh.Password(account.secretKey))
			if serverErr != nil || clientErr != nil {
				t.Fatalf("password login failed, client error = %v, server error = %v", clientErr, serverErr)
			}
			if perms.CriticalOptions["AccessKey"] != account.accessKey || perms.CriticalOptions["SecretKey"] != account.secretKey {
				t.Fatal("password login did not use the account's credentials")
			}
		}

		cert := &ssh.Certificate{
			Key:             key.PublicKey(),
			CertType:        ssh.UserCert,
			ValidPrincipals: []string{serviceAccount.AccessKey + "=svc"},
			ValidBefore:     ssh.CertTimeInfinity,
			Permissions:     ssh.Permissions{CriticalOptions: map[string]string{"source-address": "127.0.0.1/32"}},
		}
		if err := cert.SignCert(rand.Reader, ca); err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewCertSigner(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		perms, serverErr, clientErr := sftpTestSSHLogin(t, host, cert.ValidPrincipals[0], ssh.PublicKeys(signer))
		if serverErr != nil || clientErr != nil {
			t.Fatalf("service account certificate login failed, client error = %v, server error = %v", clientErr, serverErr)
		}
		opts := perms.CriticalOptions
		if opts["AccessKey"] != serviceAccount.AccessKey || opts["SecretKey"] != serviceAccount.SecretKey ||
			opts["source-address"] != cert.CriticalOptions["source-address"] {
			t.Fatal("service account login lost its credentials or source restriction")
		}
	})
}

func sftpTestSSHLogin(t *testing.T, host ssh.Signer, username string, method ssh.AuthMethod) (*ssh.Permissions, error, error) {
	t.Helper()
	return sftpTestSSHLoginWithCallback(t, host, username, method, sshPubKeyAuth)
}

func sftpTestSSHLoginWithCallback(t *testing.T, host ssh.Signer, username string, method ssh.AuthMethod, callback func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error)) (*ssh.Permissions, error, error) {
	t.Helper()
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(5 * time.Second)
	if err = listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	type result struct {
		perms *ssh.Permissions
		err   error
	}
	serverResult := make(chan result, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			serverResult <- result{err: err}
			return
		}
		defer conn.Close()
		if err = conn.SetDeadline(deadline); err != nil {
			serverResult <- result{err: err}
			return
		}
		config := &ssh.ServerConfig{PublicKeyCallback: callback, PasswordCallback: sshPasswordAuth}
		config.AddHostKey(host)
		server, _, _, err := ssh.NewServerConn(conn, config)
		if err != nil {
			serverResult <- result{err: err}
			return
		}
		serverResult <- result{perms: server.Permissions}
	}()
	address := listener.Addr().String()
	conn, err := net.DialTimeout("tcp4", address, time.Until(deadline))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client, _, _, clientErr := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User:            username,
		Auth:            []ssh.AuthMethod{method},
		HostKeyCallback: ssh.FixedHostKey(host.PublicKey()),
	})
	if client != nil {
		defer client.Close()
	}

	got := <-serverResult
	return got.perms, got.err, clientErr
}

func TestSFTPLDAPPinnedKeyPermissions(t *testing.T) {
	ca, key, host := newSFTPTestSigner(t), newSFTPTestSigner(t), newSFTPTestSigner(t)
	cred, err := auth.GetNewCredentials()
	if err != nil {
		t.Fatal(err)
	}
	cred.SessionToken = "test-session"

	for _, tc := range []struct {
		name    string
		options map[string]string
		plain   bool
		allowed bool
	}{
		{name: "raw key", plain: true, allowed: true},
		{name: "unrestricted certificate", allowed: true},
		{name: "matching range", options: map[string]string{"source-address": "192.0.2.10/32,127.0.0.1/32"}, allowed: true},
		{name: "outside ranges", options: map[string]string{"source-address": "192.0.2.10/32,198.51.100.10/32"}},
		{name: "empty source restriction", options: map[string]string{"source-address": ""}},
		{name: "unknown critical option", options: map[string]string{"force-command": "unused"}},
		{name: "reserved critical option", options: map[string]string{"SessionToken": "certificate-field"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer := key
			if !tc.plain {
				cert := &ssh.Certificate{
					Key:             key.PublicKey(),
					CertType:        ssh.UserCert,
					ValidPrincipals: []string{"ldap-user"},
					ValidBefore:     ssh.CertTimeInfinity,
					Permissions: ssh.Permissions{
						CriticalOptions: tc.options,
						Extensions: map[string]string{
							"AccessKey": "certificate-field", "SecretKey": "certificate-field", "SessionToken": "certificate-field",
						},
					},
				}
				if err := cert.SignCert(rand.Reader, ca); err != nil {
					t.Fatal(err)
				}
				var err error
				signer, err = ssh.NewCertSigner(cert, key)
				if err != nil {
					t.Fatal(err)
				}
			}
			pinned := string(ssh.MarshalAuthorizedKey(signer.PublicKey()))
			perms, serverErr, clientErr := sftpTestSSHLoginWithCallback(t, host, "ldap-user", ssh.PublicKeys(signer),
				func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					opts, err := matchSFTPLDAPKey(key, pinned)
					if err != nil {
						return nil, err
					}
					return sftpLDAPPermissions(cred, opts), nil
				})
			if !tc.allowed {
				var authErr *ssh.ServerAuthError
				if !errors.As(serverErr, &authErr) || clientErr == nil {
					t.Fatalf("expected authentication rejection, client error = %v, server error = %v", clientErr, serverErr)
				}
				return
			}
			if serverErr != nil || clientErr != nil {
				t.Fatalf("expected successful authentication, client error = %v, server error = %v", clientErr, serverErr)
			}
			opts := perms.CriticalOptions
			if opts["AccessKey"] != cred.AccessKey || opts["SecretKey"] != cred.SecretKey || opts["SessionToken"] != cred.SessionToken {
				t.Fatal("login did not use IAM identity fields")
			}
			if opts["source-address"] != tc.options["source-address"] {
				t.Error("login did not preserve the matched certificate restriction")
			}
		})
	}
}
