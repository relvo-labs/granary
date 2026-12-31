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
	"context"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/pkg/sftp"
	ftp "goftp.io/server/v2"
	"golang.org/x/crypto/ssh"
)

func TestFTPAndSFTPDirectoryRemoval(t *testing.T) {
	c := &check{t, "ErasureSD"}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })

	for _, protocol := range []string{"FTP", "SFTP"} {
		t.Run(protocol, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
			defer cancel()
			bucket := getRandomBucketName()
			if err := suite.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
				t.Fatal(err)
			}
			remove, _ := newDirectoryDriver(t, suite, protocol, suite.accessKey, suite.secretKey)
			put := func(key string) {
				t.Helper()
				if _, err := suite.client.PutObject(ctx, bucket, key, strings.NewReader(""), 0, minio.PutObjectOptions{}); err != nil {
					t.Fatalf("put object %q: %v", key, err)
				}
			}
			inside := []string{"dir/", "dir/child", "dir/nested/child"}
			siblings := []string{"dir-other/child", "dir.txt", "Dir/child", "dir%2Fchild"}
			for _, key := range append(inside, siblings...) {
				put(key)
			}
			if err := remove("/"); err == nil {
				t.Error("root removal succeeded")
			}
			if err := remove("/" + bucket); err == nil {
				t.Error("nonempty bucket removal succeeded")
			}
			if err := remove("/" + bucket + "/dir"); err != nil {
				t.Fatalf("remove populated directory: %v", err)
			}
			for _, key := range inside {
				if _, err := suite.client.StatObject(ctx, bucket, key, minio.StatObjectOptions{}); minio.ToErrorResponse(err).Code != "NoSuchKey" {
					t.Errorf("object %q should be gone, got %v", key, err)
				}
			}
			for _, key := range siblings {
				if _, err := suite.client.StatObject(ctx, bucket, key, minio.StatObjectOptions{}); err != nil {
					t.Errorf("sibling %q should remain: %v", key, err)
				}
			}
			put("empty/")
			if err := remove("/" + bucket + "/empty/"); err != nil {
				t.Fatalf("remove empty directory: %v", err)
			}
			if _, err := suite.client.StatObject(ctx, bucket, "empty/", minio.StatObjectOptions{}); minio.ToErrorResponse(err).Code != "NoSuchKey" {
				t.Errorf("empty directory marker should be gone, got %v", err)
			}
			for _, key := range siblings {
				if err := suite.client.RemoveObject(ctx, bucket, key, minio.RemoveObjectOptions{}); err != nil {
					t.Fatal(err)
				}
			}
			if err := remove("/" + bucket); err != nil {
				t.Fatalf("remove empty bucket: %v", err)
			}
			if ok, err := suite.client.BucketExists(ctx, bucket); ok || err != nil {
				t.Errorf("bucket should be gone, exists = %v, error = %v", ok, err)
			}
		})
	}
	ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
	defer cancel()
	bucket := getRandomBucketName()
	if err := suite.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	const object = "dir/child"
	if _, err := suite.client.PutObject(ctx, bucket, object, strings.NewReader(""), 0, minio.PutObjectOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, action, resource string
	}{
		{"list-denied", "s3:ListBucket", bucket},
		{"delete-denied", "s3:DeleteObject", bucket + "/*"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := &check{t, "ErasureSD"}
			accessKey, secretKey := mustGenerateCredentials(c)
			if err := suite.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled); err != nil {
				t.Fatal(err)
			}
			policy := fmt.Sprintf(`{"Version":"2012-10-17","Statement":[
				{"Effect":"Deny","Action":["%s"],"Resource":["arn:aws:s3:::%s"]},
				{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:ListBucket"],"Resource":["arn:aws:s3:::%s"]},
				{"Effect":"Allow","Action":["s3:DeleteObject"],"Resource":["arn:aws:s3:::%s/*"]}
			]}`, tc.action, tc.resource, bucket, bucket)
			if err := suite.adm.AddCannedPolicy(ctx, tc.name, []byte(policy)); err != nil {
				t.Fatal(err)
			}
			if _, err := suite.adm.AttachPolicy(ctx, madmin.PolicyAssociationReq{
				Policies: []string{tc.name}, User: accessKey,
			}); err != nil {
				t.Fatal(err)
			}
			for _, protocol := range []string{"FTP", "SFTP"} {
				t.Run(protocol, func(t *testing.T) {
					remove, _ := newDirectoryDriver(t, suite, protocol, accessKey, secretKey)
					if err := remove("/" + bucket + "/dir"); err == nil {
						t.Error("directory removal succeeded despite denied permissions")
					}
					if _, err := suite.client.StatObject(ctx, bucket, object, minio.StatObjectOptions{}); err != nil {
						t.Errorf("object should remain: %v", err)
					}
				})
			}
		})
	}
}

// newDirectoryDriver returns functions to remove and create directories over the
// given protocol.
func newDirectoryDriver(t *testing.T, suite *TestSuiteIAM, protocol, accessKey, secretKey string) (remove, create func(string) error) {
	t.Helper()
	if protocol == "SFTP" {
		driver := &sftpDriver{
			endpoint: suite.endpoint,
			permissions: &ssh.Permissions{CriticalOptions: map[string]string{
				"AccessKey": accessKey,
				"SecretKey": secretKey,
			}},
		}
		filecmd := func(method string) func(string) error {
			return func(path string) error { return driver.Filecmd(sftp.NewRequest(method, path)) }
		}
		return filecmd("Rmdir"), filecmd("Mkdir")
	}
	send := ftpTestSession(t, suite, accessKey, secretKey)
	command := func(code int, name string) func(string) error {
		return func(path string) error {
			_, err := send(code, name+" "+path)
			return err
		}
	}
	return command(250, "RMD"), command(257, "MKD")
}

// ftpTestSession logs in to an FTP server. The returned function sends a command
// and expects the given code.
func ftpTestSession(t *testing.T, suite *TestSuiteIAM, accessKey, secretKey string) func(code int, command string) (string, error) {
	t.Helper()
	driver := &ftpDriver{endpoint: suite.endpoint}
	server, err := ftp.NewServer(&ftp.Options{
		Driver: driver, Auth: driver, Perm: ftp.NewSimplePerm("nobody", "nobody"), Logger: &ftp.DiscardLogger{},
	})
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	t.Cleanup(func() {
		listener.Close()
		<-done
	})
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	if err = conn.SetDeadline(time.Now().Add(testDefaultTimeout)); err != nil {
		t.Fatal(err)
	}
	control := textproto.NewConn(conn)
	if _, _, err := control.ReadResponse(220); err != nil {
		t.Fatal(err)
	}
	send := func(code int, command string) (string, error) {
		if err := control.PrintfLine("%s", command); err != nil {
			return "", err
		}
		_, message, err := control.ReadResponse(code)
		return message, err
	}
	if _, err := send(331, "USER "+accessKey); err != nil {
		t.Fatalf("FTP USER: %v", err)
	}
	if _, err := send(230, "PASS "+secretKey); err != nil {
		t.Fatalf("FTP PASS: %v", err)
	}
	return send
}

// ftpTestUpload stores content as path.
func ftpTestUpload(t *testing.T, suite *TestSuiteIAM, path, content string) {
	t.Helper()
	send := ftpTestSession(t, suite, suite.accessKey, suite.secretKey)
	message, err := send(229, "EPSV")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Split(message, "|") // ... (|||port|)
	if len(fields) != 5 {
		t.Fatalf("unexpected response %q", message)
	}
	data, err := net.DialTimeout("tcp4", net.JoinHostPort("127.0.0.1", fields[3]), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer data.Close()
	if _, err := send(150, "STOR "+path); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(data, content); err != nil {
		t.Fatal(err)
	}
	data.Close()
	if _, err := send(226, "NOOP"); err != nil { // the response to STOR comes first
		t.Fatal(err)
	}
}

// Creating a directory again succeeds, but leaves its marker as it is while
// that is protected (#177).
func TestFTPAndSFTPDirectoryCreationLocked(t *testing.T) {
	c := &check{t, "ErasureSD"}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: "ErasureSD", signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })
	ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
	defer cancel()
	bucket := getRandomBucketName()
	if err := suite.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{ObjectLocking: true}); err != nil {
		t.Fatal(err)
	}
	for _, protocol := range []string{"FTP", "SFTP"} {
		_, create := newDirectoryDriver(t, suite, protocol, suite.accessKey, suite.secretKey)
		for lockName, lock := range folderMarkerLocks() {
			t.Run(protocol+"/"+lockName, func(t *testing.T) {
				object := protocol + "-" + lockName + "/"
				folderMarkerPut(t, newObjectLayerFn(), bucket, object, "", lock)
				before := folderMarkerGet(t, newObjectLayerFn(), bucket, object)
				if err := create("/" + bucket + "/" + object); err != nil {
					t.Errorf("create the directory again: %v", err)
				}
				folderMarkerUnchanged(t, newObjectLayerFn(), bucket, object, before)
			})
		}
		t.Run(protocol+"/unprotected", func(t *testing.T) {
			object := protocol + "/"
			for i := range 2 {
				if err := create("/" + bucket + "/" + object); err != nil {
					t.Fatalf("create the directory (%d): %v", i, err)
				}
			}
			if after := folderMarkerGet(t, newObjectLayerFn(), bucket, object); after.Versions != 1 {
				t.Errorf("%d versions, want 1", after.Versions)
			}
		})
	}
}
