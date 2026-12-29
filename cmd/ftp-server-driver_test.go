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
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"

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
			remove := newDirectoryRemover(t, suite, protocol, suite.accessKey, suite.secretKey)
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
}

func newDirectoryRemover(t *testing.T, suite *TestSuiteIAM, protocol, accessKey, secretKey string) func(string) error {
	t.Helper()
	if protocol == "SFTP" {
		driver := &sftpDriver{
			endpoint: suite.endpoint,
			permissions: &ssh.Permissions{CriticalOptions: map[string]string{
				"AccessKey": accessKey,
				"SecretKey": secretKey,
			}},
		}
		return func(path string) error {
			return driver.Filecmd(sftp.NewRequest("Rmdir", path))
		}
	}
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
	send := func(code int, format string, arg string) error {
		if err := control.PrintfLine(format, arg); err != nil {
			return err
		}
		_, _, err := control.ReadResponse(code)
		return err
	}
	if err := send(331, "USER %s", accessKey); err != nil {
		t.Fatal(fmt.Errorf("FTP USER: %w", err))
	}
	if err := send(230, "PASS %s", secretKey); err != nil {
		t.Fatal(fmt.Errorf("FTP PASS: %w", err))
	}
	return func(path string) error { return send(250, "RMD %s", path) }
}
