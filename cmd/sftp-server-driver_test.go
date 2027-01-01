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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/pkg/sftp"
	"github.com/relvo-labs/granary/internal/config/dns"
	"golang.org/x/crypto/ssh"
)

func newSFTPTestUpload(ctx context.Context, t *testing.T, budget *sftpWriteBudget, limit int) (*writerAt, *bytes.Buffer) {
	t.Helper()
	var output bytes.Buffer
	w := startSFTPWrite(ctx, budget, limit, func(r io.Reader) error {
		_, err := io.Copy(&output, r)
		return err
	})
	t.Cleanup(func() {
		w.TransferError(context.Canceled)
		_ = w.Close()
	})
	return w, &output
}

func assertSFTPWrite(t *testing.T, w *writerAt, data []byte, offset int64) {
	t.Helper()
	n, err := w.WriteAt(data, offset)
	if n != len(data) || err != nil {
		t.Fatalf("write at %d: wrote %d of %d bytes, error %v", offset, n, len(data), err)
	}
}

func assertSFTPBudgetUsed(t *testing.T, budget *sftpWriteBudget, want int) {
	t.Helper()
	budget.mu.Lock()
	defer budget.mu.Unlock()
	if budget.used != want {
		t.Errorf("budget used = %d, want %d", budget.used, want)
	}
}

func TestSFTPWriteBufferRejectsOverlap(t *testing.T) {
	for _, tc := range []struct {
		name   string
		offset int64
	}{
		{"inside queued segment", 5},
		{"sequential write crosses queued segment", 2},
		{"duplicate offset", 4},
		{"behind streamed offset", 1},
		{"past lookahead", ftpMaxWriteOffset + 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			budget := &sftpWriteBudget{limit: sftpMinBufferCharge}
			w, _ := newSFTPTestUpload(t.Context(), t, budget, sftpMinBufferCharge)
			assertSFTPWrite(t, w, []byte("ab"), 0)
			assertSFTPWrite(t, w, []byte("ef"), 4)
			if _, err := w.WriteAt([]byte("cde"), tc.offset); err == nil {
				t.Fatal("invalid segment was accepted")
			}
			assertSFTPBudgetUsed(t, budget, 0)
			if _, err := w.WriteAt([]byte("cd"), 2); err == nil {
				t.Error("write succeeded after upload failure")
			}
			if err := w.Close(); err == nil {
				t.Error("close succeeded after upload failure")
			}
		})
	}
}

func TestSFTPWriteBufferLimits(t *testing.T) {
	ctx := t.Context()
	block := bytes.Repeat([]byte("x"), sftpMinBufferCharge)
	budget := &sftpWriteBudget{limit: 2 * len(block)}
	first, _ := newSFTPTestUpload(ctx, t, budget, len(block))
	assertSFTPWrite(t, first, block, int64(len(block)))
	assertSFTPBudgetUsed(t, budget, len(block))
	if _, err := first.WriteAt(block, 2*int64(len(block))); !errors.Is(err, errSFTPWriteBufferFull) {
		t.Fatalf("file limit: got %v", err)
	}
	assertSFTPBudgetUsed(t, budget, 0)

	a, aOut := newSFTPTestUpload(ctx, t, budget, 2*len(block))
	b, _ := newSFTPTestUpload(ctx, t, budget, 2*len(block))
	c, _ := newSFTPTestUpload(ctx, t, budget, 2*len(block))
	assertSFTPWrite(t, a, block, int64(len(block)))
	assertSFTPWrite(t, b, block, int64(len(block)))
	assertSFTPBudgetUsed(t, budget, 2*len(block))
	if _, err := c.WriteAt(block, int64(len(block))); !errors.Is(err, errSFTPWriteBufferFull) {
		t.Fatalf("connection limit: got %v", err)
	}
	assertSFTPBudgetUsed(t, budget, 2*len(block))
	assertSFTPWrite(t, a, block, 0)
	assertSFTPBudgetUsed(t, budget, len(block))
	if err := a.Close(); err != nil || aOut.String() != strings.Repeat("x", 2*len(block)) {
		t.Fatalf("draining complete upload failed: %v", err)
	}
	// An interrupted handle releases only its own quota.
	b.TransferError(io.ErrUnexpectedEOF)
	if err := b.Close(); !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("interrupted close: got %v", err)
	}
	assertSFTPBudgetUsed(t, budget, 0)
}

func TestSFTPWriteBufferStreamsUpload(t *testing.T) {
	const window = 64
	budget := &sftpWriteBudget{limit: sftpConnectionBufferLimit}
	for _, tc := range []struct {
		name   string
		blocks int
		first  int
	}{
		{"empty", 0, 0},
		{"sequential", 3, 0},
		{"pipelined out of order", window, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w, output := newSFTPTestUpload(t.Context(), t, budget, ftpMaxWriteOffset)
			want := make([]byte, tc.blocks*sftpMinBufferCharge)
			for i := range tc.blocks {
				copy(want[i*sftpMinBufferCharge:], bytes.Repeat([]byte{byte(i)}, sftpMinBufferCharge))
			}
			for i := range tc.blocks {
				offset := ((tc.first + i) % tc.blocks) * sftpMinBufferCharge
				data := bytes.Clone(want[offset : offset+sftpMinBufferCharge])
				assertSFTPWrite(t, w, data, int64(offset))
				// The request packet can be reused immediately after WriteAt.
				clear(data)
			}
			if err := w.Close(); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(want, output.Bytes()) {
				t.Fatalf("uploaded bytes differ, got %d bytes, want %d", output.Len(), len(want))
			}
			assertSFTPBudgetUsed(t, budget, 0)
			if _, err := w.WriteAt([]byte("x"), int64(len(want))); !errors.Is(err, os.ErrClosed) {
				t.Fatalf("write after close: got %v", err)
			}
		})
	}
}

func TestSFTPWriteBufferReleasesOnFailure(t *testing.T) {
	t.Run("missing segment on close", func(t *testing.T) {
		budget := &sftpWriteBudget{limit: sftpMinBufferCharge}
		w, output := newSFTPTestUpload(t.Context(), t, budget, sftpMinBufferCharge)
		assertSFTPWrite(t, w, []byte("tail"), 4)
		if err := w.Close(); err == nil {
			t.Fatal("incomplete upload closed successfully")
		}
		assertSFTPBudgetUsed(t, budget, 0)
		if output.Len() != 0 {
			t.Fatal("incomplete upload read the queued bytes")
		}
	})

	t.Run("backend fails before close", func(t *testing.T) {
		budget := &sftpWriteBudget{limit: sftpMinBufferCharge}
		backendErr := errors.New("backend failed")
		fail := make(chan struct{})
		w := startSFTPWrite(t.Context(), budget, sftpMinBufferCharge, func(io.Reader) error {
			<-fail
			return backendErr
		})
		n, err := w.WriteAt([]byte("tail"), 4)
		close(fail)
		if n != 4 || err != nil {
			t.Fatalf("could not queue first segment: %v", err)
		}
		<-w.done
		assertSFTPBudgetUsed(t, budget, 0)
		if _, err := w.WriteAt([]byte("x"), 0); !errors.Is(err, backendErr) {
			t.Fatalf("write after backend failure: got %v", err)
		}
		if err := w.Close(); !errors.Is(err, backendErr) {
			t.Fatalf("close after backend failure: got %v", err)
		}
	})

	t.Run("connection closes during streaming", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		budget := &sftpWriteBudget{limit: sftpMinBufferCharge}
		readFirst := make(chan struct{})
		waitForCancel := make(chan struct{})
		w := startSFTPWrite(ctx, budget, sftpMinBufferCharge, func(r io.Reader) error {
			if _, err := io.ReadFull(r, make([]byte, 1)); err != nil {
				return err
			}
			close(readFirst)
			<-waitForCancel
			_, err := io.Copy(io.Discard, r)
			return err
		})
		assertSFTPWrite(t, w, []byte("tail"), 4)
		result := make(chan error, 1)
		go func() {
			_, err := w.WriteAt([]byte("head"), 0)
			result <- err
		}()
		<-readFirst
		cancel()
		released := false
		defer func() {
			if !released {
				close(waitForCancel)
			}
		}()
		select {
		case err := <-result:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("outstanding write returned %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("connection cancellation did not unblock WriteAt")
		}
		assertSFTPBudgetUsed(t, budget, 0)
		close(waitForCancel)
		released = true
		if err := w.Close(); !errors.Is(err, context.Canceled) {
			t.Fatalf("close after cancellation returned %v", err)
		}
	})
}

type sftpTestFileWriter func(*sftp.Request) (io.WriterAt, error)

func (f sftpTestFileWriter) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	return f(r)
}

func TestSFTPWriteBufferClient(t *testing.T) {
	const window = 64
	type uploadResult struct {
		path string
		data []byte
		err  error
	}
	budget := &sftpWriteBudget{limit: 2 * window * sftpMinBufferCharge}
	uploads := make(chan uploadResult, 3)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	deadline := time.Now().Add(testDefaultTimeout)
	if err = listener.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		conn, err := listener.AcceptTCP()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		if err = conn.SetDeadline(deadline); err != nil {
			done <- err
			return
		}
		server := sftp.NewRequestServer(conn, sftp.Handlers{
			FilePut: sftpTestFileWriter(func(r *sftp.Request) (io.WriterAt, error) {
				return startSFTPWrite(t.Context(), budget, window*sftpMinBufferCharge, func(reader io.Reader) error {
					data, err := io.ReadAll(reader)
					uploads <- uploadResult{path: r.Filepath, data: data, err: err}
					return err
				}), nil
			}),
		}, sftp.WithRSAllocator())
		done <- server.Serve()
	}()
	conn, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Until(deadline))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err = conn.SetDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	client, err := sftp.NewClientPipe(conn, conn, sftp.UseConcurrentWrites(true))
	if err != nil {
		t.Fatal(err)
	}
	const firstPath, secondPath, interruptedPath = "/first", "/second", "/interrupted"
	contents := map[string][]byte{
		firstPath:  bytes.Repeat([]byte("example-data"), (window*sftpMinBufferCharge)/12),
		secondPath: bytes.Repeat([]byte("next"), sftpMinBufferCharge),
	}
	writeResults := make(chan error, len(contents))
	for path, content := range contents {
		go func() {
			file, err := client.Create(path)
			if err != nil {
				writeResults <- err
				return
			}
			n, err := file.ReadFromWithConcurrency(bytes.NewReader(content), 0)
			closeErr := file.Close()
			if err != nil || n != int64(len(content)) {
				writeResults <- fmt.Errorf("client wrote %d of %d bytes: %v", n, len(content), err)
				return
			}
			writeResults <- closeErr
		}()
	}
	for range contents {
		if err := <-writeResults; err != nil {
			t.Fatal(err)
		}
		got := <-uploads
		want, ok := contents[got.path]
		if !ok || got.err != nil || !bytes.Equal(got.data, want) {
			t.Fatalf("upload %q got %d bytes, want %d, error %v", got.path, len(got.data), len(want), got.err)
		}
	}
	assertSFTPBudgetUsed(t, budget, 0)

	interrupted, err := client.Create(interruptedPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := interrupted.WriteAt([]byte("tail"), 4); err != nil {
		t.Fatal(err)
	}
	assertSFTPBudgetUsed(t, budget, sftpMinBufferCharge)
	if err := client.Close(); err != nil {
		t.Fatal(err)
	}
	if err := <-done; !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("request server stopped with %v", err)
	}
	got := <-uploads
	if got.path != interruptedPath || got.err == io.ErrUnexpectedEOF || !errors.Is(got.err, io.ErrUnexpectedEOF) {
		t.Fatalf("upload sink got %q, %v, want a wrapped interruption", got.path, got.err)
	}
	assertSFTPBudgetUsed(t, budget, 0)
}

func TestSFTPMultipartAbortOnDisconnect(t *testing.T) {
	t.Run("after initiation", func(t *testing.T) { testSFTPMultipartAbortOnDisconnect(t, false) })
	t.Run("during initiation", func(t *testing.T) { testSFTPMultipartAbortOnDisconnect(t, true) })
}

func testSFTPMultipartAbortOnDisconnect(t *testing.T, duringInitiation bool) {
	t.Helper()
	const uploadID = "active-upload"
	started := make(chan struct{})
	sendUploadID := make(chan struct{})
	var pending, completed atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query := r.URL.Query()
		switch {
		case r.Method == http.MethodGet && query.Has("location"):
			_, _ = io.WriteString(w, "<LocationConstraint>us-east-1</LocationConstraint>")
		case r.Method == http.MethodHead && r.URL.Path == "/test-bucket/":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/test-bucket/object" && query.Has("uploads"):
			pending.Store(true)
			if duringInitiation {
				close(started)
				select {
				case <-sendUploadID:
				case <-r.Context().Done():
					return
				}
			}
			_, _ = io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>"+uploadID+"</UploadId></InitiateMultipartUploadResult>")
		case r.Method == http.MethodDelete && r.URL.Path == "/test-bucket/object" && query.Get("uploadId") == uploadID:
			pending.Store(false)
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && query.Has("uploadId"):
			completed.Store(true)
			fallthrough
		default:
			t.Errorf("unexpected S3 request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(server.Close)

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	driver := &sftpDriver{
		endpoint:    server.Listener.Addr().String(),
		uploadCtx:   ctx,
		writeBudget: &sftpWriteBudget{limit: sftpConnectionBufferLimit},
		permissions: &ssh.Permissions{},
	}
	req := sftp.NewRequest("Put", "/test-bucket/object")
	req.Flags = 2 // SSH_FXF_WRITE
	w, err := driver.Filewrite(req)
	if err != nil {
		t.Fatal(err)
	}
	writer := w.(*writerAt)
	defer func() {
		cancel()
		_ = writer.Close()
	}()
	if duringInitiation {
		select {
		case <-started:
			cancel()
			close(sendUploadID)
		case <-ctx.Done():
			t.Fatal("S3 initiation did not start")
		}
	} else {
		if _, err := writer.WriteAt([]byte("partial"), 0); err != nil {
			t.Fatal(err)
		}
		cancel()
	}
	if err := writer.Close(); !errors.Is(err, context.Canceled) {
		t.Fatalf("interrupted close returned %v, want context cancellation", err)
	}
	if completed.Load() {
		t.Error("interrupted upload completed")
	}
	if pending.Load() {
		t.Error("interrupted upload was left pending")
	}
}

// newSFTPTestBackend starts a server with a bucket and returns the settings to
// upload to it over SFTP and an S3 client to inspect the result.
func newSFTPTestBackend(t *testing.T) (*sftpDriver, *minio.Core, string) {
	t.Helper()
	ts := StartTestServer(t, ErasureSDStr)
	t.Cleanup(ts.Stop)
	endpoint := ts.Server.Listener.Addr().String()
	client, err := minio.NewCore(endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(ts.AccessKey, ts.SecretKey, ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket := getRandomBucketName()
	if err := client.MakeBucket(t.Context(), bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	return &sftpDriver{
		endpoint:    endpoint,
		uploadCtx:   t.Context(),
		writeBudget: &sftpWriteBudget{limit: sftpConnectionBufferLimit},
		permissions: &ssh.Permissions{CriticalOptions: map[string]string{
			"AccessKey": ts.AccessKey,
			"SecretKey": ts.SecretKey,
		}},
	}, client, bucket
}

func TestSFTPUploadPartSize(t *testing.T) {
	const wantPartSize = 64 << 20
	driver, client, bucket := newSFTPTestBackend(t)
	req := sftp.NewRequest("Put", "/"+bucket+"/object")
	req.Flags = 2 // SSH_FXF_WRITE
	w, err := driver.Filewrite(req)
	if err != nil {
		t.Fatal(err)
	}
	writer := w.(*writerAt)
	data := make([]byte, 1<<20)
	for offset := int64(0); offset < wantPartSize; offset += int64(len(data)) {
		assertSFTPWrite(t, writer, data, offset)
	}
	assertSFTPWrite(t, writer, []byte("x"), wantPartSize)
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	// The part size is also the size of the buffer allocated for each upload.
	for i, want := range []int64{wantPartSize, 1} {
		info, err := client.StatObject(t.Context(), bucket, "object", minio.StatObjectOptions{PartNumber: i + 1})
		if err != nil {
			t.Fatalf("part %d: %v", i+1, err)
		}
		if info.Size != want {
			t.Errorf("part %d has %d bytes, want %d", i+1, info.Size, want)
		}
	}
	if err := client.RemoveObject(t.Context(), bucket, "object", minio.RemoveObjectOptions{}); err != nil {
		t.Fatal(err)
	}

	// The limit must match what the SDK can upload, or it would stop early.
	parts, partSize, _, err := minio.OptimalPartInfo(-1, sftpUploadPartSize)
	if err != nil {
		t.Fatal(err)
	}
	if partSize != wantPartSize || int64(parts)*partSize != sftpMaxUploadSize || sftpMaxUploadSize != 625<<30 {
		t.Errorf("SDK uploads %d parts of %d bytes, limit is %d bytes", parts, partSize, int64(sftpMaxUploadSize))
	}
}

// TestSFTPUploadLimitReader uploads in the same way as the SDK, which stops
// reading and completes the object after its maximum number of parts.
func TestSFTPUploadLimitReader(t *testing.T) {
	const partSize, maxParts, limit = 4, 3, 12
	backendErr := errors.New("source failed")
	upload := func(r io.Reader) (string, error) {
		var object []byte
		for range maxParts {
			part := make([]byte, partSize)
			n, err := io.ReadFull(r, part)
			if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
				return "", err
			}
			object = append(object, part[:n]...)
			if err == io.EOF {
				break
			}
		}
		return string(object), nil
	}
	const data = "0123456789abcdef"
	for _, tc := range []struct {
		name   string
		source io.Reader
		want   string
		err    error
	}{
		{"empty", strings.NewReader(""), "", nil},
		{"below limit", strings.NewReader(data[:limit-1]), data[:limit-1], nil},
		{"at limit", strings.NewReader(data[:limit]), data[:limit], nil},
		{"at limit with EOF", iotest.DataErrReader(strings.NewReader(data[:limit])), data[:limit], nil},
		{"above limit", strings.NewReader(data[:limit+1]), "", errSFTPUploadTooLarge},
		{"far above limit", strings.NewReader(data), "", errSFTPUploadTooLarge},
		{"error at limit", io.MultiReader(strings.NewReader(data[:limit]), iotest.ErrReader(backendErr)), "", backendErr},
		{"unexpected EOF after a part", io.MultiReader(strings.NewReader(data[:partSize]), iotest.ErrReader(io.ErrUnexpectedEOF)), "", io.ErrUnexpectedEOF},
		{"unexpected EOF with a part", iotest.DataErrReader(io.MultiReader(strings.NewReader(data[:partSize]), iotest.ErrReader(io.ErrUnexpectedEOF))), "", io.ErrUnexpectedEOF},
		{"unexpected EOF within a part", iotest.DataErrReader(io.MultiReader(strings.NewReader(data[:partSize+1]), iotest.ErrReader(io.ErrUnexpectedEOF))), "", io.ErrUnexpectedEOF},
		{"unexpected EOF at limit", io.MultiReader(strings.NewReader(data[:limit]), iotest.ErrReader(io.ErrUnexpectedEOF)), "", io.ErrUnexpectedEOF},
		{"unexpected EOF with last bytes", iotest.DataErrReader(io.MultiReader(strings.NewReader(data[:limit]), iotest.ErrReader(io.ErrUnexpectedEOF))), "", io.ErrUnexpectedEOF},
		{"error with last bytes", iotest.DataErrReader(io.MultiReader(strings.NewReader(data[:limit]), iotest.ErrReader(backendErr))), "", backendErr},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &sftpUploadLimitReader{r: tc.source, remaining: limit}
			got, err := upload(r)
			if got != tc.want || !errors.Is(err, tc.err) {
				t.Fatalf("uploaded %q, %v, want %q, %v", got, err, tc.want, tc.err)
			}
			if tc.err != nil {
				for _, size := range []int{0, 1} {
					if n, err := r.Read(make([]byte, size)); n != 0 || !errors.Is(err, tc.err) {
						t.Fatalf("read of %d bytes after failure returned %d, %v", size, n, err)
					}
				}
			}
		})
	}

	// An empty read must not wait for the source.
	r := &sftpUploadLimitReader{r: iotest.ErrReader(errors.New("source was read")), remaining: limit}
	if n, err := r.Read(nil); n != 0 || err != nil {
		t.Fatalf("empty read returned %d, %v", n, err)
	}
}

// newSFTPTestClient connects an SFTP client to the upload handler.
func newSFTPTestClient(t *testing.T, writer sftp.FileWriter) *sftp.Client {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	done := make(chan struct{})
	server := sftp.NewRequestServer(serverConn, sftp.Handlers{FilePut: writer}, sftp.WithRSAllocator())
	go func() {
		defer close(done)
		_ = server.Serve()
	}()
	t.Cleanup(func() {
		clientConn.Close()
		serverConn.Close()
		<-done
	})
	client, err := sftp.NewClientPipe(clientConn, clientConn, sftp.UseConcurrentWrites(true))
	if err != nil {
		t.Fatal(err)
	}
	return client
}

// TestSFTPUploadLimit uploads through an SFTP client to an S3 backend with a
// reduced limit. Empty files are covered by TestSFTPUploadLimitReader.
func TestSFTPUploadLimit(t *testing.T) {
	const (
		partSize  = globalMinPartSize
		limit     = 3 * partSize
		blockSize = 256 << 10
	)
	driver, client, bucket := newSFTPTestBackend(t)
	sftpClient := newSFTPTestClient(t, sftpTestFileWriter(func(r *sftp.Request) (io.WriterAt, error) {
		return driver.filewrite(r, partSize, limit)
	}))
	content := make([]byte, limit+(1<<20))
	rand.New(rand.NewSource(1)).Read(content)
	previous := []byte("previous content")

	// Both functions return once the server has answered the close request,
	// which waits for the upload goroutine.
	concurrent := func(object string, data []byte) error {
		file, err := sftpClient.Create("/" + bucket + "/" + object)
		if err != nil {
			return err
		}
		_, err = file.ReadFromWithConcurrency(bytes.NewReader(data), 0)
		return errors.Join(err, file.Close())
	}
	// Swap neighboring blocks so that every other write is out of order.
	reordered := func(object string, data []byte) error {
		file, err := sftpClient.Create("/" + bucket + "/" + object)
		if err != nil {
			return err
		}
		blocks := slices.Collect(slices.Chunk(data, blockSize))
		for i := range blocks {
			if j := i ^ 1; j < len(blocks) {
				i = j
			}
			if _, err = file.WriteAt(blocks[i], int64(i)*blockSize); err != nil {
				break
			}
		}
		return errors.Join(err, file.Close())
	}
	pendingUploads := func(t *testing.T, object string) int {
		t.Helper()
		result, err := client.ListMultipartUploads(t.Context(), bucket, object, "", "", "", 1000)
		if err != nil {
			t.Fatal(err)
		}
		return len(result.Uploads)
	}
	check := func(t *testing.T, object string, want []byte, uploadErr error, tooLarge, overwrite bool) {
		t.Helper()
		if tooLarge {
			if uploadErr == nil || !strings.Contains(uploadErr.Error(), errSFTPUploadTooLarge.Error()) {
				t.Errorf("upload returned %v, want %v", uploadErr, errSFTPUploadTooLarge)
			}
			want = previous
		} else if uploadErr != nil {
			t.Errorf("upload failed: %v", uploadErr)
		}
		reader, err := client.Client.GetObject(t.Context(), bucket, object, minio.GetObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		got, err := io.ReadAll(reader)
		if tooLarge && !overwrite {
			if minio.ToErrorResponse(err).Code != "NoSuchKey" {
				t.Errorf("rejected upload left an object of %d bytes, error %v", len(got), err)
			}
		} else if err != nil || !bytes.Equal(got, want) {
			t.Errorf("object has %d bytes, want %d matching bytes, error %v", len(got), len(want), err)
		}
		if n := pendingUploads(t, object); n != 0 {
			t.Errorf("%d multipart uploads left pending", n)
		}
		assertSFTPBudgetUsed(t, driver.writeBudget, 0)
	}

	// Confirm that the listing reports a pending upload.
	uploadID, err := client.NewMultipartUpload(t.Context(), bucket, "pending", minio.PutObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if n := pendingUploads(t, "pending"); n != 1 {
		t.Fatalf("listed %d pending uploads, want 1", n)
	}
	if err := client.AbortMultipartUpload(t.Context(), bucket, "pending", uploadID); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name     string
		size     int
		tooLarge bool
	}{
		{"small", 1000, false},
		{"one part", partSize, false},
		{"several parts", 2*partSize + 1, false},
		{"below limit", limit - 1, false},
		{"at limit", limit, false},
		{"above limit", limit + 1, true},
		{"far above limit", len(content), true},
	} {
		for _, mode := range []struct {
			name      string
			upload    func(string, []byte) error
			overwrite bool
		}{
			{"concurrent new object", concurrent, false},
			{"reordered overwrite", reordered, true},
		} {
			t.Run(tc.name+"/"+mode.name, func(t *testing.T) {
				object := mustGetUUID()
				if mode.overwrite {
					if _, err := client.Client.PutObject(t.Context(), bucket, object, bytes.NewReader(previous), int64(len(previous)), minio.PutObjectOptions{}); err != nil {
						t.Fatal(err)
					}
				}
				err := mode.upload(object, content[:tc.size])
				check(t, object, content[:tc.size], err, tc.tooLarge, mode.overwrite)
			})
		}
	}

	t.Run("simultaneous files", func(t *testing.T) {
		sizes := []int{1000, partSize + 1, limit, limit + 1, len(content)}
		objects := make([]string, len(sizes))
		results := make([]error, len(sizes))
		var wg sync.WaitGroup
		for i, size := range sizes {
			objects[i] = mustGetUUID()
			wg.Go(func() { results[i] = concurrent(objects[i], content[:size]) })
		}
		wg.Wait()
		for i, size := range sizes {
			check(t, objects[i], content[:size], results[i], size > limit, false)
		}
	})
}

// TestSFTPUploadCleanupWithoutAbortPermission uploads with an account that can
// create multipart uploads but cannot abort them.
func TestSFTPUploadCleanupWithoutAbortPermission(t *testing.T) {
	const (
		partSize = globalMinPartSize
		limit    = 2 * partSize
	)
	c := &check{t, ErasureSDStr}
	suite := newTestSuiteIAM(TestSuiteCommon{serverType: ErasureSDStr, signer: signerV4}, false)
	suite.SetUpSuite(c)
	t.Cleanup(func() { suite.TearDownSuite(c) })
	ctx, cancel := context.WithTimeout(t.Context(), testDefaultTimeout)
	t.Cleanup(cancel)

	bucket := getRandomBucketName()
	if err := suite.client.MakeBucket(ctx, bucket, minio.MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	accessKey, secretKey := mustGenerateCredentials(c)
	if err := suite.adm.SetUser(ctx, accessKey, secretKey, madmin.AccountEnabled); err != nil {
		t.Fatal(err)
	}
	if err := suite.adm.AddCannedPolicy(ctx, "upload-only", fmt.Appendf(nil, `{"Version":"2012-10-17","Statement":[
		{"Effect":"Allow","Action":["s3:GetBucketLocation","s3:ListBucket"],"Resource":["arn:aws:s3:::%s"]},
		{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::%s/*"]}
	]}`, bucket, bucket)); err != nil {
		t.Fatal(err)
	}
	if _, err := suite.adm.AttachPolicy(ctx, madmin.PolicyAssociationReq{
		Policies: []string{"upload-only"}, User: accessKey,
	}); err != nil {
		t.Fatal(err)
	}

	admin := minio.Core{Client: suite.client}
	content := bytes.Repeat([]byte("x"), limit+1)
	previous := []byte("previous content")
	newDriver := func(ctx context.Context, endpoint string) *sftpDriver {
		return &sftpDriver{
			endpoint:    endpoint,
			uploadCtx:   ctx,
			writeBudget: &sftpWriteBudget{limit: sftpConnectionBufferLimit},
			permissions: &ssh.Permissions{CriticalOptions: map[string]string{
				"AccessKey": accessKey,
				"SecretKey": secretKey,
			}},
		}
	}
	open := func(t *testing.T, driver *sftpDriver, object string) *sftp.File {
		t.Helper()
		client := newSFTPTestClient(t, sftpTestFileWriter(func(r *sftp.Request) (io.WriterAt, error) {
			return driver.filewrite(r, partSize, limit)
		}))
		file, err := client.Create("/" + bucket + "/" + object)
		if err != nil {
			t.Fatal(err)
		}
		return file
	}
	// startOther puts an object and starts another user's upload to its name.
	startOther := func(t *testing.T, object string) string {
		t.Helper()
		if _, err := suite.client.PutObject(ctx, bucket, object, bytes.NewReader(previous), int64(len(previous)), minio.PutObjectOptions{}); err != nil {
			t.Fatal(err)
		}
		uploadID, err := admin.NewMultipartUpload(ctx, bucket, object, minio.PutObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		return uploadID
	}
	check := func(t *testing.T, object, otherUploadID string, want []byte) {
		t.Helper()
		reader, err := suite.client.GetObject(ctx, bucket, object, minio.GetObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		defer reader.Close()
		if got, err := io.ReadAll(reader); err != nil || !bytes.Equal(got, want) {
			t.Errorf("object has %d bytes, want %d matching bytes, error %v", len(got), len(want), err)
		}
		result, err := admin.ListMultipartUploads(ctx, bucket, object, "", "", "", 1000)
		if err != nil {
			t.Fatal(err)
		}
		if len(result.Uploads) != 1 || result.Uploads[0].UploadID != otherUploadID {
			t.Errorf("pending uploads are %v, want only %q", result.Uploads, otherUploadID)
		}
	}

	t.Run("permissions", func(t *testing.T) {
		uploadID := startOther(t, "permissions")
		user := minio.Core{Client: suite.getUserClient(c, accessKey, secretKey, "")}
		if err := user.AbortMultipartUpload(ctx, bucket, "permissions", uploadID); minio.ToErrorResponse(err).Code != "AccessDenied" {
			t.Fatalf("abort returned %v, want access denied", err)
		}
	})

	for _, tc := range []struct {
		name   string
		upload func(file *sftp.File, disconnect context.CancelFunc) error
		want   string
	}{
		{"above limit", func(file *sftp.File, _ context.CancelFunc) error {
			_, err := file.Write(content)
			return err
		}, errSFTPUploadTooLarge.Error()},
		{"interrupted source", func(file *sftp.File, _ context.CancelFunc) error {
			_, err := file.Write(content[:partSize+1])
			if err == nil {
				_, err = file.WriteAt([]byte("tail"), partSize+2)
			}
			return err
		}, "missing file segments"},
		{"disconnect", func(file *sftp.File, disconnect context.CancelFunc) error {
			// The extra byte is accepted once the first part is uploaded.
			_, err := file.Write(content[:partSize+1])
			disconnect()
			return err
		}, context.Canceled.Error()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			object := mustGetUUID()
			otherUploadID := startOther(t, object)
			uploadCtx, disconnect := context.WithCancel(ctx)
			defer disconnect()
			driver := newDriver(uploadCtx, suite.endpoint)
			file := open(t, driver, object)
			err := errors.Join(tc.upload(file, disconnect), file.Close())
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("upload returned %v, want %q", err, tc.want)
			}
			check(t, object, otherUploadID, previous)
			assertSFTPBudgetUsed(t, driver.writeBudget, 0)
		})
	}

	t.Run("at limit", func(t *testing.T) {
		object := mustGetUUID()
		otherUploadID := startOther(t, object)
		file := open(t, newDriver(ctx, suite.endpoint), object)
		_, err := file.Write(content[:limit])
		if err := errors.Join(err, file.Close()); err != nil {
			t.Errorf("upload failed: %v", err)
		}
		check(t, object, otherUploadID, content[:limit])
	})

	t.Run("lost completion response", func(t *testing.T) {
		object := mustGetUUID()
		otherUploadID := startOther(t, object)
		var completed atomic.Bool
		proxy := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
			r.Out.URL.Scheme, r.Out.URL.Host = "http", suite.endpoint
		}}
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost || !r.URL.Query().Has("uploadId") || completed.Load() {
				proxy.ServeHTTP(w, r)
				return
			}
			response := httptest.NewRecorder()
			proxy.ServeHTTP(response, r)
			if response.Code != http.StatusOK {
				t.Errorf("completion returned %d", response.Code)
			}
			completed.Store(true)
			panic(http.ErrAbortHandler)
		}))
		defer server.Close()
		file := open(t, newDriver(ctx, server.Listener.Addr().String()), object)
		_, err := file.Write(content[:partSize+1])
		if err := errors.Join(err, file.Close()); err == nil {
			t.Error("upload without a completion response succeeded")
		}
		if !completed.Load() {
			t.Error("upload was not completed")
		}
		check(t, object, otherUploadID, content[:partSize+1])
	})
}

// TestSFTPUploadCleanupStalledAbort confirms that a stalled S3 abort request
// leaves enough time to remove the upload through the object layer.
func TestSFTPUploadCleanupStalledAbort(t *testing.T) {
	driver, client, bucket := newSFTPTestBackend(t)
	uploadID, err := client.NewMultipartUpload(t.Context(), bucket, "object", minio.PutObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var stalled atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			stalled.Store(true)
			<-r.Context().Done()
			return
		}
		_, _ = io.WriteString(w, "<LocationConstraint>us-east-1</LocationConstraint>")
	}))
	defer server.Close()
	driver.endpoint = server.Listener.Addr().String()
	clnt, err := driver.getMinIOClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := driver.abortMultipartUpload(clnt, bucket, "object", uploadID, time.Second); err != nil {
		t.Errorf("cleanup failed: %v", err)
	}
	if !stalled.Load() {
		t.Error("S3 abort request was not sent")
	}
	result, err := client.ListMultipartUploads(t.Context(), bucket, "object", "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Uploads) != 0 {
		t.Errorf("%d multipart uploads left pending", len(result.Uploads))
	}
}

type sftpTestDNSStore struct{ dns.Store }

// TestSFTPUploadCleanupFederated uploads to a bucket that belongs to another
// cluster. A local bucket and upload with the same names must not be touched.
func TestSFTPUploadCleanupFederated(t *testing.T) {
	driver, client, bucket := newSFTPTestBackend(t)
	uploadID, err := client.NewMultipartUpload(t.Context(), bucket, "object", minio.PutObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	oldStore, oldFederation := globalDNSConfig, globalBucketFederation
	globalDNSConfig, globalBucketFederation = sftpTestDNSStore{}, true
	restore := func() { globalDNSConfig, globalBucketFederation = oldStore, oldFederation }
	t.Cleanup(restore)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Query().Has("location"):
			_, _ = io.WriteString(w, "<LocationConstraint>us-east-1</LocationConstraint>")
		case r.Method == http.MethodHead:
		case r.Method == http.MethodPost && r.URL.Query().Has("uploads"):
			_, _ = io.WriteString(w, "<InitiateMultipartUploadResult><UploadId>"+uploadID+"</UploadId></InitiateMultipartUploadResult>")
		case r.Method == http.MethodDelete:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, "<Error><Code>AccessDenied</Code><Message>abort denied</Message></Error>")
		default:
			t.Errorf("unexpected S3 request %s %s", r.Method, r.URL)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()
	driver.endpoint = server.Listener.Addr().String()

	req := sftp.NewRequest("Put", "/"+bucket+"/object")
	req.Flags = 2 // SSH_FXF_WRITE
	w, err := driver.filewrite(req, globalMinPartSize, 1)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.WriteAt([]byte("xx"), 0)
	err = w.(*writerAt).Close()
	if !errors.Is(err, errSFTPUploadTooLarge) || !strings.Contains(err.Error(), "abort denied") {
		t.Errorf("close returned %v, want the upload and cleanup errors", err)
	}
	assertSFTPBudgetUsed(t, driver.writeBudget, 0)

	restore()
	result, err := client.ListMultipartUploads(t.Context(), bucket, "object", "", "", "", 1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Uploads) != 1 || result.Uploads[0].UploadID != uploadID {
		t.Errorf("local pending uploads are %v, want %q", result.Uploads, uploadID)
	}
}
