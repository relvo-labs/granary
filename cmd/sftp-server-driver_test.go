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
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pkg/sftp"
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
