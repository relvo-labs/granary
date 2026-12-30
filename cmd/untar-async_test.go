// Copyright (c) 2026 Granary contributors
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-or-later

package cmd

import (
	"archive/tar"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	xioutil "github.com/relvo-labs/granary/internal/ioutil"
)

type untarAsyncEntry struct {
	name string
	size int
}

func untarAsyncArchive(t *testing.T, entries ...untarAsyncEntry) []byte {
	t.Helper()
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	for _, e := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: e.name, Mode: 0o600, Size: int64(e.size)}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(bytes.Repeat([]byte("u"), e.size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return archive.Bytes()
}

// untarGate is an empty reader that ends once open is closed. Placed inside an
// archive it holds untar at that offset.
type untarGate struct{ open <-chan struct{} }

func (g untarGate) Read([]byte) (int, error) {
	<-g.open
	// The writer that opened the gate still has to report its result.
	time.Sleep(50 * time.Millisecond)
	return 0, io.EOF
}

// Issue #95: whichever way untar returns, no async writer may still be running,
// or entries are written after the response and while the caller reuses the
// request. The first failing entry in archive order decides the error.
func TestUntarWaitsForAsyncWriters(t *testing.T) {
	const large = xioutil.MediumBlock + 1
	errEntry := errors.New("entry failed")
	errSlow := errors.New("slow entry failed")
	for _, tt := range []struct {
		name       string
		entries    []untarAsyncEntry
		truncate   int  // bytes cut off the end of the archive
		gate       bool // hold the second half of the archive until "fail" failed
		slowErr    error
		ignoreErrs bool
		want       error
	}{
		{name: "async error", entries: []untarAsyncEntry{{"slow", 10}, {"fail", 10}, {"held", 64 << 10}, {"last", 10}}, gate: true, want: errEntry},
		{name: "earlier async error wins", entries: []untarAsyncEntry{{"slow", 10}, {"fail", 10}, {"held", 64 << 10}, {"last", 10}}, gate: true, slowErr: errSlow, want: errSlow},
		{name: "truncated small entry", entries: []untarAsyncEntry{{"slow", 10}, {"cut", 8 << 10}}, truncate: 1024 + 4096, want: io.ErrUnexpectedEOF},
		{name: "truncated small entry ignoring errors", entries: []untarAsyncEntry{{"slow", 10}, {"cut", 8 << 10}}, truncate: 1024 + 4096, ignoreErrs: true, want: io.ErrUnexpectedEOF},
		{name: "truncated after async error", entries: []untarAsyncEntry{{"slow", 10}, {"cut", 8 << 10}}, truncate: 1024 + 4096, slowErr: errSlow, want: errSlow},
		{name: "sync error", entries: []untarAsyncEntry{{"slow", 10}, {"fail-sync", large}}, want: errEntry},
		{name: "sync error after async error", entries: []untarAsyncEntry{{"slow", 10}, {"fail-sync", large}}, slowErr: errSlow, want: errSlow},
		{name: "complete", entries: []untarAsyncEntry{{"slow", 10}, {"other", 10}, {"sync", large}}},
		{name: "errors ignored", entries: []untarAsyncEntry{{"slow", 10}, {"fail", 10}, {"fail-sync", large}}, slowErr: errSlow, ignoreErrs: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := untarAsyncArchive(t, tt.entries...)
			data = data[:len(data)-tt.truncate]
			failed := make(chan struct{})
			var src io.Reader = bytes.NewReader(data)
			if tt.gate {
				half := len(data) / 2
				src = io.MultiReader(bytes.NewReader(data[:half]), untarGate{failed}, bytes.NewReader(data[half:]))
			}
			release := make(chan struct{})
			var running atomic.Int32
			putObject := func(r io.Reader, _ os.FileInfo, name string) error {
				running.Add(1)
				defer running.Add(-1)
				if _, err := io.Copy(io.Discard, r); err != nil {
					return err
				}
				if name == "slow" {
					<-release
					return tt.slowErr
				}
				if strings.HasPrefix(name, "fail") {
					if name == "fail" {
						defer close(failed)
					}
					return errEntry
				}
				return nil
			}
			var (
				err    error
				active int32
			)
			done := make(chan struct{})
			go func() {
				defer close(done)
				err = untar(t.Context(), src, putObject, untarOptions{ignoreErrs: tt.ignoreErrs})
				active = running.Load()
			}()
			select {
			case <-done:
				t.Error("untar returned while an async writer was blocked")
				close(release)
			case <-time.After(300 * time.Millisecond):
				close(release)
				select {
				case <-done:
				case <-time.After(time.Minute):
					t.Fatal("untar did not return after its writers finished")
				}
			}
			if active != 0 {
				t.Errorf("%d writers still running when untar returned", active)
			}
			if !errors.Is(err, tt.want) {
				t.Errorf("untar error = %v, want %v", err, tt.want)
			}
		})
	}
}

// Every buffer taken from the pool must be back in it when untar returns.
func TestUntarReturnsBuffers(t *testing.T) {
	saved := xioutil.ODirectPoolMedium
	defer func() { xioutil.ODirectPoolMedium = saved }()

	errEntry := errors.New("entry failed")
	small := untarAsyncEntry{"small", 8 << 10}
	for _, tt := range []struct {
		name     string
		entries  []untarAsyncEntry
		truncate int
		fail     string
		want     error
	}{
		{name: "complete", entries: []untarAsyncEntry{small}},
		{name: "truncated small entry", entries: []untarAsyncEntry{small}, truncate: 1024 + 4096, want: io.ErrUnexpectedEOF},
		{name: "async error", entries: []untarAsyncEntry{small}, fail: "small", want: errEntry},
		{name: "sync error", entries: []untarAsyncEntry{small, {"large", xioutil.MediumBlock + 1}}, fail: "large", want: errEntry},
	} {
		t.Run(tt.name, func(t *testing.T) {
			xioutil.ODirectPoolMedium = xioutil.NewAlignedBytePool(xioutil.MediumBlock)
			data := untarAsyncArchive(t, tt.entries...)
			data = data[:len(data)-tt.truncate]
			const rounds = 200
			var before, after runtime.MemStats
			runtime.ReadMemStats(&before)
			for range rounds {
				err := untar(t.Context(), bytes.NewReader(data), func(r io.Reader, _ os.FileInfo, name string) error {
					if _, err := io.Copy(io.Discard, r); err != nil {
						return err
					}
					if name == tt.fail {
						return errEntry
					}
					return nil
				}, untarOptions{})
				if !errors.Is(err, tt.want) {
					t.Fatalf("untar error = %v, want %v", err, tt.want)
				}
			}
			runtime.ReadMemStats(&after)
			// sync.Pool may drop some buffers (GC, and at random under
			// -race), but a leak allocates one per round.
			if n := (after.TotalAlloc - before.TotalAlloc) / xioutil.MediumBlock; n > rounds*3/4 {
				t.Errorf("allocated the size of %d buffers in %d rounds; buffers are not returned to the pool", n, rounds)
			}
		})
	}
}

// Small entries are written by up to 16 concurrent writers.
func TestUntarAsyncConcurrency(t *testing.T) {
	const limit = 16
	var entries []untarAsyncEntry
	for i := range 3 * limit {
		entries = append(entries, untarAsyncEntry{fmt.Sprintf("entry-%d", i), 10})
	}
	var (
		mu            sync.Mutex
		running, peak int
		written       int
		full          = make(chan struct{})
	)
	err := untar(t.Context(), bytes.NewReader(untarAsyncArchive(t, entries...)), func(io.Reader, os.FileInfo, string) error {
		mu.Lock()
		running++
		peak = max(peak, running)
		written++
		if written == limit {
			close(full)
		}
		mu.Unlock()
		// The first writers wait for each other, so fewer than limit would
		// time out here; later ones run freely.
		select {
		case <-full:
		case <-time.After(time.Minute):
			t.Error("16 writers never ran at the same time")
		}
		time.Sleep(time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
		return nil
	}, untarOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if written != len(entries) || peak != limit {
		t.Errorf("wrote %d of %d entries with %d concurrent writers, want %d", written, len(entries), peak, limit)
	}
}
