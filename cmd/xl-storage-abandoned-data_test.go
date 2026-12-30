// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/config/drive"
)

func abandonedDirNames(n int) map[string]struct{} {
	dirs := make(map[string]struct{}, n)
	for i := range n {
		dirs[fmt.Sprintf("dir%d", i)] = struct{}{}
	}
	return dirs
}

// TestRemoveAbandonedDirsStops verifies when the remaining directories are left
// to a later call.
func TestRemoveAbandonedDirsStops(t *testing.T) {
	for _, test := range []struct {
		name  string
		dirs  int
		err   error
		calls int32
	}{
		{"no error", 10, nil, 10},
		{"limit", maxAbandonedDirChecks + 10, nil, maxAbandonedDirChecks},
		{"access denied", 10, errFileAccessDenied, 10},
		{"faulty drive", 10, errFaultyDisk, 1},
		{"timeout", 10, context.DeadlineExceeded, 1},
		{"unknown error", 10, errors.New("unknown"), 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var calls atomic.Int32
			err := removeAbandonedDirs(t.Context(), "object", abandonedDirNames(test.dirs), func(context.Context, string) error {
				calls.Add(1)
				return test.err
			})
			want := test.err
			if errors.Is(want, errFileAccessDenied) {
				want = nil
			}
			if !errors.Is(err, want) || calls.Load() != test.calls {
				t.Fatalf("expected %d calls and error %v, got %d and %v", test.calls, want, calls.Load(), err)
			}
		})
	}

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var calls atomic.Int32
		err := removeAbandonedDirs(ctx, "object", abandonedDirNames(10), func(context.Context, string) error {
			if calls.Add(1) == 3 {
				cancel()
			}
			return nil
		})
		if !errors.Is(err, context.Canceled) || calls.Load() != 3 {
			t.Fatalf("expected 3 calls and a canceled context, got %d and %v", calls.Load(), err)
		}
	})

	t.Run("canceled before the first directory", func(t *testing.T) {
		// Listing the directories took too long. This must not keep
		// happening without any progress.
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		var calls atomic.Int32
		err := removeAbandonedDirs(ctx, "object", abandonedDirNames(10), func(ctx context.Context, _ string) error {
			calls.Add(1)
			return ctx.Err()
		})
		if !errors.Is(err, context.Canceled) || calls.Load() != 1 {
			t.Fatalf("expected 1 call and a canceled context, got %d and %v", calls.Load(), err)
		}
	})

	t.Run("blocked drive", func(t *testing.T) {
		prev := globalDriveConfig.GetMaxTimeout()
		// Anything up to a second is replaced by the default.
		globalDriveConfig.Update(drive.Config{MaxTimeout: 1100 * time.Millisecond})
		defer globalDriveConfig.Update(drive.Config{MaxTimeout: prev})

		release := make(chan struct{})
		defer close(release)
		var calls atomic.Int32
		err := removeAbandonedDirs(t.Context(), "object", abandonedDirNames(10), func(context.Context, string) error {
			calls.Add(1)
			<-release
			return nil
		})
		if !errors.Is(err, context.DeadlineExceeded) || calls.Load() != 1 {
			t.Fatalf("expected 1 call and a timeout, got %d and %v", calls.Load(), err)
		}
	})
}

// cancelAfter is a context that is canceled once it was checked n times.
type cancelAfter struct {
	context.Context
	n int
}

func (c *cancelAfter) Done() <-chan struct{} {
	if c.n--; c.n >= 0 {
		return nil
	}
	done := make(chan struct{})
	close(done)
	return done
}

func (c *cancelAfter) Err() error { return context.Canceled }

// TestRemoveAbandonedDirPartially stops after each step. The parent object and
// the nested ones must not notice, and a later call must complete the removal.
func TestRemoveAbandonedDirPartially(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		for range 2 {
			f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true, UserDefined: nestedRetention()})
		}
		f.putNested(t)
		before := f.tree(t)
		partial := 0
		for step := range 10 {
			f.putOrphans(t)
			var left int
			for i := range f.dirs {
				dir := f.path(i, nestedParent, orphanUUID1)
				err := f.drive(i).removeAbandonedDir(&cancelAfter{t.Context(), step}, dir)
				entries, rerr := os.ReadDir(dir)
				left = len(entries)
				if done := os.IsNotExist(rerr); done != (err == nil) {
					t.Fatalf("step %d: err %v, but %d files are left", step, err, left)
				}
			}
			if left > 0 && left < 5 {
				partial++
			}
			after := f.tree(t)
			for k := range after {
				if strings.Contains(k, orphanUUID1) || strings.Contains(k, orphanUUID2) {
					delete(after, k)
				}
			}
			requireNestedTree(t, before, after)
			f.requireReadable(t, nestedParent, "")
			f.requireNested(t)

			f.cleanAbandoned(t, nestedParent)
			requireNestedTree(t, before, f.tree(t))
		}
		if partial != 4 {
			t.Fatalf("expected 4 of the steps to remove some of the files, got %d", partial)
		}
	})
}

// TestCleanAbandonedDataWriteProtected can list the leftovers, but not remove them.
func TestCleanAbandonedDataWriteProtected(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("permissions don't apply to root")
	}
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	f.putNested(t)
	before := f.tree(t)
	f.putOrphans(t)
	protected := f.path(0, nestedParent, orphanUUID1)
	if err := os.Chmod(protected, 0o555); err != nil {
		t.Fatal(err)
	}
	err := f.drive(0).CleanAbandonedData(t.Context(), nestedBucket, nestedParent)
	if cerr := os.Chmod(protected, 0o755); cerr != nil {
		t.Fatal(cerr)
	}
	if err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(protected); err != nil || len(entries) != 5 {
		t.Fatalf("expected all 5 files to be left, got %d, err %v", len(entries), err)
	}
	if _, err := os.Stat(f.path(0, nestedParent, orphanUUID2)); !os.IsNotExist(err) {
		t.Fatalf("the other directory is left: %v", err)
	}
	f.requireNested(t)
	f.cleanAbandoned(t, nestedParent)
	requireNestedTree(t, before, f.tree(t))
}

func TestCleanAbandonedDataCanceled(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	f.putOrphans(t)
	before := f.tree(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := f.drive(0).CleanAbandonedData(ctx, nestedBucket, nestedParent); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected a canceled context, got %v", err)
	}
	requireNestedTree(t, before, f.tree(t))
}

// onCheck is a context that calls fn when it is checked for the first time.
type onCheck struct {
	context.Context
	fn func()
}

func (c *onCheck) Done() <-chan struct{} {
	if fn := c.fn; fn != nil {
		c.fn = nil
		fn()
	}
	return nil
}

// TestRemoveAbandonedDirNameReused stores objects under the names of the files
// after these were listed.
func TestRemoveAbandonedDirNameReused(t *testing.T) {
	names := []string{"part.1", xlStorageFormatFileBackup}
	for _, empty := range []bool{true, false} {
		t.Run(fmt.Sprintf("empty %v", empty), func(t *testing.T) {
			f := newNestedFixture(t, 1)
			dir := f.path(0, nestedParent, orphanUUID1)
			for _, name := range names {
				mustWriteNested(t, []byte("orphan"), dir, name)
			}
			var want map[string]string
			ctx := &onCheck{t.Context(), func() {
				for _, name := range names {
					if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
						t.Error(err)
					}
					if err := os.Mkdir(filepath.Join(dir, name), 0o755); err != nil {
						t.Error(err)
					}
					if !empty {
						mustWriteNested(t, []byte("nested"), dir, name, xlStorageFormatFile)
					}
				}
				want = f.tree(t)
			}}
			if err := f.drive(0).removeAbandonedDir(ctx, dir); err != nil {
				t.Errorf("unexpected error: %v", err)
			}
			if want == nil {
				t.Fatal("the names were not reused")
			}
			requireNestedTree(t, want, f.tree(t))
		})
	}
}
