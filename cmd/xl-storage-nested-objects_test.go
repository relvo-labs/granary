// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config/storageclass"
)

const (
	nestedBucket = "nested-objects-bucket"
	nestedParent = "a"

	nestedUUID1 = "1b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c11"
	nestedUUID2 = "2b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c22"
	nestedUUID3 = "3b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c33"
	orphanUUID1 = "4b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c44"
	orphanUUID2 = "5b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c55"

	nestedSmall = 1 << 10
	nestedLarge = 4 << 20 // never inlined in the layouts used here
)

// nestedNames returns objects that are stored below the directory of
// nestedParent, or right next to it.
func nestedNames() []string {
	return []string{
		"a/b", "a/c/d", "a/", "ab", "a/part.7", "a/legacy",
		"a/" + nestedUUID1, "a/" + nestedUUID2 + "/x", "a/" + nestedUUID3 + "/",
	}
}

type nestedFixture struct {
	obj  ObjectLayer
	dirs []string
}

func newNestedFixture(t *testing.T, drives int) *nestedFixture {
	t.Helper()
	dirs, err := getRandomDisks(drives)
	if err != nil {
		t.Fatal(err)
	}
	// Don't depend on the parity that other tests have set.
	sc, err := storageclass.LookupConfig(nil, drives)
	if err != nil {
		t.Fatal(err)
	}
	prevSC := globalStorageClass
	t.Cleanup(func() {
		storageclass.ConfigLock.Lock()
		defer storageclass.ConfigLock.Unlock()
		globalStorageClass = prevSC
	})
	globalStorageClass.Update(sc)

	prev := newObjectLayerFn()
	obj, _, err := initObjectLayer(t.Context(), mustGetPoolEndpoints(0, dirs...))
	if err != nil {
		removeRoots(dirs)
		t.Fatal(err)
	}
	setObjectLayer(obj)
	t.Cleanup(func() {
		setObjectLayer(prev)
		obj.Shutdown(context.Background())
		removeRoots(dirs)
	})
	if err = obj.MakeBucket(t.Context(), nestedBucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	meta := newBucketMetadata(nestedBucket)
	meta.versioningConfig.Status = versioning.Enabled
	globalBucketMetadataSys.Set(nestedBucket, meta)

	return &nestedFixture{obj: obj, dirs: dirs}
}

// forEachNestedLayout runs fn on a single drive and on several drives.
func forEachNestedLayout(t *testing.T, fn func(t *testing.T, f *nestedFixture)) {
	t.Helper()
	for _, drives := range []int{1, 4} {
		t.Run(fmt.Sprintf("%d drives", drives), func(t *testing.T) {
			fn(t, newNestedFixture(t, drives))
		})
	}
}

func (f *nestedFixture) set() *erasureObjects {
	return f.obj.(*erasureServerPools).serverPools[0].sets[0]
}

func (f *nestedFixture) drive(i int) *xlStorage {
	for _, disk := range f.set().getDisks() {
		if s := disk.(*xlStorageDiskIDCheck).storage; s.drivePath == f.dirs[i] {
			return s
		}
	}
	panic("drive not found")
}

func (f *nestedFixture) path(drive int, name ...string) string {
	return filepath.Join(append([]string{f.dirs[drive], nestedBucket}, name...)...)
}

func nestedData(name string, size int) []byte {
	return bytes.Repeat([]byte(name+"|"), size/(len(name)+1)+1)[:size]
}

func (f *nestedFixture) put(t *testing.T, name string, size int, opts ObjectOptions) ObjectInfo {
	t.Helper()
	oi, err := f.obj.PutObject(t.Context(), nestedBucket, name,
		mustGetPutObjReader(t, bytes.NewReader(nestedData(name, size)), int64(size), "", ""), opts)
	if err != nil {
		t.Fatalf("put %s: %v", name, err)
	}
	return oi
}

func nestedRetention() map[string]string {
	return map[string]string{
		"x-amz-object-lock-mode":              "COMPLIANCE",
		"x-amz-object-lock-retain-until-date": amztime.ISO8601Format(UTCNow().Add(24 * time.Hour)),
		"x-amz-object-lock-legal-hold":        "ON",
	}
}

// putNested stores two versions of every nested object under Object Lock.
func (f *nestedFixture) putNested(t *testing.T) {
	t.Helper()
	for i, name := range nestedNames() {
		size := nestedSmall
		switch {
		case HasSuffix(name, SlashSeparator):
			size = 0
		case i%2 == 1:
			size = nestedLarge
		}
		for range 2 {
			f.put(t, name, size, ObjectOptions{Versioned: true, UserDefined: nestedRetention()})
		}
	}
}

// requireNested verifies content, versions and retention through the API.
func (f *nestedFixture) requireNested(t *testing.T) {
	t.Helper()
	for _, name := range nestedNames() {
		b, oi, err := f.read(t, name, "")
		if err != nil || !bytes.Equal(b, nestedData(name, len(b))) || int64(len(b)) != oi.Size {
			t.Errorf("read %s: %d bytes, err %v", name, len(b), err)
			continue
		}
		if oi.NumVersions != 2 {
			t.Errorf("%s: expected 2 versions, got %d", name, oi.NumVersions)
		}
		for k := range nestedRetention() {
			if oi.UserDefined[k] == "" {
				t.Errorf("%s: lost %s", name, k)
			}
		}
	}
}

func (f *nestedFixture) read(t *testing.T, name, versionID string) ([]byte, ObjectInfo, error) {
	t.Helper()
	gr, err := f.obj.GetObjectNInfo(t.Context(), nestedBucket, name, nil, http.Header{}, ObjectOptions{Versioned: true, VersionID: versionID})
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	defer gr.Close()
	b, err := io.ReadAll(gr)
	return b, gr.ObjInfo, err
}

func (f *nestedFixture) requireReadable(t *testing.T, name, versionID string) {
	t.Helper()
	b, oi, err := f.read(t, name, versionID)
	if err != nil || int64(len(b)) != oi.Size || !bytes.Equal(b, nestedData(name, len(b))) {
		t.Errorf("read %s (%q): %d bytes, err %v", name, versionID, len(b), err)
	}
}

// tree returns every path below the bucket on every drive with its content.
func (f *nestedFixture) tree(t *testing.T) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for i := range f.dirs {
		root := f.path(i)
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			key := fmt.Sprintf("drive%d:%s", i, rel)
			if d.IsDir() {
				files[key+"/"] = ""
				return nil
			}
			if d.Type() == fs.ModeSymlink {
				files[key], err = os.Readlink(path)
				return err
			}
			b, err := os.ReadFile(path)
			files[key] = string(b)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	return files
}

func requireNestedTree(t *testing.T, want, got map[string]string) {
	t.Helper()
	var diff []string
	for k, v := range want {
		if g, ok := got[k]; !ok {
			diff = append(diff, "lost      "+k)
		} else if g != v {
			diff = append(diff, "changed   "+k)
		}
	}
	for k := range got {
		if _, ok := want[k]; !ok {
			diff = append(diff, "left over "+k)
		}
	}
	slices.Sort(diff)
	if n := len(diff); n > 12 {
		diff = append(diff[:12], fmt.Sprintf("... %d in total", n))
	}
	if len(diff) > 0 {
		t.Errorf("unexpected drive content:\n%s", strings.Join(diff, "\n"))
	}
}

func mustWriteNested(t *testing.T, content []byte, path ...string) {
	t.Helper()
	p := filepath.Join(path...)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, content, 0o644); err != nil {
		t.Fatal(err)
	}
}

func (f *nestedFixture) cleanAbandoned(t *testing.T, name string) {
	t.Helper()
	if err := f.obj.CheckAbandonedParts(t.Context(), nestedBucket, name, madmin.HealOpts{Remove: true}); err != nil {
		t.Fatal(err)
	}
}

// putOrphans adds data directories that no version of nestedParent refers to.
func (f *nestedFixture) putOrphans(t *testing.T) {
	t.Helper()
	for i := range f.dirs {
		for _, file := range []string{"part.1", "part.2", "part.2.meta", "part.10000", xlStorageFormatFileBackup} {
			mustWriteNested(t, []byte("orphan"), f.path(i, nestedParent, orphanUUID1, file))
		}
		if err := os.Mkdir(f.path(i, nestedParent, orphanUUID2), 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCleanAbandonedDataKeepsNestedObjects(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		for _, size := range []int{nestedSmall, nestedLarge} {
			f.put(t, nestedParent, size, ObjectOptions{Versioned: true})
		}
		f.putNested(t)
		before := f.tree(t)

		// Without anything to remove.
		f.cleanAbandoned(t, nestedParent)
		f.requireNested(t)
		requireNestedTree(t, before, f.tree(t))

		// Real leftovers are still removed.
		f.putOrphans(t)
		f.cleanAbandoned(t, nestedParent)
		f.requireNested(t)
		f.requireReadable(t, nestedParent, "")
		requireNestedTree(t, before, f.tree(t))
	})
}

// TestHealKeepsNestedObjects runs the same cleanup as an administrator would.
func TestHealKeepsNestedObjects(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
		f.putNested(t)
		before := f.tree(t)
		f.putOrphans(t)
		if err := f.obj.HealObjects(t.Context(), nestedBucket, nestedParent, madmin.HealOpts{Recursive: true, Remove: true},
			func(bucket, object, versionID string, _ madmin.HealScanMode) error {
				_, err := f.obj.HealObject(t.Context(), bucket, object, versionID, madmin.HealOpts{Remove: true})
				return err
			}); err != nil {
			t.Fatal(err)
		}
		f.requireNested(t)
		requireNestedTree(t, before, f.tree(t))
	})
}

func TestCleanAbandonedDataKeepsWhatIsUnclear(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	dir := func(i int) string { return fmt.Sprintf("%08x-3f4c-4c5b-9a51-0d5b7f3f9c11", i) }
	for i, file := range []string{
		"xl.meta", "xl.json", "note.txt", "part.", "part.x", "part.01", "part.+1", "part.10001", "part.1.meta.meta",
		"part.1/xl.meta", "x/y/xl.meta", "xl.meta.bkp/xl.meta",
	} {
		mustWriteNested(t, []byte("orphan"), f.path(0, nestedParent, dir(i), "part.1.meta"))
		mustWriteNested(t, []byte("unknown"), f.path(0, nestedParent, dir(i), file))
	}
	// Names that are never used for a data directory.
	for _, name := range []string{
		strings.ToUpper(nestedUUID1), strings.ReplaceAll(nestedUUID1, "-", ""),
		"{" + nestedUUID1 + "}", "urn:uuid:" + nestedUUID1, "legacy",
	} {
		mustWriteNested(t, []byte("unknown"), f.path(0, nestedParent, name, "part.1"))
	}
	if err := os.Symlink(f.path(0), f.path(0, nestedParent, dir(100))); err != nil {
		t.Fatal(err)
	}
	unreadable := f.path(0, nestedParent, dir(101))
	mustWriteNested(t, []byte("unknown"), unreadable, "part.1")
	before := f.tree(t)

	f.putOrphans(t)
	if err := os.Chmod(unreadable, 0); err != nil {
		t.Fatal(err)
	}
	f.cleanAbandoned(t, nestedParent)
	if err := os.Chmod(unreadable, 0o755); err != nil {
		t.Fatal(err)
	}
	requireNestedTree(t, before, f.tree(t))
}

// TestCleanAbandonedDataKeepsLinks has links next to data, also under the names
// of data files.
func TestCleanAbandonedDataKeepsLinks(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	mustWriteNested(t, []byte("target"), f.path(0, "target", "file"))
	i := 0
	for _, target := range []string{f.path(0, "target", "file"), f.path(0, "target"), f.path(0, "missing")} {
		for _, name := range []string{"part.2", "link"} {
			dir := f.path(0, nestedParent, fmt.Sprintf("%08x-3f4c-4c5b-9a51-0d5b7f3f9c11", i))
			i++
			mustWriteNested(t, []byte("orphan"), dir, "part.1")
			if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
	}
	before := f.tree(t)
	f.putOrphans(t)
	f.cleanAbandoned(t, nestedParent)
	requireNestedTree(t, before, f.tree(t))
}

// slowListing makes listing the parent directory take longer than atLeast.
func (f *nestedFixture) slowListing(t *testing.T, atLeast time.Duration) {
	t.Helper()
	// Listing looks up the type of what a link refers to. Slow that down
	// with a chain of links that have a very long path each. Linux allows 40
	// links, including those from up to two restarts of the lookup.
	links := t.TempDir()
	mustWriteNested(t, nil, links, "0")
	detour := strings.Repeat("../"+filepath.Base(links)+"/", 1000/len(filepath.Base(links)))
	for i := 1; i <= 10; i++ {
		if err := os.Symlink(detour+fmt.Sprint(i-1), filepath.Join(links, fmt.Sprint(i))); err != nil {
			t.Fatal(err)
		}
	}
	var spent time.Duration
	for i := 0; spent < atLeast; i++ {
		link := f.path(0, nestedParent, fmt.Sprintf("link%d", i))
		if err := os.Symlink(filepath.Join(links, "10"), link); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		if _, err := os.Stat(link); err != nil {
			t.Fatal(err)
		}
		spent += time.Since(start)
	}
}

// TestCleanAbandonedDataSlowListing has a parent directory that takes longer to
// list than the caller waits. Every call must make progress nevertheless.
func TestCleanAbandonedDataSlowListing(t *testing.T) {
	const wait = 300 * time.Millisecond

	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	f.slowListing(t, 2*wait)
	before := f.tree(t)

	orphans := []string{orphanUUID1, orphanUUID2, nestedUUID1}
	for _, name := range orphans {
		mustWriteNested(t, []byte("orphan"), f.path(0, nestedParent, name, "part.1"))
	}
	for left := len(orphans); left > 0; {
		ctx, cancel := context.WithTimeout(t.Context(), wait)
		err := f.drive(0).CleanAbandonedData(ctx, nestedBucket, nestedParent)
		cancel()
		now := 0
		for _, name := range orphans {
			if _, serr := os.Stat(f.path(0, nestedParent, name)); serr == nil {
				now++
			}
		}
		t.Logf("%d directories left, err %v", now, err)
		if now >= left {
			t.Fatal("no progress")
		}
		left = now
	}
	requireNestedTree(t, before, f.tree(t))
}

// TestCleanAbandonedDataLockReleased completes an upload while the parent
// directory is listed, since the caller gave up and released its lock.
func TestCleanAbandonedDataLockReleased(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	meta := f.path(0, nestedParent, xlStorageFormatFile)
	before, err := os.ReadFile(meta)
	if err != nil {
		t.Fatal(err)
	}
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	f.slowListing(t, time.Second)
	want := f.tree(t)

	// The data of the second version is there, its metadata is not yet.
	uploaded := filepath.Join(t.TempDir(), "uploaded")
	if err = os.Rename(meta, uploaded); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(meta, before, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cleaned := make(chan error, 1)
	go func() { cleaned <- f.drive(0).CleanAbandonedData(ctx, nestedBucket, nestedParent) }()
	time.Sleep(200 * time.Millisecond)
	cancel()
	if err = os.Rename(uploaded, meta); err != nil {
		t.Fatal(err)
	}
	if err = <-cleaned; err != nil && !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	requireNestedTree(t, want, f.tree(t))
	f.requireReadable(t, nestedParent, "")
}

// TestCleanAbandonedDataManyNestedObjects has more candidates than the 1000 that
// a single call inspects. Repeated calls must get to the real leftovers.
func TestCleanAbandonedDataManyNestedObjects(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	for i := range 1100 {
		mustWriteNested(t, []byte("nested"), f.path(0, nestedParent, fmt.Sprintf("%08x-3f4c-4c5b-9a51-0d5b7f3f9c11", i), "x", xlStorageFormatFile))
	}
	before := f.tree(t)
	f.putOrphans(t)
	for range 100 {
		f.cleanAbandoned(t, nestedParent)
		_, err1 := os.Stat(f.path(0, nestedParent, orphanUUID1))
		_, err2 := os.Stat(f.path(0, nestedParent, orphanUUID2))
		if os.IsNotExist(err1) && os.IsNotExist(err2) {
			break
		}
	}
	requireNestedTree(t, before, f.tree(t))
}

// TestCleanAbandonedDataConcurrentWrite stores a nested object in a leftover
// data directory while that is being removed.
func TestCleanAbandonedDataConcurrentWrite(t *testing.T) {
	f := newNestedFixture(t, 1)
	f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true})
	disk := f.drive(0)
	for i := range 100 {
		for part := 1; part <= 30; part++ {
			mustWriteNested(t, []byte("orphan"), f.path(0, nestedParent, orphanUUID1, fmt.Sprintf("part.%d", part)))
		}
		written := make(chan error)
		go func() {
			time.Sleep(time.Duration(i) * 10 * time.Microsecond)
			written <- disk.WriteAll(t.Context(), nestedBucket, pathJoin(nestedParent, orphanUUID1, "x", xlStorageFormatFile), []byte("nested"))
		}()
		err := disk.CleanAbandonedData(t.Context(), nestedBucket, nestedParent)
		werr := <-written
		if err != nil {
			t.Fatal(err)
		}
		if _, err = os.Stat(f.path(0, nestedParent, orphanUUID1, "x", xlStorageFormatFile)); err != nil && werr == nil {
			t.Fatalf("round %d: nested object is lost: %v", i, err)
		}
		if err = os.RemoveAll(f.path(0, nestedParent, orphanUUID1)); err != nil {
			t.Fatal(err)
		}
	}
}
