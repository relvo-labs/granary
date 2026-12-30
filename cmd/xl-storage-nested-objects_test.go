// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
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
// nestedParent, or right next to it. There can't be an object "a/part.1" if the
// parent is in the old format, because that is the path of its data.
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

	f := &nestedFixture{obj: obj, dirs: dirs}
	// Drives of deployments that still can have objects in the xl.json format.
	for _, disk := range f.set().getDisks() {
		s := disk.(*xlStorageDiskIDCheck).storage
		s.Lock()
		s.formatLegacy = true
		s.Unlock()
	}
	return f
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

func (f *nestedFixture) requireGone(t *testing.T, name string) {
	t.Helper()
	if _, err := f.obj.GetObjectInfo(t.Context(), nestedBucket, name, ObjectOptions{}); !isErrObjectNotFound(err) {
		t.Errorf("%s: expected object not found, got %v", name, err)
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

// requireInTree verifies that nothing in want is lost or changed.
func (f *nestedFixture) requireInTree(t *testing.T, want map[string]string) {
	t.Helper()
	got := f.tree(t)
	maps.DeleteFunc(got, func(k, _ string) bool {
		_, ok := want[k]
		return !ok
	})
	requireNestedTree(t, want, got)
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

// putOldFormat stores name in the xl.json format, with its parts next to it.
// It is readable like an object that was written by an early release.
func (f *nestedFixture) putOldFormat(t *testing.T, name string) {
	t.Helper()
	f.put(t, name, nestedLarge, ObjectOptions{})
	for i := range f.dirs {
		fi, err := f.drive(i).ReadVersion(t.Context(), "", nestedBucket, name, "", ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(&xlMetaV1Object{
			Version: xlMetaVersion101,
			Format:  xlMetaFormat,
			Stat:    StatInfo{Size: fi.Size, ModTime: fi.ModTime},
			Erasure: fi.Erasure,
			Meta:    map[string]string{"etag": fi.Metadata["etag"]},
			Parts:   fi.Parts,
		})
		if err != nil {
			t.Fatal(err)
		}
		dir := f.path(i, name)
		if err = os.Rename(filepath.Join(dir, fi.DataDir, "part.1"), filepath.Join(dir, "part.1")); err != nil {
			t.Fatal(err)
		}
		for _, p := range []string{fi.DataDir, xlStorageFormatFile} {
			if err = os.Remove(filepath.Join(dir, p)); err != nil {
				t.Fatal(err)
			}
		}
		mustWriteNested(t, b, dir, xlStorageFormatFileV1)
	}
	f.requireReadable(t, name, "")
}

// putLegacyDataDir stores name as converted by an earlier release: the null
// version in the old format, with its parts in the "legacy" data directory,
// and a newer version.
func (f *nestedFixture) putLegacyDataDir(t *testing.T, name string) (versionID string) {
	t.Helper()
	f.putOldFormat(t, name)
	for i := range f.dirs {
		if err := os.MkdirAll(f.path(i, name, legacyDataDir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(f.path(i, name, "part.1"), f.path(i, name, legacyDataDir, "part.1")); err != nil {
			t.Fatal(err)
		}
	}
	versionID = f.put(t, name, nestedLarge, ObjectOptions{Versioned: true}).VersionID
	f.requireReadable(t, name, nullVersionID)
	f.requireReadable(t, name, versionID)
	return versionID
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
		f.putOldFormat(t, "a/"+orphanUUID1[:35]+"0")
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
	for i := range 200 {
		for part := 1; part <= 30; part++ {
			mustWriteNested(t, []byte("orphan"), f.path(0, nestedParent, orphanUUID1, fmt.Sprintf("part.%d", part)))
		}
		written := make(chan error)
		go func() {
			time.Sleep(time.Duration(i) * 5 * time.Microsecond)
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

// deleteOldFormat has the ways of deleting an object that isn't versioned.
var deleteOldFormat = map[string]func(t *testing.T, f *nestedFixture, name, versionID string) error{
	"DeleteObject": func(t *testing.T, f *nestedFixture, name, versionID string) error {
		_, err := f.obj.DeleteObject(t.Context(), nestedBucket, name, ObjectOptions{VersionID: versionID})
		return err
	},
	"DeleteObjects": func(t *testing.T, f *nestedFixture, name, versionID string) error {
		_, errs := f.obj.DeleteObjects(t.Context(), nestedBucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: name, VersionID: versionID}}}, ObjectOptions{})
		return errs[0]
	},
}

func TestDeleteOldFormatKeepsNestedObjects(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		f.putNested(t)
		before := f.tree(t)
		t.Run("versioned bucket", func(t *testing.T) {
			f.putOldFormat(t, nestedParent)
			if _, err := f.obj.DeleteObject(t.Context(), nestedBucket, nestedParent, ObjectOptions{Versioned: true}); err != nil {
				t.Fatal(err)
			}
			f.requireGone(t, nestedParent)
			f.requireNested(t)
			f.requireInTree(t, before)
			for i := range f.dirs {
				if err := removeNestedParent(f.path(i, nestedParent), before, i); err != nil {
					t.Fatal(err)
				}
			}
		})
		for op, del := range deleteOldFormat {
			for _, versionID := range []string{"", nullVersionID} {
				t.Run(fmt.Sprintf("%s version %q", op, versionID), func(t *testing.T) {
					f.putOldFormat(t, nestedParent)
					for i := range f.dirs {
						mustWriteNested(t, []byte("more"), f.path(i, nestedParent, "part.2"))
					}
					if err := del(t, f, nestedParent, versionID); err != nil {
						t.Fatal(err)
					}
					f.requireGone(t, nestedParent)
					f.requireNested(t)
					requireNestedTree(t, before, f.tree(t))
				})
			}
		}
	})
}

// TestDeleteOldFormatWithoutNestedObjects verifies that nothing is left.
func TestDeleteOldFormatWithoutNestedObjects(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		before := f.tree(t)
		for op, del := range deleteOldFormat {
			t.Run(op, func(t *testing.T) {
				f.putOldFormat(t, "dir/sub/object")
				if err := del(t, f, "dir/sub/object", ""); err != nil {
					t.Fatal(err)
				}
				f.requireGone(t, "dir/sub/object")
				requireNestedTree(t, before, f.tree(t))
			})
		}
	})
}

func TestDeleteOldFormatUnknownVersion(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		f.putOldFormat(t, nestedParent)
		f.putNested(t)
		before := f.tree(t)
		for _, versionID := range []string{nestedUUID1, "NULL", "x"} {
			fi := FileInfo{Volume: nestedBucket, Name: nestedParent, VersionID: versionID}
			for i := range f.dirs {
				if err := f.drive(i).DeleteVersion(t.Context(), nestedBucket, nestedParent, fi, false, DeleteOptions{}); !errors.Is(err, errFileVersionNotFound) {
					t.Errorf("DeleteVersion %q: expected version not found, got %v", versionID, err)
				}
				for _, err := range f.drive(i).DeleteVersions(t.Context(), nestedBucket, []FileInfoVersions{{Name: nestedParent, Versions: []FileInfo{fi, fi}}}, DeleteOptions{}) {
					if !errors.Is(err, errFileVersionNotFound) {
						t.Errorf("DeleteVersions %q: expected version not found, got %v", versionID, err)
					}
				}
			}
			for op, del := range deleteOldFormat {
				// Bulk deletes don't report versions that don't exist.
				if err := del(t, f, nestedParent, versionID); err != nil && !isErrVersionNotFound(err) {
					t.Errorf("%s %q: %v", op, versionID, err)
				}
			}
		}
		requireNestedTree(t, before, f.tree(t))
		f.requireReadable(t, nestedParent, "")

		// The existing version is deleted along with one that isn't.
		_, errs := f.obj.DeleteObjects(t.Context(), nestedBucket, []ObjectToDelete{
			{ObjectV: ObjectV{ObjectName: nestedParent, VersionID: nestedUUID1}},
			{ObjectV: ObjectV{ObjectName: nestedParent, VersionID: nullVersionID}},
		}, ObjectOptions{})
		if err := errors.Join(errs...); err != nil {
			t.Fatal(err)
		}
		f.requireGone(t, nestedParent)
		f.requireNested(t)
	})
}

// TestOverwriteKeepsNestedObjects replaces the null version, which removes
// the data directory of the replaced one.
func TestOverwriteKeepsNestedObjects(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		f.putNested(t)
		before := f.tree(t)
		for name, put := range map[string]func(t *testing.T){
			"current format":        func(t *testing.T) { f.put(t, nestedParent, nestedLarge, ObjectOptions{}) },
			"old format":            func(t *testing.T) { f.putOldFormat(t, nestedParent) },
			"legacy data directory": func(t *testing.T) { f.putLegacyDataDir(t, nestedParent) },
		} {
			for _, size := range []int{nestedSmall, nestedLarge} {
				t.Run(fmt.Sprintf("%s by %d bytes", name, size), func(t *testing.T) {
					put(t)
					f.put(t, nestedParent, size, ObjectOptions{})
					f.requireReadable(t, nestedParent, "")
					f.requireNested(t)
					f.requireInTree(t, before)
					// Start over without the parent object.
					for i := range f.dirs {
						if err := removeNestedParent(f.path(i, nestedParent), before, i); err != nil {
							t.Fatal(err)
						}
					}
				})
			}
		}
	})
}

// removeNestedParent removes everything below dir that isn't in before.
func removeNestedParent(dir string, before map[string]string, drive int) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(filepath.Dir(dir), path)
		if err != nil {
			return err
		}
		key := fmt.Sprintf("drive%d:%s", drive, rel)
		if d.IsDir() {
			key += "/"
		}
		if _, ok := before[key]; ok {
			return nil
		}
		if err = os.RemoveAll(path); err == nil && d.IsDir() {
			return fs.SkipDir
		}
		return err
	})
}

// TestDataDirSharedWithNestedObject uses a nested object with the very name of
// a data directory.
func TestDataDirSharedWithNestedObject(t *testing.T) {
	remove := map[string]func(t *testing.T, f *nestedFixture, versionID string){
		"DeleteObject": func(t *testing.T, f *nestedFixture, versionID string) {
			if _, err := f.obj.DeleteObject(t.Context(), nestedBucket, nestedParent, ObjectOptions{VersionID: versionID, Versioned: true}); err != nil {
				t.Fatal(err)
			}
		},
		"DeleteObjects": func(t *testing.T, f *nestedFixture, versionID string) {
			_, errs := f.obj.DeleteObjects(t.Context(), nestedBucket, []ObjectToDelete{{ObjectV: ObjectV{ObjectName: nestedParent, VersionID: versionID}}}, ObjectOptions{Versioned: true})
			if errs[0] != nil {
				t.Fatal(errs[0])
			}
		},
	}
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		for op, del := range remove {
			for _, below := range []string{"", "/x"} {
				t.Run(fmt.Sprintf("%s legacy%s", op, below), func(t *testing.T) {
					nested := "a/legacy" + below
					f.put(t, nested, nestedLarge, ObjectOptions{Versioned: true, UserDefined: nestedRetention()})
					latest := f.putLegacyDataDir(t, nestedParent)
					del(t, f, nullVersionID)
					f.requireReadable(t, nested, "")
					f.requireReadable(t, nestedParent, latest)
					for i := range f.dirs {
						if _, err := os.Stat(f.path(i, nestedParent, legacyDataDir, "part.1")); !os.IsNotExist(err) {
							t.Errorf("drive %d: data of the deleted version is left: %v", i, err)
						}
					}
					del(t, f, latest)
					f.requireGone(t, nestedParent)
					f.requireReadable(t, nested, "")
				})
				t.Run(fmt.Sprintf("%s uuid%s", op, below), func(t *testing.T) {
					vid := f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true}).VersionID
					fi, err := f.drive(0).ReadVersion(t.Context(), "", nestedBucket, nestedParent, vid, ReadOptions{})
					if err != nil {
						t.Fatal(err)
					}
					nested := pathJoin(nestedParent, fi.DataDir) + below
					f.put(t, nested, nestedLarge, ObjectOptions{Versioned: true, UserDefined: nestedRetention()})
					del(t, f, vid)
					f.requireGone(t, nestedParent)
					f.requireReadable(t, nested, "")
				})
			}
		}
	})
}

// TestDataDirSharedWithOldFormatObject covers a directory with the parts of
// two objects, which can't be told apart. Deleting one must not remove the
// parts of the other.
func TestDataDirSharedWithOldFormatObject(t *testing.T) {
	setup := func(t *testing.T) (*nestedFixture, *xlStorage) {
		f := newNestedFixture(t, 1)
		f.putLegacyDataDir(t, nestedParent)
		meta, err := os.ReadFile(f.path(0, nestedParent, xlStorageFormatFile))
		if err != nil {
			t.Fatal(err)
		}
		f.putOldFormat(t, "a/legacy")
		mustWriteNested(t, meta, f.path(0, nestedParent, xlStorageFormatFile))
		mustWriteNested(t, []byte("either"), f.path(0, "a/legacy/part.2"))
		// Uploading the nested object moved the parts of its parent here.
		if err = os.RemoveAll(f.path(0, "a/legacy/legacy")); err != nil {
			t.Fatal(err)
		}
		return f, f.drive(0)
	}
	null := FileInfo{Volume: nestedBucket}
	t.Run("delete parent", func(t *testing.T) {
		for _, metaFile := range []string{xlStorageFormatFileV1, xlStorageFormatFile} {
			f, disk := setup(t)
			if err := os.Rename(f.path(0, "a/legacy/xl.json"), f.path(0, "a/legacy", metaFile)); err != nil {
				t.Fatal(err)
			}
			if err := disk.DeleteVersion(t.Context(), nestedBucket, nestedParent, null, false, DeleteOptions{}); err != nil {
				t.Fatal(err)
			}
			f.requireReadable(t, "a/legacy", "")
			if _, err := os.Stat(f.path(0, "a/legacy/part.2")); err != nil {
				t.Error(err)
			}
		}
	})
	t.Run("delete nested", func(t *testing.T) {
		f, disk := setup(t)
		if err := disk.DeleteVersion(t.Context(), nestedBucket, "a/legacy", null, false, DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		f.requireGone(t, "a/legacy")
		f.requireReadable(t, nestedParent, "")
		for _, part := range []string{"part.1", "part.2"} {
			if _, err := os.Stat(f.path(0, "a/legacy", part)); err != nil {
				t.Error(err)
			}
		}
		// Nothing else needs the parts now.
		if err := disk.DeleteVersion(t.Context(), nestedBucket, nestedParent, null, false, DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(f.path(0, "a/legacy")); !os.IsNotExist(err) {
			t.Errorf("legacy data directory is left: %v", err)
		}
	})
}

// TestHealOutdatedDriveKeepsNestedObjects heals the parent object on a drive
// that lost its data, which used to purge the "legacy" directory.
func TestHealOutdatedDriveKeepsNestedObjects(t *testing.T) {
	f := newNestedFixture(t, 4)
	f.putNested(t)
	vid := f.put(t, nestedParent, nestedLarge, ObjectOptions{Versioned: true}).VersionID
	before := f.tree(t)
	heal := func(t *testing.T) {
		t.Helper()
		if _, err := f.obj.HealObject(t.Context(), nestedBucket, nestedParent, vid, madmin.HealOpts{Remove: true, ScanMode: madmin.HealNormalScan}); err != nil {
			t.Fatal(err)
		}
		f.requireReadable(t, nestedParent, vid)
		f.requireNested(t)
		after := f.tree(t)
		for i := range f.dirs {
			// Healing doesn't restore it byte by byte.
			after[fmt.Sprintf("drive%d:a/xl.meta", i)] = before[fmt.Sprintf("drive%d:a/xl.meta", i)]
		}
		requireNestedTree(t, before, after)
	}
	t.Run("without metadata", func(t *testing.T) {
		if err := os.Remove(f.path(1, nestedParent, xlStorageFormatFile)); err != nil {
			t.Fatal(err)
		}
		heal(t)
	})
	t.Run("without data", func(t *testing.T) {
		fi, err := f.drive(2).ReadVersion(t.Context(), "", nestedBucket, nestedParent, vid, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if err = os.RemoveAll(f.path(2, nestedParent, fi.DataDir)); err != nil {
			t.Fatal(err)
		}
		heal(t)
	})
	t.Run("old format", func(t *testing.T) {
		f := newNestedFixture(t, 4)
		f.putNested(t)
		before := f.tree(t)
		f.putOldFormat(t, nestedParent)
		if err := os.Remove(f.path(1, nestedParent, "part.1")); err != nil {
			t.Fatal(err)
		}
		if _, err := f.obj.HealObject(t.Context(), nestedBucket, nestedParent, "", madmin.HealOpts{Remove: true, ScanMode: madmin.HealNormalScan}); err != nil {
			t.Fatal(err)
		}
		f.requireReadable(t, nestedParent, "")
		f.requireNested(t)
		f.requireInTree(t, before)
	})
}

// TestRenameDataFailureKeepsLegacyData lets an upload fail on a drive with an
// object in the old format.
func TestRenameDataFailureKeepsLegacyData(t *testing.T) {
	for _, lostMeta := range []bool{false, true} {
		t.Run(fmt.Sprintf("without xl.json %v", lostMeta), func(t *testing.T) {
			f := newNestedFixture(t, 1)
			f.putNested(t)
			f.putOldFormat(t, nestedParent)
			before := f.tree(t)
			if lostMeta {
				// The drive has only the parts.
				if err := os.Remove(f.path(0, nestedParent, xlStorageFormatFileV1)); err != nil {
					t.Fatal(err)
				}
				before = f.tree(t)
			} else {
				// This is renamed in any case.
				before["drive0:a/xl.meta"] = before["drive0:a/xl.json"]
				delete(before, "drive0:a/xl.json")
			}
			disk := f.drive(0)
			fi, err := disk.ReadVersion(t.Context(), "", nestedBucket, "a/c/d", "", ReadOptions{})
			if err != nil {
				t.Fatal(err)
			}
			fi.VersionID = ""
			fi.DataDir = orphanUUID1
			fi.Data = nil
			// The source has no data directory.
			if _, err = disk.RenameData(t.Context(), minioMetaTmpBucket, "upload", fi, nestedBucket, nestedParent, RenameOptions{}); err == nil {
				t.Fatal("expected an error")
			}
			f.requireNested(t)
			requireNestedTree(t, before, f.tree(t))
		})
	}
}

// TestRestoreKeepsNestedObject restores a transitioned object, which removes
// the data directory of the transitioned version.
func TestRestoreKeepsNestedObject(t *testing.T) {
	f := newTierExpiryFixture(t, true, "")
	const data = "restored content"
	oi := f.transition(t, f.put(t, data, time.Hour))
	dataDir := f.committed(t).Versions[0].DataDir
	nested := pathJoin(oi.Name, dataDir)
	content := nestedData(nested, nestedLarge)
	if _, err := f.obj.PutObject(t.Context(), oi.Bucket, nested,
		mustGetPutObjReader(t, bytes.NewReader(content), int64(len(content)), "", ""),
		ObjectOptions{Versioned: true, UserDefined: maps.Clone(nestedRetention())}); err != nil {
		t.Fatal(err)
	}
	f.restore(t, oi, 1)
	if got := f.read(t, oi.VersionID); got != data {
		t.Fatalf("restored object has %q", got)
	}
	gr, err := f.obj.GetObjectNInfo(t.Context(), oi.Bucket, nested, nil, http.Header{}, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	defer gr.Close()
	if b, err := io.ReadAll(gr); err != nil || !bytes.Equal(b, content) {
		t.Fatalf("nested object: %d bytes, err %v", len(b), err)
	}
}

// TestForceDeleteOfDataDirNameStaysRecursive verifies that a requested
// recursive delete isn't mistaken for the cleanup of a data directory.
func TestForceDeleteOfDataDirNameStaysRecursive(t *testing.T) {
	forEachNestedLayout(t, func(t *testing.T, f *nestedFixture) {
		before := f.tree(t)
		for _, prefix := range []string{"a/legacy", "a/" + nestedUUID1} {
			f.put(t, prefix, nestedLarge, ObjectOptions{Versioned: true})
			f.put(t, prefix+"/x", nestedLarge, ObjectOptions{Versioned: true})
			if _, err := f.obj.DeleteObject(t.Context(), nestedBucket, prefix, ObjectOptions{DeletePrefix: true}); err != nil {
				t.Fatal(err)
			}
			requireNestedTree(t, before, f.tree(t))
		}
	})
}
