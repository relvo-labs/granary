// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
)

const (
	delAllBucket = "delete-all-bucket"
	delAllObject = "a"
	// delAllUUIDChild is a nested object named like a data directory.
	delAllUUIDChild = delAllObject + "/7b0c2f5e-3f4c-4c5b-9a51-0d5b7f3f9c11"

	delAllSmall = 1 << 10
	delAllLarge = 4 << 20 // never inlined in the layouts used here
)

var delAllOpts = ObjectOptions{DeletePrefix: true, DeletePrefixObject: true}

// delAllNested returns the objects that share the path of delAllObject.
func delAllNested() []string {
	return []string{
		"a/b", "a/c/d", "a/", "ab", "a/part.1",
		"a/legacy", delAllUUIDChild, delAllUUIDChild + "/deep",
	}
}

// delAllFixture is an object layer whose drives can be inspected.
type delAllFixture struct {
	obj  ObjectLayer
	z    *erasureServerPools
	dirs []string
}

// newDelAllFixture starts one pool for each entry of drives.
func newDelAllFixture(t *testing.T, drives ...int) *delAllFixture {
	t.Helper()
	var (
		dirs  []string
		pools EndpointServerPools
	)
	for i, n := range drives {
		d, err := getRandomDisks(n)
		if err != nil {
			t.Fatal(err)
		}
		dirs = append(dirs, d...)
		pools = append(pools, mustGetPoolEndpoints(i, d...)...)
	}
	prev := newObjectLayerFn()
	obj, _, err := initObjectLayer(t.Context(), pools)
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
	if err = obj.MakeBucket(t.Context(), delAllBucket, MakeBucketOptions{VersioningEnabled: true}); err != nil {
		t.Fatal(err)
	}
	f := &delAllFixture{obj: obj, z: obj.(*erasureServerPools), dirs: dirs}
	f.configure(t, versioning.Enabled, "")
	return f
}

func (f *delAllFixture) configure(t *testing.T, state versioning.State, lifecycleXML string) {
	t.Helper()
	meta := newBucketMetadata(delAllBucket)
	meta.versioningConfig.Status = state
	if lifecycleXML != "" {
		lc, err := lifecycle.ParseLifecycleConfig(strings.NewReader(lifecycleXML))
		if err != nil {
			t.Fatal(err)
		}
		meta.lifecycleConfig = lc
	}
	globalBucketMetadataSys.Set(delAllBucket, meta)
}

func delAllData(name string, size int) []byte {
	return bytes.Repeat([]byte(name+"|"), size/(len(name)+1)+1)[:size]
}

type delAllPutter interface {
	PutObject(ctx context.Context, bucket, object string, data *PutObjReader, opts ObjectOptions) (ObjectInfo, error)
}

func delAllPut(t *testing.T, l delAllPutter, name string, size int, opts ObjectOptions) ObjectInfo {
	t.Helper()
	oi, err := l.PutObject(t.Context(), delAllBucket, name,
		mustGetPutObjReader(t, bytes.NewReader(delAllData(name, size)), int64(size), "", ""), opts)
	if err != nil {
		t.Fatalf("put %s: %v", name, err)
	}
	return oi
}

// delAllRetention returns the metadata of an Object Lock protected version.
func delAllRetention() map[string]string {
	return map[string]string{
		"x-amz-object-lock-mode":              "COMPLIANCE",
		"x-amz-object-lock-retain-until-date": amztime.ISO8601Format(UTCNow().Add(24 * time.Hour)),
		"x-amz-object-lock-legal-hold":        "ON",
	}
}

// putNested stores every nested object with a retained version, a delete
// marker on top of it and a current version.
func (f *delAllFixture) putNested(t *testing.T, l delAllPutter) {
	t.Helper()
	for i, name := range delAllNested() {
		size := delAllSmall
		if i%2 == 0 && !HasSuffix(name, SlashSeparator) {
			size = delAllLarge
		}
		if HasSuffix(name, SlashSeparator) {
			size = 0
		}
		if l != nil { // a single pool; the caller of the pool encodes names
			delAllPut(t, l, encodeDirObject(name), size, ObjectOptions{Versioned: true, UserDefined: delAllRetention()})
			continue
		}
		delAllPut(t, f.obj, name, size, ObjectOptions{Versioned: true, UserDefined: delAllRetention()})
		if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, name, ObjectOptions{Versioned: true}); err != nil {
			t.Fatal(err)
		}
		delAllPut(t, f.obj, name, size, ObjectOptions{Versioned: true, UserDefined: delAllRetention()})
	}
}

// tree returns every path below the bucket on every drive with its content.
func (f *delAllFixture) tree(t *testing.T) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for i, dir := range f.dirs {
		root := filepath.Join(dir, delAllBucket)
		if err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			key := fmt.Sprintf("drive%02d:%s", i, rel)
			if d.IsDir() {
				files[key+"/"] = ""
				return nil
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

func requireSameTree(t *testing.T, want, got map[string]string) {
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
		t.Fatalf("unexpected drive content:\n%s", strings.Join(diff, "\n"))
	}
}

// requireNested verifies versions, content and retention through the API.
func (f *delAllFixture) requireNested(t *testing.T, versions int) {
	t.Helper()
	for _, name := range delAllNested() {
		gr, err := f.obj.GetObjectNInfo(t.Context(), delAllBucket, name, nil, http.Header{}, ObjectOptions{Versioned: true})
		if err != nil {
			t.Errorf("get %s: %v", name, err)
			continue
		}
		b, err := io.ReadAll(gr)
		gr.Close()
		if err != nil || !bytes.Equal(b, delAllData(name, len(b))) || int64(len(b)) != gr.ObjInfo.Size {
			t.Errorf("read %s: %d bytes, err %v", name, len(b), err)
		}
		if gr.ObjInfo.NumVersions != versions {
			t.Errorf("%s: expected %d versions, got %d", name, versions, gr.ObjInfo.NumVersions)
		}
		for k := range delAllRetention() {
			if gr.ObjInfo.UserDefined[k] == "" {
				t.Errorf("%s: lost %s", name, k)
			}
		}
	}
}

func (f *delAllFixture) requireGone(t *testing.T, name string) {
	t.Helper()
	if _, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, name, ObjectOptions{}); !isErrObjectNotFound(err) {
		t.Errorf("%s: expected object not found, got %v", name, err)
	}
}

func (f *delAllFixture) deleteAll(t *testing.T, name string) {
	t.Helper()
	if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, name, delAllOpts); err != nil {
		t.Fatalf("delete %s: %v", name, err)
	}
}

func (f *delAllFixture) putMultipart(t *testing.T, name string) {
	t.Helper()
	ctx := t.Context()
	up, err := f.obj.NewMultipartUpload(ctx, delAllBucket, name, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	var parts []CompletePart
	for i, size := range []int{5 << 20, delAllSmall} {
		pi, err := f.obj.PutObjectPart(ctx, delAllBucket, name, up.UploadID, i+1,
			mustGetPutObjReader(t, bytes.NewReader(delAllData(name, size)), int64(size), "", ""), ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		parts = append(parts, CompletePart{PartNumber: pi.PartNumber, ETag: pi.ETag})
	}
	if _, err = f.obj.CompleteMultipartUpload(ctx, delAllBucket, name, up.UploadID, parts, ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
}

// putAllKinds stores versions of every kind for name: null, inlined, on
// drive, multipart, delete marker.
func (f *delAllFixture) putAllKinds(t *testing.T, name string) {
	t.Helper()
	delAllPut(t, f.obj, name, delAllLarge, ObjectOptions{})
	for _, size := range []int{0, delAllSmall, delAllLarge} {
		delAllPut(t, f.obj, name, size, ObjectOptions{Versioned: true})
	}
	f.putMultipart(t, name)
	if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, name, ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
}

// TestDeleteAllVersionsKeepsNestedObjects verifies that deleting all versions
// of one object leaves the drives exactly as they were without that object.
func TestDeleteAllVersionsKeepsNestedObjects(t *testing.T) {
	layouts := []struct {
		name   string
		drives []int
	}{
		{"single drive", []int{1}},
		{"four drives", []int{4}},
		{"two sets", []int{32}},
		{"two pools", []int{4, 4}},
	}
	kinds := []struct {
		name string
		put  func(t *testing.T, f *delAllFixture, name string)
	}{
		{"all kinds of versions", func(t *testing.T, f *delAllFixture, name string) { f.putAllKinds(t, name) }},
		{"many versions", func(t *testing.T, f *delAllFixture, name string) {
			for i := range 60 {
				size := delAllSmall
				if i%6 == 0 {
					size = delAllLarge
				}
				delAllPut(t, f.obj, name, size, ObjectOptions{Versioned: true})
			}
		}},
		{"null version", func(t *testing.T, f *delAllFixture, name string) {
			delAllPut(t, f.obj, name, delAllLarge, ObjectOptions{VersionSuspended: true})
		}},
		{"delete marker only", func(t *testing.T, f *delAllFixture, name string) {
			oi := delAllPut(t, f.obj, name, delAllLarge, ObjectOptions{Versioned: true})
			for _, opts := range []ObjectOptions{{Versioned: true}, {Versioned: true, VersionID: oi.VersionID}} {
				if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, name, opts); err != nil {
					t.Fatal(err)
				}
			}
		}},
		{"missing object", func(*testing.T, *delAllFixture, string) {}},
	}
	for _, layout := range layouts {
		t.Run(layout.name, func(t *testing.T) {
			f := newDelAllFixture(t, layout.drives...)
			f.putNested(t, nil)
			before := f.tree(t)
			// Names without overlap, one of them a directory object, come
			// first, then one that is nested itself.
			for _, name := range []string{"x/y/z", "e/", "a/c", delAllObject} {
				for _, kind := range kinds {
					if name == "e/" && kind.name != "null version" && kind.name != "missing object" {
						continue
					}
					if name != delAllObject && kind.name == "many versions" {
						continue
					}
					t.Run(kind.name+" of "+strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
						kind.put(t, f, name)
						f.deleteAll(t, name)
						f.requireGone(t, name)
						f.requireNested(t, 3)
						requireSameTree(t, before, f.tree(t))
					})
				}
			}
			t.Run("object created first", func(t *testing.T) {
				delAllPut(t, f.obj, "first", delAllLarge, ObjectOptions{Versioned: true})
				delAllPut(t, f.obj, "first/b", delAllLarge, ObjectOptions{Versioned: true})
				f.deleteAll(t, "first")
				f.requireGone(t, "first")
				if _, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, "first/b", ObjectOptions{}); err != nil {
					t.Error(err)
				}
			})
		})
	}
}

// TestDeleteAllVersionsInEveryPool verifies that versions of an object in more
// than one pool are all removed, and nested objects are kept in all of them.
func TestDeleteAllVersionsInEveryPool(t *testing.T) {
	f := newDelAllFixture(t, 4, 4)
	for _, pool := range f.z.serverPools {
		f.putNested(t, pool)
	}
	before := f.tree(t)
	for _, pool := range f.z.serverPools {
		delAllPut(t, pool, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	}
	f.deleteAll(t, delAllObject)
	f.requireGone(t, delAllObject)
	requireSameTree(t, before, f.tree(t))
}

// TestForceDeleteStaysRecursive verifies that a prefix delete, as used by the
// force-delete extension, still removes everything below the prefix.
func TestForceDeleteStaysRecursive(t *testing.T) {
	for _, drives := range [][]int{{1}, {4}, {32}, {4, 4}} {
		t.Run(fmt.Sprint(drives), func(t *testing.T) {
			f := newDelAllFixture(t, drives...)
			f.putNested(t, nil)
			delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
			if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, ObjectOptions{DeletePrefix: true}); err != nil {
				t.Fatal(err)
			}
			for _, name := range append(delAllNested(), delAllObject) {
				switch name {
				case "ab", "a/":
					if _, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, name, ObjectOptions{}); err != nil {
						t.Errorf("%s: %v", name, err)
					}
				default:
					f.requireGone(t, name)
				}
			}
		})
	}
}

// set returns the only erasure set of the first pool.
func (f *delAllFixture) set() *erasureObjects { return f.z.serverPools[0].sets[0] }

// setDisks replaces the drives of the first erasure set.
func (f *delAllFixture) setDisks(disks []StorageAPI) {
	sets := f.z.serverPools[0]
	sets.erasureDisksMu.Lock()
	defer sets.erasureDisksMu.Unlock()
	copy(sets.erasureDisks[0], disks)
}

func (f *delAllFixture) dataDirs(t *testing.T, name string) []string {
	t.Helper()
	raw, err := f.set().getDisks()[0].ReadXL(t.Context(), delAllBucket, name, false)
	if err != nil {
		t.Fatal(err)
	}
	fivs, err := getFileInfoVersions(raw.Buf, delAllBucket, name, false)
	if err != nil {
		t.Fatal(err)
	}
	var dirs []string
	for _, fi := range fivs.Versions {
		if fi.DataDir != "" {
			dirs = append(dirs, fi.DataDir)
		}
	}
	return dirs
}

// TestDeleteAllVersionsKeepsObjectNamedLikeDataDir verifies that an object is
// kept even if its name is that of a data directory of the deleted object.
func TestDeleteAllVersionsKeepsObjectNamedLikeDataDir(t *testing.T) {
	for _, suffix := range []string{"", "/deep"} {
		t.Run("child"+strings.ReplaceAll(suffix, "/", "_"), func(t *testing.T) {
			f := newDelAllFixture(t, 4)
			delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
			dirs := f.dataDirs(t, delAllObject)
			if len(dirs) != 1 {
				t.Fatalf("expected one data directory, got %v", dirs)
			}
			child := delAllObject + "/" + dirs[0] + suffix
			delAllPut(t, f.obj, child, delAllLarge, ObjectOptions{Versioned: true})
			f.deleteAll(t, delAllObject)
			f.requireGone(t, delAllObject)
			gr, err := f.obj.GetObjectNInfo(t.Context(), delAllBucket, child, nil, http.Header{}, ObjectOptions{})
			if err != nil {
				t.Fatal(err)
			}
			defer gr.Close()
			if b, err := io.ReadAll(gr); err != nil || !bytes.Equal(b, delAllData(child, delAllLarge)) {
				t.Fatalf("content of %s changed (err %v)", child, err)
			}
			for path := range f.tree(t) {
				if _, rel, _ := strings.Cut(path, ":"); rel == delAllObject+"/"+dirs[0]+"/part.1" {
					t.Errorf("left over %s", path)
				}
			}
		})
	}
}

// legacyPart doesn't clash with the nested object named part.1.
const legacyPart = "part.7"

// putLegacy stores name in the xl.json format on every drive.
func (f *delAllFixture) putLegacy(t *testing.T, name string) {
	t.Helper()
	for i, dir := range f.dirs {
		meta := &xlMetaV1Object{
			Version: xlMetaVersion101,
			Format:  xlMetaFormat,
			Stat:    StatInfo{Size: 4, ModTime: time.Now().UTC().Truncate(time.Second)},
			Erasure: ErasureInfo{
				Algorithm: erasureAlgorithm, DataBlocks: 2, ParityBlocks: 2, BlockSize: blockSizeV1,
				Index: i + 1, Distribution: []int{1, 2, 3, 4},
			},
			Meta:  map[string]string{"etag": "x"},
			Parts: []ObjectPartInfo{{Number: 7, Size: 4, ActualSize: 4}},
		}
		b, err := json.Marshal(meta)
		if err != nil {
			t.Fatal(err)
		}
		d := filepath.Join(dir, delAllBucket, name)
		if err = os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		for file, content := range map[string][]byte{xlStorageFormatFileV1: b, legacyPart: []byte("data")} {
			if err = os.WriteFile(filepath.Join(d, file), content, 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestDeleteAllVersionsLegacyFormat covers objects written before xl.meta,
// untouched as well as converted by a later upload.
func TestDeleteAllVersionsLegacyFormat(t *testing.T) {
	setup := func(t *testing.T) (*delAllFixture, map[string]string) {
		f := newDelAllFixture(t, 4)
		for _, disk := range f.set().getDisks() {
			s := disk.(*xlStorageDiskIDCheck).storage
			s.Lock()
			s.formatLegacy = true
			s.Unlock()
		}
		f.putNested(t, nil)
		return f, f.tree(t)
	}
	t.Run("xl.json", func(t *testing.T) {
		f, before := setup(t)
		f.putLegacy(t, delAllObject)
		if _, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{}); err != nil {
			t.Fatalf("legacy object isn't recognized: %v", err)
		}
		f.deleteAll(t, delAllObject)
		f.requireGone(t, delAllObject)
		f.requireNested(t, 3)
		requireSameTree(t, before, f.tree(t))
	})
	t.Run("converted", func(t *testing.T) {
		f, before := setup(t)
		f.putLegacy(t, delAllObject)
		delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
		f.deleteAll(t, delAllObject)
		f.requireGone(t, delAllObject)
		f.requireNested(t, 3)
		requireSameTree(t, before, f.tree(t))
	})
	t.Run("legacy data directory", func(t *testing.T) {
		// Drives without xl.json have their parts moved to a/legacy, the
		// directory of the nested object of that name.
		f, before := setup(t)
		f.putLegacy(t, delAllObject)
		for _, dir := range f.dirs[2:] {
			if err := os.Remove(filepath.Join(dir, delAllBucket, delAllObject, xlStorageFormatFileV1)); err != nil {
				t.Fatal(err)
			}
		}
		delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
		if _, err := os.Stat(filepath.Join(f.dirs[3], delAllBucket, delAllObject, legacyDataDir, legacyPart)); err != nil {
			t.Fatal(err)
		}
		f.deleteAll(t, delAllObject)
		f.requireGone(t, delAllObject)
		f.requireNested(t, 3)
		requireSameTree(t, before, f.tree(t))
	})
}

// TestDeleteAllVersionsDriveFailures verifies that a drive that missed the
// delete converges through healing, and that a delete without write quorum
// removes nothing.
func TestDeleteAllVersionsDriveFailures(t *testing.T) {
	setup := func(t *testing.T) (*delAllFixture, []StorageAPI, map[string]string, []string) {
		f := newDelAllFixture(t, 4)
		f.putNested(t, nil)
		before := f.tree(t)
		var versions []string
		for _, size := range []int{delAllSmall, delAllLarge} {
			versions = append(versions, delAllPut(t, f.obj, delAllObject, size, ObjectOptions{Versioned: true}).VersionID)
		}
		return f, slices.Clone(f.set().getDisks()), before, versions
	}
	healed := func(t *testing.T, f *delAllFixture, before map[string]string, versions []string) {
		t.Helper()
		for _, v := range versions {
			f.obj.HealObject(t.Context(), delAllBucket, delAllObject, v, madmin.HealOpts{Remove: true, ScanMode: madmin.HealNormalScan})
		}
		f.requireGone(t, delAllObject)
		f.requireNested(t, 3)
		requireSameTree(t, before, f.tree(t))
	}

	t.Run("offline drive returns", func(t *testing.T) {
		f, disks, before, versions := setup(t)
		offline := slices.Clone(disks)
		offline[1] = nil
		f.setDisks(offline)
		f.deleteAll(t, delAllObject)
		f.requireGone(t, delAllObject)
		f.setDisks(disks)
		healed(t, f, before, versions)
	})
	t.Run("offline drive returns and delete is repeated", func(t *testing.T) {
		f, disks, before, _ := setup(t)
		offline := slices.Clone(disks)
		offline[1] = nil
		f.setDisks(offline)
		f.deleteAll(t, delAllObject)
		f.setDisks(disks)
		f.deleteAll(t, delAllObject)
		healed(t, f, before, nil)
	})
	t.Run("no write quorum", func(t *testing.T) {
		f, disks, before, versions := setup(t)
		all := f.tree(t)
		offline := slices.Clone(disks)
		offline[1], offline[2] = nil, nil
		f.setDisks(offline)
		if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts); !isErrWriteQuorum(err) {
			t.Errorf("expected a write quorum error, got %v", err)
		}
		f.setDisks(disks)
		requireSameTree(t, all, f.tree(t))
		f.deleteAll(t, delAllObject)
		healed(t, f, before, versions)
	})
	t.Run("metadata delete fails on one drive", func(t *testing.T) {
		f, disks, before, versions := setup(t)
		faulty := slices.Clone(disks)
		faulty[2] = &delAllFaultyDisk{StorageAPI: disks[2]}
		f.setDisks(faulty)
		f.deleteAll(t, delAllObject)
		f.setDisks(disks)
		healed(t, f, before, versions)
	})
	t.Run("interrupted on every drive", func(t *testing.T) {
		f, disks, before, _ := setup(t)
		faulty := slices.Clone(disks)
		for i := range faulty {
			faulty[i] = &delAllFaultyDisk{StorageAPI: disks[i]}
		}
		f.setDisks(faulty)
		if _, err := f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts); err == nil {
			t.Error("expected an error")
		}
		f.setDisks(disks)
		f.deleteAll(t, delAllObject)
		healed(t, f, before, nil)
	})
}

// delAllFaultyDisk fails to remove xl.meta files.
type delAllFaultyDisk struct{ StorageAPI }

func (d *delAllFaultyDisk) Delete(ctx context.Context, volume, path string, opts DeleteOptions) error {
	if path == delAllObject || HasSuffix(path, xlStorageFormatFile) {
		return errFileAccessDenied
	}
	return d.StorageAPI.Delete(ctx, volume, path, opts)
}

// TestDeleteAllVersionsInconsistentDrives verifies that nothing of the object
// remains on drives that disagree about it.
func TestDeleteAllVersionsInconsistentDrives(t *testing.T) {
	stray := uuid.NewString()
	testCases := []struct {
		name   string
		damage func(t *testing.T, dir string)
	}{
		{"xl.meta missing", func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, xlStorageFormatFile)); err != nil {
				t.Fatal(err)
			}
		}},
		{"xl.meta truncated", func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, xlStorageFormatFile), 40); err != nil {
				t.Fatal(err)
			}
		}},
		{"xl.meta empty", func(t *testing.T, dir string) {
			if err := os.Truncate(filepath.Join(dir, xlStorageFormatFile), 0); err != nil {
				t.Fatal(err)
			}
		}},
		{"xl.meta garbage", func(t *testing.T, dir string) {
			if err := os.WriteFile(filepath.Join(dir, xlStorageFormatFile), []byte("garbage"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
		{"unreferenced data directory", func(t *testing.T, dir string) {
			if err := os.Mkdir(filepath.Join(dir, stray), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, stray, "part.1"), []byte("stray"), 0o644); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, tc := range testCases {
		for _, drives := range []int{1, 4} { // broken on all drives or on one of them
			t.Run(fmt.Sprintf("%s on one of %d", tc.name, drives), func(t *testing.T) {
				f := newDelAllFixture(t, drives)
				f.putNested(t, nil)
				before := f.tree(t)
				f.putAllKinds(t, delAllObject)
				tc.damage(t, filepath.Join(f.dirs[0], delAllBucket, delAllObject))
				f.deleteAll(t, delAllObject)
				f.requireNested(t, 3)
				requireSameTree(t, before, f.tree(t))
			})
		}
	}
}

// TestDeleteAllVersionsTiered verifies that the remote object is left alone
// and no free version is added: data movement deletes the source after its
// remote object is referred to by the destination pool.
func TestDeleteAllVersionsTiered(t *testing.T) {
	f := newTierExpiryFixture(t, true, "")
	oi := f.transition(t, f.put(t, "transitioned", 72*time.Hour))
	f.put(t, "current", time.Hour)
	child := tierExpiryTestObject + "/b"
	if _, err := f.obj.PutObject(t.Context(), tierExpiryTestBucket, child,
		mustGetPutObjReader(t, strings.NewReader("x"), 1, "", ""), ObjectOptions{Versioned: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.obj.DeleteObject(t.Context(), tierExpiryTestBucket, tierExpiryTestObject, delAllOpts); err != nil {
		t.Fatal(err)
	}
	f.assertCommitted(t, 0, 0)
	f.assertRemoteUntouched(t, oi.TransitionedObject.Name)
	if _, err := f.obj.GetObjectInfo(t.Context(), tierExpiryTestBucket, child, ObjectOptions{}); err != nil {
		t.Error(err)
	}
}

// TestLifecycleDeleteAllVersionsKeepsNestedObjects runs the lifecycle action
// that expires all versions of an object.
func TestLifecycleDeleteAllVersionsKeepsNestedObjects(t *testing.T) {
	f := newDelAllFixture(t, 4)
	f.configure(t, versioning.Enabled, `<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status><Filter></Filter><Expiration><Days>1</Days><ExpiredObjectAllVersions>true</ExpiredObjectAllVersions></Expiration></Rule></LifecycleConfiguration>`)
	f.putNested(t, nil)
	before := f.tree(t)
	for range 3 {
		delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true, MTime: UTCNow().Add(-72 * time.Hour)})
	}
	oi, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	lc, err := globalLifecycleSys.Get(delAllBucket)
	if err != nil {
		t.Fatal(err)
	}
	ev := lc.Eval(oi.ToLifecycleOpts())
	if ev.Action != lifecycle.DeleteAllVersionsAction {
		t.Fatalf("unexpected lifecycle action %v", ev.Action)
	}
	if !applyExpiryOnNonTransitionedObjects(t.Context(), f.obj, oi, ev, lcEventSrc_Scanner) {
		t.Fatal("expected the object to expire")
	}
	f.requireGone(t, delAllObject)
	f.requireNested(t, 3)
	requireSameTree(t, before, f.tree(t))
}

// TestBatchExpireAllVersionsKeepsNestedObjects runs a batch expiration that
// retains no versions of the object and doesn't match the nested ones.
func TestBatchExpireAllVersionsKeepsNestedObjects(t *testing.T) {
	f := newDelAllFixture(t, 4)
	if err := newTestConfig(globalMinioDefaultRegion, f.obj); err != nil {
		t.Fatal(err)
	}
	prev := globalBatchJobsMetrics.metrics
	t.Cleanup(func() { globalBatchJobsMetrics.metrics = prev })
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
	f.putNested(t, nil)
	before := f.tree(t)
	for range 3 {
		delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	}
	job := BatchJobRequest{
		ID: "p209", User: "test", Started: time.Now(),
		Expire: &BatchJobExpire{
			APIVersion: batchExpireAPIVersion,
			Bucket:     delAllBucket,
			Rules: []BatchJobExpireFilter{{
				Type: BatchJobExpireObject, Name: delAllObject,
				Purge: BatchJobExpirePurge{RetainVersions: 0},
			}},
		},
	}
	if err := job.Expire.Start(t.Context(), f.obj, job); err != nil {
		t.Fatal(err)
	}
	f.requireGone(t, delAllObject)
	f.requireNested(t, 3)
	requireSameTree(t, before, f.tree(t))
}

// requireMoved verifies that all test objects are readable and that the source
// pool doesn't store anything for them.
func (f *delAllFixture) requireMoved(t *testing.T) {
	t.Helper()
	f.requireNested(t, 1)
	if _, err := f.obj.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{}); err != nil {
		t.Error(err)
	}
	for path := range f.tree(t) {
		var drive int
		if _, err := fmt.Sscanf(path, "drive%d:", &drive); err != nil {
			t.Fatal(err)
		}
		if drive < 4 && !HasSuffix(path, ":./") {
			t.Errorf("left in the source pool: %s", path)
		}
	}
}

// TestDecommissionKeepsNestedObjects decommissions a pool with nested objects.
// Listing an erasure set doesn't descend into an object, so objects nested
// below another object of the same set are only seen once that one has moved.
// Until then the decommission must not be reported as complete.
func TestDecommissionKeepsNestedObjects(t *testing.T) {
	f := newDelAllFixture(t, 4, 4)
	f.putNested(t, f.z.serverPools[0])
	delAllPut(t, f.z.serverPools[0], delAllObject, delAllLarge, ObjectOptions{Versioned: true})

	const maxRuns = 4
	for run := 1; ; run++ {
		if err := f.z.StartDecommission(t.Context(), 0); err != nil {
			t.Fatal(err)
		}
		f.z.doDecommissionInRoutine(t.Context(), 0)
		f.requireNested(t, 1) // readable throughout
		f.z.poolMetaMutex.RLock()
		info := *f.z.poolMeta.Pools[0].Decommission
		f.z.poolMetaMutex.RUnlock()
		t.Logf("run %d: complete=%v failed=%v moved=%d", run, info.Complete, info.Failed, info.ItemsDecommissioned)
		if info.Complete {
			break
		}
		if run == maxRuns {
			t.Fatal("decommission doesn't complete")
		}
	}
	f.requireMoved(t)
}

// TestRebalanceKeepsNestedObjects rebalances a bucket with nested objects.
func TestRebalanceKeepsNestedObjects(t *testing.T) {
	f := newDelAllFixture(t, 4, 4)
	f.putNested(t, f.z.serverPools[0])
	delAllPut(t, f.z.serverPools[0], delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	f.z.rebalMu.Lock()
	f.z.rebalMeta = &rebalanceMeta{
		PercentFreeGoal: 10, // never reached
		PoolStats: []*rebalanceStats{
			{Participating: true, InitCapacity: 1 << 40, Info: rebalanceInfo{Status: rebalStarted}},
			{InitCapacity: 1 << 40},
		},
	}
	f.z.rebalMu.Unlock()

	for run := 1; run <= 3; run++ {
		if err := f.z.rebalanceBucket(t.Context(), delAllBucket, 0); err != nil {
			t.Fatal(err)
		}
		f.requireNested(t, 1)
		t.Logf("run %d: %d files and directories in total", run, len(f.tree(t)))
	}
	f.requireMoved(t)
}

// TestDeleteAllVersionsStorageCalls runs the delete against a local drive and
// one behind the storage REST client, also with metadata that isn't trusted.
func TestDeleteAllVersionsStorageCalls(t *testing.T) {
	forEachDerivedConfinementDisk(t, func(t *testing.T, d derivedConfinementDisk) {
		bucket := gridConfinementBucket
		er := erasureObjects{getDisks: func() []StorageAPI { return []StorageAPI{d.disk} }}
		dir := filepath.Join(d.drive, bucket, delAllObject)
		nested := map[string][]byte{
			filepath.Join(dir, "b", xlStorageFormatFile):                []byte("b"),
			filepath.Join(dir, legacyDataDir, xlStorageFormatFile):      []byte("legacy"),
			filepath.Join(dir, uuid.NewString(), xlStorageFormatFile):   []byte("uuid"),
			filepath.Join(dir, uuid.NewString(), "c", "xl.meta"):        []byte("deep"),
			filepath.Join(dir, uuid.NewString(), xlStorageFormatFileV1): []byte("v1"),
		}
		reset := func(t *testing.T) {
			t.Helper()
			if err := os.RemoveAll(dir); err != nil {
				t.Fatal(err)
			}
			for file, b := range nested {
				derivedMustWrite(t, file, b)
			}
		}
		remains := func(t *testing.T) (files []string) {
			t.Helper()
			if err := filepath.WalkDir(dir, func(path string, de fs.DirEntry, err error) error {
				if err != nil || de.IsDir() {
					return err
				}
				files = append(files, path)
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			return files
		}
		requireNested := func(t *testing.T) {
			t.Helper()
			want := slices.Sorted(maps.Keys(nested))
			if got := remains(t); !slices.Equal(got, want) {
				t.Errorf("expected files %v, got %v", want, got)
			}
		}

		t.Run("versions", func(t *testing.T) {
			reset(t)
			var xl xlMetaV2
			for i := range 50 {
				fi := FileInfo{
					Volume: bucket, Name: delAllObject, VersionID: uuid.NewString(), DataDir: uuid.NewString(),
					ModTime: UTCNow().Add(time.Duration(i) * time.Second), Size: 1,
					Erasure:  derivedLegacyObject("").Erasure,
					Parts:    []ObjectPartInfo{{Number: 1, Size: 1, ActualSize: 1}},
					Metadata: map[string]string{},
				}
				if err := xl.AddVersion(fi); err != nil {
					t.Fatal(err)
				}
				derivedMustWrite(t, filepath.Join(dir, fi.DataDir, "part.1"), []byte("x"))
			}
			buf, err := xl.AppendTo(nil)
			if err != nil {
				t.Fatal(err)
			}
			derivedMustWrite(t, filepath.Join(dir, xlStorageFormatFile), buf)
			if err = er.deleteAllVersions(t.Context(), bucket, delAllObject); err != nil {
				t.Fatal(err)
			}
			requireNested(t)
		})
		for name, meta := range map[string]func(t *testing.T, dataDir string) []byte{
			"legacy version with a foreign data directory": poisonedLegacyXL2,
			"legacy JSON with a foreign data directory":    poisonedLegacyJSON,
			"garbage": func(*testing.T, string) []byte { return []byte("garbage") },
		} {
			t.Run(name, func(t *testing.T) {
				reset(t)
				victim := derivedVictim(t, d.root)
				derivedMustWrite(t, filepath.Join(dir, xlStorageFormatFile), meta(t, "../../../"+victim))
				if err := er.deleteAllVersions(t.Context(), bucket, delAllObject); err != nil {
					t.Fatal(err)
				}
				requireNested(t)
				requireDerivedVictimIntact(t, d.root, victim, name)
			})
		}
		t.Run("missing", func(t *testing.T) {
			if err := er.deleteAllVersions(t.Context(), bucket, "missing/object"); err != nil {
				t.Errorf("missing object: %v", err)
			}
			if err := er.deleteAllVersions(t.Context(), "missing-bucket", delAllObject); err == nil {
				t.Error("missing bucket: expected an error")
			}
		})
	})
}
