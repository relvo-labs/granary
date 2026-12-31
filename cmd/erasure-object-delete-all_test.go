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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	xnet "github.com/minio/pkg/v3/net"
	"github.com/relvo-labs/granary/internal/amztime"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config/drive"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/grid"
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
	// Don't depend on the parity that other tests have set.
	sc, err := storageclass.LookupConfig(nil, drives[0])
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

// setLegacyFormat makes the drives look for objects in the xl.json format.
func (f *delAllFixture) setLegacyFormat() {
	for _, disk := range f.set().getDisks() {
		s := disk.(*xlStorageDiskIDCheck).storage
		s.Lock()
		s.formatLegacy = true
		s.Unlock()
	}
}

// TestDeleteAllVersionsLegacyFormat covers objects written before xl.meta,
// untouched as well as converted by a later upload.
func TestDeleteAllVersionsLegacyFormat(t *testing.T) {
	setup := func(t *testing.T) (*delAllFixture, map[string]string) {
		f := newDelAllFixture(t, 4)
		f.setLegacyFormat()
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
		// directory of the nested object of that name. The metadata of these
		// drives doesn't refer to them, so they have to be left there.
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
		after := f.tree(t)
		for _, drive := range []string{"drive02:", "drive03:"} {
			path := drive + delAllObject + "/" + legacyDataDir + "/" + legacyPart
			if _, ok := after[path]; !ok {
				t.Errorf("removed %s", path)
			}
			delete(after, path)
		}
		requireSameTree(t, before, after)
	})
}

// TestDeleteAllVersionsOfflineDrive verifies that a drive that missed the
// delete converges through healing or by repeating it.
func TestDeleteAllVersionsOfflineDrive(t *testing.T) {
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
}

// TestDeleteAllVersionsInconsistentDrives verifies that an object is deleted if
// a drive disagrees about it. Data directories that the metadata of that drive
// doesn't refer to may belong to another object, so they are left there.
func TestDeleteAllVersionsInconsistentDrives(t *testing.T) {
	stray := uuid.NewString()
	testCases := []struct {
		name   string
		damage func(t *testing.T, dir string)
	}{
		{"nothing", func(*testing.T, string) {}},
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
				keep := []string{stray}
				if strings.HasPrefix(tc.name, "xl.meta") {
					keep = f.dataDirs(t, delAllObject)
				}
				tc.damage(t, filepath.Join(f.dirs[0], delAllBucket, delAllObject))
				f.deleteAll(t, delAllObject)
				f.requireGone(t, delAllObject)
				f.requireNested(t, 3)
				after := f.tree(t)
				for _, dir := range keep {
					prefix := "drive00:" + delAllObject + "/" + dir + "/"
					maps.DeleteFunc(after, func(path, _ string) bool { return strings.HasPrefix(path, prefix) })
				}
				requireSameTree(t, before, after)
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
	f.putNested(t, nil)
	before := f.tree(t)
	for range 3 {
		delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	}
	ri := f.batchExpire(t)
	if !ri.Complete || ri.Failed {
		t.Errorf("unexpected result of the job: %+v", ri)
	}
	f.requireGone(t, delAllObject)
	f.requireNested(t, 3)
	requireSameTree(t, before, f.tree(t))
}

// batchExpire runs a batch job that expires all versions of delAllObject.
func (f *delAllFixture) batchExpire(t *testing.T) *batchJobInfo {
	t.Helper()
	prev := globalBatchJobsMetrics.metrics
	t.Cleanup(func() { globalBatchJobsMetrics.metrics = prev })
	globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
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
	return globalBatchJobsMetrics.metrics[job.ID]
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
		// The metadata of the bucket is in a random pool. Removing the last
		// file from .minio.sys/buckets removes that directory as well, and a
		// decommission can't be started without it. Starting the server
		// creates it again.
		for _, d := range f.z.serverPools[0].sets[0].getDisks() {
			if err := d.MakeVol(t.Context(), dataUsageBucket); err != nil && !errors.Is(err, errVolumeExists) {
				t.Fatal(err)
			}
		}
	}
	f.requireMoved(t)
}

// rebalance starts a rebalance of the first pool like the admin API does, waits
// for it to end and returns the stats of that pool.
func (f *delAllFixture) rebalance(t *testing.T) rebalanceStats {
	t.Helper()
	if f.z.IsRebalanceStarted(t.Context()) {
		t.Fatal("a rebalance is already started")
	}
	if _, err := f.z.initRebalanceMeta(t.Context(), []string{delAllBucket}); err != nil {
		t.Fatal(err)
	}
	// All pools are on the same file system here, so choose the pool to empty.
	f.z.rebalMu.Lock()
	f.z.rebalMeta.PercentFreeGoal = 10 // never reached
	for i, ps := range f.z.rebalMeta.PoolStats {
		ps.InitFreeSpace, ps.InitCapacity = 0, 1<<40
		ps.Participating, ps.Info = i == 0, rebalanceInfo{}
		if i == 0 {
			ps.Info = rebalanceInfo{StartTime: time.Now(), Status: rebalStarted}
		}
	}
	err := f.z.rebalMeta.save(t.Context(), f.z.serverPools[0])
	f.z.rebalMu.Unlock()
	if err != nil {
		t.Fatal(err)
	}
	prev := globalEndpoints
	defer func() { globalEndpoints = prev }()
	globalEndpoints = mustGetPoolEndpoints(0, f.dirs[:4]...)
	globalEndpoints = append(globalEndpoints, mustGetPoolEndpoints(1, f.dirs[4:]...)...)
	f.z.StartRebalance()

	// The status is final once it has been saved.
	for deadline := time.Now().Add(time.Minute); time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		var saved rebalanceMeta
		if err := saved.load(t.Context(), f.z.serverPools[0]); err == nil && saved.PoolStats[0].Info.Status != rebalStarted {
			return *saved.PoolStats[0]
		}
	}
	t.Fatal("rebalance doesn't end")
	return rebalanceStats{}
}

// TestRebalanceKeepsNestedObjects rebalances a bucket with nested objects. As
// listing doesn't descend into an object, objects nested below another one in
// the same erasure set can remain in the source pool. They stay readable, and
// are moved the next time.
func TestRebalanceKeepsNestedObjects(t *testing.T) {
	f := newDelAllFixture(t, 4, 4)
	f.putNested(t, f.z.serverPools[0])
	delAllPut(t, f.z.serverPools[0], delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	for run := 1; run <= 3; run++ {
		stats := f.rebalance(t)
		if stats.Info.Status != rebalCompleted {
			t.Errorf("run %d: unexpected status %v", run, stats.Info.Status)
		}
		f.requireNested(t, 1)
		var left int
		for _, name := range append(delAllNested(), delAllObject) {
			if _, err := f.z.serverPools[0].GetObjectInfo(t.Context(), delAllBucket, encodeDirObject(name), ObjectOptions{}); err == nil {
				left++
			}
		}
		t.Logf("run %d: status %v, %d objects moved, %d left in the source pool", run, stats.Info.Status, stats.NumObjects, left)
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

// putVersions stores versions of delAllObject and returns their size by ID.
func (f *delAllFixture) putVersions(t *testing.T) map[string]int {
	t.Helper()
	versions := make(map[string]int)
	for _, size := range []int{delAllSmall, delAllLarge, delAllLarge + 1} {
		versions[delAllPut(t, f.obj, delAllObject, size, ObjectOptions{Versioned: true}).VersionID] = size
	}
	return versions
}

func (f *delAllFixture) requireReadable(t *testing.T, name string, versions map[string]int) {
	t.Helper()
	for versionID, size := range versions {
		gr, err := f.obj.GetObjectNInfo(t.Context(), delAllBucket, name, nil, http.Header{}, ObjectOptions{Versioned: true, VersionID: versionID})
		if err != nil {
			t.Errorf("get %s (%s): %v", name, versionID, err)
			continue
		}
		b, err := io.ReadAll(gr)
		gr.Close()
		if err != nil || !bytes.Equal(b, delAllData(name, size)) {
			t.Errorf("read %s (%s): %d bytes, err %v", name, versionID, len(b), err)
		}
	}
}

// putLegacyAt stores a readable object in the xl.json format, with its metadata
// in the file metaFile.
func (f *delAllFixture) putLegacyAt(t *testing.T, name, metaFile string) {
	t.Helper()
	const tmp = "tmp-legacy"
	oi, err := f.obj.PutObject(t.Context(), delAllBucket, tmp,
		mustGetPutObjReader(t, bytes.NewReader(delAllData(name, delAllLarge)), delAllLarge, "", ""), ObjectOptions{})
	if err != nil {
		t.Fatal(err)
	}
	for i, disk := range f.set().getDisks() {
		fi, err := disk.ReadVersion(t.Context(), "", delAllBucket, tmp, "", ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		b, err := json.Marshal(&xlMetaV1Object{
			Version: xlMetaVersion101, Format: xlMetaFormat, Stat: StatInfo{Size: fi.Size, ModTime: fi.ModTime},
			Erasure: fi.Erasure, Meta: map[string]string{"etag": oi.ETag}, Parts: fi.Parts,
		})
		if err != nil {
			t.Fatal(err)
		}
		part, err := os.ReadFile(filepath.Join(f.dirs[i], delAllBucket, tmp, fi.DataDir, "part.1"))
		if err != nil {
			t.Fatal(err)
		}
		derivedMustWrite(t, filepath.Join(f.dirs[i], delAllBucket, name, metaFile), b)
		derivedMustWrite(t, filepath.Join(f.dirs[i], delAllBucket, name, "part.1"), part)
	}
	if _, err = f.obj.DeleteObject(t.Context(), delAllBucket, tmp, ObjectOptions{}); err != nil {
		t.Fatal(err)
	}
}

// TestDeleteAllVersionsKeepsLegacyNestedObject deletes an object whose data is
// in a/legacy, where the object a/legacy has its parts too, being in the old
// format itself. Its metadata may have been renamed to xl.meta already, or be
// corrupted, so that nobody knows whose parts these are.
func TestDeleteAllVersionsKeepsLegacyNestedObject(t *testing.T) {
	for _, name := range []string{xlStorageFormatFileV1, xlStorageFormatFile, "corrupted"} {
		t.Run(name, func(t *testing.T) {
			metaFile := name
			if name == "corrupted" {
				metaFile = xlStorageFormatFile
			}
			f := newDelAllFixture(t, 4)
			f.setLegacyFormat()
			f.putLegacy(t, delAllObject)
			for _, dir := range f.dirs {
				if err := os.Remove(filepath.Join(dir, delAllBucket, delAllObject, xlStorageFormatFileV1)); err != nil {
					t.Fatal(err)
				}
			}
			delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
			// Refer to the parts moved to a/legacy.
			for _, dir := range f.dirs {
				path := filepath.Join(dir, delAllBucket, delAllObject, xlStorageFormatFile)
				buf, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				var xl xlMetaV2
				if err = xl.Load(buf); err != nil {
					t.Fatal(err)
				}
				if err = xl.AddLegacy(derivedLegacyObject(legacyDataDir)); err != nil {
					t.Fatal(err)
				}
				if buf, err = xl.AppendTo(nil); err != nil {
					t.Fatal(err)
				}
				derivedMustWrite(t, path, buf)
			}
			const nested = delAllObject + "/" + legacyDataDir
			f.putLegacyAt(t, nested, metaFile)
			f.requireReadable(t, nested, map[string]int{"": delAllLarge})
			if name == "corrupted" {
				for _, dir := range f.dirs {
					derivedMustWrite(t, filepath.Join(dir, delAllBucket, nested, metaFile), []byte("garbage"))
				}
			}
			f.deleteAll(t, delAllObject)
			f.requireGone(t, delAllObject)
			if name != "corrupted" {
				f.requireReadable(t, nested, map[string]int{"": delAllLarge})
			}
			for _, dir := range f.dirs {
				if _, err := os.Stat(filepath.Join(dir, delAllBucket, nested, "part.1")); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// delAllRacingDisk stores a nested object between two storage calls.
type delAllRacingDisk struct {
	StorageAPI
	dir  string // directory whose listing is followed by race
	race func()
}

func (d *delAllRacingDisk) ListDir(ctx context.Context, origvolume, volume, dirPath string, count int) ([]string, error) {
	entries, err := d.StorageAPI.ListDir(ctx, origvolume, volume, dirPath, count)
	if dirPath == d.dir {
		d.race()
	}
	return entries, err
}

// TestDeleteAllVersionsConcurrentNestedWrite stores an object named like a data
// directory after that directory was listed and before it is removed.
func TestDeleteAllVersionsConcurrentNestedWrite(t *testing.T) {
	f := newDelAllFixture(t, 1)
	delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
	nested := delAllObject + "/" + f.dataDirs(t, delAllObject)[0]
	var versionID string
	f.setDisks([]StorageAPI{&delAllRacingDisk{
		StorageAPI: f.set().getDisks()[0],
		dir:        nested,
		race: func() {
			if versionID == "" {
				versionID = delAllPut(t, f.obj, nested, delAllLarge, ObjectOptions{Versioned: true}).VersionID
			}
		},
	}})
	f.deleteAll(t, delAllObject)
	f.requireGone(t, delAllObject)
	if versionID == "" {
		t.Fatal("the data directory wasn't listed")
	}
	f.requireReadable(t, nested, map[string]int{versionID: delAllLarge})
}

// TestDeleteUserDegradedPool deletes an IAM user while one of two pools has no
// write quorum. Files in .minio.sys are deleted from the drives that are online
// regardless of quorum, so that the other servers are told to forget the user.
func TestDeleteUserDegradedPool(t *testing.T) {
	for _, withFile := range []bool{false, true} {
		t.Run(fmt.Sprintf("pool has the user %v", withFile), func(t *testing.T) {
			const accessKey = "p209-test-user"
			f := newDelAllFixture(t, 4, 4)
			if err := newTestConfig(globalMinioDefaultRegion, f.obj); err != nil {
				t.Fatal(err)
			}
			prevIAM, prevNotify := globalIAMSys, globalNotificationSys
			t.Cleanup(func() { globalIAMSys, globalNotificationSys = prevIAM, prevNotify })
			globalIAMSys, globalNotificationSys = NewIAMSys(), &NotificationSys{}
			globalIAMSys.Init(t.Context(), f.obj, nil, time.Hour)
			if _, err := globalIAMSys.CreateUser(t.Context(), accessKey, madmin.AddOrUpdateUserReq{
				SecretKey: "p209-test-secret", Status: madmin.AccountEnabled,
			}); err != nil {
				t.Fatal(err)
			}

			// The other server is only asked to forget the user.
			tg, err := grid.SetupTestGrid(2)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(tg.Cleanup)
			told := make(chan string, 1)
			if err = deleteUserRPC.Register(tg.Managers[1], func(mss *grid.MSS) (grid.NoPayload, *grid.RemoteErr) {
				told <- mss.Get(peerRESTUser)
				return grid.NewNPErr(nil)
			}); err != nil {
				t.Fatal(err)
			}
			host, err := xnet.ParseHost(strings.TrimPrefix(tg.Hosts[1], "http://"))
			if err != nil {
				t.Fatal(err)
			}
			globalNotificationSys.peerClients = []*peerRESTClient{{
				host:     host,
				gridConn: func() *grid.Connection { return tg.Managers[0].Connection(tg.Hosts[1]) },
			}}

			identity := func(drive int) bool {
				_, err := os.Stat(filepath.Join(f.dirs[drive], minioMetaBucket, getUserIdentityPath(accessKey, regUser), xlStorageFormatFile))
				return err == nil
			}
			degraded := 0
			if identity(0) != withFile {
				degraded = 1
			}
			sets := f.z.serverPools[degraded]
			sets.erasureDisksMu.Lock()
			clear(sets.erasureDisks[0][:2])
			sets.erasureDisksMu.Unlock()

			if err = globalIAMSys.DeleteUser(t.Context(), accessKey, true); err != nil {
				t.Errorf("delete user: %v", err)
			}
			select {
			case got := <-told:
				if got != accessKey {
					t.Errorf("unexpected user %q", got)
				}
			default:
				t.Error("the other server wasn't told")
			}
			if _, ok := globalIAMSys.GetUser(t.Context(), accessKey); ok {
				t.Error("the user still exists")
			}
			for drive := range f.dirs {
				offline := withFile && drive/4 == degraded && drive%4 < 2
				if identity(drive) != offline {
					t.Errorf("drive %d: has the user: %v", drive, !offline)
				}
			}
		})
	}
}

// delAllHookDisk calls hook for every change to the test bucket. It runs do to
// apply the change. Changes that move files to or from the temporary directory
// are "stage" and "restore".
type delAllHookDisk struct {
	StorageAPI
	hook func(op, path string, do func() error) error
}

func (d *delAllHookDisk) Delete(ctx context.Context, volume, path string, opts DeleteOptions) error {
	do := func() error { return d.StorageAPI.Delete(ctx, volume, path, opts) }
	if volume != delAllBucket {
		return do()
	}
	return d.hook("delete", path, do)
}

func (d *delAllHookDisk) DeleteBulk(ctx context.Context, volume string, paths ...string) error {
	do := func() error { return d.StorageAPI.DeleteBulk(ctx, volume, paths...) }
	if volume != delAllBucket {
		return do()
	}
	return d.hook("bulk", strings.Join(paths, " "), do)
}

func (d *delAllHookDisk) RenameFile(ctx context.Context, srcVolume, srcPath, dstVolume, dstPath string) error {
	op := "stage"
	if srcVolume == minioMetaTmpBucket {
		op = "restore"
	}
	return d.hook(op, dstPath, func() error {
		return d.StorageAPI.RenameFile(ctx, srcVolume, srcPath, dstVolume, dstPath)
	})
}

// hookDisks wraps the drives of the first set of a pool. It returns a function
// that brings back the original ones.
func (f *delAllFixture) hookDisks(pool int, hook func(drive int, op, path string, do func() error) error) (restore func()) {
	sets := f.z.serverPools[pool]
	sets.erasureDisksMu.Lock()
	defer sets.erasureDisksMu.Unlock()
	disks := slices.Clone(sets.erasureDisks[0])
	for i, disk := range disks {
		sets.erasureDisks[0][i] = &delAllHookDisk{StorageAPI: disk, hook: func(op, path string, do func() error) error {
			return hook(i, op, path, do)
		}}
	}
	return func() {
		sets.erasureDisksMu.Lock()
		defer sets.erasureDisksMu.Unlock()
		copy(sets.erasureDisks[0], disks)
	}
}

// isMetadataPath reports whether path is a metadata file of delAllObject.
func isMetadataPath(path string) bool {
	return path == delAllObject+"/"+xlStorageFormatFile || path == delAllObject+"/"+xlStorageFormatFileV1
}

// readable returns how many of the versions of delAllObject can be read.
func (f *delAllFixture) readable(t *testing.T, versions map[string]int) (n int) {
	t.Helper()
	for versionID, size := range versions {
		gr, err := f.obj.GetObjectNInfo(t.Context(), delAllBucket, delAllObject, nil, http.Header{}, ObjectOptions{Versioned: true, VersionID: versionID})
		if err != nil {
			continue
		}
		b, err := io.ReadAll(gr)
		gr.Close()
		if err == nil && bytes.Equal(b, delAllData(delAllObject, size)) {
			n++
		}
	}
	return n
}

// TestDeleteAllVersionsFailsLikeForceDelete compares the delete to that of the
// whole directory, which was used for this before, with the same drive
// failures. Callers have to get the same error, and the object has to be just
// as readable. Nested objects are kept, and repeating it completes the delete.
func TestDeleteAllVersionsFailsLikeForceDelete(t *testing.T) {
	const drives = 6 // write quorum is 4
	type outcome struct {
		err            string
		readable, late int // versions
	}
	failures := map[string]func(op string, do func() error, later func(func() error)) error{
		"offline": nil,
		"fail":    func(string, func() error, func(func() error)) error { return errFaultyDisk },
		// The call times out, but the drive completes it later.
		"time out": func(_ string, do func() error, later func(func() error)) error {
			later(do)
			return context.DeadlineExceeded
		},
	}
	for name, fail := range failures {
		for _, parity := range []int{2, 3} {
			for failing := range drives + 1 {
				for _, layer := range []string{"object layer", "erasure set"} {
					t.Run(fmt.Sprintf("%d of %d drives %s with EC:%d in the %s", failing, drives, name, parity, layer), func(t *testing.T) {
						run := func(exact bool) (res outcome) {
							f := newDelAllFixture(t, drives)
							sc, err := storageclass.LookupConfig(nil, drives)
							if err != nil {
								t.Fatal(err)
							}
							sc.Standard.Parity = parity
							globalStorageClass.Update(sc)
							var nested, before map[string]string
							nestedVersions := map[string]int{}
							if exact {
								nestedVersions[delAllPut(t, f.obj, "a/b", delAllLarge, ObjectOptions{Versioned: true}).VersionID] = delAllLarge
								nested = f.tree(t)
							}
							versions := f.putVersions(t)
							before = f.tree(t)

							var (
								mu   sync.Mutex
								late []func() error
							)
							disks := slices.Clone(f.set().getDisks())
							restore := f.hookDisks(0, func(drive int, op, path string, do func() error) error {
								if op == "stage" || op == "restore" {
									t.Errorf("%s %s: files must not be kept elsewhere", op, path)
								}
								if drive >= failing {
									return do()
								}
								return fail(op, do, func(do func() error) {
									mu.Lock()
									defer mu.Unlock()
									late = append(late, do)
								})
							})
							if fail == nil {
								offline := slices.Clone(f.set().getDisks())
								clear(offline[:failing])
								f.setDisks(offline)
							}
							opts := ObjectOptions{DeletePrefix: true, DeletePrefixObject: exact}
							if layer == "object layer" {
								_, err = f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, opts)
							} else {
								_, err = f.set().DeleteObject(t.Context(), delAllBucket, delAllObject, opts)
							}
							res.err = fmt.Sprint(err)
							restore()
							f.setDisks(disks)
							if exact {
								// A drive that failed still has all of the object.
								after := f.tree(t)
								for path, content := range before {
									var drive int
									fmt.Sscanf(path, "drive%d:", &drive)
									if got, ok := after[path]; drive < failing && (!ok || got != content) {
										t.Errorf("failed drive changed: %s", path)
									}
								}
							}
							res.readable = f.readable(t, versions)

							// An upload after the delete returned.
							if len(late) > 0 {
								id := delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true}).VersionID
								for _, do := range late {
									if err := do(); err != nil {
										t.Error(err)
									}
								}
								res.late = f.readable(t, map[string]int{id: delAllLarge})
							}
							if exact {
								f.requireReadable(t, "a/b", nestedVersions)
								if len(late) == 0 {
									f.deleteAll(t, delAllObject)
									f.requireGone(t, delAllObject)
									requireSameTree(t, nested, f.tree(t))
								}
								f.requireReadable(t, "a/b", nestedVersions)
							}
							return res
						}
						want, got := run(false), run(true)
						if got != want {
							t.Errorf("expected %+v, got %+v", want, got)
						}
					})
				}
			}
		}
	}
}

// TestDeleteAllVersionsLateChanges verifies that nothing changes an object that
// was uploaded after a delete failed, if drives complete calls late.
func TestDeleteAllVersionsLateChanges(t *testing.T) {
	f := newDelAllFixture(t, 6)
	sc, err := storageclass.LookupConfig(nil, 6)
	if err != nil {
		t.Fatal(err)
	}
	sc.Standard.Parity = 2
	globalStorageClass.Update(sc)
	f.putVersions(t)
	var (
		mu   sync.Mutex
		late []func() error
	)
	restore := f.hookDisks(0, func(drive int, op, _ string, do func() error) error {
		if drive < 3 {
			return errFaultyDisk
		}
		if op == "restore" {
			mu.Lock()
			defer mu.Unlock()
			late = append(late, do)
			return context.DeadlineExceeded
		}
		return do()
	})
	_, _ = f.obj.DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts)
	restore()
	id := delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true}).VersionID
	for _, do := range late {
		_ = do()
	}
	f.requireReadable(t, delAllObject, map[string]int{id: delAllLarge})
}

// TestDeleteAllVersionsStopsAnywhere verifies that an object that has been moved
// to another pool can be read from there, wherever its deletion from the source
// pool stops. Both copies have the same modification time. The one in the first
// pool is used as long as it has metadata, even if its data is gone.
func TestDeleteAllVersionsStopsAnywhere(t *testing.T) {
	const versions = 2
	type stop struct {
		name    string
		changes [4]int32 // that each drive makes before it stops
	}
	var stops []stop
	for n := range int32(versions + 2) {
		stops = append(stops, stop{fmt.Sprintf("all drives stop after %d changes", n), [4]int32{n, n, n, n}})
	}
	for n := 1; n < 4; n++ {
		st := stop{name: fmt.Sprintf("%d of 4 drives finish", n)}
		for i := range n {
			st.changes[i] = 100
		}
		stops = append(stops, st)
	}
	for source := range 2 {
		for _, st := range stops {
			t.Run(fmt.Sprintf("source is pool %d, %s", source, st.name), func(t *testing.T) {
				f := newDelAllFixture(t, 4, 4)
				ids := make(map[string]int)
				for i := range versions {
					id, mtime := uuid.NewString(), UTCNow().Truncate(time.Second).Add(time.Duration(i)*time.Second)
					ids[id] = delAllLarge
					for _, pool := range f.z.serverPools {
						delAllPut(t, pool, delAllObject, delAllLarge, ObjectOptions{Versioned: true, VersionID: id, MTime: mtime})
					}
				}
				nested := map[string]int{delAllPut(t, f.z.serverPools[source], "a/b", delAllLarge, ObjectOptions{Versioned: true}).VersionID: delAllLarge}
				var changes [4]atomic.Int32
				restore := f.hookDisks(source, func(drive int, _, _ string, do func() error) error {
					if changes[drive].Add(1) > st.changes[drive] {
						return errFaultyDisk
					}
					return do()
				})
				set := f.z.serverPools[source].sets[0]
				_, _ = set.DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts)
				restore()
				f.requireReadable(t, delAllObject, ids)
				if _, err := set.DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts); err != nil {
					t.Errorf("repeated delete: %v", err)
				}
				f.requireReadable(t, delAllObject, ids)
				f.requireReadable(t, "a/b", nested)
				if _, err := set.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{}); !isErrObjectNotFound(err) {
					t.Errorf("the object is still in the source pool: %v", err)
				}
			})
		}
	}
}

// TestDeleteAllVersionsDataFails verifies that the remaining data is removed if
// some of it can't be, and that the object is deleted then.
func TestDeleteAllVersionsDataFails(t *testing.T) {
	f := newDelAllFixture(t, 4)
	f.putNested(t, nil)
	before := f.tree(t)
	f.putAllKinds(t, delAllObject)
	var bad string // data directory with several parts
	for path := range f.tree(t) {
		if dir, ok := strings.CutSuffix(path, "/part.2"); ok {
			_, bad, _ = strings.Cut(dir, ":")
		}
	}
	bad += "/part.1"
	restore := f.hookDisks(0, func(_ int, _, path string, do func() error) error {
		if slices.Contains(strings.Fields(path), bad) {
			return errFaultyDisk
		}
		return do()
	})
	for range 2 { // repeating it succeeds as well
		if _, err := f.set().DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts); err != nil {
			t.Error(err)
		}
	}
	restore()
	f.requireGone(t, delAllObject)
	f.requireNested(t, 3)
	left := 0
	after := f.tree(t)
	maps.DeleteFunc(after, func(path, _ string) bool {
		if HasSuffix(path, ":"+bad) {
			left++
			return true
		}
		return HasSuffix(path, ":"+strings.TrimSuffix(bad, "part.1"))
	})
	if left != 4 {
		t.Errorf("expected one part to remain on every drive, got %d", left)
	}
	requireSameTree(t, before, after)
}

// TestDeleteAllVersionsConcurrentRewrite stores a new version of the object once
// its metadata is gone, which isn't excluded by a lock while moving objects to
// another pool. Nothing of the new version may be removed.
func TestDeleteAllVersionsConcurrentRewrite(t *testing.T) {
	f := newDelAllFixture(t, 4)
	f.putVersions(t)
	var (
		once    sync.Once
		id      string
		removed sync.WaitGroup
	)
	removed.Add(4)
	restore := f.hookDisks(0, func(_ int, op, path string, do func() error) error {
		if op == "stage" || isMetadataPath(path) {
			defer removed.Done()
			return do()
		}
		once.Do(func() {
			removed.Wait()
			id = delAllPut(t, f.set(), delAllObject, delAllLarge, ObjectOptions{Versioned: true, NoLock: true}).VersionID
		})
		return do()
	})
	_, err := f.set().DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts)
	restore()
	if err != nil || id == "" {
		t.Fatalf("new version %q, err %v", id, err)
	}
	f.requireReadable(t, delAllObject, map[string]int{id: delAllLarge})
	for path := range f.tree(t) {
		if HasSuffix(path, "/part.1") && !strings.Contains(path, f.dataDirs(t, delAllObject)[0]) {
			t.Errorf("left over %s", path)
		}
	}
}

// TestDeleteAllVersionsRewriteBeforeDelete stores a new version right before the
// metadata is removed. That version is deleted as well, like it was when the
// whole directory was removed.
func TestDeleteAllVersionsRewriteBeforeDelete(t *testing.T) {
	for _, exact := range []bool{false, true} {
		t.Run(fmt.Sprintf("exact %v", exact), func(t *testing.T) {
			f := newDelAllFixture(t, 4)
			f.putVersions(t)
			var (
				once  sync.Once
				id    string
				ready sync.WaitGroup
			)
			ready.Add(4)
			restore := f.hookDisks(0, func(_ int, _, path string, do func() error) error {
				if path == delAllObject || isMetadataPath(path) {
					ready.Done()
					once.Do(func() {
						ready.Wait()
						id = delAllPut(t, f.set(), delAllObject, delAllLarge, ObjectOptions{Versioned: true, NoLock: true}).VersionID
					})
				}
				return do()
			})
			_, err := f.set().DeleteObject(t.Context(), delAllBucket, delAllObject, ObjectOptions{DeletePrefix: true, DeletePrefixObject: exact})
			restore()
			if err != nil || id == "" {
				t.Fatalf("new version %q, err %v", id, err)
			}
			f.requireGone(t, delAllObject)
		})
	}
}

// delAllHangingDisk doesn't return from listing a directory until released.
type delAllHangingDisk struct {
	StorageAPI
	release chan struct{}
}

func (d *delAllHangingDisk) ListDir(context.Context, string, string, string, int) ([]string, error) {
	<-d.release
	return nil, errFaultyDisk
}

// TestDeleteAllVersionsSlowDrive verifies that a drive that hangs can't block
// the delete for much longer than the timeout of a drive.
func TestDeleteAllVersionsSlowDrive(t *testing.T) {
	prev := globalDriveConfig.GetMaxTimeout()
	t.Cleanup(func() { globalDriveConfig.Update(drive.Config{MaxTimeout: prev}) })
	globalDriveConfig.Update(drive.Config{MaxTimeout: 1100 * time.Millisecond})
	deleted := func(t *testing.T, f *delAllFixture) {
		t.Helper()
		done := make(chan error, 1)
		go func() {
			_, err := f.set().DeleteObject(context.Background(), delAllBucket, delAllObject, delAllOpts)
			done <- err
		}()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(5 * time.Second):
			t.Error("the delete is blocked")
		}
	}
	t.Run("listing", func(t *testing.T) {
		f := newDelAllFixture(t, 4)
		f.putVersions(t)
		release := make(chan struct{})
		t.Cleanup(func() { close(release) })
		disks := slices.Clone(f.set().getDisks())
		disks[1] = &delAllHangingDisk{disks[1], release}
		f.setDisks(disks)
		deleted(t, f)
	})
	t.Run("data", func(t *testing.T) {
		f := newDelAllFixture(t, 4)
		for range 20 {
			delAllPut(t, f.obj, delAllObject, delAllLarge, ObjectOptions{Versioned: true})
		}
		restore := f.hookDisks(0, func(drive int, _, path string, do func() error) error {
			if drive == 1 && !isMetadataPath(path) {
				time.Sleep(500 * time.Millisecond)
				return context.DeadlineExceeded
			}
			return do()
		})
		defer restore()
		deleted(t, f)
	})
}

// delAllCanceledDisk reports every other listing as canceled.
type delAllCanceledDisk struct {
	StorageAPI
	calls atomic.Int32
}

func (d *delAllCanceledDisk) ListDir(ctx context.Context, origvolume, volume, dirPath string, count int) ([]string, error) {
	if d.calls.Add(1)%2 == 1 {
		return nil, context.Canceled
	}
	return d.StorageAPI.ListDir(ctx, origvolume, volume, dirPath, count)
}

// TestDeleteAllVersionsListingCanceled verifies that a listing is tried again if
// it is reported as canceled without a reason. Listing remote drives does that
// about once in 200,000 calls, and there is one call for every version.
func TestDeleteAllVersionsListingCanceled(t *testing.T) {
	f := newDelAllFixture(t, 4)
	before := f.tree(t)
	f.putVersions(t)
	disks := slices.Clone(f.set().getDisks())
	for i, disk := range disks {
		disks[i] = &delAllCanceledDisk{StorageAPI: disk}
	}
	f.setDisks(disks)
	if _, err := f.set().DeleteObject(t.Context(), delAllBucket, delAllObject, delAllOpts); err != nil {
		t.Error(err)
	}
	requireSameTree(t, before, f.tree(t))
}

// TestDeleteAllVersionsUnrelatedDegradedPool verifies that a pool that doesn't
// have the object, and lacks write quorum, doesn't make its batch expiration fail.
// Lifecycle expiration keeps the object, two of four drives can't tell whether
// the pool has a newer version.
func TestDeleteAllVersionsUnrelatedDegradedPool(t *testing.T) {
	setup := func(t *testing.T) *delAllFixture {
		f := newDelAllFixture(t, 4, 4)
		if err := newTestConfig(globalMinioDefaultRegion, f.obj); err != nil {
			t.Fatal(err)
		}
		delAllPut(t, f.z.serverPools[0], delAllObject, delAllLarge, ObjectOptions{Versioned: true, MTime: UTCNow().Add(-72 * time.Hour)})
		sets := f.z.serverPools[1]
		sets.erasureDisksMu.Lock()
		defer sets.erasureDisksMu.Unlock()
		clear(sets.erasureDisks[0][:2])
		return f
	}
	gone := func(t *testing.T, f *delAllFixture) {
		t.Helper()
		if _, err := f.z.serverPools[0].GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{}); !isErrObjectNotFound(err) {
			t.Errorf("expected object not found, got %v", err)
		}
	}
	t.Run("batch", func(t *testing.T) {
		f := setup(t)
		if ri := f.batchExpire(t); !ri.Complete || ri.Failed || ri.ObjectsFailed != 0 {
			t.Errorf("unexpected result of the job: complete %v, failed %v, %d objects failed", ri.Complete, ri.Failed, ri.ObjectsFailed)
		}
		gone(t, f)
	})
	t.Run("lifecycle", func(t *testing.T) {
		f := setup(t)
		f.configure(t, versioning.Enabled, expireAllConfig("", expireAllRule))
		oi, err := f.z.serverPools[0].GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if applyExpiryOnNonTransitionedObjects(t.Context(), f.obj, oi, lifecycle.Event{Action: lifecycle.DeleteAllVersionsAction}, lcEventSrc_Scanner) {
			t.Error("expected the object to be kept")
		}
		if _, err = f.z.serverPools[0].GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{}); err != nil {
			t.Error(err)
		}
	})
}

// TestRebalanceSourceFailures rebalances while files of the source pool can't
// be moved to a temporary directory, which isn't needed, or can't be removed.
// The rebalance completes in either case, and can be started again to remove
// what remains.
func TestRebalanceSourceFailures(t *testing.T) {
	for _, tc := range []struct {
		name, op string
		left     bool // in the source pool after the first run
	}{
		{"no temporary directory", "stage", false},
		{"no deletes", "delete", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newDelAllFixture(t, 4, 4)
			source := f.z.serverPools[0]
			versions := map[string]int{}
			for range 2 {
				versions[delAllPut(t, source, delAllObject, delAllLarge, ObjectOptions{Versioned: true}).VersionID] = delAllLarge
			}
			restore := f.hookDisks(0, func(_ int, op, _ string, do func() error) error {
				if op == tc.op {
					return errFileAccessDenied
				}
				return do()
			})
			for run := 1; run <= 2; run++ {
				if stats := f.rebalance(t); stats.Info.Status != rebalCompleted || !slices.Contains(stats.RebalancedBuckets, delAllBucket) {
					t.Fatalf("run %d: unexpected status %v, done %v", run, stats.Info.Status, stats.RebalancedBuckets)
				}
				f.requireReadable(t, delAllObject, versions)
				_, err := source.GetObjectInfo(t.Context(), delAllBucket, delAllObject, ObjectOptions{})
				if left := tc.left && run == 1; left != (err == nil) {
					t.Errorf("run %d: expected in source pool %v, got %v", run, left, err)
				}
				restore()
			}
		})
	}
}
