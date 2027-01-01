// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// forEachDanglingFixture runs fn on one set with few drives and with many, and
// on two pools, where reads don't lock the set.
func forEachDanglingFixture(t *testing.T, fn func(t *testing.T, f *partialUploadFixture, parity int)) {
	resetTestGlobals()
	t.Run("4 drives", func(t *testing.T) { fn(t, newPartialUploadFixture(t, newLocalLockFixture(t, 1), 1), 1) })
	t.Run("16 drives", func(t *testing.T) {
		obj, dirs, err := prepareErasure(t.Context(), 16)
		if err != nil {
			t.Fatal(err)
		}
		prevLayer := newObjectLayerFn()
		t.Cleanup(func() {
			setObjectLayer(prevLayer)
			obj.Shutdown(context.Background())
			removeRoots(dirs)
		})
		setObjectLayer(obj)
		fn(t, newPartialUploadFixture(t, &objectLockFixture{z: obj.(*erasureServerPools)}, 4), 4)
	})
	t.Run("two pools", func(t *testing.T) { fn(t, newPartialUploadFixture(t, newLocalLockFixture(t, 1, 1), 1), 1) })
}

// drivesOf returns n drives, with or without the first one.
func (f *partialUploadFixture) drivesOf(n int, first bool) []int {
	drives := make([]int, n)
	for i := range drives {
		drives[i] = i
		if !first {
			drives[i] += len(f.drives) - n
		}
	}
	return drives
}

// forEachDangling runs fn for every number of drives on which a version can't
// be read, on the first drives and on the last ones.
func (f *partialUploadFixture) forEachDangling(t *testing.T, parity int, fn func(t *testing.T, left []int)) {
	for n := 1; n < len(f.drives)-parity; n++ {
		for _, first := range []bool{true, false} {
			left := f.drivesOf(n, first)
			t.Run(fmt.Sprintf("on drives %v", left), func(t *testing.T) { fn(t, left) })
		}
	}
}

type danglingRequest struct {
	name string
	do   func(t *testing.T, f *partialUploadFixture, bucket, object string, versions ...string)
}

// danglingDeletes delete the first version, or add a delete marker.
var danglingDeletes = []danglingRequest{
	{"delete version", func(t *testing.T, f *partialUploadFixture, bucket, object string, versions ...string) {
		f.s3(t, http.MethodDelete, bucket, object, url.Values{"versionId": versions[:1]}, nil, "")
	}},
	{"delete", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodDelete, bucket, object, nil, nil, "")
	}},
}

// danglingRequests use the latest version, or all of them.
var danglingRequests = []danglingRequest{
	{"GET", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodGet, bucket, object, nil, nil, "")
	}},
	{"HEAD", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodHead, bucket, object, nil, nil, "")
	}},
	{"upload", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		rec := f.s3(t, http.MethodPut, bucket, object, nil, nil, "uploaded")
		if rec.Code == http.StatusOK {
			f.assertStored(t, bucket, object, responseVersion(rec))
		} else if rec.Code != http.StatusServiceUnavailable {
			t.Errorf("upload: HTTP %d: %s", rec.Code, rec.Body)
		}
	}},
	{"get tags", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodGet, bucket, object, url.Values{"tagging": {""}}, nil, "")
		f.z.GetObjectTags(t.Context(), bucket, object, ObjectOptions{})
	}},
	{"put tags", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodPut, bucket, object, url.Values{"tagging": {""}}, nil,
			`<Tagging><TagSet><Tag><Key>a</Key><Value>b</Value></Tag></TagSet></Tagging>`)
		f.z.PutObjectTags(t.Context(), bucket, object, "a=b", ObjectOptions{})
	}},
	{"put metadata", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.z.PutObjectMetadata(t.Context(), bucket, object, ObjectOptions{MTime: UTCNow()})
	}},
	{"list", func(t *testing.T, f *partialUploadFixture, bucket, object string, _ ...string) {
		f.s3(t, http.MethodGet, bucket, "", url.Values{"versions": {""}, "prefix": {object}}, nil, "")
		f.s3(t, http.MethodGet, bucket, "", url.Values{"list-type": {"2"}, "max-keys": {"1"}, "prefix": {object}}, nil, "")
	}},
	{"heal", func(t *testing.T, f *partialUploadFixture, bucket, object string, versions ...string) {
		f.heal(t, bucket, object, versions...)
	}},
}

func (f *partialUploadFixture) heal(t *testing.T, bucket, object string, versions ...string) {
	t.Helper()
	for _, id := range versions {
		if _, err := f.z.HealObject(t.Context(), bucket, object, id, madmin.HealOpts{Remove: true}); err != nil && !isErrVersionNotFound(err) && !isErrReadQuorum(err) {
			t.Errorf("heal version %s: %v", id, err)
		}
	}
}

// assertHealed verifies that healing removes the dangling versions.
func (f *partialUploadFixture) assertHealed(t *testing.T, bucket, object string, dangling ...string) {
	t.Helper()
	f.heal(t, bucket, object, dangling...)
	for _, id := range dangling {
		if drives := f.drivesWith(t, bucket, object, id); len(drives) != 0 {
			t.Errorf("the dangling version is still on drives %v", drives)
		}
	}
}

// putNull stores the null version of an object in a versioned bucket, as it is
// there if versioning was enabled later or is suspended.
func (f *partialUploadFixture) putNull(t *testing.T, bucket, object, data string) string {
	t.Helper()
	if _, err := f.z.PutObject(t.Context(), bucket, object, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
		ObjectOptions{VersionSuspended: true}); err != nil {
		t.Fatal(err)
	}
	return nullVersionID
}

// putTiered stores a version whose content is in a remote tier.
func (f *partialUploadFixture) putTiered(t *testing.T, bucket, object string) string {
	t.Helper()
	id := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
	for _, drive := range f.drives {
		fi, err := drive.ReadVersion(t.Context(), "", bucket, object, id, ReadOptions{})
		if err != nil {
			t.Fatal(err)
		}
		fi.TransitionStatus, fi.TransitionedObjName, fi.TransitionTier = lifecycle.TransitionComplete, "remote", "TIER"
		if err = drive.DeleteVersion(t.Context(), bucket, object, fi, false, DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return id
}

// TestDanglingLatestKeepsOtherVersions verifies that a complete version is kept
// when the version after it is dangling (issue #284). Drives without the latter
// return the complete one as their latest version, and that one was removed.
func TestDanglingLatestKeepsOtherVersions(t *testing.T) {
	retention := func(mode string) map[string]string {
		return map[string]string{xhttp.AmzObjectLockMode: mode, xhttp.AmzObjectLockRetainUntilDate: replicaLockTime(48 * time.Hour)}
	}
	uploaded := func(header map[string]string) func(t *testing.T, f *partialUploadFixture, bucket, object string) string {
		return func(t *testing.T, f *partialUploadFixture, bucket, object string) string {
			return responseVersion(f.upload(t, bucket, object, "old", header, false)())
		}
	}
	type store func(t *testing.T, f *partialUploadFixture, bucket, object string) string
	null := func(data string) store {
		return func(t *testing.T, f *partialUploadFixture, bucket, object string) string {
			return f.putNull(t, bucket, object, data)
		}
	}
	for _, tt := range []struct {
		name   string
		old    store
		newest store
		tiered bool
		short  bool // not with every request
	}{
		{name: "version", old: uploaded(nil)},
		{name: "legal hold", old: uploaded(map[string]string{xhttp.AmzObjectLockLegalHold: "ON"}), short: true},
		{name: "COMPLIANCE", old: uploaded(retention("COMPLIANCE")), short: true},
		{name: "GOVERNANCE", old: uploaded(retention("GOVERNANCE")), short: true},
		{name: "null version", old: null("old"), short: true},
		{name: "null version after it", old: uploaded(nil), newest: null("dangling"), short: true},
		{name: "tiered", old: func(t *testing.T, f *partialUploadFixture, bucket, object string) string {
			return f.putTiered(t, bucket, object)
		}, tiered: true, short: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			forEachDanglingFixture(t, func(t *testing.T, f *partialUploadFixture, parity int) {
				for _, request := range slices.Concat(danglingDeletes[:1], danglingRequests) {
					if tt.short && request.name != "GET" && request.name != "put tags" && request.name != "heal" {
						continue
					}
					t.Run(request.name, func(t *testing.T) {
						f.forEachDangling(t, parity, func(t *testing.T, left []int) {
							bucket, object := f.versions[true], f.object(mustGetUUID())
							old := tt.old(t, f, bucket, object)
							var dangling string
							if tt.newest != nil {
								dangling = tt.newest(t, f, bucket, object)
								f.makeDangling(t, bucket, object, dangling, left...)
							} else {
								dangling = f.putDangling(t, bucket, object, left...)
							}

							request.do(t, f, bucket, object, dangling, old)
							f.assertStored(t, bucket, object, old)
							f.assertHealed(t, bucket, object, dangling)
							f.assertStored(t, bucket, object, old)
							if tt.tiered {
								return // there is no tier to read it from
							}
							f.assertContent(t, bucket, object, old, "old")
							if request.name != "upload" {
								if rec := f.s3(t, http.MethodGet, bucket, object, nil, nil, ""); rec.Code != http.StatusOK || rec.Body.String() != "old" {
									t.Errorf("HTTP %d with %q, want the version before", rec.Code, rec.Body)
								}
							}
						})
					})
				}
			})
		})
	}
}

// TestSeveralDanglingVersions has two dangling versions after a complete one,
// and another complete one before.
func TestSeveralDanglingVersions(t *testing.T) {
	forEachDanglingFixture(t, func(t *testing.T, f *partialUploadFixture, parity int) {
		n := len(f.drives) - parity - 1
		for _, request := range slices.Concat(danglingDeletes, danglingRequests) {
			for _, first := range []bool{true, false} {
				t.Run(fmt.Sprintf("%s/first drive %t", request.name, first), func(t *testing.T) {
					bucket, object := f.versions[true], f.object(mustGetUUID())
					oldest := responseVersion(f.upload(t, bucket, object, "oldest", nil, false)())
					old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
					var dangling []string
					for range 2 {
						dangling = append(dangling, responseVersion(f.upload(t, bucket, object, "dangling", nil, false)()))
					}
					f.makeDangling(t, bucket, object, dangling[0], f.drivesOf(n, !first)...)
					f.makeDangling(t, bucket, object, dangling[1], f.drivesOf(n, first)...)

					request.do(t, f, bucket, object, append(dangling, old, oldest)...)
					f.assertHealed(t, bucket, object, dangling...)
					for id, content := range map[string]string{oldest: "oldest", old: "old"} {
						f.assertStored(t, bucket, object, id)
						f.assertContent(t, bucket, object, id, content)
					}
				})
			}
		}
	})
}

// failingDisk can't read objects.
type failingDisk struct {
	StorageAPI
	err    error
	latest bool // also without a version ID
}

func (d failingDisk) ReadVersion(ctx context.Context, origvolume, volume, path, versionID string, opts ReadOptions) (FileInfo, error) {
	if volume != minioMetaBucket && (versionID != "" || d.latest) {
		return FileInfo{}, d.err
	}
	return d.StorageAPI.ReadVersion(ctx, origvolume, volume, path, versionID, opts)
}

func (d failingDisk) ReadXL(ctx context.Context, volume, path string, readData bool) (RawFileInfo, error) {
	if volume != minioMetaBucket && d.latest {
		return RawFileInfo{}, d.err
	}
	return d.StorageAPI.ReadXL(ctx, volume, path, readData)
}

// TestDanglingNeedsAllDrives verifies that no version is removed while a drive
// can't tell whether it has it.
func TestDanglingNeedsAllDrives(t *testing.T) {
	failures := map[string]func(drive StorageAPI) StorageAPI{
		"offline":            func(StorageAPI) StorageAPI { return nil },
		"faulty":             func(drive StorageAPI) StorageAPI { return failingDisk{drive, errFaultyDisk, true} },
		"corrupt":            func(drive StorageAPI) StorageAPI { return failingDisk{drive, errFileCorrupt, true} },
		"faulty for version": func(drive StorageAPI) StorageAPI { return failingDisk{drive, errFaultyDisk, false} },
	}
	forEachDanglingFixture(t, func(t *testing.T, f *partialUploadFixture, parity int) {
		for name, fail := range failures {
			for _, request := range danglingRequests {
				if request.name == "upload" {
					continue // changes what the drives have
				}
				for _, first := range []bool{true, false} {
					t.Run(fmt.Sprintf("%s/%s/first drive %t", name, request.name, first), func(t *testing.T) {
						bucket, object := f.versions[true], f.object(mustGetUUID())
						old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
						left := f.drivesOf(len(f.drives)-parity-1, first)
						dangling := f.putDangling(t, bucket, object, left...)
						// One that doesn't have the dangling version.
						failed := 0
						if first {
							failed = len(f.drives) - 1
						}
						f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI {
							if i == failed {
								return fail(f.drives[i])
							}
							return f.drives[i]
						})
						defer f.setDrives(f.pool, f.set.setIndex, func(i int, _ StorageAPI) StorageAPI { return f.drives[i] })

						request.do(t, f, bucket, object, dangling, old)
						if drives := f.drivesWith(t, bucket, object, dangling); !slices.Equal(drives, left) {
							t.Errorf("the version is on drives %v, want %v", drives, left)
						}
						f.assertStored(t, bucket, object, old)
					})
				}
			}
		}
	})
}

// TestDanglingDeleteMarker verifies the same if one of the versions is a delete
// marker, which needs fewer drives than data.
func TestDanglingDeleteMarker(t *testing.T) {
	remove := func(t *testing.T, f *partialUploadFixture, bucket, object string) string {
		t.Helper()
		rec := f.s3(t, http.MethodDelete, bucket, object, nil, nil, "")
		if rec.Code != http.StatusNoContent {
			t.Fatalf("delete: HTTP %d: %s", rec.Code, rec.Body)
		}
		return responseVersion(rec)
	}
	forEachDanglingFixture(t, func(t *testing.T, f *partialUploadFixture, parity int) {
		for _, request := range danglingRequests {
			t.Run(request.name+"/dangling marker", func(t *testing.T) {
				f.forEachDangling(t, parity, func(t *testing.T, left []int) {
					bucket, object := f.versions[true], f.object(mustGetUUID())
					old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
					marker := remove(t, f, bucket, object)
					f.makeDangling(t, bucket, object, marker, left...)

					request.do(t, f, bucket, object, marker, old)
					f.assertStored(t, bucket, object, old)
					f.assertContent(t, bucket, object, old, "old")
					f.heal(t, bucket, object, marker)
					got := f.drivesWith(t, bucket, object, marker)
					if len(left) < len(f.drives)/2 && len(got) != 0 {
						t.Errorf("the dangling marker is still on drives %v", got)
					}
					if len(left) >= len(f.drives)/2 && len(got) < len(left) {
						t.Errorf("the marker was removed from drives, %v are left", got) // it can be read
					}
					f.assertStored(t, bucket, object, old)
				})
			})
			t.Run(request.name+"/complete marker", func(t *testing.T) {
				f.forEachDangling(t, parity, func(t *testing.T, left []int) {
					bucket, object := f.versions[true], f.object(mustGetUUID())
					old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
					marker := remove(t, f, bucket, object)
					dangling := f.putDangling(t, bucket, object, left...)

					request.do(t, f, bucket, object, dangling, marker, old)
					f.assertHealed(t, bucket, object, dangling)
					f.assertStored(t, bucket, object, marker)
					f.assertStored(t, bucket, object, old)
					f.assertContent(t, bucket, object, old, "old")
				})
			})
		}
	})
}

// snapshot returns what every drive stores for an object.
func (f *partialUploadFixture) snapshot(t *testing.T, bucket, object string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	for i, drive := range f.drives {
		root := filepath.Join(drive.Endpoint().Path, bucket, object)
		err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			var content []byte
			if !entry.IsDir() {
				if content, err = os.ReadFile(path); err != nil {
					return err
				}
			}
			files[fmt.Sprintf("drive %d %s", i, strings.TrimPrefix(path, root))] = fmt.Sprintf("%v %x", info.ModTime(), content)
			return nil
		})
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return files
}

// TestHealDryRun verifies that a dry run changes nothing on any drive, and
// reports a dangling version in the same way as healing (issue #284).
func TestHealDryRun(t *testing.T) {
	large := strings.Repeat("a", 2<<20) // not inlined
	losePart := func(parities int) func(t *testing.T, f *partialUploadFixture, bucket, object, id string, parity int) {
		return func(t *testing.T, f *partialUploadFixture, bucket, object, id string, parity int) {
			for _, drive := range f.drives[:parities*parity+1] {
				fi, err := drive.ReadVersion(t.Context(), "", bucket, object, id, ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if err = drive.Delete(t.Context(), bucket, pathJoin(object, fi.DataDir), DeleteOptions{Recursive: true}); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	for _, tt := range []struct {
		name     string
		damage   func(t *testing.T, f *partialUploadFixture, bucket, object, id string, parity int)
		dangling bool
	}{
		{"intact", func(*testing.T, *partialUploadFixture, string, string, string, int) {}, false},
		{"missing on few drives", func(t *testing.T, f *partialUploadFixture, bucket, object, id string, parity int) {
			f.makeDangling(t, bucket, object, id, f.drivesOf(len(f.drives)-parity, false)...)
		}, false},
		{"missing on many drives", func(t *testing.T, f *partialUploadFixture, bucket, object, id string, parity int) {
			f.makeDangling(t, bucket, object, id, f.drivesOf(len(f.drives)-parity-1, false)...)
		}, true},
		{"data missing on one drive", losePart(0), false},
		{"data missing on many drives", losePart(1), true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			forEachDanglingFixture(t, func(t *testing.T, f *partialUploadFixture, parity int) {
				for _, scan := range []madmin.HealScanMode{madmin.HealNormalScan, madmin.HealDeepScan} {
					for _, noLock := range []bool{false, true} {
						t.Run(fmt.Sprintf("scan %d nolock %t", scan, noLock), func(t *testing.T) {
							bucket, object := f.versions[true], f.object(mustGetUUID())
							old := responseVersion(f.upload(t, bucket, object, "old", nil, false)())
							id := responseVersion(f.upload(t, bucket, object, large, nil, false)())
							tt.damage(t, f, bucket, object, id, parity)
							opts := madmin.HealOpts{Remove: true, ScanMode: scan, NoLock: noLock, DryRun: true}

							before := f.snapshot(t, bucket, object)
							dryResult, dryErr := f.set.HealObject(t.Context(), bucket, object, id, opts)
							if after := f.snapshot(t, bucket, object); !reflect.DeepEqual(before, after) {
								t.Errorf("the dry run changed the drives: %d files before, %d after", len(before), len(after))
							}

							opts.DryRun = false
							result, err := f.set.HealObject(t.Context(), bucket, object, id, opts)
							if fmt.Sprint(err) != fmt.Sprint(dryErr) {
								t.Errorf("the dry run returned %v, healing %v", dryErr, err)
							}
							if !tt.dangling {
								result.After, dryResult.After = result.Before, dryResult.Before // only healing repairs it
							}
							if !reflect.DeepEqual(result, dryResult) {
								t.Errorf("the dry run returned %+v, healing %+v", dryResult, result)
							}
							if tt.dangling != (err != nil) {
								t.Errorf("heal: %v", err)
							}
							if tt.dangling && !noLock && len(f.drivesWith(t, bucket, object, id)) != 0 {
								t.Error("healing left the dangling version")
							}
							f.assertStored(t, bucket, object, old)
							f.assertContent(t, bucket, object, old, "old")
						})
					}
				}
			})
		})
	}
}
