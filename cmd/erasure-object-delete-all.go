// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/minio/pkg/v3/sync/errgroup"
	xhttp "github.com/relvo-labs/granary/internal/http"
	xioutil "github.com/relvo-labs/granary/internal/ioutil"
)

// objectDriveState is what one drive stores in the directory of an object.
type objectDriveState struct {
	entries  []string // as returned by ListDir
	dataDirs []string // data directories its metadata refers to
	legacy   bool     // has a version in the xl.json format
	corrupt  bool     // has metadata that can't be parsed
}

// objectDataDir is a directory with parts of an object.
type objectDataDir struct {
	path  string
	parts []string // full paths
}

// expireAllVersions deletes all versions of object from every pool if a lifecycle
// rule still demands that. The object must be locked by the caller.
//
// The rules were evaluated when the expiration was queued. The object or the
// rules may have changed since, so they are evaluated again, for the latest
// version in all pools. A single pool may only have older ones. If there is an
// error reading any pool nothing is deleted.
func (z *erasureServerPools) expireAllVersions(ctx context.Context, bucket, object string, opts ObjectOptions) error {
	notFound := ObjectNotFound{Bucket: bucket, Object: decodeDirObject(object)}

	lc, err := globalLifecycleSys.Get(bucket)
	if err != nil {
		if errors.Is(err, BucketLifecycleNotFound{Bucket: bucket}) {
			return notFound
		}
		return err
	}
	lr, err := globalBucketObjectLockSys.Get(bucket)
	if err != nil {
		return err
	}

	type poolVersion struct {
		pool *erasureSets
		oi   ObjectInfo
	}
	var (
		found       []poolVersion
		latest      ObjectInfo
		numVersions int
	)
	for _, pool := range z.serverPools {
		fi, err := pool.getHashedSet(object).readLatestVersion(ctx, bucket, object)
		if errors.Is(err, errFileNotFound) {
			continue
		}
		if err != nil {
			return toObjectErr(err, bucket, object)
		}
		oi := fi.ToObjectInfo(bucket, object, opts.Versioned || opts.VersionSuspended)
		// If pools have the same version the first one is used, as for reads.
		if len(found) == 0 || oi.ModTime.After(latest.ModTime) {
			latest = oi
		}
		numVersions += oi.NumVersions
		found = append(found, poolVersion{pool, oi})
	}
	if len(found) == 0 {
		return notFound
	}
	// Rules treat a delete marker differently if it is the only version.
	latest.NumVersions = numVersions

	// The replication config only matters for the expiration of single versions.
	if !evalActionFromLifecycle(ctx, *lc, lr, nil, latest).Action.DeleteAll() {
		return notFound
	}

	// Delete the latest version last. If a pool fails, no older version takes
	// its place, and the object can expire again.
	slices.SortStableFunc(found, func(a, b poolVersion) int { return a.oi.ModTime.Compare(b.oi.ModTime) })
	for _, v := range found {
		if _, err := v.pool.DeleteObject(ctx, bucket, object, ObjectOptions{DeletePrefix: true, DeletePrefixObject: true}); err != nil {
			return err
		}
	}
	return nil
}

// readLatestVersion returns the latest version of object, or errFileNotFound if
// it has none, for deciding whether to delete all of them. The object must be
// locked by the caller.
//
// Unlike getObjectFileInfo it never picks an older version than the latest one
// on any drive: a read quorum of an even number of drives can have missed an
// upload. The same goes for tags, which are updated in place. It also never
// removes dangling versions, and doesn't take them for a missing object.
func (er erasureObjects) readLatestVersion(ctx context.Context, bucket, object string) (FileInfo, error) {
	disks := er.getDisks()
	rawArr, errs := readAllRawFileInfo(ctx, disks, bucket, object, false)
	metaArr := make([]FileInfo, len(disks))
	var modTime time.Time
	for i := range disks {
		if errs[i] != nil {
			continue
		}
		var xl xlMetaV2
		if errs[i] = xl.LoadOrConvert(rawArr[i].Buf); errs[i] == nil {
			// This is errFileNotFound if there are only free versions.
			metaArr[i], errs[i] = xl.ToFileInfo(bucket, object, "", false, true)
		}
		if errs[i] == nil && metaArr[i].ModTime.After(modTime) {
			modTime = metaArr[i].ModTime
		}
	}

	copies, missing := countErrs(errs, nil), countErrs(errs, errFileNotFound)
	if copies == 0 && 2*missing >= len(disks) {
		// Every write quorum is more than half of the drives.
		return FileInfo{}, errFileNotFound
	}
	if copies+missing <= len(disks)/2 {
		return FileInfo{}, errErasureReadQuorum // not enough to delete it either
	}

	readQuorum, _, err := objectQuorumFromMeta(ctx, metaArr, errs, er.defaultParityCount)
	if err == nil {
		err = reduceReadQuorumErrs(ctx, errs, objectOpIgnoredErrs, readQuorum)
	}
	if err != nil {
		if copies+missing < len(disks) {
			return FileInfo{}, errErasureReadQuorum
		}
		// A deletion that has reached only some drives can leave fewer copies.
		// These are enough if every drive answered and all copies agree.
		readQuorum = copies
	}

	// Tags that were set or removed last are on a majority of the drives. If
	// copies differ, only use those with such tags.
	tags := make(map[string]int)
	for i := range metaArr {
		if errs[i] == nil && metaArr[i].ModTime.Equal(modTime) {
			tags[metaArr[i].Metadata[xhttp.AmzObjectTagging]]++
		}
	}
	if len(tags) > 1 {
		for i := range metaArr {
			if tags[metaArr[i].Metadata[xhttp.AmzObjectTagging]] <= len(disks)/2 {
				metaArr[i] = FileInfo{}
			}
		}
	}
	return pickValidFileInfo(ctx, metaArr, modTime, "", readQuorum)
}

// deleteAllVersions permanently deletes all versions of exactly one object. It
// treats drives that fail or are offline like deletePrefix, which removes the
// whole directory of the object. That can't be done here, since the directory
// also holds the objects whose names have this one as a path prefix.
//
// DeleteVersions isn't used because it removes the whole directory of an xl.json
// object, and adds free versions for transitioned ones, while their remote
// object may still be used by another pool.
func (er erasureObjects) deleteAllVersions(ctx context.Context, bucket, object string) error {
	disks := er.getDisks()
	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() error {
			if disks[index] == nil {
				return nil
			}
			return deleteAllVersionsOnDisk(ctx, disks[index], bucket, object)
		}, index)
	}
	// Same write quorum as in deletePrefix.
	return reduceWriteQuorumErrs(ctx, g.Wait(), objectOpIgnoredErrs, len(disks)/2+1)
}

// deleteAllVersionsOnDisk removes the metadata of object from disk, and then the
// parts it refers to.
//
// Metadata goes first. An object that has been moved to another pool is read
// from this one as long as it has metadata here, which fails without its data.
// So once the metadata is gone the object is deleted, and data that can't be
// removed merely takes up space.
func deleteAllVersionsOnDisk(ctx context.Context, disk StorageAPI, bucket, object string) error {
	state, err := readObjectDriveState(ctx, disk, bucket, object)
	if err != nil {
		return err
	}
	// The object isn't locked while it is moved to another pool. Only remove
	// what is found now, which can't be part of a later upload.
	dirs, err := listObjectData(ctx, disk, bucket, object, state)
	if err != nil {
		return err
	}

	// Recursive makes it move the file to the trash, as for a directory. This
	// also removes parent directories that are empty.
	opts := DeleteOptions{Recursive: true, Immediate: true}
	for _, name := range []string{xlStorageFormatFileV1, xlStorageFormatFile} {
		if slices.Contains(state.entries, name) {
			if err = disk.Delete(ctx, bucket, pathJoin(object, name), opts); err != nil {
				return err
			}
		}
	}

	// Don't leave data behind just because the caller goes away.
	if err = deleteObjectData(context.WithoutCancel(ctx), disk, bucket, dirs, opts); err != nil {
		// Not an error for the caller. The object is deleted on this drive,
		// and trying again wouldn't find what remains.
		storageLogIf(ctx, fmt.Errorf("unable to remove all data of deleted object %s/%s on %s: %w", bucket, object, disk, err))
	}
	return nil
}

// deleteObjectData removes the parts in dirs, and directories that are empty
// then. It carries on after an error and returns the first one.
func deleteObjectData(ctx context.Context, disk StorageAPI, bucket string, dirs []objectDataDir, opts DeleteOptions) (err error) {
	start := time.Now()
	for _, dir := range dirs {
		if len(dir.parts) == 0 {
			// Not recursive, it is kept unless it is empty.
			if derr := disk.Delete(ctx, bucket, dir.path, DeleteOptions{}); derr != nil && err == nil {
				err = derr
			}
			continue
		}
		parts := dir.parts
		if last := len(parts) - 1; last > 0 && disk.DeleteBulk(ctx, bucket, parts[:last]...) == nil {
			parts = parts[last:] // otherwise try them one by one
		}
		for _, part := range parts {
			if derr := disk.Delete(ctx, bucket, part, opts); derr != nil && err == nil {
				err = derr
			}
			if err != nil && time.Since(start) > globalDriveConfig.GetMaxTimeout() {
				// Don't wait for a drive that hangs again and again.
				return err
			}
		}
	}
	return err
}

// readObjectDriveState returns what disk stores for object. Metadata that is
// missing or corrupted is not an error, such an object must be deletable.
func readObjectDriveState(ctx context.Context, disk StorageAPI, bucket, object string) (state objectDriveState, err error) {
	list := func() ([]string, error) {
		// A local drive has no timeout for this call by itself.
		return xioutil.WithDeadline(ctx, globalDriveConfig.GetMaxTimeout(), func(ctx context.Context) ([]string, error) {
			return disk.ListDir(ctx, "", bucket, object, -1)
		})
	}
	state.entries, err = list()
	if errors.Is(err, context.Canceled) && !contextCanceled(ctx) {
		// Remote drives rarely report this for a call that has succeeded.
		state.entries, err = list()
	}
	if err != nil {
		if errors.Is(err, errFileNotFound) {
			err = nil
		}
		return state, err
	}
	state.legacy = slices.Contains(state.entries, xlStorageFormatFileV1)
	if !state.legacy && !slices.Contains(state.entries, xlStorageFormatFile) {
		return state, nil
	}

	raw, err := disk.ReadXL(ctx, bucket, object, false)
	if err != nil && !errors.Is(err, errFileNotFound) {
		// Without the inlined data the metadata is parsed while it is read.
		// Read the plain file to tell corruption from a failing drive.
		raw, err = disk.ReadXL(ctx, bucket, object, true)
	}
	if err != nil && !errors.Is(err, errFileNotFound) && !errors.Is(err, errFileCorrupt) {
		return state, err
	}
	var xl xlMetaV2
	if err != nil || xl.LoadOrConvert(raw.Buf) != nil {
		state.corrupt = true
		return state, nil
	}
	for i := range xl.versions {
		ver, err := xl.getIdx(i)
		if err != nil {
			state.corrupt = true
			continue
		}
		state.legacy = state.legacy || ver.Type == LegacyType
		// The stored data directory is not trusted to be a single path
		// segment, see isValidMetaDataDir.
		if dataDir := ver.getDataDir(); isValidMetaDataDir(dataDir) {
			state.dataDirs = append(state.dataDirs, dataDir)
		}
	}
	return state, nil
}

// listObjectData returns the parts of object that are on disk. Directories that
// its metadata doesn't refer to are not included, as they may belong to another
// object.
func listObjectData(ctx context.Context, disk StorageAPI, bucket, object string, state objectDriveState) (dirs []objectDataDir, err error) {
	if state.legacy {
		// Parts of xl.json objects are stored next to it.
		dirs = append(dirs, newObjectDataDir(object, state.entries))
	}
	entries := make(map[string]struct{}, len(state.entries))
	for _, entry := range state.entries {
		entries[entry] = struct{}{}
	}
	for _, dataDir := range state.dataDirs {
		entry := dataDir + SlashSeparator
		if _, ok := entries[entry]; !ok {
			continue // not on this drive, or listed already
		}
		delete(entries, entry)
		// The directory may be the path of another object, too, which is
		// likely for "legacy". Its parts are in the same place if that
		// object is in the old format itself, so keep them all.
		dir := pathJoin(object, dataDir)
		nested, err := readObjectDriveState(ctx, disk, bucket, dir)
		if err != nil {
			return nil, err
		}
		if !nested.legacy && !nested.corrupt {
			dirs = append(dirs, newObjectDataDir(dir, nested.entries))
		}
	}
	return dirs, nil
}

// newObjectDataDir selects the parts in entries, the listing of the directory
// path. Directories have a trailing slash there, and are never removed with
// their content because another object may be stored below them at any time.
func newObjectDataDir(path string, entries []string) objectDataDir {
	dir := objectDataDir{path: path}
	for _, name := range entries {
		if (strings.HasPrefix(name, "part.") || name == xlStorageFormatFileBackup) && !HasSuffix(name, SlashSeparator) {
			dir.parts = append(dir.parts, pathJoin(path, name))
		}
	}
	return dir
}
