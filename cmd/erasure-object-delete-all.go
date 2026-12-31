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

	type poolVersion struct {
		set *erasureObjects
		oi  ObjectInfo
	}
	var (
		found       []poolVersion
		numVersions int
	)
	for _, pool := range z.serverPools {
		set := pool.getHashedSet(object)
		fi, err := set.readLatestVersion(ctx, bucket, object)
		if errors.Is(err, errFileNotFound) {
			continue
		}
		if err != nil {
			return toObjectErr(err, bucket, object)
		}
		oi := fi.ToObjectInfo(bucket, object, opts.Versioned || opts.VersionSuspended)
		numVersions += oi.NumVersions
		found = append(found, poolVersion{set, oi})
	}
	if len(found) == 0 {
		return notFound
	}
	// The latest version is the last one then. If pools have the same version it
	// is that of the first pool, which is also the one that is read.
	slices.Reverse(found)
	slices.SortStableFunc(found, func(a, b poolVersion) int { return a.oi.ModTime.Compare(b.oi.ModTime) })
	latest := found[len(found)-1].oi

	// Reading the pools can take a while, so get the rules only now.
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
	for _, v := range found {
		if !v.oi.ModTime.Equal(latest.ModTime) {
			continue
		}
		// If pools have the same version its tags can differ, as they are only
		// updated in one of them. It isn't known which are current, so all of
		// them have to be due.
		//
		// Rules treat a delete marker differently if it is the only version, so
		// count those in all pools. The replication config only matters for the
		// expiration of single versions.
		v.oi.NumVersions = numVersions
		if !evalActionFromLifecycle(ctx, *lc, lr, nil, v.oi).Action.DeleteAll() {
			return notFound
		}
	}

	// Delete the latest version last. If a pool fails, no older version takes
	// its place, and the object can expire again.
	for _, v := range found {
		// An offline drive still has the object when it returns. Don't report
		// it as deleted unless enough drives have confirmed that.
		if err := v.set.deleteAllVersionsFromDisks(ctx, bucket, object, errDiskNotFound); err != nil {
			return toObjectErr(err, bucket, object)
		}
	}
	return nil
}

// readLatestVersion returns the latest version of object, or errFileNotFound if
// it has none, for deciding whether to delete all of them. The object must be
// locked by the caller.
//
// Either takes more than half of the drives, which have to agree. The version is
// the latest one on any drive, and needs as many copies as it has data blocks.
// Anything else is an error. That is stricter than getObjectFileInfo, which can
// return an older version, or take dangling versions for a missing object.
func (er erasureObjects) readLatestVersion(ctx context.Context, bucket, object string) (FileInfo, error) {
	disks := er.getDisks()
	quorum := len(disks)/2 + 1
	rawArr, errs := readAllRawFileInfo(ctx, disks, bucket, object, false)

	// Tags are updated in place, so a drive can have missed that.
	type copyState struct {
		versionID, tags string
		modTime         int64
	}
	copies := make(map[copyState][]FileInfo)
	var latest FileInfo
	for i := range disks {
		if errs[i] != nil {
			continue
		}
		var (
			xl xlMetaV2
			fi FileInfo
		)
		if errs[i] = xl.LoadOrConvert(rawArr[i].Buf); errs[i] == nil {
			// This is errFileNotFound if there are only free versions.
			fi, errs[i] = xl.ToFileInfo(bucket, object, "", false, true)
		}
		if errs[i] == nil {
			state := copyState{fi.VersionID, fi.Metadata[xhttp.AmzObjectTagging], fi.ModTime.UnixNano()}
			copies[state] = append(copies[state], fi)
			if fi.ModTime.After(latest.ModTime) {
				latest = fi
			}
		}
	}

	missing := countErrs(errs, errFileNotFound)
	if len(copies) == 0 && missing >= quorum {
		return FileInfo{}, errFileNotFound
	}
	for _, fis := range copies {
		if len(fis) < quorum || !fis[0].ModTime.Equal(latest.ModTime) {
			continue
		}
		if !fis[0].Deleted {
			quorum = max(quorum, fis[0].Erasure.DataBlocks)
		}
		if fi, err := pickValidFileInfo(ctx, fis, latest.ModTime, "", quorum); err == nil {
			return fi, nil
		}
		break
	}

	// Some drives don't have the latest version. They missed the upload, or the
	// others missed that it was deleted. Healing restores or removes it, but the
	// scanner doesn't heal an object that it expires, so ask for it here. That
	// needs an answer from all drives, and doesn't help if only tags differ.
	answered, differs := missing, missing > 0
	for state, fis := range copies {
		answered += len(fis)
		if state.versionID != latest.VersionID || state.modTime != latest.ModTime.UnixNano() {
			differs = true
		}
	}
	if differs && answered == len(disks) {
		er.addPartial(bucket, object, latest.VersionID)
	}
	return FileInfo{}, errErasureReadQuorum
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
	return er.deleteAllVersionsFromDisks(ctx, bucket, object, nil)
}

// deleteAllVersionsFromDisks implements deleteAllVersions. Drives that are known
// to be offline have the result offlineErr. If that is nil they count as if they
// had deleted the object, like in deletePrefix.
func (er erasureObjects) deleteAllVersionsFromDisks(ctx context.Context, bucket, object string, offlineErr error) error {
	disks := er.getDisks()
	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() error {
			if disks[index] == nil {
				return offlineErr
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
