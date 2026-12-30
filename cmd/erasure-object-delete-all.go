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

	"github.com/google/uuid"
	"github.com/minio/pkg/v3/sync/errgroup"
)

// maxUnreferencedDirChecks limits how many directories that merely look like
// data directories are inspected per drive. Objects may be nested below the
// deleted one under any number of UUID names.
const maxUnreferencedDirChecks = 1000

// objectDriveState is what one drive stores in the directory of an object.
type objectDriveState struct {
	entries  []string // as returned by ListDir
	dataDirs []string // data directories its metadata refers to
	legacy   bool     // has a version in the xl.json format
	corrupt  bool     // has metadata that can't be parsed
}

// deleteAllVersions permanently deletes all versions of exactly one object.
//
// The directory of the object can't be removed as a whole, since it also holds
// the objects whose names have this one as a path prefix. Only the metadata of
// the object and its parts are removed, using storage calls that all nodes of a
// cluster support. DeleteVersions isn't used because it removes the whole
// directory of an xl.json object, and adds free versions for transitioned ones,
// while their remote object may still be used by another pool.
//
// Moving the metadata away on a write quorum of drives commits the delete. If
// that fails the metadata is moved back, and no data has been touched. Once it
// is committed, data that can't be removed merely takes up space.
func (er erasureObjects) deleteAllVersions(ctx context.Context, bucket, object string) error {
	disks := er.getDisks()
	// Same write quorum as for any other delete, see deleteObjectVersion.
	writeQuorum := len(disks)/2 + 1

	states := make([]objectDriveState, len(disks))
	g := errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() (err error) {
			if disks[index] == nil {
				return errDiskNotFound
			}
			states[index], err = readObjectDriveState(ctx, disks[index], bucket, object)
			return err
		}, index)
	}
	errs := g.Wait()
	// Modify nothing unless enough drives can take part.
	if err := reduceWriteQuorumErrs(ctx, errs, objectOpIgnoredErrs, writeQuorum); err != nil {
		return err
	}

	// A drive may have data of versions that are missing in its own metadata.
	var legacy bool
	dataDirs := make(map[string]struct{})
	for _, state := range states {
		legacy = legacy || state.legacy
		for _, dataDir := range state.dataDirs {
			dataDirs[dataDir] = struct{}{}
		}
	}

	// Don't stop halfway if the caller goes away.
	ctx = context.WithoutCancel(ctx)
	tmpID := mustGetUUID()

	g = errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() error {
			if errs[index] != nil {
				return errs[index]
			}
			return forObjectMetadata(states[index].entries, func(name string) error {
				return disks[index].RenameFile(ctx, bucket, pathJoin(object, name), minioMetaTmpBucket, pathJoin(tmpID, name))
			})
		}, index)
	}
	commitErrs := g.Wait()
	// A full drive may have no space for the temporary directory. Remove its
	// metadata directly, but only if this is going to commit the delete.
	if full := countErrs(commitErrs, errDiskFull); full > 0 && countErrs(commitErrs, nil)+full >= writeQuorum {
		g = errgroup.WithNErrs(len(disks))
		for index := range disks {
			g.Go(func() error {
				if !errors.Is(commitErrs[index], errDiskFull) {
					return commitErrs[index]
				}
				return forObjectMetadata(states[index].entries, func(name string) error {
					return disks[index].Delete(ctx, bucket, pathJoin(object, name), DeleteOptions{})
				})
			}, index)
		}
		commitErrs = g.Wait()
	}
	if err := reduceWriteQuorumErrs(ctx, commitErrs, objectOpIgnoredErrs, writeQuorum); err != nil {
		g = errgroup.WithNErrs(len(disks))
		for index := range disks {
			g.Go(func() error {
				if errs[index] != nil {
					return nil
				}
				// Includes failed drives, which may have moved some of it.
				return forObjectMetadata(states[index].entries, func(name string) error {
					err := disks[index].RenameFile(ctx, minioMetaTmpBucket, pathJoin(tmpID, name), bucket, pathJoin(object, name))
					if errors.Is(err, errFileNotFound) {
						return nil // wasn't moved
					}
					return err
				})
			}, index)
		}
		for index, uerr := range g.Wait() {
			if uerr != nil {
				storageLogIf(ctx, fmt.Errorf("unable to restore the metadata of %s/%s on %s, it needs healing: %w", bucket, object, disks[index], uerr))
			}
		}
		return err
	}

	g = errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() error {
			if commitErrs[index] != nil {
				return nil // still has its metadata, to be healed
			}
			return deleteObjectData(ctx, disks[index], bucket, object, states[index].entries, dataDirs, legacy)
		}, index)
	}
	for index, derr := range g.Wait() {
		if derr != nil {
			storageLogIf(ctx, fmt.Errorf("unable to remove all data of deleted object %s/%s on %s: %w", bucket, object, disks[index], derr))
		}
	}
	er.deleteAll(ctx, minioMetaTmpBucket, tmpID)
	return nil
}

// forObjectMetadata calls fn for all metadata files in entries, the listing of
// an object directory. It returns the first error.
func forObjectMetadata(entries []string, fn func(name string) error) (err error) {
	for _, name := range []string{xlStorageFormatFileV1, xlStorageFormatFile} {
		if slices.Contains(entries, name) {
			if merr := fn(name); merr != nil && err == nil {
				err = merr
			}
		}
	}
	return err
}

// readObjectDriveState returns what disk stores for object. Metadata that is
// missing or corrupted is not an error, such an object must be deletable.
func readObjectDriveState(ctx context.Context, disk StorageAPI, bucket, object string) (state objectDriveState, err error) {
	state.entries, err = disk.ListDir(ctx, "", bucket, object, -1)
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
	if errors.Is(err, errFileNotFound) || errors.Is(err, errFileCorrupt) {
		state.corrupt = true
		return state, nil
	}
	if err != nil {
		return state, err
	}

	var xl xlMetaV2
	if xl.LoadOrConvert(raw.Buf) != nil {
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

// deleteObjectData removes the parts of object from disk. entries lists the
// directory of the object, dataDirs has the names of its data directories. It
// carries on after an error and returns the first one.
func deleteObjectData(ctx context.Context, disk StorageAPI, bucket, object string, entries []string, dataDirs map[string]struct{}, legacy bool) (err error) {
	failed := func(derr error) {
		if err == nil {
			err = derr
		}
	}
	if legacy {
		// Parts of xl.json objects are stored next to it.
		if derr := deleteParts(ctx, disk, bucket, object, entries); derr != nil {
			failed(derr)
		}
	}

	var checked int
	for _, entry := range entries {
		dir, isDir := strings.CutSuffix(entry, SlashSeparator)
		if !isDir {
			continue
		}
		_, referenced := dataDirs[dir]
		if !referenced {
			// Possibly left behind by an interrupted upload, or unknown
			// because the metadata is corrupted.
			if _, perr := uuid.Parse(dir); perr != nil || len(dir) != 36 || checked >= maxUnreferencedDirChecks {
				continue
			}
			checked++
		}

		// The directory may be the path of another object, too, which is
		// likely for "legacy". Its parts are in the same place if that
		// object is in the old format itself, so keep them all.
		nested, derr := readObjectDriveState(ctx, disk, bucket, pathJoin(object, dir))
		if derr != nil {
			failed(derr)
			continue
		}
		if nested.legacy || nested.corrupt {
			continue
		}
		if !referenced && slices.ContainsFunc(nested.entries, func(name string) bool {
			return !isPartFile(name) && name != xlStorageFormatFileBackup
		}) {
			continue
		}
		if derr = deleteParts(ctx, disk, bucket, pathJoin(object, dir), nested.entries); derr != nil {
			failed(derr)
		}
	}
	return err
}

// deleteParts removes the parts listed in entries from dir, and dir itself if
// it is empty then. It never removes a directory recursively, because another
// object may be stored below it at the same time.
func deleteParts(ctx context.Context, disk StorageAPI, bucket, dir string, entries []string) error {
	var paths []string
	for _, name := range entries {
		if isPartFile(name) || name == xlStorageFormatFileBackup {
			paths = append(paths, pathJoin(dir, name))
		}
	}
	if len(paths) == 0 {
		return disk.Delete(ctx, bucket, dir, DeleteOptions{})
	}
	last := len(paths) - 1
	if last > 0 {
		if err := disk.DeleteBulk(ctx, bucket, paths[:last]...); err != nil {
			return err
		}
	}
	// This also removes empty parent directories. Recursive just makes it
	// move the file to the trash, instead of waiting for its removal.
	return disk.Delete(ctx, bucket, paths[last], DeleteOptions{Recursive: true, Immediate: true})
}

// isPartFile reports whether name, an entry returned by ListDir, is a file with
// object data. Directories have a trailing slash.
func isPartFile(name string) bool {
	return strings.HasPrefix(name, "part.") && !HasSuffix(name, SlashSeparator)
}
