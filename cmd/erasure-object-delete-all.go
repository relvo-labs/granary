// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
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
}

// deleteAllVersions permanently deletes all versions of exactly one object.
//
// The directory of the object can't be removed as a whole, since it also holds
// the objects whose names have this one as a path prefix. Only the metadata of
// the object and its data directories are removed, using storage calls that all
// nodes of a cluster support. DeleteVersions isn't used because it removes the
// whole directory of an xl.json object, and adds free versions for transitioned
// ones, while their remote object may still be used by another pool.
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
	// Remove nothing unless enough drives can take part. Otherwise neither
	// the object nor its absence might be left with a quorum.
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

	g = errgroup.WithNErrs(len(disks))
	for index := range disks {
		g.Go(func() error {
			if errs[index] != nil {
				return errs[index]
			}
			return deleteObjectFiles(ctx, disks[index], bucket, object, states[index].entries, dataDirs, legacy)
		}, index)
	}
	return reduceWriteQuorumErrs(ctx, g.Wait(), objectOpIgnoredErrs, writeQuorum)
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
		return state, nil
	}
	if err != nil {
		return state, err
	}

	var xl xlMetaV2
	if xl.LoadOrConvert(raw.Buf) != nil {
		return state, nil
	}
	for i := range xl.versions {
		ver, err := xl.getIdx(i)
		if err != nil {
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

// deleteObjectFiles removes the files of object from disk. entries lists the
// directory of the object, dataDirs has the names of its data directories.
// Metadata goes last, an interrupted delete can then be repeated or healed and
// doesn't leave data behind that nothing refers to.
func deleteObjectFiles(ctx context.Context, disk StorageAPI, bucket, object string, entries []string, dataDirs map[string]struct{}, legacy bool) error {
	remove := func(name string, recursive bool) error {
		return disk.Delete(ctx, bucket, pathJoin(object, name), DeleteOptions{Recursive: recursive, Immediate: recursive})
	}

	var checked int
	for _, entry := range entries {
		dir, isDir := strings.CutSuffix(entry, SlashSeparator)
		if !isDir {
			// Parts of xl.json objects are stored next to it.
			if legacy && isPartFile(entry) {
				if err := remove(entry, false); err != nil {
					return err
				}
			}
			continue
		}

		_, referenced := dataDirs[dir]
		if !referenced {
			// Possibly left behind by an interrupted upload, or unknown
			// because the metadata is corrupted.
			if _, err := uuid.Parse(dir); err != nil || len(dir) != 36 || checked >= maxUnreferencedDirChecks {
				continue
			}
			checked++
		}

		files, err := disk.ListDir(ctx, "", bucket, pathJoin(object, dir), -1)
		if errors.Is(err, errFileNotFound) {
			continue
		}
		if err != nil {
			return err
		}
		dataOnly := !slices.ContainsFunc(files, func(name string) bool {
			return !isPartFile(name) && name != xlStorageFormatFileBackup
		})
		switch {
		case dataOnly && len(files) > 0 && dir != legacyDataDir:
			if err = remove(dir, true); err != nil {
				return err
			}
		case referenced && !slices.Contains(files, xlStorageFormatFileV1):
			// The name isn't exclusive to the data directory, which is likely
			// for "legacy": it may be the path of another object, too. Remove
			// the parts one by one, the directory is removed with the last
			// file in it. Parts next to an xl.json belong to that object.
			for _, name := range files {
				if isPartFile(name) || name == xlStorageFormatFileBackup {
					if err = remove(pathJoin(dir, name), false); err != nil {
						return err
					}
				}
			}
			if len(files) == 0 {
				if err = remove(dir, false); err != nil {
					return err
				}
			}
		}
	}

	for _, name := range []string{xlStorageFormatFileV1, xlStorageFormatFile} {
		if slices.Contains(entries, name) {
			if err := remove(name, false); err != nil {
				return err
			}
		}
	}
	return nil
}

// isPartFile reports whether name, an entry returned by ListDir, is a file with
// object data. Directories have a trailing slash.
func isPartFile(name string) bool {
	return strings.HasPrefix(name, "part.") && !HasSuffix(name, SlashSeparator)
}
