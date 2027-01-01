// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	xhttp "github.com/relvo-labs/granary/internal/http"
)

// markerIn returns the name of a folder marker that belongs to the given set.
func (f *objectLockFixture) markerIn(prefix string, poolIdx, setIdx int) string {
	for i := 0; ; i++ {
		if name := fmt.Sprintf("%s-%d/", prefix, i); f.z.serverPools[poolIdx].getHashedSetIndex(encodeDirObject(name)) == setIdx {
			return name
		}
	}
}

// readHook calls before when it is read for the first time.
type readHook struct {
	io.Reader
	before func()
}

func (r *readHook) Read(p []byte) (int, error) {
	if before := r.before; before != nil {
		r.before = nil
		before()
	}
	return r.Reader.Read(p)
}

// TestCopyChecksFolderMarkerWithLock verifies that CopyObject looks for a
// protected folder marker (#177) while it has the locks of the marker in every
// pool (#263). A copy between sets on different nodes only gets them after it has
// read the source.
func TestCopyChecksFolderMarkerWithLock(t *testing.T) {
	forEachObjectLockDeployment(t, func(t *testing.T, f *objectLockFixture) {
		for _, content := range []string{"", "replacement"} {
			for dstSet := range f.z.serverPools[0].sets {
				t.Run(fmt.Sprintf("%d bytes to set %d", len(content), dstSet), func(t *testing.T) {
					marker := f.markerIn(fmt.Sprintf("marker-%d", len(content)), 0, dstSet)
					src := f.objectIn(fmt.Sprintf("src-%d", len(content)), 0, len(f.z.serverPools[0].sets)-1-dstSet)
					for name, data := range map[string]string{src: content, marker: "original"} {
						if _, err := f.z.PutObject(t.Context(), lockNodesTestBucket, name, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""),
							ObjectOptions{Versioned: name == src}); err != nil {
							t.Fatal(err)
						}
					}
					hold := func() {
						if _, err := f.z.PutObjectMetadata(t.Context(), lockNodesTestBucket, marker, ObjectOptions{
							VersionID: nullVersionID,
							EvalMetadataFn: func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
								oi.UserDefined[strings.ToLower(xhttp.AmzObjectLockLegalHold)] = "ON"
								return ReplicateDecision{}, nil
							},
						}); err != nil {
							t.Error(err)
						}
					}
					gr := f.openSource(t, src)
					closed := false
					opts := ObjectOptions{
						Versioned: true, VersionID: nullVersionID,
						CloseSourceFn: func() { closed = true; gr.Close() },
					}
					write := &folderMarkerWrite{empty: content == ""}
					if err := write.check(t.Context(), lockNodesTestBucket, marker, f.z.GetObjectInfo, &opts); err != nil {
						t.Fatal(err)
					}
					check, checks := opts.CheckPrecondFn, 0
					opts.CheckPrecondFn = func(oi ObjectInfo) bool {
						checks++
						for _, pool := range f.z.serverPools {
							if !f.locked(pool.getHashedSet(encodeDirObject(marker)), encodeDirObject(marker)) {
								t.Errorf("checked without the lock of pool %d", pool.poolIndex)
							}
						}
						return check(oi)
					}
					reader := &readHook{Reader: gr}
					if f.z.readsLockOtherNodes() {
						reader.before = hold // the marker isn't locked yet
					} else {
						hold()
					}
					info := gr.ObjInfo
					info.PutObjReader = mustGetPutObjReader(t, reader, info.Size, "", "")

					_, kept, err := write.put(nil, func() (ObjectInfo, error) {
						return f.z.CopyObject(t.Context(), lockNodesTestBucket, src, lockNodesTestBucket, marker, info, ObjectOptions{Versioned: true}, opts)
					})
					if checks != 1 {
						t.Errorf("%d checks, want 1", checks)
					}
					if f.z.readsLockOtherNodes() && !closed {
						t.Error("the source was not closed before the marker was locked")
					}
					if content == "" && (err != nil || !kept) {
						t.Errorf("kept %t with %v, want the protected marker", kept, err)
					}
					if content != "" && !errors.As(err, &ObjectLocked{}) {
						t.Errorf("result %v, want ObjectLocked", err)
					}
					got := folderMarkerGet(t, f.z, lockNodesTestBucket, marker)
					if got.Content != "original" || got.Versions != 1 || got.Metadata[lockHoldKey] != "ON" {
						t.Errorf("the protected marker changed: %+v", got)
					}
					gr.Close()
					f.awaitUnlocked(t, encodeDirObject(marker), src)
				})
			}
		}
	})
}
