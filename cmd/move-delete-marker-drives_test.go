// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"math/bits"
	"net/http"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/replication"
)

// markerMove is an object whose delete marker is in the source, and on some drives
// of the destination.
type markerMove struct {
	object        string
	kept          bool // in the source after the first move
	stored        uint // drives of the destination with the marker
	source        markerVariant
	dest          func(drive int) markerVariant
	wantPurge     bool // the marker must still be removed from the other site
	wantCompleted bool // moved as soon as all drives are online
}

type markerVariant struct {
	state int
	age   time.Duration // compared to the marker in the source
}

// markerStates are the replication states of a marker.
var markerStates = []ReplicationState{
	{},
	{ReplicationStatusInternal: "arn:a=PENDING;", ReplicationTimeStamp: time.Unix(1700000000, 0)},
	{ReplicationStatusInternal: "arn:a=COMPLETED;", ReplicationTimeStamp: time.Unix(1700000000, 0)},
	{ReplicaStatus: replication.Replica, ReplicaTimeStamp: time.Unix(1700000000, 0)},
	{ReplicationStatusInternal: "arn:a=COMPLETED;", ReplicationTimeStamp: time.Unix(1700000000, 0), VersionPurgeStatusInternal: "arn:a=PENDING;"},
}

const markerStatePurge = 4

// markerDrives writes objects directly to the drives, as there are many of them.
type markerDrives struct {
	*tieredMoveFixture
	n        int // drives per pool
	bucket   string
	marker   FileInfo
	template [2][][]byte // by destination and source: metadata of the object on each drive
}

func newMarkerDrives(t *testing.T, n int, null bool) *markerDrives {
	t.Helper()
	resetTestGlobals()
	pf := newPartialUploadFixture(t, newLocalLockFixtureWithDrives(t, n, 1, 1), (n-1)/2)
	f := &markerDrives{tieredMoveFixture: newTieredMoveFixture(t, newSourcePoolFixture(pf)), n: n}
	f.bucket = f.versions[true]
	const object = "template"
	f.putVersions(t, f.bucket, object, "local")
	restore := f.replaceDrives(f.source, func(_ int, drive StorageAPI) StorageAPI {
		return &moveDisk{StorageAPI: drive, bucket: f.bucket, deleteMetadata: errFaultyDisk}
	})
	f.decommission(t, f.bucket)
	restore()
	for i, pool := range []int{0, f.source} {
		for _, drive := range f.z.serverPools[pool].sets[0].getDisks() {
			buf, err := drive.ReadAll(t.Context(), f.bucket, object+"/"+xlStorageFormatFile)
			if err != nil {
				t.Fatal(err)
			}
			f.template[i] = append(f.template[i], buf)
			if err = drive.Delete(t.Context(), f.bucket, object, DeleteOptions{Recursive: true}); err != nil {
				t.Fatal(err)
			}
		}
	}
	f.marker = FileInfo{Deleted: true, VersionID: mustGetUUID(), ModTime: UTCNow()}
	if null {
		f.marker.VersionID = ""
	}
	return f
}

func (f *markerDrives) write(t *testing.T, drive StorageAPI, template []byte, object string, variant *markerVariant) {
	t.Helper()
	if variant != nil {
		var xl xlMetaV2
		if err := xl.Load(template); err != nil {
			t.Fatal(err)
		}
		fi := f.marker
		fi.ModTime = fi.ModTime.Add(-variant.age)
		fi.ReplicationState = markerStates[variant.state]
		fi.ReplicationState.Targets = replicationStatusesMap(fi.ReplicationState.ReplicationStatusInternal)
		fi.ReplicationState.PurgeTargets = versionPurgeStatusesMap(fi.ReplicationState.VersionPurgeStatusInternal)
		if _, err := xl.DeleteVersion(fi); err != nil {
			t.Fatal(err)
		}
		var err error
		if template, err = xl.AppendTo(nil); err != nil {
			t.Fatal(err)
		}
	}
	if err := drive.WriteAll(t.Context(), f.bucket, object+"/"+xlStorageFormatFile, template); err != nil {
		t.Fatal(err)
	}
}

func (f *markerDrives) put(t *testing.T, m markerMove) {
	t.Helper()
	for i, drive := range f.drives {
		f.write(t, drive, f.template[1][i], m.object, &m.source)
	}
	for i, drive := range f.z.serverPools[0].sets[0].getDisks() {
		if m.stored>>i&1 == 0 {
			f.write(t, drive, f.template[0][i], m.object, nil)
			continue
		}
		variant := m.dest(i)
		f.write(t, drive, f.template[0][i], m.object, &variant)
	}
}

// check verifies that the marker has write quorum if the move counted as complete,
// that the object is still in the source otherwise, and that it is never readable.
func (f *markerDrives) check(t *testing.T, name string, moves []markerMove, failed int64, decom, online bool) {
	t.Helper()
	versionID := f.marker.VersionID
	if versionID == "" {
		versionID = nullVersionID
	}
	var kept int64
	for i, m := range moves {
		msg := fmt.Sprintf("%s, marker on %0*b with source %v", name, f.n, m.stored, m.source)
		var inSource, stored, purge int
		for _, drive := range f.drives {
			if fi, err := drive.ReadVersion(t.Context(), "", f.bucket, m.object, versionID, ReadOptions{}); err == nil && fi.Deleted {
				inSource++
			}
		}
		for _, drive := range f.z.serverPools[0].sets[0].getDisks() {
			if fi, err := drive.ReadVersion(t.Context(), "", f.bucket, m.object, versionID, ReadOptions{}); err == nil && fi.Deleted && fi.ModTime.Equal(f.marker.ModTime) {
				stored++
				if fi.ReplicationState.VersionPurgeStatusInternal != "" {
					purge++
				}
			}
		}
		switch {
		case inSource == f.n:
			kept++
			moves[i].kept = true
			if online && m.wantCompleted {
				t.Errorf("%s: not moved with all drives online", msg)
			}
		case inSource != 0:
			t.Errorf("%s: %d drives of the source have the marker", msg, inSource)
		case stored < f.n/2+1 || online && m.kept && stored != f.n:
			t.Errorf("%s: moved, but the marker is on %d of %d drives", msg, stored, f.n)
		case m.wantPurge && purge < f.n/2+1:
			t.Errorf("%s: moved, but only %d of %d drives know that the marker has to be removed", msg, purge, f.n)
		}
		if rec := f.s3(t, http.MethodGet, f.bucket, m.object, nil, nil, ""); rec.Code != http.StatusNotFound {
			t.Errorf("%s: GET of the deleted object: HTTP %d, %d drives with the marker, %d in the source", msg, rec.Code, stored, inSource)
		}
	}
	if decom && failed != kept {
		t.Errorf("%s: %d objects are in the source, but %d failed", name, kept, failed)
	}
}

// TestMoveDeleteMarkerDrives moves a marker that some drives of the destination
// already have, while some are offline. It was removed from drives that had it, and
// that counted as stored, so fewer drives than the write quorum had it afterwards.
func TestMoveDeleteMarkerDrives(t *testing.T) {
	same := func(int) markerVariant { return markerVariant{} }
	for ti, tt := range []struct {
		name   string
		drives []int
		null   bool
		move   func(offline, stored uint) markerMove
	}{
		{"same marker", []int{4, 5, 7}, false, func(uint, uint) markerMove { return markerMove{dest: same, wantCompleted: true} }},
		{"replication states", []int{4, 5}, false, func(offline, stored uint) markerMove {
			i := int(offline + stored)
			state := i % len(markerStates)
			return markerMove{
				source: markerVariant{state: state},
				dest: func(drive int) markerVariant {
					return markerVariant{state: (i/len(markerStates) + drive) % len(markerStates)}
				},
				wantPurge: state == markerStatePurge, wantCompleted: true,
			}
		}},
		{"request in the destination", []int{4}, false, func(offline, stored uint) markerMove {
			return markerMove{
				dest:      func(int) markerVariant { return markerVariant{state: markerStatePurge} },
				wantPurge: bits.OnesCount(stored&^offline) >= 2, wantCompleted: true, // if the marker can be read
			}
		}},
		// This is not expected. The marker must not get lost, but may need a decision.
		{"another time", []int{4, 5}, false, func(offline, stored uint) markerMove {
			i := int(offline + stored)
			state := i % len(markerStates)
			return markerMove{
				source: markerVariant{state: state},
				dest: func(drive int) markerVariant {
					return markerVariant{age: []time.Duration{-time.Second, 0, time.Second}[(i/len(markerStates)+drive*(i%7))%3]}
				},
				wantPurge: state == markerStatePurge,
			}
		}},
		// The one of the source can be read, but has no write quorum.
		{"another time on half of the drives", []int{4}, false, func(offline, stored uint) markerMove {
			i := int(offline + stored)
			return markerMove{
				source:    markerVariant{state: markerStatePurge}, // this updates the marker, but not its time
				wantPurge: true,
				dest: func(drive int) markerVariant {
					return markerVariant{age: time.Duration((drive+i)%4/2) * time.Second}
				},
			}
		}},
		{"older null version", []int{4}, true, func(uint, uint) markerMove {
			return markerMove{dest: func(int) markerVariant { return markerVariant{age: time.Second} }, wantCompleted: true}
		}},
		{"null version with replication states", []int{5}, true, func(offline, stored uint) markerMove {
			i := int(offline + stored)
			state := i % len(markerStates)
			return markerMove{
				source: markerVariant{state: state},
				dest: func(drive int) markerVariant {
					return markerVariant{state: (i/len(markerStates) + drive) % len(markerStates), age: time.Duration(i&1) * time.Second}
				},
				wantPurge: state == markerStatePurge,
			}
		}},
	} {
		for _, n := range tt.drives {
			t.Run(fmt.Sprintf("%s/%d drives", tt.name, n), func(t *testing.T) {
				f := newMarkerDrives(t, n, tt.null)
				for offline := range uint(1) << n {
					if n > 5 && offline&(offline+1) != 0 {
						continue // drives are alike, so only the number matters
					}
					var moves []markerMove
					for stored := range uint(1) << n {
						online, other := stored>>bits.OnesCount(offline), stored&offline
						if n > 5 && (online&(online+1) != 0 || other&(other+1) != 0) {
							continue
						}
						m := tt.move(offline, stored)
						m.object, m.stored = fmt.Sprintf("object-%d", stored), stored
						moves = append(moves, m)
					}
					for _, decom := range []bool{true, false} {
						if ti > 0 && decom == (bits.OnesCount(offline)&1 == 0) {
							continue // to save time, both use the same code
						}
						name := fmt.Sprintf("decommission %t, offline %0*b", decom, n, offline)
						for _, m := range moves {
							f.put(t, m)
						}
						restore := f.replaceDrives(0, func(i int, drive StorageAPI) StorageAPI {
							if offline>>i&1 == 1 {
								return nil
							}
							return drive
						})
						failed := f.move(t, decom, f.bucket)
						restore()
						f.check(t, name, moves, failed, decom, false)
						failed = f.move(t, decom, f.bucket)
						f.check(t, name+", then online", moves, failed, decom, true)
					}
					if t.Failed() {
						break
					}
				}
			})
		}
	}
}

// TestMergeReplicationTargets verifies that no target of the source is lost, and that
// the state of the destination is kept.
func TestMergeReplicationTargets(t *testing.T) {
	for _, tt := range []struct{ dst, src, want string }{
		{"", "", ""},
		{"", "a=PENDING;", "a=PENDING;"},
		{"a=COMPLETED;", "", "a=COMPLETED;"},
		{"a=COMPLETED;", "a=PENDING;", "a=COMPLETED;"},
		{"a=COMPLETED;", "a=COMPLETED;b=PENDING;", "a=COMPLETED;b=PENDING;"},
		{"b=FAILED;", "a=PENDING;c=COMPLETED;", "a=PENDING;b=FAILED;c=COMPLETED;"},
		// Written by old releases
		{"", "PENDING", "PENDING"},
		{"COMPLETED", "PENDING", "COMPLETED"},
		{"COMPLETED", "a=PENDING;", "COMPLETED"},
		{"a=COMPLETED;", "PENDING", "a=COMPLETED;"},
	} {
		if got := mergeReplicationTargets(tt.dst, tt.src); got != tt.want {
			t.Errorf("%q and %q: got %q, want %q", tt.dst, tt.src, got, tt.want)
		}
	}
}
