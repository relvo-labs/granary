// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"fmt"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/minio/madmin-go/v3"
	"github.com/relvo-labs/granary/internal/bucket/replication"
)

const (
	markerStatusKey      = ReservedMetadataPrefixLower + ReplicationStatus
	markerTimeKey        = ReservedMetadataPrefixLower + ReplicationTimestamp
	markerReplicaKey     = ReservedMetadataPrefixLower + ReplicaStatus
	markerReplicaTimeKey = ReservedMetadataPrefixLower + ReplicaTimestamp
)

// TestAddDeleteMarkerAsRead verifies that a delete marker is stored as it was read from
// another drive, also after it was sent to another node, so that all drives have the
// same one. It was stored without its replication and purge state (#282, #294).
func TestAddDeleteMarkerAsRead(t *testing.T) {
	const early, late = "2027-01-01T01:02:03.000000004Z", "2027-01-02T01:02:03.000000004Z"
	for _, tt := range []struct {
		name string
		meta map[string]string
	}{
		{"no state", nil},
		{"purge pending", map[string]string{VersionPurgeStatusKey: "arn:a=PENDING;"}},
		{"purge failed", map[string]string{VersionPurgeStatusKey: "arn:a=COMPLETE;arn:b=FAILED;"}},
		{"purge in old format", map[string]string{VersionPurgeStatusKey: "PENDING"}},
		{"pending", map[string]string{markerStatusKey: "arn:a=PENDING;", markerTimeKey: "0001-01-01T00:00:00Z"}},
		{"failed", map[string]string{markerStatusKey: "arn:a=COMPLETED;arn:b=FAILED;", markerTimeKey: late}},
		{"completed", map[string]string{markerStatusKey: "arn:a=COMPLETED;", markerTimeKey: late}},
		{"completed in old format", map[string]string{markerStatusKey: "COMPLETED", markerTimeKey: late}},
		{"replica", map[string]string{markerReplicaKey: "REPLICA", markerReplicaTimeKey: late}},
		{"only the replication time", map[string]string{markerTimeKey: late}},
		{"only the replica time", map[string]string{markerReplicaTimeKey: late}},
		{"replica sent on", map[string]string{markerStatusKey: "arn:a=COMPLETED;", markerTimeKey: late, markerReplicaKey: "REPLICA", markerReplicaTimeKey: early}},
		{"replica after sending", map[string]string{markerStatusKey: "arn:a=COMPLETED;", markerTimeKey: early, markerReplicaKey: "REPLICA", markerReplicaTimeKey: late}},
		{"completed and purge pending", map[string]string{markerStatusKey: "arn:a=COMPLETED;", markerTimeKey: late, VersionPurgeStatusKey: "arn:a=PENDING;"}},
		{"reset", map[string]string{markerStatusKey: "arn:a=COMPLETED;", markerTimeKey: late, targetResetHeader("arn:a"): late + ";id"}},
		// An update stores the state again with the ARN as name (#282).
		{"reset and update", map[string]string{VersionPurgeStatusKey: "arn:a=PENDING;", targetResetHeader("arn:a"): late + ";id", "arn:a": late + ";id"}},
		{"cleanup record", map[string]string{
			ReservedMetadataPrefixLower + freeVersion: "", metaTierName: "TIER", metaTierObjName: "remote", metaTierVersionID: "",
		}},
		{"cleanup record and purge pending", map[string]string{
			ReservedMetadataPrefixLower + freeVersion: "", metaTierName: "TIER", metaTierObjName: "remote", VersionPurgeStatusKey: "arn:a=PENDING;",
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stored := xlMetaV2Version{Type: DeleteType, WrittenByVersion: globalVersionUnix, DeleteMarker: &xlMetaV2DeleteMarker{
				VersionID: uuid.New(), ModTime: UTCNow().UnixNano(), MetaSys: make(map[string][]byte),
			}}
			for k, v := range tt.meta {
				stored.DeleteMarker.MetaSys[k] = []byte(v)
			}
			var from xlMetaV2
			if err := from.addVersion(stored); err != nil {
				t.Fatal(err)
			}
			fi, err := stored.ToFileInfo("bucket", "object", true)
			if err != nil {
				t.Fatal(err)
			}
			fi.SetHealing()
			msg, err := fi.MarshalMsg(nil)
			if err != nil {
				t.Fatal(err)
			}
			var received FileInfo
			if _, err = received.UnmarshalMsg(msg); err != nil {
				t.Fatal(err)
			}

			var to xlMetaV2
			for range 2 { // new, and in place of the same one
				if err = to.AddVersion(received); err != nil {
					t.Fatal(err)
				}
				got, err := to.getIdx(0)
				if err != nil {
					t.Fatal(err)
				}
				if len(to.versions) != 1 || to.versions[0].header != from.versions[0].header {
					t.Errorf("stored %v with %q,\nwant %v with %q", to.versions[0].header, got.DeleteMarker.MetaSys, from.versions[0].header, stored.DeleteMarker.MetaSys)
				}
				if len(tt.meta) <= 1 && !bytes.Equal(to.versions[0].meta, from.versions[0].meta) { // otherwise the order differs
					t.Errorf("stored %q, want %q", to.versions[0].meta, from.versions[0].meta)
				}
			}
		})
	}
}

// deleteMarkerStates are replication states as requests and the replication set them.
var deleteMarkerStates = map[string]ReplicationState{
	"none":          {},
	"pending":       {ReplicationStatusInternal: "arn:a=PENDING;", Targets: replicationStatusesMap("arn:a=PENDING;")},
	"failed":        {ReplicationStatusInternal: "arn:a=COMPLETED;arn:b=FAILED;", Targets: replicationStatusesMap("arn:a=COMPLETED;arn:b=FAILED;"), ReplicationTimeStamp: time.Unix(1800000000, 5)},
	"completed":     {ReplicationStatusInternal: "arn:a=COMPLETED;", Targets: replicationStatusesMap("arn:a=COMPLETED;"), ReplicationTimeStamp: time.Unix(1800000000, 5)},
	"old format":    {ReplicationStatusInternal: "REPLICA"},
	"replica":       {ReplicaStatus: replication.Replica, ReplicaTimeStamp: time.Unix(1800000000, 5)},
	"purge pending": {VersionPurgeStatusInternal: "arn:a=PENDING;", PurgeTargets: versionPurgeStatusesMap("arn:a=PENDING;")},
	"purge failed":  {VersionPurgeStatusInternal: "arn:a=FAILED;", PurgeTargets: versionPurgeStatusesMap("arn:a=FAILED;")},
	"both": {
		ReplicationStatusInternal: "arn:a=COMPLETED;", Targets: replicationStatusesMap("arn:a=COMPLETED;"), ReplicationTimeStamp: time.Unix(1800000000, 5),
		VersionPurgeStatusInternal: "arn:a=PENDING;", PurgeTargets: versionPurgeStatusesMap("arn:a=PENDING;"),
	},
}

// TestAddDeleteMarkerLikeDelete verifies that a drive without the object stores a new
// delete marker like one that has other versions of it.
func TestAddDeleteMarkerLikeDelete(t *testing.T) {
	for name, state := range deleteMarkerStates {
		for _, versionID := range []string{mustGetUUID(), ""} {
			t.Run(fmt.Sprintf("%s/null %t", name, versionID == ""), func(t *testing.T) {
				fi := FileInfo{VersionID: versionID, Deleted: true, MarkDeleted: true, ModTime: UTCNow(), ReplicationState: state}
				var deleted, added xlMetaV2
				if _, err := deleted.DeleteVersion(fi); err != nil {
					t.Fatal(err)
				}
				if err := added.AddVersion(fi); err != nil {
					t.Fatal(err)
				}
				want, err := deleted.getIdx(0)
				if err != nil {
					t.Fatal(err)
				}
				got, err := added.getIdx(0)
				if err != nil {
					t.Fatal(err)
				}
				if added.versions[0].header != deleted.versions[0].header || fmt.Sprintf("%q", got.DeleteMarker.MetaSys) != fmt.Sprintf("%q", want.DeleteMarker.MetaSys) {
					t.Errorf("stored %q, want %q", got.DeleteMarker.MetaSys, want.DeleteMarker.MetaSys)
				}
				if name == "none" && len(got.DeleteMarker.MetaSys) != 0 || name != "none" && len(got.DeleteMarker.MetaSys) == 0 {
					t.Errorf("metadata %q", got.DeleteMarker.MetaSys)
				}
				for k, v := range got.DeleteMarker.MetaSys {
					if len(v) == 0 {
						t.Errorf("%s is empty", k)
					}
				}
			})
		}
	}
}

// putMarkerState stores a version and a delete marker with a replication state. The kind
// of the marker is "marker" or "null marker".
func (f *healFreeVersionFixture) putMarkerState(t *testing.T, kind string, state ReplicationState) (bucket, object string, versions []movedVersion) {
	t.Helper()
	bucket, object, versions = f.putPurgePending(t, purgeRuleMarker, "local", kind)
	marker, err := f.drives[0].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	// Like a node with this drive does it.
	for _, drive := range f.drives {
		if err = drive.DeleteVersion(t.Context(), bucket, object, FileInfo{
			Name: object, VersionID: marker.VersionID, ModTime: marker.ModTime, Deleted: true, MarkDeleted: true, ReplicationState: state,
		}, false, DeleteOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return bucket, object, versions
}

// TestHealDeleteMarkerState verifies that all drives have the same delete marker after
// each of them lost the object and was healed. Without its state, a replicated marker
// could be sent again, and one whose removal is pending hid the version below.
func TestHealDeleteMarkerState(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, way := range healWays {
			for name, state := range deleteMarkerStates {
				t.Run(way.name+"/"+name, func(t *testing.T) {
					bucket, object, versions := f.putMarkerState(t, "marker", state)
					want := f.headers(t, f.drives[0], bucket, object)
					f.assertDrives(t, bucket, object, want)
					listed := f.listed(t, bucket, object)
					for i := range f.drives {
						f.lose(t, bucket, object, i)
						way.do(t, f, bucket, object, []int{i})
					}
					f.assertDrives(t, bucket, object, want)
					if got := f.listed(t, bucket, object); fmt.Sprint(got) != fmt.Sprint(listed) {
						t.Errorf("listed %q, want %q", got, listed)
					}
					if state.VersionPurgeStatusInternal != "" {
						f.purge(t, bucket, object, versions[1].id, replication.VersionPurgeComplete)
						f.assertVersions(t, bucket, object, versions[:1])
					}
				})
			}
		}
	})
}

// TestHealDrivesPurgePending verifies that no lifecycle rule takes a version below a
// delete marker whose removal waits to be replicated, after every drive was replaced
// (#294). The marker was healed without that state and then counted as a real one.
func TestHealDrivesPurgePending(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		scan := healWays[0].do
		for _, test := range []struct {
			name, rule string
			kinds      []string
		}{
			{"noncurrent", freeVersionRuleExpire, []string{"local", "~marker"}},
			{"noncurrent", freeVersionRuleExpire, []string{"tiered", "!marker"}},
			{"noncurrent", freeVersionRuleExpire, []string{"null", "~marker"}},
			{"delete marker", purgeRuleDelMarker, []string{"local", "!marker"}},
			{"expired marker", purgeRuleMarker, []string{"local", "~marker"}},
		} {
			for _, way := range healWays[1:] {
				t.Run(fmt.Sprintf("%s/%v/%s", test.name, test.kinds, way.name), func(t *testing.T) {
					bucket, object, versions := f.putPurgePending(t, test.rule, test.kinds...)
					want := f.headers(t, f.drives[0], bucket, object)
					for i := range f.drives {
						queued := expireAfter(t, f.z, func() {
							f.lose(t, bucket, object, i)
							way.do(t, f, bucket, object, []int{i})
							scan(t, f, bucket, object, []int{i})
							if i == len(f.drives)-1 {
								for n := range f.drives {
									scan(t, f, bucket, object, []int{n})
								}
							}
							f.s3(t, http.MethodGet, bucket, object, nil, nil, "")
							f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {versions[0].id}}, nil, "")
							f.s3(t, http.MethodGet, bucket, "", url.Values{"list-type": {"2"}}, nil, "")
							f.s3(t, http.MethodGet, bucket, "", url.Values{"versions": {""}}, nil, "")
						}, nil)
						if len(queued) != 0 {
							t.Errorf("after healing drive %d: queued %v", i, queued)
						}
					}
					f.assertDrives(t, bucket, object, want)
					f.assertContent(t, bucket, object, versions[0].id, versions[0].content)
					f.purge(t, bucket, object, versions[1].id, replication.VersionPurgeComplete)
					f.assertContent(t, bucket, object, "", versions[0].content)
				})
			}
		}
	})
}

// TestHealDeleteMarkerMixedReleases verifies that drives of upgraded nodes get the
// state, also if another drive lost it when an earlier release healed it. The
// replication stores it there again when it continues.
func TestHealDeleteMarkerMixedReleases(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for name, state := range deleteMarkerStates {
			for _, test := range []struct {
				kind string
				old  int
			}{
				{"marker", 0},
				{"marker", len(f.drives) - 1},
				{"null marker", 0},
				{"null marker", len(f.drives) - 1},
			} {
				old := test.old
				t.Run(fmt.Sprintf("%s/%s/old %d", name, test.kind, old), func(t *testing.T) {
					bucket, object, versions := f.putMarkerState(t, test.kind, state)
					if (versions[1].id == nullVersionID) != (test.kind == "null marker") {
						t.Fatalf("setup: marker with ID %s", versions[1].id)
					}
					want := f.headers(t, f.drives[0], bucket, object)
					marker, err := f.drives[old].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
					if err != nil {
						t.Fatal(err)
					}
					if err = f.drives[old].DeleteVersion(t.Context(), bucket, object, FileInfo{VersionID: marker.VersionID}, false, DeleteOptions{}); err != nil {
						t.Fatal(err)
					}
					if _, err = f.drives[old].RenameData(t.Context(), minioMetaTmpBucket, mustGetUUID(), plainMarker(marker), bucket, object, RenameOptions{}); err != nil {
						t.Fatal(err)
					}
					for i := range f.drives {
						if i != old {
							f.lose(t, bucket, object, i)
							healByAdmin(madmin.HealNormalScan)(t, f, bucket, object, nil)
							if got := f.headers(t, f.drives[i], bucket, object); fmt.Sprint(got) != fmt.Sprint(want) {
								t.Errorf("drive %d has versions %q, want %q", i, got, want)
							}
						}
					}
					if state.VersionPurgeStatusInternal == "" {
						return
					}
					f.purge(t, bucket, object, versions[1].id, replication.VersionPurgeFailed)
					for i, drive := range f.drives {
						if got := f.purgeStates(t, drive, bucket, object)[0]; got != versions[1].id+" FAILED" {
							t.Errorf("drive %d has %q after another try", i, got)
						}
					}
				})
			}
		}
	})
}

// TestDeleteMarkerStateOnNewDrives verifies that drives that have no version of the
// object yet store a new delete marker with its state, like the others.
func TestDeleteMarkerStateOnNewDrives(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for name, state := range deleteMarkerStates {
			for _, lost := range append(f.lostDrives(), f.drivesOf(len(f.drives), true)) {
				for _, moved := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/new on %v/moved %t", name, lost, moved), func(t *testing.T) {
						bucket, object := f.versions[true], f.object(mustGetUUID())
						f.store(func() { f.putVersions(t, bucket, object, "local") })
						f.lose(t, bucket, object, lost...)
						oi, err := f.z.serverPools[f.source].DeleteObject(t.Context(), bucket, object, ObjectOptions{
							VersionID: mustGetUUID(), Versioned: true, MTime: UTCNow(), DeleteMarker: true, DataMovement: moved, DeleteReplication: state,
						})
						if err != nil {
							t.Fatal(err)
						}
						var want map[string]string
						for i, drive := range f.drives {
							fi, err := drive.ReadVersion(t.Context(), "", bucket, object, oi.VersionID, ReadOptions{})
							if err != nil {
								t.Fatal(err)
							}
							if want == nil {
								want = fi.Metadata
							}
							if !maps.Equal(fi.Metadata, want) || (len(want) == 0) != (name == "none") {
								t.Errorf("drive %d has %q, want %q", i, fi.Metadata, want)
							}
							for k, v := range fi.Metadata {
								if strings.TrimSpace(v) == "" {
									t.Errorf("drive %d: %s is empty", i, k)
								}
							}
						}
					})
				}
			}
		}
	})
}

// TestHealDrivesObjectPurgePending verifies the same for object versions whose deletion
// waits to be replicated. They are not restored on a healed drive. Tiered ones are
// stored as delete markers there, which must not count as real ones.
func TestHealDrivesObjectPurgePending(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for _, rule := range []string{freeVersionRuleExpire, purgeRuleDelMarker} {
			for _, kinds := range [][]string{{"local", "~local"}, {"local", "!tiered"}, {"tiered", "~tiered"}} {
				for _, way := range healWays[1:3] {
					t.Run(fmt.Sprintf("%s/%v/%s", rule[1:10], kinds, way.name), func(t *testing.T) {
						bucket, object, versions := f.putPurgePending(t, rule, kinds...)
						queued := expireAfter(t, f.z, func() {
							for i := range f.drives {
								f.lose(t, bucket, object, i)
								way.do(t, f, bucket, object, []int{i})
							}
							for i := range f.drives {
								healWays[0].do(t, f, bucket, object, []int{i})
							}
							f.s3(t, http.MethodGet, bucket, object, url.Values{"versionId": {versions[0].id}}, nil, "")
							f.s3(t, http.MethodGet, bucket, "", url.Values{"versions": {""}}, nil, "")
						}, nil)
						if len(queued) != 0 {
							t.Errorf("queued %v", queued)
						}
						f.assertContent(t, bucket, object, versions[0].id, versions[0].content)
					})
				}
			}
		}
	})
}

// TestHealDeleteMarkerOtherID verifies that the state of another delete marker of the
// same time isn't taken for one that the latest marker has lost. The drive would get the
// other marker, and with its state the version below could be read again.
func TestHealDeleteMarkerOtherID(t *testing.T) {
	forEachHealFreeVersionFixture(t, func(t *testing.T, f *healFreeVersionFixture) {
		for name, state := range deleteMarkerStates {
			t.Run(name, func(t *testing.T) {
				bucket, object, versions := f.putPurgePending(t, purgeRuleMarker, "local", "marker")
				want := f.headers(t, f.drives[0], bucket, object)
				last := len(f.drives) - 1
				marker, err := f.drives[last].ReadVersion(t.Context(), "", bucket, object, versions[1].id, ReadOptions{})
				if err != nil {
					t.Fatal(err)
				}
				if err = f.drives[last].DeleteVersion(t.Context(), bucket, object, marker, false, DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
				other := FileInfo{Name: object, VersionID: mustGetUUID(), ModTime: marker.ModTime, Deleted: true, MarkDeleted: true, ReplicationState: state}
				if err = f.drives[last].DeleteVersion(t.Context(), bucket, object, other, false, DeleteOptions{}); err != nil {
					t.Fatal(err)
				}
				if fi, err := f.drives[last].ReadVersion(t.Context(), "", bucket, object, "", ReadOptions{}); err != nil || fi.VersionID != other.VersionID || !fi.ModTime.Equal(marker.ModTime) {
					t.Fatalf("setup: latest version %+v, %v", fi, err)
				}
				f.lose(t, bucket, object, 0)
				// The API heals versions by ID. Only without one, the latest version of each drive is read.
				for _, id := range []string{"", versions[0].id} {
					if _, err = f.set.healObject(t.Context(), bucket, object, id, madmin.HealOpts{}, false, false); err != nil {
						t.Error(err)
					}
				}
				for i, drive := range f.drives[:last] {
					if got := f.headers(t, drive, bucket, object); fmt.Sprint(got) != fmt.Sprint(want) {
						t.Errorf("drive %d has %v, want %v", i, got, want)
					}
				}
			})
		}
	})
}
