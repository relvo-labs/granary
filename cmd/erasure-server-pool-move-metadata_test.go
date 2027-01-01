// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"crypto/md5"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// movePoolFixture has two pools. Everything is stored in the first one until it
// is moved to the second one.
type movePoolFixture struct {
	*replicaWorker
	z      *erasureServerPools
	bucket string
}

func newMovePoolFixture(t *testing.T, versioned bool) *movePoolFixture {
	t.Helper()
	z := newLocalLockFixture(t, 1, 1).z
	bucket, router, err := initAPIHandlerTest(t.Context(), z, nil, MakeBucketOptions{LockEnabled: versioned, VersioningEnabled: versioned})
	if err != nil {
		t.Fatal(err)
	}
	setObjectLayer(z)
	setBatchExpireStorageClass(t, z.serverPools[0].setDriveCount, "")
	f := &movePoolFixture{z: z, bucket: bucket}
	f.replicaWorker = newReplicaWorker(t, z, bucket, router, globalActiveCred)
	if !versioned {
		globalBucketMetadataSys.Set(bucket, newBucketMetadata(bucket))
	}
	f.suspend(1, true) // uploads go to the other pool
	return f
}

func (f *movePoolFixture) suspend(poolIdx int, suspended bool) {
	f.z.poolMetaMutex.Lock()
	defer f.z.poolMetaMutex.Unlock()
	pool := &f.z.poolMeta.Pools[poolIdx]
	pool.Decommission, pool.LastUpdate = nil, UTCNow()
	if suspended {
		pool.Decommission = &PoolDecommissionInfo{StartTime: UTCNow()}
	}
}

// move moves the bucket to the second pool.
func (f *movePoolFixture) move(t *testing.T, decom bool) {
	t.Helper()
	f.suspend(1, false)
	if decom {
		f.suspend(0, true)
		if err := f.z.decommissionPool(t.Context(), 0, f.z.serverPools[0], decomBucketInfo{Name: f.bucket}); err != nil {
			t.Fatal(err)
		}
		return
	}
	stats := func(status rebalStatus) *rebalanceStats {
		return &rebalanceStats{InitCapacity: 1 << 50, Participating: status == rebalStarted, Info: rebalanceInfo{StartTime: UTCNow(), Status: status}}
	}
	f.z.rebalMu.Lock()
	f.z.rebalMeta = &rebalanceMeta{PercentFreeGoal: 10, PoolStats: []*rebalanceStats{stats(rebalStarted), stats(rebalNone)}}
	f.z.rebalMu.Unlock()
	if err := f.z.rebalanceBucket(t.Context(), f.bucket, 0); err != nil {
		t.Fatal(err)
	}
}

// stored returns everything that a pool stores about the versions of an object,
// except for what depends on the drives.
func (f *movePoolFixture) stored(t *testing.T, poolIdx int, object string) map[string]string {
	t.Helper()
	raw, err := f.z.serverPools[poolIdx].sets[0].getDisks()[0].ReadXL(t.Context(), f.bucket, object, false)
	if IsErr(err, errFileNotFound) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var xl xlMetaV2
	if err = xl.LoadOrConvert(raw.Buf); err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{}
	for i := range xl.versions {
		v, err := xl.getIdx(i)
		if err != nil {
			t.Fatal(err)
		}
		name := fmt.Sprintf("version %d ", i)
		if m := v.DeleteMarker; m != nil {
			stored[name+"delete marker"] = fmt.Sprintf("%x %d %q", m.VersionID, m.ModTime, m.MetaSys)
			continue
		}
		o := v.ObjectV2
		stored[name+"ID"] = fmt.Sprintf("%x", o.VersionID)
		stored[name+"ModTime"] = fmt.Sprint(o.ModTime)
		stored[name+"Size"] = fmt.Sprint(o.Size)
		for n, number := range o.PartNumbers {
			part := fmt.Sprintf("size=%d actual=%d", o.PartSizes[n], o.PartActualSizes[n])
			if n < len(o.PartETags) {
				part += " etag=" + o.PartETags[n]
			}
			if n < len(o.PartIndices) {
				part += fmt.Sprintf(" index=%x", md5.Sum(o.PartIndices[n]))
			}
			stored[fmt.Sprintf("%spart %d", name, number)] = part
		}
		for k, v := range o.MetaUser {
			stored[name+"MetaUser "+k] = v
		}
		for k, v := range o.MetaSys {
			if k != ReservedMetadataPrefixLower+"inline-data" { // depends on where the content is
				stored[name+"MetaSys "+k] = fmt.Sprintf("%q", v)
			}
		}
	}
	return stored
}

// seen returns what clients see of a version.
func (f *movePoolFixture) seen(t *testing.T, e restoreEncoding, oi ObjectInfo) map[string]string {
	t.Helper()
	if restoreTestAll {
		return restoreSnapshot(t, f.router, f.root, e, oi)
	}
	rec := mpReplicaDo(t, f.router, http.MethodGet, getGetObjectURL("", oi.Bucket, oi.Name)+"?versionId="+oi.VersionID, nil, e.readHeader(), f.root)
	replicaLockOK(t, rec)
	seen := map[string]string{"content": fmt.Sprintf("%x", md5.Sum(rec.Body.Bytes()))}
	for key, values := range rec.Header() {
		if !equals(key, "Date", xhttp.AmzRequestID, xhttp.AmzRequestHostID, "X-Ratelimit-Limit", "X-Ratelimit-Remaining") {
			seen[key] = strings.Join(values, ",")
		}
	}
	return seen
}

// addMetadata changes metadata of a version without a request that would do so.
func (f *movePoolFixture) addMetadata(t *testing.T, oi ObjectInfo, metadata map[string]string) {
	t.Helper()
	if _, err := f.z.PutObjectMetadata(t.Context(), oi.Bucket, oi.Name, ObjectOptions{
		VersionID: oi.VersionID,
		EvalMetadataFn: func(oi *ObjectInfo, _ error) (ReplicateDecision, error) {
			maps.Copy(oi.UserDefined, metadata)
			return ReplicateDecision{}, nil
		},
	}); err != nil {
		t.Fatal(err)
	}
}

var moveHeaders = http.Header{
	"Expires": {"Thu, 01 Dec 2033 16:00:00 GMT"}, "Cache-Control": {"no-cache"}, "Content-Type": {"text/x-move"},
	"Content-Disposition": {"inline"}, "Content-Language": {"de"}, "Content-Encoding": {"identity"},
	"X-Amz-Meta-Color": {"blue"}, "X-Amz-Tagging": {"test=value&other=a%20b"},
}

func moveHeadersWith(kv ...string) http.Header {
	h := moveHeaders.Clone()
	for i := 0; i < len(kv); i += 2 {
		h[http.CanonicalHeaderKey(kv[i])] = []string{kv[i+1]}
	}
	return h
}

// TestMoveKeepsMetadata verifies that rebalancing and decommissioning store
// every version as it was (issue #281). GRANARY_TEST_RESTORE_ALL adds all kinds
// of encryption, and reads of ranges and parts.
func TestMoveKeepsMetadata(t *testing.T) {
	type object struct {
		name    string
		oi      ObjectInfo
		enc     restoreEncoding
		content []byte
		stored  map[string]string
		seen    map[string]string
		stays   bool // isn't moved
	}
	for _, decom := range []bool{false, true} {
		for _, versioned := range []bool{false, true} {
			t.Run(fmt.Sprintf("decommission=%t/versioned=%t", decom, versioned), func(t *testing.T) {
				f := newMovePoolFixture(t, versioned)
				var objects []*object
				put := func(name string, e restoreEncoding, headers ...http.Header) *object {
					t.Helper()
					e.setCompression(t)
					o := &object{name: name, enc: e}
					for _, h := range headers {
						o.oi, o.content = e.put(t, f.z, f.router, f.root, f.bucket, name, h)
					}
					objects = append(objects, o)
					return o
				}
				for _, e := range restoreEncodings() {
					if !restoreTestAll && !slices.Contains([]string{"plain", "sse-s3", "compressed"}, e.name) {
						continue
					}
					name := strings.ReplaceAll(e.String(), "/", "-")
					put(name, e, moveHeaders)
					put(name+"-bare", e, nil)
				}
				plain, multipart := restoreEncoding{name: "plain"}, restoreEncoding{name: "plain", multipart: true}
				for _, e := range []restoreEncoding{plain, multipart} {
					suffix := strings.ReplaceAll(e.String(), "/", "-")
					put("rrs-"+suffix, e, moveHeadersWith(xhttp.AmzStorageClass, storageclass.RRS))
					put("other-parts-"+suffix, restoreEncoding{name: "plain", multipart: e.multipart, numbers: []int{2, 5}}, moveHeaders)

					// The ETag of a replica doesn't have to match its content.
					o := put("etag-"+suffix, e, moveHeaders)
					f.addMetadata(t, o.oi, map[string]string{"etag": "0123456789abcdef0123456789abcdef-7"})

					o = put("replicated-"+suffix, e, moveHeaders)
					now := UTCNow().Format(time.RFC3339Nano)
					f.addMetadata(t, o.oi, map[string]string{
						ReservedMetadataPrefixLower + ReplicationStatus:    "arn1=COMPLETED;arn2=PENDING;",
						ReservedMetadataPrefixLower + ReplicationTimestamp: now,
						ReservedMetadataPrefixLower + ReplicaStatus:        replication.Replica.String(),
						ReservedMetadataPrefixLower + ReplicaTimestamp:     now,
						ReservedMetadataPrefixLower + TaggingTimestamp:     now,
					})

					o = put("transitioned-"+suffix, e, moveHeaders)
					f.transition(t, f.bucket, o.oi)
					o.stays = !decom // rebalancing skips it

					if !versioned {
						continue
					}
					o = put("restored-"+suffix, e, moveHeaders)
					f.transition(t, f.bucket, o.oi)
					f.restore(t, f.bucket, o.oi)

					until := UTCNow().Add(48 * time.Hour).Format(time.RFC3339)
					put("retention-"+suffix, e, moveHeadersWith(xhttp.AmzObjectLockMode, "GOVERNANCE", xhttp.AmzObjectLockRetainUntilDate, until))
					put("hold-"+suffix, e, moveHeadersWith(xhttp.AmzObjectLockLegalHold, "ON"))

					o = put("versions-"+suffix, e, moveHeaders, nil, moveHeadersWith(xhttp.AmzObjectTagging, "test=new", "Expires", "Fri, 02 Dec 2033 16:00:00 GMT"))
					if _, err := f.z.DeleteObject(t.Context(), f.bucket, o.name, ObjectOptions{Versioned: true}); err != nil {
						t.Fatal(err)
					}
				}
				for _, o := range objects {
					if o.stored = f.stored(t, 0, o.name); o.stored == nil || f.stored(t, 1, o.name) != nil {
						t.Fatalf("%s isn't in the first pool only", o.name)
					}
					o.oi = f.info(t, f.bucket, o.oi)
					o.seen = f.seen(t, o.enc, o.oi)
				}
				f.move(t, decom)
				for _, o := range objects {
					t.Run(o.name, func(t *testing.T) {
						if o.stays {
							restoreDiff(t, "still in the source", o.stored, f.stored(t, 0, o.name))
							return
						}
						if f.stored(t, 0, o.name) != nil {
							t.Error("not moved")
						}
						stored := f.stored(t, 1, o.name)
						for key := range stored {
							// These are derived from the state of the version, and only added if missing.
							if _, ok := o.stored[key]; !ok && (strings.HasSuffix(key, " "+xhttp.AmzBucketReplicationStatus) ||
								strings.HasSuffix(key, " "+ReservedMetadataPrefix+"actual-size")) {
								delete(stored, key)
							}
						}
						restoreDiff(t, "stored", o.stored, stored)
						restoreDiff(t, "seen by clients", o.seen, f.seen(t, o.enc, o.oi))
						after := f.info(t, f.bucket, o.oi)
						if after.UserTags != o.oi.UserTags || !after.Expires.Equal(o.oi.Expires) {
							t.Errorf("tags %q, expires %v, want %q and %v", after.UserTags, after.Expires, o.oi.UserTags, o.oi.Expires)
						}
					})
				}
			})
		}
	}
}

// TestMoveKeepsTagRules verifies that policies and lifecycle rules select a
// moved object by the same tags as before.
func TestMoveKeepsTagRules(t *testing.T) {
	for _, decom := range []bool{false, true} {
		t.Run(fmt.Sprintf("decommission=%t", decom), func(t *testing.T) {
			f := newMovePoolFixture(t, true)
			user := newTaggingTestUser(t)
			resource := fmt.Sprintf(`"Resource":"arn:aws:s3:::%s/*"`, f.bucket)
			setTaggingTestPolicy(t, f.bucket, user, `{"Effect":"Allow","Action":"s3:GetObject",`+resource+`},
				{"Effect":"Deny","Action":"s3:GetObject",`+resource+`,"Condition":{"StringEquals":{"s3:ExistingObjectTag/class":"secret"}}}`)
			lc, err := lifecycle.ParseLifecycleConfig(strings.NewReader(`<LifecycleConfiguration><Rule><ID>r</ID><Status>Enabled</Status>
				<Filter><Tag><Key>class</Key><Value>temporary</Value></Tag></Filter><Expiration><Days>1</Days></Expiration></Rule></LifecycleConfiguration>`))
			if err != nil {
				t.Fatal(err)
			}
			check := func(step string) {
				t.Helper()
				for tag, want := range map[string]struct {
					code    int
					expires bool
				}{
					"secret": {http.StatusForbidden, false}, "temporary": {http.StatusOK, true}, "": {http.StatusOK, false},
				} {
					rec := existingTagsTestRequest(t, f.router, http.MethodGet, getGetObjectURL("", f.bucket, "object-"+tag), "", nil, user)
					if rec.Code != want.code {
						t.Errorf("%s: GET with tag %q returns HTTP %d, want %d", step, tag, rec.Code, want.code)
					}
					oi, err := f.z.GetObjectInfo(t.Context(), f.bucket, "object-"+tag, ObjectOptions{Versioned: true})
					if err != nil {
						t.Fatal(err)
					}
					opts := oi.ToLifecycleOpts()
					opts.ModTime = opts.ModTime.Add(-72 * time.Hour)
					if expires := lc.Eval(opts).Action == lifecycle.DeleteAction; expires != want.expires {
						t.Errorf("%s: object with tag %q expires: %t, want %t", step, tag, expires, want.expires)
					}
				}
			}
			for _, tag := range []string{"secret", "temporary", ""} {
				h := http.Header{}
				if tag != "" {
					h.Set(xhttp.AmzObjectTagging, "class="+tag)
				}
				restoreEncoding{name: "plain"}.put(t, f.z, f.router, f.root, f.bucket, "object-"+tag, h)
			}
			check("before")
			f.move(t, decom)
			check("after")
		})
	}
}

// TestDataMovementMetadata verifies that the metadata of the source isn't
// changed, and that nothing is added without tags and expiry.
func TestDataMovementMetadata(t *testing.T) {
	meta := map[string]string{"x-amz-meta-a": "b"}
	oi := ObjectInfo{UserDefined: meta}
	if got := dataMovementMetadata(oi); !maps.Equal(got, meta) {
		t.Errorf("got %q", got)
	}
	oi.UserTags, oi.Expires = "a=b", time.Date(2033, 12, 1, 16, 0, 0, 0, time.UTC)
	want := map[string]string{"x-amz-meta-a": "b", xhttp.AmzObjectTagging: "a=b", "expires": "Thu, 01 Dec 2033 16:00:00 GMT"}
	if got := dataMovementMetadata(oi); !maps.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if len(meta) != 1 {
		t.Errorf("the metadata of the source was changed: %q", meta)
	}
	if got := dataMovementMetadata(ObjectInfo{UserTags: "a=b"}); len(got) != 1 {
		t.Errorf("got %q", got)
	}
}
