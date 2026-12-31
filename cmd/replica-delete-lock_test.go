// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"crypto/md5"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/pkg/v3/policy"
	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	xhttp "github.com/relvo-labs/granary/internal/http"
	"github.com/relvo-labs/granary/internal/once"
)

// replicaDeleteEnv is a bucket with Object Lock on one kind of deployment.
type replicaDeleteEnv struct {
	z      *erasureServerPools
	bucket string
	router http.Handler
	cred   auth.Credentials // may delete and replicate deletes
	bypass auth.Credentials // may also bypass GOVERNANCE

	// pool stores the version to delete. If it isn't the first one, the first
	// pool has a newer version of the same object.
	pool int
}

// replicaDeleteRun calls fn for a single drive, a single pool, and two pools
// with the version in the pool of the latest version or in the other one.
func replicaDeleteRun(t *testing.T, fn func(t *testing.T, e *replicaDeleteEnv)) {
	run := func(name string, obj ObjectLayer, bucket string, router http.Handler, pool int) {
		t.Run(name, func(t *testing.T) {
			replicaRepairBucket(t, bucket)
			actions := []string{"s3:DeleteObject", "s3:ReplicateDelete"}
			fn(t, &replicaDeleteEnv{
				z: obj.(*erasureServerPools), bucket: bucket, router: router, pool: pool,
				cred:   newSSEReplTestUser(t, bucket, actions...),
				bypass: newSSEReplTestUser(t, bucket, append(actions, "s3:BypassGovernanceRetention")...),
			})
		})
	}
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, _ auth.Credentials, t *testing.T) {
		run(instance, obj, bucket, router, 0)
	}})

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	resetTestGlobals()
	defer resetTestGlobals()
	dirs, err := getRandomDisks(8)
	if err != nil {
		t.Fatal(err)
	}
	defer removeRoots(dirs)
	obj, _, err := initObjectLayer(ctx, append(mustGetPoolEndpoints(0, dirs[:4]...), mustGetPoolEndpoints(1, dirs[4:]...)...))
	if err != nil {
		t.Fatal(err)
	}
	defer obj.Shutdown(context.Background())
	bucket, router, err := initAPIHandlerTest(ctx, obj, nil, MakeBucketOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = newTestConfig(globalMinioDefaultRegion, obj); err != nil {
		t.Fatal(err)
	}
	run("Pools/latest", obj, bucket, router, 0)
	other := getRandomBucketName()
	if err = obj.MakeBucket(ctx, other, MakeBucketOptions{}); err != nil {
		t.Fatal(err)
	}
	run("Pools/other", obj, other, router, 1)
}

func (e *replicaDeleteEnv) putIn(t *testing.T, pool int, object, version string, age time.Duration, lock map[string]string) string {
	t.Helper()
	oi, err := e.z.serverPools[pool].PutObject(t.Context(), e.bucket, encodeDirObject(object), mustGetPutObjReader(t, strings.NewReader("original"), 8, "", ""), ObjectOptions{
		Versioned: true, VersionID: version, UserDefined: cloneMSS(lock), MTime: UTCNow().Add(-age),
	})
	if err != nil {
		t.Fatal(err)
	}
	if version == nullVersionID {
		return version
	}
	return oi.VersionID
}

// put stores the version to delete, and its newer sibling.
func (e *replicaDeleteEnv) put(t *testing.T, object, version string, lock map[string]string) string {
	t.Helper()
	version = e.putIn(t, e.pool, object, version, time.Hour, lock)
	if e.pool != 0 && !isDirObject(object) {
		e.putIn(t, 0, object, "", time.Minute, nil)
	}
	return version
}

// replicaDeleteState is a version as stored in one pool.
type replicaDeleteState struct {
	Info ObjectInfo
	Err  string
}

func (e *replicaDeleteEnv) state(t *testing.T, object, version string) (state []replicaDeleteState) {
	t.Helper()
	for _, pool := range e.z.serverPools {
		oi, err := pool.GetObjectInfo(t.Context(), e.bucket, encodeDirObject(object), ObjectOptions{VersionID: version, Versioned: true})
		s := replicaDeleteState{Info: oi}
		if err != nil {
			s.Err = err.Error()
			if !isErrVersionNotFound(err) && !isErrObjectNotFound(err) && !isErrMethodNotAllowed(err) {
				t.Fatal(err)
			}
		}
		state = append(state, s)
	}
	return state
}

// versions returns the versions of all pools, delete markers with a suffix.
func (e *replicaDeleteEnv) versions(t *testing.T, object string) (versions []string) {
	t.Helper()
	for i, pool := range e.z.serverPools {
		set := pool.getHashedSet(encodeDirObject(object))
		for _, disk := range set.getDisks() {
			if disk == nil {
				continue
			}
			raw, err := disk.ReadXL(t.Context(), e.bucket, encodeDirObject(object), false)
			if err != nil {
				break
			}
			fivs, err := getFileInfoVersions(raw.Buf, e.bucket, object, true)
			if err != nil {
				t.Fatal(err)
			}
			for _, fi := range fivs.Versions {
				id := fi.VersionID
				if id == "" {
					id = nullVersionID
				}
				if fi.Deleted {
					id += "/marker"
				}
				versions = append(versions, fmt.Sprintf("%d/%s", i, id))
			}
			break
		}
	}
	return versions
}

func (e *replicaDeleteEnv) has(t *testing.T, object, version string) bool {
	t.Helper()
	for _, s := range e.state(t, object, version) {
		if s.Info.Name != "" {
			return true
		}
	}
	return false
}

func (e *replicaDeleteEnv) delete(t *testing.T, object, query string, header http.Header, cred auth.Credentials) *httptest.ResponseRecorder {
	t.Helper()
	target := getDeleteObjectURL("", e.bucket, object)
	if query != "" {
		target += "?" + query
	}
	return mpReplicaDo(t, e.router, http.MethodDelete, target, nil, header, cred)
}

// refused deletes a protected version and checks that nothing changed.
func (e *replicaDeleteEnv) refused(t *testing.T, object, version, query string, header http.Header, cred auth.Credentials) {
	t.Helper()
	e.refusedWith(t, object, version, query, header, cred, "")
}

// refusedWith is refused with another error than the WORM rejection.
func (e *replicaDeleteEnv) refusedWith(t *testing.T, object, version, query string, header http.Header, cred auth.Credentials, code string) {
	t.Helper()
	state, versions := e.state(t, object, version), e.versions(t, object)
	rec := e.delete(t, object, query, header, cred)
	switch {
	case rec.Code == http.StatusNoContent:
		t.Errorf("HTTP %d; want a rejection", rec.Code)
	case code == "":
		replicaRepairLocked(t, rec)
	case mpReplicaErrorCode(t, rec) != code:
		t.Errorf("HTTP %d: %s; want %s", rec.Code, rec.Body.String(), code)
	}
	if after := e.versions(t, object); !reflect.DeepEqual(versions, after) {
		t.Errorf("versions changed from %v to %v", versions, after)
	}
	if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
		t.Errorf("version changed from %+v to %+v", state, after)
	}
}

func (e *replicaDeleteEnv) accepted(t *testing.T, object, query string, header http.Header, cred auth.Credentials) {
	t.Helper()
	if rec := e.delete(t, object, query, header, cred); rec.Code != http.StatusNoContent {
		t.Errorf("HTTP %d: %s; want 204", rec.Code, rec.Body.String())
	}
}

// replicaDeleteHeader is what the replication worker sends.
func replicaDeleteHeader(marker bool) http.Header {
	h := http.Header{
		xhttp.AmzBucketReplicationStatus:    {"REPLICA"},
		xhttp.MinIOSourceReplicationRequest: {"true"},
		xhttp.MinIOSourceMTime:              {UTCNow().Format(time.RFC3339Nano)},
	}
	if marker {
		h.Set(xhttp.MinIOSourceDeleteMarker, "true")
	}
	return h
}

func replicaDeleteLocks() map[string]map[string]string {
	return map[string]map[string]string{
		"compliance": {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
		"governance": {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(48 * time.Hour)},
		"hold":       {lockHoldKey: "ON"},
	}
}

var replicaDeleteTargets = []struct{ name, suffix, version string }{
	{"version", "", ""}, {"null", "", nullVersionID}, {"directory", "/", nullVersionID},
}

// setPurge records that the deletion of a version waits to be replicated.
func (e *replicaDeleteEnv) setPurge(t *testing.T, object, version string, status VersionPurgeStatusType) {
	t.Helper()
	internal := "arn:minio:replication::test:other=" + string(status) + ";"
	if _, err := e.z.serverPools[e.pool].DeleteObject(t.Context(), e.bucket, encodeDirObject(object), ObjectOptions{
		VersionID: version, Versioned: true,
		DeleteReplication: ReplicationState{VersionPurgeStatusInternal: internal, PurgeTargets: versionPurgeStatusesMap(internal)},
	}); err != nil {
		t.Fatal(err)
	}
	if oi := e.state(t, object, version)[e.pool].Info; oi.VersionPurgeStatus != status || !oi.DeleteMarker {
		t.Fatalf("unexpected state: %+v", oi)
	}
}

// Whatever a replicated delete says about itself, it must not remove a version
// that is still protected (#195).
func TestAPIReplicaDeleteLockedVersion(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		for lockName, lock := range replicaDeleteLocks() {
			for _, target := range replicaDeleteTargets {
				for _, marker := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/marker=%t", lockName, target.name, marker), func(t *testing.T) {
						object := fmt.Sprintf("locked-%s-%s-%t%s", lockName, target.name, marker, target.suffix)
						version := e.put(t, object, target.version, lock)
						e.refused(t, object, version, "versionId="+version, replicaDeleteHeader(marker), e.cred)
						if target.name == "directory" { // always the null version
							e.refused(t, object, version, "", replicaDeleteHeader(marker), e.cred)
						}
					})
					// A version waiting for its deletion to be replicated is
					// read like a delete marker, but still has its content.
					t.Run(fmt.Sprintf("%s/%s/marker=%t/purging", lockName, target.name, marker), func(t *testing.T) {
						object := fmt.Sprintf("purging-%s-%s-%t%s", lockName, target.name, marker, target.suffix)
						version := e.put(t, object, target.version, lock)
						for _, status := range []VersionPurgeStatusType{replication.VersionPurgePending, replication.VersionPurgeFailed} {
							e.setPurge(t, object, version, status)
							e.refused(t, object, version, "versionId="+version, replicaDeleteHeader(marker), e.cred)
						}
					})
				}
			}
		}
	})
}

// The protection does not depend on how a request spells its claims.
func TestAPIReplicaDeleteLockedRequests(t *testing.T) {
	with := func(marker bool, changes http.Header) http.Header {
		h := replicaDeleteHeader(marker)
		for k, v := range changes {
			if v == nil {
				delete(h, k)
			} else {
				h[k] = v
			}
		}
		return h
	}
	const status, request, marker = xhttp.AmzBucketReplicationStatus, xhttp.MinIOSourceReplicationRequest, xhttp.MinIOSourceDeleteMarker
	headers := map[string]http.Header{
		"status-only":        {status: {"REPLICA"}},
		"status-marker":      {status: {"REPLICA"}, marker: {"true"}},
		"request-only":       {request: {"true"}},
		"request-marker":     {request: {"true"}, marker: {"true"}},
		"request-empty":      with(true, http.Header{request: {""}}),
		"status-lower-case":  with(true, http.Header{status: {"replica"}}),
		"status-duplicate":   with(true, http.Header{status: {"REPLICA", "REPLICA"}}),
		"status-conflict":    with(true, http.Header{status: {"REPLICA", "COMPLETED"}}),
		"status-conflict-2":  with(true, http.Header{status: {"COMPLETED", "REPLICA"}}),
		"marker-duplicate":   with(true, http.Header{marker: {"true", "true"}}),
		"marker-conflict":    with(true, http.Header{marker: {"true", "false"}}),
		"request-duplicate":  with(true, http.Header{request: {"true", "false"}}),
		"mixed-case-names":   {"x-aMz-rEpLiCaTiOn-sTaTuS": {"REPLICA"}, "x-mInIo-sOuRcE-rEpLiCaTiOn-reQueSt": {"true"}, "x-mInIo-sOuRcE-dElEtEmArKeR": {"true"}},
		"bypass-unpermitted": with(false, http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}}),
		"no-mtime":           with(true, http.Header{xhttp.MinIOSourceMTime: nil}),
	}
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		for lockName, lock := range replicaDeleteLocks() {
			for name, header := range headers {
				t.Run(lockName+"/header/"+name, func(t *testing.T) {
					object := "header-" + lockName + "-" + name
					version := e.put(t, object, "", lock)
					code := ""
					switch {
					case strings.HasPrefix(name, "marker-"): // header is signed once
						code = "SignatureDoesNotMatch"
					case name == "bypass-unpermitted" && lockName == "governance":
						code = "AccessDenied"
					}
					e.refusedWith(t, object, version, "versionId="+version, header, e.cred, code)
				})
			}
			for name, query := range map[string]func(version string) string{
				"upper-case":   func(v string) string { return "versionId=" + strings.ToUpper(v) },
				"no-hyphens":   func(v string) string { return "versionId=" + strings.ReplaceAll(v, "-", "") },
				"braces":       func(v string) string { return "versionId=" + url.QueryEscape("{"+v+"}") },
				"urn":          func(v string) string { return "versionId=" + url.QueryEscape("urn:uuid:"+v) },
				"spaces":       func(v string) string { return "versionId=%20" + v + "%20" },
				"escaped":      func(v string) string { return "%76ersionId=%" + fmt.Sprintf("%x", v[0]) + v[1:] },
				"duplicate":    func(v string) string { return "versionId=" + v + "&versionId=" + mustGetUUID() },
				"marker-query": func(v string) string { return "versionId=" + v + "&" + marker + "=true&" + status + "=REPLICA" },
			} {
				for _, forced := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/query/%s/marker=%t", lockName, name, forced), func(t *testing.T) {
						object := fmt.Sprintf("query-%s-%s-%t", lockName, name, forced)
						version := e.put(t, object, "", lock)
						e.refused(t, object, version, query(version), replicaDeleteHeader(forced), e.cred)
					})
				}
			}
			t.Run(lockName+"/query/escaped-null", func(t *testing.T) {
				object := "query-null-" + lockName
				e.put(t, object, nullVersionID, lock)
				e.refused(t, object, nullVersionID, "versionId=%6e%75%6c%6c", replicaDeleteHeader(true), e.cred)
			})
			// The general rule applies: GOVERNANCE can be bypassed by whoever
			// may do so and asks for it. Replication never does.
			t.Run(lockName+"/bypass", func(t *testing.T) {
				object := "bypass-" + lockName
				version := e.put(t, object, "", lock)
				e.refused(t, object, version, "versionId="+version, replicaDeleteHeader(false), e.bypass)
				header := with(false, http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}})
				if lockName != "governance" {
					e.refused(t, object, version, "versionId="+version, header, e.bypass)
					return
				}
				e.accepted(t, object, "versionId="+version, header, e.bypass)
				if e.has(t, object, version) {
					t.Error("version was not deleted")
				}
			})
		}
	})
}

// Everything else replication deletes is still deleted.
func TestAPIReplicaDeleteUnprotected(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		for lockName, lock := range map[string]map[string]string{
			"unprotected":        nil,
			"hold-off":           {lockHoldKey: "OFF"},
			"compliance-expired": {lockModeKey: "COMPLIANCE", lockDateKey: replicaLockTime(-time.Hour)},
			"governance-expired": {lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(-time.Hour)},
		} {
			for _, target := range replicaDeleteTargets {
				for _, purging := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/purging=%t", lockName, target.name, purging), func(t *testing.T) {
						object := fmt.Sprintf("deleted-%s-%s-%t%s", lockName, target.name, purging, target.suffix)
						version := e.put(t, object, target.version, lock)
						want := e.versions(t, object)
						want = append([]string{}, want[:len(want)-1]...) // the oldest one is deleted
						if purging {
							e.setPurge(t, object, version, replication.VersionPurgePending)
						}
						e.accepted(t, object, "versionId="+version, replicaDeleteHeader(false), e.cred)
						if e.has(t, object, version) {
							t.Error("version was not deleted")
						}
						if got := append([]string{}, e.versions(t, object)...); !reflect.DeepEqual(got, want) {
							t.Errorf("got versions %v, want %v", got, want)
						}
					})
				}
			}
		}
		for lockName, lock := range replicaDeleteLocks() {
			t.Run("marker/"+lockName, func(t *testing.T) {
				object := "marker-" + lockName
				version, marker := e.put(t, object, "", lock), mustGetUUID()
				before := e.state(t, object, version)
				e.accepted(t, object, "versionId="+marker, replicaDeleteHeader(true), e.cred)
				if got := e.versions(t, object); len(got) == 0 || got[0] != "0/"+marker+"/marker" {
					t.Fatalf("no delete marker %s: %v", marker, got)
				}
				// The marker is the latest version now. Another one without a
				// version ID is not needed.
				versions := e.versions(t, object)
				e.accepted(t, object, "", replicaDeleteHeader(false), e.cred)
				if got := e.versions(t, object); !reflect.DeepEqual(got, versions) {
					t.Errorf("versions changed from %v to %v", versions, got)
				}
				// Replication deletes a marker by sending it again.
				e.accepted(t, object, "versionId="+marker, replicaDeleteHeader(true), e.cred)
				if e.has(t, object, marker) {
					t.Error("delete marker was not deleted")
				}
				for _, forced := range []bool{false, true} {
					e.accepted(t, object, "versionId="+mustGetUUID(), replicaDeleteHeader(forced), e.cred)
				}
				e.accepted(t, "missing-"+object, "versionId="+mustGetUUID(), replicaDeleteHeader(false), e.cred)
				e.accepted(t, "missing-"+object, "versionId="+marker, replicaDeleteHeader(true), e.cred)
				if !e.has(t, "missing-"+object, marker) {
					t.Error("no delete marker for a missing object")
				}
				after := e.state(t, object, version)
				for i := range after { // newer versions were added
					after[i].Info.NumVersions, after[i].Info.SuccessorModTime, after[i].Info.IsLatest = before[i].Info.NumVersions, before[i].Info.SuccessorModTime, before[i].Info.IsLatest
				}
				if !reflect.DeepEqual(before, after) {
					t.Errorf("protected version changed from %+v to %+v", before, after)
				}
			})
			t.Run("latest/"+lockName, func(t *testing.T) {
				object := "latest-" + lockName
				version := e.put(t, object, "", lock)
				e.accepted(t, object, "", replicaDeleteHeader(false), e.cred)
				if got := e.versions(t, object); len(got) == 0 || !strings.HasSuffix(got[0], "/marker") {
					t.Errorf("no delete marker: %v", got)
				}
				if oi := e.state(t, object, version)[e.pool]; oi.Err != "" {
					t.Errorf("protected version: %s", oi.Err)
				}
			})
		}
	})
}

// DeleteObjects has no replicas: whoever may replicate deletes is an ordinary
// caller there, whatever the headers say.
func TestAPIReplicaDeleteObjectsLocked(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		for lockName, lock := range replicaDeleteLocks() {
			for _, target := range replicaDeleteTargets {
				t.Run(lockName+"/"+target.name, func(t *testing.T) {
					object := fmt.Sprintf("bulk-%s-%s%s", lockName, target.name, target.suffix)
					version := e.put(t, object, target.version, lock)
					state, versions := e.state(t, object, version), e.versions(t, object)
					body := []byte(fmt.Sprintf(`<Delete><Object><Key>%s</Key><VersionId>%s</VersionId></Object></Delete>`, object, version))
					sum := md5.Sum(body)
					h := replicaDeleteHeader(true)
					h.Set(xhttp.ContentMD5, base64.StdEncoding.EncodeToString(sum[:]))
					rec := mpReplicaDo(t, e.router, http.MethodPost, getMultiDeleteObjectURL("", e.bucket), body, h, e.cred)
					if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Object is WORM protected") {
						t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
					}
					if after := e.versions(t, object); !reflect.DeepEqual(versions, after) {
						t.Errorf("versions changed from %v to %v", versions, after)
					}
					if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
						t.Errorf("version changed from %+v to %+v", state, after)
					}
				})
			}
		}
	})
}

// With suspended versioning a delete without version ID replaces the null
// version by a delete marker, even if that isn't the latest version.
func TestAPIReplicaDeleteLockedSuspended(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		meta, err := globalBucketMetadataSys.Get(e.bucket)
		if err != nil {
			t.Fatal(err)
		}
		meta.versioningConfig = &versioning.Versioning{Status: versioning.Suspended}
		globalBucketMetadataSys.Set(e.bucket, meta)
		for lockName, lock := range replicaDeleteLocks() {
			for _, newer := range []bool{false, true} {
				for _, query := range []string{"", "versionId=null"} {
					t.Run(fmt.Sprintf("%s/newer=%t/%s", lockName, newer, query), func(t *testing.T) {
						object := fmt.Sprintf("suspended-%s-%t-%d", lockName, newer, len(query))
						e.put(t, object, nullVersionID, lock)
						if newer {
							e.putIn(t, 0, object, "", time.Second, nil)
						}
						for _, marker := range []bool{false, true} {
							e.refused(t, object, nullVersionID, query, replicaDeleteHeader(marker), e.cred)
						}
					})
				}
			}
		}
		t.Run("unprotected", func(t *testing.T) {
			e.put(t, "suspended", nullVersionID, nil)
			e.accepted(t, "suspended", "", replicaDeleteHeader(false), e.cred)
			if got := e.versions(t, "suspended"); len(got) == 0 || !strings.HasSuffix(got[0], "/null/marker") {
				t.Errorf("no delete marker: %v", got)
			}
			e.accepted(t, "suspended", "versionId=null", replicaDeleteHeader(false), e.cred)
			for _, v := range e.versions(t, "suspended") {
				if strings.HasSuffix(v, "/null/marker") {
					t.Error("delete marker was not deleted")
				}
			}
		})
	})
}

// A batch job that pulls from a remote bucket replicates its delete markers
// without a request.
func TestBatchReplicaDeleteLocked(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		pull := func(object, version, from string) error {
			var job BatchJobReplicateV1
			job.Source.Type, job.Source.Bucket = BatchJobReplicateResourceType(from), "remote"
			job.Target.Type, job.Target.Bucket = BatchJobReplicateResourceMinIO, e.bucket
			return job.ReplicateFromSource(t.Context(), e.z, nil, ObjectInfo{
				Bucket: "remote", Name: object, VersionID: version, DeleteMarker: true, ModTime: UTCNow(),
			}, false)
		}
		const minioSource = string(BatchJobReplicateResourceMinIO)
		for lockName, lock := range replicaDeleteLocks() {
			for _, target := range replicaDeleteTargets {
				for _, purging := range []bool{false, true} {
					t.Run(fmt.Sprintf("%s/%s/purging=%t", lockName, target.name, purging), func(t *testing.T) {
						object := fmt.Sprintf("batch-%s-%s-%t%s", lockName, target.name, purging, target.suffix)
						version := e.put(t, object, target.version, lock)
						if purging {
							e.setPurge(t, object, version, replication.VersionPurgePending)
						}
						state, versions := e.state(t, object, version), e.versions(t, object)
						if err := pull(object, version, minioSource); !errors.As(err, &ObjectLocked{}) {
							t.Errorf("got %v, want ObjectLocked", err)
						}
						if after := e.versions(t, object); !reflect.DeepEqual(versions, after) {
							t.Errorf("versions changed from %v to %v", versions, after)
						}
						if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
							t.Errorf("version changed from %+v to %+v", state, after)
						}
					})
				}
			}
			t.Run(lockName+"/marker", func(t *testing.T) {
				object, marker := "batch-marker-"+lockName, mustGetUUID()
				version := e.put(t, object, "", lock)
				for _, name := range []string{object, "missing-" + object} {
					if err := pull(name, marker, minioSource); err != nil {
						t.Error(err)
					}
					if got := e.versions(t, name); len(got) == 0 || !strings.HasSuffix(got[0], "/"+marker+"/marker") {
						t.Errorf("no delete marker %s: %v", marker, got)
					}
				}
				// Other S3 sources have no version IDs that can be kept.
				other := "batch-s3-" + lockName
				e.put(t, other, "", lock)
				if err := pull(other, version, string(BatchJobReplicateResourceS3)); err != nil {
					t.Error(err)
				}
				if got := e.versions(t, other); len(got) == 0 || !strings.HasSuffix(got[0], "/marker") {
					t.Errorf("no delete marker: %v", got)
				}
				if !e.has(t, object, version) {
					t.Error("protected version was deleted")
				}
			})
		}
	})
}

// replicaDeleteLayer runs a function right before the object layer deletes an
// object, after the handler has looked at it.
type replicaDeleteLayer struct {
	ObjectLayer
	before func()
	infos  int
}

func (l *replicaDeleteLayer) DeleteObject(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	l.before()
	return l.ObjectLayer.DeleteObject(ctx, bucket, object, opts)
}

func (l *replicaDeleteLayer) GetObjectInfo(ctx context.Context, bucket, object string, opts ObjectOptions) (ObjectInfo, error) {
	l.infos++
	return l.ObjectLayer.GetObjectInfo(ctx, bucket, object, opts)
}

func (e *replicaDeleteEnv) deleteAfter(t *testing.T, before func(), object, version string, header http.Header) (*httptest.ResponseRecorder, int) {
	t.Helper()
	l := &replicaDeleteLayer{ObjectLayer: e.z, before: before}
	setObjectLayer(l)
	defer setObjectLayer(e.z)
	rec := e.delete(t, object, "versionId="+version, header, e.cred)
	return rec, l.infos
}

// The version is checked while it is locked for deletion. If it cannot be read
// then, it is kept.
func TestAPIReplicaDeleteLockedMeanwhile(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		for _, marker := range []bool{false, true} {
			t.Run(fmt.Sprintf("protected/marker=%t", marker), func(t *testing.T) {
				object := fmt.Sprintf("meanwhile-protected-%t", marker)
				version := e.put(t, object, "", nil)
				var state []replicaDeleteState
				rec, _ := e.deleteAfter(t, func() {
					e.putIn(t, e.pool, object, version, time.Hour, map[string]string{lockHoldKey: "ON"})
					state = e.state(t, object, version)
				}, object, version, replicaDeleteHeader(marker))
				if rec.Code == http.StatusNoContent {
					t.Error("accepted")
				} else {
					replicaRepairLocked(t, rec)
				}
				if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
					t.Errorf("version changed from %+v to %+v", state, after)
				}
			})
			t.Run(fmt.Sprintf("created/marker=%t", marker), func(t *testing.T) {
				object, version := fmt.Sprintf("meanwhile-created-%t", marker), mustGetUUID()
				e.putIn(t, 0, object, "", time.Minute, nil)
				var state []replicaDeleteState
				rec, _ := e.deleteAfter(t, func() {
					e.putIn(t, e.pool, object, version, time.Hour, map[string]string{lockHoldKey: "ON"})
					state = e.state(t, object, version)
				}, object, version, replicaDeleteHeader(marker))
				if rec.Code == http.StatusNoContent {
					t.Error("accepted")
				} else {
					replicaRepairLocked(t, rec)
				}
				if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
					t.Errorf("version changed from %+v to %+v", state, after)
				}
			})
			t.Run(fmt.Sprintf("unreadable/marker=%t", marker), func(t *testing.T) {
				if len(e.z.serverPools[e.pool].erasureDisks[0]) == 1 {
					t.Skip("needs several drives")
				}
				object := fmt.Sprintf("meanwhile-unreadable-%t", marker)
				version := e.put(t, object, "", replicaDeleteLocks()["compliance"])
				state, versions := e.state(t, object, version), e.versions(t, object)
				pool := e.z.serverPools[e.pool]
				pool.erasureDisksMu.RLock()
				saved := append([]StorageAPI{}, pool.erasureDisks[0]...)
				pool.erasureDisksMu.RUnlock()
				offline := func(n int) {
					pool.erasureDisksMu.Lock()
					defer pool.erasureDisksMu.Unlock()
					copy(pool.erasureDisks[0], saved)
					for i := range n {
						pool.erasureDisks[0][i] = nil
					}
				}
				rec, _ := e.deleteAfter(t, func() { offline(len(saved) - 1) }, object, version, replicaDeleteHeader(marker))
				offline(0)
				if rec.Code != http.StatusServiceUnavailable {
					t.Errorf("HTTP %d: %s; want 503", rec.Code, rec.Body.String())
				}
				if after := e.versions(t, object); !reflect.DeepEqual(versions, after) {
					t.Errorf("versions changed from %v to %v", versions, after)
				}
				if after := e.state(t, object, version); !reflect.DeepEqual(state, after) {
					t.Errorf("version changed from %+v to %+v", state, after)
				}
			})
		}
		t.Run("reads", func(t *testing.T) {
			// Without Object Lock there is nothing else to look at.
			meta := newBucketMetadata(e.bucket)
			meta.versioningConfig = &versioning.Versioning{Status: versioning.Enabled}
			globalBucketMetadataSys.Set(e.bucket, meta)
			defer replicaRepairBucket(t, e.bucket)
			for _, marker := range []bool{false, true} {
				for _, exists := range []bool{false, true} {
					object, version := fmt.Sprintf("reads-%t-%t", marker, exists), mustGetUUID()
					if exists {
						version = e.put(t, object, "", nil)
					}
					rec, reads := e.deleteAfter(t, func() {}, object, version, replicaDeleteHeader(marker))
					if rec.Code != http.StatusNoContent || reads != 1 {
						t.Errorf("marker=%t exists=%t: HTTP %d with %d reads, want 204 with 1", marker, exists, rec.Code, reads)
					}
				}
			}
		})
	})
}

// The source keeps a version whose deletion was refused, reports the failure,
// and does not try again by itself. A later attempt succeeds as soon as the
// destination version isn't protected anymore, or was deleted there.
func TestReplicateDeleteToLockedVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		var requests int
		w := newReplicaWorker(t, obj, bucket, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete && r.Header.Get(xhttp.AmzBucketReplicationStatus) == "REPLICA" {
				requests++
			}
			router.ServeHTTP(rw, r)
		}), root)
		arn := "arn:minio:replication::test:" + w.dst
		globalBucketTargetSys.targetsMap = map[string][]madmin.BucketTarget{w.src: {{Arn: arn}}}
		globalBucketTargetSys.arnRemotesMap = map[string]arnTarget{arn: {Client: &TargetClient{Client: w.client, Bucket: w.dst, ARN: arn}}}
		config, err := replication.ParseConfig(strings.NewReader(`<ReplicationConfiguration><Role></Role><Rule><ID>r</ID><Status>Enabled</Status><Priority>1</Priority>` +
			`<DeleteMarkerReplication><Status>Enabled</Status></DeleteMarkerReplication><DeleteReplication><Status>Enabled</Status></DeleteReplication>` +
			`<Filter><Prefix></Prefix></Filter><Destination><Bucket>` + arn + `</Bucket></Destination></Rule></ReplicationConfiguration>`))
		if err != nil {
			t.Fatal(err)
		}
		meta, err := globalBucketMetadataSys.Get(w.src)
		if err != nil {
			t.Fatal(err)
		}
		meta.replicationConfig = config
		globalBucketMetadataSys.Set(w.src, meta)

		// A pool without workers: whatever is queued stays there.
		queue, retries := make(chan ReplicationWorkerOperation, 100), make(chan MRFReplicateEntry, 100)
		prev := globalReplicationPool
		defer func() { globalReplicationPool = prev }()
		globalReplicationPool = once.NewSingleton[ReplicationPool]()
		globalReplicationPool.Set(&ReplicationPool{ctx: t.Context(), objLayer: obj, workers: []chan ReplicationWorkerOperation{queue}, mrfSaveCh: retries, mrfStopCh: make(chan struct{})})

		// work runs the queued deletion, which must send one request and
		// queue nothing but the entry for the MRF list in case of a failure.
		work := func(t *testing.T, failed bool) {
			t.Helper()
			if len(queue) != 1 {
				t.Fatalf("%d operations queued, want 1", len(queue))
			}
			requests = 0
			replicateDelete(t.Context(), (<-queue).(DeletedObjectReplicationInfo), obj)
			if requests != 1 || len(queue) != 0 {
				t.Errorf("%d requests and %d queued operations, want 1 and 0", requests, len(queue))
			}
			want := 0
			if failed {
				want = 1
			}
			if len(retries) != want {
				t.Errorf("%d MRF entries, want %d", len(retries), want)
			}
			for len(retries) > 0 {
				<-retries
			}
		}
		// scan is what the scanner does for a version.
		scan := func(t *testing.T, oi ObjectInfo) {
			t.Helper()
			src, err := obj.GetObjectInfo(t.Context(), w.src, oi.Name, ObjectOptions{VersionID: oi.VersionID, Versioned: true})
			if !isErrMethodNotAllowed(err) {
				t.Fatalf("source version: %v", err)
			}
			queueReplicationHeal(t.Context(), w.src, src, replicationConfig{Config: config, remotes: &madmin.BucketTargets{}}, 0)
		}
		governance := map[string]string{lockModeKey: "GOVERNANCE", lockDateKey: replicaLockTime(48 * time.Hour)}
		for _, tc := range []struct {
			name, version string
			src, dst      map[string]string
			release       map[string]string // nil to delete the version at the destination
		}{
			{"governance", "", governance, governance, map[string]string{lockDateKey: replicaLockTime(-time.Hour)}},
			{"governance-manual", "", governance, governance, nil},
			{"compliance", "", nil, replicaDeleteLocks()["compliance"], map[string]string{lockDateKey: replicaLockTime(-time.Hour)}},
			{"hold", "", nil, replicaDeleteLocks()["hold"], map[string]string{lockHoldKey: "OFF"}},
			{"null", nullVersionID, governance, governance, map[string]string{lockDateKey: replicaLockTime(-time.Hour)}},
		} {
			t.Run(instance+"/"+tc.name, func(t *testing.T) {
				object := "worker-" + tc.name
				src := replicaLockFixture(t, obj, w.src, object, tc.version, tc.src)
				dst := replicaLockFixture(t, obj, w.dst, object, src.VersionID, tc.dst)
				before := w.info(t, w.dst, dst)

				h := http.Header{xhttp.AmzObjectLockBypassGovernance: {"true"}}
				rec := mpReplicaDo(t, router, http.MethodDelete, getDeleteObjectURL("", w.src, object)+"?versionId="+src.VersionID, nil, h, root)
				if rec.Code != http.StatusNoContent {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
				}
				failed := func() {
					t.Helper()
					work(t, true)
					if after := w.info(t, w.dst, dst); !reflect.DeepEqual(before, after) {
						t.Errorf("destination changed from %+v to %+v", before, after)
					}
					rec := mpReplicaDo(t, router, http.MethodHead, getHeadObjectURL("", w.src, object)+"?versionId="+src.VersionID, nil, nil, root)
					if got := rec.Header().Get(xhttp.MinIODeleteReplicationStatus); rec.Code != http.StatusMethodNotAllowed || got != "FAILED" {
						t.Errorf("source: HTTP %d, status %q; want 405, FAILED", rec.Code, got)
					}
				}
				failed()
				// That HEAD request has queued one more attempt.
				failed()
				<-queue
				scan(t, src)
				failed()
				<-queue

				if tc.release != nil {
					if _, err := obj.PutObjectMetadata(t.Context(), w.dst, object, ObjectOptions{VersionID: src.VersionID, Versioned: true, EvalMetadataFn: func(oi *ObjectInfo, gerr error) (ReplicateDecision, error) {
						maps.Copy(oi.UserDefined, tc.release)
						return ReplicateDecision{}, gerr
					}}); err != nil {
						t.Fatal(err)
					}
				} else if rec := mpReplicaDo(t, router, http.MethodDelete, getDeleteObjectURL("", w.dst, object)+"?versionId="+src.VersionID, nil, h, root); rec.Code != http.StatusNoContent {
					t.Fatalf("HTTP %d: %s", rec.Code, rec.Body.String())
				}
				scan(t, src)
				work(t, false)
				for _, b := range []string{w.src, w.dst} {
					if _, err := obj.GetObjectInfo(t.Context(), b, object, ObjectOptions{VersionID: src.VersionID, Versioned: true}); !isErrVersionNotFound(err) && !isErrObjectNotFound(err) {
						t.Errorf("%s: %v", b, err)
					}
				}
			})
		}
	}})
}

// files returns the metadata files of an object on the drives of a pool.
func (e *replicaDeleteEnv) files(pool int, object string) (files []string) {
	object = encodeDirObject(object)
	for _, disk := range e.z.serverPools[pool].getHashedSet(object).getDisks() {
		files = append(files, filepath.Join(disk.Endpoint().Path, e.bucket, object, xlStorageFormatFile))
	}
	return files
}

// snapshot returns what all drives store for an object, without the side
// effects that reading it through the object layer can have.
func (e *replicaDeleteEnv) snapshot(object string) (state []string) {
	for pool := range e.z.serverPools {
		for _, file := range e.files(pool, object) {
			buf, err := os.ReadFile(file)
			state = append(state, fmt.Sprintf("%x %v", buf, err))
		}
	}
	return state
}

// replicaDeleteWays are the ways to replicate a delete to a version ID. They
// return an error if the delete was refused.
var replicaDeleteWays = map[string]func(t *testing.T, e *replicaDeleteEnv, object, version string) error{
	"version": func(t *testing.T, e *replicaDeleteEnv, object, version string) error {
		return e.deleteError(t, object, version, false)
	},
	"marker": func(t *testing.T, e *replicaDeleteEnv, object, version string) error {
		return e.deleteError(t, object, version, true)
	},
	"pull": func(t *testing.T, e *replicaDeleteEnv, object, version string) error {
		var job BatchJobReplicateV1
		job.Source.Type, job.Source.Bucket = BatchJobReplicateResourceMinIO, "remote"
		job.Target.Type, job.Target.Bucket = BatchJobReplicateResourceMinIO, e.bucket
		return job.ReplicateFromSource(t.Context(), e.z, nil, ObjectInfo{
			Bucket: "remote", Name: object, VersionID: version, DeleteMarker: true, ModTime: UTCNow(),
		}, false)
	},
}

func (e *replicaDeleteEnv) deleteError(t *testing.T, object, version string, marker bool) error {
	t.Helper()
	rec := e.delete(t, object, "versionId="+version, replicaDeleteHeader(marker), e.cred)
	switch {
	case rec.Code == http.StatusNoContent:
		return nil
	case strings.Contains(rec.Body.String(), "Object is WORM protected"):
		return ObjectLocked{}
	}
	return fmt.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
}

// If the drives don't agree on a version, it is kept, and so is every copy.
func TestReplicaDeleteUnreliableVersion(t *testing.T) {
	remove := func(t *testing.T, files []string) {
		for _, file := range files {
			if err := os.Remove(file); err != nil {
				t.Fatal(err)
			}
		}
	}
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		drives := e.z.serverPools[e.pool].setDriveCount
		if drives == 1 {
			t.Skip("needs several drives")
		}
		setBatchExpireStorageClass(t, drives, "")
		lock := replicaDeleteLocks()["compliance"]
		for _, tc := range []struct {
			name   string
			locked bool // known to be protected
			spoil  func(t *testing.T, object, version string)
		}{
			{"missing", true, func(t *testing.T, object, _ string) {
				remove(t, e.files(e.pool, object)[1:])
			}},
			{"corrupted", false, func(t *testing.T, object, _ string) {
				files := e.files(e.pool, object)
				remove(t, files[1:len(files)-1])
				if err := os.WriteFile(files[len(files)-1], []byte("corrupted"), 0o644); err != nil {
					t.Fatal(err)
				}
			}},
			{"different", false, func(t *testing.T, object, version string) {
				// Each drive has the metadata of another write.
				files := e.files(e.pool, object)
				metas := make([][]byte, len(files))
				for i, file := range files {
					data := fmt.Sprintf("content %d", i)
					_, err := e.z.serverPools[e.pool].PutObject(t.Context(), e.bucket, object, mustGetPutObjReader(t, strings.NewReader(data), int64(len(data)), "", ""), ObjectOptions{
						Versioned: true, VersionID: version, UserDefined: cloneMSS(lock), MTime: UTCNow().Add(-time.Hour - time.Duration(i)*time.Minute),
					})
					if err != nil {
						t.Fatal(err)
					}
					if metas[i], err = os.ReadFile(file); err != nil {
						t.Fatal(err)
					}
				}
				for i, file := range files {
					if err := os.WriteFile(file, metas[i], 0o644); err != nil {
						t.Fatal(err)
					}
				}
			}},
		} {
			for way, del := range replicaDeleteWays {
				for _, id := range []string{"", nullVersionID} {
					t.Run(tc.name+"/"+way+"/"+id, func(t *testing.T) {
						object := "unreliable-" + tc.name + "-" + way + id
						version := e.put(t, object, id, lock)
						tc.spoil(t, object, version)
						before := e.snapshot(object)
						if err := del(t, e, object, version); err == nil || errors.As(err, &ObjectLocked{}) != tc.locked || isErrObjectNotFound(err) || isErrVersionNotFound(err) {
							t.Errorf("got %v, want an error that says protected=%t", err, tc.locked)
						}
						if !reflect.DeepEqual(before, e.snapshot(object)) {
							t.Error("the drives changed")
						}
					})
				}
			}
		}
		// What an earlier deletion left behind is still cleaned up.
		for way, del := range replicaDeleteWays {
			t.Run("unprotected/"+way, func(t *testing.T) {
				object := "unreliable-unprotected-" + way
				version := e.put(t, object, "", nil)
				remove(t, e.files(e.pool, object)[1:])
				if err := del(t, e, object, version); err != nil {
					t.Error(err)
				}
				for _, v := range e.versions(t, object) {
					if strings.HasSuffix(v, "/"+version) {
						t.Errorf("version was not deleted: %v", v)
					}
				}
			})
		}
	})
}

// One protected or unreadable copy keeps the copies in all pools.
func TestReplicaDeleteLockedInOnePool(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		if len(e.z.serverPools) == 1 {
			t.Skip("needs two pools")
		}
		setBatchExpireStorageClass(t, e.z.serverPools[0].setDriveCount, "")
		for lockName, lock := range replicaDeleteLocks() {
			for way, del := range replicaDeleteWays {
				for _, id := range []string{"", nullVersionID} {
					for _, age := range []time.Duration{time.Minute, 2 * time.Hour} { // of the other copy
						for _, unreadable := range []bool{false, true} {
							t.Run(fmt.Sprintf("%s/%s/%s/%s/unreadable=%t", lockName, way, id, age, unreadable), func(t *testing.T) {
								object := fmt.Sprintf("pools-%s-%s-%s-%s-%t", lockName, way, id, age, unreadable)
								version := e.putIn(t, e.pool, object, id, time.Hour, lock)
								e.putIn(t, 1-e.pool, object, version, age, nil)
								if unreadable {
									for _, file := range e.files(e.pool, object) {
										if err := os.WriteFile(file, []byte("corrupted"), 0o644); err != nil {
											t.Fatal(err)
										}
									}
								}
								before := e.snapshot(object)
								if err := del(t, e, object, version); err == nil || errors.As(err, &ObjectLocked{}) == unreadable {
									t.Errorf("got %v, want an error that says protected=%t", err, !unreadable)
								}
								if !reflect.DeepEqual(before, e.snapshot(object)) {
									t.Error("the drives changed")
								}
							})
						}
					}
				}
			}
		}
	})
}

// Deleting one version must not clean up another one that is protected, even if
// it is the latest one and too few drives have it (#195).
func TestReplicaDeleteKeepsOtherVersion(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		drives := e.z.serverPools[e.pool].setDriveCount
		if drives == 1 {
			t.Skip("needs several drives")
		}
		setBatchExpireStorageClass(t, drives, "EC:1")
		// stored returns what each drive has of a version. The position among the
		// other versions may change.
		stored := func(t *testing.T, pool int, object, version string) (state []string) {
			for _, disk := range e.z.serverPools[pool].getHashedSet(object).getDisks() {
				fi, err := disk.ReadVersion(t.Context(), "", e.bucket, object, version, ReadOptions{ReadData: true})
				fi.IsLatest, fi.NumVersions, fi.SuccessorModTime = false, 0, time.Time{}
				state = append(state, fmt.Sprintf("%+v %v", fi, err))
			}
			return state
		}
		for lockName, lock := range replicaDeleteLocks() {
			for otherPool := range e.z.serverPools {
				for way, del := range replicaDeleteWays {
					for _, exists := range []bool{false, true} { // the version to delete
						t.Run(fmt.Sprintf("%s/pool=%d/%s/exists=%t", lockName, otherPool, way, exists), func(t *testing.T) {
							object := fmt.Sprintf("other-%s-%d-%s-%t", lockName, otherPool, way, exists)
							version := mustGetUUID()
							if exists {
								e.putIn(t, e.pool, object, version, time.Hour, nil)
							}
							// The last drives: reading cleans up what the first one has.
							files := e.files(otherPool, object)[drives-2:]
							var before [][]byte
							for _, file := range files {
								buf, err := os.ReadFile(file)
								if err != nil && !os.IsNotExist(err) {
									t.Fatal(err)
								}
								before = append(before, buf)
							}
							other := e.putIn(t, otherPool, object, "", time.Minute, lock)
							for i, file := range files { // these drives miss the other version
								var err error
								if before[i] == nil {
									err = os.Remove(file)
								} else {
									err = os.WriteFile(file, before[i], 0o644)
								}
								if err != nil {
									t.Fatal(err)
								}
							}
							want := stored(t, otherPool, object, other)
							if err := del(t, e, object, version); err != nil {
								t.Error(err)
							}
							if got := stored(t, otherPool, object, other); !reflect.DeepEqual(got, want) {
								t.Errorf("the other version changed from %v to %v", want, got)
							}
							if way == "version" {
								for _, v := range e.versions(t, object) {
									if strings.Contains(v, version) {
										t.Errorf("version was not deleted: %s", v)
									}
								}
							}
						})
					}
				}
			}
		}
	})
}

// A policy that depends on the tags of the version must not be evaluated
// without them because the version could not be read.
func TestAPIReplicaDeleteUnreadableTags(t *testing.T) {
	replicaDeleteRun(t, func(t *testing.T, e *replicaDeleteEnv) {
		pool := e.z.serverPools[e.pool]
		if pool.setDriveCount == 1 {
			t.Skip("needs several drives")
		}
		pool.erasureDisksMu.RLock()
		saved := append([]StorageAPI{}, pool.erasureDisks[0]...)
		pool.erasureDisksMu.RUnlock()
		offline := func(n int) {
			pool.erasureDisksMu.Lock()
			defer pool.erasureDisksMu.Unlock()
			copy(pool.erasureDisks[0], saved)
			for i := range n {
				pool.erasureDisks[0][i] = nil
			}
		}
		const actions = `"Action":["s3:DeleteObject*","s3:ReplicateDelete"],"Resource":"arn:aws:s3:::%[1]s/*"`
		for name, statements := range map[string]string{
			"deny-tag":       `{"Effect":"Allow",` + actions + `},{"Effect":"Deny",` + actions + `,"Condition":{"StringEquals":{"s3:ExistingObjectTag/test":"denied"}}}`,
			"allow-untagged": `{"Effect":"Allow",` + actions + `,"Condition":{"Null":{"s3:ExistingObjectTag/test":"true"}}}`,
		} {
			cred := newSSEReplTestUser(t, e.bucket, "s3:DeleteObject")
			p, err := policy.ParseConfig(strings.NewReader(fmt.Sprintf(`{"Version":"2012-10-17","Statement":[`+statements+`]}`, e.bucket)))
			if err != nil {
				t.Fatal(err)
			}
			policyName := "tags-" + strings.ToLower(cred.AccessKey)
			if _, err = globalIAMSys.SetPolicy(t.Context(), policyName, *p); err != nil {
				t.Fatal(err)
			}
			if _, err = globalIAMSys.PolicyDBSet(t.Context(), cred.AccessKey, policyName, regUser, false); err != nil {
				t.Fatal(err)
			}
			for _, marker := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/marker=%t", name, marker), func(t *testing.T) {
					object := fmt.Sprintf("tags-%s-%t", name, marker)
					version := e.put(t, object, "", map[string]string{xhttp.AmzObjectTagging: "test=denied"})
					before := e.snapshot(object)
					// The drives are back when the object is locked for deletion.
					setObjectLayer(&replicaDeleteLayer{ObjectLayer: e.z, before: func() { offline(0) }})
					defer setObjectLayer(e.z)
					defer offline(0)
					for _, n := range []int{0, len(saved) - 1} {
						offline(n)
						rec := e.delete(t, object, "versionId="+version, replicaDeleteHeader(marker), cred)
						offline(0)
						if want := map[bool]int{true: http.StatusForbidden, false: http.StatusServiceUnavailable}[n == 0]; rec.Code != want {
							t.Errorf("%d drives offline: HTTP %d: %s; want %d", n, rec.Code, rec.Body.String(), want)
						}
						if !reflect.DeepEqual(before, e.snapshot(object)) {
							t.Errorf("%d drives offline: the drives changed", n)
						}
					}
				})
			}
			// The policy works for other versions.
			t.Run(name+"/untagged", func(t *testing.T) {
				object := "tags-none-" + name
				version := e.put(t, object, "", nil)
				e.accepted(t, object, "versionId="+version, replicaDeleteHeader(false), cred)
				if e.has(t, object, version) {
					t.Error("version was not deleted")
				}
			})
		}
	})
}

// A batch job that pushes to a remote bucket asks for a permanent delete again
// when it retries: HEAD answers 405 for a delete marker, but also for a
// protected version whose own deletion waits to be replicated.
func TestBatchReplicateDeleteRetry(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, src string, router http.Handler, _ auth.Credentials, t *testing.T) {
		dst := getRandomBucketName()
		if err := obj.MakeBucket(t.Context(), dst, MakeBucketOptions{LockEnabled: true, VersioningEnabled: true}); err != nil {
			t.Fatal(err)
		}
		replicaRepairBucket(t, src)
		replicaRepairBucket(t, dst)
		var deletes atomic.Int32
		var onDelete atomic.Value // func(n int32), before the n-th delete
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodDelete {
				onDelete.Load().(func(int32))(deletes.Add(1))
			}
			router.ServeHTTP(w, r)
		}))
		defer server.Close()
		cred := newSSEReplTestUser(t, dst, append([]string{"s3:DeleteObject", "s3:ReplicateDelete"}, replicaLockActions...)...)
		prevMetrics := globalBatchJobsMetrics.metrics
		defer func() { globalBatchJobsMetrics.metrics = prevMetrics }()
		globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)

		source, destination := &replicaDeleteEnv{z: obj.(*erasureServerPools), bucket: src}, &replicaDeleteEnv{z: obj.(*erasureServerPools), bucket: dst}
		run := func(t *testing.T, object string, before func(n int32)) (*batchJobInfo, int32) {
			t.Helper()
			deletes.Store(0)
			onDelete.Store(before)
			job := BatchJobRequest{ID: "push-" + object, Started: UTCNow(), Replicate: &BatchJobReplicateV1{APIVersion: batchReplJobAPIVersion}}
			job.Replicate.Flags.Retry = BatchJobRetry{Attempts: 3, Delay: time.Millisecond}
			job.Replicate.Source = BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: src, Prefix: BatchJobPrefix{object}}
			job.Replicate.Target = BatchJobReplicateTarget{
				Type: BatchJobReplicateResourceMinIO, Bucket: dst, Endpoint: server.URL,
				Creds: BatchJobReplicateCredentials{AccessKey: cred.AccessKey, SecretKey: cred.SecretKey},
			}
			if err := job.Replicate.Start(t.Context(), obj, job); err != nil {
				t.Fatal(err)
			}
			ri := &batchJobInfo{}
			if err := ri.load(t.Context(), obj, job); err != nil {
				t.Fatal(err)
			}
			return ri, deletes.Load()
		}
		for lockName, lock := range replicaDeleteLocks() {
			for _, purging := range []bool{false, true} { // at the destination
				for _, release := range []bool{false, true} { // before the second attempt
					t.Run(fmt.Sprintf("%s/%s/purging=%t/release=%t", instance, lockName, purging, release), func(t *testing.T) {
						object := fmt.Sprintf("push-%s-%t-%t", lockName, purging, release)
						version := source.put(t, object, "", nil)
						source.setPurge(t, object, version, replication.VersionPurgePending)
						destination.put(t, object, version, lock)
						if purging {
							destination.setPurge(t, object, version, replication.VersionPurgePending)
						}
						before := destination.snapshot(object)
						ri, n := run(t, object, func(n int32) {
							if release && n == 2 {
								destination.putIn(t, 0, object, version, time.Hour, nil)
							}
						})
						if release {
							if !ri.Complete || ri.Failed || ri.ObjectsFailed != 0 || ri.DeleteMarkersFailed != 0 || n != 2 {
								t.Errorf("%d deletes, %s; want a complete job after 2", n, ri.debugInfo())
							}
							if destination.has(t, object, version) {
								t.Error("version was not deleted")
							}
							return
						}
						if ri.Complete || !ri.Failed || ri.ObjectsFailed+ri.DeleteMarkersFailed != 1 || n != 3 {
							t.Errorf("%d deletes, %s; want a failed job after 3", n, ri.debugInfo())
						}
						if !reflect.DeepEqual(before, destination.snapshot(object)) {
							t.Error("the drives changed")
						}
					})
				}
			}
		}
		client, err := minio.NewCore(strings.TrimPrefix(server.URL, "http://"), &minio.Options{Creds: credentials.NewStaticV4(cred.AccessKey, cred.SecretKey, "")})
		if err != nil {
			t.Fatal(err)
		}
		var job BatchJobReplicateV1
		job.Source.Type, job.Target.Type, job.Target.Bucket = BatchJobReplicateResourceMinIO, BatchJobReplicateResourceMinIO, dst
		t.Run(instance+"/permanent", func(t *testing.T) {
			onDelete.Store(func(int32) {})
			version := destination.put(t, "push-permanent", "", replicaDeleteLocks()["hold"])
			destination.setPurge(t, "push-permanent", version, replication.VersionPurgePending)
			for _, retry := range []bool{false, true} {
				err := job.ReplicateToTarget(t.Context(), obj, client, ObjectInfo{
					Bucket: src, Name: "push-permanent", VersionID: version, DeleteMarker: true, ModTime: UTCNow(), VersionPurgeStatus: replication.VersionPurgePending,
				}, retry)
				if err == nil || !strings.Contains(err.Error(), "WORM protected") {
					t.Errorf("retry=%t: got %v, want the rejection", retry, err)
				}
			}
		})
		t.Run(instance+"/marker", func(t *testing.T) {
			// Sending an existing delete marker again would delete it.
			onDelete.Store(func(int32) {})
			deletes.Store(0)
			marker := ObjectInfo{Bucket: src, Name: "push-marker", VersionID: mustGetUUID(), DeleteMarker: true, ModTime: UTCNow()}
			for _, retry := range []bool{false, true, true} {
				if err := job.ReplicateToTarget(t.Context(), obj, client, marker, retry); err != nil {
					t.Error(err)
				}
				if got := destination.versions(t, marker.Name); len(got) != 1 || got[0] != "0/"+marker.VersionID+"/marker" {
					t.Errorf("unexpected versions %v", got)
				}
			}
			if n := deletes.Load(); n != 1 {
				t.Errorf("%d deletes, want 1", n)
			}
		})
	}})
}

// A batch job is only complete if its last attempt had no failure, whether it
// pushes or pulls, and counts what that attempt did.
func TestBatchReplicateResult(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, src string, router http.Handler, root auth.Credentials, t *testing.T) {
		dst := getRandomBucketName()
		if err := obj.MakeBucket(t.Context(), dst, MakeBucketOptions{LockEnabled: true, VersioningEnabled: true}); err != nil {
			t.Fatal(err)
		}
		replicaRepairBucket(t, src)
		replicaRepairBucket(t, dst)
		var puts atomic.Int32
		var rejected atomic.Int32 // PUT requests to reject
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPut && strings.Contains(r.URL.Path, "result-b") && puts.Add(1) <= rejected.Load() {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			router.ServeHTTP(w, r)
		}))
		defer server.Close()
		prevMetrics := globalBatchJobsMetrics.metrics
		defer func() { globalBatchJobsMetrics.metrics = prevMetrics }()
		globalBatchJobsMetrics.metrics = make(map[string]*batchJobInfo)
		cred := BatchJobReplicateCredentials{AccessKey: root.AccessKey, SecretKey: root.SecretKey}
		source, destination := &replicaDeleteEnv{z: obj.(*erasureServerPools), bucket: src}, &replicaDeleteEnv{z: obj.(*erasureServerPools), bucket: dst}
		run := func(t *testing.T, name string, pull bool) *batchJobInfo {
			t.Helper()
			disabled := true
			job := BatchJobRequest{ID: "result-" + name, Started: UTCNow(), Replicate: &BatchJobReplicateV1{APIVersion: batchReplJobAPIVersion}}
			job.Replicate.Flags.Retry = BatchJobRetry{Attempts: 2, Delay: time.Millisecond}
			job.Replicate.Source = BatchJobReplicateSource{Type: BatchJobReplicateResourceMinIO, Bucket: src, Prefix: BatchJobPrefix{name}, Snowball: BatchJobSnowball{Disable: &disabled}}
			job.Replicate.Target = BatchJobReplicateTarget{Type: BatchJobReplicateResourceMinIO, Bucket: dst}
			start := job.Replicate.Start
			if pull {
				job.Replicate.Source.Endpoint, job.Replicate.Source.Creds = server.URL, cred
				start = job.Replicate.StartFromSource
			} else {
				job.Replicate.Target.Endpoint, job.Replicate.Target.Creds = server.URL, cred
			}
			if err := start(t.Context(), obj, job); err != nil {
				t.Fatal(err)
			}
			ri := &batchJobInfo{}
			if err := ri.load(t.Context(), obj, job); err != nil {
				t.Fatal(err)
			}
			return ri
		}
		for attempts, name := range []string{"first", "second", "never"} { // the attempt that succeeds
			t.Run(instance+"/push/"+name, func(t *testing.T) {
				for _, object := range []string{"/result-a", "/result-b"} {
					source.put(t, "push-"+name+object, "", nil)
				}
				puts.Store(0)
				rejected.Store(int32(attempts))
				ri := run(t, "push-"+name, false)
				failed := int64(attempts / 2)
				if ri.Complete != (failed == 0) || ri.Failed != (failed == 1) || ri.Objects != 2-failed || ri.ObjectsFailed != failed {
					t.Errorf("unexpected result after %d rejections: %s", attempts, ri.debugInfo())
				}
			})
		}
		for _, locked := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/pull/locked=%t", instance, locked), func(t *testing.T) {
				object, marker := fmt.Sprintf("pull-%t", locked), mustGetUUID()
				if _, err := obj.DeleteObject(t.Context(), src, object, ObjectOptions{VersionID: marker, Versioned: true, DeleteMarker: true, ReplicationRequest: true, MTime: UTCNow()}); err != nil {
					t.Fatal(err)
				}
				// A second attempt must leave the markers of the first one alone.
				other, otherMarker := object+"-other", mustGetUUID()
				if _, err := obj.DeleteObject(t.Context(), src, other, ObjectOptions{VersionID: otherMarker, Versioned: true, DeleteMarker: true, ReplicationRequest: true, MTime: UTCNow()}); err != nil {
					t.Fatal(err)
				}
				want := int64(2)
				if locked {
					destination.put(t, object, marker, replicaDeleteLocks()["hold"])
					want = 1
				}
				before := destination.snapshot(object)
				ri := run(t, object, true)
				if ri.Complete == locked || ri.Failed != locked || ri.DeleteMarkers != want || ri.DeleteMarkersFailed != 2-want {
					t.Errorf("unexpected result: %s", ri.debugInfo())
				}
				if got := destination.versions(t, other); len(got) != 1 || got[0] != "0/"+otherMarker+"/marker" {
					t.Errorf("unexpected versions of the other object: %v", got)
				}
				if locked != reflect.DeepEqual(before, destination.snapshot(object)) {
					t.Errorf("drives changed: %t", locked)
				}
			})
		}
	}})
}
