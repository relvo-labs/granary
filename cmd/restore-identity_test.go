// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"crypto/md5"
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/relvo-labs/granary/internal/auth"
	"github.com/relvo-labs/granary/internal/bucket/lifecycle"
	"github.com/relvo-labs/granary/internal/bucket/replication"
	"github.com/relvo-labs/granary/internal/bucket/versioning"
	"github.com/relvo-labs/granary/internal/config/storageclass"
	"github.com/relvo-labs/granary/internal/hash"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// restoreEncoding is a way to store an object, single part or multipart.
type restoreEncoding struct {
	name       string
	header     http.Header
	compressed bool
	multipart  bool
	empty      bool
	numbers    []int // part numbers, if not 1 and 2
}

func (e restoreEncoding) String() string {
	if e.multipart {
		return e.name + "/multipart"
	}
	return e.name + "/single"
}

func (e restoreEncoding) partNumbers() []int {
	if e.numbers != nil {
		return e.numbers
	}
	return []int{1, 2}
}

func restoreEncodings() (all []restoreEncoding) {
	sseS3 := http.Header{http.CanonicalHeaderKey(xhttp.AmzServerSideEncryption): {xhttp.AmzEncryptionAES}}
	sseKMS := http.Header{http.CanonicalHeaderKey(xhttp.AmzServerSideEncryption): {xhttp.AmzEncryptionKMS}}
	for _, e := range []restoreEncoding{
		{name: "plain"},
		{name: "sse-s3", header: sseS3},
		{name: "sse-kms", header: sseKMS},
		{name: "sse-c", header: replicaSSECHeader("X-Amz-", 1)},
		{name: "compressed", compressed: true},
		{name: "compressed-sse-s3", header: sseS3, compressed: true},
		{name: "compressed-sse-kms", header: sseKMS, compressed: true},
	} {
		for _, e.multipart = range []bool{false, true} {
			all = append(all, e)
		}
	}
	return append(
		all,
		restoreEncoding{name: "empty-plain", empty: true},
		restoreEncoding{name: "empty-sse-s3", header: sseS3, empty: true},
		restoreEncoding{name: "empty-sse-kms", header: sseKMS, empty: true},
		restoreEncoding{name: "empty-sse-c", header: replicaSSECHeader("X-Amz-", 1), empty: true},
	)
}

// setCompression configures compression of all new objects.
func (e restoreEncoding) setCompression(t *testing.T) {
	t.Helper()
	globalCompressConfigMu.Lock()
	defer globalCompressConfigMu.Unlock()
	prev := globalCompressConfig
	globalCompressConfig.Enabled = e.compressed
	globalCompressConfig.AllowEncrypted = true
	globalCompressConfig.Extensions = nil
	globalCompressConfig.MimeTypes = nil
	t.Cleanup(func() {
		globalCompressConfigMu.Lock()
		defer globalCompressConfigMu.Unlock()
		globalCompressConfig = prev
	})
}

func (e restoreEncoding) sseC() bool { return strings.HasSuffix(e.name, "sse-c") }

// readHeader returns the headers needed to read the object.
func (e restoreEncoding) readHeader() http.Header {
	if e.sseC() {
		return e.header.Clone()
	}
	return http.Header{}
}

// parts returns the content. Compressed parts are large enough to have an index.
func (e restoreEncoding) parts() [][]byte {
	content := func(size int, seed byte) []byte {
		var b bytes.Buffer
		for i := 0; b.Len() < size; i++ {
			fmt.Fprintf(&b, "%c%015d", seed, i)
		}
		return b.Bytes()[:size]
	}
	large := 5<<20 + 7
	if e.compressed {
		large = 9<<20 + 7
	}
	switch {
	case e.empty:
		return [][]byte{nil}
	case e.multipart:
		return [][]byte{content(large, 'a'), content(100<<10+3, 'b')}[:len(e.partNumbers())]
	case e.compressed:
		return [][]byte{content(large, 'a')}
	default:
		return [][]byte{content(300<<10+5, 'a')}
	}
}

// put uploads the object with a checksum and returns its version and content.
func (e restoreEncoding) put(t *testing.T, obj ObjectLayer, router http.Handler, cred auth.Credentials, bucket, object string, header http.Header) (ObjectInfo, []byte) {
	t.Helper()
	parts := e.parts()
	content := bytes.Join(parts, nil)
	h := e.header.Clone()
	if h == nil {
		h = http.Header{}
	}
	maps.Copy(h, header)
	if e.multipart {
		h.Set(xhttp.AmzChecksumAlgo, "CRC32C")
		upload := mpReplicaInit(t, router, bucket, object, "", h, cred)
		var complete CompleteMultipartUpload
		for i, part := range parts {
			ph := e.readHeader()
			ph.Set(xhttp.AmzChecksumCRC32C, hash.NewChecksumFromData(hash.ChecksumCRC32C, part).Encoded)
			rec := mpReplicaDo(t, router, http.MethodPut, getPutObjectPartURL("", bucket, object, upload, fmt.Sprint(e.partNumbers()[i])), part, ph, cred)
			replicaLockOK(t, rec)
			complete.Parts = append(complete.Parts, CompletePart{
				PartNumber: e.partNumbers()[i], ETag: canonicalizeETag(rec.Header()[xhttp.ETag][0]), ChecksumCRC32C: ph.Get(xhttp.AmzChecksumCRC32C),
			})
		}
		body, err := xml.Marshal(complete)
		if err != nil {
			t.Fatal(err)
		}
		replicaLockOK(t, mpReplicaDo(t, router, http.MethodPost, getCompleteMultipartUploadURL("", bucket, object, upload), body, e.readHeader(), cred))
	} else {
		h.Set(xhttp.AmzChecksumCRC32C, hash.NewChecksumFromData(hash.ChecksumCRC32C, content).Encoded)
		replicaLockOK(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", bucket, object), content, h, cred))
	}
	oi, err := obj.GetObjectInfo(t.Context(), bucket, object, ObjectOptions{Versioned: true})
	if err != nil {
		t.Fatal(err)
	}
	if oi.IsCompressed() != e.compressed {
		t.Fatalf("compressed=%t, want %t", oi.IsCompressed(), e.compressed)
	}
	if e.compressed && len(oi.Parts[0].Index) == 0 {
		t.Fatal("no compression index")
	}
	return oi, content
}

// restoreRead is one way to read an object.
type restoreRead struct {
	method, query, byteRange string
}

// restoreSnapshot records what clients see of the version, by request.
func restoreSnapshot(t *testing.T, router http.Handler, cred auth.Credentials, e restoreEncoding, oi ObjectInfo) map[string]string {
	t.Helper()
	reads := []restoreRead{
		{http.MethodHead, "", ""},
		{http.MethodGet, "", ""},
		{http.MethodGet, "&attributes", ""},
	}
	if !e.empty {
		reads = append(reads, restoreRead{http.MethodGet, "", "bytes=0-99"}, restoreRead{http.MethodGet, "", "bytes=70000-140001"},
			restoreRead{http.MethodGet, "", "bytes=-1000"})
	}
	// Parts are read by position, whatever number they were uploaded with.
	for i := range oi.Parts {
		query := fmt.Sprintf("&partNumber=%d", i+1)
		reads = append(reads, restoreRead{http.MethodHead, query, ""}, restoreRead{http.MethodGet, query, ""})
	}
	if len(oi.Parts) > 1 {
		boundary := len(e.parts()[0])
		reads = append(reads, restoreRead{http.MethodGet, "", fmt.Sprintf("bytes=%d-%d", boundary-10, boundary+10)})
	}
	snapshot := map[string]string{}
	for _, read := range reads {
		h := e.readHeader()
		if read.byteRange != "" {
			h.Set(xhttp.Range, read.byteRange)
		} else {
			h.Set(xhttp.AmzChecksumMode, "ENABLED")
		}
		if read.query == "&attributes" {
			h.Set(xhttp.AmzObjectAttributes, "ETag,Checksum,ObjectParts,ObjectSize")
		}
		rec := mpReplicaDo(t, router, read.method, getGetObjectURL("", oi.Bucket, oi.Name)+"?versionId="+oi.VersionID+read.query, nil, h, cred)
		if rec.Code != http.StatusOK && rec.Code != http.StatusPartialContent {
			t.Errorf("%s %s %s: HTTP %d: %s", read.method, read.query, read.byteRange, rec.Code, rec.Body.String())
		}
		var headers []string
		for key, value := range rec.Header() {
			switch http.CanonicalHeaderKey(key) {
			case "Date", "X-Amz-Request-Id", "X-Amz-Id-2", "X-Ratelimit-Limit", "X-Ratelimit-Remaining":
			case "X-Amz-Restore", "X-Amz-Storage-Class", "X-Amz-Restore-Expiry-Days", "X-Amz-Restore-Request-Date":
				// The restore state is meant to change.
			case "X-Amz-Tagging-Count":
				// A restore still drops tags, see #235.
			default:
				headers = append(headers, http.CanonicalHeaderKey(key)+": "+strings.Join(value, ","))
			}
		}
		slices.Sort(headers)
		body := rec.Body.String()
		if len(body) > 4096 || read.query != "&attributes" {
			body = fmt.Sprintf("%d bytes, md5 %x", len(body), md5.Sum([]byte(body)))
		}
		snapshot[strings.TrimSpace(read.method+" "+read.query+" "+read.byteRange)] = fmt.Sprintf("HTTP %d\n%s\n%s", rec.Code, strings.Join(headers, "\n"), body)
	}
	return snapshot
}

// restoreStored describes the stored metadata of the version, without the
// restore state and the transition itself.
func restoreStored(oi ObjectInfo) map[string]string {
	stored := map[string]string{
		"etag": oi.ETag, "size": fmt.Sprint(oi.Size), "modtime": oi.ModTime.Format(time.RFC3339Nano), "version": oi.VersionID,
		"checksum": base64.StdEncoding.EncodeToString(oi.Checksum), "expires": oi.Expires.String(), "content-type": oi.ContentType,
		"replication": oi.ReplicationStatusInternal, "parts": fmt.Sprint(len(oi.Parts)),
	}
	for i, part := range oi.Parts {
		stored[fmt.Sprintf("part[%d]", i)] = fmt.Sprintf("number=%d etag=%q size=%d actual=%d index=%x", part.Number, part.ETag, part.Size, part.ActualSize, md5.Sum(part.Index))
	}
	for key, value := range oi.UserDefined {
		switch {
		case equals(key, xhttp.AmzRestore, xhttp.AmzRestoreExpiryDays, xhttp.AmzRestoreRequestDate):
		case strings.HasPrefix(key, ReservedMetadataPrefixLower+"transition"):
		case key == ReservedMetadataPrefixLower+"inline-data": // depends on where the content is
		case equals(key, xhttp.AmzStorageClass): // a restore stores the name of the tier, see #229
		default:
			stored["metadata "+key] = value
		}
	}
	return stored
}

func restoreDiff(t *testing.T, step string, want, got map[string]string) {
	t.Helper()
	for key := range want {
		if want[key] != got[key] {
			t.Errorf("%s: %s changed\n--- before\n%s\n--- after\n%s", step, key, want[key], got[key])
		}
	}
	for key := range got {
		if _, ok := want[key]; !ok {
			t.Errorf("%s: %s added: %s", step, key, got[key])
		}
	}
}

// restoreTestAll runs every combination, which takes several minutes.
var restoreTestAll = os.Getenv("GRANARY_TEST_RESTORE_ALL") != ""

var restoreHeaders = http.Header{
	"Expires": {"Thu, 01 Dec 2033 16:00:00 GMT"}, "Cache-Control": {"no-cache"}, "Content-Type": {"text/x-restore"},
	"Content-Disposition": {"inline"}, "X-Amz-Meta-Color": {"blue"}, "X-Amz-Tagging": {"a=1"},
	"X-Amz-Object-Lock-Legal-Hold": {"ON"},
}

// Restoring a transitioned version brings back a temporary copy. It must not
// change what identifies the version: replication compares ETag and size, and
// clients read ranges and parts of it (#178).
func TestRestoreKeepsIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		for _, e := range append(restoreEncodings(),
			restoreEncoding{name: "one-part", multipart: true, numbers: []int{1}},
			restoreEncoding{name: "one-part-numbered-3", multipart: true, numbers: []int{3}},
			restoreEncoding{name: "parts-numbered-2-and-5", multipart: true, numbers: []int{2, 5}},
		) {
			t.Run(instance+"/"+e.String(), func(t *testing.T) {
				e.setCompression(t)
				oi, _ := e.put(t, obj, router, root, bucket, strings.ReplaceAll(e.String(), "/", "-"), restoreHeaders)
				stored, seen := restoreStored(w.info(t, bucket, oi)), restoreSnapshot(t, router, root, e, oi)
				check := func(step string) {
					t.Helper()
					restoreDiff(t, step, stored, restoreStored(w.info(t, bucket, oi)))
					restoreDiff(t, step, seen, restoreSnapshot(t, router, root, e, oi))
					rec := mpReplicaDo(t, router, http.MethodHead, getGetObjectURL("", bucket, oi.Name)+"?versionId="+oi.VersionID, nil, e.readHeader(), root)
					var class []string
					for key, value := range rec.Header() {
						if equals(key, xhttp.AmzStorageClass) {
							class = append(class, value...)
						}
					}
					if !slices.Equal(slices.Compact(class), []string{replicaWorkerTierName}) {
						t.Errorf("%s: HEAD returns the storage class %q, want the tier name", step, class)
					}
				}
				w.transition(t, bucket, oi)
				check("transitioned")
				w.restore(t, bucket, oi)
				check("restored")
				w.restore(t, bucket, oi)
				check("restore extended")
				w.expireRestored(t, bucket, oi)
				check("expired")
				w.restore(t, bucket, oi)
				check("restored again")
				w.expireRestored(t, bucket, oi)
				check("expired again")
				if after := w.info(t, bucket, oi); after.TransitionedObject.Status != lifecycle.TransitionComplete {
					t.Errorf("version left its tier: %+v", after.TransitionedObject)
				}
			})
		}
	}})
}

// restoreSetTierHook sets a function that runs before the tier returns content.
func restoreSetTierHook(t *testing.T, hook func() error) {
	t.Helper()
	tier := globalTierConfigMgr.drivercache[replicaWorkerTierName].(*replicaWorkerTier)
	tier.mu.Lock()
	defer tier.mu.Unlock()
	tier.beforeGet = hook
}

func restoreRequest(t *testing.T, w *replicaWorker, bucket string, oi ObjectInfo, query string) {
	t.Helper()
	body := []byte(`<RestoreRequest xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Days>1</Days></RestoreRequest>`)
	replicaLockOK(t, mpReplicaDo(t, w.router, http.MethodPost, getPutObjectURL("", bucket, oi.Name)+"?restore="+query, body, nil, w.root))
}

// A restore that fails only removes the restore state, so that it can be tried
// again.
func TestRestoreFailureKeepsIdentity(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		for _, e := range restoreEncodings() {
			t.Run(instance+"/"+e.String(), func(t *testing.T) {
				e.setCompression(t)
				oi, _ := e.put(t, obj, router, root, bucket, "failed-"+strings.ReplaceAll(e.String(), "/", "-"), restoreHeaders)
				stored, seen := restoreStored(w.info(t, bucket, oi)), restoreSnapshot(t, router, root, e, oi)
				w.transition(t, bucket, oi)

				restoreSetTierHook(t, func() error { return errFileNotFound })
				restoreRequest(t, w, bucket, oi, "&versionId="+oi.VersionID)
				for range 200 {
					if _, ok := w.info(t, bucket, oi).UserDefined[xhttp.AmzRestore]; !ok {
						break
					}
					time.Sleep(25 * time.Millisecond)
				}
				restoreSetTierHook(t, nil)
				after := w.info(t, bucket, oi)
				if got, ok := after.UserDefined[xhttp.AmzRestore]; ok || !after.IsRemote() {
					t.Fatalf("restore state %q, remote=%t, want a version that can be restored", got, after.IsRemote())
				}
				restoreDiff(t, "failed", stored, restoreStored(after))
				restoreDiff(t, "failed", seen, restoreSnapshot(t, router, root, e, oi))

				w.restore(t, bucket, oi)
				restoreDiff(t, "restored", stored, restoreStored(w.info(t, bucket, oi)))
				restoreDiff(t, "restored", seen, restoreSnapshot(t, router, root, e, oi))
			})
		}
	}})
}

// The version to restore can be deleted after the request was accepted. That
// must not change or create another version.
func TestRestoreMissingVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		oi, _ := restoreEncoding{}.put(t, obj, router, root, bucket, "missing", restoreHeaders)
		w.transition(t, bucket, oi)
		stored := restoreStored(w.info(t, bucket, oi))
		err := obj.RestoreTransitionedObject(t.Context(), bucket, oi.Name, ObjectOptions{
			VersionID:  mustGetUUID(),
			Transition: TransitionOptions{RestoreRequest: &RestoreObjectRequest{Days: 1}, RestoreExpiry: UTCNow().Add(24 * time.Hour)},
		})
		if !isErrVersionNotFound(err) {
			t.Errorf("%s: %v, want a missing version", instance, err)
		}
		after := w.info(t, bucket, oi)
		restoreDiff(t, instance, stored, restoreStored(after))
		if after.TransitionedObject.Status != lifecycle.TransitionComplete {
			t.Errorf("%s: latest version left its tier: %+v", instance, after.TransitionedObject)
		}
		versions, err := obj.ListObjectVersions(t.Context(), bucket, oi.Name, "", "", "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(versions.Objects) != 1 || versions.Objects[0].VersionID != oi.VersionID {
			t.Errorf("%s: %d versions, latest %q, want %q only", instance, len(versions.Objects), versions.Objects[0].VersionID, oi.VersionID)
		}
	}})
}

// The null version is restored in place too, whether or not the bucket is
// versioned meanwhile.
func TestRestoreNullVersion(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		for _, status := range []versioning.State{"", versioning.Enabled, versioning.Suspended} {
			for _, e := range []restoreEncoding{{name: "plain"}, {name: "plain", multipart: true}} {
				for _, query := range []string{"", "&versionId=null"} {
					for _, fail := range []bool{false, true} {
						t.Run(fmt.Sprintf("%s/versioning=%s/%s/query=%s/fail=%t", instance, status, e, query, fail), func(t *testing.T) {
							setVersioning := func(status versioning.State) {
								meta := newBucketMetadata(bucket)
								if status != "" {
									meta.versioningConfig = &versioning.Versioning{Status: status}
								}
								globalBucketMetadataSys.Set(bucket, meta)
							}
							setVersioning("")
							h := restoreHeaders.Clone()
							h.Del(xhttp.AmzObjectLockLegalHold) // needs a versioned bucket
							object := fmt.Sprintf("null-%s-%t-%s-%t", status, e.multipart, query, fail)
							oi, content := e.put(t, obj, router, root, bucket, object, h)
							if oi.VersionID != nullVersionID {
								t.Fatalf("created the version %q", oi.VersionID)
							}
							setVersioning(status)
							stored := restoreStored(w.info(t, bucket, oi))
							w.transition(t, bucket, oi)
							if fail {
								restoreSetTierHook(t, func() error { return errFileNotFound })
								defer restoreSetTierHook(t, nil)
							}
							restoreRequest(t, w, bucket, oi, query)
							var after ObjectInfo
							for range 200 {
								after = w.info(t, bucket, oi)
								if _, ok := after.UserDefined[xhttp.AmzRestore]; !after.RestoreOngoing && ok != fail {
									break
								}
								time.Sleep(25 * time.Millisecond)
							}
							if after.RestoreOngoing || after.IsRemote() != fail {
								t.Errorf("restore state %q, remote=%t", after.UserDefined[xhttp.AmzRestore], after.IsRemote())
							}
							restoreDiff(t, "null version", stored, restoreStored(after))
							versions, err := obj.ListObjectVersions(t.Context(), bucket, object, "", "", "", 10)
							if err != nil {
								t.Fatal(err)
							}
							if len(versions.Objects) != 1 || !slices.Contains([]string{"", nullVersionID}, versions.Objects[0].VersionID) {
								t.Errorf("%d versions, latest %q, want the null version only", len(versions.Objects), versions.Objects[0].VersionID)
							}
							if !fail {
								rec := mpReplicaDo(t, router, http.MethodGet, getGetObjectURL("", bucket, object), nil, nil, root)
								if rec.Code != http.StatusOK || !bytes.Equal(rec.Body.Bytes(), content) {
									t.Errorf("GET: HTTP %d, %d bytes, want %d", rec.Code, rec.Body.Len(), len(content))
								}
							}
						})
					}
				}
			}
		}
	}})
}

// restoreRaw returns a hash of the content as stored, e.g. encrypted.
func restoreRaw(t *testing.T, w *replicaWorker, oi ObjectInfo) string {
	t.Helper()
	gr, err := w.obj.GetObjectNInfo(t.Context(), w.dst, oi.Name, nil, http.Header{}, ObjectOptions{VersionID: oi.VersionID, NoDecryption: true, ReplicationRequest: true})
	if err != nil {
		t.Error(err)
		return ""
	}
	defer gr.Close()
	sum := md5.New()
	if _, err = io.Copy(sum, gr); err != nil {
		t.Error(err)
	}
	return fmt.Sprintf("%x", sum.Sum(nil))
}

// Changes of tags, retention and legal hold reach a protected replica without
// writing its content or its stored ETag, however the version is stored, and
// also if the source or the replica was restored from a tier (#178).
func TestReplicateRestoredLockedEncodings(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		replicator := newSSEReplTestUser(t, w.dst, replicaLockActions...)
		for i, e := range restoreEncodings() {
			for j, side := range []struct {
				name     string
				src, dst bool
			}{{"destination", false, true}, {"source", true, false}, {"both", true, true}} {
				for k, mode := range []string{"COMPLIANCE", "GOVERNANCE"} {
					if !restoreTestAll && (instance != "Erasure" || j != i%3 && side.name != "both" || k != i/2%2) {
						continue
					}
					t.Run(fmt.Sprintf("%s/%s/%s/%s", instance, e, side.name, mode), func(t *testing.T) {
						e.setCompression(t)
						h := http.Header{}
						h.Set(xhttp.AmzObjectLockMode, mode)
						h.Set(xhttp.AmzObjectLockRetainUntilDate, replicaLockTime(48*time.Hour))
						object := strings.ReplaceAll(fmt.Sprintf("%s-%s-%s", e, side.name, mode), "/", "-")
						src, content := e.put(t, obj, router, root, w.src, object, h)
						// The worker sends the name of the tier as the class of a
						// restored source, unless the target has one (#229).
						target := ""
						if side.src {
							target = storageclass.STANDARD
						}
						if res := w.replicate(t, src, target); res.ReplicationStatus != replication.Completed {
							t.Fatalf("initial replication: %+v", res)
						}
						each := func(f func(bucket string)) {
							if side.src {
								f(w.src)
							}
							if side.dst {
								f(w.dst)
							}
						}
						initial := w.info(t, w.dst, src)
						raw := restoreRaw(t, w, src)
						transitioned := initial.TransitionedObject

						days := 2
						sync := func(state string) {
							t.Helper()
							days++
							later := replicaLockTime(time.Duration(days) * 24 * time.Hour)
							tag := fmt.Sprintf("state=%d", days)
							restore := w.info(t, w.dst, src).UserDefined[xhttp.AmzRestore]
							for _, step := range []struct{ name, subresource, body string }{
								{"tag", "tagging", fmt.Sprintf(`<Tagging><TagSet><Tag><Key>state</Key><Value>%d</Value></Tag></TagSet></Tagging>`, days)},
								{"extend", "retention", `<Retention><Mode>` + mode + `</Mode><RetainUntilDate>` + later + `</RetainUntilDate></Retention>`},
								{"hold-on", "legal-hold", `<LegalHold><Status>ON</Status></LegalHold>`},
								{"hold-off", "legal-hold", `<LegalHold><Status>OFF</Status></LegalHold>`},
							} {
								w.change(t, src, step.subresource, step.body)
								if res := w.replicate(t, src, target); res.ReplicationStatus != replication.Completed || res.ReplicationAction != replicateMetadata {
									t.Errorf("%s/%s: action=%s status=%s err=%v", state, step.name, res.ReplicationAction, res.ReplicationStatus, res.Err)
								}
								want, got := storedObjectLockMetadata(w.info(t, w.src, src).UserDefined), w.info(t, w.dst, src)
								if step.name == "hold-on" && want[lockHoldKey] != "ON" || step.name == "extend" && want[lockDateKey] != later {
									t.Fatalf("%s/%s: source has the lock %v", state, step.name, want)
								}
								for _, key := range []string{lockModeKey, lockDateKey, lockHoldKey} {
									if state == "restored" && step.name == "tag" && side.src {
										break // the restore undid the changes of the source, see #210
									}
									if got.UserDefined[key] != want[key] {
										t.Errorf("%s/%s: replica %s=%q, source %q", state, step.name, key, got.UserDefined[key], want[key])
									}
								}
								if got.UserTags != tag {
									t.Errorf("%s/%s: replica tags %q, want %q", state, step.name, got.UserTags, tag)
								}
								if got.TransitionedObject != transitioned || got.UserDefined[xhttp.AmzRestore] != restore {
									t.Errorf("%s/%s: replica tier %+v restore %q, want %+v %q", state, step.name, got.TransitionedObject, got.UserDefined[xhttp.AmzRestore], transitioned, restore)
								}
								if got.ETag != initial.ETag || got.Size != initial.Size || !got.ModTime.Equal(initial.ModTime) {
									t.Errorf("%s/%s: replica is %s, %d bytes, %s, want %s, %d bytes, %s", state, step.name, got.ETag, got.Size, got.ModTime, initial.ETag, initial.Size, initial.ModTime)
								}
							}
						}
						read := func(state string) {
							t.Helper()
							if got := restoreRaw(t, w, src); got != raw {
								t.Errorf("%s: replica content was rewritten", state)
							}
							if !e.sseC() { // the key is bound to the name of the source bucket
								w.assertContent(t, src, content)
							}
						}

						sync("local")
						read("local")

						each(func(bucket string) { w.transition(t, bucket, src) })
						transitioned = w.info(t, w.dst, src).TransitionedObject
						sync("transitioned")
						read("transitioned")

						// Changes made while the content is on its way must not
						// interfere. The restore can still undo them, see #210.
						// Only hold the restores: copies open the content as well.
						var hold atomic.Bool
						started, release := make(chan struct{}), make(chan struct{})
						restoreSetTierHook(t, func() error {
							if hold.CompareAndSwap(true, false) {
								started <- struct{}{}
								<-release
							}
							return nil
						})
						each(func(bucket string) {
							hold.Store(true)
							restoreRequest(t, w, bucket, src, "&versionId="+src.VersionID)
							<-started
						})
						sync("restoring")
						restoreSetTierHook(t, nil)
						close(release)
						each(func(bucket string) { w.awaitRestore(t, bucket, src) })
						sync("restored")
						read("restored")

						each(func(bucket string) { w.expireRestored(t, bucket, src) })
						sync("expired")
						read("expired")

						each(func(bucket string) { w.restore(t, bucket, src) })
						sync("restored again")
						read("restored again")

						h = http.Header{}
						h.Set(xhttp.MinIOSourceReplicationRequest, "true")
						h.Set(xhttp.AmzBucketReplicationStatus, replication.Replica.String())
						replicaRepairLocked(t, mpReplicaDo(t, router, http.MethodPut, getPutObjectURL("", w.dst, object)+"?versionId="+src.VersionID, []byte("replacement"), h, replicator))
						read("overwrite rejected")
					})
				}
			}
		}
	}})
}

// A replica copy compares the storage class that it is going to store, not only
// the header. REPLACE keeps what describes the unchanged content (#178).
func TestAPIReplicaCopyKeepsContentMetadata(t *testing.T) {
	ExecObjectLayerAPITest(ExecObjectLayerAPITestArgs{t: t, objAPITest: func(obj ObjectLayer, instance, bucket string, router http.Handler, root auth.Credentials, t *testing.T) {
		w := newReplicaWorker(t, obj, bucket, router, root)
		replicator := newSSEReplTestUser(t, w.dst, replicaLockActions...)
		const (
			metadata = "metadata" // only metadata is written
			rewrite  = "rewrite"  // the content is written, which Object Lock can reject
			invalid  = "invalid"
		)
		for _, restored := range []bool{false, true} {
			for _, directive := range []string{"", "COPY", "REPLACE"} {
				for i, tc := range []struct {
					stored, header, query string
					want, class           string
				}{
					{want: metadata},
					{stored: storageclass.RRS, want: metadata, class: storageclass.RRS},
					{query: "&x-amz-storage-class=STANDARD", want: metadata, class: storageclass.STANDARD},
					{query: "&x-amz-storage-class=REDUCED_REDUNDANCY", want: rewrite, class: storageclass.RRS},
					{stored: storageclass.RRS, query: "&x-amz-storage-class=REDUCED_REDUNDANCY", want: metadata, class: storageclass.RRS},
					{stored: storageclass.RRS, query: "&x-amz-storage-class=STANDARD", want: rewrite, class: storageclass.STANDARD},
					{query: "&x-amz-storage-class=" + replicaWorkerTierName, want: invalid},
					{header: storageclass.STANDARD, query: "&x-amz-storage-class=REDUCED_REDUNDANCY", want: metadata, class: storageclass.STANDARD},
					{header: storageclass.RRS, want: rewrite, class: storageclass.RRS},
				} {
					for _, locked := range []bool{true, false} {
						t.Run(fmt.Sprintf("%s/restored=%t/directive=%s/stored=%s/header=%s/query=%s/locked=%t", instance, restored, directive, tc.stored, tc.header, tc.query, locked), func(t *testing.T) {
							md := map[string]string{}
							if locked {
								md[lockModeKey], md[lockDateKey] = "COMPLIANCE", replicaLockTime(48*time.Hour)
							}
							if tc.stored != "" && !restored {
								md[xhttp.AmzStorageClass] = tc.stored
							}
							oi := replicaLockFixture(t, obj, w.dst, fmt.Sprintf("copy-%t-%s-%d-%t", restored, directive, i, locked), "", md)
							class := tc.class
							if restored {
								w.transition(t, w.dst, oi)
								w.restore(t, w.dst, oi)
								if tc.stored != "" {
									w.setMetadata(t, w.dst, oi, map[string]string{xhttp.AmzStorageClass: tc.stored})
								} else if class == "" {
									class = replicaWorkerTierName
								}
							}
							before := w.info(t, w.dst, oi)

							h := http.Header{}
							h.Set(xhttp.AmzCopySource, "/"+w.dst+"/"+oi.Name+"?versionId="+oi.VersionID)
							h.Set(xhttp.AmzBucketReplicationStatus, replication.Replica.String())
							h.Set(xhttp.MinIOSourceReplicationRequest, "true")
							if directive != "" {
								h.Set(xhttp.AmzMetadataDirective, directive)
							}
							if tc.header != "" {
								h.Set(xhttp.AmzStorageClass, tc.header)
							}
							rec := mpReplicaDo(t, router, http.MethodPut, getCopyObjectURL("", w.dst, oi.Name)+"?versionId="+oi.VersionID+tc.query, nil, h, replicator)
							after := w.info(t, w.dst, oi)
							w.assertContent(t, oi, []byte("original"))

							want := tc.want
							if tc.header != "" && tc.query != "" && rec.Code == http.StatusBadRequest {
								want = invalid // several values can be rejected instead (#147)
							}
							switch {
							case want == invalid:
								if rec.Code != http.StatusBadRequest || mpReplicaErrorCode(t, rec) != "InvalidStorageClass" {
									t.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
								}
							case want == rewrite && locked:
								replicaRepairLocked(t, rec)
							default:
								replicaLockOK(t, rec)
								got := after.UserDefined[xhttp.AmzStorageClass]
								if class == storageclass.STANDARD {
									got = after.StorageClass // not listed in UserDefined
									if want == metadata && restored {
										got = replicaStorageClass(after) // reported as the tier
									}
								}
								if got != class {
									t.Errorf("stored class %q, want %q", got, class)
								}
								if want == rewrite {
									if after.TransitionedObject.Status != "" {
										t.Errorf("rewritten version is in its tier: %+v", after.TransitionedObject)
									}
									return
								}
							}
							if want != metadata {
								if got, want := after.UserDefined[xhttp.AmzStorageClass], before.UserDefined[xhttp.AmzStorageClass]; got != want {
									t.Errorf("rejected copy changed the class to %q, want %q", got, want)
								}
							}
							if after.TransitionedObject != before.TransitionedObject {
								t.Errorf("tier %+v, want %+v", after.TransitionedObject, before.TransitionedObject)
							}
							for _, key := range []string{xhttp.AmzRestore, xhttp.AmzRestoreExpiryDays, xhttp.AmzRestoreRequestDate} {
								if got, want := after.UserDefined[key], before.UserDefined[key]; got != want || restored != (want != "") {
									t.Errorf("%s=%q, want %q", key, got, want)
								}
							}
						})
					}
				}
			}
		}
	}})
}
