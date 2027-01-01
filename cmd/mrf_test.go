// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"bytes"
	"encoding/hex"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

// savedMRF is what releases before the fix of issue #283 save at shutdown for
// the version in TestMRFPersistence. They don't record where the version is.
const savedMRF = `
0100010088a64275636b6574a66275636b6574a64f626a656374a66f626a656374a956657273696f6e4944d924356234
61316563312d376630662d346135632d396430652d366633623663306332613131a856657273696f6e73c400a8536574
496e64657800a9506f6f6c496e64657800a6517565756564c70c05000000006955b90000000000aa426974726f745363
616ec2
`

// TestMRFPersistence verifies that versions that were queued for healing before
// an upgrade are still healed after it, and that the file stays the same. It has
// no pool, which doesn't matter as healing looks in all of them.
func TestMRFPersistence(t *testing.T) {
	const object, versionID = "object", "5b4a1ec1-7f0f-4a5c-9d0e-6f3b6c0c2a11"
	golden, err := hex.DecodeString(strings.Join(strings.Fields(savedMRF), ""))
	if err != nil {
		t.Fatal(err)
	}
	resetTestGlobals()
	f := newPartialUploadFixture(t, newLocalLockFixture(t, 1, 1), 1)
	drive := f.drives[0]
	setDrives := func(drives map[string]StorageAPI) (prev map[string]StorageAPI) {
		globalLocalDrivesMu.Lock()
		defer globalLocalDrivesMu.Unlock()
		prev, globalLocalDrivesMap = globalLocalDrivesMap, drives
		return prev
	}
	prev := setDrives(map[string]StorageAPI{drive.Endpoint().String(): drive})
	t.Cleanup(func() { setDrives(prev) })
	list := pathJoin(healMRFDir, "list.bin")

	queued := PartialOperation{Bucket: "bucket", Object: object, VersionID: versionID, Queued: time.Unix(1767225600, 0)}
	m := newMRFState()
	m.addPartialOp(queued)
	m.shutdown()
	saved, err := drive.ReadAll(t.Context(), minioMetaBucket, list)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(saved, golden) {
		t.Errorf("saved %x, want %x", saved, golden)
	}

	if err = drive.Delete(t.Context(), minioMetaBucket, list, DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	if err = drive.CreateFile(t.Context(), "", minioMetaBucket, list, int64(len(golden)), io.NopCloser(bytes.NewReader(golden))); err != nil {
		t.Fatal(err)
	}
	m = newMRFState()
	m.startMRFPersistence()
	if len(m.opCh) != 1 {
		t.Fatalf("loaded %d versions, want 1", len(m.opCh))
	}
	op := <-m.opCh
	if op.Bucket != queued.Bucket || op.Object != queued.Object || op.VersionID != queued.VersionID || !op.Queued.Equal(queued.Queued) {
		t.Errorf("loaded %+v, want %+v", op, queued)
	}

	// It is healed wherever the version is.
	bucket := f.versions[true]
	old := responseVersion(f.upload(t, bucket, op.Object, "old", nil, false)())
	dangling := f.putDangling(t, bucket, op.Object, 0, 1)
	f.z.poolMetaMutex.Lock()
	f.z.poolMeta.Pools[f.set.poolIndex].Decommission = &PoolDecommissionInfo{StartTime: UTCNow()}
	f.z.poolMetaMutex.Unlock()
	if _, err = f.z.HealObject(t.Context(), bucket, op.Object, dangling, madmin.HealOpts{}); !isErrVersionNotFound(err) {
		t.Errorf("heal: %v", err)
	}
	if drives := f.drivesWith(t, bucket, op.Object, dangling); len(drives) != 0 {
		t.Errorf("the dangling version is still on drives %v", drives)
	}
	f.assertStored(t, bucket, op.Object, old)
}
