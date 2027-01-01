// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"sync"
	"testing"
)

// drivesPeer is a server that only has some of the local drives.
type drivesPeer struct {
	localPeerS3Client
	mu     *sync.Mutex
	drives map[string]StorageAPI
}

func (p *drivesPeer) MakeBucket(ctx context.Context, bucket string, opts MakeBucketOptions) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	globalLocalDrivesMu.Lock()
	prev := globalLocalDrivesMap
	globalLocalDrivesMap = p.drives
	globalLocalDrivesMu.Unlock()
	defer func() {
		globalLocalDrivesMu.Lock()
		globalLocalDrivesMap = prev
		globalLocalDrivesMu.Unlock()
	}()
	return p.localPeerS3Client.MakeBucket(ctx, bucket, opts)
}

// volDisk can't create directories.
type volDisk struct{ StorageAPI }

func (volDisk) MakeVol(context.Context, string) error { return errFaultyDisk }

// setPeers distributes the drives of every pool to servers. server returns the
// one of a drive.
func (f *tieredMoveFixture) setPeers(n int, server func(pool, drive int) int, wrap func(pool int, drive StorageAPI) StorageAPI) {
	sys := &S3PeerSys{poolsCount: len(f.z.serverPools)}
	peers := make([]*drivesPeer, n)
	var mu sync.Mutex
	for i := range peers {
		peers[i] = &drivesPeer{mu: &mu, drives: make(map[string]StorageAPI)}
		sys.peerClients = append(sys.peerClients, peers[i])
	}
	for poolIdx, pool := range f.z.serverPools {
		for i, drive := range pool.sets[0].getDisks() {
			if full, ok := drive.(fullDisk); ok {
				drive = full.StorageAPI
			}
			peer := peers[server(poolIdx, i)]
			peer.drives[drive.Endpoint().String()] = wrap(poolIdx, drive)
			if pools := peer.GetPools(); len(pools) == 0 || pools[len(pools)-1] != poolIdx {
				peer.SetPools(append(pools, poolIdx))
			}
		}
	}
	f.z.s3Peer = sys
}

// TestDecommissionRestart verifies that a failed decommission can be started
// again. It has removed directories from the source, which other pools on the
// same server still have (issue #289).
func TestDecommissionRestart(t *testing.T) {
	for _, pools := range []int{2, 3} {
		for _, layout := range []struct {
			name    string
			servers int
			server  func(pool, drive int) int
		}{
			{"one server", 1, func(int, int) int { return 0 }},
			{"two servers with all pools", 2, func(_, drive int) int { return drive % 2 }},
			{"two servers by pool", 2 * pools, func(pool, drive int) int { return 2*pool + drive%2 }},
		} {
			t.Run(fmt.Sprintf("%d pools/%s", pools, layout.name), func(t *testing.T) {
				resetTestGlobals()
				sets := make([]int, pools)
				for i := range sets {
					sets[i] = 1
				}
				f := newTieredMoveFixture(t, newSourcePoolFixture(newPartialUploadFixture(t, newLocalLockFixture(t, sets...), 1)))
				plain := func(_ int, drive StorageAPI) StorageAPI { return drive }
				f.setPeers(layout.servers, layout.server, plain)
				bucket, object := f.versions[true], f.object(mustGetUUID())
				versions := f.putVersions(t, bucket, object, "local", "tiered", "marker")
				before := f.snapshot(t, bucket, object)
				f.setPool(f.source, nil)

				restore := f.failTieredWrites(bucket, 4)
				if status := f.runDecommission(t); !status.Failed || status.Complete {
					t.Errorf("failed %t, complete %t, want failed", status.Failed, status.Complete)
				}
				restore()
				if !maps.Equal(before, f.snapshot(t, bucket, object)) {
					t.Error("the source has changed")
				}

				// Other errors are still reported, and nothing is started.
				f.setPeers(layout.servers, layout.server, func(_ int, drive StorageAPI) StorageAPI { return volDisk{drive} })
				if err := f.z.StartDecommission(t.Context(), f.source); err == nil {
					t.Error("started although no directory could be created")
				}
				f.z.poolMetaMutex.Lock()
				if info := f.z.poolMeta.Pools[f.source].Decommission; info == nil || !info.Failed {
					t.Errorf("the decommission has another state: %+v", info)
				}
				f.z.poolMetaMutex.Unlock()

				f.setPeers(layout.servers, layout.server, plain)
				if status := f.runDecommission(t); status.Failed || !status.Complete {
					t.Errorf("failed %t, complete %t later, want complete", status.Failed, status.Complete)
				}
				f.assertMoved(t, bucket, object, versions)

				// Creating a bucket that exists is still an error.
				var exists BucketExists
				if err := f.z.MakeBucket(t.Context(), bucket, MakeBucketOptions{}); !errors.As(err, &exists) {
					t.Errorf("creating the bucket again: %v", err)
				}
			})
		}
	}
}
