// Copyright (c) 2026 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"fmt"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"testing"

	"github.com/minio/madmin-go/v3"
	xhttp "github.com/relvo-labs/granary/internal/http"
)

// If a drive can't be written, healing must leave its xl.meta as it is, since
// other versions of the object are in there. A limit for the size of files has
// the effect of a full drive: a write stops half way. It applies to the whole
// process, hence the child.
func TestHealObjectStaleStateWriteFails(t *testing.T) {
	const env = "_GRANARY_TEST_FSIZE_CHILD"
	if os.Getenv(env) == "" {
		cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$", "-test.v")
		cmd.Env = append(os.Environ(), env+"=1")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%v\n%s", err, out)
		}
		return
	}
	signal.Ignore(syscall.SIGXFSZ)
	var unlimited syscall.Rlimit
	if err := syscall.Getrlimit(syscall.RLIMIT_FSIZE, &unlimited); err != nil {
		t.Fatal(err)
	}
	f := newStaleMetaFixture(t)
	for _, size := range []int{4, 100 << 10, 300 << 10} {
		for drive := range 4 {
			object := fmt.Sprintf("object-%d-%d", size, drive)
			data := strings.Repeat("data", size/4)
			other := f.put(t, object, data, map[string]string{xhttp.AmzObjectLockLegalHold: "ON"})
			versionID := f.put(t, object, data, nil)
			query := "?versionId=" + versionID
			f.offline(func() { f.must(t, http.MethodPut, object, query+"&legal-hold", staleHoldXML("ON"), nil) }, drive)
			before, _ := f.snapshot(t, object)

			limit := unlimited
			limit.Cur = 200
			if err := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &limit); err != nil {
				t.Fatal(err)
			}
			_, err := f.obj.HealObject(t.Context(), f.bucket, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
			if rerr := syscall.Setrlimit(syscall.RLIMIT_FSIZE, &unlimited); rerr != nil {
				t.Fatal(rerr)
			}
			if err == nil {
				t.Errorf("%s: healing reported no error", object)
			}
			if after, _ := f.snapshot(t, object); !maps.Equal(before, after) {
				t.Errorf("%s: the failed write changed files", object)
			}
			disk := f.obj.(*erasureServerPools).serverPools[0].GetDisks(0)()[drive]
			for _, v := range []string{other, versionID} {
				if _, err := disk.ReadVersion(t.Context(), "", f.bucket, object, v, ReadOptions{}); err != nil {
					t.Errorf("%s: version %s on the drive: %v", object, v, err)
				}
			}
			f.heal(t, object, versionID, madmin.HealOpts{ScanMode: madmin.HealNormalScan})
			for i, c := range f.copies(t, object, versionID) {
				if c[staleHoldKey] != "ON" {
					t.Errorf("%s: drive %d has %v", object, i, c)
				}
			}
		}
	}
}
