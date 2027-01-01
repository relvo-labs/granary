// Copyright (c) 2027 Granary contributors.
//
// This file is part of Granary, an unofficial fork derived from MinIO.
// SPDX-License-Identifier: AGPL-3.0-only

package cmd

import (
	"strings"
	"testing"
	"time"

	"github.com/minio/madmin-go/v3"
)

func TestLatestBucketSetting(t *testing.T) {
	at := func(hour int) time.Time {
		if hour == 0 {
			return time.Time{}
		}
		return time.Date(2027, 1, 1, hour, 0, 0, 0, time.UTC)
	}
	type site struct {
		id               string
		created, updated int
		tags             string
	}
	for _, tc := range []struct {
		name  string
		sites []site
		want  string
		last  int
	}{
		{"no sites", nil, "", 0},
		{"unchanged", []site{{"a", 1, 1, ""}, {"b", 2, 2, "x"}, {"c", 3, 0, ""}}, "", 0},
		{"unavailable", []site{{"a", 1, 1, ""}, {"", 0, 0, ""}, {"c", 0, 0, ""}}, "", 0},
		// The entry of a site that is not available has no ID, but the times and
		// settings of any other site.
		{"unavailable copy", []site{{"a", 1, 5, "x"}, {"b", 1, 2, "y"}, {"", 1, 5, "x"}}, "a", 5},
		{"only unavailable copy", []site{{"a", 1, 1, "x"}, {"", 1, 5, "x"}}, "", 0},
		{"just created", []site{{"a", 5, 5, ""}, {"b", 5, 2, "x"}}, "b", 2},
		{"two just created", []site{{"a", 5, 5, ""}, {"b", 1, 2, "x"}, {"c", 6, 6, ""}}, "b", 2},
		{"just created with content", []site{{"a", 5, 5, "new"}, {"b", 1, 2, "x"}, {"c", 1, 3, "y"}}, "c", 3},
		{"newest", []site{{"a", 1, 2, "x"}, {"b", 1, 4, "y"}, {"c", 1, 3, "z"}}, "b", 4},
		{"removed", []site{{"a", 1, 2, "x"}, {"b", 1, 4, ""}, {"c", 5, 5, ""}}, "b", 4},
		{"set after removal", []site{{"a", 1, 5, "x"}, {"b", 1, 4, ""}, {"c", 1, 3, "z"}}, "a", 5},
		{"same time", []site{{"b", 1, 4, "x"}, {"c", 1, 4, "y"}, {"a", 1, 3, "z"}}, "b", 4},
		{"same time all", []site{{"c", 1, 4, "x"}, {"b", 1, 4, "y"}, {"a", 1, 4, "z"}}, "a", 4},
		{"same time removed", []site{{"a", 1, 4, ""}, {"b", 1, 4, "y"}, {"c", 1, 4, "z"}}, "b", 4},
		{"same time all removed", []site{{"b", 1, 4, ""}, {"a", 1, 4, ""}, {"c", 1, 3, "z"}}, "a", 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Go starts at a random place in a small map, so together with all
			// orders of insertion every order is used. Repeat until each was seen.
			orders, total := make(map[string]bool), 1
			for i := range tc.sites {
				total *= i + 1
			}
			n := len(tc.sites)
			for run := 0; len(orders) < total; run++ {
				if run == 100000 {
					t.Fatalf("only %d of %d orders were used", len(orders), total)
				}
				bs := make(map[string]srBucketStatsSummary)
				for i := range n {
					s := tc.sites[(run+i)%n]
					if run/n%2 == 1 {
						s = tc.sites[(run+n-i)%n]
					}
					info := madmin.SRBucketInfo{Bucket: s.id, CreatedAt: at(s.created), TagConfigUpdatedAt: at(s.updated)}
					if s.tags != "" {
						info.Tags = &s.tags
					}
					bs[s.id] = srBucketStatsSummary{meta: srBucketMetaInfo{SRBucketInfo: info, DeploymentID: s.id}}
				}
				var order []string
				got, last := latestBucketSetting(bs, func(m srBucketMetaInfo) (bool, time.Time) {
					order = append(order, m.DeploymentID)
					return m.Tags != nil, m.TagConfigUpdatedAt
				})
				if got != tc.want || !last.Equal(at(tc.last)) {
					t.Fatalf("order %q: site %q at %s, want %q at %s", order, got, last, tc.want, at(tc.last))
				}
				orders[strings.Join(order, "/")] = true
			}
		})
	}
}

func TestBucketMetadataSetCreatedAt(t *testing.T) {
	at := func(hour int) time.Time { return time.Date(2027, 1, 1, hour, 0, 0, 0, time.UTC) }
	for name, created := range map[string]time.Time{"later": at(5), "earlier": at(1)} {
		t.Run(name, func(t *testing.T) {
			b := newBucketMetadata("bucket")
			b.SetCreatedAt(at(3))
			b.TaggingConfigXML = []byte("<Tagging/>")
			b.VersioningConfigXML = enabledBucketVersioningConfig
			b.ObjectLockConfigXML = enabledBucketObjectLockConfig
			b.EncryptionConfigUpdatedAt = at(4) // removed
			b.defaultTimestamps()
			b.SetCreatedAt(created)
			for setting, tc := range map[string]struct{ got, want time.Time }{
				"created":     {b.Created, created},
				"never made":  {b.PolicyConfigUpdatedAt, created},
				"quota":       {b.QuotaConfigUpdatedAt, created},
				"with value":  {b.TaggingConfigUpdatedAt, at(3)},
				"removed":     {b.EncryptionConfigUpdatedAt, at(4)},
				"versioning":  {b.VersioningConfigUpdatedAt, created},
				"object lock": {b.ObjectLockConfigUpdatedAt, created},
			} {
				if !tc.got.Equal(tc.want) {
					t.Errorf("%s: %s, want %s", setting, tc.got, tc.want)
				}
			}
			before := b.QuotaConfigUpdatedAt
			b.SetCreatedAt(time.Time{})
			if !b.Created.Equal(created) || !b.QuotaConfigUpdatedAt.Equal(before) {
				t.Error("times changed without a new creation time")
			}
		})
	}
}
