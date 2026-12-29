// Copyright (c) 2015-2024 MinIO, Inc.
//
// This file is part of MinIO Object Storage stack
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

package cmd

import (
	"io"
	"sync"
	"testing"
)

func TestSFTPWriteBufferRejectsOverlap(t *testing.T) {
	r, w := io.Pipe()
	upload := &writerAt{r: r, w: w, wg: new(sync.WaitGroup), buffer: make(map[int64][]byte)}
	defer upload.Close()
	const limit = 8
	if _, err := upload.WriteAt([]byte("abcd"), 2); err != nil {
		t.Fatal(err)
	}
	if _, err := upload.WriteAt([]byte("bcdefg"), 3); err == nil {
		t.Error("overlapping segment was accepted")
	}
	buffered := 0
	for _, block := range upload.buffer {
		buffered += len(block)
	}
	if buffered > limit {
		t.Errorf("buffered %d bytes, limit %d", buffered, limit)
	}
}
