// Copyright (c) 2015-2021 MinIO, Inc.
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

package csv

import (
	"errors"
	"io"
	"testing"
)

type transformReadFunc func([]byte) (int, error)

func (f transformReadFunc) Read(p []byte) (int, error) { return f(p) }

func TestRecordTransformDataWithError(t *testing.T) {
	readErr := errors.New("input error")
	for _, delimiter := range []string{"|", "\r\n", "🧪界"} {
		t.Run(delimiter, func(t *testing.T) {
			src := transformReadFunc(func(p []byte) (int, error) {
				return copy(p, "a"+delimiter+"b"), readErr
			})
			r := &recordTransform{reader: src, recordDelimiter: []byte(delimiter)}
			got, err := io.ReadAll(r)
			if string(got) != "a\nb" || !errors.Is(err, readErr) {
				t.Fatalf("ReadAll() = %q, %v, want %q, %v", got, err, "a\nb", readErr)
			}
		})
	}
}
