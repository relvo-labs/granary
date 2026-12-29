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
	"bytes"
	"io"
	"unicode/utf8"
)

// recordTransform normalizes the full delimiter byte sequence to a newline.
type recordTransform struct {
	reader          io.Reader
	recordDelimiter []byte

	buffer  []byte
	input   []byte
	readErr error

	// matched bytes are a prefix of recordDelimiter. If the match fails,
	// literal contains the bytes to emit before consuming any more input.
	fallback [maxRecordDelimiterRunes * utf8.UTFMax]int
	matched  int
	literal  []byte
}

func (rr *recordTransform) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	switch len(rr.recordDelimiter) {
	case 0:
		return rr.reader.Read(p)
	case 1:
		n, err := rr.reader.Read(p)
		if delimiter := rr.recordDelimiter[0]; delimiter != '\n' {
			for i, b := range p[:n] {
				if b == delimiter {
					p[i] = '\n'
				}
			}
		}
		return n, err
	}

	if rr.buffer == nil {
		rr.buffer = make([]byte, 32<<10)
		rr.fallback = delimiterFallback(rr.recordDelimiter)
	}

	var n int
	for n < len(p) {
		if len(rr.literal) > 0 {
			copied := copy(p[n:], rr.literal)
			n += copied
			rr.literal = rr.literal[copied:]
			continue
		}
		if len(rr.input) == 0 {
			if rr.readErr != nil {
				if rr.matched > 0 {
					// No more bytes can complete this match.
					rr.literal = rr.recordDelimiter[:rr.matched]
					rr.matched = 0
					continue
				}
				err := rr.readErr
				rr.readErr = nil
				return n, err
			}
			if n > 0 {
				return n, nil
			}
			read, err := rr.reader.Read(rr.buffer)
			if read == 0 && err == nil {
				return 0, nil
			}
			rr.input, rr.readErr = rr.buffer[:read], err
			continue
		}

		if rr.matched == 0 {
			// Copy ordinary bytes in bulk up to the next possible delimiter.
			i := bytes.IndexByte(rr.input, rr.recordDelimiter[0])
			if i != 0 {
				if i < 0 {
					i = len(rr.input)
				}
				copied := copy(p[n:], rr.input[:i])
				n += copied
				rr.input = rr.input[copied:]
				continue
			}
		}

		if rr.input[0] != rr.recordDelimiter[rr.matched] {
			keep := rr.fallback[rr.matched-1]
			rr.literal = rr.recordDelimiter[:rr.matched-keep]
			rr.matched = keep
			continue
		}
		rr.input = rr.input[1:]
		rr.matched++
		if rr.matched == len(rr.recordDelimiter) {
			p[n] = '\n'
			n++
			rr.matched = 0
		}
	}
	return n, nil
}

// delimiterFallback gives the longest proper prefix of the delimiter that is
// also a suffix of each scanned prefix. This keeps overlapping matches linear.
func delimiterFallback(delimiter []byte) (fallback [maxRecordDelimiterRunes * utf8.UTFMax]int) {
	for i := 1; i < len(delimiter); i++ {
		keep := fallback[i-1]
		for keep > 0 && delimiter[keep] != delimiter[i] {
			keep = fallback[keep-1]
		}
		if delimiter[keep] == delimiter[i] {
			keep++
		}
		fallback[i] = keep
	}
	return fallback
}
