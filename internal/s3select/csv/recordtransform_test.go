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
	"encoding/xml"
	"errors"
	"io"
	"math/rand/v2"
	"strings"
	"testing"
	"testing/synctest"

	csvparser "github.com/minio/csvparser"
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

func TestRecordTransformEmptyReads(t *testing.T) {
	calls := 0
	r := &recordTransform{
		recordDelimiter: []byte("\r\n"),
		reader: transformReadFunc(func(p []byte) (int, error) {
			calls++
			switch calls {
			case 1:
				return copy(p, "a\r"), nil
			case 2:
				return 0, nil
			case 3:
				return copy(p, "\nb"), io.EOF
			default:
				t.Fatalf("unexpected underlying read %d", calls)
				return 0, io.EOF
			}
		}),
	}
	read := func(p []byte, want string, wantErr error) {
		t.Helper()
		n, err := r.Read(p)
		if string(p[:n]) != want || err != wantErr {
			t.Fatalf("Read() = %q, %v, want %q, %v", p[:n], err, want, wantErr)
		}
	}
	p := make([]byte, 16)
	read(nil, "", nil)
	read(p, "a", nil)
	read(nil, "", nil)
	read(p, "", nil)
	read(p, "\nb", io.EOF)
}

func TestRecordTransformLookAheadError(t *testing.T) {
	readErr := errors.New("input error")
	for _, tt := range []struct {
		name, last, want string
	}{
		{"match", "\n", "a\n"},
		{"mismatch", "b", "a\rb"},
		{"partial at end", "", "a\r"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			first := true
			src := transformReadFunc(func(p []byte) (int, error) {
				if first {
					first = false
					return copy(p, "a\r"), nil
				}
				return copy(p, tt.last), readErr
			})
			r := &recordTransform{reader: src, recordDelimiter: []byte("\r\n")}
			got, err := io.ReadAll(r)
			if string(got) != tt.want || !errors.Is(err, readErr) {
				t.Fatalf("ReadAll() = %q, %v, want %q, %v", got, err, tt.want, readErr)
			}
		})
	}
}

func TestRecordTransformReadChunks(t *testing.T) {
	for _, delimiter := range []string{"\n", "|", "\r\n", "§", "🧪界", "aa"} {
		t.Run(delimiter, func(t *testing.T) {
			input := strings.Repeat("a"+delimiter+"b"+delimiter+delimiter+"abaaaa|\rX", 19) + "last"
			want := strings.ReplaceAll(input, delimiter, "\n")
			r := &recordTransform{reader: strings.NewReader(input), recordDelimiter: []byte(delimiter)}
			all, err := io.ReadAll(r)
			if err != nil || string(all) != want {
				t.Fatalf("ReadAll() = %q, %v, want %q", all, err, want)
			}
			for seed := uint64(0); seed < 16; seed++ {
				rand := rand.New(rand.NewPCG(seed, 5))
				src := strings.NewReader(input)
				r := &recordTransform{
					recordDelimiter: []byte(delimiter),
					reader: transformReadFunc(func(p []byte) (int, error) {
						return src.Read(p[:min(len(p), 1+rand.IntN(13))])
					}),
				}
				var got strings.Builder
				buf := make([]byte, 17)
				for {
					n, err := r.Read(buf[:1+rand.IntN(len(buf))])
					got.Write(buf[:n])
					if err == io.EOF {
						break
					}
					if err != nil {
						t.Fatal(err)
					}
				}
				if got.String() != want {
					t.Fatalf("seed %d: split reads = %q, want %q", seed, got.String(), want)
				}
			}
		})
	}
}

func TestRecordTransformReusedBuffer(t *testing.T) {
	const readSize = 5
	src := strings.NewReader("oneaaend")
	r := &recordTransform{
		reader: transformReadFunc(func(p []byte) (int, error) {
			return src.Read(p[:min(len(p), readSize)])
		}),
		recordDelimiter: []byte("aa"),
	}
	// Start with a short view of a reused buffer. The second read exposes
	// old delimiter bytes beyond the end of the new input.
	p := []byte(".....aa")
	dst := p[:readSize]
	var got strings.Builder
	for {
		n, err := r.Read(dst)
		got.Write(dst[:n])
		dst = p
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if want := "one\nend"; got.String() != want {
		t.Fatalf("reused buffer reads = %q, want %q", got.String(), want)
	}
}

func TestRecordTransformReaderMultipleSplits(t *testing.T) {
	for _, tt := range []struct {
		name, xmlDelimiter, delimiter string
	}{
		{"CRLF", "&#13;&#10;", "\r\n"},
		{"custom ASCII", "|", "|"},
		{"custom Unicode", "&#x1f9ea;界", "🧪界"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var args ReaderArgs
			if err := xml.Unmarshal([]byte("<CSV><RecordDelimiter>"+tt.xmlDelimiter+"</RecordDelimiter></CSV>"), &args); err != nil {
				t.Fatal(err)
			}
			const row = "alpha,1"
			rows := 3*csvSplitSize/len(row) + 1
			input := strings.Repeat(row+tt.delimiter, rows) + "omega,2"
			r, err := NewReader(io.NopCloser(strings.NewReader(input)), &args)
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			for i := 0; i <= rows; i++ {
				rec, err := r.Read(nil)
				if err != nil {
					t.Fatalf("row %d: %v", i, err)
				}
				got := strings.Join(rec.(*Record).csvRecord, ",")
				want := row
				if i == rows {
					want = "omega,2"
				}
				if got != want {
					t.Fatalf("row %d = %q, want %q", i, got, want)
				}
			}
			if _, err = r.Read(nil); err != io.EOF {
				t.Fatalf("expected EOF, got %v", err)
			}
		})
	}
}

func TestCSVReaderPanic(t *testing.T) {
	t.Run("splitter", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			input := strings.NewReader(strings.Repeat("a,b\n", 2*csvSplitSize/4))
			src := transformReadFunc(func(p []byte) (int, error) {
				if input.Len() == 0 {
					panic("synthetic read failure")
				}
				return input.Read(p)
			})
			r, err := NewReader(io.NopCloser(src), testReaderArgs(none, "\n"))
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()

			for {
				_, err = r.Read(nil)
				if err != nil {
					break
				}
			}
			if err.Error() != "panic while splitting CSV input" {
				t.Fatalf("unexpected result after injected panic: %v", err)
			}
		})
	})
	t.Run("parser", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			src := io.NopCloser(strings.NewReader("a,b\n"))
			r := newSplitTestReader(src)
			r.args = testReaderArgs(none, "\n")
			r.readCloser = src
			r.close = make(chan struct{})
			defer r.Close()

			if err := r.startReaders(func(io.Reader) *csvparser.Reader {
				panic("synthetic parser failure")
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := r.Read(nil); err == nil || err.Error() != "panic while parsing CSV input" {
				t.Fatalf("unexpected result after injected panic: %v", err)
			}
		})
	})
}
