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

package json

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"runtime"
	"sync"

	"github.com/relvo-labs/granary/internal/bpool"
	"github.com/relvo-labs/granary/internal/s3select/jstream"
	"github.com/relvo-labs/granary/internal/s3select/sql"
)

// PReader - JSON record reader for S3Select.
// Operates concurrently on line-delimited JSON.
type PReader struct {
	args        *ReaderArgs
	readCloser  io.ReadCloser             // raw input
	buf         *bufio.Reader             // input to the splitter
	current     []jstream.KVS             // current block of results to be returned
	recordsRead int                       // number of records read in current slice
	input       chan *queueItem           // input for workers
	queue       chan *queueItem           // output from workers in order
	err         error                     // global error state, only touched by Reader.Read
	bufferPool  bpool.Pool[[]byte]        // pool of []byte objects for input
	kvDstPool   bpool.Pool[[]jstream.KVS] // pool of []jstream.KVS used for output
	close       chan struct{}             // used for shutting down the splitter before end of stream
	readerWg    sync.WaitGroup            // waits for the splitter and parsers
}

// queueItem is an item in the queue.
type queueItem struct {
	input []byte             // raw input sent to the worker
	dst   chan []jstream.KVS // result of block decode
	err   error              // any error encountered will be set here
}

// Read - reads single record.
// Once Read is called the previous record should no longer be referenced.
func (r *PReader) Read(dst sql.Record) (sql.Record, error) {
	// If we have have any records left, return these before any error.
	for len(r.current) <= r.recordsRead {
		if r.err != nil {
			return nil, r.err
		}
		// Move to next block
		item, ok := <-r.queue
		if !ok {
			r.err = io.EOF
			return nil, r.err
		}
		r.kvDstPool.Put(r.current)
		r.current = <-item.dst
		r.err = item.err
		r.recordsRead = 0
	}
	kvRecord := r.current[r.recordsRead]
	r.recordsRead++

	dstRec, ok := dst.(*Record)
	if !ok {
		dstRec = &Record{}
	}
	dstRec.KVS = kvRecord
	dstRec.SelectFormat = sql.SelectFmtJSON
	return dstRec, nil
}

// Close - closes underlying reader.
func (r *PReader) Close() error {
	if r.close != nil {
		close(r.close)
		r.readerWg.Wait()
		r.close = nil
	}
	r.recordsRead = len(r.current)
	if r.err == nil {
		r.err = io.EOF
	}
	return r.readCloser.Close()
}

// nextSplit will attempt to skip a number of bytes and
// return the buffer until the next newline occurs.
// The last block will be sent along with an io.EOF.
func (r *PReader) nextSplit(skip int, dst []byte) ([]byte, error) {
	if cap(dst) < skip {
		dst = make([]byte, 0, skip+1024)
	}
	dst = dst[:skip]
	if skip > 0 {
		n, err := io.ReadFull(r.buf, dst)
		if err != nil && err != io.ErrUnexpectedEOF {
			// If an EOF happens after reading some but not all the bytes,
			// ReadFull returns ErrUnexpectedEOF.
			return dst[:n], err
		}
		dst = dst[:n]
		if err == io.ErrUnexpectedEOF {
			return dst, io.EOF
		}
	}
	// Blocks always end on a line boundary, so the line we are completing
	// starts after the last newline inside the skipped bytes.
	lineLen := len(dst) - (bytes.LastIndexByte(dst, '\n') + 1)

	// Read until next line, but never buffer more than jsonMaxLineSize bytes
	// for a single line (issue #79, the JSON Lines sibling of CVE-2026-39414):
	// an input without newlines would otherwise be read into one allocation
	// until EOF.
	for {
		in, err := r.buf.ReadSlice('\n')
		dst = append(dst, in...)
		lineLen += len(in)
		switch err {
		case bufio.ErrBufferFull:
			if lineLen > jsonMaxLineSize {
				return nil, errOverMaxRecordSize()
			}
			continue
		case nil:
			lineLen-- // the newline itself is not part of the line
		}
		if lineLen > jsonMaxLineSize {
			return nil, errOverMaxRecordSize()
		}
		return dst, err
	}
}

// jsonSplitSize is the size of each block.
// Blocks will read this much and find the first following newline.
// 128KB appears to be a very reasonable default.
const jsonSplitSize = 128 << 10

// jsonMaxLineSize is the maximum length in bytes of a single JSON Lines input
// line, excluding its newline. It matches the S3 Select maxCharsPerRecord
// limit of 1 MB that is also enforced on output records (see
// OverMaxRecordSize in package s3select) and the CSV reader's per-line limit.
// Memory per split stays bounded to jsonSplitSize + jsonMaxLineSize + one
// bufio buffer.
const jsonMaxLineSize = 1 << 20

// startReaders will read the header if needed and spin up a parser
// and a number of workers based on GOMAXPROCS.
// If an error is returned no goroutines have been started and r.err will have been set.
func (r *PReader) startReaders() {
	r.bufferPool.New = func() []byte {
		return make([]byte, jsonSplitSize+1024)
	}

	// Create queue
	workers := runtime.GOMAXPROCS(0)
	r.queue = make(chan *queueItem, workers)
	r.input = make(chan *queueItem, workers)
	r.readerWg.Add(1 + workers)

	// Start splitter
	go func() {
		defer r.readerWg.Done()
		defer close(r.queue)
		defer close(r.input)
		defer func() {
			if recover() != nil {
				result := make(chan []jstream.KVS)
				close(result)
				select {
				case <-r.close:
				case r.queue <- &queueItem{dst: result, err: errors.New("panic while splitting JSON input")}:
				}
			}
		}()
		for {
			next, err := r.nextSplit(jsonSplitSize, r.bufferPool.Get())
			q := queueItem{
				input: next,
				dst:   make(chan []jstream.KVS, 1),
				err:   err,
			}
			// Give the item to a parser before exposing it to Read.
			select {
			case <-r.close:
				return
			case r.input <- &q:
			}

			select {
			case <-r.close:
				return
			case r.queue <- &q:
			}
			if err != nil {
				// Exit on any error.
				return
			}
		}
	}()

	// Start parsers.
	for range workers {
		go func() {
			defer r.readerWg.Done()
			for in := range r.input {
				r.parse(in)
			}
		}()
	}
}

func (r *PReader) parse(in *queueItem) {
	defer func() {
		if recover() != nil {
			in.err = errors.New("panic while parsing JSON input")
		}
		close(in.dst)
	}()
	if len(in.input) == 0 {
		return
	}
	dst := r.kvDstPool.Get()
	if len(dst) < 1000 {
		dst = make([]jstream.KVS, 0, 1000)
	}

	d := jstream.NewDecoder(bytes.NewBuffer(in.input), 0).ObjectAsKVS().MaxDepth(100)
	stream := d.Stream()
	defer func() {
		// The decoder must finish even if the consumer panics.
		for range stream {
		}
	}()
	all := dst[:0]
	for mv := range stream {
		var kvs jstream.KVS
		if mv.ValueType == jstream.Object {
			// This is a JSON object type (that preserves key order).
			kvs, _ = mv.Value.(jstream.KVS)
		} else {
			// S3 Select outputs non-object JSON as a single column named _1.
			kvs = jstream.KVS{{Key: "_1", Value: mv.Value}}
		}
		all = append(all, kvs)
	}
	//nolint:staticcheck // SA6002 Using pointer would allocate more since we would have to copy slice header before taking a pointer.
	r.bufferPool.Put(in.input)
	in.input = nil
	if err := d.Err(); err != nil {
		in.err = err
	}
	in.dst <- all
}

// NewPReader - creates new parallel JSON reader using readCloser.
// Should only be used for LINES types.
func NewPReader(readCloser io.ReadCloser, args *ReaderArgs) *PReader {
	r := &PReader{
		args:       args,
		buf:        bufio.NewReaderSize(readCloser, jsonSplitSize*2),
		readCloser: readCloser,
		close:      make(chan struct{}),
	}
	r.startReaders()
	return r
}
