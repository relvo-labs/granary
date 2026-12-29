package jstream

import (
	"errors"
	"io"
	"sync/atomic"
)

const (
	chunk    = 4095 // ~4k
	maxUint  = ^uint(0)
	maxInt   = int64(maxUint >> 1)
	nullByte = byte(0)
)

type scanner struct {
	pos       int64 // position in reader
	ipos      int64 // internal buffer position
	ifill     int64 // internal buffer fill
	atEOF     bool  // the last next call reached the end
	end       int64
	buf       [chunk + 1]byte // internal buffer (with a lookback size of 1)
	nbuf      [chunk]byte     // next internal buffer
	fillReq   chan struct{}
	fillReady chan int64
	stop      chan struct{}
	done      chan struct{}
	readerErr error // underlying reader error, if any
}

func newScanner(r io.Reader) *scanner {
	sr := &scanner{
		end:       maxInt,
		fillReq:   make(chan struct{}),
		fillReady: make(chan int64),
		stop:      make(chan struct{}),
		done:      make(chan struct{}),
	}

	go sr.fill(r)
	sr.fillReq <- struct{}{}
	return sr
}

func (s *scanner) fill(r io.Reader) {
	var rpos int64
	defer close(s.done)
	defer close(s.fillReady)
	defer func() {
		if recover() != nil {
			s.readerErr = errors.New("panic while reading JSON input")
		}
		atomic.StoreInt64(&s.end, rpos)
	}()

	for {
		select {
		case <-s.stop:
			return
		case <-s.fillReq:
		}
		for {
			n, err := r.Read(s.nbuf[:])
			if err != nil && err != io.EOF {
				s.readerErr = err
			}
			if n > 0 {
				rpos += int64(n)
				select {
				case s.fillReady <- int64(n):
				case <-s.stop:
					return
				}
			} else if err == nil {
				select {
				case <-s.stop:
					return
				default:
					continue
				}
			}
			if err != nil {
				return
			}
			break
		}
	}
}

func (s *scanner) stopScan() {
	close(s.stop)
	<-s.done
}

// remaining returns the number of unread bytes
// if EOF for the underlying reader has not yet been found,
// maximum possible integer value will be returned
func (s *scanner) remaining() int64 {
	if atomic.LoadInt64(&s.end) == maxInt {
		return maxInt
	}
	return atomic.LoadInt64(&s.end) - s.pos
}

// read byte at current position (without advancing)
func (s *scanner) cur() byte { return s.buf[s.ipos] }

// read next byte
func (s *scanner) next() byte {
	if s.pos >= atomic.LoadInt64(&s.end) {
		s.atEOF = true
		return nullByte
	}
	if s.ipos == s.ifill { // internal buffer is exhausted
		n, ok := <-s.fillReady
		if !ok {
			s.atEOF = true
			return nullByte
		}
		s.ifill = n

		s.buf[0] = s.buf[s.ipos]   // copy current last item to guarantee lookback
		copy(s.buf[1:], s.nbuf[:]) // copy contents of pre-filled next buffer
		s.ipos = 1                 // move to beginning of internal buffer

		// request next fill to be prepared
		select {
		case s.fillReq <- struct{}{}:
		case <-s.done:
		}
	} else {
		s.ipos++
	}

	s.pos++
	return s.buf[s.ipos]
}

// back undoes a previous call to next(), moving backward one byte in the internal buffer.
// as we only guarantee a lookback buffer size of one, any subsequent calls to back()
// before calling next() may panic
func (s *scanner) back() {
	if s.atEOF {
		return // The end marker did not advance the scanner.
	}
	if s.ipos <= 0 {
		panic("back buffer exhausted")
	}
	s.ipos--
	s.pos--
}
