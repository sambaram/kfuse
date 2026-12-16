package redactor

import (
	"bytes"
	"io"
)

const (
	// DefaultChunk is the read size used by the streaming reader.
	DefaultChunk = 32 << 10
	// binaryProbeSize is how many leading bytes are inspected for binary
	// content before redaction starts.
	binaryProbeSize = 512
)

// DetectBinary reports whether prefix looks like binary content. A NUL byte is
// decisive; otherwise a high share of non-text control bytes classifies as
// binary so images and archives bypass redaction untouched.
func DetectBinary(prefix []byte) bool {
	if len(prefix) == 0 {
		return false
	}
	if bytes.IndexByte(prefix, 0x00) >= 0 {
		return true
	}
	control := 0
	for _, b := range prefix {
		switch b {
		case '\n', '\r', '\t', '\f', '\b':
			continue
		}
		if b < 0x20 || b == 0x7f {
			control++
		}
	}
	return control*100/len(prefix) > 10
}

// StreamReader redacts a byte stream without buffering it whole. A trailing
// window of at least 128 bytes is retained between chunks so a secret split
// across TCP packets or buffer boundaries is still matched exactly once.
//
// Binary streams (detected from the first 512 bytes) pass through unchanged.
type StreamReader struct {
	src      io.Reader
	redactor *Redactor
	overlap  int

	buffers  *streamBuffers
	pending  []byte
	out      []byte
	outPos   int
	chunkBuf []byte
	matches  []Match
	spans    []span
	err      error
	eof      bool
	probed   bool
	binary   bool
	flushed  bool
	released bool
}

// NewStreamReader wraps src. A nil redactor is treated as a pass-through.
func NewStreamReader(src io.Reader, r *Redactor) *StreamReader {
	overlap := 128
	if r != nil {
		overlap = r.Overlap()
	}
	buffers := acquireStreamBuffers(true)
	return &StreamReader{
		src:      src,
		redactor: r,
		overlap:  overlap,
		buffers:  buffers,
		pending:  buffers.pending[:0],
		out:      buffers.out[:0],
		chunkBuf: buffers.chunk[:DefaultChunk],
	}
}

// Read implements io.Reader.
func (s *StreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if s.released {
		if s.err != nil {
			return 0, s.err
		}
		return 0, io.EOF
	}
	for {
		if s.outPos < len(s.out) {
			n := copy(p, s.out[s.outPos:])
			s.outPos += n
			if s.outPos == len(s.out) {
				s.out = s.out[:0]
				s.outPos = 0
			}
			return n, nil
		}
		if s.binary || s.redactor == nil {
			if s.err != nil {
				err := s.err
				s.release()
				return 0, err
			}
			if s.eof {
				s.release()
				return 0, io.EOF
			}
			n, err := s.src.Read(p)
			if n > 0 {
				return n, nil
			}
			if err != nil {
				s.err = err
				s.release()
				return 0, err
			}
			continue
		}
		if s.err != nil || s.eof {
			// Flush the tail exactly once before reporting the terminal state.
			if !s.flushed {
				s.flushed = true
				s.process(true)
				if len(s.out) > 0 {
					continue
				}
			}
			if s.err != nil {
				err := s.err
				s.release()
				return 0, err
			}
			s.release()
			return 0, io.EOF
		}
		if !s.probed {
			s.probe()
			continue
		}
		n, err := s.src.Read(s.chunkBuf)
		if n > 0 {
			s.pending = append(s.pending, s.chunkBuf[:n]...)
		}
		switch err {
		case nil:
		case io.EOF:
			s.eof = true
		default:
			s.err = err
		}
		s.process(false)
	}
}

func (s *StreamReader) probe() {
	for len(s.pending) < binaryProbeSize && !s.eof && s.err == nil {
		need := binaryProbeSize - len(s.pending)
		if cap(s.pending)-len(s.pending) < need {
			grown := make([]byte, len(s.pending), len(s.pending)+need)
			copy(grown, s.pending)
			s.pending = grown
		}
		start := len(s.pending)
		s.pending = s.pending[:start+need]
		n, err := s.src.Read(s.pending[start:])
		s.pending = s.pending[:start+n]
		switch err {
		case nil:
		case io.EOF:
			s.eof = true
		default:
			s.err = err
		}
	}
	s.probed = true
	if DetectBinary(s.pending) {
		s.binary = true
		s.out = append(s.out, s.pending...)
		s.pending = s.pending[:0]
	}
}

// process emits every byte that can no longer be part of a future match.
func (s *StreamReader) process(final bool) {
	if len(s.pending) == 0 {
		return
	}
	s.matches, s.spans = s.redactor.findSpansInto(s.pending, s.matches[:0], s.spans[:0])
	if final {
		s.out = s.redactor.appendRedacted(s.out, s.pending, s.spans, len(s.pending))
		s.pending = s.pending[:0]
		return
	}
	limit := len(s.pending) - s.overlap
	if limit <= 0 {
		return
	}
	for _, sp := range s.spans {
		if sp.start >= limit {
			break
		}
		if sp.end > limit {
			limit = sp.start
			break
		}
	}
	if limit <= 0 {
		return
	}
	s.out = s.redactor.appendRedacted(s.out, s.pending, s.spans, limit)
	remaining := copy(s.pending, s.pending[limit:])
	s.pending = s.pending[:remaining]
}

func (s *StreamReader) release() {
	if s.released {
		return
	}
	s.released = true
	if s.buffers != nil {
		s.buffers.pending = s.pending
		s.buffers.out = s.out
		s.buffers.chunk = s.chunkBuf[:0]
		s.buffers.matches = s.matches
		s.buffers.spans = s.spans
		releaseStreamBuffers(s.buffers, true)
	}
	s.buffers = nil
	s.pending = nil
	s.out = nil
	s.chunkBuf = nil
	s.matches = nil
	s.spans = nil
}
