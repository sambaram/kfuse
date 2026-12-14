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
	chunk    int

	pending  []byte
	out      []byte
	chunkBuf []byte
	err      error
	eof      bool
	probed   bool
	binary   bool
	flushed  bool
}

// NewStreamReader wraps src. A nil redactor is treated as a pass-through.
func NewStreamReader(src io.Reader, r *Redactor) *StreamReader {
	overlap := 128
	if r != nil {
		overlap = r.Overlap()
	}
	return &StreamReader{src: src, redactor: r, overlap: overlap, chunk: DefaultChunk}
}

// Read implements io.Reader.
func (s *StreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if len(s.out) > 0 {
			n := copy(p, s.out)
			if n == len(s.out) {
				s.out = s.out[:0]
			} else {
				s.out = s.out[n:]
			}
			return n, nil
		}
		if s.binary || s.redactor == nil {
			if s.err != nil {
				return 0, s.err
			}
			n, err := s.src.Read(p)
			if n > 0 {
				return n, nil
			}
			if err != nil {
				s.err = err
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
				return 0, s.err
			}
			return 0, io.EOF
		}
		if !s.probed {
			s.probe()
			continue
		}
		if s.chunkBuf == nil {
			s.chunkBuf = make([]byte, s.chunk)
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

// probe reads the binary-detection prefix. Text data stays in pending for the
// normal redaction path.
func (s *StreamReader) probe() {
	for len(s.pending) < binaryProbeSize && !s.eof && s.err == nil {
		buffer := make([]byte, binaryProbeSize-len(s.pending))
		n, err := s.src.Read(buffer)
		if n > 0 {
			s.pending = append(s.pending, buffer[:n]...)
		}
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
		s.pending = nil
	}
}

// process emits every byte that can no longer be part of a future match.
func (s *StreamReader) process(final bool) {
	if len(s.pending) == 0 {
		return
	}
	if final {
		s.out = append(s.out, s.redactor.RedactBytes(s.pending)...)
		s.pending = nil
		return
	}
	limit := len(s.pending) - s.overlap
	if limit <= 0 {
		return
	}
	spans := s.redactor.FindSpans(s.pending)
	for _, sp := range spans {
		if sp.start >= limit {
			break
		}
		if sp.end > limit {
			// A secret straddles the boundary: stop before it and wait for
			// more bytes instead of emitting half a credential.
			limit = sp.start
			break
		}
	}
	if limit <= 0 {
		return
	}
	s.out = s.redactor.appendRedacted(s.out, s.pending, spans, limit)
	copy(s.pending, s.pending[limit:])
	s.pending = s.pending[:len(s.pending)-limit]
}
