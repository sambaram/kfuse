package redactor

import (
	"io"
)

// StreamWriter redacts data written to it before forwarding to dst. Writes are
// buffered by a trailing window so secrets split across writes are matched
// exactly once; Close flushes the remainder.
//
// The first 512 bytes are held for binary detection; binary content is
// forwarded unchanged.
type StreamWriter struct {
	dst      io.Writer
	redactor *Redactor
	overlap  int

	buffers *streamBuffers
	pending []byte
	out     []byte
	matches []Match
	spans   []span
	probed  bool
	binary  bool
	err     error
	closed  bool
}

// NewStreamWriter wraps dst. A nil redactor forwards everything unchanged.
func NewStreamWriter(dst io.Writer, r *Redactor) *StreamWriter {
	overlap := 128
	if r != nil {
		overlap = r.Overlap()
	}
	buffers := acquireStreamBuffers(false)
	return &StreamWriter{
		dst:      dst,
		redactor: r,
		overlap:  overlap,
		buffers:  buffers,
		pending:  buffers.pending[:0],
		out:      buffers.out[:0],
	}
}

// NewTextStreamWriter skips the binary probe so SSE text is not held for 512
// bytes. Overlap still catches secrets split across writes.
func NewTextStreamWriter(dst io.Writer, r *Redactor) *StreamWriter {
	w := NewStreamWriter(dst, r)
	w.probed = true
	return w
}

// Write implements io.Writer. The full input is always reported as consumed;
// any underlying error is surfaced by a later Write or by Close.
func (w *StreamWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}
	if w.closed {
		return 0, io.ErrClosedPipe
	}
	if len(p) == 0 {
		return 0, nil
	}
	w.pending = append(w.pending, p...)
	if !w.probed {
		if len(w.pending) < binaryProbeSize {
			return len(p), nil
		}
		w.probed = true
		if DetectBinary(w.pending) {
			w.binary = true
			w.err = w.flush(w.pending)
			w.pending = w.pending[:0]
			if w.err != nil {
				w.release()
				return 0, w.err
			}
			return len(p), nil
		}
	}
	if w.binary || w.redactor == nil {
		w.err = w.flush(w.pending)
		w.pending = w.pending[:0]
		if w.err != nil {
			w.release()
			return 0, w.err
		}
		return len(p), nil
	}
	limit := len(w.pending) - w.overlap
	if limit <= 0 {
		return len(p), nil
	}
	w.matches, w.spans = w.redactor.findSpansInto(w.pending, w.matches[:0], w.spans[:0])
	for _, sp := range w.spans {
		if sp.start >= limit {
			break
		}
		if sp.end > limit {
			limit = sp.start
			break
		}
	}
	if limit <= 0 {
		return len(p), nil
	}
	w.out = w.redactor.appendRedacted(w.out[:0], w.pending, w.spans, limit)
	w.err = w.flush(w.out)
	w.out = w.out[:0]
	if w.err != nil {
		w.pending = w.pending[:0]
		w.release()
		return 0, w.err
	}
	remaining := copy(w.pending, w.pending[limit:])
	w.pending = w.pending[:remaining]
	return len(p), nil
}

// Close flushes the trailing window and finishes the stream.
func (w *StreamWriter) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	if w.err != nil {
		w.release()
		return w.err
	}
	var out []byte
	if w.binary || w.redactor == nil {
		out = w.pending
	} else if len(w.pending) > 0 {
		w.matches, w.spans = w.redactor.findSpansInto(w.pending, w.matches[:0], w.spans[:0])
		w.out = w.redactor.appendRedacted(w.out[:0], w.pending, w.spans, len(w.pending))
		out = w.out
	}
	if len(out) > 0 {
		w.err = w.flush(out)
	}
	w.pending = w.pending[:0]
	w.out = w.out[:0]
	w.release()
	return w.err
}

func (w *StreamWriter) flush(data []byte) error {
	if len(data) == 0 {
		return nil
	}
	_, err := w.dst.Write(data)
	return err
}

func (w *StreamWriter) release() {
	if w.buffers == nil {
		return
	}
	w.buffers.pending = w.pending
	w.buffers.out = w.out
	w.buffers.matches = w.matches
	w.buffers.spans = w.spans
	releaseStreamBuffers(w.buffers, false)
	w.buffers = nil
	w.pending = nil
	w.out = nil
	w.matches = nil
	w.spans = nil
}

// CopyRedacted copies src to dst through a StreamReader. It returns the number
// of bytes written to dst.
func CopyRedacted(dst io.Writer, src io.Reader, r *Redactor) (int64, error) {
	reader := NewStreamReader(src, r)
	return io.Copy(dst, reader)
}
