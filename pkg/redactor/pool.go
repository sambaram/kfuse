package redactor

import "sync"

const maxPooledBufferBytes = 1 << 20

type streamBuffers struct {
	pending []byte
	out     []byte
	chunk   []byte
	matches []Match
	spans   []span
}

var readerBufferPool = sync.Pool{
	New: func() any {
		return &streamBuffers{
			pending: make([]byte, 0, DefaultChunk+binaryProbeSize),
			out:     make([]byte, 0, DefaultChunk),
			chunk:   make([]byte, DefaultChunk),
		}
	},
}

var writerBufferPool = sync.Pool{
	New: func() any {
		return &streamBuffers{
			pending: make([]byte, 0, DefaultChunk),
			out:     make([]byte, 0, DefaultChunk),
		}
	},
}

var matchBufferPool = sync.Pool{
	New: func() any { return &streamBuffers{} },
}

func acquireStreamBuffers(reader bool) *streamBuffers {
	if reader {
		return readerBufferPool.Get().(*streamBuffers)
	}
	return writerBufferPool.Get().(*streamBuffers)
}

func acquireMatchBuffers() *streamBuffers {
	return matchBufferPool.Get().(*streamBuffers)
}

func releaseMatchBuffers(b *streamBuffers) {
	if b == nil {
		return
	}
	b.matches = b.matches[:0]
	b.spans = b.spans[:0]
	matchBufferPool.Put(b)
}

func releaseStreamBuffers(b *streamBuffers, reader bool) {
	if b == nil {
		return
	}
	clear(b.pending[:cap(b.pending)])
	clear(b.out[:cap(b.out)])
	clear(b.chunk[:cap(b.chunk)])
	if cap(b.pending) > maxPooledBufferBytes ||
		cap(b.out) > maxPooledBufferBytes ||
		cap(b.chunk) > maxPooledBufferBytes {
		return
	}
	b.pending = b.pending[:0]
	b.out = b.out[:0]
	b.chunk = b.chunk[:0]
	b.matches = b.matches[:0]
	b.spans = b.spans[:0]
	if reader {
		readerBufferPool.Put(b)
		return
	}
	writerBufferPool.Put(b)
}
