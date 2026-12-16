package redactor

import (
	"bytes"
	"math"
	"sort"
)

// appendRedacted writes input[:limit] to dst with spans replaced by tokens.
// Spans that cross limit are the caller's responsibility: the stream layer
// trims limit before any straddling span.
func (r *Redactor) appendRedacted(dst, input []byte, spans []span, limit int) []byte {
	last := 0
	for _, sp := range spans {
		if sp.start >= limit {
			break
		}
		end := sp.end
		if end > limit {
			end = limit
		}
		dst = append(dst, input[last:sp.start]...)
		dst = append(dst, r.tokens.Token(input[sp.start:end])...)
		last = end
	}
	return append(dst, input[last:limit]...)
}

// RedactBytes replaces every detected secret and returns the rewritten buffer.
// The input slice is never modified.
func (r *Redactor) RedactBytes(input []byte) []byte {
	buffers := acquireMatchBuffers()
	buffers.matches, buffers.spans = r.findSpansInto(input, buffers.matches[:0], buffers.spans[:0])
	spans := buffers.spans
	if len(spans) == 0 {
		releaseMatchBuffers(buffers)
		return input
	}
	var out bytes.Buffer
	out.Grow(len(input) + 16*len(spans))
	last := 0
	for _, s := range spans {
		out.Write(input[last:s.start])
		out.WriteString(r.tokens.Token(input[s.start:s.end]))
		last = s.end
	}
	out.Write(input[last:])
	releaseMatchBuffers(buffers)
	return out.Bytes()
}

// RedactString is RedactBytes for strings.
func (r *Redactor) RedactString(s string) string {
	if s == "" {
		return s
	}
	out := r.RedactBytes([]byte(s))
	if len(out) == len(s) && bytes.Equal(out, []byte(s)) {
		return s
	}
	return string(out)
}

// Contains reports whether any secret is present.
func (r *Redactor) Contains(input []byte) bool {
	buffers := acquireMatchBuffers()
	_, spans := r.findSpansInto(input, buffers.matches[:0], buffers.spans[:0])
	found := len(spans) > 0
	releaseMatchBuffers(buffers)
	return found
}

// FindSpans returns sorted, non-overlapping secret spans.
func (r *Redactor) FindSpans(input []byte) []span {
	_, spans := r.findSpansInto(input, nil, nil)
	return spans
}

func (r *Redactor) findSpansInto(input []byte, matches []Match, spans []span) ([]Match, []span) {
	if r == nil || len(input) == 0 {
		return matches[:0], spans[:0]
	}
	matches = matches[:0]
	spans = spans[:0]
	if r.matcher.Len() > 0 {
		matches = r.matcher.FindAllInto(input, matches)
		for _, m := range matches {
			pattern := r.matcher.patterns[m.Index]
			family, isPrefix := prefixByString[string(pattern)]
			if !isPrefix {
				spans = append(spans, span{start: m.Start, end: m.End})
				continue
			}
			end, ok := family.spanEnd(input, m.Start, m.End)
			if !ok {
				continue
			}
			if ShannonEntropy(input[m.Start:end]) < r.minEntropy {
				continue
			}
			spans = append(spans, span{start: m.Start, end: end})
		}
	}
	for _, re := range r.patterns {
		for _, loc := range re.FindAllIndex(input, -1) {
			candidate := input[loc[0]:loc[1]]
			if isPlaceholder(candidate) || ShannonEntropy(candidate) < r.minEntropy {
				continue
			}
			spans = append(spans, span{start: loc[0], end: loc[1]})
		}
	}
	return matches, mergeSpans(spans)
}

// isPlaceholder reports whether the candidate is already a redaction token, so
// re-scanning a redacted stream is idempotent.
func isPlaceholder(value []byte) bool {
	return bytes.Contains(value, []byte(TokenPrefix))
}

// mergeSpans sorts spans and removes overlaps, preferring the longer span at
// the same start position.
func mergeSpans(spans []span) []span {
	if len(spans) <= 1 {
		return spans
	}
	sort.Slice(spans, func(i, j int) bool {
		if spans[i].start != spans[j].start {
			return spans[i].start < spans[j].start
		}
		return spans[i].end > spans[j].end
	})
	merged := spans[:1]
	for _, next := range spans[1:] {
		last := &merged[len(merged)-1]
		if next.start < last.end {
			if next.end > last.end {
				last.end = next.end
			}
			continue
		}
		merged = append(merged, next)
	}
	return merged
}

// ShannonEntropy returns the per-byte Shannon entropy of value in bits.
func ShannonEntropy(value []byte) float64 {
	if len(value) == 0 {
		return 0
	}
	var counts [256]int
	for _, b := range value {
		counts[b]++
	}
	total := float64(len(value))
	entropy := 0.0
	for _, count := range counts {
		if count == 0 {
			continue
		}
		p := float64(count) / total
		entropy -= p * math.Log2(p)
	}
	return entropy
}
