// Package redactor provides a streaming, format-preserving secret redactor
// used at the tool boundary. It combines exact matching of harvested secret
// values (Aho-Corasick) with high-confidence prefix rules validated by Shannon
// entropy, and is safe to run over JSON, SSE, and binary streams.
package redactor

import (
	"sort"
)

// maxDenseNodes bounds the memory used by dense transition tables. Above this
// node count the automaton falls back to sparse maps so a pathological secret
// set cannot balloon memory.
const maxDenseNodes = 8192

// Match is one non-overlapping occurrence produced by a Matcher.
type Match struct {
	// Index is the position in the Matcher's pattern slice.
	Index int
	// Start and End delimit the matched bytes in the scanned buffer.
	Start int
	End   int
}

// Matcher is an Aho-Corasick automaton over byte patterns. It is immutable
// after Build and safe for concurrent use.
type Matcher struct {
	patterns [][]byte
	// dense is a flat transitions table (256 entries per node); sparse is used
	// for very large pattern sets.
	dense  []int32
	sparse []map[byte]int32
	fail   []int32
	// out is the index of a pattern that ends at this node, or -1.
	out []int32
	// outLink points at the nearest fail-chain node with an output, or -1.
	outLink []int32
	empty   bool
}

// BuildMatcher compiles patterns into an automaton. Empty patterns are
// ignored. Duplicate patterns keep their first index.
func BuildMatcher(patterns []string) *Matcher {
	unique := make([][]byte, 0, len(patterns))
	seen := make(map[string]struct{}, len(patterns))
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		unique = append(unique, []byte(p))
	}
	if len(unique) == 0 {
		return &Matcher{empty: true}
	}
	// Longest patterns first so equal-index lookups stay deterministic and
	// callers can prefer the most specific match at a position.
	sort.SliceStable(unique, func(i, j int) bool { return len(unique[i]) > len(unique[j]) })

	m := &Matcher{patterns: unique}
	sparse := []map[byte]int32{{}}
	out := []int32{-1}
	for index, pattern := range unique {
		node := int32(0)
		for _, b := range pattern {
			next, ok := sparse[node][b]
			if !ok {
				next = int32(len(sparse))
				sparse = append(sparse, map[byte]int32{})
				out = append(out, -1)
				if sparse[node] == nil {
					sparse[node] = make(map[byte]int32, 2)
				}
				sparse[node][b] = next
			}
			node = next
		}
		if out[node] < 0 {
			out[node] = int32(index)
		}
	}

	m.fail = make([]int32, len(sparse))
	m.outLink = make([]int32, len(sparse))
	for i := range m.outLink {
		m.outLink[i] = -1
	}
	// Breadth-first failure links. Root children fail to the root.
	queue := make([]int32, 0, len(sparse))
	for _, child := range sparse[0] {
		m.fail[child] = 0
		queue = append(queue, child)
	}
	for head := 0; head < len(queue); head++ {
		node := queue[head]
		if failNode := m.fail[node]; out[failNode] >= 0 {
			m.outLink[node] = failNode
		} else {
			m.outLink[node] = m.outLink[failNode]
		}
		for b, child := range sparse[node] {
			next := int32(0)
			for f := m.fail[node]; ; {
				if transition, ok := sparse[f][b]; ok {
					next = transition
					break
				}
				if f == 0 {
					break
				}
				f = m.fail[f]
			}
			if next == child {
				next = 0
			}
			m.fail[child] = next
			queue = append(queue, child)
		}
	}
	m.out = out

	if len(sparse) <= maxDenseNodes {
		m.dense = make([]int32, len(sparse)*256)
		for i := range m.dense {
			m.dense[i] = -1
		}
		for node, transitions := range sparse {
			base := node * 256
			for b, next := range transitions {
				m.dense[base+int(b)] = next
			}
		}
	} else {
		m.sparse = sparse
	}
	return m
}

// Len reports the number of compiled patterns.
func (m *Matcher) Len() int {
	if m == nil || m.empty {
		return 0
	}
	return len(m.patterns)
}

// Patterns returns the compiled pattern bytes. Callers must not mutate them.
func (m *Matcher) Patterns() [][]byte {
	if m == nil || m.empty {
		return nil
	}
	return m.patterns
}

// Longest reports the byte length of the longest pattern, or zero.
func (m *Matcher) Longest() int {
	if m == nil || m.empty {
		return 0
	}
	longest := 0
	for _, p := range m.patterns {
		if len(p) > longest {
			longest = len(p)
		}
	}
	return longest
}

// FindAll returns non-overlapping matches in scan order. The leftmost match
// wins; among matches starting at the same position the longest pattern wins,
// so a short secret that is a prefix of a longer value never leaves the tail of
// the longer value unredacted.
func (m *Matcher) FindAll(haystack []byte) []Match {
	return m.FindAllInto(haystack, nil)
}

// FindAllInto writes non-overlapping matches into dst's backing storage and
// returns the populated prefix.
func (m *Matcher) FindAllInto(haystack []byte, dst []Match) []Match {
	if m == nil || m.empty || len(haystack) == 0 {
		return dst[:0]
	}
	raw := dst[:0]
	node := int32(0)
	for i := 0; i < len(haystack); i++ {
		b := haystack[i]
		for {
			next := m.step(node, b)
			if next >= 0 {
				node = next
				break
			}
			if node == 0 {
				break
			}
			node = m.fail[node]
		}
		if node == 0 {
			// The root never terminates a pattern; skip the output walk.
			continue
		}
		for candidate := node; candidate >= 0; candidate = m.outLink[candidate] {
			if m.out[candidate] < 0 {
				continue
			}
			length := len(m.patterns[m.out[candidate]])
			raw = append(raw, Match{Index: int(m.out[candidate]), Start: i + 1 - length, End: i + 1})
		}
	}
	if len(raw) <= 1 {
		return raw
	}
	sort.Slice(raw, func(i, j int) bool {
		if raw[i].Start != raw[j].Start {
			return raw[i].Start < raw[j].Start
		}
		return raw[i].End > raw[j].End
	})
	matches := raw[:1]
	for _, next := range raw[1:] {
		// Drop a match that starts inside the previous accepted span; this
		// is what folds "bc" into a longer "abcd".
		if next.Start < matches[len(matches)-1].End {
			continue
		}
		matches = append(matches, next)
	}
	return matches
}

func (m *Matcher) step(node int32, b byte) int32 {
	if m.dense != nil {
		return m.dense[int(node)*256+int(b)]
	}
	next, ok := m.sparse[node][b]
	if !ok {
		return -1
	}
	return next
}

// Contains reports whether any compiled pattern occurs in haystack.
func (m *Matcher) Contains(haystack []byte) bool {
	return len(m.FindAll(haystack)) > 0
}
