package redactor

import (
	"sync"
	"sync/atomic"
)

// TokenStore assigns stable, deterministic placeholders. The same secret value
// always maps to the same token within a session, which preserves the logical
// relationship between values for the model without leaking any of them. Tokens
// are never reversible: the reverse map is not stored.
type TokenStore struct {
	mu      sync.Mutex
	byValue sync.Map // string -> string
	next    atomic.Uint64
}

// NewTokenStore returns an empty store.
func NewTokenStore() *TokenStore {
	return &TokenStore{}
}

// Token returns the placeholder for value, allocating the next integer on the
// first sighting. The numbering starts at 1 and is stable for the store's life.
func (t *TokenStore) Token(value []byte) string {
	if t == nil {
		return TokenPrefix + "1" + TokenSuffix
	}
	key := string(value)
	if existing, ok := t.byValue.Load(key); ok {
		return existing.(string)
	}
	// Serialize allocation so two goroutines cannot take the same number and
	// then both store it under different keys.
	t.mu.Lock()
	defer t.mu.Unlock()
	if existing, ok := t.byValue.Load(key); ok {
		return existing.(string)
	}
	token := TokenPrefix + uintToString(t.next.Add(1)) + TokenSuffix
	t.byValue.Store(key, token)
	return token
}

// Len reports how many distinct values have been tokenized.
func (t *TokenStore) Len() int {
	if t == nil {
		return 0
	}
	count := 0
	t.byValue.Range(func(_, _ any) bool {
		count++
		return false
	})
	return count
}

func uintToString(v uint64) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
