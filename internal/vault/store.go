// Package vault keeps upstream provider keys in locked memory and issues
// ephemeral kfuse_vk_ virtual keys to local agents. Real keys are never
// written to .env files or plaintext disk caches.
package vault

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"strings"
	"sync"
)

// VirtualPrefix identifies a local virtual key. Agents present this value to
// 127.0.0.1; the daemon swaps in the real upstream key after DLP and policy.
const VirtualPrefix = "kfuse_vk_"

var providerEnv = []struct {
	provider string
	names    []string
}{
	{"anthropic", []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"}},
	{"openai", []string{"OPENAI_API_KEY"}},
	{"gemini", []string{"GEMINI_API_KEY", "GOOGLE_API_KEY"}},
	{"openrouter", []string{"OPENROUTER_API_KEY"}},
	{"grok", []string{"XAI_API_KEY", "GROK_API_KEY"}},
	{"deepseek", []string{"DEEPSEEK_API_KEY"}},
}

// Store holds locked upstream keys and the virtual keys issued to local agents.
type Store struct {
	mu              sync.RWMutex
	keys            map[string][]byte
	virtual         map[string]struct{}
	requireVirtual  bool
	issued          string
	lockWarnings    []string
}

var lockMemory = lockBytes

// LoadFromEnv copies provider keys from the process environment into locked
// memory. Missing keys are skipped. The caller owns Close.
func LoadFromEnv() *Store {
	s := &Store{
		keys:    make(map[string][]byte),
		virtual: make(map[string]struct{}),
	}
	for _, item := range providerEnv {
		for _, name := range item.names {
			value := strings.TrimSpace(os.Getenv(name))
			if value == "" {
				continue
			}
			s.put(item.provider, value)
			break
		}
	}
	return s
}

// RequireVirtual turns on strict-prod authentication. Local agents must
// present a kfuse_vk_ key; a raw provider key is refused.
func (s *Store) RequireVirtual(require bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.requireVirtual = require
	s.mu.Unlock()
}

// VirtualRequired reports whether the proxy must see a virtual key.
func (s *Store) VirtualRequired() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.requireVirtual
}

// IssueVirtual mints one ephemeral virtual key and remembers it in memory.
func (s *Store) IssueVirtual() (string, error) {
	if s == nil {
		return "", errNilStore
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	token := VirtualPrefix + hex.EncodeToString(raw[:])
	s.mu.Lock()
	s.virtual[token] = struct{}{}
	s.issued = token
	s.mu.Unlock()
	return token, nil
}

// AcceptVirtual reports whether token is a live virtual key.
func (s *Store) AcceptVirtual(token string) bool {
	if s == nil {
		return false
	}
	token = stripBearer(token)
	s.mu.RLock()
	defer s.mu.RUnlock()
	_, ok := s.virtual[token]
	return ok
}

// IsVirtual reports whether token looks like a kfuse virtual key.
func IsVirtual(token string) bool {
	return strings.HasPrefix(stripBearer(token), VirtualPrefix)
}

// UpstreamKey returns the locked key for provider, or empty when none was loaded.
func (s *Store) UpstreamKey(provider string) string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return string(s.keys[provider])
}

// IssuedVirtual returns the last minted virtual key, or empty.
func (s *Store) IssuedVirtual() string {
	if s == nil {
		return ""
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.issued
}

// Close zeros and unlocks every stored key.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for provider, key := range s.keys {
		for i := range key {
			key[i] = 0
		}
		unlockBytes(key)
		delete(s.keys, provider)
	}
	s.virtual = make(map[string]struct{})
	s.issued = ""
}

// LockWarnings returns non-fatal mlock or VirtualLock failures from LoadFromEnv.
func (s *Store) LockWarnings() []string {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]string(nil), s.lockWarnings...)
}

func (s *Store) put(provider, value string) {
	buf := []byte(value)
	if err := lockMemory(buf); err != nil {
		s.lockWarnings = append(s.lockWarnings, "could not lock "+provider+" key memory: "+err.Error())
	}
	s.keys[provider] = buf
}

func stripBearer(token string) string {
	token = strings.TrimSpace(token)
	if len(token) >= 7 && strings.EqualFold(token[:7], "bearer ") {
		return strings.TrimSpace(token[7:])
	}
	return token
}

type nilStoreError struct{}

func (nilStoreError) Error() string { return "vault: store is nil" }

var errNilStore = nilStoreError{}
