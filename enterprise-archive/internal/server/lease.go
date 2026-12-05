package server

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"math"
	"sync"
	"time"
)

// IssuedLease is one time-bounded local spend allowance.
type IssuedLease struct {
	ID         string
	Developer  string
	GrantedUSD float64
	ExpiresAt  time.Time
}

// LeaseIssuer issues and tracks leases so a lightweight control plane can
// serve many clients without a per-request budget check.
type LeaseIssuer struct {
	mu     sync.Mutex
	now    func() time.Time
	leases map[string]IssuedLease
}

// NewLeaseIssuer creates an in-memory lease issuer. A nil clock uses time.Now.
func NewLeaseIssuer(now func() time.Time) *LeaseIssuer {
	if now == nil {
		now = time.Now
	}
	return &LeaseIssuer{now: now, leases: make(map[string]IssuedLease)}
}

// Issue grants a lease for the developer. The grant must be non-negative and
// the TTL positive; expired leases are pruned opportunistically.
func (i *LeaseIssuer) Issue(developer string, grantedUSD float64, ttl time.Duration) (IssuedLease, error) {
	if i == nil {
		return IssuedLease{}, fmt.Errorf("lease issuer is not configured")
	}
	if developer == "" {
		return IssuedLease{}, fmt.Errorf("developer must not be empty")
	}
	if grantedUSD < 0 || math.IsNaN(grantedUSD) || math.IsInf(grantedUSD, 0) {
		return IssuedLease{}, fmt.Errorf("lease grant must be a non-negative finite USD amount")
	}
	if ttl <= 0 {
		return IssuedLease{}, fmt.Errorf("lease TTL must be positive")
	}
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return IssuedLease{}, fmt.Errorf("generate lease id: %w", err)
	}
	now := i.now()
	lease := IssuedLease{
		ID:         hex.EncodeToString(raw[:]),
		Developer:  developer,
		GrantedUSD: grantedUSD,
		ExpiresAt:  now.Add(ttl),
	}
	i.mu.Lock()
	for id, existing := range i.leases {
		if !existing.ExpiresAt.After(now) {
			delete(i.leases, id)
		}
	}
	i.leases[lease.ID] = lease
	i.mu.Unlock()
	return lease, nil
}

// Count returns the number of unexpired tracked leases.
func (i *LeaseIssuer) Count() int {
	if i == nil {
		return 0
	}
	now := i.now()
	i.mu.Lock()
	defer i.mu.Unlock()
	count := 0
	for id, existing := range i.leases {
		if !existing.ExpiresAt.After(now) {
			delete(i.leases, id)
			continue
		}
		count++
	}
	return count
}
