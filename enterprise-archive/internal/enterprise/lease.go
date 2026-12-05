package enterprise

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"sync"
	"time"
)

const (
	// LeaseRenewRatio is the utilization that triggers an asynchronous renewal.
	LeaseRenewRatio  = 0.80
	leaseRenewLead   = 10 * time.Second
	leaseRetryDelay  = 30 * time.Second
	defaultLeasePoll = time.Second
	maxLeaseBytes    = 64 * 1024
)

// Lease is one time-bounded local spend allowance.
type Lease struct {
	ID         string
	GrantedUSD float64
	ExpiresAt  time.Time
}

type leaseResponse struct {
	LeaseID    string  `json:"lease_id"`
	GrantedUSD float64 `json:"granted_usd"`
	ExpiresAt  string  `json:"expires_at"`
}

// RequestLease asks the control plane for a local spend allowance. Errors are
// safe to log and never contain the team token.
func (c *Client) RequestLease(ctx context.Context, requestedUSD float64) (Lease, error) {
	if c == nil || c.controlPlaneURL == "" {
		return Lease{}, fmt.Errorf("control plane is not configured")
	}
	if requestedUSD < 0 || math.IsNaN(requestedUSD) || math.IsInf(requestedUSD, 0) {
		return Lease{}, fmt.Errorf("requested lease amount must be non-negative")
	}
	body, err := json.Marshal(struct {
		RequestedUSD float64 `json:"requested_usd"`
	}{RequestedUSD: requestedUSD})
	if err != nil {
		return Lease{}, fmt.Errorf("encode lease request: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.controlPlaneURL+"/v1/lease", bytes.NewReader(body))
	if err != nil {
		return Lease{}, fmt.Errorf("lease request could not be created")
	}
	req.Header.Set("Authorization", "Bearer "+c.teamToken)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return Lease{}, fmt.Errorf("lease request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Lease{}, fmt.Errorf("lease request failed: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxLeaseBytes+1))
	if err != nil {
		return Lease{}, fmt.Errorf("lease response could not be read")
	}
	if len(raw) > maxLeaseBytes {
		return Lease{}, fmt.Errorf("lease response is too large")
	}
	var decoded leaseResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return Lease{}, fmt.Errorf("lease response is not valid JSON")
	}
	if decoded.GrantedUSD < 0 || math.IsNaN(decoded.GrantedUSD) || math.IsInf(decoded.GrantedUSD, 0) {
		return Lease{}, fmt.Errorf("lease response has an invalid grant")
	}
	expires, err := time.Parse(time.RFC3339, decoded.ExpiresAt)
	if err != nil {
		return Lease{}, fmt.Errorf("lease response has an invalid expiry")
	}
	if decoded.GrantedUSD > 0 {
		if decoded.LeaseID == "" {
			return Lease{}, fmt.Errorf("lease response is missing a lease id")
		}
		if !expires.After(c.now()) {
			return Lease{}, fmt.Errorf("lease response is already expired")
		}
	}
	return Lease{ID: decoded.LeaseID, GrantedUSD: decoded.GrantedUSD, ExpiresAt: expires}, nil
}

// LeaseOptions configures the local-first lease cache.
type LeaseOptions struct {
	Client       *Client
	Spend        func() float64
	RequestedUSD float64
	Now          func() time.Time
	Warn         io.Writer
	PollInterval time.Duration
}

// LeaseManager caches the active lease and renews it asynchronously. Budget
// enforcement stays local: TopUps never performs network I/O.
type LeaseManager struct {
	client       *Client
	spend        func() float64
	requestedUSD float64
	now          func() time.Time
	warn         io.Writer
	pollInterval time.Duration

	mu            sync.RWMutex
	active        bool
	leaseID       string
	grantedUSD    float64
	startSpendUSD float64
	expiresAt     time.Time
	nextAttempt   time.Time

	cancel   context.CancelFunc
	done     chan struct{}
	started  bool
	renewing bool
	warnOnce sync.Once
}

// NewLeaseManager creates a cache. It does not contact the network until Start.
func NewLeaseManager(opts LeaseOptions) *LeaseManager {
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	warn := opts.Warn
	if warn == nil {
		warn = io.Discard
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = defaultLeasePoll
	}
	return &LeaseManager{
		client:       opts.Client,
		spend:        opts.Spend,
		requestedUSD: opts.RequestedUSD,
		now:          now,
		warn:         warn,
		pollInterval: poll,
	}
}

// Start launches the asynchronous lease loop. It is idempotent and fails open
// when the control plane is unavailable.
func (m *LeaseManager) Start(ctx context.Context) {
	if m == nil || m.client == nil {
		return
	}
	if ctx == nil {
		ctx = context.Background()
	}
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(ctx)
	m.cancel = cancel
	m.done = make(chan struct{})
	m.started = true
	m.mu.Unlock()
	go m.loop(ctx)
}

// Close stops the lease loop.
func (m *LeaseManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel, done := m.cancel, m.done
	m.cancel, m.done, m.started = nil, nil, false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if done != nil {
		<-done
	}
}

// TopUps returns the unconsumed lease allowance as extra session budget.
// It is in-memory only and safe for the request hot path.
func (m *LeaseManager) TopUps() (sessionUSD, dailyUSD float64, err error) {
	if m == nil {
		return 0, 0, nil
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.active || !m.expiresAt.After(m.now()) {
		return 0, 0, nil
	}
	spent := m.currentSpendLocked()
	remaining := m.grantedUSD - spent
	if remaining < 0 {
		remaining = 0
	}
	return remaining, 0, nil
}

func (m *LeaseManager) loop(ctx context.Context) {
	defer close(m.done)
	m.renew(ctx)
	ticker := time.NewTicker(m.pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if m.shouldRenew() {
				m.renew(ctx)
			}
		}
	}
}

func (m *LeaseManager) shouldRenew() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	now := m.now()
	if now.Before(m.nextAttempt) {
		return false
	}
	if !m.active || !m.expiresAt.After(now) {
		return true
	}
	if now.Add(leaseRenewLead).After(m.expiresAt) {
		return true
	}
	if m.grantedUSD <= 0 {
		return false
	}
	spent := m.currentSpendLocked()
	return spent >= m.grantedUSD*LeaseRenewRatio
}

func (m *LeaseManager) currentSpendLocked() float64 {
	if m.spend == nil {
		return 0
	}
	return m.spend() - m.startSpendUSD
}

func (m *LeaseManager) renew(ctx context.Context) {
	m.mu.Lock()
	if m.renewing {
		m.mu.Unlock()
		return
	}
	m.renewing = true
	m.mu.Unlock()

	lease, err := m.client.RequestLease(ctx, m.requestedUSD)

	m.mu.Lock()
	m.renewing = false
	if err != nil {
		m.nextAttempt = m.now().Add(leaseRetryDelay)
		m.mu.Unlock()
		if ctx.Err() == nil {
			m.warnOnce.Do(func() {
				fmt.Fprintf(m.warn, "[KFUSE] warning: quota lease unavailable; enforcing local caps (%v)\n", err)
			})
		}
		return
	}
	if lease.GrantedUSD <= 0 {
		m.active = false
		m.nextAttempt = m.now().Add(leaseRetryDelay)
		m.mu.Unlock()
		return
	}
	m.nextAttempt = time.Time{}
	now := m.now()
	spent := m.currentSpendLocked()
	if !m.active || !m.expiresAt.After(now) {
		m.startSpendUSD = spent
		m.grantedUSD = lease.GrantedUSD
	} else {
		// A renewal extends the same allowance rather than resetting usage.
		m.grantedUSD += lease.GrantedUSD
	}
	m.active = true
	m.leaseID = lease.ID
	m.expiresAt = lease.ExpiresAt
	m.mu.Unlock()
}
