// Package extensions defines the minimal boundary between the MIT OSS client
// and optional commercial integrations. Implementations live outside this
// module and may provide quota leases and sanitized event delivery.
package extensions

import (
	"io"
	"sync"
)

// Config is the sanitized startup context exposed to an optional extension.
type Config struct {
	AgentType     string
	Mode          string
	SessionBudget float64
	DailyBudget   float64
	AlertLog      io.Writer
	// Spend returns the current in-memory session spend. It is safe to call
	// from the extension's background renewal goroutines.
	Spend func() float64
	// ApplyPolicy applies an organization policy to the local scanner and
	// daily cap. It is safe to call from a background goroutine.
	ApplyPolicy func(Policy) error
}

// Policy is the sanitized organization policy an extension may apply locally.
type Policy struct {
	DailyBudgetUSD *float64 `json:"daily_budget,omitempty"`
	Mode           string   `json:"mode,omitempty"`
	Allowlist      []string `json:"allowlist,omitempty"`
	CustomPatterns []string `json:"custom_patterns,omitempty"`
}

// Factory constructs one hook for one kfuse session.
type Factory func(Config) (Hook, error)

var (
	factoryMu sync.RWMutex
	factory   Factory
)

// Register installs an optional enterprise factory. It is intended to be
// called from an init function in a private enterprise build. The OSS binary
// never registers one and remains fully functional.
func Register(f Factory) {
	factoryMu.Lock()
	factory = f
	factoryMu.Unlock()
}

// Registered reports whether an enterprise factory is linked into this build.
func Registered() bool {
	factoryMu.RLock()
	defer factoryMu.RUnlock()
	return factory != nil
}

// New constructs the registered hook, or returns (nil, nil) when this is the
// pure OSS build. Extension construction failures are reported to the caller,
// which must fail open to local enforcement.
func New(cfg Config) (Hook, error) {
	factoryMu.RLock()
	f := factory
	factoryMu.RUnlock()
	if f == nil {
		return nil, nil
	}
	return f(cfg)
}

// Event mirrors the sanitized audit metadata contract. It must never contain
// prompts, request bodies, candidate credentials, hostnames, or user identity.
type Event struct {
	Timestamp          string
	EventType          string
	Provider           string
	Model              string
	EstimatedCostUSD   float64
	SecretType         string
	ActionTaken        string
	FallbackModel      string
	RemainingBudgetUSD float64
}

// Hook is optional. TopUps is consulted on the local admission hot path and
// must be in-memory; Record must be non-blocking; Close releases resources.
type Hook interface {
	TopUps() (sessionUSD, dailyUSD float64, err error)
	Record(Event)
	Close() error
}
