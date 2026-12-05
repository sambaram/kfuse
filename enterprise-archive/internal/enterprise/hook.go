package enterprise

import (
	"context"
	"os"
	"time"

	"github.com/sambaram/kfuse/internal/audit"
	"github.com/sambaram/kfuse/internal/extensions"
)

// Extension adapts the archived Enterprise client to the OSS extension hook.
// A private kfuse-enterprise binary can construct this and pass it to
// cli.Runner.Options or cli.ServeOptions without changing core enforcement.
type Extension struct {
	client *Client
	lease  *LeaseManager
	cancel context.CancelFunc
}

var _ extensions.Hook = (*Extension)(nil)

// ExtensionOptions combines client and local-first lease configuration.
type ExtensionOptions struct {
	Client       Options
	Context      context.Context
	Spend        func() float64
	RequestedUSD float64
	PollInterval time.Duration
	ApplyPolicy  func(extensions.Policy) error
}

func init() {
	extensions.Register(func(cfg extensions.Config) (extensions.Hook, error) {
		if os.Getenv("KFUSE_ENTERPRISE_CONTROL_PLANE") == "" &&
			os.Getenv("KFUSE_ENTERPRISE_WEBHOOK") == "" {
			return nil, nil
		}
		return NewExtension(ExtensionOptions{
			Client: Options{
				ControlPlaneURL: os.Getenv("KFUSE_ENTERPRISE_CONTROL_PLANE"),
				TeamToken:       os.Getenv("KFUSE_ENTERPRISE_TOKEN"),
				SlackWebhookURL: os.Getenv("KFUSE_ENTERPRISE_WEBHOOK"),
				Warn:            cfg.AlertLog,
			},
			Spend:        cfg.Spend,
			RequestedUSD: cfg.SessionBudget,
			ApplyPolicy:  cfg.ApplyPolicy,
		})
	})
}

// NewExtension creates the Enterprise hook. Returning nil is safe when no
// control plane or webhook is configured.
func NewExtension(opts ExtensionOptions) (*Extension, error) {
	client, err := New(opts.Client)
	if err != nil || client == nil {
		return nil, err
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithCancel(ctx)
	extension := &Extension{client: client, cancel: cancel}
	if client.controlPlaneURL != "" {
		extension.lease = NewLeaseManager(LeaseOptions{
			Client:       client,
			Spend:        opts.Spend,
			RequestedUSD: opts.RequestedUSD,
			Warn:         opts.Client.Warn,
			PollInterval: opts.PollInterval,
		})
		extension.lease.Start(ctx)
	}
	if client.controlPlaneURL != "" && opts.ApplyPolicy != nil {
		go client.RunPolicySync(ctx, func(policy Policy) error {
			return opts.ApplyPolicy(extensions.Policy{
				DailyBudgetUSD: policy.DailyBudgetUSD,
				Mode:           policy.Mode,
				Allowlist:      append([]string(nil), policy.Allowlist...),
				CustomPatterns: append([]string(nil), policy.CustomPatterns...),
			})
		})
	}
	return extension, nil
}

// TopUps exposes only the unexpired local lease.
func (e *Extension) TopUps() (float64, float64, error) {
	if e == nil || e.lease == nil {
		return 0, 0, nil
	}
	return e.lease.TopUps()
}

// Record queues sanitized metadata for Enterprise delivery.
func (e *Extension) Record(event extensions.Event) {
	if e == nil || e.client == nil {
		return
	}
	e.client.Notify(audit.Event{
		Timestamp:        event.Timestamp,
		EventType:        event.EventType,
		Provider:         event.Provider,
		Model:            event.Model,
		EstimatedCostUSD: event.EstimatedCostUSD,
		SecretType:       event.SecretType,
		ActionTaken:      event.ActionTaken,
		FallbackModel:    event.FallbackModel,
		RemainingUSD:     event.RemainingBudgetUSD,
	})
}

// Close stops lease renewal and drains the sanitized event queue.
func (e *Extension) Close() error {
	if e == nil {
		return nil
	}
	if e.cancel != nil {
		e.cancel()
	}
	if e.lease != nil {
		e.lease.Close()
	}
	if e.client != nil {
		e.client.Close()
	}
	return nil
}
