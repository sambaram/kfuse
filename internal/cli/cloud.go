package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/scanner"
)

// startCloud connects an optional kfuse-cloud control plane to the local
// session. The startup policy read is bounded and best-effort: when the control
// plane is slow, unreachable, or rejects the token, local enforcement continues
// unchanged. Nothing here sits on the proxy request path.
func (s *session) startCloud(cfg sessionConfig) {
	if cfg.Cloud == nil {
		return
	}
	s.cloudClient = cfg.Cloud
	s.cloud = cloud.NewReporter(cfg.Cloud, cloud.FlushInterval)

	timeout := cfg.CloudPolicyTimeout
	if timeout <= 0 {
		timeout = cloud.StartupPolicyTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	policy, fetchErr := cfg.Cloud.FetchPolicy(ctx)
	cancel()
	switch {
	case fetchErr == nil:
		if applyErr := s.applyCloudPolicy(policy); applyErr != nil {
			fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy rejected: %v\n", applyErr)
		} else {
			fmt.Fprintf(s.live, "[KFUSE] cloud policy v%d applied | mode %s\n", policy.Version, s.scanner.Mode())
		}
	case errors.Is(fetchErr, cloud.ErrNoPolicy):
		fmt.Fprintf(s.live, "[KFUSE] cloud connected; no organization policy published yet\n")
	case errors.Is(fetchErr, cloud.ErrUnauthorized):
		fmt.Fprintf(s.live, "[KFUSE] warning: cloud token rejected; run \"kfuse login\" again\n")
	default:
		fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy unavailable (%v); local limits remain in force\n", fetchErr)
	}

	interval := cfg.CloudRefreshInterval
	if interval <= 0 {
		interval = cloud.PolicyRefreshInterval
	}
	stop := make(chan struct{})
	s.cloudStop = stop
	go s.syncCloudPolicy(cfg.Cloud, interval, timeout, stop)
}

// syncCloudPolicy refreshes the organization policy in the background. Remote
// failures are fail-open: the last known-good limits stay in force.
func (s *session) syncCloudPolicy(client *cloud.Client, interval, timeout time.Duration, stop <-chan struct{}) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failing := false
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			policy, err := client.FetchPolicy(ctx)
			cancel()
			switch {
			case errors.Is(err, cloud.ErrNoPolicy):
				failing = false
			case err != nil:
				if !failing {
					failing = true
					fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy refresh failed; local limits remain in force\n")
				}
			default:
				failing = false
				if applyErr := s.applyCloudPolicy(policy); applyErr != nil {
					fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy rejected: %v\n", applyErr)
				}
			}
		}
	}
}

// applyCloudPolicy applies Policy Lock: the organization policy sets a floor for
// the local daily cap and secret-handling mode, so a local flag or project
// config can make enforcement stricter but never weaker.
func (s *session) applyCloudPolicy(policy cloud.Policy) error {
	effective := policy.Lock(cloud.Settings{
		DailyBudgetUSD: s.localDailyBudgetUSD,
		Mode:           string(s.localMode),
	})
	override := scanner.PolicyOverride{
		Mode:      scanner.Mode(effective.Mode),
		Allowlist: policy.Allowlist,
		Rules:     make([]scanner.RuleSpec, 0, len(policy.CustomPatterns)),
		Locked:    true,
	}
	for _, pattern := range policy.CustomPatterns {
		override.Rules = append(override.Rules, scanner.RuleSpec{
			Type:    "ORG_SECRET_PATTERN",
			Pattern: pattern,
		})
	}
	if err := s.scanner.SetPolicyOverride(override); err != nil {
		return err
	}
	if policy.DailyBudgetUSD != nil {
		if err := s.tracker.SetDailyLimit(effective.DailyBudgetUSD); err != nil {
			return err
		}
	}
	return nil
}
