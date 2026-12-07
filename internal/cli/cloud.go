package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sambaram/kfuse/internal/budget"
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
	cachePath := cfg.CloudPolicyCachePath

	timeout := cfg.CloudPolicyTimeout
	if timeout <= 0 {
		timeout = cloud.StartupPolicyTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	policy, fetchErr := cfg.Cloud.FetchPolicy(ctx)
	cancel()
	switch {
	case fetchErr == nil:
		s.applyAndCachePolicy(policy, cachePath, true)
	case errors.Is(fetchErr, cloud.ErrNoPolicy):
		fmt.Fprintf(s.live, "[KFUSE] cloud connected; no organization policy published yet\n")
	case errors.Is(fetchErr, cloud.ErrUnauthorized):
		fmt.Fprintf(s.live, "[KFUSE] warning: cloud token rejected; run \"kfuse login\" again\n")
	default:
		fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy unavailable (%v); local limits remain in force\n", fetchErr)
		// Offline resilience: keep enforcing the last known-good policy,
		// including any pushed pricing_overrides, when the control plane cannot
		// be reached.
		s.applyCachedPolicy(cachePath)
	}

	interval := cfg.CloudRefreshInterval
	if interval <= 0 {
		interval = cloud.PolicyRefreshInterval
	}
	stop := make(chan struct{})
	s.cloudStop = stop
	go s.syncCloudPolicy(cfg.Cloud, interval, timeout, cachePath, stop)
}

// applyAndCachePolicy applies a fetched policy and persists it for offline use.
// verbose controls the one-time startup banner so periodic refreshes stay quiet.
func (s *session) applyAndCachePolicy(policy cloud.Policy, cachePath string, verbose bool) {
	if applyErr := s.applyCloudPolicy(policy); applyErr != nil {
		fmt.Fprintf(s.live, "[KFUSE] warning: cloud policy rejected: %v\n", applyErr)
		return
	}
	if verbose {
		fmt.Fprintf(s.live, "[KFUSE] cloud policy v%d applied | mode %s\n", policy.Version, s.scanner.Mode())
	}
	if err := cloud.SavePolicyCache(cachePath, policy); err != nil && verbose {
		fmt.Fprintf(s.live, "[KFUSE] warning: could not cache cloud policy: %v\n", err)
	}
}

// applyCachedPolicy re-applies the last known-good policy when the control plane
// is unreachable. A missing or unreadable cache leaves local enforcement intact.
func (s *session) applyCachedPolicy(cachePath string) {
	cached, err := cloud.LoadPolicyCache(cachePath)
	if err != nil {
		return
	}
	if applyErr := s.applyCloudPolicy(cached); applyErr != nil {
		fmt.Fprintf(s.live, "[KFUSE] warning: cached cloud policy rejected: %v\n", applyErr)
		return
	}
	fmt.Fprintf(s.live, "[KFUSE] cloud offline; applying cached policy v%d\n", cached.Version)
}

// syncCloudPolicy refreshes the organization policy in the background. Remote
// failures are fail-open: the last known-good limits stay in force.
func (s *session) syncCloudPolicy(client *cloud.Client, interval, timeout time.Duration, cachePath string, stop <-chan struct{}) {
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
				s.applyAndCachePolicy(policy, cachePath, false)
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
	return s.applyCloudPricing(policy.PricingOverrides)
}

// applyCloudPricing layers centrally managed per-model rates on top of the
// local catalog and embedded pricing. Unknown providers are ignored so a bad
// control-plane value cannot break enforcement.
func (s *session) applyCloudPricing(overrides map[string]map[string]cloud.ModelRate) error {
	converted := make(map[budget.Provider]map[string]budget.ModelPrice, len(overrides))
	for rawProvider, models := range overrides {
		provider, ok := budgetProvider(rawProvider)
		if !ok {
			continue
		}
		prices := make(map[string]budget.ModelPrice, len(models))
		for model, rate := range models {
			prices[model] = budget.ModelPrice{
				Input:      rate.Input,
				Output:     rate.Output,
				CacheRead:  rate.CacheRead,
				CacheWrite: rate.CacheWrite,
			}
		}
		if len(prices) > 0 {
			converted[provider] = prices
		}
	}
	return s.tracker.SetCloudPricingOverrides(converted)
}
