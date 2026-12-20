package cli

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/config"
	"github.com/sambaram/kfuse/internal/policy"
	"github.com/sambaram/kfuse/internal/scanner"
)

// applyTeamPolicy syncs the team YAML policy configured by `kfuse cloud join`
// or `kfuse cloud init` and merges it into the session as an enforcement floor.
// The fetch is bounded to 1.5s at startup and falls back to
// ~/.kfuse/team-policy.yaml when offline. Failures never weaken local
// enforcement or block startup.
func applyTeamPolicy(cfg sessionConfig, live io.Writer) sessionConfig {
	result, err := cloud.SyncTeamPolicy(nil)
	if err != nil {
		if errors.Is(err, cloud.ErrNotConfigured) || errors.Is(err, cloud.ErrNoTeamPolicy) {
			return cfg
		}
		fmt.Fprintf(live, "[KFUSE] warning: team policy unavailable (%v); local limits remain in force\n", err)
		return cfg
	}
	lease, leaseErr := policy.ParseYAML(result.Content)
	if leaseErr != nil {
		fmt.Fprintf(live, "[KFUSE] warning: team policy lease rejected: %v\n", leaseErr)
		if !lease.FailOpen {
			cfg.DenyAll = true
		}
		return cfg
	}
	cfg.Lease = lease
	if policy.Evaluate(lease, loadPolicyPublicKey(), time.Now().UTC()) == policy.DenyAll {
		fmt.Fprintf(live, "[KFUSE] POLICY_TAMPER_OR_EXPIRED; locking proxy into DENY_ALL\n")
		cfg.DenyAll = true
		return cfg
	}
	merged, mergeErr := mergeTeamPolicy(cfg, result.Content)
	if mergeErr != nil {
		fmt.Fprintf(live, "[KFUSE] warning: team policy rejected: %v\n", mergeErr)
		return cfg
	}
	merged.Lease = lease
	merged.DenyAll = cfg.DenyAll
	if result.FromCache {
		fmt.Fprintf(live, "[KFUSE] team policy loaded from cache | mode %s\n", merged.Mode)
	} else {
		fmt.Fprintf(live, "[KFUSE] team policy applied | mode %s\n", merged.Mode)
	}
	return merged
}

func (s *session) startTeamPolicyRefresh() {
	if s == nil || s.handler == nil {
		return
	}
	stop := make(chan struct{})
	s.teamStop = stop
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ticker.C:
				result, err := cloud.SyncTeamPolicy(nil)
				if err != nil {
					continue
				}
				lease, leaseErr := policy.ParseYAML(result.Content)
				if leaseErr != nil {
					if !lease.FailOpen {
						s.handler.SetDenyAll(true)
						s.RecordPolicyTamper("lease_parse")
					}
					continue
				}
				if policy.Evaluate(lease, loadPolicyPublicKey(), time.Now().UTC()) == policy.DenyAll {
					s.handler.SetDenyAll(true)
					s.RecordPolicyTamper("POLICY_TAMPER_OR_EXPIRED")
					fmt.Fprintf(s.live, "[KFUSE] POLICY_TAMPER_OR_EXPIRED; locking proxy into DENY_ALL\n")
				}
			}
		}
	}()
}

func loadPolicyPublicKey() ed25519.PublicKey {
	if raw := os.Getenv("KFUSE_POLICY_PUBKEY"); raw != "" {
		if key, err := base64.StdEncoding.DecodeString(raw); err == nil && len(key) == ed25519.PublicKeySize {
			return ed25519.PublicKey(key)
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(home, ".kfuse", "policy.pub"))
	if err != nil {
		return nil
	}
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(data)))
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(key)
}

// mergeTeamPolicy parses team YAML on a sentinel base so only keys actually
// present in the remote file are applied, then tightens the local session
// settings like Policy Lock: a team policy may be stricter, never weaker.
func mergeTeamPolicy(cfg sessionConfig, data []byte) (sessionConfig, error) {
	base := config.Default()
	base.BudgetUSD = -1
	base.DailyBudgetUSD = -1
	base.Mode = "__unset__"
	base.Allowlist = nil
	base.DenyShell = nil
	base.DenyPaths = nil
	base.AllowedDomains = nil
	base.EnvAllowlist = nil
	base.CustomSecrets = nil
	base.LoopThreshold = -1
	base.LoopWindowSec = -1
	base.WarnAt = -1
	base.MaxHourlyRate = -1
	base.BurnRateMultiplier = -1
	base.BurnRateWindowSec = -1
	base.IncidentBufferSize = -1
	base.DowngradeAt = -1
	base.Guardrails = false
	base.NightMode = false
	base.AutoUpdatePricing = false
	base.Receipt = false
	base.Offline = false
	base.CustomUpstreams = nil
	base.Upstreams = nil
	base.ModelPricing = nil

	team, err := config.LoadBytesOnto("team-policy.yaml", data, base)
	if err != nil {
		return cfg, err
	}
	if team.BudgetUSD > 0 {
		cfg.BudgetUSD = tighterLimit(cfg.BudgetUSD, team.BudgetUSD)
	}
	if team.DailyBudgetUSD > 0 {
		cfg.DailyBudgetUSD = tighterLimit(cfg.DailyBudgetUSD, team.DailyBudgetUSD)
	}
	if team.Mode != "__unset__" {
		mode, parseErr := scanner.ParseMode(team.Mode)
		if parseErr != nil {
			return cfg, parseErr
		}
		if modeRank(mode) > modeRank(cfg.Mode) {
			cfg.Mode = mode
		}
	}
	if len(team.Allowlist) > 0 {
		cfg.Allowlist = append(cfg.Allowlist, team.Allowlist...)
	}
	if len(team.DenyShell) > 0 {
		cfg.DenyShell = append(cfg.DenyShell, team.DenyShell...)
	}
	if len(team.DenyPaths) > 0 {
		cfg.DenyPaths = append(cfg.DenyPaths, team.DenyPaths...)
	}
	if len(team.CustomSecrets) > 0 {
		cfg.CustomSecrets = append(cfg.CustomSecrets, team.CustomSecrets...)
	}
	if team.LoopThreshold > 0 {
		if cfg.LoopThreshold <= 0 || team.LoopThreshold < cfg.LoopThreshold {
			cfg.LoopThreshold = team.LoopThreshold
		}
	}
	if team.Guardrails {
		cfg.Guardrails = true
	}
	if team.NightMode {
		if cfg.BudgetUSD > 0 && cfg.BudgetUSD < config.NightModeMinBudgetUSD {
			cfg.BudgetUSD = config.NightModeMinBudgetUSD
		}
		if cfg.LoopThreshold <= 0 || cfg.LoopThreshold > config.NightModeLoopThreshold {
			cfg.LoopThreshold = config.NightModeLoopThreshold
		}
		cfg.Guardrails = true
		cfg.OnLimit = config.OnLimitBlock
	}
	if !team.FailOpen {
		cfg.FailOpen = false
		cfg.FailOpenSet = true
	}
	if team.VirtualKeys {
		cfg.VirtualKeys = true
	}
	return cfg, nil
}

// tighterLimit returns the smaller positive limit, applying remote when local
// is disabled (zero).
func tighterLimit(local, remote float64) float64 {
	switch {
	case remote <= 0:
		return local
	case local <= 0:
		return remote
	case remote < local:
		return remote
	default:
		return local
	}
}

func modeRank(mode scanner.Mode) int {
	switch mode {
	case scanner.ModeBlock:
		return 3
	case scanner.ModeRedact:
		return 2
	case scanner.ModeShadow:
		return 1
	default:
		return 0
	}
}
