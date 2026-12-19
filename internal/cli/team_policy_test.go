package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/cloud"
	"github.com/sambaram/kfuse/internal/scanner"
)

func setTeamPolicyHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func baseSessionConfig() sessionConfig {
	return sessionConfig{
		BudgetUSD:      10,
		DailyBudgetUSD: 15,
		Mode:           scanner.ModeRedact,
		LoopThreshold:  3,
		LoopWindowSec:  60,
		Guardrails:     true,
	}
}

func TestMergeTeamPolicyOnlyTightensLocalSettings(t *testing.T) {
	yaml := `
mode: block
budget: 4
daily_budget: 6
allowlist:
  - EXAMPLE_TEAM_TOKEN
custom_secrets:
  - "TEAM-[0-9]{4}"
loop_threshold: 2
guardrails: true
`
	merged, err := mergeTeamPolicy(baseSessionConfig(), []byte(yaml))
	if err != nil {
		t.Fatalf("mergeTeamPolicy() error: %v", err)
	}
	if merged.Mode != scanner.ModeBlock {
		t.Fatalf("mode = %q, want block", merged.Mode)
	}
	if merged.BudgetUSD != 4 || merged.DailyBudgetUSD != 6 {
		t.Fatalf("budgets = %v/%v, want 4/6", merged.BudgetUSD, merged.DailyBudgetUSD)
	}
	if len(merged.Allowlist) != 1 || merged.Allowlist[0] != "EXAMPLE_TEAM_TOKEN" {
		t.Fatalf("allowlist = %v", merged.Allowlist)
	}
	if len(merged.CustomSecrets) != 1 || merged.CustomSecrets[0] != "TEAM-[0-9]{4}" {
		t.Fatalf("custom secrets = %v", merged.CustomSecrets)
	}
	if merged.LoopThreshold != 2 {
		t.Fatalf("loop threshold = %d, want 2", merged.LoopThreshold)
	}

	// A looser remote policy never weakens the local settings.
	loose, err := mergeTeamPolicy(merged, []byte("mode: shadow\nbudget: 100\ndaily_budget: 50\nloop_threshold: 9\n"))
	if err != nil {
		t.Fatalf("mergeTeamPolicy(loose) error: %v", err)
	}
	if loose.Mode != scanner.ModeBlock || loose.BudgetUSD != 4 ||
		loose.DailyBudgetUSD != 6 || loose.LoopThreshold != 2 {
		t.Fatalf("loose policy weakened settings: %+v", loose)
	}

	// A disabled local cap accepts the remote cap; absent remote keys leave
	// local settings untouched.
	noCap := baseSessionConfig()
	noCap.DailyBudgetUSD = 0
	noCap.Mode = scanner.ModeShadow
	noCap.LoopThreshold = 0
	mergedNoCap, err := mergeTeamPolicy(noCap, []byte("mode: redact\ndaily_budget: 3\nloop_threshold: 4\n"))
	if err != nil {
		t.Fatalf("mergeTeamPolicy(noCap) error: %v", err)
	}
	if mergedNoCap.DailyBudgetUSD != 3 || mergedNoCap.Mode != scanner.ModeRedact || mergedNoCap.LoopThreshold != 4 {
		t.Fatalf("no-cap merge = %+v", mergedNoCap)
	}
	if mergedNoCap.BudgetUSD != noCap.BudgetUSD || mergedNoCap.Allowlist != nil {
		t.Fatalf("absent keys changed local config: %+v", mergedNoCap)
	}
}

func TestMergeTeamPolicyRejectsInvalidYAML(t *testing.T) {
	if _, err := mergeTeamPolicy(baseSessionConfig(), []byte("mode: invalid\n")); err == nil {
		t.Fatal("invalid team policy was accepted")
	}
}

func TestApplyTeamPolicySyncsCachesAndFallsBackOffline(t *testing.T) {
	home := setTeamPolicyHome(t)
	const yamlBody = "mode: block\ndaily_budget: 7\nallowlist:\n  - EXAMPLE_TEAM\n"
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, yamlBody)
	}))
	defer server.Close()

	path, err := cloud.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := cloud.Save(path, cloud.Credentials{
		CloudURL:  "https://api.kfuse.dev",
		TeamToken: "kf_v1.team",
		PolicyURL: server.URL + "/policy.yaml",
	}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	merged := applyTeamPolicy(baseSessionConfig(), &buf)
	if merged.Mode != scanner.ModeBlock || merged.DailyBudgetUSD != 7 {
		t.Fatalf("merged = %+v (log: %s)", merged, buf.String())
	}
	if !strings.Contains(buf.String(), "team policy applied") {
		t.Fatalf("startup log = %q", buf.String())
	}
	cachePath := filepath.Join(home, ".kfuse", cloud.TeamPolicyFileName)
	cached, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("team policy cache missing: %v", err)
	}
	if string(cached) != yamlBody {
		t.Fatalf("cache = %q, want %q", cached, yamlBody)
	}

	// Offline: the cached YAML still applies.
	server.Close()
	buf.Reset()
	offline := applyTeamPolicy(baseSessionConfig(), &buf)
	if offline.Mode != scanner.ModeBlock || offline.DailyBudgetUSD != 7 {
		t.Fatalf("offline merged = %+v", offline)
	}
	if !strings.Contains(buf.String(), "loaded from cache") {
		t.Fatalf("offline log = %q", buf.String())
	}
}

func TestApplyTeamPolicyUsesCachedFileWhenRemoteFails(t *testing.T) {
	setTeamPolicyHome(t)
	const cachedYAML = "mode: block\ndaily_budget: 3\n"
	cachePath, err := cloud.DefaultTeamPolicyCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := cloud.SaveTeamPolicyCache(cachePath, []byte(cachedYAML)); err != nil {
		t.Fatal(err)
	}
	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failServer.Close()
	path, err := cloud.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := cloud.Save(path, cloud.Credentials{
		CloudURL:  "https://api.kfuse.dev",
		TeamToken: "kf_v1.team",
		PolicyURL: failServer.URL + "/policy.yaml",
	}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	merged := applyTeamPolicy(baseSessionConfig(), &buf)
	if merged.Mode != scanner.ModeBlock || merged.DailyBudgetUSD != 3 {
		t.Fatalf("cached merge = %+v (log: %s)", merged, buf.String())
	}
	if !strings.Contains(buf.String(), "loaded from cache") {
		t.Fatalf("log = %q", buf.String())
	}
}

func TestApplyTeamPolicyNoCloudConfigLeavesSessionUntouched(t *testing.T) {
	setTeamPolicyHome(t)
	var buf bytes.Buffer
	cfg := baseSessionConfig()
	got := applyTeamPolicy(cfg, &buf)
	if got.Mode != cfg.Mode || got.DailyBudgetUSD != cfg.DailyBudgetUSD || buf.Len() != 0 {
		t.Fatalf("unconfigured session changed: %+v log=%q", got, buf.String())
	}
}

func TestSessionRecorderSendsMetadataOnlyAlerts(t *testing.T) {
	setTeamPolicyHome(t)
	type alertRequest struct {
		path string
		auth string
		body map[string]any
	}
	requests := make(chan alertRequest, 8)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		requests <- alertRequest{
			path: r.URL.Path,
			auth: r.Header.Get("Authorization"),
			body: body,
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	path, err := cloud.DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := cloud.Save(path, cloud.Credentials{CloudURL: server.URL, TeamToken: "kf_v1.team"}); err != nil {
		t.Fatal(err)
	}

	sess := &session{}
	sess.RecordSecrets("anthropic", []scanner.Finding{{Type: "AWS_ACCESS_KEY_ID", Count: 1}}, false)
	sess.RecordGuardrail("anthropic", "claude-test", "destructive_shell", false)
	sess.RecordLoopTrip("anthropic", "claude-test", "bash", 2, 1.5)
	sess.RecordBudgetTrip(budgetSnapshot("daily_budget"))

	got := make(map[string]alertRequest, 4)
	for len(got) < 4 {
		select {
		case req := <-requests:
			eventType, _ := req.body["event_type"].(string)
			got[eventType] = req
		case <-timeAfter(3):
			t.Fatalf("only received alerts for %v", mapKeys(got))
		}
	}
	wantRules := map[string]string{
		"secret_redacted":   "AWS_ACCESS_KEY_ID",
		"guardrail_blocked": "destructive_shell",
		"loop_trip":         "retry_loop",
		"budget_trip":       "daily_budget",
	}
	for eventType, wantRule := range wantRules {
		req := got[eventType]
		if req.path != "/v1/alert" {
			t.Fatalf("%s path = %q, want /v1/alert", eventType, req.path)
		}
		if req.auth != "Bearer kf_v1.team" {
			t.Fatalf("%s authorization = %q", eventType, req.auth)
		}
		if len(req.body) != 4 {
			t.Fatalf("%s payload keys = %v", eventType, req.body)
		}
		if req.body["rule"] != wantRule {
			t.Fatalf("%s rule = %v, want %s", eventType, req.body["rule"], wantRule)
		}
		if device, _ := req.body["device"].(string); strings.TrimSpace(device) == "" {
			t.Fatalf("%s device missing: %v", eventType, req.body)
		}
	}
	if saved, _ := got["loop_trip"].body["saved_usd"].(float64); saved != 1.5 {
		t.Fatalf("loop_trip saved_usd = %v, want 1.5", got["loop_trip"].body["saved_usd"])
	}
}
