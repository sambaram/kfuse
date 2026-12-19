package cloud

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

func setTeamHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	return home
}

func saveTeamCreds(t *testing.T, creds Credentials) string {
	t.Helper()
	path, err := DefaultPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := Save(path, creds); err != nil {
		t.Fatalf("Save() error: %v", err)
	}
	return path
}

func TestTeamCredentialsRoundTripAndPermissions(t *testing.T) {
	setTeamHome(t)
	path := saveTeamCreds(t, Credentials{
		CloudURL:  "http://127.0.0.1:9999/",
		TeamToken: " kf_v1.token ",
		PolicyURL: " https://raw.githubusercontent.com/acme/policy/main/kfuse.yaml ",
	})
	creds, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if creds.CloudURL != "http://127.0.0.1:9999" || creds.TeamToken != "kf_v1.token" ||
		creds.PolicyURL != "https://raw.githubusercontent.com/acme/policy/main/kfuse.yaml" {
		t.Fatalf("creds = %+v", creds)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials mode = %o, want 0600", perm)
		}
	}
	if err := ValidateCredentials(Credentials{CloudURL: "https://api.kfuse.dev", TeamToken: "kf_v1.x", PolicyURL: "ftp://bad"}); err == nil {
		t.Fatal("invalid policy URL was accepted")
	}
}

func TestInitTeamPostsRequestAndParsesResponse(t *testing.T) {
	var gotPath, gotAuth string
	var gotBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotAuth = r.Header.Get("Authorization")
		_ = json.NewDecoder(r.Body).Decode(&gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"team_token":"kf_v1.abc","join_cmd":"kfuse cloud join kf_v1.abc"}`)
	}))
	defer server.Close()

	resp, err := InitTeam(nil, server.URL, "acme", "https://hooks.slack.com/services/T/B/X", server.Client())
	if err != nil {
		t.Fatalf("InitTeam() error: %v", err)
	}
	if gotPath != "/v1/init" || gotAuth != "" {
		t.Fatalf("request path=%q auth=%q", gotPath, gotAuth)
	}
	if gotBody["team_name"] != "acme" || gotBody["slack_webhook"] != "https://hooks.slack.com/services/T/B/X" {
		t.Fatalf("request body = %+v", gotBody)
	}
	if resp.TeamToken != "kf_v1.abc" || resp.JoinCmd != "kfuse cloud join kf_v1.abc" {
		t.Fatalf("response = %+v", resp)
	}
}

func TestSendAlertAsyncDispatchesMetadataWithoutBlocking(t *testing.T) {
	setTeamHome(t)
	type received struct {
		auth  string
		raw   map[string]any
		bytes []byte
	}
	hits := make(chan received, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded map[string]any
		_ = json.Unmarshal(body, &decoded)
		hits <- received{auth: r.Header.Get("Authorization"), raw: decoded, bytes: body}
		time.Sleep(500 * time.Millisecond)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	saveTeamCreds(t, Credentials{CloudURL: server.URL, TeamToken: "kf_v1.teamtoken"})

	start := time.Now()
	SendAlertAsync("secret_redacted", "AWS_ACCESS_KEY_ID", 1.25)
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("SendAlertAsync blocked for %v", elapsed)
	}
	select {
	case hit := <-hits:
		if hit.auth != "Bearer kf_v1.teamtoken" {
			t.Fatalf("authorization = %q", hit.auth)
		}
		if len(hit.raw) != 4 {
			t.Fatalf("payload keys = %v, want exactly device,event_type,rule,saved_usd", hit.raw)
		}
		if hit.raw["event_type"] != "secret_redacted" || hit.raw["rule"] != "AWS_ACCESS_KEY_ID" ||
			hit.raw["saved_usd"] != 1.25 {
			t.Fatalf("payload = %v", hit.raw)
		}
		if device, _ := hit.raw["device"].(string); strings.TrimSpace(device) == "" {
			t.Fatalf("device missing: %v", hit.raw)
		}
		lower := strings.ToLower(string(hit.bytes))
		for _, forbidden := range []string{"prompt", "source_code", "secret_value", "request_body"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("payload contains %q: %s", forbidden, hit.bytes)
			}
		}
	case <-time.After(2 * time.Second):
		t.Fatal("alert was not delivered")
	}
}

func TestSendAlertAsyncNoConfigIsNoop(t *testing.T) {
	setTeamHome(t)
	SendAlertAsync("secret_redacted", "AWS_ACCESS_KEY_ID", 0)
	if AlertTimeout != 2*time.Second {
		t.Fatalf("AlertTimeout = %v, want 2s", AlertTimeout)
	}
}

func TestSendAlertAsyncUsesTwoSecondTimeout(t *testing.T) {
	setTeamHome(t)
	release := make(chan struct{})
	done := make(chan time.Duration, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		start := time.Now()
		select {
		case <-r.Context().Done():
			done <- time.Since(start)
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	saveTeamCreds(t, Credentials{CloudURL: server.URL, TeamToken: "kf_v1.teamtoken"})

	SendAlertAsync("loop_trip", "retry_loop", 0)
	select {
	case elapsed := <-done:
		if elapsed < 1500*time.Millisecond || elapsed > 3500*time.Millisecond {
			t.Fatalf("alert request lasted %v, want about 2s", elapsed)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("alert request did not time out")
	}
}

func TestSyncTeamPolicyFetchesAndCaches(t *testing.T) {
	home := setTeamHome(t)
	const yamlBody = "mode: block\ndaily_budget: 5\nallowlist:\n  - EXAMPLE\n"
	var upstreamHits int
	var mu sync.Mutex
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamHits++
		mu.Unlock()
		if r.Header.Get("Authorization") != "" {
			t.Errorf("policy fetch sent an Authorization header")
		}
		_, _ = io.WriteString(w, yamlBody)
	}))
	defer server.Close()

	saveTeamCreds(t, Credentials{
		CloudURL:  "https://api.kfuse.dev",
		TeamToken: "kf_v1.teamtoken",
		PolicyURL: server.URL + "/policy.yaml",
	})
	result, err := SyncTeamPolicy(server.Client())
	if err != nil {
		t.Fatalf("SyncTeamPolicy() error: %v", err)
	}
	if result.FromCache || string(result.Content) != yamlBody {
		t.Fatalf("result = %+v", result)
	}
	cachePath := filepath.Join(home, ".kfuse", TeamPolicyFileName)
	cached, err := os.ReadFile(cachePath)
	if err != nil {
		t.Fatalf("cache not written: %v", err)
	}
	if string(cached) != yamlBody {
		t.Fatalf("cached = %q, want %q", cached, yamlBody)
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(cachePath)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("cache mode = %o, want 0600", perm)
		}
	}
	if TeamPolicyTimeout != 1500*time.Millisecond {
		t.Fatalf("TeamPolicyTimeout = %v, want 1.5s", TeamPolicyTimeout)
	}
}

func TestSyncTeamPolicyFallsBackToCacheWhenOffline(t *testing.T) {
	setTeamHome(t)
	const cachedBody = "mode: redact\ndaily_budget: 3\n"
	failServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failServer.Close()
	saveTeamCreds(t, Credentials{
		CloudURL:  "https://api.kfuse.dev",
		TeamToken: "kf_v1.teamtoken",
		PolicyURL: failServer.URL + "/policy.yaml",
	})
	cachePath, err := DefaultTeamPolicyCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTeamPolicyCache(cachePath, []byte(cachedBody)); err != nil {
		t.Fatal(err)
	}
	result, err := SyncTeamPolicy(failServer.Client())
	if err != nil {
		t.Fatalf("SyncTeamPolicy() error: %v", err)
	}
	if !result.FromCache || string(result.Content) != cachedBody {
		t.Fatalf("result = FromCache %v content %q", result.FromCache, result.Content)
	}
}

func TestSyncTeamPolicyEnforcesStrictTimeoutAndUsesCache(t *testing.T) {
	setTeamHome(t)
	const cachedBody = "mode: block\n"
	cachePath, err := DefaultTeamPolicyCachePath()
	if err != nil {
		t.Fatal(err)
	}
	if err := SaveTeamPolicyCache(cachePath, []byte(cachedBody)); err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	defer server.Close()
	defer close(release)
	saveTeamCreds(t, Credentials{
		CloudURL:  "https://api.kfuse.dev",
		TeamToken: "kf_v1.teamtoken",
		PolicyURL: server.URL + "/policy.yaml",
	})

	start := time.Now()
	result, err := SyncTeamPolicy(server.Client())
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("SyncTeamPolicy() error: %v", err)
	}
	if !result.FromCache || string(result.Content) != cachedBody {
		t.Fatalf("result = FromCache %v content %q", result.FromCache, result.Content)
	}
	if elapsed > 3*time.Second {
		t.Fatalf("policy sync took %v, want a strict 1.5s timeout", elapsed)
	}
}

func TestSyncTeamPolicyWithoutPolicyURL(t *testing.T) {
	setTeamHome(t)
	saveTeamCreds(t, Credentials{CloudURL: "https://api.kfuse.dev", TeamToken: "kf_v1.teamtoken"})
	if _, err := SyncTeamPolicy(nil); err != ErrNoTeamPolicy {
		t.Fatalf("SyncTeamPolicy() = %v, want ErrNoTeamPolicy", err)
	}
}
