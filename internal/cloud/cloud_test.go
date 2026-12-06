package cloud

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSaveLoadClearCredentials(t *testing.T) {
	path := filepath.Join(t.TempDir(), ".kfuse", FileName)
	if err := Save(path, Credentials{CloudURL: "https://kfuse.example.com/", Token: " tok_test "}); err != nil {
		t.Fatalf("Save() error: %v", err)
	}
	creds, err := Load(path)
	if err != nil {
		t.Fatalf("Load() error: %v", err)
	}
	if creds.CloudURL != "https://kfuse.example.com" || creds.Token != "tok_test" {
		t.Fatalf("creds = %+v", creds)
	}
	if creds.SavedAt == "" {
		t.Fatal("SavedAt was not stamped")
	}
	if runtime.GOOS != "windows" {
		info, statErr := os.Stat(path)
		if statErr != nil {
			t.Fatal(statErr)
		}
		if perm := info.Mode().Perm(); perm != filePerm {
			t.Fatalf("credentials mode = %o, want %o", perm, filePerm)
		}
	}
	if err := Clear(path); err != nil {
		t.Fatalf("Clear() error: %v", err)
	}
	if _, err := Load(path); !errors.Is(err, ErrNotConfigured) {
		t.Fatalf("Load() after Clear() = %v, want ErrNotConfigured", err)
	}
	if err := Clear(path); err != nil {
		t.Fatalf("second Clear() error: %v", err)
	}
}

func TestValidateCredentials(t *testing.T) {
	const secret = "tok-VERYSECRET"
	cases := []struct {
		name    string
		creds   Credentials
		wantErr bool
	}{
		{"valid", Credentials{CloudURL: "https://kfuse.example.com", Token: secret}, false},
		{"missing token", Credentials{CloudURL: "https://kfuse.example.com"}, true},
		{"missing scheme", Credentials{CloudURL: "kfuse.example.com", Token: secret}, true},
		{"unsupported scheme", Credentials{CloudURL: "ftp://kfuse.example.com", Token: secret}, true},
		{"query string", Credentials{CloudURL: "https://kfuse.example.com?tenant=1", Token: secret}, true},
	}
	for _, tc := range cases {
		err := ValidateCredentials(tc.creds)
		if tc.wantErr && err == nil {
			t.Fatalf("%s was accepted", tc.name)
		}
		if !tc.wantErr && err != nil {
			t.Fatalf("%s was rejected: %v", tc.name, err)
		}
		if err != nil && strings.Contains(err.Error(), secret) {
			t.Fatalf("%s error echoed the token: %v", tc.name, err)
		}
	}
}

func TestPolicyLockNeverWeakensLocalSettings(t *testing.T) {
	cap25 := func() *float64 { v := 25.0; return &v }
	cases := []struct {
		name   string
		policy Policy
		local  Settings
		want   Settings
	}{
		{"org cap applies when the local cap is disabled", Policy{DailyBudgetUSD: cap25()}, Settings{Mode: "redact"}, Settings{DailyBudgetUSD: 25, Mode: "redact"}},
		{"org cap beats a looser local flag", Policy{DailyBudgetUSD: cap25()}, Settings{DailyBudgetUSD: 100, Mode: "redact"}, Settings{DailyBudgetUSD: 25, Mode: "redact"}},
		{"stricter local cap is kept", Policy{DailyBudgetUSD: cap25()}, Settings{DailyBudgetUSD: 5, Mode: "redact"}, Settings{DailyBudgetUSD: 5, Mode: "redact"}},
		{"no org cap keeps the local cap", Policy{}, Settings{DailyBudgetUSD: 7, Mode: "redact"}, Settings{DailyBudgetUSD: 7, Mode: "redact"}},
		{"org block beats local shadow", Policy{Mode: "block"}, Settings{Mode: "shadow"}, Settings{Mode: "block"}},
		{"local block beats org redact", Policy{Mode: "redact"}, Settings{Mode: "block"}, Settings{Mode: "block"}},
		{"unknown org mode is ignored", Policy{Mode: "audit"}, Settings{Mode: "redact"}, Settings{Mode: "redact"}},
	}
	for _, tc := range cases {
		if got := tc.policy.Lock(tc.local); got != tc.want {
			t.Fatalf("%s: Lock() = %+v, want %+v", tc.name, got, tc.want)
		}
	}
}
