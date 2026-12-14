//go:build linux

package sandbox

import (
	"strings"
	"testing"
)

func TestPrepareInjectsSandboxSpec(t *testing.T) {
	cfg := Config{Workspace: t.TempDir(), Mode: ModeEnforce, ScrubEnv: true}
	prepared := cfg.Prepare([]string{"true"}, []string{"PATH=/usr/bin", "API_KEY=secret"})
	if !prepared.Wrapped {
		t.Fatalf("enforce mode did not wrap: %#v", prepared)
	}
	if len(prepared.Argv) < 3 || prepared.Argv[1] != DefaultHelperArg {
		t.Fatalf("argv = %v", prepared.Argv)
	}
	found := false
	for _, entry := range prepared.Env {
		if strings.HasPrefix(entry, SpecEnv+"=") && strings.Contains(entry, `"workspace"`) {
			found = true
		}
		if strings.HasPrefix(entry, "API_KEY=") {
			t.Fatalf("secret survived scrubbing: %v", prepared.Env)
		}
	}
	if !found {
		t.Fatalf("spec missing from helper environment: %v", prepared.Env)
	}
}
