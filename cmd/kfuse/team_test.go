package main

import (
	"bytes"
	"strings"
	"testing"
)

const wantTeamOutput = `kfuse Team Control Plane (Early Access)
• Org-wide USD budget caps & policy locks
• Real-time Slack alerts for retry loops & secret leaks
• Centralized compliance audit logs

Join the pilot waitlist: https://tally.so/r/Vp0pvv
`

func TestTeamCommandPrintsEarlyAccessCard(t *testing.T) {
	for _, args := range [][]string{{"team"}, {"cloud"}, {"team", "--help"}, {"cloud", "--help"}} {
		var stdout, stderr bytes.Buffer
		if code := run(args, &stdout, &stderr); code != 0 {
			t.Fatalf("run(%v) = %d, stderr: %s", args, code, stderr.String())
		}
		if stdout.String() != wantTeamOutput {
			t.Fatalf("run(%v) output = %q, want %q", args, stdout.String(), wantTeamOutput)
		}
		if stderr.Len() != 0 {
			t.Fatalf("run(%v) wrote to stderr: %s", args, stderr.String())
		}
	}
}

func TestTopUsageListsTeam(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"help"}, &stdout, &stderr); code != 0 {
		t.Fatalf("run(help) = %d, stderr: %s", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "kfuse team") {
		t.Fatalf("top usage does not list the team command:\n%s", stdout.String())
	}
}

func TestTeamRejectsPositionalArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run([]string{"team", "extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("run(team extra) = %d, want 2", code)
	}
}
