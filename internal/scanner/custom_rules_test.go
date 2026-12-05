package scanner

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadCustomRulesMergesValidRulesAndSkipsInvalidOnes(t *testing.T) {
	dir := t.TempDir()
	content := `
rules:
  - id: ACME_BLOCK_TOKEN
    pattern: 'acme_[A-Z0-9]{8,}'
    severity: block
    description: Internal ACME credential
  - id: LOCAL_REDACT_TOKEN
    pattern: 'local_[a-z0-9]{8,}'
    severity: redact
    description: Local test credential
  - id: BROKEN
    pattern: '(['
    severity: block
  - id: BAD_SEVERITY
    pattern: 'bad_[a-z]+'
    severity: maybe
`
	if err := os.WriteFile(filepath.Join(dir, "community.yaml"), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := s.LoadCustomRulesFromDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != 2 {
		t.Fatalf("loaded rules = %d, want 2", loaded)
	}
	if !strings.Contains(warning.String(), "custom secret rule skipped") {
		t.Fatalf("missing invalid-rule warning: %s", warning.String())
	}
	if strings.Contains(warning.String(), `([`) {
		t.Fatal("warning leaked an invalid regular expression")
	}

	body, err := json.Marshal(map[string]any{
		"before": "acme_ABCDEFGH",
		"after":  "local_abcdefgh",
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.ForceBlock {
		t.Fatal("block-severity custom rule did not force a block")
	}
	if len(result.Findings) != 2 ||
		result.Findings[0].Type != "ACME_BLOCK_TOKEN" ||
		result.Findings[1].Type != "LOCAL_REDACT_TOKEN" {
		t.Fatalf("findings = %+v", result.Findings)
	}
}

func TestCustomBlockSeverityStopsForwardingDecision(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "block.yaml"), []byte(
		"- id: INTERNAL_SECRET\n"+
			"  pattern: 'internal_[A-Z0-9]{8}'\n"+
			"  severity: block\n",
	), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := New(ModeRedact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.LoadCustomRulesFromDir(dir); err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON([]byte(`{"content":"internal_ABCDEFGH"}`))
	if err != nil {
		t.Fatal(err)
	}
	if !result.ForceBlock || result.Mode != ModeRedact {
		t.Fatalf("result = %+v, want forced block in redact mode", result)
	}

	shadow, err := New(ModeShadow, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shadow.LoadCustomRulesFromDir(dir); err != nil {
		t.Fatal(err)
	}
	shadowResult, err := shadow.ScanJSON([]byte(`{"content":"internal_ABCDEFGH"}`))
	if err != nil {
		t.Fatal(err)
	}
	if shadowResult.Modified || shadowResult.ForceBlock {
		t.Fatalf("shadow result = %+v, want passive detection", shadowResult)
	}
	if len(shadowResult.Findings) != 1 || shadowResult.Findings[0].Type != "INTERNAL_SECRET" {
		t.Fatalf("shadow findings = %+v", shadowResult.Findings)
	}
}

func TestParseModeShadow(t *testing.T) {
	mode, err := ParseMode(" SHADOW ")
	if err != nil {
		t.Fatal(err)
	}
	if mode != ModeShadow {
		t.Fatalf("mode = %q", mode)
	}
}

func TestCustomRuleValidationTable(t *testing.T) {
	tests := []struct {
		name    string
		content string
		loaded  int
	}{
		{
			name:    "invalid regexp",
			content: "- id: BAD_REGEX\n  pattern: '(['\n  severity: block\n",
		},
		{
			name:    "empty match",
			content: "- id: EMPTY_MATCH\n  pattern: '^'\n  severity: redact\n",
		},
		{
			name:    "invalid severity",
			content: "- id: BAD_ACTION\n  pattern: 'bad_[a-z]+'\n  severity: warn\n",
		},
		{
			name:    "missing pattern",
			content: "- id: MISSING_PATTERN\n  severity: block\n",
		},
		{
			name:    "valid",
			content: "- id: VALID_RULE\n  pattern: 'valid_[a-z]{4}'\n  severity: redact\n",
			loaded:  1,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte(test.content), 0o600); err != nil {
				t.Fatal(err)
			}
			var warning bytes.Buffer
			s, err := New(ModeRedact, &warning)
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := s.LoadCustomRulesFromDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			if loaded != test.loaded {
				t.Fatalf("loaded = %d, want %d; warnings=%s", loaded, test.loaded, warning.String())
			}
			if test.loaded == 0 && !strings.Contains(warning.String(), "custom secret rule skipped") {
				t.Fatalf("missing validation warning: %s", warning.String())
			}
		})
	}
}
