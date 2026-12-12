package scanner

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"testing"
)

func TestKnownSecretFamiliesAreDetectedAndRedacted(t *testing.T) {
	tests := []struct {
		name     string
		secret   string
		wantType string
	}{
		{"anthropic", "sk-ant-api03-AbCdEf0123456789", TypeAnthropic},
		{"openai-project", "sk-proj-AbCdEf0123456789_ghIJkl", TypeOpenAI},
		{"openai-legacy", "sk-AbCdEf0123456789ghIJkl", TypeOpenAI},
		{"aws", "AKIAZZ7QW3XY4PQR8TST", TypeAWS},
		{"github-pat", "ghp_1234567890abcdefghijklmnopqrstuvwxyz", TypeGitHub},
		{"github-fine-grained", "github_pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz", TypeGitHub},
		{"stripe", "sk_live_AbCdEf0123456789ghIJkl", TypeStripe},
		{"bearer", "Authorization: Bearer abcdefghijklmnopqrstuvwxyz012345", TypeBearer},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var warning bytes.Buffer
			s, err := New(ModeRedact, &warning)
			if err != nil {
				t.Fatal(err)
			}
			body := fmt.Appendf(nil, `{"model":"claude-opus-5-5","content":%q}`, test.secret)
			result, err := s.ScanJSON(body)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Modified {
				t.Fatal("expected body to be modified")
			}
			if bytes.Contains(result.Body, []byte(test.secret)) {
				t.Fatal("secret survived redaction")
			}
			if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
				t.Fatalf("missing %s marker in %s", test.wantType, result.Body)
			}
			if len(result.Findings) != 1 || result.Findings[0].Type != test.wantType || result.Findings[0].Count != 1 {
				t.Fatalf("findings = %+v, want one %s", result.Findings, test.wantType)
			}
			if !json.Valid(result.Body) {
				t.Fatalf("redacted body is not valid JSON: %s", result.Body)
			}
			if !strings.Contains(warning.String(), "SECRET DETECTED") {
				t.Fatal("expected a warning banner")
			}
			if strings.Contains(warning.String(), test.secret) {
				t.Fatal("warning leaked the secret value")
			}
		})
	}
}

func TestBlockModeLeavesBodyUntouchedAndWarns(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeBlock, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{"content":%q}`, secret)
	original := append([]byte(nil), body...)

	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified {
		t.Fatal("block mode must not rewrite the payload")
	}
	if !bytes.Equal(result.Body, original) {
		t.Fatal("block mode changed the payload")
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeAnthropic {
		t.Fatalf("findings = %+v", result.Findings)
	}
	if !strings.Contains(warning.String(), "BLOCKED") {
		t.Fatalf("missing block warning: %s", warning.String())
	}
	if strings.Contains(warning.String(), secret) {
		t.Fatal("warning leaked the secret value")
	}
}

func TestHighEntropyEnvAssignment(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	content := ".env\r\n" +
		"APP_SECRET=vT7qL2mN9xR4cB8kP6wZ1sH5\r\n" +
		"LOW_ENTROPY=aaaaaaaaaaaaaaaaaaaaaaaa\r\n" +
		"API_URL=https://example.com/a/long/path/value\r\n"
	body := fmt.Appendf(nil, `{"messages":[{"role":"user","content":%q}]}`, content)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified {
		t.Fatal("expected high-entropy env value to be redacted")
	}
	if !bytes.Contains(result.Body, []byte("APP_SECRET="+RedactionMarker)) {
		t.Fatalf("env value was not redacted: %s", result.Body)
	}
	if bytes.Contains(result.Body, []byte("LOW_ENTROPY="+RedactionMarker)) {
		t.Fatal("low-entropy value should not be redacted")
	}
	if bytes.Contains(result.Body, []byte("API_URL="+RedactionMarker)) {
		t.Fatal("URL should not be treated as an env secret")
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeEnvValue {
		t.Fatalf("findings = %+v", result.Findings)
	}
	if !json.Valid(result.Body) {
		t.Fatal("redacted env body is not valid JSON")
	}
}

func TestLowerCaseAndMixedCaseEnvAssignments(t *testing.T) {
	secret := "vT7qL2mN9xR4cB8kP6wZ1sH5"
	tests := []struct {
		name       string
		assignment string
	}{
		{"lowercase", "app_secret=" + secret},
		{"mixed-case", "db_Password=" + secret},
		{"export-lowercase", "export app_secret=" + secret},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var warning bytes.Buffer
			s, err := New(ModeRedact, &warning)
			if err != nil {
				t.Fatal(err)
			}
			body := fmt.Appendf(nil, `{"content":%q}`, test.assignment)
			result, err := s.ScanJSON(body)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Modified {
				t.Fatal("expected assignment to be redacted")
			}
			if bytes.Contains(result.Body, []byte(secret)) {
				t.Fatal("secret survived redaction")
			}
			if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
				t.Fatalf("missing env redaction marker: %s", result.Body)
			}
			if len(result.Findings) != 1 || result.Findings[0].Type != TypeEnvValue || result.Findings[0].Count != 1 {
				t.Fatalf("findings = %+v, want one %s", result.Findings, TypeEnvValue)
			}
			if strings.Contains(warning.String(), secret) {
				t.Fatal("warning leaked the secret value")
			}

			var blockWarning bytes.Buffer
			blockScanner, err := New(ModeBlock, &blockWarning)
			if err != nil {
				t.Fatal(err)
			}
			blockResult, err := blockScanner.ScanJSON(body)
			if err != nil {
				t.Fatal(err)
			}
			if blockResult.Modified {
				t.Fatal("block mode must not rewrite the payload")
			}
			if len(blockResult.Findings) != 1 || blockResult.Findings[0].Type != TypeEnvValue {
				t.Fatalf("block findings = %+v, want one %s", blockResult.Findings, TypeEnvValue)
			}
			if !strings.Contains(blockWarning.String(), "BLOCKED") {
				t.Fatal("block mode did not emit a blocked warning")
			}
			if strings.Contains(blockWarning.String(), secret) {
				t.Fatal("block warning leaked the secret value")
			}
		})
	}
}

func TestKnownSecretInEnvIsNotDoubleCounted(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-proj-AbCdEf0123456789_ghIJkl"
	body := fmt.Appendf(nil, `{"content":%q}`, "OPENAI_API_KEY="+secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeOpenAI {
		t.Fatalf("findings = %+v, want only OPENAI_API_KEY", result.Findings)
	}
	if bytes.Count(result.Body, []byte(RedactionMarker)) != 1 {
		t.Fatalf("placeholder was counted as a second secret: %s", result.Body)
	}
}

func TestMultipleOccurrencesAreCounted(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{"a":%q,"b":%q}`, secret, secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Count != 2 {
		t.Fatalf("findings = %+v, want count 2", result.Findings)
	}
	if bytes.Count(result.Body, []byte(RedactionMarker)) != 2 {
		t.Fatalf("expected two markers: %s", result.Body)
	}
}

func TestCleanBodyIsUnchanged(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"messages":[{"role":"user","content":"read main.go"}]}`)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || len(result.Findings) != 0 {
		t.Fatalf("unexpected result: %+v", result)
	}
	if warning.Len() != 0 {
		t.Fatalf("unexpected warning: %s", warning.String())
	}
}

func TestMalformedJSONFallsBackToRawScan(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := []byte("not-json " + secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(secret)) {
		t.Fatalf("raw fallback did not redact: %s", result.Body)
	}
}

func TestTrailingContentCannotBypassRawScan(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := []byte(`{"safe":"ok"} ` + secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(secret)) {
		t.Fatalf("trailing secret was not redacted: %s", result.Body)
	}
}

func TestSecretInJSONKeyIsDetected(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{%q:"value"}`, secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(secret)) {
		t.Fatalf("key secret survived redaction: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatalf("missing key marker: %s", result.Body)
	}
}

func TestShannonEntropy(t *testing.T) {
	cases := []struct {
		value string
		want  float64
	}{
		{"", 0},
		{"aaaa", 0},
		{"ab", 1},
		{"abcd", 2},
	}
	for _, test := range cases {
		if got := ShannonEntropy(test.value); got != test.want {
			t.Fatalf("ShannonEntropy(%q) = %v, want %v", test.value, got, test.want)
		}
	}
}

func TestParseMode(t *testing.T) {
	for _, input := range []string{"redact", " REDACT ", "Block"} {
		if _, err := ParseMode(input); err != nil {
			t.Fatalf("ParseMode(%q): %v", input, err)
		}
	}
	if _, err := ParseMode("allow"); err == nil {
		t.Fatal("expected invalid mode error")
	}
}

func TestDefaultAllowlistSuppressesPublishedExamples(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"access_key":"AKIAIOSFODNN7EXAMPLE","env":"AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}`)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || len(result.Findings) != 0 {
		t.Fatalf("documentation examples were flagged: %+v", result.Findings)
	}
	if !bytes.Equal(result.Body, body) {
		t.Fatalf("documentation examples changed the body: %s", result.Body)
	}
	if warning.Len() != 0 {
		t.Fatalf("unexpected warning: %s", warning.String())
	}
}

func TestCustomAllowlistSuppressesSubstringAndRegex(t *testing.T) {
	var warning bytes.Buffer
	s, err := NewWithOptions(Options{
		Mode:      ModeRedact,
		Warn:      &warning,
		Allowlist: []string{"AKIAZZ7QW3XY4PQR8TST", `re:^sk-ant-fixture-[0-9]+$`},
	})
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"aws":"AKIAZZ7QW3XY4PQR8TST","anthropic":"sk-ant-fixture-123456","github":"ghp_1234567890abcdefghijklmnopqrstuvwxyz"}`)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeGitHub || result.Findings[0].Count != 1 {
		t.Fatalf("findings = %+v, want only GITHUB_TOKEN", result.Findings)
	}
	if !bytes.Contains(result.Body, []byte("AKIAZZ7QW3XY4PQR8TST")) {
		t.Fatalf("allowlisted AWS credential was redacted: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("sk-ant-fixture-123456")) {
		t.Fatalf("allowlisted Anthropic credential was redacted: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatalf("non-allowlisted credential was not redacted: %s", result.Body)
	}
	if strings.Contains(warning.String(), "AWS_ACCESS_KEY_ID") || strings.Contains(warning.String(), "ANTHROPIC_API_KEY") {
		t.Fatalf("allowlisted findings were reported: %s", warning.String())
	}
	if !strings.Contains(warning.String(), "GITHUB_TOKEN") {
		t.Fatalf("missing GitHub warning: %s", warning.String())
	}
}

func TestAllowlistValidationFailsClosed(t *testing.T) {
	tests := [][]string{
		{""},
		{"re:"},
		{"re:[abc"},
	}
	for _, allowlist := range tests {
		if _, err := NewWithOptions(Options{Mode: ModeRedact, Allowlist: allowlist}); err == nil {
			t.Fatalf("NewWithOptions accepted invalid allowlist %q", allowlist)
		}
	}
}

func TestDefaultAllowlistReturnsCopy(t *testing.T) {
	first := DefaultAllowlist()
	if len(first) == 0 {
		t.Fatal("expected built-in documentation examples")
	}
	first[0] = "mutated"
	if DefaultAllowlist()[0] == "mutated" {
		t.Fatal("DefaultAllowlist exposed its backing slice")
	}
}

func TestJSONEscapedBearerAndMultilineEnvDumpAreDetected(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	bearer := "AbCdEf0123456789ghIJklMNopQRst"
	envSecret := "vT7qL2mN9xR4cB8kP6wZ1sH5"
	content := "request header:\r\nAuthorization: Bearer " + bearer +
		"\r\n\r\n.env dump:\r\nexport APP_SECRET=" + envSecret + "\r\nLOG_LEVEL=debug"
	body, err := json.Marshal(map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": content}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(body, []byte(`\r\n`)) {
		t.Fatalf("test body was not JSON-escaped: %s", body)
	}

	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || !json.Valid(result.Body) {
		t.Fatalf("result was not valid modified JSON: %s", result.Body)
	}
	if bytes.Contains(result.Body, []byte(bearer)) || bytes.Contains(result.Body, []byte(envSecret)) {
		t.Fatalf("escaped secret survived redaction: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatalf("bearer header was not detected: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("APP_SECRET="+RedactionMarker)) {
		t.Fatalf("multiline env value was not detected: %s", result.Body)
	}
	if len(result.Findings) != 2 {
		t.Fatalf("findings = %+v, want bearer and env findings", result.Findings)
	}
}

func TestRecursiveEscapedToolArgumentsAreDetected(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "vT7qL2mN9xR4cB8kP6wZ1sH5"
	nestedEnv := "tool output:\nAPP_SECRET=" + secret + "\nstatus=retry"
	serializedTool, err := json.Marshal(map[string]any{
		"type": "tool_use",
		"input": map[string]any{
			"env": nestedEnv,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]any{
		"model": "claude-sonnet",
		"messages": []any{
			map[string]any{"role": "user", "content": string(serializedTool)},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || !json.Valid(result.Body) {
		t.Fatalf("redacted nested payload is invalid: %s", result.Body)
	}
	if bytes.Contains(result.Body, []byte(secret)) {
		t.Fatal("secret survived recursive escaped scanning")
	}
	if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatalf("missing env marker: %s", result.Body)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeEnvValue {
		t.Fatalf("findings = %+v", result.Findings)
	}

	block, err := New(ModeBlock, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	blockResult, err := block.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if blockResult.Modified || len(blockResult.Findings) != 1 || blockResult.Findings[0].Type != TypeEnvValue {
		t.Fatalf("block result = %+v", blockResult)
	}
}

func TestHighEntropyGitSHAAndUUIDDoNotTriggerUnlessKeyIsSensitive(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	sha := strings.Repeat("a", 40)
	uuid := "123e4567-e89b-12d3-a456-426614174000"
	content := "GIT_COMMIT_SHA=" + sha + "\n" +
		"TRACE_ID=" + uuid + "\n" +
		"API_KEY=" + uuid
	body := fmt.Appendf(nil, `{"content":%q}`, content)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified {
		t.Fatal("secret-like API_KEY UUID should be detected")
	}
	if !bytes.Contains(result.Body, []byte("GIT_COMMIT_SHA="+sha)) {
		t.Fatalf("Git SHA was redacted: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("TRACE_ID="+uuid)) {
		t.Fatalf("UUID trace ID was redacted: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("API_KEY="+RedactionMarker)) {
		t.Fatalf("secret-like key was not redacted: %s", result.Body)
	}
	if len(result.Findings) != 1 || result.Findings[0].Count != 1 {
		t.Fatalf("findings = %+v", result.Findings)
	}
}

func TestOversizedPayloadUsesRawByteScanner(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := append([]byte(`{"content":"`+secret+` `), bytes.Repeat([]byte("a"), maxDecodedPayloadBytes+16)...)
	body = append(body, []byte(`"}`)...)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) <= maxDecodedPayloadBytes {
		t.Fatal("test payload did not cross the raw-scan threshold")
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(secret)) {
		t.Fatal("oversized payload secret survived raw scanning")
	}
	if !json.Valid(result.Body) {
		t.Fatal("raw byte redaction produced invalid JSON")
	}
}

func TestBase64WrappedCredentialsAreDetectedWithoutChangingBenignData(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	encoded := base64.StdEncoding.EncodeToString([]byte("Authorization: Bearer " + secret))
	doubleEncoded := base64.StdEncoding.EncodeToString([]byte(encoded))
	benign := base64.StdEncoding.EncodeToString([]byte("hello from a harmless code comment"))

	body, err := json.Marshal(map[string]any{
		"encoded_header": encoded,
		"nested":         doubleEncoded,
		"benign":         benign,
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || !json.Valid(result.Body) {
		t.Fatalf("result was not valid modified JSON: %s", result.Body)
	}
	if bytes.Contains(result.Body, []byte(encoded)) || bytes.Contains(result.Body, []byte(doubleEncoded)) {
		t.Fatalf("encoded credential survived: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte(benign)) {
		t.Fatalf("benign base64 data was changed: %s", result.Body)
	}
	if bytes.Count(result.Body, []byte(RedactionMarker)) != 2 {
		t.Fatalf("expected two encoded-secret markers: %s", result.Body)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != TypeAnthropic || result.Findings[0].Count != 2 {
		t.Fatalf("findings = %+v, want two encoded Anthropic keys", result.Findings)
	}
}

func TestSensitiveURLQueryValuesAreDetected(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	token := "R9fK2mQ7xV4cN8sL1pZ6wT3y"
	urlValue := "https://example.test/callback?access_token=" + token + "&safe=next_page"

	body, err := json.Marshal(map[string]any{"content": urlValue})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(token)) {
		t.Fatalf("URL query credential survived: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatalf("missing query redaction marker: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("safe=next_page")) {
		t.Fatalf("non-sensitive query parameter changed: %s", result.Body)
	}

	textResult := s.ScanText("?api_key=" + token + "&limit=10")
	if !textResult.Modified || strings.Contains(string(textResult.Body), token) {
		t.Fatalf("ScanText did not redact query credential: %s", textResult.Body)
	}
	if !strings.Contains(string(textResult.Body), "limit=10") {
		t.Fatalf("ScanText changed benign query parameter: %s", textResult.Body)
	}
}

func TestCommonGoAndTypeScriptSnippetsDoNotTrigger(t *testing.T) {
	var warning bytes.Buffer
	s, err := New(ModeRedact, &warning)
	if err != nil {
		t.Fatal(err)
	}
	content := `
package main

import (
    "encoding/base64"
    "net/http"
)

func request(r *http.Request, token string) {
    r.Header.Set("Authorization", "Bearer "+token)
    url := "https://api.example.test/v1/items?limit=100&cursor=next_page"
    data := base64.StdEncoding.EncodeToString([]byte("hello world"))
    _ = url
    _ = data
}
`
	content += `
const headers = { Authorization: ` + "`Bearer ${process.env.API_TOKEN}`" + ` };
const endpoint = "https://api.example.test/v1/items?limit=100&cursor=next_page";
const encoded = Buffer.from("hello world").toString("base64");
`
	body, err := json.Marshal(map[string]any{
		"messages": []any{map[string]any{"role": "user", "content": content}},
	})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Modified || len(result.Findings) != 0 {
		t.Fatalf("common source snippets triggered findings: %+v\n%s", result.Findings, result.Body)
	}
	if !bytes.Equal(result.Body, body) {
		t.Fatal("clean source snippets changed during scanning")
	}
	if warning.Len() != 0 {
		t.Fatalf("unexpected warning: %s", warning.String())
	}
}

func TestPolicyOverrideAppliesModeAllowlistAndOrgPatterns(t *testing.T) {
	warning := &bytes.Buffer{}
	s, err := New(ModeRedact, warning)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"org":"acme_ABCDEFGHIJKLMNOPQRST","key":"sk-ant-api03-AbCdEf0123456789"}`)

	if err := s.SetPolicyOverride(PolicyOverride{
		Mode:      ModeBlock,
		Allowlist: []string{"AbCdEf0123456789"},
		Rules:     []RuleSpec{{Type: "ACME_TOKEN", Pattern: `acme_[A-Za-z0-9]{16,}`}},
	}); err != nil {
		t.Fatal(err)
	}
	if s.Mode() != ModeBlock {
		t.Fatalf("mode = %q", s.Mode())
	}
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if result.Mode != ModeBlock {
		t.Fatalf("result mode = %q", result.Mode)
	}
	if result.Modified {
		t.Fatal("block-mode scan must not rewrite the body")
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != "ACME_TOKEN" || result.Findings[0].Count != 1 {
		t.Fatalf("findings = %+v", result.Findings)
	}
	if bytes.Contains(result.Body, []byte(RedactionMarker)) {
		t.Fatal("block mode must leave the body intact")
	}

	if err := s.SetPolicyOverride(PolicyOverride{}); err != nil {
		t.Fatal(err)
	}
	if s.Mode() != ModeRedact {
		t.Fatalf("cleared mode = %q", s.Mode())
	}
	cleared, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(cleared.Findings) != 1 || cleared.Findings[0].Type != TypeAnthropic {
		t.Fatalf("cleared findings = %+v", cleared.Findings)
	}
	if strings.Contains(string(cleared.Body), "sk-ant-api03-AbCdEf0123456789") {
		t.Fatal("cleared allowlist did not restore detection")
	}
}

func TestPolicyOverrideOrgRulePrecedesBearer(t *testing.T) {
	s, err := New(ModeRedact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicyOverride(PolicyOverride{
		Rules: []RuleSpec{{Type: "ACME_TOKEN", Pattern: `acme_[A-Za-z0-9]{16,}`}},
	}); err != nil {
		t.Fatal(err)
	}
	result, err := s.ScanJSON([]byte(`{"header":"Bearer acme_ABCDEFGHIJKLMNOPQRST"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != "ACME_TOKEN" {
		t.Fatalf("findings = %+v", result.Findings)
	}
}

func TestInvalidPolicyOverrideLeavesPreviousPolicyActive(t *testing.T) {
	s, err := New(ModeRedact, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicyOverride(PolicyOverride{
		Mode:  ModeBlock,
		Rules: []RuleSpec{{Type: "ACME_TOKEN", Pattern: `acme_[A-Za-z0-9]{16,}`}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetPolicyOverride(PolicyOverride{
		Mode:  ModeRedact,
		Rules: []RuleSpec{{Type: "BROKEN", Pattern: `([`}},
	}); err == nil {
		t.Fatal("invalid org pattern was accepted")
	}
	if s.Mode() != ModeBlock {
		t.Fatalf("mode changed after invalid override: %q", s.Mode())
	}
	result, err := s.ScanJSON([]byte(`{"org":"acme_ABCDEFGHIJKLMNOPQRST"}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Findings) != 1 || result.Findings[0].Type != "ACME_TOKEN" {
		t.Fatalf("previous org rule lost: %+v", result.Findings)
	}

	if err := s.SetPolicyOverride(PolicyOverride{
		Rules: []RuleSpec{{Type: "bad type with spaces", Pattern: `x`}},
	}); err == nil {
		t.Fatal("unsafe finding type was accepted")
	}
}

func TestPolicyOverrideLockedModeEscalatesFromShadow(t *testing.T) {
	s, err := NewWithOptions(Options{Mode: ModeShadow})
	if err != nil {
		t.Fatal(err)
	}

	// An extension-style override must not disturb a deliberate shadow run.
	if err := s.SetPolicyOverride(PolicyOverride{Mode: ModeBlock}); err != nil {
		t.Fatal(err)
	}
	if got := s.Mode(); got != ModeShadow {
		t.Fatalf("unlocked override changed the shadow mode to %s", got)
	}

	// The cloud Policy Lock may tighten even a shadow scanner.
	if err := s.SetPolicyOverride(PolicyOverride{Mode: ModeBlock, Locked: true}); err != nil {
		t.Fatal(err)
	}
	if got := s.Mode(); got != ModeBlock {
		t.Fatalf("locked override left the scanner in %s mode, want block", got)
	}
}

func TestRedactionMarkerIsStableAndTypeFree(t *testing.T) {
	if RedactionMarker != "[REDACTED_BY_KFUSE]" {
		t.Fatalf("RedactionMarker = %q", RedactionMarker)
	}
}

func TestAdditionalSecretPrefixesAreRedacted(t *testing.T) {
	tests := []struct {
		name     string
		secret   string
		wantType string
	}{
		{"stripe-test", "sk_test_AbCdEf0123456789ghIJkl", TypeStripe},
		{"stripe-restricted", "rk_live_AbCdEf0123456789ghIJkl", TypeStripe},
		{"replicate", "re_AbCdEf0123456789ghIJklMNop", TypeReplicate},
		{"gitlab", "glpat-AbCdEf0123456789ghIJ", TypeGitLab},
		{"google", "AIzaSyAbCdEf0123456789ghIJklMNopQRstuv", TypeGoogle},
		{"slack", "xoxb-1234567890-abcdefghijkl", TypeSlack},
		{"npm", "npm_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", TypeNPM},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			s, err := New(ModeRedact, io.Discard)
			if err != nil {
				t.Fatal(err)
			}
			body := fmt.Appendf(nil, `{"tool":"output","content":%q}`, "found "+test.secret)
			result, err := s.ScanJSON(body)
			if err != nil {
				t.Fatal(err)
			}
			if !result.Modified || bytes.Contains(result.Body, []byte(test.secret)) {
				t.Fatalf("secret survived redaction: %s", result.Body)
			}
			if !bytes.Contains(result.Body, []byte(RedactionMarker)) {
				t.Fatalf("missing redaction marker: %s", result.Body)
			}
			if len(result.Findings) != 1 || result.Findings[0].Type != test.wantType {
				t.Fatalf("findings = %+v, want one %s", result.Findings, test.wantType)
			}
		})
	}
}

func TestToolResultContentIsRedactedInPlace(t *testing.T) {
	// This mirrors what the proxy forwards after Read, Grep, or Bash runs:
	// tool_result strings are ordinary JSON string values and must be scanned.
	s, err := New(ModeRedact, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	secret := "sk-ant-api03-AbCdEf0123456789"
	body := fmt.Appendf(nil, `{"messages":[{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":%q}]}]}`,
		"grep hit .env:12: API_KEY="+secret)
	result, err := s.ScanJSON(body)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Modified || bytes.Contains(result.Body, []byte(secret)) {
		t.Fatalf("tool_result secret survived: %s", result.Body)
	}
	if !bytes.Contains(result.Body, []byte("API_KEY="+RedactionMarker)) {
		t.Fatalf("tool_result content was not redacted in place: %s", result.Body)
	}
	if !json.Valid(result.Body) {
		t.Fatalf("redacted tool_result body is invalid JSON: %s", result.Body)
	}
}
