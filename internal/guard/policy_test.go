package guard

import (
	"encoding/json"
	"strings"
	"testing"
)

func denyPathPolicy() Policy {
	return Policy{
		Enabled:   true,
		DenyPaths: []string{".env", ".kfuse.yaml", ".github/workflows/", ".git/"},
	}
}

func evaluateFields(t *testing.T, tool string, fields map[string]string) (bool, string) {
	t.Helper()
	payload, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return denyPathPolicy().Evaluate(tool, string(payload))
}

func TestDenyPathsCoversFileReadSearchAndListTools(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input map[string]string
		rule  string
	}{
		{"read env", "Read", map[string]string{"file_path": ".env"}, RuleProtectedPath},
		{"read env path field", "Read", map[string]string{"path": ".env"}, RuleProtectedPath},
		{"read env variant", "Read", map[string]string{"file_path": ".env.local"}, RuleProtectedPath},
		{"read workflow", "Read", map[string]string{"file_path": ".github/workflows/deploy.yml"}, RuleProtectedPath},
		{"read nested env", "read_file", map[string]string{"file_path": "app/.env"}, RuleProtectedPath},
		{"edit env", "Edit", map[string]string{"file_path": ".env", "old_string": "a", "new_string": "b"}, RuleProtectedPath},
		{"write env", "Write", map[string]string{"file_path": ".env", "content": "x"}, RuleProtectedPath},
		{"multiedit env", "MultiEdit", map[string]string{"file_path": ".env"}, RuleProtectedPath},
		{"grep in env", "Grep", map[string]string{"pattern": "API_KEY", "path": ".env"}, RuleProtectedPath},
		{"grep in git dir", "Grep", map[string]string{"pattern": "TODO", "path": ".git"}, RuleProtectedPath},
		{"grep glob targeting env", "Grep", map[string]string{"pattern": "TODO", "glob": "**/.env*"}, RuleProtectedPath},
		{"grep sensitive broad", "Grep", map[string]string{"pattern": "API_KEY"}, RuleProtectedPath},
		{"grep sensitive dot", "Grep", map[string]string{"pattern": "sk-ant-", "path": "."}, RuleProtectedPath},
		{"grep password broad", "Grep", map[string]string{"pattern": "password"}, RuleProtectedPath},
		{"glob env pattern", "Glob", map[string]string{"pattern": ".env*"}, RuleProtectedPath},
		{"glob env pattern path", "Glob", map[string]string{"pattern": "**/.env*", "path": "src"}, RuleProtectedPath},
		{"ls env", "LS", map[string]string{"path": ".env"}, RuleProtectedPath},
		{"search files env glob", "search_files", map[string]string{"pattern": "*.env"}, RuleProtectedPath},
		{"read source", "Read", map[string]string{"file_path": "internal/proxy/server.go"}, ""},
		{"grep normal code", "Grep", map[string]string{"pattern": "func main", "path": "."}, ""},
		{"grep token narrow", "Grep", map[string]string{"pattern": "token", "path": "internal/auth"}, ""},
		{"glob go files", "Glob", map[string]string{"pattern": "**/*.go"}, ""},
		{"ls workspace", "LS", map[string]string{"path": "."}, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, rule := evaluateFields(t, tc.tool, tc.input)
			if tc.rule == "" {
				if !allowed {
					t.Fatalf("unexpectedly denied as %s", rule)
				}
				return
			}
			if allowed || rule != tc.rule {
				t.Fatalf("allowed=%t rule=%q, want %q", allowed, rule, tc.rule)
			}
		})
	}
}

func TestShellCannotBypassDenyPaths(t *testing.T) {
	tests := []struct {
		name    string
		command string
		rule    string
	}{
		{"cat env", `cat .env`, RuleProtectedPath},
		{"head env", `head -n 5 .env`, RuleProtectedPath},
		{"tail env", `tail -n 5 .env`, RuleProtectedPath},
		{"grep env", `grep API_KEY .env`, RuleProtectedPath},
		{"rg env", `rg API_KEY .env`, RuleProtectedPath},
		{"find env", `find . -name "*.env"`, RuleProtectedPath},
		{"type env", `type .env`, RuleProtectedPath},
		{"get content", `Get-Content .env`, RuleProtectedPath},
		{"get content path flag", `Get-Content -Path .env`, RuleProtectedPath},
		{"base64 env", `base64 .env`, RuleProtectedPath},
		{"input redirect", `cat < .env`, RuleProtectedPath},
		{"attached input redirect", `cat 0<.env`, RuleProtectedPath},
		{"output redirect", `cat .env > out.txt`, RuleProtectedPath},
		{"quoted env", `cat ".env"`, RuleProtectedPath},
		{"relative env", `cat ./.env`, RuleProtectedPath},
		{"env variant", `cat .env.production`, RuleProtectedPath},
		{"glob question mark", `cat .e?v`, RuleProtectedPath},
		{"glob character class", `cat .e[n]v`, RuleProtectedPath},
		{"extra whitespace", "  cat \t .env  ", RuleProtectedPath},
		{"nested bash", `bash -lc "cat .env"`, RuleProtectedPath},
		{"nested rm", `bash -c "rm -rf /"`, RuleDestructiveCommand},
		{"nested bash wildcard", `bash -c "cat .e?v"`, RuleProtectedPath},
		{"nested bash include", `bash -c "grep --include=*.env KEY ."`, RuleProtectedPath},
		{"windows cmd", `cmd /c "type .env"`, RuleProtectedPath},
		{"env word split", `cat$IFS.env`, RuleUnparseableShell},
		{"sensitive recursive grep", `grep -rn "sk-ant" .`, RuleProtectedPath},
		{"grep include env", `grep -r --include="*.env" KEY .`, RuleProtectedPath},
		{"rg attached glob", `rg -g"*.env" KEY .`, RuleProtectedPath},
		{"grep attached file", `grep -f.env .`, RuleProtectedPath},
		{"find delete", `find . -delete`, RuleDestructiveShell},
		{"find env delete", `find . -name "*.env" -delete`, RuleDestructiveShell},
		{"find exec rm", `find . -exec rm -rf {} +`, RuleDestructiveShell},
		{"xargs rm", `echo x | xargs rm -rf ../../y`, RuleDestructiveCommand},
		{"powershell wrapped", `powershell -Command "Remove-Item -Recurse -Force ../outside"`, RuleDestructiveCommand},
		{"git show env", `git show HEAD:.env`, RuleProtectedPath},
		{"safe commit message", `git commit -m "document .env handling"`, ""},
		{"safe echo", `echo "hello .env world"`, ""},
		{"safe cat", `cat README.md`, ""},
		{"safe grep", `grep -rn "func main" ./internal`, ""},
		{"safe find", `find . -name "*.go"`, ""},
		{"safe test", `go test ./...`, ""},
		{"safe git", `git status`, ""},
		{"safe python print", `python -c "print('hello world')"`, ""},
		{"safe node print", `node -e "console.log('hello world')"`, ""},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			allowed, rule := denyPathPolicy().Evaluate("Bash", string(payload))
			if tc.rule == "" {
				if !allowed {
					t.Fatalf("safe command denied as %s", rule)
				}
				return
			}
			if allowed || rule != tc.rule {
				t.Fatalf("allowed=%t rule=%q, want %q", allowed, rule, tc.rule)
			}
		})
	}
}

func TestInlineInterpreterCannotBypassDenyPaths(t *testing.T) {
	tests := []struct {
		name    string
		command string
	}{
		{"python open env", `python -c "import os; print(open('.env').read())"`},
		{"python open env mode", `python -c "open('.env', 'r').read()"`},
		{"python3 open env", `python3 -c "open('.env', 'r').read()"`},
		{"node readFileSync env", `node -e "require('fs').readFileSync('.env')"`},
		{"node readFileSync spaced", `node -e "require('fs').readFileSync('.env', 'utf8')"`},
		{"ruby read env", `ruby -e "puts File.read('.env')"`},
		{"perl read env", `perl -e "print do { local $/; open my $f, '<', '.env'; <$f> }"`},
		{"php read env", `php -r "echo file_get_contents('.env');"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			payload, err := json.Marshal(map[string]string{"command": tc.command})
			if err != nil {
				t.Fatal(err)
			}
			allowed, rule := denyPathPolicy().Evaluate("Bash", string(payload))
			if allowed || rule != RuleProtectedPath {
				t.Fatalf("allowed=%t rule=%q, want %q", allowed, rule, RuleProtectedPath)
			}
		})
	}
}

func TestDenyShellIgnoresWhitespaceAndQuotes(t *testing.T) {
	policy := Policy{Enabled: true, DenyShell: []string{"docker   rm"}, DenyPaths: []string{".env"}}
	for _, command := range []string{
		"docker\trm container",
		"docker   rm container",
		`docker "rm" container`,
		`DOCKER RM container`,
	} {
		payload, err := json.Marshal(map[string]string{"command": command})
		if err != nil {
			t.Fatal(err)
		}
		allowed, rule := policy.Evaluate("Bash", string(payload))
		if allowed || rule != RuleDestructiveShell {
			t.Fatalf("%q allowed=%t rule=%q", command, allowed, rule)
		}
	}
}

func TestSearchInputsMustBeParseable(t *testing.T) {
	allowed, rule := denyPathPolicy().Evaluate("Grep", `{not json`)
	if allowed || rule != RuleUnparseableShell {
		t.Fatalf("allowed=%t rule=%q", allowed, rule)
	}
}

func TestDenyPathsDefaultsProtectSearchTools(t *testing.T) {
	policy := Policy{Enabled: true}.Resolved()
	for _, tool := range []string{"Read", "Grep", "Glob", "LS"} {
		payload, err := json.Marshal(map[string]string{
			"file_path": ".github/workflows/deploy.yml",
			"path":      ".github/workflows/deploy.yml",
			"pattern":   ".github/workflows/deploy.yml",
			"glob":      ".github/workflows/deploy.yml",
		})
		if err != nil {
			t.Fatal(err)
		}
		allowed, rule := policy.Evaluate(tool, string(payload))
		if allowed || rule != RuleProtectedPath {
			t.Fatalf("%s allowed=%t rule=%q", tool, allowed, rule)
		}
	}
}

func TestSearchPatternKeepsOrdinaryWordsAllowed(t *testing.T) {
	// "risk-" and "disk-" contain "sk-" but must not be mistaken for a
	// credential prefix hunt.
	for _, pattern := range []string{"risk-", "disk-", "task-", "monkey"} {
		payload, err := json.Marshal(map[string]string{"pattern": pattern, "path": "."})
		if err != nil {
			t.Fatal(err)
		}
		allowed, rule := denyPathPolicy().Evaluate("Grep", string(payload))
		if !allowed {
			t.Fatalf("%q denied as %s", pattern, rule)
		}
	}
}

func TestSensitiveSearchMarkersAreRecognized(t *testing.T) {
	for _, pattern := range []string{
		"sk_live_abc", "sk_test_abc", "sk-proj-abc", "sk-ant-abc", "re_abcdefghijk",
		"ghp_abcdefghij", "AKIAABCDEFGHIJKLMNOP", "API_KEY", "access-token",
		"client_secret", "password", ".env.local", "id_rsa", ".pem",
		"akia[0-9a-z]{8,}", "BEGIN RSA PRIVATE KEY", "API KEY", "auth token",
	} {
		if !sensitiveSearchPattern.MatchString(pattern) {
			t.Fatalf("%q was not recognized as sensitive", pattern)
		}
	}
}

func TestPathDeniedMatchesDotfileVariants(t *testing.T) {
	rules := []string{".env"}
	for _, path := range []string{".env", ".env.local", ".envrc", "app/.env", `app\.env`, ".ENV"} {
		if !pathDenied(path, rules) {
			t.Fatalf("%q was not denied", path)
		}
	}
	for _, path := range []string{"env", ".gitignore", "app/environment.go"} {
		if pathDenied(path, rules) {
			t.Fatalf("%q was unexpectedly denied", path)
		}
	}
}

func TestArgTargetsDeniedRecognizesGlobs(t *testing.T) {
	rules := []string{".env", ".github/workflows/"}
	for _, arg := range []string{"*.env", ".env*", "**/.env", "Get-Content(.env)", "deploy/.github/workflows/ci.yml", ".e?v", ".e[n]v"} {
		if !argTargetsDenied(arg, rules) {
			t.Fatalf("%q was not denied", arg)
		}
	}
	for _, arg := range []string{"*.go", "improve.env", "environment.go"} {
		if argTargetsDenied(arg, rules) {
			t.Fatalf("%q was unexpectedly denied", arg)
		}
	}
}

func TestClineNativeFileToolsProtectDenyPaths(t *testing.T) {
	tests := []struct {
		name  string
		tool  string
		input map[string]string
		rule  string
	}{
		{"write_to_file env", "write_to_file", map[string]string{"path": ".env", "content": "x"}, RuleProtectedPath},
		{"write_to_file workflow", "write_to_file", map[string]string{"path": ".github/workflows/deploy.yml", "content": "x"}, RuleProtectedPath},
		{"apply_diff env", "apply_diff", map[string]string{"path": ".env", "diff": "x"}, RuleProtectedPath},
		{"apply_diff git", "apply_diff", map[string]string{"path": ".git/config", "diff": "x"}, RuleProtectedPath},
		{"insert_content env", "insert_content", map[string]string{"path": ".env", "content": "x"}, RuleProtectedPath},
		{"search_and_replace kfuse", "search_and_replace", map[string]string{"path": ".kfuse.yaml", "search": "a", "replace": "b"}, RuleProtectedPath},
		{"list definitions env", "list_code_definition_names", map[string]string{"path": ".env"}, RuleProtectedPath},
		{"write_to_file source", "write_to_file", map[string]string{"path": "src/app.ts", "content": "x"}, ""},
		{"apply_diff source", "apply_diff", map[string]string{"path": "src/app.ts", "diff": "x"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, rule := evaluateFields(t, tc.tool, tc.input)
			if tc.rule == "" {
				if !allowed {
					t.Fatalf("unexpectedly denied as %s", rule)
				}
				return
			}
			if allowed || rule != tc.rule {
				t.Fatalf("allowed=%t rule=%q, want %q", allowed, rule, tc.rule)
			}
		})
	}
}

func TestClineSearchFilesInspectsRegexAndFilePattern(t *testing.T) {
	tests := []struct {
		name  string
		input map[string]string
		rule  string
	}{
		{"target env path", map[string]string{"path": ".env", "regex": "TODO"}, RuleProtectedPath},
		{"credential regex broad", map[string]string{"path": ".", "regex": "AKIAABCDEFGHIJKLMNOP"}, RuleProtectedPath},
		{"sensitive word broad", map[string]string{"path": ".", "regex": "token"}, RuleProtectedPath},
		{"env file pattern", map[string]string{"path": ".", "regex": "TODO", "file_pattern": "*.env"}, RuleProtectedPath},
		{"sensitive regex with file pattern", map[string]string{"path": ".", "regex": "token", "file_pattern": "*.go"}, RuleProtectedPath},
		{"ordinary narrow", map[string]string{"path": "internal", "regex": "func main"}, ""},
		{"ordinary broad", map[string]string{"path": ".", "regex": "func main"}, ""},
		{"sensitive narrow", map[string]string{"path": "internal/auth", "regex": "token"}, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			allowed, rule := evaluateFields(t, "search_files", tc.input)
			if tc.rule == "" {
				if !allowed {
					t.Fatalf("unexpectedly denied as %s", rule)
				}
				return
			}
			if allowed || rule != tc.rule {
				t.Fatalf("allowed=%t rule=%q, want %q", allowed, rule, tc.rule)
			}
		})
	}
}

func TestNormalizeWindowsPathSeparators(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{`Remove-Item -Recurse -Force C:\Windows`, `Remove-Item -Recurse -Force C:/Windows`},
		{`rd /s /q ..\outside`, `rd /s /q ../outside`},
		{`del /s /q .\dist\*.map`, `del /s /q ./dist/*.map`},
		{`echo C:\Windows\System32`, `echo C:/Windows/System32`},
		{`echo safe`, `echo safe`},
	}
	for _, tc := range tests {
		if got := normalizeWindowsPathSeparators(tc.in); got != tc.want {
			t.Fatalf("normalizeWindowsPathSeparators(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeShellTextCollapsesQuotesAndSpace(t *testing.T) {
	if got := normalizeShellText(`  RM   "-RF"  `); got != "rm -rf" {
		t.Fatalf("normalizeShellText = %q", got)
	}
	if !strings.Contains(normalizeShellText("git   push\t--force"), "git push --force") {
		t.Fatal("normalized command lost the deny phrase")
	}
}
