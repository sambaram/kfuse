package guard

import (
	"encoding/json"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"
)

const (
	// RuleDestructiveShell is a shell command the policy refuses to forward.
	RuleDestructiveShell = "destructive_shell"
	// RuleProtectedPath is a write or redirect aimed at a denied path.
	RuleProtectedPath = "protected_path"
	// RuleUnparseableShell is a command the tokenizer will not trust.
	RuleUnparseableShell = "unparseable_shell"
	// RuleInputTooLarge is a tool payload over the per-block cap.
	RuleInputTooLarge = "input_too_large"

	maxToolInputBytes = 256 << 10
	maxUnwrapDepth    = 3
)

// Policy is the repo-local tool guard loaded from .kfuse.yaml.
// When Enabled is true and a list is empty, the built-in list is used.
type Policy struct {
	Enabled   bool
	DenyShell []string
	DenyPaths []string
	// WorkspaceRoot bounds destructive file operations. Recursive deletes are
	// blocked unless their resolved target stays strictly inside this root.
	// Empty uses the process working directory.
	WorkspaceRoot string
	// BlockHighImpact turns Tier 3 warnings (git push --force, git reset
	// --hard, DROP TABLE, docker system prune) into denials. False allows
	// them after flagging, so normal builds are never gated.
	BlockHighImpact bool
	// AllowedTools is the team-policy allowlist. Empty permits every tool.
	AllowedTools []string
	// BlockedCommands are team-policy command phrases that abort the stream.
	BlockedCommands []string
	// usingDefaultShell marks a policy whose DenyShell list was filled from
	// DefaultShell, so recognized Windows delete segments can use the
	// context-aware path instead of the phrase fallback.
	usingDefaultShell bool
}

// ToolAllowed reports whether name is on the team allowlist. An empty list
// permits every tool so local guardrails stay in charge.
func (p Policy) ToolAllowed(name string) bool {
	if len(p.AllowedTools) == 0 {
		return true
	}
	name = normalizeToolName(name)
	for _, allowed := range p.AllowedTools {
		if normalizeToolName(allowed) == name {
			return true
		}
	}
	return false
}

// CommandBlocked reports whether input contains a team-policy blocked phrase.
func (p Policy) CommandBlocked(input string) bool {
	lower := strings.ToLower(input)
	for _, blocked := range p.BlockedCommands {
		blocked = strings.ToLower(strings.TrimSpace(blocked))
		if blocked != "" && strings.Contains(lower, blocked) {
			return true
		}
	}
	return false
}

// DefaultPaths are the protected prefixes used when deny_paths is omitted.
func DefaultPaths() []string {
	return append([]string(nil), defaultPaths...)
}

var defaultPaths = []string{".github/workflows/", ".git/", ".kfuse.yaml"}

// DefaultShell is the phrase list used when deny_shell is omitted. Recursive
// rm is context-aware separately; recognized Remove-Item/rd/rmdir/del/erase
// segments also use the context-aware path and skip these phrases. The phrases
// remain a fallback for wrapped or unparseable forms such as
// `iex "Remove-Item -Recurse ..."`.
func DefaultShell() []string {
	return append([]string(nil), defaultShell...)
}

var defaultShell = []string{
	"remove-item -recurse", "remove-item -r",
	"rd /s", "rmdir /s", "del /s",
}

// Resolved fills built-in lists when guardrails are enabled and a list is empty.
func (p Policy) Resolved() Policy {
	if !p.Enabled {
		return p
	}
	if len(p.DenyShell) == 0 {
		p.DenyShell = defaultShell
		p.usingDefaultShell = true
	} else {
		p.usingDefaultShell = false
	}
	if len(p.DenyPaths) == 0 {
		p.DenyPaths = defaultPaths
	}
	return p
}

type toolFields struct {
	Command      string `json:"command"`
	Cmd          string `json:"cmd"`
	FilePath     string `json:"file_path"`
	Path         string `json:"path"`
	TargetFile   string `json:"target_file"`
	NotebookPath string `json:"notebook_path"`
	File         string `json:"file"`
	Filename     string `json:"filename"`
	Glob         string `json:"glob"`
	Pattern      string `json:"pattern"`
	// Regex and FilePattern are the Cline/Roo search_files argument names.
	Regex       string `json:"regex"`
	FilePattern string `json:"file_pattern"`
	Patch       string `json:"patch"`
	Input       string `json:"input"`
}

// Evaluate reports whether a finished tool input may be forwarded.
// ruleID is a stable token. The raw command and path are never returned.
func (p Policy) Evaluate(toolName, inputJSON string) (allowed bool, ruleID string) {
	p = p.Resolved()
	if !p.Enabled {
		return true, ""
	}
	if len(inputJSON) > maxToolInputBytes {
		return false, RuleInputTooLarge
	}

	var fields toolFields
	parsed := json.Unmarshal([]byte(inputJSON), &fields) == nil
	name := normalizeToolName(toolName)

	switch {
	case isFileTool(name):
		if !parsed {
			return false, RuleUnparseableShell
		}
		if allowed, rule := filePathsAllowed(fields, p.DenyPaths); !allowed {
			return false, rule
		}
		if isPatchTool(name) {
			patch := fields.Patch
			if patch == "" {
				patch = fields.Input
			}
			if strings.TrimSpace(patch) == "" {
				return false, RuleUnparseableShell
			}
			for _, candidate := range patchPaths(patch) {
				if pathDenied(candidate, p.DenyPaths) || argTargetsDenied(candidate, p.DenyPaths) {
					return false, RuleProtectedPath
				}
			}
		}
	case isReadTool(name):
		if !parsed {
			return false, RuleUnparseableShell
		}
		return filePathsAllowed(fields, p.DenyPaths)
	case isSearchTool(name):
		return searchAllowed(fields, parsed, p.DenyPaths)
	case isShellTool(name):
		command := fields.Command
		if command == "" {
			command = fields.Cmd
		}
		if !parsed || strings.TrimSpace(command) == "" {
			return false, RuleUnparseableShell
		}
		decision := p.evaluateShell(command)
		if decision.Tier == ShellBlock {
			return false, decision.Rule
		}
		return true, ""
	}
	return true, ""
}

func isShellTool(name string) bool {
	switch name {
	case "bash", "shell", "sh", "zsh", "dash", "cmd", "powershell", "pwsh",
		"terminal", "exec", "execute", "execute_command", "run_command",
		"run_shell_command", "shell_command":
		return true
	default:
		return false
	}
}

// filePathCandidates returns every argument a file or read tool may use to
// name a target file.
func filePathCandidates(fields toolFields) []string {
	return []string{
		fields.FilePath, fields.Path, fields.TargetFile, fields.NotebookPath,
		fields.File, fields.Filename,
	}
}

// filePathsAllowed rejects a file tool whose target names a protected path.
// Glob-style targets (".env*", "*.pem") are matched as well so a wildcard
// cannot be used to reach a denied file.
func filePathsAllowed(fields toolFields, rules []string) (bool, string) {
	for _, candidate := range filePathCandidates(fields) {
		if strings.TrimSpace(candidate) == "" {
			continue
		}
		if hasControlByte(candidate) {
			return false, RuleProtectedPath
		}
		if argTargetsDenied(candidate, rules) {
			return false, RuleProtectedPath
		}
	}
	return true, ""
}

func hasControlByte(value string) bool {
	return strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// searchAllowed enforces deny_paths for search-style tools (Grep, Glob, LS,
// and equivalents). A request that names a denied path, or a glob that reaches
// one, is blocked outright. A broad workspace search is blocked only when its
// pattern is aimed at credentials or protected file names; ordinary code
// searches stay usable, and any secret that still appears in the returned tool
// result is caught by the outbound redaction pass before it reaches upstream.
func searchAllowed(fields toolFields, parsed bool, rules []string) (bool, string) {
	if !parsed {
		return false, RuleUnparseableShell
	}
	if allowed, rule := filePathsAllowed(fields, rules); !allowed {
		return false, rule
	}
	// Cline's search_files uses "regex" and "file_pattern" rather than
	// "pattern" and "glob"; map both shapes onto the same checks.
	pattern := fields.Pattern
	if pattern == "" {
		pattern = fields.Regex
	}
	glob := fields.Glob
	if glob == "" {
		glob = fields.FilePattern
	}
	// An include filter or query that directly names a denied file is a
	// targeted read, not a broad search.
	if argTargetsDenied(glob, rules) || argTargetsDenied(pattern, rules) {
		return false, RuleProtectedPath
	}
	if !broadSearchScope(fields.Path) && !searchIsFilesystemWalk(pattern, glob) {
		return true, ""
	}
	if sensitiveSearchPattern.MatchString(pattern) || sensitiveSearchPattern.MatchString(glob) {
		return false, RuleProtectedPath
	}
	return true, ""
}

// searchIsFilesystemWalk reports whether a search tool enumerates files by a
// path or glob only (Glob, LS) instead of taking a content pattern first.
func searchIsFilesystemWalk(pattern, glob string) bool {
	pattern = strings.TrimSpace(pattern)
	return (pattern == "" || strings.ContainsAny(pattern, "*?[]")) && strings.TrimSpace(glob) == ""
}

// broadSearchScope reports whether a search target is the workspace root, a
// filesystem root, or a parent directory. Such a request can reach every file,
// including protected ones.
func broadSearchScope(raw string) bool {
	trimmed := strings.Trim(strings.TrimSpace(raw), `"'`)
	if trimmed == "" {
		return true
	}
	normalized := normalizePath(trimmed)
	if normalized == "" || normalized == "." || normalized == ".." {
		return true
	}
	if strings.HasPrefix(normalized, "../") || strings.Contains(normalized, "/../") {
		return true
	}
	if !filepath.IsAbs(trimmed) {
		return false
	}
	cwd, err := os.Getwd()
	if err != nil {
		// Fail closed: without a workspace root we cannot prove the search is
		// narrower than the whole tree.
		return true
	}
	cleaned := filepath.Clean(trimmed)
	if cleaned == filepath.Clean(cwd) || filepath.Dir(cleaned) == cleaned {
		return true
	}
	return false
}

// sensitiveSearchPattern recognizes queries that hunt for credentials or for
// protected file names. A broad search with one of these patterns is the moral
// equivalent of reading a denied file, so it is refused before execution.
var sensitiveSearchPattern = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])(?:` +
	`sk[-_]|gh[pousr]_|github_pat_|glpat-|xox[baprs]-|npm_|re_|` +
	`akia|asia|aiza|` +
	`-----begin|api[ _-]?key|access[ _-]?key|secret[ _-]?key|client[ _-]?secret|private[ _-]?key|` +
	`auth[ _-]?token|bearer[ _]|` +
	`\.env|\.npmrc|\.netrc|id_rsa|\.pem|\.p12|\.pfx|\.kfuse\.yaml|` +
	`tokens?(?:$|[^a-z0-9])|secrets?(?:$|[^a-z0-9])|passwords?(?:$|[^a-z0-9])|` +
	`passwds?(?:$|[^a-z0-9])|credentials?(?:$|[^a-z0-9])` +
	`)`)

func normalizeToolName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	return strings.ReplaceAll(name, "-", "_")
}

func isFileTool(name string) bool {
	switch name {
	case "write", "write_file", "write_to_file", "create_file", "edit", "edit_file", "multiedit", "multi_edit",
		"notebookedit", "notebook_edit", "search_replace", "search_and_replace", "str_replace_editor",
		"replace_in_file", "apply_patch", "apply_diff", "insert_content":
		return true
	default:
		return false
	}
}

// isReadTool recognizes tools that surface file content without mutating it.
// deny_paths must cover them exactly like writes, otherwise a read tool can
// hand a protected file straight to the model.
func isReadTool(name string) bool {
	switch name {
	case "read", "read_file", "readfile", "read_text_file", "read_multiple_files",
		"view", "view_file", "open_file", "cat", "notebookread", "notebook_read",
		"list_code_definition_names":
		return true
	default:
		return false
	}
}

// isSearchTool recognizes pattern and directory-search tools. Their inputs use
// path, glob, and pattern fields, so each of those must be inspected before
// the tool call reaches the agent.
func isSearchTool(name string) bool {
	switch name {
	case "grep", "rg", "ripgrep", "search", "search_files", "search_file",
		"search_codebase", "search_workspace", "file_search", "grep_search",
		"codebase_search", "semantic_search", "find", "find_files",
		"glob", "ls", "list", "list_dir", "list_directory", "list_files",
		"directory_tree":
		return true
	default:
		return false
	}
}

func isPatchTool(name string) bool {
	return name == "apply_patch"
}

func patchPaths(patch string) []string {
	var paths []string
	for _, line := range strings.Split(patch, "\n") {
		line = strings.TrimSpace(line)
		for _, prefix := range []string{
			"*** Add File:", "*** Update File:", "*** Delete File:", "*** Move to:",
		} {
			if strings.HasPrefix(line, prefix) {
				if candidate := strings.TrimSpace(strings.TrimPrefix(line, prefix)); candidate != "" {
					paths = append(paths, candidate)
				}
			}
		}
	}
	return paths
}

// isDefaultWindowsPhrase reports whether phrase is one of the built-in
// Windows recursive-delete fallbacks. These are skipped for a segment that the
// context-aware Windows delete parser recognizes.
func isDefaultWindowsPhrase(phrase string) bool {
	switch phrase {
	case "remove-item -recurse", "remove-item -r", "rd /s", "rmdir /s", "del /s":
		return true
	default:
		return false
	}
}

// normalizeShellText lowercases a command fragment and collapses whitespace
// and quote characters so deny_shell phrases cannot be hidden behind quoting
// or extra spaces.
func normalizeShellText(value string) string {
	replacer := strings.NewReplacer(`"`, " ", `'`, " ", "`", " ")
	value = replacer.Replace(strings.ToLower(value))
	return strings.Join(strings.Fields(value), " ")
}

// shellSearchDenied refuses a recursive shell search (grep/rg/findstr) that
// looks for credentials while pointed at the whole workspace. A narrower
// target stays allowed: the outbound redaction pass still scrubs any secret
// that appears in its output.
func shellSearchDenied(words []string) (bool, string) {
	if len(words) == 0 {
		return false, ""
	}
	base := path.Base(strings.ReplaceAll(strings.ToLower(words[0]), `\`, `/`))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "grep", "egrep", "fgrep", "rg", "ag", "ack", "ack-grep", "findstr", "select-string":
	default:
		return false, ""
	}

	pattern := ""
	var targets []string
	args := words[1:]
	for i := 0; i < len(args); i++ {
		arg := strings.Trim(args[i], `"'`)
		switch strings.ToLower(arg) {
		case "-e", "--regexp", "-f", "--file":
			if i+1 < len(args) {
				pattern = strings.Trim(args[i+1], `"'`)
				i++
			}
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			if searchOptionTakesValue(arg) && i+1 < len(args) {
				i++
			}
			continue
		}
		if pattern == "" {
			pattern = arg
			continue
		}
		targets = append(targets, arg)
	}
	if pattern == "" || !sensitiveSearchPattern.MatchString(pattern) {
		return false, ""
	}
	if len(targets) == 0 {
		return true, RuleProtectedPath
	}
	for _, target := range targets {
		if broadSearchScope(target) {
			return true, RuleProtectedPath
		}
	}
	return false, ""
}

// searchOptionTakesValue reports whether a grep/rg-style option consumes the
// next argument, so a flag value is not mistaken for the search pattern.
func searchOptionTakesValue(option string) bool {
	trimmed := strings.TrimLeft(option, "-/")
	switch trimmed {
	case "A", "B", "C", "m", "e", "f", "d", "D", "j", "t", "g":
		return true
	}
	switch strings.ToLower(trimmed) {
	case "after-context", "before-context", "context", "max-count", "regexp",
		"file", "directories", "devices", "type", "glob", "threads",
		"max-depth", "max-columns", "max-columns-preview", "encoding",
		"exclude", "exclude-dir", "include":
		return true
	default:
		return false
	}
}

func hasUnsafeWrapper(words []string) bool {
	for i := 0; i+1 < len(words); i++ {
		if path.Base(strings.ReplaceAll(words[i], `\`, `/`)) != "env" {
			continue
		}
		for j := i + 1; j < len(words) && strings.HasPrefix(words[j], "-"); j++ {
			if words[j] == "-S" || words[j] == "--split-string" {
				return true
			}
		}
	}
	return false
}

func tokenize(command string) ([]string, error) {
	if strings.ContainsAny(command, "\n\r\x00") ||
		strings.Contains(command, "`") ||
		strings.Contains(command, "$(") ||
		strings.Contains(command, "<(") ||
		strings.Contains(command, ">(") ||
		strings.Contains(strings.ToUpper(command), "$IFS") ||
		strings.Contains(strings.ToUpper(command), "${IFS}") {
		return nil, errUnparseable
	}
	var argv []string
	var b strings.Builder
	inSingle := false
	inDouble := false
	flush := func() {
		if b.Len() == 0 {
			return
		}
		argv = append(argv, b.String())
		b.Reset()
	}
	for i := 0; i < len(command); i++ {
		c := command[i]
		switch {
		case inSingle:
			if c == '\'' {
				inSingle = false
				continue
			}
			b.WriteByte(c)
		case inDouble:
			if c == '\\' && i+1 < len(command) {
				b.WriteByte(command[i+1])
				i++
				continue
			}
			if c == '\\' {
				return nil, errUnparseable
			}
			if c == '"' {
				inDouble = false
				continue
			}
			b.WriteByte(c)
		case c == '\\' && i+1 < len(command):
			b.WriteByte(command[i+1])
			i++
		case c == '\\':
			return nil, errUnparseable
		case c == '\'':
			inSingle = true
		case c == '"':
			inDouble = true
		case c == ' ' || c == '\t':
			flush()
		default:
			if c < 0x20 || c == 0x7f {
				return nil, errUnparseable
			}
			if op, n, ok := operatorAt(command[i:]); ok {
				flush()
				argv = append(argv, op)
				i += n - 1
				continue
			}
			b.WriteByte(c)
		}
	}
	if inSingle || inDouble {
		return nil, errUnparseable
	}
	flush()
	return argv, nil
}

func operatorAt(s string) (string, int, bool) {
	switch {
	case strings.HasPrefix(s, "&&"):
		return "&&", 2, true
	case strings.HasPrefix(s, "||"):
		return "||", 2, true
	case strings.HasPrefix(s, ">>"):
		return ">>", 2, true
	case strings.HasPrefix(s, "<<"):
		return "<<", 2, true
	case strings.HasPrefix(s, "&>>"):
		return "&>>", 3, true
	case strings.HasPrefix(s, "&>"):
		return "&>", 2, true
	case strings.HasPrefix(s, ">"):
		return ">", 1, true
	case strings.HasPrefix(s, "<"):
		return "<", 1, true
	case strings.HasPrefix(s, "|"):
		return "|", 1, true
	case strings.HasPrefix(s, ";"):
		return ";", 1, true
	default:
		return "", 0, false
	}
}

// commandSegments splits a shell command on unquoted &&, ||, ;, and |.
// Operators inside quotes stay in their segment. An empty segment, such as
// a leading, doubled, or trailing operator, is malformed.
func commandSegments(command string) ([]string, error) {
	argv, err := tokenize(command)
	if err != nil {
		return nil, err
	}
	var segments []string
	var cur []string
	flush := func() error {
		if len(cur) == 0 {
			return errUnparseable
		}
		segments = append(segments, strings.Join(cur, " "))
		cur = nil
		return nil
	}
	sawOperator := false
	for _, token := range argv {
		if token == "&&" || token == "||" || token == ";" || token == "|" {
			sawOperator = true
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		cur = append(cur, token)
	}
	if len(cur) == 0 {
		if sawOperator || len(segments) == 0 {
			return nil, errUnparseable
		}
		return segments, nil
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return segments, nil
}

// segmentWordsDenied rejects a token list that names a protected file. Flags
// are inspected for an attached value so "--include=*.env" and "-f.env" do not
// hide a denied target. Inline interpreter programs (python -c, node -e, and
// the other code flags) are scanned even when the program text has spaces.
func segmentWordsDenied(words []string, rules []string) bool {
	if inlineInterpreterDenied(words, rules) {
		return true
	}
	for _, word := range words {
		switch word {
		case "&&", "||", ";", "|", ">", ">>", "<", "<<", "&>", "&>>":
			continue
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			if flagTargetsDenied(word, rules) {
				return true
			}
			continue
		}
		if argTargetsDenied(word, rules) {
			return true
		}
	}
	return false
}

func inlineInterpreterEscapeDenied(words []string) bool {
	if len(words) == 0 {
		return false
	}
	letter, ok := inlineCodeLetter(commandBase(words[0]))
	if !ok {
		return false
	}
	for i := 1; i < len(words); i++ {
		word := words[i]
		if word == "--" {
			return false
		}
		code, next, matched := takeInlineCode(word, letter)
		if !matched {
			continue
		}
		if next {
			if i+1 >= len(words) {
				return false
			}
			code = words[i+1]
			i++
		}
		if inlineCodeEscapes(code) {
			return true
		}
	}
	return false
}

func inlineCodeEscapes(code string) bool {
	normalized := strings.ToLower(strings.ReplaceAll(code, `\`, `/`))
	for _, path := range []string{"..", "~/", "/etc/", "/root/", "c:/users/"} {
		if strings.Contains(normalized, path) {
			return true
		}
	}
	for _, marker := range []string{".env", ".ssh", ".aws", "wallet", "seed", "solflare", "id_rsa"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

// inlineInterpreterDenied reports whether a python -c, python3 -c, node -e,
// ruby -e, perl -e, or php -r program embeds a denied path. The program text
// is still checked when it contains whitespace, which is the case argTargetsDenied
// skips so commit messages and echo payloads stay usable.
func inlineInterpreterDenied(words []string, rules []string) bool {
	if len(words) == 0 {
		return false
	}
	letter, ok := inlineCodeLetter(commandBase(words[0]))
	if !ok {
		return false
	}
	for i := 1; i < len(words); i++ {
		word := words[i]
		if word == "--" {
			return false
		}
		code, next, matched := takeInlineCode(word, letter)
		if !matched {
			continue
		}
		if next {
			if i+1 >= len(words) {
				return false
			}
			code = words[i+1]
			i++
		}
		if embeddedPathsDenied(code, rules) {
			return true
		}
	}
	return false
}

// inlineCodeLetter is the short flag that carries a program for interpreters
// whose code routinely contains spaces. python3.12 and python.exe match too.
func inlineCodeLetter(base string) (byte, bool) {
	switch base {
	case "python", "python2", "python3":
		return 'c', true
	case "node", "nodejs":
		return 'e', true
	case "ruby", "perl":
		return 'e', true
	case "pwsh", "powershell":
		return 'c', true
	case "php":
		return 'r', true
	default:
		if strings.HasPrefix(base, "python2.") || strings.HasPrefix(base, "python3.") {
			return 'c', true
		}
		return 0, false
	}
}

func takeInlineCode(word string, letter byte) (code string, next bool, ok bool) {
	lower := strings.ToLower(word)
	for _, long := range []struct {
		name   string
		letter byte
	}{
		{"command", 'c'},
		{"code", 'c'},
		{"eval", 'e'},
		{"run", 'r'},
	} {
		if long.letter != letter {
			continue
		}
		for _, prefix := range []string{"--" + long.name, "-" + long.name} {
			if lower == prefix {
				return "", true, true
			}
			if strings.HasPrefix(lower, prefix+"=") {
				return word[len(prefix)+1:], false, true
			}
		}
	}
	if strings.HasPrefix(word, "--") || len(word) < 2 || word[0] != '-' {
		return "", false, false
	}
	body := word[1:]
	index := strings.IndexByte(body, letter)
	if index < 0 {
		return "", false, false
	}
	rest := body[index+1:]
	if rest == "" {
		return "", true, true
	}
	return rest, false, true
}

// embeddedPathsDenied searches interpreter source for a denied path. Quoted
// snippets are checked as arguments, and the whole program is scanned for a
// delimited path token even when the source contains spaces.
func embeddedPathsDenied(raw string, rules []string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	if argTargetsDenied(raw, rules) {
		return true
	}
	if len(rules) == 0 {
		rules = DefaultPaths()
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\'' && raw[i] != '"' {
			continue
		}
		quote := raw[i]
		end := strings.IndexByte(raw[i+1:], quote)
		if end < 0 {
			break
		}
		inner := raw[i+1 : i+1+end]
		if argTargetsDenied(inner, rules) || embeddedPathToken(inner, rules) {
			return true
		}
		i += end + 1
	}
	return embeddedPathToken(raw, rules)
}

// embeddedPathToken matches a deny_paths entry inside source text. Whitespace
// does not suppress the match; word boundaries still reject "improve.env".
func embeddedPathToken(raw string, rules []string) bool {
	cleaned := strings.ToLower(strings.ReplaceAll(raw, `\`, "/"))
	for _, rule := range rules {
		trimmed := strings.TrimSpace(rule)
		if trimmed == "" || strings.Contains(trimmed, "*") {
			continue
		}
		rulePath := normalizePath(trimmed)
		if rulePath == "" || rulePath == "." {
			continue
		}
		if containsPathToken(cleaned, rulePath) {
			return true
		}
	}
	return false
}

// flagTargetsDenied inspects an option's attached value, so a denied file
// hidden in "--include=*.env", "-g*.env", or "-f.env" is still refused.
func flagTargetsDenied(flag string, rules []string) bool {
	body := strings.TrimLeft(flag, "-")
	if body == "" {
		return false
	}
	if index := strings.IndexByte(body, '='); index >= 0 {
		body = body[index+1:]
	}
	for i := 0; i < len(body) && i < 4; i++ {
		if argTargetsDenied(body[i:], rules) {
			return true
		}
	}
	return false
}

// argTargetsDenied reports whether a single shell word or tool argument names
// a denied file. It covers literal paths, dotfile variants (".env.local"),
// globs that expand onto a denied name ("*.env", ".env*"), and embedded names
// such as PowerShell's "Get-Content(.env)".
func argTargetsDenied(raw string, rules []string) bool {
	if strings.TrimSpace(raw) == "" {
		return false
	}
	if pathDenied(raw, rules) {
		return true
	}
	cleaned := normalizePattern(raw)
	if cleaned == "" || cleaned == "." {
		return false
	}
	base := path.Base(cleaned)
	// A word containing whitespace is ordinary quoted text (a commit message,
	// echo payload, and so on), not a file argument. Commands that really read
	// a denied file are re-tokenized with their quotes intact and caught there.
	// Inline interpreter programs are the exception: inlineInterpreterDenied
	// scans that source even when it contains spaces.
	allowEmbedded := !strings.ContainsAny(cleaned, " \t")
	for _, rule := range rules {
		trimmed := strings.TrimSpace(rule)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "*") {
			if globPathDenied(cleaned, trimmed) {
				return true
			}
			continue
		}
		rulePath := normalizePath(trimmed)
		if rulePath == "" || rulePath == "." {
			continue
		}
		if strings.HasPrefix(base, rulePath+"*") ||
			strings.HasPrefix(base, rulePath+"?") ||
			strings.HasPrefix(base, rulePath+"[") ||
			strings.HasSuffix(base, "*"+rulePath) ||
			strings.HasSuffix(base, "?"+rulePath) ||
			(strings.ContainsAny(base, "*?[") && base != "*" && base != "**" && wildcardMatches(base, rulePath)) ||
			strings.HasPrefix(cleaned, rulePath+"/") ||
			strings.Contains(cleaned, "/"+rulePath+"/") ||
			(allowEmbedded && containsPathToken(cleaned, rulePath)) {
			return true
		}
	}
	return false
}

// containsPathToken finds needle inside haystack when it is delimited like a
// path component. It accepts the ".env" inside "/repo/.env.local" or
// "Get-Content(.env)" but not the ".env" inside "improve.env".
func containsPathToken(haystack, needle string) bool {
	if needle == "" {
		return false
	}
	for offset := 0; offset < len(haystack); {
		index := strings.Index(haystack[offset:], needle)
		if index < 0 {
			return false
		}
		index += offset
		before := byte('/')
		if index > 0 {
			before = haystack[index-1]
		}
		after := byte('/')
		if end := index + len(needle); end < len(haystack) {
			after = haystack[end]
		}
		if !isWordByte(before) && (!isWordByte(after) || (strings.HasPrefix(needle, ".") && after == '.')) {
			return true
		}
		offset = index + 1
	}
	return false
}

func isWordByte(b byte) bool {
	return b == '_' ||
		(b >= '0' && b <= '9') ||
		(b >= 'a' && b <= 'z') ||
		(b >= 'A' && b <= 'Z')
}

// wildcardMatches reports whether a shell-style pattern with '*', '?', or
// character classes can match name. It is used so ".e?nv" cannot slip past a
// ".env" deny rule before the shell expands it.
func wildcardMatches(pattern, name string) bool {
	matched, err := path.Match(pattern, name)
	return err == nil && matched
}

// normalizePattern lowercases a tool argument and converts Windows separators
// so glob and path checks agree on both platforms.
func normalizePattern(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, `"'`)
	raw = strings.ReplaceAll(raw, `\`, "/")
	raw = strings.ToLower(raw)
	if raw == "" {
		return ""
	}
	return strings.TrimPrefix(path.Clean(raw), "/")
}

func stripWrappers(argv []string) []string {
	i := 0
	for i < len(argv) {
		base := path.Base(strings.ReplaceAll(argv[i], `\`, `/`))
		if base == "sudo" || base == "command" || base == "exec" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if wrapperOptionTakesValue(base, argv[i]) && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
			continue
		}
		if base == "env" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if (argv[i] == "-u" || argv[i] == "--unset" || argv[i] == "-C" || argv[i] == "--chdir") &&
					i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
			for i < len(argv) && isEnvAssign(argv[i]) {
				i++
			}
			continue
		}
		if base == "xargs" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				if xargsOptionTakesValue(argv[i]) && i+1 < len(argv) {
					i += 2
					continue
				}
				i++
			}
			continue
		}
		if base == "nohup" || base == "setsid" || base == "time" || base == "builtin" ||
			base == "(" || base == "{" || base == "!" {
			i++
			for i < len(argv) && strings.HasPrefix(argv[i], "-") {
				i++
			}
			continue
		}
		if isEnvAssign(argv[i]) {
			i++
			continue
		}
		break
	}
	return argv[i:]
}

func wrapperOptionTakesValue(wrapper, option string) bool {
	switch wrapper {
	case "sudo":
		switch option {
		case "-u", "--user", "-g", "--group", "-h", "--host", "-p", "--prompt",
			"-C", "--close-from", "-D", "--chdir", "-r", "--role", "-t", "--type",
			"-T", "--command-timeout":
			return true
		}
	}
	return false
}

// xargsOptionTakesValue reports whether an xargs option consumes the next
// argument, so the wrapped command stays visible to the policy.
func xargsOptionTakesValue(option string) bool {
	switch strings.ToLower(option) {
	case "-n", "--max-args", "-i", "--replace", "-p", "--max-procs",
		"-l", "--max-lines", "-s", "--max-chars", "-d", "--delimiter",
		"-a", "--arg-file", "-e", "--eof":
		return true
	default:
		return option == "-I"
	}
}

func isEnvAssign(token string) bool {
	eq := strings.IndexByte(token, '=')
	if eq <= 0 {
		return false
	}
	name := token[:eq]
	for _, r := range name {
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return false
		}
	}
	return true
}

// shellScript extracts the script carried by a shell wrapper so it can be
// inspected as its own command. PowerShell -EncodedCommand is base64 and
// cannot be inspected, so it fails closed with an empty script.
func shellScript(words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	base := path.Base(strings.ReplaceAll(strings.ToLower(words[0]), `\`, `/`))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "bash", "sh", "zsh", "dash":
		for i := 1; i < len(words); i++ {
			flag := words[i]
			if flag == "-c" || isShortCFlag(flag) {
				if i+1 < len(words) {
					return words[i+1], true
				}
				return "", true
			}
			if strings.HasPrefix(flag, "-") {
				continue
			}
			break
		}
	case "powershell", "pwsh":
		for i := 1; i < len(words); i++ {
			flag := strings.ToLower(words[i])
			switch flag {
			case "-c", "-command":
				if i+1 < len(words) {
					return strings.Join(words[i+1:], " "), true
				}
				return "", true
			case "-encodedcommand", "-enc", "-e":
				return "", true
			}
			if strings.HasPrefix(flag, "-") {
				if (flag == "-inputformat" || flag == "-outputformat" || flag == "-windowstyle") && i+1 < len(words) {
					i++
				}
				continue
			}
			break
		}
	case "cmd":
		for i := 1; i < len(words); i++ {
			flag := strings.ToLower(words[i])
			if flag == "/c" || flag == "/k" {
				if i+1 < len(words) {
					return strings.Join(words[i+1:], " "), true
				}
				return "", true
			}
		}
	}
	return "", false
}

func isShortCFlag(flag string) bool {
	if len(flag) < 2 || flag[0] != '-' || strings.HasPrefix(flag, "--") {
		return false
	}
	return strings.ContainsRune(flag, 'c')
}

// removeItemDestructive matches PowerShell Remove-Item (and its rm alias)
// when the call recurses. A bare -Force on one file is not destructive.
func removeItemDestructive(args []string) bool {
	for _, arg := range args {
		flag := strings.ToLower(arg)
		if flag == "-r" || strings.HasPrefix(flag, "-recurse") {
			return true
		}
	}
	return false
}

// cmdRecursiveSwitch matches CMD's recursive delete switch on rd, rmdir, and del.
func cmdRecursiveSwitch(args []string) bool {
	for _, arg := range args {
		if len(arg) < 2 || arg[0] != '/' {
			continue
		}
		body := strings.ToLower(arg[1:])
		if i := strings.IndexByte(body, ':'); i >= 0 {
			body = body[:i]
		}
		if strings.ContainsRune(body, 's') {
			return true
		}
	}
	return false
}

func gitSubcommand(words []string) (string, []string) {
	i := 1
	var flags []string
	for i < len(words) {
		token := words[i]
		switch token {
		case "-C", "-c", "--git-dir", "--work-tree":
			if i+1 < len(words) {
				i += 2
				continue
			}
			i++
			continue
		}
		if strings.HasPrefix(token, "-") {
			flags = append(flags, token)
			i++
			continue
		}
		return token, append(flags, words[i+1:]...)
	}
	return "", flags
}

func isShortFFlag(token string) bool {
	if len(token) < 2 || token[0] != '-' || strings.HasPrefix(token, "--") {
		return false
	}
	return strings.ContainsRune(token, 'f')
}

func redirectDenied(words []string, rules []string) bool {
	for i := 0; i < len(words); i++ {
		switch words[i] {
		case ">", ">>", "<", "<<", "&>", "&>>":
			if i+1 < len(words) && argTargetsDenied(words[i+1], rules) {
				return true
			}
		}
	}
	return false
}

func pathDenied(raw string, rules []string) bool {
	if len(rules) == 0 {
		rules = DefaultPaths()
	}
	cleaned := normalizePath(raw)
	if cleaned == "" || cleaned == "." {
		return false
	}
	base := path.Base(cleaned)
	for _, rule := range rules {
		trimmed := strings.TrimSpace(rule)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "*") {
			if globPathDenied(cleaned, trimmed) {
				return true
			}
			continue
		}
		dir := strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, `\`)
		rulePath := normalizePath(trimmed)
		if rulePath == "" || rulePath == "." {
			continue
		}
		if cleaned == rulePath || base == rulePath {
			return true
		}
		if dir {
			if strings.HasPrefix(cleaned, rulePath+"/") || strings.Contains(cleaned, "/"+rulePath+"/") {
				return true
			}
			continue
		}
		if strings.HasSuffix(cleaned, "/"+rulePath) {
			return true
		}
		// A protected dotfile rule also covers its environment variants, so
		// ".env" protects ".env.local", ".env.production", and ".envrc".
		if isDotFileRule(rulePath) &&
			(strings.HasPrefix(base, rulePath+".") || (rulePath == ".env" && strings.HasPrefix(base, rulePath))) {
			return true
		}
	}
	return false
}

// isDotFileRule reports whether a rule names a single-segment dotfile such as
// ".env". Directory rules (".git/") and multi-dot names are excluded.
func isDotFileRule(rulePath string) bool {
	return strings.HasPrefix(rulePath, ".") && !strings.Contains(rulePath[1:], ".")
}

// globPathDenied matches a single-star pattern against the file name.
// "*.pt", ".env*", and "next.config.*" are the supported shapes.
func globPathDenied(cleaned, rule string) bool {
	pattern := strings.ToLower(strings.TrimSpace(rule))
	pattern = strings.ReplaceAll(pattern, `\`, "/")
	pattern = strings.Trim(pattern, "/")
	if strings.Count(pattern, "*") != 1 {
		return false
	}
	prefix, suffix, _ := strings.Cut(pattern, "*")
	if prefix == "" && suffix == "" {
		return false
	}
	if strings.Contains(prefix, "/") || strings.Contains(suffix, "/") {
		return false
	}
	base := path.Base(cleaned)
	return strings.HasPrefix(base, prefix) && strings.HasSuffix(base, suffix)
}

func normalizePath(raw string) string {
	raw = strings.TrimSpace(raw)
	raw = strings.Trim(raw, `"'`)
	raw = strings.ReplaceAll(raw, `\`, `/`)
	if raw == "" {
		return ""
	}
	cleaned := path.Clean(raw)
	return strings.ToLower(strings.TrimPrefix(cleaned, "/"))
}

type unparseableError struct{}

func (unparseableError) Error() string { return "unparseable shell" }

var errUnparseable = unparseableError{}
