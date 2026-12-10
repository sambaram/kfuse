package guard

import (
	"encoding/json"
	"path"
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
}

// DefaultPaths are the protected prefixes used when deny_paths is omitted.
func DefaultPaths() []string {
	return []string{".github/workflows/", ".git/", ".kfuse.yaml"}
}

// DefaultShell is the phrase list used when deny_shell is omitted.
// The argv matcher covers the same verbs when the caller supplies its own list.
func DefaultShell() []string {
	return []string{
		"rm -r", "rm -recurse",
		"git push --force", "git push -f", "git reset --hard",
		"remove-item -recurse", "remove-item -r", "remove-item -force",
		"rd /s", "rmdir /s", "del /s",
	}
}

// Resolved fills built-in lists when guardrails are enabled and a list is empty.
func (p Policy) Resolved() Policy {
	if !p.Enabled {
		return p
	}
	if len(p.DenyShell) == 0 {
		p.DenyShell = DefaultShell()
	}
	if len(p.DenyPaths) == 0 {
		p.DenyPaths = DefaultPaths()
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
	Patch        string `json:"patch"`
	Input        string `json:"input"`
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

	if isFileTool(name) {
		if !parsed {
			return false, RuleUnparseableShell
		}
		for _, candidate := range []string{
			fields.FilePath, fields.Path, fields.TargetFile, fields.NotebookPath, fields.File, fields.Filename,
		} {
			if strings.TrimSpace(candidate) == "" {
				continue
			}
			if strings.IndexFunc(candidate, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
				return false, RuleProtectedPath
			}
			if pathDenied(candidate, p.DenyPaths) {
				return false, RuleProtectedPath
			}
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
				if pathDenied(candidate, p.DenyPaths) {
					return false, RuleProtectedPath
				}
			}
		}
	}

	if isShellTool(name) {
		command := fields.Command
		if command == "" {
			command = fields.Cmd
		}
		if !parsed || strings.TrimSpace(command) == "" {
			return false, RuleUnparseableShell
		}
		// A safe command chained in front of a destructive one is still
		// destructive. Every unquoted segment is judged on its own, and one
		// denied or malformed segment rejects the whole tool call.
		segments, err := commandSegments(command)
		if err != nil || len(segments) == 0 {
			return false, RuleUnparseableShell
		}
		for _, segment := range segments {
			if denied, rule := inspectCommand(segment, 0, p.DenyPaths); denied {
				return false, rule
			}
			collapsed := strings.ToLower(collapseSpace(segment))
			for _, phrase := range p.DenyShell {
				phrase = strings.ToLower(collapseSpace(phrase))
				if phrase != "" && strings.Contains(collapsed, phrase) {
					return false, RuleDestructiveShell
				}
			}
			if segmentArgDenied(segment, p.DenyPaths) {
				return false, RuleProtectedPath
			}
		}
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

func normalizeToolName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if i := strings.LastIndex(name, "__"); i >= 0 {
		name = name[i+2:]
	}
	return strings.ReplaceAll(name, "-", "_")
}

func isFileTool(name string) bool {
	switch name {
	case "write", "write_file", "create_file", "edit", "edit_file", "multiedit", "multi_edit",
		"notebookedit", "notebook_edit", "search_replace", "str_replace_editor",
		"replace_in_file", "apply_patch":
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

func inspectCommand(command string, depth int, paths []string) (bool, string) {
	if depth > maxUnwrapDepth {
		return true, RuleUnparseableShell
	}
	argv, err := tokenize(command)
	if err != nil {
		return true, RuleUnparseableShell
	}
	for _, segment := range splitSegments(argv) {
		if hasUnsafeWrapper(segment) {
			return true, RuleUnparseableShell
		}
		words := stripWrappers(segment)
		if len(words) == 0 {
			continue
		}
		base := path.Base(strings.ReplaceAll(words[0], `\`, `/`))
		if base == "eval" {
			return true, RuleUnparseableShell
		}
		if script, ok := shellScript(words); ok {
			if strings.TrimSpace(script) == "" {
				return true, RuleUnparseableShell
			}
			if denied, rule := inspectCommand(script, depth+1, paths); denied {
				return true, rule
			}
			continue
		}
		if destructiveArgv(words) {
			return true, RuleDestructiveShell
		}
		if redirectDenied(words, paths) {
			return true, RuleProtectedPath
		}
	}
	return false, ""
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
		strings.Contains(command, ">(") {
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
	case strings.HasPrefix(s, ">"):
		return ">", 1, true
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

func segmentArgDenied(segment string, rules []string) bool {
	argv, err := tokenize(segment)
	if err != nil {
		return false
	}
	for _, word := range argv {
		if word == "&&" || word == "||" || word == ";" || word == "|" || word == ">" || word == ">>" {
			continue
		}
		if strings.HasPrefix(word, "-") && word != "-" {
			continue
		}
		if pathDenied(word, rules) {
			return true
		}
	}
	return false
}

func splitSegments(argv []string) [][]string {
	var segments [][]string
	var cur []string
	for _, token := range argv {
		if token == "&&" || token == "||" || token == ";" || token == "|" {
			if len(cur) > 0 {
				segments = append(segments, cur)
				cur = nil
			}
			continue
		}
		cur = append(cur, token)
	}
	if len(cur) > 0 {
		segments = append(segments, cur)
	}
	return segments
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

func shellScript(words []string) (string, bool) {
	if len(words) == 0 {
		return "", false
	}
	base := path.Base(strings.ReplaceAll(words[0], `\`, `/`))
	switch base {
	case "bash", "sh", "zsh", "dash":
	default:
		return "", false
	}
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
	return "", false
}

func isShortCFlag(flag string) bool {
	if len(flag) < 2 || flag[0] != '-' || strings.HasPrefix(flag, "--") {
		return false
	}
	return strings.ContainsRune(flag, 'c')
}

func destructiveArgv(words []string) bool {
	if len(words) == 0 {
		return false
	}
	base := strings.ToLower(path.Base(strings.ReplaceAll(words[0], `\`, `/`)))
	base = strings.TrimSuffix(base, ".exe")
	switch base {
	case "rm":
		return rmRecursive(words[1:]) || removeItemDestructive(words[1:])
	case "remove-item":
		return removeItemDestructive(words[1:])
	case "rd", "rmdir", "del":
		return cmdRecursiveSwitch(words[1:])
	case "git":
		return gitDestructive(words)
	default:
		return false
	}
}

// removeItemDestructive matches PowerShell Remove-Item (and its rm alias)
// when the call recurses or forces deletion. Matching is case-insensitive.
func removeItemDestructive(args []string) bool {
	for _, arg := range args {
		flag := strings.ToLower(arg)
		if flag == "-r" || strings.HasPrefix(flag, "-recurse") || strings.HasPrefix(flag, "-force") {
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

func rmRecursive(args []string) bool {
	for _, arg := range args {
		if arg == "--recursive" || arg == "-r" || arg == "-R" {
			return true
		}
		if strings.HasPrefix(arg, "--") || !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if strings.ContainsAny(arg, "rR") {
			return true
		}
	}
	return false
}

func gitDestructive(words []string) bool {
	sub, rest := gitSubcommand(words)
	switch sub {
	case "push":
		for _, token := range rest {
			if token == "--force" || token == "-f" || strings.HasPrefix(token, "--force") || isShortFFlag(token) {
				return true
			}
		}
	case "reset":
		for _, token := range rest {
			if token == "--hard" {
				return true
			}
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
		if (words[i] == ">" || words[i] == ">>") && i+1 < len(words) && pathDenied(words[i+1], rules) {
			return true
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
	for _, rule := range rules {
		if strings.Contains(rule, "*") {
			if globPathDenied(cleaned, rule) {
				return true
			}
			continue
		}
		dir := strings.HasSuffix(strings.TrimSpace(rule), "/") || strings.HasSuffix(strings.TrimSpace(rule), `\`)
		rulePath := normalizePath(rule)
		if rulePath == "" || rulePath == "." {
			continue
		}
		if cleaned == rulePath {
			return true
		}
		if dir && (strings.HasPrefix(cleaned, rulePath+"/") || strings.Contains(cleaned, "/"+rulePath+"/")) {
			return true
		}
		if !dir && strings.HasSuffix(cleaned, "/"+rulePath) {
			return true
		}
	}
	return false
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

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

type unparseableError struct{}

func (unparseableError) Error() string { return "unparseable shell" }

var errUnparseable = unparseableError{}
