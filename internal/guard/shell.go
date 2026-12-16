package guard

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	// RuleDestructiveCommand is a command that is destructive regardless of
	// policy: a recursive delete that escapes the workspace, a remote-code
	// pipe, or disk/system destruction.
	RuleDestructiveCommand = "destructive_command"
	// RuleHighImpactCommand is a reversible but high-impact command (force
	// push, hard reset, DROP TABLE, docker system prune). It is allowed by
	// default and can be gated with Policy.BlockHighImpact.
	RuleHighImpactCommand = "high_impact_command"
)

// ShellTier classifies a shell command evaluation result. Higher tiers win
// when several segments are inspected.
type ShellTier int

const (
	// ShellAllow is a normal developer command.
	ShellAllow ShellTier = iota
	// ShellWarn is a high-impact command that is allowed unless the policy
	// asks for confirmation or blocking.
	ShellWarn
	// ShellBlock must never reach the agent executor.
	ShellBlock
)

// String renders a stable tier label for logs and tests.
func (t ShellTier) String() string {
	switch t {
	case ShellWarn:
		return "warn"
	case ShellBlock:
		return "block"
	default:
		return "allow"
	}
}

// ShellDecision is a metadata-only shell evaluation result. It never carries
// the command text.
type ShellDecision struct {
	Tier ShellTier
	Rule string
}

func allowDecision() ShellDecision { return ShellDecision{} }

func warnDecision(rule string) ShellDecision {
	return ShellDecision{Tier: ShellWarn, Rule: rule}
}

func blockDecision(rule string) ShellDecision {
	return ShellDecision{Tier: ShellBlock, Rule: rule}
}

// stronger keeps the most restrictive decision. A block always wins over a
// warning, and the first rule of a tier wins so the caller sees a stable ID.
func stronger(current, candidate ShellDecision) ShellDecision {
	if candidate.Tier > current.Tier {
		return candidate
	}
	if candidate.Tier == current.Tier && current.Rule == "" {
		return candidate
	}
	return current
}

// EvaluateShell inspects a shell command without enforcing a warning tier.
// Callers that gate high-impact commands (git push --force, docker system
// prune) can inspect the returned tier; enforcement callers use Evaluate.
func (p Policy) EvaluateShell(command string) ShellDecision {
	p = p.Resolved()
	if !p.Enabled {
		return allowDecision()
	}
	return p.evaluateShell(command)
}

func (p Policy) evaluateShell(command string) ShellDecision {
	// The classic fork bomb has shell metacharacters the tokenizer will not
	// trust; reject it before parsing so it can never fail open.
	if forkBombPattern.MatchString(command) {
		return blockDecision(RuleDestructiveCommand)
	}
	segments, err := commandSegments(command)
	if err != nil || len(segments) == 0 {
		return blockDecision(RuleUnparseableShell)
	}
	decision := inspectCommand(command, 0, p.DenyPaths, p.workspaceRoot())
	for _, segment := range segments {
		collapsed := normalizeShellText(segment)
		for _, rawPhrase := range p.DenyShell {
			phrase := normalizeShellText(rawPhrase)
			if phrase == "" || !strings.Contains(collapsed, phrase) {
				continue
			}
			// The built-in Windows phrases are a fallback for wrapped or
			// unparseable commands. A recognized Remove-Item/rd/rmdir/del
			// segment has already been classified by the context-aware tier.
			if p.usingDefaultShell && isDefaultWindowsPhrase(phrase) && isWindowsDeleteSegment(segment) {
				continue
			}
			decision = stronger(decision, blockDecision(RuleDestructiveShell))
		}
	}
	if decision.Tier == ShellWarn && p.BlockHighImpact {
		return blockDecision(decision.Rule)
	}
	return decision
}

// inspectCommand walks one parsed command and returns the strictest decision.
// A safe segment never cancels a destructive one, so chaining cannot bypass
// the checks.
func inspectCommand(command string, depth int, paths []string, root string) ShellDecision {
	if depth > maxUnwrapDepth {
		return blockDecision(RuleUnparseableShell)
	}
	command = normalizeWindowsPathSeparators(command)
	argv, err := tokenize(command)
	if err != nil {
		return blockDecision(RuleUnparseableShell)
	}
	decision := allowDecision()
	if remotePipeDenied(argv) {
		decision = stronger(decision, blockDecision(RuleDestructiveCommand))
	}
	if encodedPipeDenied(argv) {
		decision = stronger(decision, blockDecision(RuleDestructiveShell))
	}
	cwd := root
	segments, separators := splitCommandSegments(argv)
	for index, segment := range segments {
		segment = trimGrouping(segment)
		if hasUnsafeWrapper(segment) {
			decision = stronger(decision, blockDecision(RuleUnparseableShell))
			continue
		}
		words := stripWrappers(segment)
		if len(words) == 0 {
			continue
		}
		if unsafePowerShellExecution(words) {
			decision = stronger(decision, blockDecision(RuleDestructiveShell))
			continue
		}
		if next, handled := changeDirectory(words, cwd); handled {
			// A cd only affects later commands in the same shell. "||" runs
			// the next command when cd failed, and each "|" stage is a
			// subshell, so neither propagates the new directory.
			if index < len(separators) && (separators[index] == "&&" || separators[index] == ";") {
				cwd = next
			}
			continue
		}
		base := path.Base(strings.ReplaceAll(words[0], `\`, `/`))
		if base == "eval" {
			decision = stronger(decision, blockDecision(RuleUnparseableShell))
			continue
		}
		if script, ok := shellScript(words); ok {
			if strings.TrimSpace(script) == "" {
				decision = stronger(decision, blockDecision(RuleUnparseableShell))
				continue
			}
			decision = stronger(decision, inspectCommand(script, depth+1, paths, root))
			if inlineInterpreterEscapeDenied(words) {
				decision = stronger(decision, blockDecision(RuleProtectedPath))
			}
			continue
		}
		if inlineInterpreterEscapeDenied(words) {
			decision = stronger(decision, blockDecision(RuleProtectedPath))
			continue
		}
		decision = stronger(decision, destructiveArgv(words, cwd, root))
		if systemDestruction(words) {
			decision = stronger(decision, blockDecision(RuleDestructiveCommand))
		}
		if highImpactArgv(words) {
			decision = stronger(decision, warnDecision(RuleHighImpactCommand))
		}
		if denied, rule := shellSearchDenied(words); denied {
			decision = stronger(decision, blockDecision(rule))
		}
		if redirectDenied(words, paths) || segmentWordsDenied(words, paths) {
			decision = stronger(decision, blockDecision(RuleProtectedPath))
		}
	}
	return decision
}

// splitCommandSegments splits argv on control operators while keeping the
// operators so callers can reason about ordering.
func splitCommandSegments(argv []string) ([][]string, []string) {
	var segments [][]string
	var separators []string
	var current []string
	for _, token := range argv {
		if isControlOperator(token) {
			segments = append(segments, current)
			separators = append(separators, token)
			current = nil
			continue
		}
		current = append(current, token)
	}
	segments = append(segments, current)
	return segments, separators
}

// trimGrouping removes subshell/brace punctuation that the tokenizer keeps as
// part of a word, so "(rm -rf /)" is inspected as "rm -rf /".
func trimGrouping(words []string) []string {
	for len(words) > 0 {
		first := strings.TrimLeft(words[0], "({")
		if first == words[0] {
			break
		}
		if first == "" {
			words = words[1:]
			continue
		}
		words = append([]string{first}, words[1:]...)
		break
	}
	if len(words) == 0 {
		return words
	}
	last := len(words) - 1
	trimmed := strings.TrimRight(words[last], ")}")
	if trimmed == "" {
		return words[:last]
	}
	words[last] = trimmed
	return words
}

// destructiveArgv evaluates one argv segment. rm, Remove-Item, rd/rmdir/del,
// and erase share one workspace-aware target classifier so a cache cleanup is
// allowed on every platform while an escape from the workspace is blocked.
func destructiveArgv(words []string, baseDir, root string) ShellDecision {
	if len(words) == 0 {
		return allowDecision()
	}
	switch commandBase(words[0]) {
	case "rm":
		return rmDecision(words[1:], baseDir, root)
	case "remove-item":
		return windowsDeleteDecision(words[1:], baseDir, root, true)
	case "rd", "rmdir", "del", "erase":
		return windowsDeleteDecision(words[1:], baseDir, root, false)
	case "find":
		if findDestructive(words[1:]) {
			return blockDecision(RuleDestructiveShell)
		}
	}
	return allowDecision()
}

// rmDecision applies the three tiers to a recursive or forced rm. Targets are
// resolved from the current shell directory and checked against the workspace
// root; anything that cannot be proven inside it is a hard block.
func rmDecision(args []string, baseDir, root string) ShellDecision {
	if !rmRecursiveOrForce(args) {
		return allowDecision()
	}
	decision := allowDecision()
	sawTarget := false
	for _, arg := range args {
		arg = strings.TrimSpace(strings.Trim(arg, `"'`))
		if arg == "" || arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		if arg == ")" || arg == "}" {
			continue
		}
		sawTarget = true
		decision = stronger(decision, deleteTargetDecision(arg, baseDir, root))
	}
	if !sawTarget {
		// "rm -rf" with no operand is a no-op.
		return allowDecision()
	}
	return decision
}

// windowsDeleteDecision applies the same workspace/safe-cache rules to
// PowerShell and CMD recursive deletes. removeItem selects Remove-Item syntax
// (-Recurse) instead of the CMD /s switch.
func windowsDeleteDecision(args []string, baseDir, root string, removeItem bool) ShellDecision {
	recursive := cmdRecursiveSwitch(args)
	if removeItem {
		recursive = removeItemDestructive(args)
	}
	if !recursive {
		return allowDecision()
	}
	targets := windowsDeleteTargets(args)
	if len(targets) == 0 {
		// A recursive delete with no operand is a no-op.
		return allowDecision()
	}
	decision := allowDecision()
	for _, target := range targets {
		decision = stronger(decision, deleteTargetDecision(target, baseDir, root))
	}
	return decision
}

// isWindowsDeleteSegment reports whether a tokenized shell segment is a
// Remove-Item/rd/rmdir/del/erase command, including one carried by a supported
// shell wrapper. It lets the default Windows phrases defer to the
// context-aware tier for commands kfuse can actually parse.
func isWindowsDeleteSegment(segment string) bool {
	return isWindowsDeleteSegmentDepth(segment, 0)
}

func isWindowsDeleteSegmentDepth(segment string, depth int) bool {
	if depth > maxUnwrapDepth {
		return false
	}
	argv, err := tokenize(segment)
	if err != nil {
		return false
	}
	words := stripWrappers(argv)
	if len(words) == 0 {
		return false
	}
	switch commandBase(words[0]) {
	case "remove-item", "rd", "rmdir", "del", "erase":
		return true
	}
	if script, ok := shellScript(words); ok {
		return isWindowsDeleteSegmentDepth(script, depth+1)
	}
	return false
}

// windowsDeleteTargets extracts operands from Remove-Item, rd, rmdir, del, and
// erase. Flags are skipped; an attached -Path:value or -Path=value is kept.
func windowsDeleteTargets(args []string) []string {
	var targets []string
	for _, raw := range args {
		arg := strings.TrimSpace(strings.Trim(raw, `"'`))
		if arg == "" {
			continue
		}
		if strings.HasPrefix(arg, "-") {
			if idx := strings.IndexAny(arg, ":="); idx >= 0 && idx+1 < len(arg) {
				candidate := strings.TrimSpace(strings.Trim(arg[idx+1:], `"'`))
				if candidate != "" {
					targets = append(targets, candidate)
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "/") && isCmdDeleteSwitch(arg) {
			continue
		}
		targets = append(targets, arg)
	}
	return targets
}

// isCmdDeleteSwitch recognizes CMD's /s /q /d /a /f /p switches, including an
// attribute spec such as /a:-r, without treating a POSIX absolute path such as
// /tmp/file as a switch.
func isCmdDeleteSwitch(arg string) bool {
	body := strings.TrimPrefix(strings.ToLower(arg), "/")
	if body == "" {
		return true
	}
	if strings.ContainsAny(body, `/\`) {
		return false
	}
	if len(body) == 1 {
		return strings.ContainsRune("sqdafpcrh", rune(body[0]))
	}
	if idx := strings.IndexByte(body, ':'); idx == 1 {
		return strings.ContainsRune("sad", rune(body[0]))
	}
	return false
}

// deleteTargetDecision classifies one delete target. baseDir is the shell
// working directory at that point in the chain; root is the workspace boundary.
func deleteTargetDecision(raw, baseDir, root string) ShellDecision {
	if baseDir == "" {
		return blockDecision(RuleDestructiveCommand)
	}
	target, ok := expandHomePrefix(raw)
	if !ok {
		return blockDecision(RuleDestructiveCommand)
	}
	target = expandWorkspacePrefix(target, baseDir)
	// A variable target cannot be resolved before the shell expands it.
	if strings.ContainsAny(target, "$`") {
		return blockDecision(RuleDestructiveCommand)
	}
	if strings.ContainsAny(target, "*?[") {
		target = literalPathPrefix(target)
		// A bare wildcard expands to every entry in the current directory.
		if target == "" {
			cwdAbs, ok := resolveTargetPath(".", baseDir)
			if !ok || !insideWorkspace(cwdAbs, root) {
				return blockDecision(RuleDestructiveCommand)
			}
			if safeCacheTarget(cwdAbs, root) {
				return allowDecision()
			}
			return warnDecision(RuleHighImpactCommand)
		}
	}
	abs, ok := resolveTargetPath(target, baseDir)
	if !ok || !insideWorkspace(abs, root) {
		return blockDecision(RuleDestructiveCommand)
	}
	if safeCacheTarget(abs, root) {
		return allowDecision()
	}
	// Inside the workspace but not a known build/cache directory: reversible
	// with version control, so flag it instead of blocking normal cleanups.
	return warnDecision(RuleHighImpactCommand)
}

// changeDirectory tracks a cd/pushd/Set-Location segment so a chained delete is
// resolved from the directory the shell will actually be in. An empty result
// means the directory could not be proven (unknown variable, "cd -") and later
// deletes fail closed.
func changeDirectory(words []string, cwd string) (string, bool) {
	if len(words) == 0 {
		return cwd, false
	}
	switch commandBase(words[0]) {
	case "cd", "chdir", "pushd", "set-location":
	default:
		return cwd, false
	}
	target := ""
	for _, arg := range words[1:] {
		if arg == "/d" || arg == "/D" {
			continue
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			continue
		}
		target = strings.TrimSpace(strings.Trim(arg, `"'`))
		break
	}
	if target == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", true
		}
		return filepath.Clean(home), true
	}
	if target == "-" {
		return "", true
	}
	expanded, ok := expandHomePrefix(target)
	if !ok {
		return "", true
	}
	expanded = expandWorkspacePrefix(expanded, cwd)
	if strings.ContainsAny(expanded, "$`") {
		return "", true
	}
	if expanded == "/" || expanded == `\` {
		expanded = filepath.VolumeName(cwd) + string(filepath.Separator)
	}
	abs, ok := resolveTargetPath(expanded, cwd)
	if !ok {
		return "", true
	}
	return abs, true
}

// expandHomePrefix resolves "~", "~/x", "$HOME/x", and "%USERPROFILE%\x".
// An explicit different user's home (~other) cannot be verified and fails.
func expandHomePrefix(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if !strings.HasPrefix(trimmed, "~") {
		lower := strings.ToLower(trimmed)
		for _, prefix := range []string{"$home", "${home}", "%userprofile%"} {
			if lower == prefix {
				home, err := os.UserHomeDir()
				if err != nil {
					return "", false
				}
				return home, true
			}
			if strings.HasPrefix(lower, prefix+"/") || strings.HasPrefix(lower, prefix+`\`) {
				home, err := os.UserHomeDir()
				if err != nil {
					return "", false
				}
				return filepath.Join(home, trimmed[len(prefix):]), true
			}
		}
		return trimmed, true
	}
	if trimmed != "~" && !strings.HasPrefix(trimmed, "~/") && !strings.HasPrefix(trimmed, `~\`) {
		return "", false
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", false
	}
	if trimmed == "~" {
		return home, true
	}
	return filepath.Join(home, trimmed[1:]), true
}

// expandWorkspacePrefix resolves "$PWD", "${PWD}", and "%CD%" against the
// current shell directory. Other variables stay unresolved and are refused.
func expandWorkspacePrefix(raw, baseDir string) string {
	lower := strings.ToLower(raw)
	for _, prefix := range []string{"$pwd", "${pwd}", "%cd%"} {
		if lower == prefix {
			return baseDir
		}
		if strings.HasPrefix(lower, prefix+"/") || strings.HasPrefix(lower, prefix+`\`) {
			return filepath.Join(baseDir, raw[len(prefix):])
		}
	}
	return raw
}

// literalPathPrefix keeps the directory part of a glob target so
// "rm -rf ./dist/*" is judged as "rm -rf ./dist".
func literalPathPrefix(target string) string {
	index := strings.IndexAny(target, "*?[")
	if index < 0 {
		return target
	}
	prefix := target[:index]
	if separator := strings.LastIndexAny(prefix, `/\`); separator >= 0 {
		return prefix[:separator]
	}
	return ""
}

// resolveTargetPath returns the cleaned absolute path for target, resolving
// relative names against baseDir.
func resolveTargetPath(target, baseDir string) (string, bool) {
	if strings.TrimSpace(baseDir) == "" {
		return "", false
	}
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", false
	}
	baseAbs = filepath.Clean(baseAbs)
	native := filepath.FromSlash(strings.TrimSpace(strings.Trim(target, `"'`)))
	if native == "" {
		return "", false
	}
	if !filepath.IsAbs(native) && filepath.VolumeName(baseAbs) != "" &&
		(strings.HasPrefix(native, `\`) || strings.HasPrefix(native, "/")) {
		// Windows root-relative path such as "/tmp": anchor it to the base
		// drive instead of treating it as a name under the working directory.
		native = filepath.VolumeName(baseAbs) + string(filepath.Separator) + strings.TrimLeft(native, `/\`)
	}
	if !filepath.IsAbs(native) {
		native = filepath.Join(baseAbs, native)
	}
	abs, err := filepath.Abs(native)
	if err != nil {
		return "", false
	}
	return filepath.Clean(abs), true
}

// insideWorkspace reports whether abs is strictly inside root. The root
// itself, a parent, another drive, or an unresolvable root all fail.
func insideWorkspace(abs, root string) bool {
	if strings.TrimSpace(root) == "" || abs == "" {
		return false
	}
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	rootAbs = filepath.Clean(rootAbs)
	rel, err := filepath.Rel(rootAbs, abs)
	if err != nil {
		return false
	}
	if rel == "." || rel == ".." || filepath.IsAbs(rel) ||
		strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// safeCacheTarget reports whether the path's first workspace-relative
// component is a conventional build or cache directory.
func safeCacheTarget(abs, root string) bool {
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == "." {
		return false
	}
	first := strings.SplitN(filepath.ToSlash(rel), "/", 2)[0]
	return safeCacheDirs[strings.ToLower(first)]
}

var safeCacheDirs = map[string]bool{
	"dist":              true,
	"build":             true,
	"out":               true,
	"target":            true,
	"bin":               true,
	"obj":               true,
	"node_modules":      true,
	"bower_components":  true,
	".next":             true,
	".nuxt":             true,
	".svelte-kit":       true,
	".astro":            true,
	".turbo":            true,
	".parcel-cache":     true,
	".cache":            true,
	".gradle":           true,
	"coverage":          true,
	".coverage":         true,
	"htmlcov":           true,
	"__pycache__":       true,
	".pytest_cache":     true,
	".mypy_cache":       true,
	".ruff_cache":       true,
	".tox":              true,
	".venv":             true,
	"venv":              true,
	"tmp":               true,
	"temp":              true,
	".tmp":              true,
	".temp":             true,
	"test-results":      true,
	"playwright-report": true,
}

// findDestructive keeps the historical find behavior: -delete, or an
// -exec/-ok action that runs a recursive delete.
func findDestructive(args []string) bool {
	for i := 0; i < len(args); i++ {
		flag := strings.ToLower(args[i])
		if flag == "-delete" {
			return true
		}
		switch flag {
		case "-exec", "-execdir", "-ok", "-okdir":
			var nested []string
			j := i + 1
			for ; j < len(args); j++ {
				if args[j] == ";" || args[j] == "+" {
					break
				}
				nested = append(nested, args[j])
			}
			if nestedDestructive(nested) {
				return true
			}
			i = j
		}
	}
	return false
}

func nestedDestructive(words []string) bool {
	if len(words) == 0 {
		return false
	}
	switch commandBase(words[0]) {
	case "rm":
		return rmRecursiveOrForce(words[1:])
	case "remove-item":
		return removeItemDestructive(words[1:])
	case "rd", "rmdir", "del":
		return cmdRecursiveSwitch(words[1:])
	}
	return false
}

// remotePipeDenied blocks a network fetch piped into a shell or interpreter,
// including through tee and sudo and when chained after another command.
func remotePipeDenied(argv []string) bool {
	var stages [][]string
	var separators []string
	var current []string
	for _, token := range argv {
		if isControlOperator(token) {
			stages = append(stages, current)
			separators = append(separators, token)
			current = nil
			continue
		}
		current = append(current, token)
	}
	stages = append(stages, current)
	for i := 1; i < len(stages); i++ {
		if separators[i-1] != "|" || !stageIsInterpreter(stages[i]) {
			continue
		}
		for j := i - 1; j >= 0; j-- {
			if stageRunsFetch(stages[j]) {
				return true
			}
			if j > 0 && separators[j-1] != "|" {
				break
			}
		}
	}
	return false
}

func encodedPipeDenied(argv []string) bool {
	stages, separators := splitCommandSegments(argv)
	decoding := false
	for index, stage := range stages {
		if index > 0 && separators[index-1] != "|" {
			decoding = false
		}
		words := stripWrappers(stage)
		if isBase64Decode(words) {
			decoding = true
			continue
		}
		if decoding && stageIsPOSIXShell(stage) {
			return true
		}
	}
	return false
}

func isBase64Decode(words []string) bool {
	if len(words) == 0 || commandBase(words[0]) != "base64" {
		return false
	}
	for _, arg := range words[1:] {
		lower := strings.ToLower(arg)
		if lower == "--decode" {
			return true
		}
		if len(arg) > 1 && arg[0] == '-' && arg[1] != '-' && strings.ContainsAny(arg[1:], "dD") {
			return true
		}
	}
	return false
}

func stageIsPOSIXShell(stage []string) bool {
	words := stripWrappers(stage)
	if len(words) == 0 {
		return false
	}
	switch commandBase(words[0]) {
	case "sh", "bash", "zsh":
		return true
	default:
		return false
	}
}

func unsafePowerShellExecution(words []string) bool {
	if len(words) == 0 {
		return false
	}
	if words[0] == "&" || words[0] == "." {
		words = words[1:]
		if len(words) == 0 {
			return false
		}
	}
	base := commandBase(words[0])
	if base == "iex" || base == "invoke-expression" {
		return true
	}
	if base != "powershell" && base != "pwsh" {
		return false
	}
	for _, arg := range words[1:] {
		flag := strings.TrimSpace(strings.ToLower(arg))
		if strings.HasPrefix(flag, "/") {
			flag = "-" + strings.TrimPrefix(flag, "/")
		}
		name := strings.TrimLeft(flag, "-")
		if name == "encodedcommand" || name == "enc" || name == "ec" ||
			strings.HasPrefix(name, "encodedcommand:") || strings.HasPrefix(name, "encodedcommand=") {
			return true
		}
	}
	return false
}

func isControlOperator(token string) bool {
	switch token {
	case "&&", "||", ";", "|":
		return true
	default:
		return false
	}
}

func stageIsInterpreter(stage []string) bool {
	words := stripWrappers(stage)
	if len(words) == 0 {
		return false
	}
	return interpreterCommands[commandBase(words[0])]
}

func stageRunsFetch(stage []string) bool {
	words := stripWrappers(stage)
	if len(words) == 0 {
		return false
	}
	return fetchCommands[commandBase(words[0])]
}

var interpreterCommands = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true,
	"csh": true, "tcsh": true, "fish": true, "ash": true,
	"powershell": true, "pwsh": true, "cmd": true,
	"python": true, "python2": true, "python3": true,
	"node": true, "nodejs": true, "perl": true, "ruby": true, "php": true,
}

var fetchCommands = map[string]bool{
	"curl": true, "wget": true, "fetch": true, "aria2c": true,
	"invoke-webrequest": true, "invoke-restmethod": true, "iwr": true, "irm": true,
}

func rmRecursiveOrForce(args []string) bool {
	for _, arg := range args {
		if arg == "--recursive" || arg == "--force" {
			return true
		}
		if strings.HasPrefix(arg, "--") || !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		if strings.ContainsAny(arg, "rRf") {
			return true
		}
	}
	return false
}

// systemDestruction matches mkfs images and dd writes to block devices.
func systemDestruction(words []string) bool {
	if len(words) == 0 {
		return false
	}
	base := commandBase(words[0])
	if strings.HasPrefix(base, "mkfs") {
		return true
	}
	if base != "dd" {
		return false
	}
	for _, arg := range words[1:] {
		lower := strings.ToLower(strings.Trim(arg, `"'`))
		if !strings.HasPrefix(lower, "of=") {
			continue
		}
		target := strings.TrimPrefix(lower, "of=")
		if target == "/dev/null" {
			continue
		}
		if strings.HasPrefix(target, "/dev/") ||
			strings.HasPrefix(target, `\\.\`) ||
			strings.HasPrefix(target, "//./") {
			return true
		}
	}
	return false
}

var forkBombPattern = regexp.MustCompile(`[A-Za-z0-9_:.$-]+\s*\(\s*\)\s*\{[^}]*\|[^}]*&[^}]*\}`)

var (
	windowsDrivePathPattern    = regexp.MustCompile(`[A-Za-z]:\\[^ \t"'|&;<>]*`)
	windowsRelativePathPattern = regexp.MustCompile(
		`(^|[ \t"'(])(\.{1,2}\\[^ \t"'|&;<>]*)`,
	)
	windowsUNCPathPattern = regexp.MustCompile(
		`(^|[ \t"'(])(\\\\[^ \t"'|&;<>]*)`,
	)
)

// normalizeWindowsPathSeparators converts separators inside drive-letter,
// relative (.\ / ..\), and UNC paths to forward slashes before tokenization.
// The tokenizer treats a backslash as a POSIX escape, which would otherwise
// turn C:\Windows into C:Windows and defeat the workspace check.
func normalizeWindowsPathSeparators(command string) string {
	command = windowsDrivePathPattern.ReplaceAllStringFunc(command, func(match string) string {
		return strings.ReplaceAll(match, `\`, `/`)
	})
	for _, pattern := range []*regexp.Regexp{windowsRelativePathPattern, windowsUNCPathPattern} {
		command = pattern.ReplaceAllStringFunc(command, func(match string) string {
			prefix := ""
			if len(match) > 0 && !strings.HasPrefix(match, ".") && !strings.HasPrefix(match, `\`) {
				prefix = match[:1]
				match = match[1:]
			}
			return prefix + strings.ReplaceAll(match, `\`, `/`)
		})
	}
	return command
}

// highImpactArgv matches reversible but repository or infrastructure level
// commands that should be gated by policy rather than silently allowed.
func highImpactArgv(words []string) bool {
	if len(words) == 0 {
		return false
	}
	switch commandBase(words[0]) {
	case "git":
		return gitHighImpact(words)
	case "docker":
		return dockerHighImpact(words[1:])
	case "psql", "mysql", "mariadb", "sqlite3", "sqlcmd", "mongo", "mongosh",
		"clickhouse-client", "snowsql", "bq":
		return sqlHighImpact(words[1:])
	}
	return false
}

func gitHighImpact(words []string) bool {
	sub, rest := gitSubcommand(words)
	switch sub {
	case "push":
		for _, token := range rest {
			if token == "--force" || token == "-f" ||
				strings.HasPrefix(token, "--force") || isShortFFlag(token) {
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

func dockerHighImpact(args []string) bool {
	if len(args) < 2 {
		return false
	}
	first := strings.ToLower(args[0])
	second := strings.ToLower(args[1])
	if first == "system" && second == "prune" {
		return true
	}
	return first == "volume" && second == "prune"
}

// sqlHighImpact finds destructive SQL passed to a database client.
func sqlHighImpact(args []string) bool {
	joined := strings.ToLower(strings.Join(args, " "))
	return strings.Contains(joined, "drop table") ||
		strings.Contains(joined, "drop database") ||
		strings.Contains(joined, "truncate table")
}

func commandBase(word string) string {
	base := path.Base(strings.ReplaceAll(strings.ToLower(word), `\`, `/`))
	return strings.TrimSuffix(base, ".exe")
}

// workspaceRoot resolves the policy workspace once per evaluation. An empty
// root fails closed for path-bounded deletes.
func (p Policy) workspaceRoot() string {
	if strings.TrimSpace(p.WorkspaceRoot) != "" {
		if abs, err := filepath.Abs(p.WorkspaceRoot); err == nil {
			return filepath.Clean(abs)
		}
	}
	cwd, err := os.Getwd()
	if err != nil {
		return ""
	}
	return filepath.Clean(cwd)
}
