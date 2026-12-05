// Package guard detects repeated failing tool calls and semantically repeated
// outbound agent requests. Identical model/tool/argument/error fingerprints or
// identical generic user/tool-result payloads inside the window trip a hard
// stop before more upstream spend is incurred.
package guard

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultThreshold is the number of identical payloads that trips the
	// breaker.
	DefaultThreshold = 3
	// DefaultWindow is the sliding window over which repeats are counted.
	DefaultWindow = 60 * time.Second
	// FileEditTripCount is the number of edits to the same file inside the
	// window that trips the breaker in smart mode. The threshold is inclusive,
	// so six edits trip after "more than five" repeated modifications.
	FileEditTripCount = 6
	// maxObservations bounds memory even when a broken agent sends requests
	// continuously inside the configured window.
	maxObservations = 4096
)

// Mode controls how loop fingerprints normalize tool calls. Smart mode
// collapses shell flag variants and tracks repeated edits to the same file;
// exact mode hashes the full normalized arguments exactly as before.
type Mode string

const (
	// ModeSmart is the default fingerprinting mode.
	ModeSmart Mode = "smart"
	// ModeExact preserves byte-for-byte argument matching.
	ModeExact Mode = "exact"
)

var (
	isoTimestampPattern = regexp.MustCompile(
		`\b\d{4}-\d{2}-\d{2}[Tt ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b`,
	)
	uuidPattern = regexp.MustCompile(
		`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`,
	)
	attemptCounterPattern = regexp.MustCompile(
		`(?i)\b((?:attempt|retry)(?:_?(?:count|number|num))?|tries|turn|iteration|loop)([ \t]*[:=#-]?[ \t]*)\d+\b`,
	)
	exitStatusPattern = regexp.MustCompile(`(?i)^exit[ \t]+(?:code|status)(?::|[ \t])[ \t]*[1-9]\d*\b`)
)

// Config configures a Detector. Threshold or Window <= 0 disables detection.
type Config struct {
	Threshold int
	Window    time.Duration
	// Mode is ModeSmart (default) or ModeExact.
	Mode Mode
	// Now is a test seam. nil means time.Now.
	Now func() time.Time
}

// Signal describes a repeated request. It deliberately carries no request
// content: only the model label, the repeat count, and whether this observation
// crossed the threshold for the first time in the window.
type Signal struct {
	Model string
	// Tool is the sanitized tool name for a repeated failing tool call. It is
	// empty for generic semantic loops.
	Tool  string
	Count int
	First bool
}

// Detector counts fingerprint occurrences inside a sliding window.
type Detector struct {
	threshold int
	window    time.Duration
	mode      Mode
	now       func() time.Time

	mu         sync.Mutex
	events     []observation
	head       int
	size       int
	counts     map[[32]byte]int
	fileCounts map[[32]byte]int
}

type observation struct {
	hash         [32]byte
	secondary    [32]byte
	hasSecondary bool
	at           time.Time
}

// New builds a detector. A nil-safe disabled detector is still returned so the
// proxy can call Observe unconditionally.
func New(cfg Config) *Detector {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	threshold := cfg.Threshold
	if threshold > maxObservations {
		threshold = maxObservations
	}
	capacity := threshold*2 + 1
	if capacity < 64 {
		capacity = 64
	}
	if capacity > maxObservations {
		capacity = maxObservations
	}
	mode := cfg.Mode
	if mode != ModeExact {
		mode = ModeSmart
	}
	return &Detector{
		threshold:  threshold,
		window:     cfg.Window,
		mode:       mode,
		now:        cfg.Now,
		events:     make([]observation, capacity),
		counts:     make(map[[32]byte]int),
		fileCounts: make(map[[32]byte]int),
	}
}

// Enabled reports whether loop detection is active.
func (d *Detector) Enabled() bool {
	return d != nil && d.threshold > 0 && d.window > 0
}

// Observe fingerprints the outbound JSON body and records it. It returns the
// signal and true when the same fingerprint has been seen at least Threshold
// times inside the window.
func (d *Detector) Observe(body []byte) (Signal, bool) {
	if !d.Enabled() {
		return Signal{}, false
	}
	fp, ok := fingerprintForLoop(body, d.mode)
	if !ok {
		return Signal{}, false
	}
	fp.content = normalizeVolatileContent(fp.content)
	sum := sha256.Sum256([]byte(fp.model + "\x00" + fp.content))
	var secondary [32]byte
	if fp.hasSecondary {
		secondary = sha256.Sum256([]byte(fp.secondary))
	}

	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.now()
	for d.size > 0 && now.Sub(d.events[d.head].at) > d.window {
		d.expireOldest()
	}
	if d.size == len(d.events) {
		d.expireOldest()
	}
	if fp.commandSucceeded {
		d.clearFileCountsLocked()
	}

	d.counts[sum]++
	index := (d.head + d.size) % len(d.events)
	d.events[index] = observation{
		hash:         sum,
		secondary:    secondary,
		hasSecondary: fp.hasSecondary,
		at:           now,
	}
	d.size++
	count := d.counts[sum]

	fileCount := 0
	if fp.hasSecondary {
		d.fileCounts[secondary]++
		fileCount = d.fileCounts[secondary]
	}
	primaryTripped := fp.trippable && count >= d.threshold
	fileTripped := fileCount >= FileEditTripCount
	tripped := primaryTripped || fileTripped
	first := (primaryTripped && count == d.threshold) ||
		(fileTripped && fileCount == FileEditTripCount)
	reported := count
	if fileCount > reported {
		reported = fileCount
	}
	return Signal{Model: fp.model, Tool: fp.tool, Count: reported, First: first}, tripped
}

func (d *Detector) expireOldest() {
	if d.size == 0 {
		return
	}
	old := d.events[d.head]
	d.events[d.head] = observation{}
	d.head = (d.head + 1) % len(d.events)
	d.size--
	d.counts[old.hash]--
	if d.counts[old.hash] <= 0 {
		delete(d.counts, old.hash)
	}
	if old.hasSecondary {
		d.fileCounts[old.secondary]--
		if d.fileCounts[old.secondary] <= 0 {
			delete(d.fileCounts, old.secondary)
		}
	}
}

// clearFileCountsLocked resets the repeated-file-edit counter after a command
// succeeds. Active observations lose their secondary tag so they cannot
// decrement a fresh count when they later expire.
func (d *Detector) clearFileCountsLocked() {
	if len(d.fileCounts) == 0 {
		return
	}
	d.fileCounts = make(map[[32]byte]int)
	for i := range d.events {
		d.events[i].secondary = [32]byte{}
		d.events[i].hasSecondary = false
	}
}

// normalizeVolatileContent removes retry-specific noise while preserving the
// conversational content that distinguishes genuinely different requests.
func normalizeVolatileContent(content string) string {
	content = isoTimestampPattern.ReplaceAllString(content, "<timestamp>")
	content = uuidPattern.ReplaceAllString(content, "<uuid>")
	content = attemptCounterPattern.ReplaceAllString(content, "$1$2<count>")
	return content
}

// fingerprint preserves the original package-level helper contract for
// callers that only need a model/content summary.
func fingerprint(body []byte) (model, content string, ok bool) {
	var payload struct {
		Model    string          `json:"model"`
		Messages []message       `json:"messages"`
		Input    json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return "", "", false
	}
	content = lastMessageContent(payload.Messages)
	if content == "" && len(payload.Input) > 0 {
		content = inputContent(payload.Input)
	}
	if content == "" {
		return "", "", false
	}
	return payload.Model, content, true
}

// loopFingerprint is the content-free key material for one outbound request.
type loopFingerprint struct {
	model     string
	content   string
	tool      string
	trippable bool
	// hasSecondary marks repeated-file-edit tracking in smart mode.
	secondary    string
	hasSecondary bool
	// commandSucceeded resets the repeated-file-edit counter.
	commandSucceeded bool
}

// fingerprintForLoop extracts a content-free loop key. A completed tool call is
// identified by model, tool name, normalized arguments, and its error outcome.
// Successful tool calls are retained in the ring for accurate signatures but
// cannot trip it; requests without a paired tool call retain the semantic
// last-user/tool-result fallback for generic API traffic.
func fingerprintForLoop(body []byte, mode Mode) (loopFingerprint, bool) {
	var payload struct {
		Model    string          `json:"model"`
		Messages []message       `json:"messages"`
		Contents []message       `json:"contents"`
		Input    json.RawMessage `json:"input"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return loopFingerprint{}, false
	}

	messages := payload.Messages
	if len(payload.Contents) > 0 {
		messages = append(append([]message(nil), messages...), payload.Contents...)
	}
	if outcome, found := latestToolOutcome(messages, payload.Input); found && outcome.paired {
		fp := loopFingerprint{
			model: payload.Model,
			content: "tool\x00" + outcome.name + "\x00" +
				normalizeToolArguments(outcome.arguments) + "\x00" +
				strconv.FormatBool(outcome.err),
			tool:      outcome.name,
			trippable: outcome.err,
		}
		if mode != ModeExact {
			applySmartFingerprint(&fp, outcome)
		}
		return fp, true
	}

	content := lastMessageContent(payload.Messages)
	if content == "" && len(payload.Input) > 0 {
		content = inputContent(payload.Input)
	}
	if content == "" {
		return loopFingerprint{}, false
	}
	return loopFingerprint{model: payload.Model, content: "content\x00" + content, trippable: true}, true
}

// applySmartFingerprint collapses shell flag variants into an executable plus
// primary-subcommand signature and adds a repeated-file-edit secondary key.
// Non-command tools keep the exact primary hash.
func applySmartFingerprint(fp *loopFingerprint, outcome toolOutcome) {
	if isCommandTool(outcome.name, outcome.arguments) {
		if command := extractCommand(outcome.arguments); command != "" {
			if base := baseCommand(command); base != "" {
				fp.content = "tool\x00" + outcome.name + "\x00smart\x00" +
					base + "\x00" + strconv.FormatBool(outcome.err)
				fp.commandSucceeded = !outcome.err
				return
			}
		}
	}
	if isFileEditTool(outcome.name) {
		if path := extractFilePath(outcome.arguments); path != "" {
			fp.secondary = outcome.name + "\x00" + path
			fp.hasSecondary = true
		}
	}
}

var commandToolNames = map[string]struct{}{
	"bash": {}, "sh": {}, "shell": {}, "zsh": {}, "exec": {}, "execute": {},
	"execute_command": {}, "run_command": {}, "terminal": {}, "local_shell": {},
	"run_terminal_cmd": {}, "shell_command": {},
}

// isCommandTool recognizes shell/command tools by name or by a command/cmd
// argument key.
func isCommandTool(name, arguments string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	if _, ok := commandToolNames[normalized]; ok {
		return true
	}
	for _, marker := range []string{"command", "shell", "terminal", "bash"} {
		if strings.Contains(normalized, marker) {
			return true
		}
	}
	trimmed := strings.TrimSpace(arguments)
	if !strings.HasPrefix(trimmed, "{") {
		return false
	}
	var object map[string]json.RawMessage
	if json.Unmarshal([]byte(trimmed), &object) != nil {
		return false
	}
	_, hasCommand := object["command"]
	_, hasCmd := object["cmd"]
	return hasCommand || hasCmd
}

// extractCommand returns the shell command carried by command/cmd arguments.
func extractCommand(arguments string) string {
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &object) == nil {
			for _, key := range []string{"command", "cmd"} {
				raw, ok := object[key]
				if !ok {
					continue
				}
				var command string
				if json.Unmarshal(raw, &command) == nil && strings.TrimSpace(command) != "" {
					return command
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "\"") {
		var command string
		if json.Unmarshal([]byte(trimmed), &command) == nil {
			return command
		}
		return ""
	}
	return trimmed
}

// extractFilePath returns the target path carried by common edit-tool argument
// shapes.
func extractFilePath(arguments string) string {
	trimmed := strings.TrimSpace(arguments)
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if strings.HasPrefix(trimmed, "{") {
		var object map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &object) != nil {
			return ""
		}
		for _, key := range []string{
			"file_path", "path", "file", "filename", "target_file", "target",
		} {
			raw, ok := object[key]
			if !ok {
				continue
			}
			var path string
			if json.Unmarshal(raw, &path) == nil {
				if path = strings.TrimSpace(path); path != "" {
					return path
				}
			}
		}
		return ""
	}
	if strings.HasPrefix(trimmed, "\"") {
		var path string
		if json.Unmarshal([]byte(trimmed), &path) == nil {
			return strings.TrimSpace(path)
		}
		return ""
	}
	return trimmed
}

// isFileEditTool recognizes file mutation tools. The primary hash stays exact;
// the secondary signature is used only for repeated-edit tracking.
func isFileEditTool(name string) bool {
	normalized := strings.ToLower(strings.TrimSpace(name))
	normalized = strings.ReplaceAll(normalized, "-", "_")
	for _, marker := range []string{
		"edit_file", "write_file", "str_replace", "apply_patch",
		"replace_in_file", "create_file", "edit", "write", "replace", "patch",
	} {
		if normalized == marker || strings.Contains(normalized, marker) {
			return true
		}
	}
	return false
}

var subcommandExecutables = map[string]struct{}{
	"go": {}, "git": {}, "cargo": {}, "npm": {}, "pnpm": {}, "yarn": {},
	"bun": {}, "docker": {}, "kubectl": {}, "helm": {}, "pip": {},
	"pip3": {}, "uv": {}, "poetry": {}, "dotnet": {}, "mvn": {}, "gradle": {},
	"make": {}, "terraform": {}, "aws": {}, "gcloud": {}, "az": {},
}

// baseCommand reduces a shell command to its executable and primary
// subcommand, stripping flags and their values. Executables without
// subcommands keep only the executable name so `pytest`, `pytest -v`, and
// `pytest tests/` share one retry signature.
func baseCommand(command string) string {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return ""
	}
	i := 0
	for i < len(fields) && isEnvAssignment(fields[i]) {
		i++
	}
	for i < len(fields) {
		switch executableBase(fields[i]) {
		case "sudo", "env", "time", "nohup", "command", "exec":
			i++
			for i < len(fields) && isEnvAssignment(fields[i]) {
				i++
			}
			continue
		}
		break
	}
	if i >= len(fields) {
		return ""
	}
	exe := executableBase(fields[i])
	if exe == "" {
		return ""
	}
	i++
	if _, hasSubcommands := subcommandExecutables[exe]; !hasSubcommands {
		return exe
	}

	sub := ""
	for i < len(fields) {
		token := strings.Trim(fields[i], `"'`)
		i++
		if token == "" || token == "--" {
			continue
		}
		if strings.HasPrefix(token, "-") {
			if !strings.Contains(token, "=") && i < len(fields) &&
				!strings.HasPrefix(fields[i], "-") {
				i++
			}
			continue
		}
		sub = token
		break
	}
	if sub == "" {
		return exe
	}
	switch exe {
	case "npm", "pnpm", "yarn", "bun":
		if sub == "run" || sub == "exec" {
			for i < len(fields) {
				token := strings.Trim(fields[i], `"'`)
				i++
				if token == "" || token == "--" || strings.HasPrefix(token, "-") {
					continue
				}
				return exe + " " + sub + " " + token
			}
		}
	}
	return exe + " " + sub
}

func executableBase(token string) string {
	token = strings.Trim(token, `"'`)
	token = strings.ReplaceAll(token, `\`, "/")
	if index := strings.LastIndex(token, "/"); index >= 0 {
		token = token[index+1:]
	}
	token = strings.ToLower(token)
	return strings.TrimSuffix(token, ".exe")
}

func isEnvAssignment(token string) bool {
	key, _, ok := strings.Cut(token, "=")
	if !ok || key == "" {
		return false
	}
	for i, r := range key {
		switch {
		case r == '_':
		case r >= 'A' && r <= 'Z':
		case r >= 'a' && r <= 'z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return true
}

type message struct {
	Role         string               `json:"role"`
	Type         string               `json:"type"`
	Content      json.RawMessage      `json:"content"`
	Output       json.RawMessage      `json:"output"`
	Parts        json.RawMessage      `json:"parts"`
	Name         string               `json:"name"`
	ToolCallID   string               `json:"tool_call_id"`
	IsError      bool                 `json:"is_error"`
	ToolCalls    []toolCallDefinition `json:"tool_calls"`
	FunctionCall *toolFunction        `json:"function_call"`
}

type toolCallDefinition struct {
	ID        string          `json:"id"`
	Function  toolFunction    `json:"function"`
	Type      string          `json:"type"`
	Name      string          `json:"name"`
	Input     json.RawMessage `json:"input"`
	Args      json.RawMessage `json:"args"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolFunction struct {
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type toolOutcome struct {
	paired    bool
	name      string
	arguments string
	err       bool
}

type toolObject struct {
	Type              string              `json:"type"`
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	ToolUseID         string              `json:"tool_use_id"`
	ToolCallID        string              `json:"tool_call_id"`
	CallID            string              `json:"call_id"`
	Arguments         json.RawMessage     `json:"arguments"`
	Args              json.RawMessage     `json:"args"`
	Input             json.RawMessage     `json:"input"`
	Content           json.RawMessage     `json:"content"`
	Output            json.RawMessage     `json:"output"`
	Response          json.RawMessage     `json:"response"`
	IsError           bool                `json:"is_error"`
	Function          *toolFunction       `json:"function"`
	FunctionCall      *toolCallDefinition `json:"function_call"`
	FunctionCallCamel *toolCallDefinition `json:"functionCall"`
	FunctionResp      *toolResponse       `json:"functionResponse"`
}

type toolResponse struct {
	Name     string          `json:"name"`
	Response json.RawMessage `json:"response"`
}

type toolCallRef struct {
	name      string
	arguments string
}

func latestToolOutcome(messages []message, input json.RawMessage) (toolOutcome, bool) {
	callsByID := make(map[string]toolCallRef)
	callsByName := make(map[string]toolCallRef)
	var latest toolOutcome
	found := false

	register := func(call toolCallRef, id string) {
		if call.name == "" {
			return
		}
		if id != "" {
			callsByID[id] = call
		}
		callsByName[call.name] = call
	}
	record := func(id, name string, output json.RawMessage, explicitError bool) {
		call, paired := callsByID[id]
		if !paired && name != "" {
			call, paired = callsByName[name]
		}
		if name == "" {
			name = call.name
		}
		latest = toolOutcome{
			paired:    paired,
			name:      name,
			arguments: call.arguments,
			err:       explicitError || toolOutputIsError(output),
		}
		found = true
	}

	for _, msg := range messages {
		for _, call := range msg.ToolCalls {
			register(toolCallFromDefinition(call), call.ID)
		}
		if msg.FunctionCall != nil {
			register(toolCallRef{name: msg.FunctionCall.Name, arguments: rawArgumentText(msg.FunctionCall.Arguments)}, "")
		}
		if isToolResultMessage(msg) {
			record(msg.ToolCallID, msg.Name, msg.Content, msg.IsError)
		}
		walkToolContent(msg.Content, register, record)
		walkToolContent(msg.Parts, register, record)
	}
	if len(input) > 0 {
		walkToolInput(input, register, record)
	}
	return latest, found
}

func isToolResultMessage(msg message) bool {
	return msg.Role == "tool" ||
		msg.Role == "function" ||
		msg.Type == "function_call_output"
}

func toolCallFromDefinition(call toolCallDefinition) toolCallRef {
	name := call.Name
	if name == "" {
		name = call.Function.Name
	}
	arguments := call.Arguments
	if len(arguments) == 0 {
		arguments = call.Function.Arguments
	}
	if len(arguments) == 0 {
		arguments = call.Input
	}
	if len(arguments) == 0 {
		arguments = call.Args
	}
	return toolCallRef{name: name, arguments: rawArgumentText(arguments)}
}

func walkToolContent(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed[0] != '[' {
		return
	}
	var items []json.RawMessage
	if json.Unmarshal(raw, &items) != nil {
		return
	}
	for _, item := range items {
		walkToolObject(item, register, record)
	}
}

func walkToolInput(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" || trimmed[0] == '"' {
		return
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) != nil {
			return
		}
		for _, item := range items {
			walkToolObject(item, register, record)
		}
		return
	}
	if trimmed[0] == '{' {
		walkToolObject(raw, register, record)
	}
}

func walkToolObject(raw json.RawMessage, register func(toolCallRef, string), record func(string, string, json.RawMessage, bool)) {
	var item toolObject
	if json.Unmarshal(raw, &item) != nil {
		return
	}

	switch {
	case item.FunctionCall != nil:
		register(toolCallFromDefinition(*item.FunctionCall), firstNonEmpty(item.ID, item.FunctionCall.ID, item.CallID))
	case item.FunctionCallCamel != nil:
		register(toolCallFromDefinition(*item.FunctionCallCamel), firstNonEmpty(item.ID, item.FunctionCallCamel.ID, item.CallID))
	case item.Function != nil:
		register(toolCallFromDefinition(toolCallDefinition{Function: *item.Function}), firstNonEmpty(item.ID, item.CallID))
	case item.Type == "tool_use" || item.Type == "function_call":
		register(toolCallRef{name: item.Name, arguments: rawArgumentText(firstRaw(item.Arguments, item.Input, item.Args))},
			firstNonEmpty(item.ID, item.CallID, item.ToolCallID))
	}

	output := firstRaw(item.Output, item.Content, item.Response)
	if item.FunctionResp != nil {
		output = item.FunctionResp.Response
		record(firstNonEmpty(item.CallID, item.ToolCallID), item.FunctionResp.Name, output, item.IsError)
		return
	}
	if item.Type == "tool_result" || item.Type == "function_call_output" {
		record(firstNonEmpty(item.ToolUseID, item.CallID, item.ToolCallID), item.Name, output, item.IsError)
	}
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func firstRaw(values ...json.RawMessage) json.RawMessage {
	for _, value := range values {
		if len(value) > 0 && strings.TrimSpace(string(value)) != "null" {
			return value
		}
	}
	return nil
}

func rawArgumentText(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
	}
	return trimmed
}

func normalizeToolArguments(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var value any
	decoder := json.NewDecoder(strings.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err == nil {
		var trailing any
		if decoder.Decode(&trailing) == nil {
			return strings.Join(strings.Fields(raw), " ")
		}
		encoded, err := json.Marshal(value)
		if err == nil {
			return string(encoded)
		}
	}
	return strings.Join(strings.Fields(raw), " ")
}

func toolOutputIsError(raw json.RawMessage) bool {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return false
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return textLooksLikeToolError(trimmed)
		}
		inner := strings.TrimSpace(text)
		if (strings.HasPrefix(inner, "{") || strings.HasPrefix(inner, "[")) && toolOutputIsError(json.RawMessage(inner)) {
			return true
		}
		return textLooksLikeToolError(text)
	}
	if trimmed[0] == '[' {
		var items []json.RawMessage
		if json.Unmarshal(raw, &items) == nil {
			for _, item := range items {
				if toolOutputIsError(item) {
					return true
				}
			}
		}
		return textLooksLikeToolError(extractContent(raw))
	}
	if trimmed[0] == '{' {
		var object map[string]any
		if json.Unmarshal(raw, &object) == nil {
			if explicitToolErrorObject(object) {
				return true
			}
		}
		text := extractContent(raw)
		if text != "" {
			return textLooksLikeToolError(text)
		}
		return textLooksLikeToolError(trimmed)
	}
	return textLooksLikeToolError(trimmed)
}

func explicitToolErrorObject(object map[string]any) bool {
	if value, ok := object["is_error"].(bool); ok && value {
		return true
	}
	if value, ok := object["error"]; ok && value != nil {
		switch typed := value.(type) {
		case string:
			return strings.TrimSpace(typed) != ""
		case bool:
			return typed
		default:
			return true
		}
	}
	if value, ok := object["success"].(bool); ok && !value {
		return true
	}
	if value, ok := object["ok"].(bool); ok && !value {
		return true
	}
	if status, ok := object["status"].(string); ok {
		switch strings.ToLower(strings.TrimSpace(status)) {
		case "error", "failed", "failure":
			return true
		}
	}
	return false
}

func textLooksLikeToolError(text string) bool {
	text = strings.ToLower(strings.TrimSpace(text))
	if text == "" {
		return false
	}
	if exitStatusPattern.MatchString(text) {
		return true
	}
	for _, prefix := range []string{
		"error:", "error -", "error (", "error code ", "error message ",
		"error occurred", "error while ", "error executing", "error running",
		"failed:", "failed ", "failure:", "failure ",
		"exception:", "exception ", "panic:", "panic ", "fatal:", "fatal ",
		"permission denied", "access denied", "command failed", "tool error",
		"traceback (most recent call last)",
		"cannot ", "could not ", "unable to ", "not found:",
	} {
		if strings.HasPrefix(text, prefix) {
			return true
		}
	}
	return false
}

func lastMessageContent(messages []message) string {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if !isConversational(m.Role, m.Type) {
			continue
		}
		if text := extractContent(m.Content); text != "" {
			return text
		}
		if text := extractContent(m.Output); text != "" {
			return text
		}
	}
	return ""
}

func isConversational(role, typ string) bool {
	switch role {
	case "user", "tool", "function":
		return true
	}
	switch typ {
	case "tool_result", "function_call_output":
		return true
	}
	return false
}

func inputContent(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	if trimmed[0] == '"' {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
		return ""
	}
	if trimmed[0] == '[' {
		var items []message
		if json.Unmarshal(raw, &items) != nil {
			return ""
		}
		return lastMessageContent(items)
	}
	var item message
	if json.Unmarshal(raw, &item) == nil && isConversational(item.Role, item.Type) {
		if text := extractContent(item.Content); text != "" {
			return text
		}
		return extractContent(item.Output)
	}
	return ""
}

// extractContent returns the text carried by a string, a content-part array,
// or a nested tool-result object. Parts are joined with NUL so concatenation
// cannot create a collision between different part boundaries.
func extractContent(raw json.RawMessage) string {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return ""
	}
	switch trimmed[0] {
	case '"':
		var text string
		if json.Unmarshal(raw, &text) != nil {
			return ""
		}
		return text
	case '[':
		var parts []json.RawMessage
		if json.Unmarshal(raw, &parts) != nil {
			return ""
		}
		texts := make([]string, 0, len(parts))
		for _, part := range parts {
			if text := extractContent(part); text != "" {
				texts = append(texts, text)
			}
		}
		return strings.Join(texts, "\x00")
	case '{':
		var part struct {
			Text    string          `json:"text"`
			Content json.RawMessage `json:"content"`
			Output  json.RawMessage `json:"output"`
		}
		if json.Unmarshal(raw, &part) != nil {
			return ""
		}
		texts := make([]string, 0, 3)
		if part.Text != "" {
			texts = append(texts, part.Text)
		}
		if text := extractContent(part.Content); text != "" {
			texts = append(texts, text)
		}
		if text := extractContent(part.Output); text != "" {
			texts = append(texts, text)
		}
		return strings.Join(texts, "\x00")
	default:
		return ""
	}
}
