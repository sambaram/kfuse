package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"sync"

	"github.com/sambaram/kfuse/internal/budget"
)

const (
	maxSSELineBytes         = 1 << 20
	maxPooledScratchBytes   = 1 << 20
	inputTooLargeDenialText = "[kfuse: blocked tool call exceeding 256 KiB inspection limit]"
)

type assemblerScratch struct {
	line    []byte
	hold    []byte
	partial []byte
	event   []byte
}

var assemblerScratchPool = sync.Pool{
	New: func() any {
		return &assemblerScratch{
			line:    make([]byte, 0, 32<<10),
			hold:    make([]byte, 0, 32<<10),
			partial: make([]byte, 0, 4<<10),
			event:   make([]byte, 0, 256),
		}
	},
}

// Verdict is a metadata-only guardrail result. It never carries a command,
// path, or prompt. The name is not Decision: that type already belongs to
// the retry-loop detector in this package.
type Verdict struct {
	RuleID string
	Shadow bool
}

// Assembler filters one SSE response. Text lines are released immediately.
// A tool block is held until it closes, then forwarded unchanged or replaced
// with a text denial.
type Assembler struct {
	policy   Policy
	shadow   bool
	onDecide func(Verdict)

	lineBuf      []byte
	emit         []byte
	emitHint     int
	pendingEvent []byte

	scratch  *assemblerScratch
	holding  bool
	hold     []byte
	index    int
	name     string
	partial  []byte
	overflow bool
	swallow  bool
	// passthrough streams a held block unchanged after an overflow in shadow
	// mode. It bounds memory without mutating the shadow byte stream.
	passthrough bool
	denied      bool
	kind        streamKind
	tools       map[int]*openAITool
}

type streamKind int

const (
	kindUnknown streamKind = iota
	kindAnthropic
	kindOpenAI
)

type openAITool struct {
	index int
	id    string
	name  string
	args  []byte
}

// NewAssembler returns nil when policy is disabled so the proxy keeps the
// existing byte-for-byte read path.
func NewAssembler(provider budget.Provider, policy Policy, shadow bool, onDecide func(Verdict)) *Assembler {
	if !policy.Enabled {
		return nil
	}
	a := &Assembler{
		policy:   policy.Resolved(),
		shadow:   shadow,
		onDecide: onDecide,
	}
	switch provider {
	case budget.ProviderAnthropic:
		a.kind = kindAnthropic
	case budget.ProviderOpenAI, budget.ProviderOpenRouter, budget.ProviderGrok, budget.ProviderDeepSeek:
		a.kind = kindOpenAI
	}
	return a
}

// Push consumes one upstream chunk and returns bytes that may be forwarded now.
func (a *Assembler) Push(chunk []byte) []byte {
	if a == nil {
		return chunk
	}
	a.ensureScratch()
	a.lineBuf = append(a.lineBuf, chunk...)
	if len(a.lineBuf) > maxSSELineBytes && bytes.IndexByte(a.lineBuf, '\n') < 0 {
		if len(a.pendingEvent) > 0 {
			a.release(a.pendingEvent)
			a.pendingEvent = a.pendingEvent[:0]
		}
		if !a.holding {
			if a.shadow {
				// Shadow mode must not inject a synthetic event. Release the
				// buffered bytes and keep the shadow stream intact.
				a.release(a.lineBuf)
				a.lineBuf = a.lineBuf[:0]
				a.note(RuleInputTooLarge)
			} else {
				a.lineBuf = a.lineBuf[:0]
				a.emitDenial(a.index, RuleInputTooLarge)
			}
		} else if a.shadow {
			// Bound a shadow hold without mutating the stream.
			a.overflow = true
			a.passthrough = true
			a.release(a.hold)
			a.hold = a.hold[:0]
			a.release(a.lineBuf)
			a.lineBuf = a.lineBuf[:0]
		} else {
			a.lineBuf = a.lineBuf[:0]
			a.overflow = true
			a.hold = a.hold[:0]
			a.swallow = true
		}
	}
	a.emitHint = len(a.lineBuf)
	if a.holding {
		a.emitHint += len(a.hold) + 256
	}
	buf := a.lineBuf
	consumed := 0
	for {
		i := bytes.IndexByte(buf[consumed:], '\n')
		if i < 0 {
			break
		}
		line := buf[consumed : consumed+i+1]
		consumed += i + 1
		a.consume(line)
	}
	if consumed > 0 {
		remaining := copy(buf, buf[consumed:])
		a.lineBuf = buf[:remaining]
	}
	out := a.emit
	a.emit = nil
	a.emitHint = 0
	return out
}

// Finish flushes a trailing partial line. An unfinished tool block is denied.
func (a *Assembler) Finish() []byte {
	if a == nil {
		return nil
	}
	if len(a.lineBuf) > 0 {
		line := a.lineBuf
		a.lineBuf = a.lineBuf[:0]
		a.consume(line)
	}
	if len(a.pendingEvent) > 0 && !a.holding {
		a.release(a.pendingEvent)
		a.pendingEvent = a.pendingEvent[:0]
	}
	if a.holding {
		a.overflow = true
		if a.kind == kindOpenAI {
			a.finishOpenAI()
		} else {
			a.finishAnthropic()
		}
	}
	out := a.emit
	a.emit = nil
	a.releaseScratch()
	return out
}

func (a *Assembler) ensureScratch() {
	if a.scratch != nil {
		return
	}
	s := assemblerScratchPool.Get().(*assemblerScratch)
	a.scratch = s
	a.lineBuf = s.line[:0]
	a.hold = s.hold[:0]
	a.partial = s.partial[:0]
	a.pendingEvent = s.event[:0]
}

func (a *Assembler) releaseScratch() {
	s := a.scratch
	if s == nil {
		return
	}
	s.line = a.lineBuf[:0]
	s.hold = a.hold[:0]
	s.partial = a.partial[:0]
	s.event = a.pendingEvent[:0]
	clear(s.line[:cap(s.line)])
	clear(s.hold[:cap(s.hold)])
	clear(s.partial[:cap(s.partial)])
	clear(s.event[:cap(s.event)])
	if cap(s.line) <= maxPooledScratchBytes &&
		cap(s.hold) <= maxPooledScratchBytes &&
		cap(s.partial) <= maxPooledScratchBytes &&
		cap(s.event) <= maxPooledScratchBytes {
		assemblerScratchPool.Put(s)
	}
	a.scratch = nil
	a.lineBuf = nil
	a.hold = nil
	a.partial = nil
	a.pendingEvent = nil
}

func (a *Assembler) consume(line []byte) {
	payload := dataPayload(line)
	if a.holding && a.passthrough {
		a.release(line)
		if isAnthropicStop(payload) || isOpenAIFinish(payload) {
			a.finishHeld()
		}
		return
	}
	if a.holding && a.swallow {
		if isAnthropicStop(payload) || isOpenAIFinish(payload) {
			a.finishHeld()
		}
		return
	}
	if !a.holding {
		if isEventLine(line) {
			if len(a.pendingEvent) > 0 {
				a.release(a.pendingEvent)
			}
			a.pendingEvent = append(a.pendingEvent[:0], line...)
			return
		}
		if isAnthropicToolStart(payload) {
			a.kind = kindAnthropic
			a.beginHold(a.pendingEvent, line)
			a.pendingEvent = a.pendingEvent[:0]
			a.index, a.name = anthropicStart(payload)
			return
		}
		if isOpenAIToolLine(payload) {
			a.kind = kindOpenAI
			a.beginHold(a.pendingEvent, line)
			a.pendingEvent = a.pendingEvent[:0]
			a.absorbOpenAI(payload)
			if isOpenAIFinish(payload) {
				a.finishOpenAI()
			}
			return
		}
		if len(a.pendingEvent) > 0 {
			a.release(a.pendingEvent)
			a.pendingEvent = a.pendingEvent[:0]
		}
		a.release(line)
		return
	}
	if len(a.hold)+len(line) > maxToolInputBytes {
		a.overflow = true
		if a.shadow {
			// Preserve the shadow stream while bounding the buffer.
			a.hold = append(a.hold, line...)
			a.release(a.hold)
			a.hold = a.hold[:0]
			a.passthrough = true
			return
		}
		a.hold = a.hold[:0]
		a.swallow = true
		if isAnthropicStop(payload) || isOpenAIFinish(payload) {
			a.finishHeld()
		}
		return
	}
	a.hold = append(a.hold, line...)
	switch a.kind {
	case kindOpenAI:
		a.absorbOpenAI(payload)
		if isOpenAIFinish(payload) {
			a.finishOpenAI()
		}
	default:
		a.absorbAnthropic(payload)
		if isAnthropicStop(payload) {
			a.finishAnthropic()
		}
	}
}

func (a *Assembler) beginHold(prefix, line []byte) {
	a.holding = true
	a.hold = append(a.hold[:0], prefix...)
	a.hold = append(a.hold, line...)
	a.partial = a.partial[:0]
	a.overflow = false
	a.swallow = false
	a.passthrough = false
	if a.kind == kindOpenAI {
		if a.tools == nil {
			a.tools = make(map[int]*openAITool)
		} else {
			clear(a.tools)
		}
	}
	a.name = ""
	a.index = 0
}

func (a *Assembler) finishHeld() {
	if a.kind == kindOpenAI {
		a.finishOpenAI()
		return
	}
	a.finishAnthropic()
}

func (a *Assembler) absorbAnthropic(payload []byte) {
	if len(payload) == 0 || !bytes.Contains(payload, []byte("input_json_delta")) {
		return
	}
	var event anthropicEvent
	if json.Unmarshal(payload, &event) != nil {
		a.overflow = true
		return
	}
	if len(a.partial)+len(event.Delta.PartialJSON) > maxToolInputBytes {
		a.overflow = true
		return
	}
	a.partial = append(a.partial, event.Delta.PartialJSON...)
}

func (a *Assembler) finishAnthropic() {
	allowed, rule := true, ""
	if a.overflow {
		allowed, rule = false, RuleInputTooLarge
	} else {
		allowed, rule = a.policy.Evaluate(a.name, string(a.partial))
	}
	a.applyHold(allowed, rule, a.denialAnthropic(a.index, rule))
}

func (a *Assembler) absorbOpenAI(payload []byte) {
	if len(payload) == 0 || bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		return
	}
	var chunk openAIChunk
	if json.Unmarshal(payload, &chunk) != nil {
		return
	}
	for _, choice := range chunk.Choices {
		for _, call := range choice.Delta.ToolCalls {
			tool := a.tools[call.Index]
			if tool == nil {
				tool = &openAITool{index: call.Index}
				a.tools[call.Index] = tool
			}
			if call.ID != "" {
				tool.id = call.ID
			}
			if call.Function.Name != "" {
				tool.name = call.Function.Name
			}
			if len(tool.args)+len(call.Function.Arguments) > maxToolInputBytes {
				a.overflow = true
				continue
			}
			tool.args = append(tool.args, call.Function.Arguments...)
		}
	}
}

func (a *Assembler) finishOpenAI() {
	if a.overflow {
		a.applyHold(false, RuleInputTooLarge, openAIDenial(RuleInputTooLarge, nil))
		return
	}
	indexes := make([]int, 0, len(a.tools))
	for index := range a.tools {
		indexes = append(indexes, index)
	}
	sort.Ints(indexes)
	var kept []openAIToolCall
	denied := false
	rule := ""
	for _, index := range indexes {
		tool := a.tools[index]
		allowed, toolRule := a.policy.Evaluate(tool.name, string(tool.args))
		if allowed {
			kept = append(kept, openAIToolCall{
				Index: tool.index,
				ID:    tool.id,
				Function: openAIFunction{
					Name:      tool.name,
					Arguments: string(tool.args),
				},
			})
			continue
		}
		denied = true
		if rule == "" {
			rule = toolRule
		}
	}
	if !denied {
		a.applyHold(true, "", nil)
		return
	}
	a.applyHold(false, rule, openAIDenial(rule, kept))
}

func (a *Assembler) applyHold(allowed bool, rule string, replacement []byte) {
	switch {
	case allowed:
		a.release(a.hold)
	case a.shadow:
		a.release(a.hold)
		a.note(rule)
	default:
		a.release(replacement)
		a.note(rule)
		a.denied = true
	}
	a.holding = false
	a.hold = a.hold[:0]
	a.partial = a.partial[:0]
	a.overflow = false
	a.swallow = false
	a.passthrough = false
	a.name = ""
	clear(a.tools)
}

func (a *Assembler) release(line []byte) {
	if len(line) == 0 {
		return
	}
	if a.denied && !a.shadow {
		line = patchStopReason(line)
	}
	if len(a.emit) == 0 && cap(a.emit) == 0 && a.emitHint > 0 {
		a.emit = make([]byte, 0, a.emitHint)
	}
	a.emit = append(a.emit, line...)
}

func (a *Assembler) emitDenial(index int, rule string) {
	if a.kind == kindOpenAI {
		a.release(openAIDenial(rule, nil))
	} else {
		a.release(a.denialAnthropic(index, rule))
	}
	a.note(rule)
	a.denied = true
}

func (a *Assembler) note(rule string) {
	if rule == "" || a.onDecide == nil {
		return
	}
	a.onDecide(Verdict{RuleID: rule, Shadow: a.shadow})
}

func (a *Assembler) denialAnthropic(index int, rule string) []byte {
	if rule == "" {
		rule = RuleDestructiveShell
	}
	text := denialText(rule)
	start := fmt.Sprintf("event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":%d,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n", index)
	delta, err := json.Marshal(anthropicEvent{
		Type:  "content_block_delta",
		Index: index,
		Delta: anthropicDelta{Type: "text_delta", Text: text},
		Rule:  ruleMetadata(rule),
	})
	if err != nil {
		delta = []byte(`{"type":"content_block_delta","delta":{"type":"text_delta","text":"kfuse blocked this tool call."}}`)
	}
	stop := fmt.Sprintf("event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":%d}\n\n", index)
	return []byte(start + "event: content_block_delta\ndata: " + string(delta) + "\n\n" + stop)
}

func denialText(rule string) string {
	if rule == RuleInputTooLarge {
		return inputTooLargeDenialText
	}
	return fmt.Sprintf("kfuse blocked this tool call (%s). Stop and ask the user before retrying.", rule)
}

func ruleMetadata(rule string) string {
	if rule == RuleInputTooLarge {
		return rule
	}
	return ""
}

func patchStopReason(line []byte) []byte {
	const oldReason = `"tool_use"`
	const newReason = `"end_turn"`
	key := []byte(`"stop_reason"`)
	for offset := 0; offset < len(line); {
		keyAt := bytes.Index(line[offset:], key)
		if keyAt < 0 {
			break
		}
		keyAt += offset
		valueAt := keyAt + len(key)
		for valueAt < len(line) && isJSONSpace(line[valueAt]) {
			valueAt++
		}
		if valueAt >= len(line) || line[valueAt] != ':' {
			offset = keyAt + len(key)
			continue
		}
		valueAt++
		for valueAt < len(line) && isJSONSpace(line[valueAt]) {
			valueAt++
		}
		if bytes.HasPrefix(line[valueAt:], []byte(oldReason)) {
			copy(line[valueAt:valueAt+len(newReason)], newReason)
			offset = valueAt + len(newReason)
			continue
		}
		offset = valueAt
	}
	return line
}

func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\n' || b == '\r'
}

func dataPayload(line []byte) []byte {
	trim := bytes.TrimSpace(line)
	if !bytes.HasPrefix(trim, []byte("data:")) {
		return nil
	}
	return bytes.TrimSpace(trim[len("data:"):])
}

func anthropicStart(payload []byte) (int, string) {
	var event anthropicEvent
	if json.Unmarshal(payload, &event) != nil {
		return 0, ""
	}
	return event.Index, event.ContentBlock.Name
}

func isEventLine(line []byte) bool {
	trim := bytes.TrimSpace(line)
	return bytes.HasPrefix(trim, []byte("event:"))
}

func isAnthropicToolStart(payload []byte) bool {
	return bytes.Contains(payload, []byte(`"content_block_start"`)) && bytes.Contains(payload, []byte(`"tool_use"`))
}

func isAnthropicStop(payload []byte) bool {
	return bytes.Contains(payload, []byte(`"content_block_stop"`))
}

func isOpenAIToolLine(payload []byte) bool {
	if len(payload) == 0 || bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		return false
	}
	// Keep the hot text-delta path cheap; only lines that mention the field
	// are worth decoding.
	if !bytes.Contains(payload, []byte(`"tool_calls"`)) {
		return false
	}
	var chunk openAIChunk
	if json.Unmarshal(payload, &chunk) != nil {
		return false
	}
	for _, choice := range chunk.Choices {
		if len(choice.Delta.ToolCalls) > 0 {
			return true
		}
	}
	return false
}

func isOpenAIFinish(payload []byte) bool {
	if len(payload) == 0 || bytes.Equal(bytes.TrimSpace(payload), []byte("[DONE]")) {
		return false
	}
	if !bytes.Contains(payload, []byte(`"finish_reason"`)) {
		return false
	}
	var chunk openAIChunk
	if json.Unmarshal(payload, &chunk) != nil {
		return false
	}
	for _, choice := range chunk.Choices {
		if choice.FinishReason != nil && *choice.FinishReason != "" {
			return true
		}
	}
	return false
}

func openAIDenial(rule string, kept []openAIToolCall) []byte {
	if rule == "" {
		rule = RuleDestructiveShell
	}
	delta := map[string]any{"content": denialText(rule)}
	if len(kept) > 0 {
		delta["tool_calls"] = kept
	}
	payload := map[string]any{
		"choices": []any{
			map[string]any{
				"index":         0,
				"delta":         delta,
				"finish_reason": "stop",
			},
		},
	}
	if metadata := ruleMetadata(rule); metadata != "" {
		payload["kfuse_rule"] = metadata
	}
	body, err := json.Marshal(payload)
	if err != nil {
		body = []byte(`{"choices":[{"index":0,"delta":{"content":"kfuse blocked this tool call."},"finish_reason":"stop"}]}`)
	}

	const sseOverhead = 8 // len("data: ") + len("\n\n")
	maxInt := int(^uint(0) >> 1)
	capHint := 0
	if len(body) <= maxInt-sseOverhead {
		capHint = len(body) + sseOverhead
	}

	out := make([]byte, 0, capHint)
	out = append(out, "data: "...)
	out = append(out, body...)
	out = append(out, "\n\n"...)
	return out
}

type anthropicEvent struct {
	Type         string `json:"type"`
	Index        int    `json:"index"`
	Rule         string `json:"kfuse_rule,omitempty"`
	ContentBlock struct {
		Type string `json:"type"`
		Name string `json:"name"`
		ID   string `json:"id"`
	} `json:"content_block,omitempty"`
	Delta anthropicDelta `json:"delta,omitempty"`
}

type anthropicDelta struct {
	Type        string `json:"type,omitempty"`
	Text        string `json:"text,omitempty"`
	PartialJSON string `json:"partial_json,omitempty"`
}

type openAIChunk struct {
	Choices []struct {
		Delta struct {
			Content   string           `json:"content"`
			ToolCalls []openAIToolCall `json:"tool_calls"`
		} `json:"delta"`
		FinishReason *string `json:"finish_reason"`
	} `json:"choices"`
}

type openAIToolCall struct {
	Index    int            `json:"index"`
	ID       string         `json:"id,omitempty"`
	Function openAIFunction `json:"function"`
}

type openAIFunction struct {
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
}
