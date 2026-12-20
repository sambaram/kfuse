// Package sse classifies one SSE data payload as text, a tool invocation, or
// another frame. The assembler owns the only SSE state machine; this package
// only names the frame so text can fail safe and tools can fail closed.
package sse

import "bytes"

// FrameKind is the inspection class of one SSE data payload.
type FrameKind int

const (
	// Other is a non-text, non-tool frame such as usage or a stop marker.
	Other FrameKind = iota
	// TextDelta is assistant text. Minor JSON anomalies fail safe.
	TextDelta
	// ToolInvocation is a tool_use, tool_calls, or functionCall frame.
	// Malformed or prohibited tool frames fail closed.
	ToolInvocation
)

var (
	toolMarkers = [][]byte{
		[]byte(`"tool_use"`),
		[]byte(`"input_json_delta"`),
		[]byte(`"tool_calls"`),
		[]byte(`"functionCall"`),
		[]byte(`"function_call"`),
	}
	textMarkers = [][]byte{
		[]byte(`"text_delta"`),
		[]byte(`"content_block_delta"`),
		[]byte(`"delta"`),
		[]byte(`"candidates"`),
		[]byte(`"parts"`),
	}
)

// Classify reports the inspection class of one SSE data payload. Tool markers
// win over text markers so a mixed or truncated tool frame cannot be treated
// as fail-safe text.
func Classify(payload []byte) FrameKind {
	payload = bytes.TrimSpace(payload)
	if len(payload) == 0 || bytes.Equal(payload, []byte("[DONE]")) {
		return Other
	}
	for _, marker := range toolMarkers {
		if bytes.Contains(payload, marker) {
			return ToolInvocation
		}
	}
	for _, marker := range textMarkers {
		if bytes.Contains(payload, marker) {
			return TextDelta
		}
	}
	return Other
}
