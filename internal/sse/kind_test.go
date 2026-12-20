package sse

import "testing"

func TestClassifyTextAndToolFrames(t *testing.T) {
	tests := []struct {
		name    string
		payload string
		want    FrameKind
	}{
		{"anthropic text", `{"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}`, TextDelta},
		{"openai text", `{"choices":[{"delta":{"content":"hi"}}]}`, TextDelta},
		{"gemini text", `{"candidates":[{"content":{"parts":[{"text":"hi"}]}}]}`, TextDelta},
		{"anthropic tool", `{"type":"content_block_start","content_block":{"type":"tool_use","name":"Bash"}}`, ToolInvocation},
		{"openai tool", `{"choices":[{"delta":{"tool_calls":[{"index":0}]}}]}`, ToolInvocation},
		{"gemini tool", `{"candidates":[{"content":{"parts":[{"functionCall":{"name":"Bash"}}]}}]}`, ToolInvocation},
		{"done", `[DONE]`, Other},
		{"usage", `{"type":"message_delta","usage":{"output_tokens":2}}`, Other},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := Classify([]byte(test.payload)); got != test.want {
				t.Fatalf("Classify(%s) = %v, want %v", test.payload, got, test.want)
			}
		})
	}
}

func TestClassifyPrefersToolOverText(t *testing.T) {
	payload := []byte(`{"choices":[{"delta":{"content":"x","tool_calls":[{"index":0}]}}]}`)
	if got := Classify(payload); got != ToolInvocation {
		t.Fatalf("mixed frame = %v, want ToolInvocation", got)
	}
}
