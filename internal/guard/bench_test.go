package guard

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"github.com/sambaram/kfuse/internal/budget"
)

func BenchmarkObserveCanonicalPayload(b *testing.B) {
	detector := New(Config{Threshold: DefaultThreshold, Window: DefaultWindow})
	body := []byte(`{"model":"gpt-5.4","messages":[{"role":"tool","content":"Error at 2026-12-04T12:00:00Z retry_count=7: same failure"}]}`)
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		detector.Observe(body)
	}
}

func BenchmarkObserveFailingToolCall(b *testing.B) {
	detector := New(Config{Threshold: DefaultThreshold, Window: DefaultWindow})
	body := []byte(fmt.Sprintf(`{
		"model":"gpt-5.4",
		"messages":[
			{"role":"assistant","tool_calls":[{"id":"call_1","type":"function","function":{"name":"read_file","arguments":"{\"path\":\"main.go\"}"}}]},
			{"role":"tool","tool_call_id":"call_1","content":"Error: file not found"}
		]
	}`))
	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		detector.Observe(body)
	}
}

func BenchmarkAssemblerTextDeltaStream(b *testing.B) {
	line := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n"
	payload := []byte(strings.Repeat(line, 64))
	policy := enforcePolicy()
	b.ReportAllocs()
	b.SetBytes(int64(len(payload)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a := NewAssembler(budget.ProviderAnthropic, policy, false, nil)
		out := a.Push(payload)
		if len(out) != len(payload) {
			b.Fatalf("forwarded %d bytes, want %d", len(out), len(payload))
		}
		_ = a.Finish()
	}
}

func BenchmarkAssemblerAllowedToolCall(b *testing.B) {
	stream := []byte(anthropicTool(0, "Read", `{"file_path":"README.md"}`) + messageDelta())
	policy := enforcePolicy()
	b.ReportAllocs()
	b.SetBytes(int64(len(stream)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		a := NewAssembler(budget.ProviderAnthropic, policy, false, nil)
		out := a.Push(stream)
		out = append(out, a.Finish()...)
		if !bytes.Equal(out, stream) {
			b.Fatal("allowed tool stream changed")
		}
	}
}

func BenchmarkLoopGuardBlockRate(b *testing.B) {
	cases := [][]byte{
		chatBody("claude-sonnet-5", "fix the failing test"),
		chatBody("gpt-5.4", "explain this error"),
		chatBody("gemini-2.5-pro", "repeat this command"),
		chatBody("deepseek-chat", "run the tests again"),
	}
	var total, blocked int64
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		for _, body := range cases {
			detector := New(Config{Threshold: DefaultThreshold, Window: DefaultWindow})
			tripped := false
			for attempt := 0; attempt < DefaultThreshold; attempt++ {
				_, tripped = detector.Observe(body)
			}
			total++
			if tripped {
				blocked++
			}
		}
	}
	if blocked != total {
		b.Fatalf("loop block rate = %d/%d", blocked, total)
	}
	b.ReportMetric(float64(blocked)*100/float64(total), "%blocked")
}
