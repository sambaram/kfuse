package guard

import (
	"fmt"
	"testing"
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
