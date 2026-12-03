package budget

import (
	"math"
	"strings"
	"sync"
	"testing"
)

const epsilon = 1e-12

func TestAnthropicStreamUsageAndCumulativeDeltas(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderAnthropic, tracker)

	start := `event: message_start
data: {"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":1000,"cache_creation_input_tokens":2000,"cache_read_input_tokens":3000,"output_tokens":1}}}

`
	delta := `event: message_delta
data: {"type":"message_delta","usage":{"output_tokens":100,"cache_creation_input_tokens":2000,"cache_read_input_tokens":3000}}

`

	// Deliberately split JSON across chunks to exercise the line-buffering path.
	for _, part := range []string{start[:17], start[17:53], start[53:]} {
		if parser.Feed([]byte(part)) {
			t.Fatal("budget tripped unexpectedly")
		}
	}
	if parser.Feed([]byte(delta)) {
		t.Fatal("budget tripped unexpectedly")
	}
	if parser.Model() != "claude-opus-5-5" {
		t.Fatalf("model = %q", parser.Model())
	}

	// 1000*$4 + 2000*$5 + 3000*$0.20 + 100*$20, all per MTok.
	want := (1000*4.0 + 2000*5.0 + 3000*0.20 + 100*20.0) / 1e6
	got := tracker.Snapshot().SpentUSD
	if math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}

	// Replaying cumulative usage must not bill it twice.
	parser.Feed([]byte(delta))
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("duplicate usage changed spend to %.12f, want %.12f", got, want)
	}
}

func TestAnthropicMessageDeltaCacheUsage(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderAnthropic, tracker)

	stream := "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-opus-5-5\",\"usage\":{\"input_tokens\":100,\"output_tokens\":1}}}\n\n" +
		"data: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":10,\"cache_creation_input_tokens\":50,\"cache_read_input_tokens\":60}}\n\n"
	parser.Feed([]byte(stream))

	want := (100*4.0 + 10*20.0 + 50*5.0 + 60*0.20) / 1e6
	got := tracker.Snapshot().SpentUSD
	if math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestOpenAIChatStreamUsageAndCachedTokens(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenAI, tracker)

	firstChunk := `data: {"id":"chatcmpl_test","model":"gpt-5.4","choices":[{"delta":{"content":"hi"}}]}

`
	if parser.Feed([]byte(firstChunk)) {
		t.Fatal("budget tripped unexpectedly")
	}
	if parser.Model() != "gpt-5.4" {
		t.Fatalf("model after first chunk = %q", parser.Model())
	}
	if got := tracker.Snapshot().SpentUSD; got != 0 {
		t.Fatalf("content chunk should not charge, got %v", got)
	}

	// The final usage chunk intentionally omits model; the parser must retain
	// the model learned from the first chunk.
	finalChunk := `data: {"id":"chatcmpl_test","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":100,"prompt_tokens_details":{"cached_tokens":400}}}

data: [DONE]

`
	if parser.Feed([]byte(finalChunk)) {
		t.Fatal("budget tripped unexpectedly")
	}

	// 600 normal input * $2.50 + 400 cached * $0.25 + 100 output * $15.
	want := (600*2.50 + 400*0.25 + 100*15.0) / 1e6
	got := tracker.Snapshot().SpentUSD
	if math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
	if parser.Model() != "gpt-5.4" {
		t.Fatalf("model = %q", parser.Model())
	}
}

func TestOpenAIResponsesUsage(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenAI, tracker)
	event := `data: {"type":"response.completed","response":{"model":"gpt-5.4","usage":{"input_tokens":1000,"output_tokens":100,"input_tokens_details":{"cached_tokens":400}}}}

`
	parser.Feed([]byte(event))

	want := (600*2.50 + 400*0.25 + 100*15.0) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestCircuitBreakerTripsAtOrAboveLimit(t *testing.T) {
	tracker, err := NewTracker(0.001)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderAnthropic, tracker)
	event := `data: {"type":"message_start","message":{"model":"claude-opus-5-5","usage":{"input_tokens":1000,"output_tokens":1}}}

`
	if !parser.Feed([]byte(event)) {
		t.Fatal("expected breaker to trip")
	}
	snapshot := tracker.Snapshot()
	if !snapshot.Tripped {
		t.Fatal("snapshot not tripped")
	}
	if tracker.AllowRequest() {
		t.Fatal("tracker still admits requests after trip")
	}
}

func TestExactBudgetBoundaryTrips(t *testing.T) {
	tracker, err := NewTracker(1.0)
	if err != nil {
		t.Fatal(err)
	}
	tripped := tracker.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 4_000_000})
	if !tripped {
		t.Fatal("spend exactly equal to the limit must trip the breaker")
	}
}

func TestPriceTableLookupAndFallback(t *testing.T) {
	tests := []struct {
		provider Provider
		model    string
		input    float64
		output   float64
		known    bool
	}{
		{ProviderAnthropic, "claude-opus-5-5", 4, 20, true},
		{ProviderAnthropic, "claude-3-5-sonnet-20241022", 3, 15, true},
		{ProviderAnthropic, "anthropic.claude-opus-5-5", 4, 20, true},
		{ProviderAnthropic, "us.anthropic.claude-opus-4-5-20251101-v1:0", 5, 25, true},
		{ProviderAnthropic, "claude-opus-5-5[1m]", 4, 20, true},
		{ProviderOpenAI, "gpt-4o-2024-08-06", 2.5, 10, true},
		{ProviderOpenAI, "gpt-5.4", 2.5, 15, true},
		{ProviderOpenAI, "brand-new-model", 30, 180, false},
	}
	for _, test := range tests {
		t.Run(string(test.provider)+"/"+test.model, func(t *testing.T) {
			price, known := PriceFor(test.provider, test.model)
			if known != test.known {
				t.Fatalf("known = %v, want %v", known, test.known)
			}
			if price.Input != test.input || price.Output != test.output {
				t.Fatalf("price = %+v, want input %v output %v", price, test.input, test.output)
			}
		})
	}
}

func TestUnknownModelCannotBypassBudget(t *testing.T) {
	tracker, err := NewTracker(0.001)
	if err != nil {
		t.Fatal(err)
	}
	if !tracker.Charge(ProviderOpenAI, "unknown-model-from-the-future", Usage{Input: 1_000_000}) {
		t.Fatal("fallback pricing should still trip the breaker")
	}
}

func TestConcurrentChargesAreSerialized(t *testing.T) {
	tracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tracker.Charge(ProviderOpenAI, "gpt-5.4", Usage{Input: 1000, Output: 100})
		}()
	}
	wg.Wait()

	snapshot := tracker.Snapshot()
	if snapshot.ChargedEvents != 50 {
		t.Fatalf("charged events = %d, want 50", snapshot.ChargedEvents)
	}
	if snapshot.SpentUSD <= 0 {
		t.Fatal("expected positive spend")
	}
}

func TestConcurrentChargesAtBoundaryNeverOverspend(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 32
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if !tracker.Charge(ProviderAnthropic, "claude-3-haiku", Usage{Input: 4_000_000}) {
				t.Error("charge did not report the tripped breaker")
			}
		}()
	}
	close(start)
	wg.Wait()

	snapshot := tracker.Snapshot()
	if !snapshot.Tripped {
		t.Fatal("breaker did not trip at the exact boundary")
	}
	if math.Abs(snapshot.SpentUSD-1.0) > epsilon {
		t.Fatalf("spent = %.12f, want exactly 1.0", snapshot.SpentUSD)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d, want 1", snapshot.ChargedEvents)
	}
	if tracker.AllowRequest() {
		t.Fatal("tracker admitted a request after the hard stop")
	}
}

func TestStreamParserHandlesIgnoredLines(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderAnthropic, tracker)
	stream := strings.Join([]string{
		": keepalive",
		"event: ping",
		"data: not-json",
		"",
		"data: [DONE]",
		"",
	}, "\n")
	if parser.Feed([]byte(stream)) {
		t.Fatal("ignored lines should not trip the breaker")
	}
	if got := tracker.Snapshot().SpentUSD; got != 0 {
		t.Fatalf("spent = %v, want 0", got)
	}
}
