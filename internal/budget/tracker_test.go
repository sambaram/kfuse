package budget

import (
	"errors"
	"math"
	"strings"
	"sync"
	"sync/atomic"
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
		{ProviderGemini, "gemini-2.5-flash", 0.30, 2.50, true},
		{ProviderGemini, "models/gemini-2.5-pro", 1.25, 10, true},
		{ProviderOpenRouter, "openai/gpt-5.4", 2.5, 15, true},
		{ProviderOpenRouter, "anthropic/claude-3.5-sonnet", 3, 15, true},
		{ProviderGrok, "grok-3", 3, 15, true},
		{ProviderGrok, "grok-3-mini", 0.30, 0.50, true},
		{ProviderGrok, "grok-4", 3, 15, true},
		{ProviderGrok, "grok-future-model", 5, 25, false},
		{ProviderOpenAI, "brand-new-model", 30, 180, false},
		{ProviderGemini, "gemini-from-the-future", 1.25, 10, false},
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

func TestChargeJSONResponseAnthropicUsage(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{
		"id":"msg_1",
		"type":"message",
		"role":"assistant",
		"model":"claude-opus-5-5",
		"content":[{"type":"text","text":"hello"}],
		"stop_reason":"end_turn",
		"usage":{
			"input_tokens":1000,
			"cache_creation_input_tokens":2000,
			"cache_read_input_tokens":3000,
			"output_tokens":100
		}
	}`)

	if tracker.ChargeJSONResponse(ProviderAnthropic, body) {
		t.Fatal("budget tripped unexpectedly")
	}
	want := (1000*4.0 + 2000*5.0 + 3000*0.20 + 100*20.0) / 1e6
	snapshot := tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d, want 1", snapshot.ChargedEvents)
	}
}

func TestChargeJSONResponseOpenAICachedTokens(t *testing.T) {
	// Cached prompt tokens are a subset of prompt/input tokens and must be
	// priced once at the cache-read rate, not twice.
	want := (600*2.50 + 400*0.25 + 100*15.0) / 1e6
	tests := []struct {
		name string
		body string
	}{
		{
			name: "chat completions",
			body: `{"id":"chatcmpl_1","object":"chat.completion","model":"gpt-5.4","usage":{"prompt_tokens":1000,"completion_tokens":100,"total_tokens":1100,"prompt_tokens_details":{"cached_tokens":400}}}`,
		},
		{
			name: "responses",
			body: `{"id":"resp_1","object":"response","model":"gpt-5.4","usage":{"input_tokens":1000,"output_tokens":100,"input_tokens_details":{"cached_tokens":400}}}`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker, err := NewTracker(10)
			if err != nil {
				t.Fatal(err)
			}
			if tracker.ChargeJSONResponse(ProviderOpenAI, []byte(test.body)) {
				t.Fatal("budget tripped unexpectedly")
			}
			if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
				t.Fatalf("spent = %.12f, want %.12f", got, want)
			}
		})
	}
}

func TestChargeJSONResponseIgnoresBodiesWithoutUsage(t *testing.T) {
	tests := []struct {
		name string
		body string
	}{
		{"missing usage", `{"model":"gpt-5.4","choices":[]}`},
		{"null usage", `{"model":"gpt-5.4","usage":null}`},
		{"empty usage", `{"model":"gpt-5.4","usage":{}}`},
		{"zero usage", `{"model":"claude-3-haiku","usage":{"input_tokens":0,"output_tokens":0}}`},
		{"malformed json", `{"usage":`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker, err := NewTracker(10)
			if err != nil {
				t.Fatal(err)
			}
			if tracker.ChargeJSONResponse(ProviderOpenAI, []byte(test.body)) {
				t.Fatal("body without usage must not trip the breaker")
			}
			snapshot := tracker.Snapshot()
			if snapshot.SpentUSD != 0 || snapshot.ChargedEvents != 0 {
				t.Fatalf("spent = %v, events = %d; want no charge", snapshot.SpentUSD, snapshot.ChargedEvents)
			}
		})
	}
}

func TestChargeJSONResponseTripsBreaker(t *testing.T) {
	tracker, err := NewTracker(0.001)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"claude-opus-5-5","usage":{"input_tokens":1000000,"output_tokens":1}}`)
	if !tracker.ChargeJSONResponse(ProviderAnthropic, body) {
		t.Fatal("expected breaker to trip")
	}
	if !tracker.Tripped() || tracker.AllowRequest() {
		t.Fatal("tracker still admits requests after the hard stop")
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

type fakeDailyMeter struct {
	mu    sync.Mutex
	spent float64
	err   error
}

func (m *fakeDailyMeter) AddSpend(cost float64) (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return 0, m.err
	}
	m.spent += cost
	return m.spent, nil
}

func (m *fakeDailyMeter) DailySpent() (float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return 0, m.err
	}
	return m.spent, nil
}

func (m *fakeDailyMeter) setSpent(value float64) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.spent = value
}

func TestGeminiStreamUsageMetadata(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderGemini, tracker)
	event := "data: {\"modelVersion\":\"gemini-2.5-pro\",\"usageMetadata\":{" +
		"\"promptTokenCount\":1000,\"cachedContentTokenCount\":400," +
		"\"candidatesTokenCount\":100,\"thoughtsTokenCount\":20}}\n\n"
	if parser.Feed([]byte(event)) {
		t.Fatal("budget tripped unexpectedly")
	}
	want := (600*1.25 + 400*0.125 + 120*10.0) / 1e6
	snapshot := tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
	if parser.Model() != "gemini-2.5-pro" {
		t.Fatalf("model = %q", parser.Model())
	}
	parser.Feed([]byte(event))
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("replayed usage charged twice: %.12f", got)
	}
}

func TestGeminiJSONUsageMetadata(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"modelVersion":"gemini-2.5-flash","usageMetadata":{
		"promptTokenCount":1000,"cachedContentTokenCount":200,
		"candidatesTokenCount":100,"thoughtsTokenCount":10}}`)
	if tracker.ChargeJSONResponse(ProviderGemini, body) {
		t.Fatal("budget tripped unexpectedly")
	}
	want := (800*0.30 + 200*0.03 + 110*2.50) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestGeminiModelHintPricesResponseWithoutModelVersion(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":100}}`)
	if tracker.ChargeJSONResponseWithModel(ProviderGemini, "gemini-2.5-pro", body) {
		t.Fatal("budget tripped unexpectedly")
	}
	want := (1000*1.25 + 100*10.0) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
	if snap := tracker.Snapshot(); snap.LastModel != "gemini-2.5-pro" {
		t.Fatalf("last model = %q", snap.LastModel)
	}
}

func TestOpenRouterStreamPrefersReportedCost(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenRouter, tracker)
	first := "data: {\"model\":\"anthropic/claude-3.5-sonnet\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n"
	if parser.Feed([]byte(first)) {
		t.Fatal("content chunk tripped the breaker")
	}
	final := "data: {\"model\":\"anthropic/claude-3.5-sonnet\",\"choices\":[],\"usage\":{" +
		"\"prompt_tokens\":1000000,\"completion_tokens\":1000,\"cost\":0.0123}}\n\n"
	if parser.Feed([]byte(final)) {
		t.Fatal("budget tripped unexpectedly")
	}
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-0.0123) > epsilon {
		t.Fatalf("spent = %.12f, want reported cost 0.0123", got)
	}
	parser.Feed([]byte(final))
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-0.0123) > epsilon {
		t.Fatalf("repeated reported cost changed spend to %.12f", got)
	}
}

func TestOpenRouterStreamFallsBackToTokenPricing(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenRouter, tracker)
	event := "data: {\"model\":\"openai/gpt-5.4\",\"choices\":[],\"usage\":{" +
		"\"prompt_tokens\":1000,\"completion_tokens\":100}}\n\n"
	parser.Feed([]byte(event))
	want := (1000*2.50 + 100*15.0) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestOpenRouterJSONReportedCost(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"openai/gpt-5.4","usage":{
		"prompt_tokens":1000000,"completion_tokens":1000,"cost":0.007}}`)
	if tracker.ChargeJSONResponse(ProviderOpenRouter, body) {
		t.Fatal("budget tripped unexpectedly")
	}
	snapshot := tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-0.007) > epsilon {
		t.Fatalf("spent = %.12f, want 0.007", snapshot.SpentUSD)
	}
	if snapshot.ChargedEvents != 1 {
		t.Fatalf("charged events = %d", snapshot.ChargedEvents)
	}
}

func TestTopLevelReportedCostWinsForAnyProvider(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"gpt-5.4","cost":0.0075,"usage":{"prompt_tokens":1000000,"completion_tokens":1000000}}`)
	if tracker.ChargeJSONResponse(ProviderOpenAI, body) {
		t.Fatal("budget tripped unexpectedly")
	}
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-0.0075) > epsilon {
		t.Fatalf("spent = %v, want reported cost 0.0075", got)
	}
}

func TestStreamTopLevelReportedCostSkipsTokenEstimate(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenAI, tracker)
	stream := `data: {"model":"gpt-5.4","cost":0.01}` + "\n\n"
	if parser.Feed([]byte(stream)) {
		t.Fatal("reported cost stream tripped on fallback token pricing")
	}
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-0.01) > epsilon {
		t.Fatalf("spent = %v, want 0.01", got)
	}
}

func TestCustomProviderAutoDetectsUsageShapes(t *testing.T) {
	tests := []struct {
		name string
		wire string
		want float64
	}{
		{
			name: "anthropic message_start",
			wire: "data: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-3-haiku\"," +
				"\"usage\":{\"input_tokens\":1000,\"output_tokens\":10}}}\n\n",
			want: (1000*0.25 + 10*1.25) / 1e6,
		},
		{
			name: "openai usage",
			wire: "data: {\"model\":\"gpt-5.4\",\"choices\":[],\"usage\":{" +
				"\"prompt_tokens\":1000,\"completion_tokens\":100}}\n\n",
			want: (1000*2.50 + 100*15.0) / 1e6,
		},
		{
			name: "gemini usageMetadata",
			wire: "data: {\"modelVersion\":\"gemini-2.5-flash\",\"usageMetadata\":{" +
				"\"promptTokenCount\":1000,\"candidatesTokenCount\":100}}\n\n",
			want: (1000*0.30 + 100*2.50) / 1e6,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			tracker, err := NewTracker(10)
			if err != nil {
				t.Fatal(err)
			}
			parser := NewStreamParser(ProviderCustom, tracker)
			parser.Feed([]byte(test.wire))
			if got := tracker.Snapshot().SpentUSD; math.Abs(got-test.want) > epsilon {
				t.Fatalf("spent = %.12f, want %.12f", got, test.want)
			}
		})
	}
}

func TestSessionSoftWarningFiresOnce(t *testing.T) {
	tracker, err := NewTracker(1.0)
	if err != nil {
		t.Fatal(err)
	}
	// gpt-4o input is $2.50/MTok: 100k = $0.25, 100k = $0.50 (default 50% warn).
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 100_000})
	if warnings := tracker.TakeSoftWarnings(); len(warnings) != 0 {
		t.Fatalf("warned below 50%%: %+v", warnings)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 100_000})

	warnings := tracker.TakeSoftWarnings()
	if len(warnings) != 1 {
		t.Fatalf("warnings = %+v", warnings)
	}
	warning := warnings[0]
	if warning.Kind != "session" || math.Abs(warning.SpentUSD-0.50) > epsilon ||
		warning.LimitUSD != 1.0 || math.Abs(warning.RemainingUSD-0.50) > epsilon ||
		math.Abs(warning.Ratio-0.5) > epsilon {
		t.Fatalf("warning = %+v", warning)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 20_000})
	if warnings := tracker.TakeSoftWarnings(); len(warnings) != 0 {
		t.Fatalf("session warning repeated: %+v", warnings)
	}
}

func TestDailySoftWarningFiresOnceAndRearms(t *testing.T) {
	meter := &fakeDailyMeter{}
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 200_000})
	if warnings := tracker.TakeSoftWarnings(); len(warnings) != 0 {
		t.Fatalf("warned below daily 80%%: %+v", warnings)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 140_000})

	warnings := tracker.TakeSoftWarnings()
	if len(warnings) != 1 || warnings[0].Kind != "daily" {
		t.Fatalf("daily warnings = %+v", warnings)
	}
	if math.Abs(warnings[0].SpentUSD-0.85) > epsilon || math.Abs(warnings[0].RemainingUSD-0.15) > epsilon {
		t.Fatalf("daily warning = %+v", warnings[0])
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 20_000})
	if warnings := tracker.TakeSoftWarnings(); len(warnings) != 0 {
		t.Fatalf("daily warning repeated: %+v", warnings)
	}

	// A daily rollover drops spend below the threshold and re-arms the warning.
	meter.setSpent(0)
	if !tracker.AllowRequest() {
		t.Fatal("fresh day should admit requests")
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 340_000})
	warnings = tracker.TakeSoftWarnings()
	if len(warnings) != 1 || warnings[0].Kind != "daily" {
		t.Fatalf("re-armed daily warnings = %+v", warnings)
	}
}

func TestBudgetStatusSkipsDailyReadWithoutCap(t *testing.T) {
	meter := &fakeDailyMeter{err: errors.New("state unavailable")}
	tracker, err := NewTrackerWithDaily(10, meter, 0)
	if err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 1000})
	status := tracker.BudgetStatus()
	if status.DailyError != "" || status.DailySpentUSD != 0 {
		t.Fatalf("daily state read without an active cap: %+v", status)
	}
	if status.LimitUSD != 10 || status.SpentUSD <= 0 {
		t.Fatalf("session status = %+v", status)
	}
}

func TestDailySoftWarningFromAdmission(t *testing.T) {
	meter := &fakeDailyMeter{}
	meter.setSpent(0.85)
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if !tracker.AllowRequest() {
		t.Fatal("85% daily spend must still admit requests")
	}
	warnings := tracker.TakeSoftWarnings()
	if len(warnings) != 1 || warnings[0].Kind != "daily" {
		t.Fatalf("admission warnings = %+v", warnings)
	}
	if math.Abs(warnings[0].RemainingUSD-0.15) > epsilon {
		t.Fatalf("remaining = %v", warnings[0].RemainingUSD)
	}
}

func TestCustomPricingOverridesKnownAndUnknownModels(t *testing.T) {
	tracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"my-model": {Input: 1, Output: 2, CacheRead: 0.5, CacheWrite: 3},
		"gpt-4o":   {Input: 2, Output: 4},
	}); err != nil {
		t.Fatal(err)
	}

	// Unknown model with a full custom rate set.
	tracker.Charge(ProviderOpenAI, "my-model", Usage{
		Input: 1_000_000, Output: 1_000_000, CacheRead: 1_000_000, CacheWrite: 1_000_000,
	})
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-6.5) > epsilon {
		t.Fatalf("custom model spend = %v, want 6.5", got)
	}

	// Override of a built-in model.
	known, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := known.SetPricingOverrides(map[string]ModelPrice{"gpt-4o": {Input: 2, Output: 4}}); err != nil {
		t.Fatal(err)
	}
	known.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 1_000_000})
	if got := known.Snapshot().SpentUSD; math.Abs(got-2) > epsilon {
		t.Fatalf("overridden model spend = %v, want 2", got)
	}

	// A bare override key matches an OpenRouter vendor-prefixed model ID.
	routed, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := routed.SetPricingOverrides(map[string]ModelPrice{"gpt-4o": {Input: 7}}); err != nil {
		t.Fatal(err)
	}
	routed.Charge(ProviderOpenRouter, "openai/gpt-4o", Usage{Input: 1_000_000})
	if got := routed.Snapshot().SpentUSD; math.Abs(got-7) > epsilon {
		t.Fatalf("vendor-prefixed override spend = %v, want 7", got)
	}
}

func TestCachedPricingOverridesBuiltInsAndRespectsConfig(t *testing.T) {
	tracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {
			"claude-opus-5-5": {Input: 1, Output: 2, CacheRead: 0.5, CacheWrite: 3},
		},
	}, nil); err != nil {
		t.Fatal(err)
	}
	tracker.Charge(ProviderAnthropic, "claude-opus-5-5", Usage{
		Input: 1_000_000, Output: 1_000_000, CacheRead: 1_000_000, CacheWrite: 1_000_000,
	})
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-6.5) > epsilon {
		t.Fatalf("cached catalog spend = %v, want 6.5", got)
	}

	overridden, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := overridden.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"claude-opus-5-5": {Input: 1}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	if err := overridden.SetPricingOverrides(map[string]ModelPrice{
		"claude-opus-5-5": {Input: 10},
	}); err != nil {
		t.Fatal(err)
	}
	overridden.Charge(ProviderAnthropic, "claude-opus-5-5", Usage{Input: 1_000_000})
	if got := overridden.Snapshot().SpentUSD; math.Abs(got-10) > epsilon {
		t.Fatalf("config override did not win: spend = %v, want 10", got)
	}
}

func TestCachedPricingSupportsVariantsFallbacksAndValidation(t *testing.T) {
	crossProvider, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := crossProvider.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderOpenAI: {"gpt-4o": {Input: 1}},
	}, nil); err != nil {
		t.Fatal(err)
	}
	// OpenRouter/custom routes may proxy a vendor model; use the provider maps.
	crossProvider.Charge(ProviderOpenRouter, "openai/gpt-4o", Usage{Input: 1_000_000})
	if got := crossProvider.Snapshot().SpentUSD; math.Abs(got-1) > epsilon {
		t.Fatalf("cross-provider catalog spend = %v, want 1", got)
	}

	anthropic, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := anthropic.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"claude-3-5-sonnet": {Input: 9}},
	}, map[Provider]ModelPrice{
		ProviderAnthropic: {Input: 7, Output: 8},
	}); err != nil {
		t.Fatal(err)
	}
	// Direct Anthropic IDs use dots in some compatibility paths.
	anthropic.Charge(ProviderAnthropic, "claude-3.5-sonnet", Usage{Input: 1_000_000})
	if got := anthropic.Snapshot().SpentUSD; math.Abs(got-9) > epsilon {
		t.Fatalf("dotted model lookup = %v, want 9", got)
	}
	anthropic.Charge(ProviderAnthropic, "brand-new-model", Usage{Input: 1_000_000})
	if got := anthropic.Snapshot().SpentUSD; math.Abs(got-16) > epsilon {
		t.Fatalf("custom fallback spend = %v, want 16", got)
	}

	before := anthropic.Snapshot().SpentUSD
	if err := anthropic.SetPricingCache(map[Provider]map[string]ModelPrice{
		ProviderAnthropic: {"bad": {Input: -1}},
	}, nil); err == nil {
		t.Fatal("invalid cached pricing was accepted")
	}
	if got := anthropic.Snapshot().SpentUSD; got != before {
		t.Fatal("invalid cached pricing mutated the tracker")
	}
	if err := anthropic.SetPricingCache(nil, nil); err != nil {
		t.Fatal(err)
	}
	anthropic.Charge(ProviderAnthropic, "claude-opus-5-5", Usage{Input: 1_000_000})
	if got := anthropic.Snapshot().SpentUSD; math.Abs(got-(before+4)) > epsilon {
		t.Fatalf("cleared cache did not restore built-in pricing: %v", got)
	}
}

func TestCustomPricingAppliesToStreamsAndJSON(t *testing.T) {
	tracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{"my-model": {Input: 3, Output: 30}}); err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderOpenAI, tracker)
	parser.Feed([]byte(`data: {"model":"my-model","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":10}}` + "\n\n"))
	wantStream := (1000*3.0 + 10*30.0) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-wantStream) > epsilon {
		t.Fatalf("stream spend = %v, want %v", got, wantStream)
	}

	jsonTracker, err := NewTracker(100)
	if err != nil {
		t.Fatal(err)
	}
	if err := jsonTracker.SetPricingOverrides(map[string]ModelPrice{"my-model": {Input: 3, Output: 30}}); err != nil {
		t.Fatal(err)
	}
	jsonTracker.ChargeJSONResponse(ProviderOpenAI, []byte(`{"model":"my-model","usage":{"prompt_tokens":1000,"completion_tokens":10}}`))
	if got := jsonTracker.Snapshot().SpentUSD; math.Abs(got-wantStream) > epsilon {
		t.Fatalf("JSON spend = %v, want %v", got, wantStream)
	}
}

func TestSetPricingOverridesRejectsInvalidAndClears(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{"good": {Input: 1}}); err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{"bad": {Input: -1}}); err == nil {
		t.Fatal("negative override was accepted")
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{"bad": {Output: math.NaN()}}); err == nil {
		t.Fatal("NaN override was accepted")
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{"": {Input: 1}}); err == nil {
		t.Fatal("empty model override was accepted")
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"Case-Model": {Input: 1},
		"case-model": {Input: 2},
	}); err == nil {
		t.Fatal("case-insensitive duplicate override was accepted")
	}
	// The earlier valid override is still active.
	tracker.Charge(ProviderOpenAI, "good", Usage{Input: 1_000_000})
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-1) > epsilon {
		t.Fatalf("valid override lost: spend = %v", got)
	}

	if err := tracker.SetPricingOverrides(nil); err != nil {
		t.Fatal(err)
	}
	cleared, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	if err := cleared.SetPricingOverrides(nil); err != nil {
		t.Fatal(err)
	}
	cleared.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 1_000_000})
	if got := cleared.Snapshot().SpentUSD; math.Abs(got-2.5) > epsilon {
		t.Fatalf("cleared override spend = %v, want default 2.5", got)
	}
}

func TestPreflightReservationsPreventConcurrentOverspend(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"preflight-model": {Input: 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	reservation, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1)
	if !allowed || math.Abs(reservation-0.6) > epsilon {
		t.Fatalf("first preflight = %v/%t", reservation, allowed)
	}
	status := tracker.BudgetStatus()
	if math.Abs(status.SpentUSD+status.ReservedUSD-0.6) > epsilon {
		t.Fatalf("projected spend = %v", status.SpentUSD+status.ReservedUSD)
	}
	if _, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1); allowed {
		t.Fatal("second request consumed the same pending reservation")
	}
	if !tracker.Tripped() || tracker.Snapshot().TripReason != "session_budget" {
		t.Fatalf("breaker = %+v", tracker.Snapshot())
	}
}

func TestConcurrentPreflightAllowsOnlyOneReservationAcrossBoundary(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"preflight-model": {Input: 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	const workers = 32
	var wg sync.WaitGroup
	var allowed int32
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if reservation, ok := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1); ok {
				if reservation > 0 {
					atomic.AddInt32(&allowed, 1)
				}
			}
		}()
	}
	wg.Wait()
	if allowed != 1 {
		t.Fatalf("allowed reservations = %d, want exactly 1", allowed)
	}
	if !tracker.Tripped() {
		t.Fatal("overlapping preflight did not trip the breaker")
	}
}

func TestPreflightReservationReconcilesWithActualCharge(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"preflight-model": {Input: 600_000},
	}); err != nil {
		t.Fatal(err)
	}
	reservation, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1)
	if !allowed {
		t.Fatal("preflight rejected unexpectedly")
	}
	tracker.ChargeUSD(ProviderOpenAI, "preflight-model", 0.4)
	status := tracker.BudgetStatus()
	if math.Abs(status.SpentUSD-0.4) > epsilon ||
		math.Abs(status.ReservedUSD-0.2) > epsilon {
		t.Fatalf("reconciled status = %+v", status)
	}
	tracker.ReleasePreflight(reservation)
	status = tracker.BudgetStatus()
	if status.ReservedUSD != 0 {
		t.Fatalf("reservation survived release: %+v", status)
	}
}

func TestPreflightChecksPersistedDailyCap(t *testing.T) {
	meter := &fakeDailyMeter{}
	meter.setSpent(0.9)
	tracker, err := NewTrackerWithDaily(10, meter, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"preflight-model": {Input: 200_000},
	}); err != nil {
		t.Fatal(err)
	}
	if _, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1); allowed {
		t.Fatal("daily cap did not reject preflight estimate")
	}
	if !tracker.Tripped() || tracker.Snapshot().TripReason != "daily_budget" {
		t.Fatalf("breaker = %+v", tracker.Snapshot())
	}
}

func TestGrokStreamingUsageMetering(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	parser := NewStreamParser(ProviderGrok, tracker)
	parser.Feed([]byte(`data: {"model":"grok-3","choices":[],"usage":{"prompt_tokens":1000,"completion_tokens":100}}` + "\n\n"))
	want := (1000*3.0 + 100*15.0) / 1e6
	snapshot := tracker.Snapshot()
	if math.Abs(snapshot.SpentUSD-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", snapshot.SpentUSD, want)
	}
	if snapshot.LastProvider != ProviderGrok || snapshot.LastModel != "grok-3" {
		t.Fatalf("last charge = %s/%s", snapshot.LastProvider, snapshot.LastModel)
	}
}

func TestGrokJSONUsageNormalizesCachedTokens(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	body := []byte(`{"model":"grok-3-mini","usage":{
		"prompt_tokens":2000000,"completion_tokens":1000000,
		"prompt_tokens_details":{"cached_tokens":500000}}}`)
	if tracker.ChargeJSONResponse(ProviderGrok, body) {
		t.Fatal("budget tripped unexpectedly")
	}
	// 1.5M input at $0.30 + 0.5M cached at $0.075 + 1M output at $0.50.
	want := (1_500_000*0.30 + 500_000*0.075 + 1_000_000*0.50) / 1e6
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-want) > epsilon {
		t.Fatalf("spent = %.12f, want %.12f", got, want)
	}
}

func TestDailyBudgetCapTripsAtLimit(t *testing.T) {
	meter := &fakeDailyMeter{}
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.6) {
		t.Fatal("daily cap tripped too early")
	}
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.4) {
		t.Fatal("daily cap did not trip at the exact limit")
	}
	snapshot := tracker.Snapshot()
	if snapshot.TripReason != "daily_budget" {
		t.Fatalf("trip reason = %q", snapshot.TripReason)
	}
	if math.Abs(snapshot.DailySpentUSD-1.0) > epsilon {
		t.Fatalf("daily spent = %v", snapshot.DailySpentUSD)
	}
	if tracker.AllowRequest() {
		t.Fatal("tracker admitted a request after the daily hard stop")
	}
}

func TestDailySpendRecordedWhenCapDisabled(t *testing.T) {
	meter := &fakeDailyMeter{}
	tracker, err := NewTrackerWithDaily(10, meter, 0)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.5) {
		t.Fatal("disabled daily cap tripped the breaker")
	}
	if spent, _ := meter.DailySpent(); math.Abs(spent-0.5) > epsilon {
		t.Fatalf("daily meter spend = %v", spent)
	}
	if got := tracker.Snapshot().DailySpentUSD; math.Abs(got-0.5) > epsilon {
		t.Fatalf("snapshot daily spend = %v", got)
	}
}

func TestDailyMeterErrorFailsClosedWhenCapEnabled(t *testing.T) {
	meter := &fakeDailyMeter{err: errors.New("disk unavailable")}
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.1) {
		t.Fatal("state persistence error did not trip the daily breaker")
	}
	if got := tracker.Snapshot().TripReason; got != "state_error" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestDailyMeterErrorIgnoredWhenCapDisabled(t *testing.T) {
	meter := &fakeDailyMeter{err: errors.New("disk unavailable")}
	tracker, err := NewTrackerWithDaily(10, meter, 0)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.1) {
		t.Fatal("state error tripped a disabled daily cap")
	}
	if got := tracker.Snapshot().SpentUSD; math.Abs(got-0.1) > epsilon {
		t.Fatalf("session spend = %v", got)
	}
}

func TestAllowRequestRejectsExhaustedDailyBudget(t *testing.T) {
	meter := &fakeDailyMeter{}
	meter.setSpent(1.0)
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	if tracker.AllowRequest() {
		t.Fatal("request admitted after another process exhausted the daily cap")
	}
	if got := tracker.Snapshot().TripReason; got != "daily_budget" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestChargeUSDValidatesAmount(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	for _, amount := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		if tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", amount) {
			t.Fatalf("invalid amount %v tripped the breaker", amount)
		}
	}
	if got := tracker.Snapshot().ChargedEvents; got != 0 {
		t.Fatalf("charged events = %d", got)
	}
}

type fakeTopUpMeter struct {
	mu         sync.Mutex
	sessionUSD float64
	dailyUSD   float64
	err        error
}

func (m *fakeTopUpMeter) TopUps() (float64, float64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.err != nil {
		return 0, 0, m.err
	}
	return m.sessionUSD, m.dailyUSD, nil
}

func (m *fakeTopUpMeter) set(sessionUSD, dailyUSD float64) {
	m.mu.Lock()
	m.sessionUSD = sessionUSD
	m.dailyUSD = dailyUSD
	m.mu.Unlock()
}

func (m *fakeTopUpMeter) setError(err error) {
	m.mu.Lock()
	m.err = err
	m.mu.Unlock()
}

func TestTopUpRaisesSessionLimitAndReopensBreaker(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	topup := &fakeTopUpMeter{}
	tracker.SetTopUpMeter(topup)

	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 1.0) {
		t.Fatal("charge did not trip the base limit")
	}
	if tracker.AllowRequest() {
		t.Fatal("breaker admitted a request without a top-up")
	}
	if snapshot := tracker.Snapshot(); snapshot.LimitUSD != 1 || !snapshot.Tripped {
		t.Fatalf("snapshot before top-up = %+v", snapshot)
	}

	topup.set(0.5, 0)
	if !tracker.AllowRequest() {
		t.Fatal("top-up did not re-open the breaker")
	}
	snapshot := tracker.Snapshot()
	if snapshot.Tripped || snapshot.TripReason != "" || math.Abs(snapshot.LimitUSD-1.5) > epsilon {
		t.Fatalf("snapshot after top-up = %+v", snapshot)
	}
	if status := tracker.BudgetStatus(); math.Abs(status.LimitUSD-1.5) > epsilon {
		t.Fatalf("budget status = %+v", status)
	}

	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 0.5) {
		t.Fatal("raised limit did not trip at its boundary")
	}
	if got := tracker.Snapshot().TripReason; got != "session_budget" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestDailyTopUpRaisesDailyCap(t *testing.T) {
	meter := &fakeDailyMeter{}
	meter.setSpent(1.0)
	topup := &fakeTopUpMeter{dailyUSD: 1.0}
	tracker, err := NewTrackerWithDaily(10, meter, 1.0)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetTopUpMeter(topup)

	if !tracker.AllowRequest() {
		t.Fatal("daily top-up did not admit the request")
	}
	status := tracker.BudgetStatus()
	if math.Abs(status.DailyLimitUSD-2.0) > epsilon || math.Abs(status.DailySpentUSD-1.0) > epsilon {
		t.Fatalf("budget status = %+v", status)
	}

	meter.setSpent(2.0)
	if tracker.AllowRequest() {
		t.Fatal("breaker admitted a request at the raised daily cap")
	}
	if got := tracker.Snapshot().TripReason; got != "daily_budget" {
		t.Fatalf("trip reason = %q", got)
	}

	topup.set(0, 1.5)
	if !tracker.AllowRequest() {
		t.Fatal("second daily top-up did not re-open the breaker")
	}
	if status := tracker.BudgetStatus(); math.Abs(status.DailyLimitUSD-2.5) > epsilon {
		t.Fatalf("budget status after second top-up = %+v", status)
	}
}

func TestTopUpRaisesSessionWarningThreshold(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetTopUpMeter(&fakeTopUpMeter{sessionUSD: 1})

	// Effective limit is $2.00, so 50% is $1.00. $0.85 must not warn.
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 340_000})
	if warnings := tracker.TakeSoftWarnings(); len(warnings) != 0 {
		t.Fatalf("warned below the raised threshold: %+v", warnings)
	}
	tracker.Charge(ProviderOpenAI, "gpt-4o", Usage{Input: 60_000})
	warnings := tracker.TakeSoftWarnings()
	if len(warnings) != 1 || warnings[0].Kind != "session" {
		t.Fatalf("warnings = %+v", warnings)
	}
	if math.Abs(warnings[0].LimitUSD-2.0) > epsilon ||
		math.Abs(warnings[0].SpentUSD-1.0) > epsilon ||
		math.Abs(warnings[0].RemainingUSD-1.0) > epsilon {
		t.Fatalf("warning = %+v", warnings[0])
	}
}

func TestTopUpMeterErrorFailsClosed(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	topup := &fakeTopUpMeter{}
	topup.setError(errors.New("state unavailable"))
	tracker.SetTopUpMeter(topup)

	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-5.4", 1.0) {
		t.Fatal("base limit did not trip")
	}
	if tracker.AllowRequest() {
		t.Fatal("meter error granted extra allowance")
	}
	if snapshot := tracker.Snapshot(); snapshot.LimitUSD != 1 || !snapshot.Tripped {
		t.Fatalf("snapshot = %+v", snapshot)
	}
}

func TestTopUpDoesNotApplyDailyWhenCapDisabled(t *testing.T) {
	meter := &fakeDailyMeter{err: errors.New("state unavailable")}
	tracker, err := NewTrackerWithDaily(10, meter, 0)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetTopUpMeter(&fakeTopUpMeter{dailyUSD: 5})
	if status := tracker.BudgetStatus(); status.DailyLimitUSD != 0 {
		t.Fatalf("daily top-up enabled a disabled cap: %+v", status)
	}
	if !tracker.AllowRequest() {
		t.Fatal("disabled daily cap read state")
	}
}

func TestPreflightUsesTopUpAllowance(t *testing.T) {
	tracker, err := NewTracker(1)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetTopUpMeter(&fakeTopUpMeter{sessionUSD: 1})
	if err := tracker.SetPricingOverrides(map[string]ModelPrice{
		"preflight-model": {Input: 2_000_000},
	}); err != nil {
		t.Fatal(err)
	}
	// One estimated token costs $2.00, exactly the raised limit.
	if _, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1); !allowed {
		t.Fatal("preflight rejected a request within the raised limit")
	}
	if _, allowed := tracker.PreflightPrice(ProviderOpenAI, "preflight-model", 1); allowed {
		t.Fatal("second preflight exceeded the raised limit but was admitted")
	}
	if got := tracker.Snapshot().TripReason; got != "session_budget" {
		t.Fatalf("trip reason = %q", got)
	}
}

func TestTopUpAndAdmissionAreRaceSafe(t *testing.T) {
	meter := &fakeDailyMeter{}
	tracker, err := NewTrackerWithDaily(10, meter, 1)
	if err != nil {
		t.Fatal(err)
	}
	topup := &fakeTopUpMeter{}
	tracker.SetTopUpMeter(topup)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				tracker.AllowRequest()
			}
		}()
		go func() {
			defer wg.Done()
			for j := 0; j < 100; j++ {
				topup.set(float64(j%2), float64(j%2))
			}
		}()
	}
	wg.Wait()
}

func TestShadowTrackerRecordsWouldTripAndSavedSpend(t *testing.T) {
	tracker, err := NewTracker(1.0)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetShadow(true)

	if tripped := tracker.ChargeUSD(ProviderCustom, "shadow-model", 1.1); tripped {
		t.Fatal("shadow charge returned an enforcing trip")
	}
	if !tracker.WouldTrip() || tracker.Tripped() {
		t.Fatalf("wouldTrip=%t tripped=%t", tracker.WouldTrip(), tracker.Tripped())
	}
	if !tracker.AllowRequest() {
		t.Fatal("shadow mode rejected admission")
	}
	if tripped := tracker.ChargeUSD(ProviderCustom, "shadow-model", 0.2); tripped {
		t.Fatal("post-trip shadow charge aborted")
	}
	snapshot := tracker.Snapshot()
	if snapshot.Tripped || !snapshot.WouldTrip {
		t.Fatalf("snapshot trip state = %+v", snapshot)
	}
	if snapshot.SpentUSD != 1.3 || snapshot.ShadowSavedUSD != 0.2 {
		t.Fatalf("shadow accounting = %+v, want spend 1.3 saved 0.2", snapshot)
	}
}

func TestShadowStartSavingsCountsFollowingCharge(t *testing.T) {
	tracker, err := NewTracker(10)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetShadow(true)
	tracker.StartShadowSavings()
	if tracker.ChargeUSD(ProviderAnthropic, "claude-test", 0.25) {
		t.Fatal("shadow charge tripped")
	}
	if got := tracker.Snapshot().ShadowSavedUSD; got != 0.25 {
		t.Fatalf("shadow saved = %v, want 0.25", got)
	}
}

func TestSessionExtensionRaisesCeiling(t *testing.T) {
	tracker, err := NewTracker(0.01)
	if err != nil {
		t.Fatal(err)
	}
	calls := 0
	tracker.SetSessionExtension(func(spent, limit float64) float64 {
		calls++
		if spent+1e-9 < 0.02 || limit+1e-9 < 0.01 {
			t.Fatalf("prompt figures spent=%v limit=%v", spent, limit)
		}
		return 5
	})
	if tracker.ChargeUSD(ProviderOpenAI, "gpt-4o", 0.02) {
		t.Fatal("extension should keep the breaker closed")
	}
	if calls != 1 {
		t.Fatalf("calls = %d", calls)
	}
	if got := tracker.Snapshot().LimitUSD; got < 5 {
		t.Fatalf("limit = %v", got)
	}
}

func TestSessionExtensionDeclineTrips(t *testing.T) {
	tracker, err := NewTracker(0.01)
	if err != nil {
		t.Fatal(err)
	}
	tracker.SetSessionExtension(func(float64, float64) float64 { return 0 })
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-4o", 0.02) {
		t.Fatal("expected session trip")
	}
	if got := tracker.Snapshot().TripReason; got != "session_budget" {
		t.Fatalf("reason = %q", got)
	}
}

func TestDailyCapDoesNotAsk(t *testing.T) {
	tracker, err := NewTrackerWithDaily(10, &fakeDailyMeter{}, 0.01)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	tracker.SetSessionExtension(func(float64, float64) float64 {
		called = true
		return 5
	})
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-4o", 0.02) {
		t.Fatal("expected daily trip")
	}
	if called {
		t.Fatal("daily cap prompted for a top-up")
	}
	if got := tracker.Snapshot().TripReason; got != "daily_budget" {
		t.Fatalf("reason = %q", got)
	}
}

// TestHardBlockTripsWithoutSessionExtension covers the enforcement path that
// night_mode selects by forcing on_limit: block. No interactive extension is
// installed, so crossing the cap trips immediately and rejects every later
// request instead of waiting on a prompt nobody will answer.
func TestHardBlockTripsWithoutSessionExtension(t *testing.T) {
	tracker, err := NewTracker(0.01)
	if err != nil {
		t.Fatal(err)
	}
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-4o", 0.02) {
		t.Fatal("expected session trip without an extension")
	}
	if got := tracker.Snapshot().TripReason; got != "session_budget" {
		t.Fatalf("reason = %q", got)
	}
	if tracker.AllowRequest() {
		t.Fatal("hard-blocked tracker admitted a new request")
	}
	// A block-mode trip is terminal until an out-of-band `kfuse topup`; the
	// spend stays recorded so the receipt still reports the overrun.
	if got := tracker.SpentUSD(); got+epsilon < 0.02 {
		t.Fatalf("spent = %v, want at least 0.02", got)
	}
}

// TestClearedSessionExtensionHardStops verifies that removing the top-up
// callback restores the hard stop. night_mode relies on this: it forces
// on_limit: block, so `kfuse run` never registers an interactive prompt even
// when stdin is a TTY or tmux pane.
func TestClearedSessionExtensionHardStops(t *testing.T) {
	tracker, err := NewTracker(0.01)
	if err != nil {
		t.Fatal(err)
	}
	called := false
	tracker.SetSessionExtension(func(float64, float64) float64 {
		called = true
		return 5
	})
	// Block mode installs no callback at all.
	tracker.SetSessionExtension(nil)
	if !tracker.ChargeUSD(ProviderOpenAI, "gpt-4o", 0.02) {
		t.Fatal("expected session trip after the extension was cleared")
	}
	if called {
		t.Fatal("cleared extension was still consulted")
	}
	if got := tracker.Snapshot().TripReason; got != "session_budget" {
		t.Fatalf("reason = %q", got)
	}
	if tracker.AllowRequest() {
		t.Fatal("hard-blocked tracker admitted a new request")
	}
}
