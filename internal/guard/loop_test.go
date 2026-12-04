package guard

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

type fakeClock struct {
	now time.Time
}

func (c *fakeClock) Now() time.Time          { return c.now }
func (c *fakeClock) Advance(d time.Duration) { c.now = c.now.Add(d) }
func (c *fakeClock) Set(t time.Time)         { c.now = t }
func startClock() *fakeClock                 { return &fakeClock{now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)} }
func chatBody(model, content string) []byte {
	return []byte(fmt.Sprintf(`{"model":%q,"messages":[{"role":"user","content":%q}]}`, model, content))
}
func responseBody(model, input string) []byte {
	return []byte(fmt.Sprintf(`{"model":%q,"input":%q}`, model, input))
}
func anthropicToolResult(model, text string) []byte {
	return []byte(fmt.Sprintf(`{"model":%q,"messages":[{"role":"assistant","content":"working"},{"role":"user","content":[{"type":"tool_result","content":[{"type":"text","text":%q}]}]}]}`, model, text))
}

func newTestDetector(clock *fakeClock) *Detector {
	return New(Config{Threshold: DefaultThreshold, Window: DefaultWindow, Now: clock.Now})
}

func TestDetectorTripsOnThirdIdenticalPayload(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := chatBody("claude-sonnet-5", "fix the failing test")

	for attempt := 1; attempt <= 2; attempt++ {
		if _, tripped := detector.Observe(body); tripped {
			t.Fatalf("attempt %d tripped early", attempt)
		}
	}
	signal, tripped := detector.Observe(body)
	if !tripped {
		t.Fatal("third identical payload did not trip")
	}
	if !signal.First || signal.Count != 3 {
		t.Fatalf("signal = %+v, want first trip at count 3", signal)
	}
	if signal.Model != "claude-sonnet-5" {
		t.Fatalf("model = %q", signal.Model)
	}

	signal, tripped = detector.Observe(body)
	if !tripped {
		t.Fatal("fourth identical payload should stay tripped")
	}
	if signal.First {
		t.Fatal("only the threshold-crossing observation may report First")
	}
}

func TestDetectorSeparatesContentAndModel(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)

	for i := 0; i < 3; i++ {
		detector.Observe(chatBody("claude-sonnet-5", "payload A"))
	}
	for i := 0; i < 2; i++ {
		if _, tripped := detector.Observe(chatBody("claude-sonnet-5", "payload B")); tripped {
			t.Fatal("different content reused the other payload count")
		}
	}
	for i := 0; i < 2; i++ {
		if _, tripped := detector.Observe(chatBody("claude-opus-5", "payload A")); tripped {
			t.Fatal("different model reused the other payload count")
		}
	}
}

func TestDetectorSlidesWindow(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := chatBody("claude-sonnet-5", "same failure")

	detector.Observe(body)
	detector.Observe(body)
	clock.Advance(DefaultWindow + time.Second)

	if _, tripped := detector.Observe(body); tripped {
		t.Fatal("timestamps older than the window must not count")
	}
	detector.Observe(body)
	signal, tripped := detector.Observe(body)
	if !tripped || !signal.First || signal.Count != 3 {
		t.Fatalf("fresh window should trip at 3, got %+v tripped=%t", signal, tripped)
	}
}

func TestDetectorRetainsEventsAtWindowBoundary(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := chatBody("claude-sonnet-5", "boundary")

	detector.Observe(body)
	detector.Observe(body)
	clock.Advance(DefaultWindow)
	if _, tripped := detector.Observe(body); !tripped {
		t.Fatal("an event exactly at the window boundary should still count")
	}
}

func TestDetectorHashesToolResults(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := anthropicToolResult("claude-sonnet-5", "Error: expected 1, got 2")

	for i := 0; i < DefaultThreshold-1; i++ {
		detector.Observe(body)
	}
	if _, tripped := detector.Observe(body); !tripped {
		t.Fatal("repeated tool_result content did not trip")
	}
}

func TestDetectorHashesOpenAIToolRoleAndResponsesInput(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)

	toolBody := []byte(`{"model":"gpt-5.4","messages":[{"role":"tool","content":"same tool output"}]}`)
	response := responseBody("gpt-5.4", "same user input")
	for i := 0; i < DefaultThreshold-1; i++ {
		detector.Observe(toolBody)
		detector.Observe(response)
	}
	if _, tripped := detector.Observe(toolBody); !tripped {
		t.Fatal("repeated OpenAI tool role did not trip")
	}
	if _, tripped := detector.Observe(response); !tripped {
		t.Fatal("repeated Responses input did not trip")
	}
}

func TestDetectorNormalizesVolatileRetryNoise(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	bodies := []string{
		"Build failed at 2026-12-04T12:00:00Z request 123e4567-e89b-12d3-a456-426614174000 attempt 1",
		"Build failed at 2026-12-04T12:00:02Z request 123e4567-e89b-12d3-a456-426614174001 attempt 2",
		"Build failed at 2026-12-04T12:00:04Z request 123e4567-e89b-12d3-a456-426614174002 attempt 3",
	}
	for i, content := range bodies {
		_, tripped := detector.Observe(chatBody("gpt-5.4", content))
		if i < len(bodies)-1 && tripped {
			t.Fatalf("volatile mutation tripped early on observation %d", i+1)
		}
		if i == len(bodies)-1 && !tripped {
			t.Fatal("normalized retry mutations did not trip")
		}
	}
}

func TestNormalizeVolatileContentHandlesRetryCounterNames(t *testing.T) {
	input := "retry_count=12 retryCount 13 attempt_number: 14 turn #15"
	got := normalizeVolatileContent(input)
	for _, retained := range []string{"12", "13", "14", "15"} {
		if strings.Contains(got, retained) {
			t.Fatalf("counter %s survived normalization: %s", retained, got)
		}
	}
}

func TestDetectorObservationBufferIsBounded(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for i := 0; i < maxObservations*2; i++ {
		detector.Observe(chatBody("gpt-5.4", fmt.Sprintf("unique payload %d", i)))
	}
	detector.mu.Lock()
	defer detector.mu.Unlock()
	if len(detector.events) > maxObservations {
		t.Fatalf("ring capacity = %d, want <= %d", len(detector.events), maxObservations)
	}
	if detector.size != len(detector.events) {
		t.Fatalf("ring size = %d, capacity = %d", detector.size, len(detector.events))
	}
	if len(detector.counts) > maxObservations {
		t.Fatalf("fingerprint count map = %d, want <= %d", len(detector.counts), maxObservations)
	}
}

func TestDetectorIgnoresUnidentifiableBodies(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for i := 0; i < 10; i++ {
		for _, body := range [][]byte{
			[]byte(`not json`),
			[]byte(`{"model":"gpt-5.4","messages":[{"role":"assistant","content":"only assistant"}]}`),
			[]byte(`{"model":"gpt-5.4","messages":[]}`),
		} {
			if _, tripped := detector.Observe(body); tripped {
				t.Fatalf("unidentifiable body tripped: %s", body)
			}
		}
	}
}

func TestDetectorDisabled(t *testing.T) {
	body := chatBody("gpt-5.4", "same")
	for _, detector := range []*Detector{
		New(Config{Threshold: 0, Window: DefaultWindow}),
		New(Config{Threshold: 3, Window: 0}),
		nil,
	} {
		if detector.Enabled() {
			t.Fatal("detector should be disabled")
		}
		for i := 0; i < 10; i++ {
			if _, tripped := detector.Observe(body); tripped {
				t.Fatal("disabled detector tripped")
			}
		}
	}
}
