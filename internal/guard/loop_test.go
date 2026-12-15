package guard

import (
	"encoding/json"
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

func openAIToolBody(model, callID, toolName, arguments, output string, isError ...bool) []byte {
	payload := map[string]any{
		"model": model,
		"messages": []any{
			map[string]any{
				"role": "assistant",
				"tool_calls": []any{
					map[string]any{
						"id":   callID,
						"type": "function",
						"function": map[string]any{
							"name":      toolName,
							"arguments": arguments,
						},
					},
				},
			},
			map[string]any{
				"role":         "tool",
				"tool_call_id": callID,
				"content":      output,
			},
		},
	}
	if len(isError) > 0 {
		payload["messages"].([]any)[1].(map[string]any)["is_error"] = isError[0]
	}
	body, _ := json.Marshal(payload)
	return body
}

func TestDetectorTripsOnRepeatedFailingToolCallWithNormalizedArguments(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	arguments := []string{
		`{"line":20,"path":"main.go"}`,
		`{ "path" : "main.go", "line" : 20 }`,
		`{"line":20,"path":"main.go"}`,
	}
	for attempt, args := range arguments {
		body := openAIToolBody("gpt-5.4", fmt.Sprintf("call_%d", attempt+1), "read_file", args, "Error: file range is invalid")
		_, tripped := detector.Observe(body)
		if attempt == 0 && tripped {
			t.Fatal("first attempt tripped")
		}
		if attempt > 0 && !tripped {
			t.Fatal("second identical normalized failure did not trip")
		}
	}
}

func TestDetectorDoesNotTripOnRepeatedSuccessfulToolCall(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for attempt := 0; attempt < DefaultThreshold*4; attempt++ {
		body := openAIToolBody("gpt-5.4", fmt.Sprintf("call_%d", attempt), "read_file", `{"path":"main.go"}`, "package main")
		if _, tripped := detector.Observe(body); tripped {
			t.Fatalf("successful tool call tripped on attempt %d", attempt+1)
		}
	}
}

func TestDetectorSeparatesSuccessAndFailureSignatures(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	errorBody := func(id string) []byte {
		return openAIToolBody("gpt-5.4", id, "run_tests", `{"package":"./..."}`, "exit code 1")
	}
	successBody := func(id string) []byte {
		return openAIToolBody("gpt-5.4", id, "run_tests", `{"package":"./..."}`, "ok", false)
	}

	// Interleaved successes reset the consecutive deterministic-failure
	// counter, so legitimate iteration is never blocked.
	for attempt := 0; attempt < DefaultThreshold; attempt++ {
		if _, tripped := detector.Observe(errorBody(fmt.Sprintf("error_%d", attempt))); tripped {
			t.Fatalf("error retry %d tripped early", attempt+1)
		}
		if _, tripped := detector.Observe(successBody(fmt.Sprintf("success_%d", attempt))); tripped {
			t.Fatalf("successful retry %d tripped", attempt+1)
		}
	}
	if _, tripped := detector.Observe(errorBody("error_final_1")); tripped {
		t.Fatal("first consecutive error after progress tripped")
	}
	if _, tripped := detector.Observe(errorBody("error_final_2")); !tripped {
		t.Fatal("two consecutive identical errors did not trip")
	}
}

func TestDetectorAllowsDistinctToolProgress(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for i := 0; i < DefaultThreshold*3; i++ {
		body := openAIToolBody(
			"gpt-5.4",
			fmt.Sprintf("call_%d", i),
			"write_file",
			fmt.Sprintf(`{"path":"step_%d.go","content":"step %d"}`, i, i),
			"Error: validation failed",
		)
		if _, tripped := detector.Observe(body); tripped {
			t.Fatalf("distinct tool progress tripped at step %d", i)
		}
	}
}

func TestDetectorToolErrorWindowExpires(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for i := 0; i < DefaultThreshold-1; i++ {
		detector.Observe(openAIToolBody("gpt-5.4", fmt.Sprintf("old_%d", i), "run_tests", `{"package":"./internal/guard"}`, "Error: test failed"))
	}
	clock.Advance(DefaultWindow + time.Second)
	if _, tripped := detector.Observe(openAIToolBody("gpt-5.4", "new_1", "run_tests", `{"package":"./internal/guard"}`, "Error: test failed")); tripped {
		t.Fatal("old tool errors counted after the sliding window")
	}
	if _, tripped := detector.Observe(openAIToolBody("gpt-5.4", "new_2", "run_tests", `{"package":"./internal/guard"}`, "Error: test failed")); !tripped {
		t.Fatal("second fresh identical tool error did not trip")
	}
}

func TestDetectorPairsAnthropicAndResponsesToolErrors(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	anthropic := func(id string) []byte {
		return []byte(fmt.Sprintf(`{
			"model":"claude-sonnet-5",
			"messages":[
				{"role":"assistant","content":[{"type":"tool_use","id":%q,"name":"Bash","input":{"command":"go test ./..."}}]},
				{"role":"user","content":[{"type":"tool_result","tool_use_id":%q,"is_error":true,"content":"test failure"}]}
			]
		}`, id, id))
	}
	responses := func(id string) []byte {
		return []byte(fmt.Sprintf(`{
			"model":"gpt-5.4",
			"input":[
				{"type":"function_call","call_id":%q,"name":"shell","arguments":"{\"command\":\"go test ./...\"}"},
				{"type":"function_call_output","call_id":%q,"output":{"error":"command failed"}}
			]
		}`, id, id))
	}

	if _, tripped := detector.Observe(anthropic("toolu_0")); tripped {
		t.Fatal("first Anthropic tool error tripped")
	}
	if _, tripped := detector.Observe(responses("call_0")); tripped {
		t.Fatal("first Responses tool error tripped")
	}
	if _, tripped := detector.Observe(anthropic("toolu_1")); !tripped {
		t.Fatal("repeated Anthropic failing tool call did not trip")
	}
	if _, tripped := detector.Observe(responses("call_1")); !tripped {
		t.Fatal("repeated Responses failing tool call did not trip")
	}
}

func TestDetectorPairsGeminiFunctionCalls(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := func() []byte {
		return []byte(`{
			"model":"gemini-2.5-flash",
			"contents":[
				{"role":"model","parts":[{"functionCall":{"name":"run_command","args":{"command":"go test ./..."}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"run_command","response":{"error":"command failed"}}}]}
			]
		}`)
	}
	if _, tripped := detector.Observe(body()); tripped {
		t.Fatal("first Gemini tool error tripped")
	}
	if _, tripped := detector.Observe(body()); !tripped {
		t.Fatal("repeated Gemini failing function call did not trip")
	}
}

func TestToolOutputErrorClassification(t *testing.T) {
	tests := []struct {
		output string
		want   bool
	}{
		{`"Error: file not found"`, true},
		{`"exit code 1"`, true},
		{`"exit code: 0"`, false},
		{`"Error handling completed successfully"`, false},
		{`{"error":"permission denied"}`, true},
		{`{"ok":false}`, true},
		{`{"ok":true}`, false},
	}
	for _, test := range tests {
		if got := toolOutputIsError(json.RawMessage(test.output)); got != test.want {
			t.Fatalf("toolOutputIsError(%s) = %t, want %t", test.output, got, test.want)
		}
	}
}

func toolCallBody(model, tool, args, output string, isError bool) []byte {
	return []byte(fmt.Sprintf(`{"model":%q,"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"call-1","name":%q,"input":%s}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"call-1","is_error":%t,"content":[{"type":"text","text":%q}]}]}]}`,
		model, tool, args, isError, output))
}

func TestBaseCommand(t *testing.T) {
	tests := []struct {
		name    string
		command string
		want    string
	}{
		{"pytest bare", "pytest", "pytest"},
		{"pytest verbose", "pytest -v", "pytest"},
		{"pytest traceback", "pytest --tb=short", "pytest"},
		{"pytest positional", "pytest tests/test_api.py -q", "pytest"},
		{"npm test", "npm test", "npm test"},
		{"npm test flags", "npm test -- --watch", "npm test"},
		{"npm run build", "npm run build", "npm run build"},
		{"npm run with flag", "npm run --silent build", "npm run build"},
		{"go build", "go build ./...", "go build"},
		{"go build flags", "go build -race ./...", "go build"},
		{"go test", "go test ./internal/...", "go test"},
		{"git push", "git push origin main --force", "git push"},
		{"git commit message", "git commit -m 'fix bug'", "git commit"},
		{"cargo check", "cargo check --all-targets", "cargo check"},
		{"sudo pytest", "sudo pytest -v", "pytest"},
		{"env assignment", "CI=1 pytest -v", "pytest"},
		{"absolute path", "/usr/local/bin/pytest -v", "pytest"},
		{"windows path", `C:\tools\pytest.exe -v`, "pytest"},
		{"empty", "", ""},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := baseCommand(test.command); got != test.want {
				t.Fatalf("baseCommand(%q) = %q, want %q", test.command, got, test.want)
			}
		})
	}
}

func TestSmartModeCollapsesShellFlagVariants(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 2, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	commands := []string{"pytest", "pytest -v", "pytest --tb=short"}
	for i, command := range commands {
		body := toolCallBody("claude-sonnet-5", "Bash", fmt.Sprintf(`{"command":%q}`, command), "exit code 1", true)
		signal, tripped := detector.Observe(body)
		if i == 0 {
			if tripped {
				t.Fatal("first observation tripped")
			}
			continue
		}
		if !tripped {
			t.Fatalf("smart mode did not collapse flag variant %q", command)
		}
		if i == 1 && (!signal.First || signal.Count != 2 || signal.Tool != "Bash") {
			t.Fatalf("signal = %+v, want first trip at count 2", signal)
		}
		if i == 2 && signal.First {
			t.Fatal("only the threshold-crossing observation may report First")
		}
	}
}

func TestExactModeKeepsShellFlagVariantsDistinct(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 2, Window: DefaultWindow, Mode: ModeExact, Now: clock.Now})
	failing := func(command string) []byte {
		return toolCallBody("claude-sonnet-5", "Bash", fmt.Sprintf(`{"command":%q}`, command), "exit code 1", true)
	}
	if _, tripped := detector.Observe(failing("pytest")); tripped {
		t.Fatal("first exact observation tripped")
	}
	if _, tripped := detector.Observe(failing("pytest -v")); tripped {
		t.Fatal("exact mode incorrectly collapsed a flag variant")
	}
	signal, tripped := detector.Observe(failing("pytest"))
	if !tripped || !signal.First || signal.Count != 2 {
		t.Fatalf("exact repeat should trip at 2, got %+v tripped=%t", signal, tripped)
	}
}

func TestSmartModeKeepsSubcommandsDistinct(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 2, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	failing := func(command string) []byte {
		return toolCallBody("claude-sonnet-5", "Bash", fmt.Sprintf(`{"command":%q}`, command), "exit code 1", true)
	}
	detector.Observe(failing("go build ./..."))
	if _, tripped := detector.Observe(failing("go test ./...")); tripped {
		t.Fatal("different primary subcommands were collapsed")
	}
	signal, tripped := detector.Observe(failing("go build -race ./..."))
	if !tripped || !signal.First || signal.Count != 2 {
		t.Fatalf("go build variant should share a signature, got %+v tripped=%t", signal, tripped)
	}
}

func TestSmartModeRepeatedFileEditsTrip(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"internal/api/handler.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	for i := 0; i < FileEditTripCount-1; i++ {
		if _, tripped := detector.Observe(edit(i)); tripped {
			t.Fatalf("edit %d tripped before the repeated-edit threshold", i+1)
		}
	}
	signal, tripped := detector.Observe(edit(FileEditTripCount))
	if !tripped {
		t.Fatal("repeated edits to the same file did not trip")
	}
	if !signal.First || signal.Count != FileEditTripCount || signal.Tool != "write_file" {
		t.Fatalf("signal = %+v, want first file-edit trip at %d", signal, FileEditTripCount)
	}
}

func TestSmartModeFileEditCountsArePerFilePath(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(path string, version int) []byte {
		args := fmt.Sprintf(`{"file_path":%q,"content":"v%d"}`, path, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	for i := 0; i < FileEditTripCount-1; i++ {
		if _, tripped := detector.Observe(edit("a.go", i)); tripped {
			t.Fatal("editing a.go tripped early")
		}
		if _, tripped := detector.Observe(edit("b.go", i)); tripped {
			t.Fatal("editing b.go tripped early")
		}
	}
	if _, tripped := detector.Observe(edit("a.go", FileEditTripCount)); !tripped {
		t.Fatal("the sixth edit to a.go should trip even when b.go was also edited")
	}
}

func TestSuccessfulCommandDoesNotResetFileEditCounter(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"internal/api/handler.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	success := toolCallBody("claude-sonnet-5", "Bash", `{"command":"echo ok"}`, "ok", false)

	for i := 0; i < FileEditTripCount-1; i++ {
		detector.Observe(edit(i))
	}
	if _, tripped := detector.Observe(success); tripped {
		t.Fatal("a successful command tripped the breaker")
	}
	if _, tripped := detector.Observe(edit(100)); !tripped {
		t.Fatal("a successful command cleared the file-edit counter")
	}
}

func TestFailedCommandDoesNotResetFileEditCounter(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"main.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	failure := toolCallBody("claude-sonnet-5", "Bash", `{"command":"go build ./..."}`, "exit code 1", true)

	for i := 0; i < FileEditTripCount-1; i++ {
		detector.Observe(edit(i))
	}
	detector.Observe(failure)
	if _, tripped := detector.Observe(edit(FileEditTripCount)); !tripped {
		t.Fatal("a failed command must not reset the file-edit counter")
	}
}

func TestFileEditCounterExpiresWithWindow(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"main.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	for i := 0; i < FileEditTripCount-1; i++ {
		detector.Observe(edit(i))
	}
	clock.Advance(DefaultWindow + time.Second)
	if _, tripped := detector.Observe(edit(100)); !tripped {
		t.Fatal("the short payload window expired a file-edit streak")
	}
}

func TestFileEditCounterExpiresAfterFifteenMinutes(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"main.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	for i := 0; i < FileEditTripCount-1; i++ {
		detector.Observe(edit(i))
	}
	clock.Advance(FileEditWindow + time.Second)
	for i := 0; i < FileEditTripCount-1; i++ {
		if _, tripped := detector.Observe(edit(100 + i)); tripped {
			t.Fatal("file edits older than 15 minutes still counted")
		}
	}
	if _, tripped := detector.Observe(edit(200)); !tripped {
		t.Fatal("eight edits inside a fresh 15 minute window should trip")
	}
}

func TestExactModeDoesNotTrackRepeatedFileEdits(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeExact, Now: clock.Now})
	for i := 0; i < FileEditTripCount+2; i++ {
		args := fmt.Sprintf(`{"file_path":"main.go","content":"v%d"}`, i)
		if _, tripped := detector.Observe(toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)); tripped {
			t.Fatal("exact mode must not use the repeated-file-edit secondary signature")
		}
	}
}

func TestSmartModeErrorSignatureTripsVariedArguments(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	const signature = "Error: no such file or directory"
	paths := []string{"missing/a", "missing/b", "missing/c"}
	for i, path := range paths {
		args := fmt.Sprintf(`{"path":%q,"pattern":"TODO"}`, path)
		body := openAIToolBody("gpt-5.4", fmt.Sprintf("call_%d", i), "Grep", args, signature)
		signal, tripped := detector.Observe(body)
		if i < len(paths)-1 {
			if tripped {
				t.Fatalf("failure %d with a varied path tripped early", i+1)
			}
			continue
		}
		if !tripped || !signal.First || signal.Count != 3 || signal.Tool != "Grep" {
			t.Fatalf("signal = %+v tripped=%t, want first trip at count 3", signal, tripped)
		}
	}

	// A different error signature starts a new streak.
	other := openAIToolBody("gpt-5.4", "call_other", "Grep", `{"path":"missing/d","pattern":"TODO"}`, "Error: permission denied")
	if _, tripped := detector.Observe(other); tripped {
		t.Fatal("a different error signature reused the previous streak")
	}
}

func TestSmartModeLeavesNonCommandToolsExact(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 2, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	for _, city := range []string{"Hanoi", "Saigon"} {
		args := fmt.Sprintf(`{"city":%q}`, city)
		if _, tripped := detector.Observe(toolCallBody("gpt-5.4", "get_weather", args, "ok", false)); tripped {
			t.Fatalf("distinct non-command arguments for %q were collapsed", city)
		}
	}
}

func TestTransientStatusClassification(t *testing.T) {
	tests := []struct {
		code int
		want bool
	}{
		{408, true},
		{429, true},
		{500, true},
		{502, true},
		{503, true},
		{599, true},
		{200, false},
		{302, false},
		{400, false},
		{404, false},
	}
	for _, test := range tests {
		if got := TransientStatus(test.code); got != test.want {
			t.Fatalf("TransientStatus(%d) = %t, want %t", test.code, got, test.want)
		}
	}
}

func TestNormalizeErrorText(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			"unix path and line",
			"/home/alice/project/tests/test_api.py:42:7: AssertionError: expected 1 got 2",
			"<path>:<line>:<col>: AssertionError: expected 1 got 2",
		},
		{
			"relative path and line",
			"internal/api/handler.go:5:2: compile error",
			"<path>:<line>:<col>: compile error",
		},
		{
			"bare file name and line",
			"main.go:12: compile error",
			"<path>:<line>: compile error",
		},
		{
			"bare file name and column",
			"handler_test.go:9:3: assertion failed",
			"<path>:<line>:<col>: assertion failed",
		},
		{
			"windows path and line",
			`C:\work\main.go:9:1: syntax error`,
			"<path>:<line>:<col>: syntax error",
		},
		{
			"line and column words",
			"line 42 column 7: error",
			"line <line> column <column>: error",
		},
		{
			"memory address",
			"panic at 0xdeadbeef",
			"panic at <addr>",
		},
		{
			"timestamp",
			"failed at 2026-12-05T10:11:12Z",
			"failed at <timestamp>",
		},
		{
			"duration",
			"failed after 1.25s",
			"failed after <duration>",
		},
		{
			"url",
			"GET https://example.com/a/b?x=1 failed",
			"GET <url> failed",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := normalizeErrorText(test.in); got != test.want {
				t.Fatalf("normalizeErrorText(%q) = %q, want %q", test.in, got, test.want)
			}
		})
	}
}

func TestSmartModeNormalizesNearIdenticalErrors(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	failure := func(output string) []byte {
		return toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest tests/test_api.py -q"}`, output, true)
	}

	first := failure("/home/alice/project/tests/test_api.py:42:7: AssertionError: expected 1 got 2")
	second := failure("/home/bob/work/tests/test_api.py:99:3: AssertionError: expected 1 got 2")

	if decision := detector.ObserveRequest(first); decision.Tripped {
		t.Fatal("first normalized error tripped")
	}
	decision2 := detector.ObserveRequest(second)
	if !decision2.Tripped {
		t.Fatal("near-identical normalized errors did not trip at 2")
	}
	if !decision2.Signal.First || decision2.Signal.Count != 2 {
		t.Fatalf("signal = %+v, want first trip at count 2", decision2.Signal)
	}
	if text := fmt.Sprintf("%+v", decision2); strings.Contains(text, "AssertionError") || strings.Contains(text, "/home/") {
		t.Fatalf("decision leaked raw error text: %s", text)
	}
}

func TestSmartModeChangingErrorResetsConsecutiveCounter(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	failure := func(output string) []byte {
		return toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, output, true)
	}

	if _, tripped := detector.Observe(failure("AssertionError: expected 1 got 2")); tripped {
		t.Fatal("first error tripped")
	}
	if _, tripped := detector.Observe(failure("AssertionError: expected 3 got 4")); tripped {
		t.Fatal("changed error hash did not reset the counter")
	}
	signal, tripped := detector.Observe(failure("AssertionError: expected 3 got 4"))
	if !tripped {
		t.Fatal("second identical error after a change did not trip")
	}
	if !signal.First || signal.Count != 2 {
		t.Fatalf("signal = %+v, want first trip at count 2", signal)
	}
}

func TestContentFreeModeIgnoresErrorContent(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 2, Window: DefaultWindow, Mode: ModeContentFree, Now: clock.Now})
	failure := func(output string) []byte {
		return toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, output, true)
	}

	if _, tripped := detector.Observe(failure("AssertionError: expected 1 got 2")); tripped {
		t.Fatal("first content-free observation tripped")
	}
	if _, tripped := detector.Observe(failure("AssertionError: expected 3 got 4")); !tripped {
		t.Fatal("content-free mode should collapse different error content by command")
	}
}

func TestTransientTextClassification(t *testing.T) {
	tests := []struct {
		name string
		text string
		want bool
	}{
		{"http 429", "HTTP 429 Too Many Requests", true},
		{"status 503", "status 503", true},
		{"error code 502", "error code 502", true},
		{"named 503", "503 Service Unavailable", true},
		{"network timeout", "network timeout while contacting registry", true},
		{"assertion number", "AssertionError: expected 500 but got 501", false},
		{"timeout filename", "timeout_test.go:12:1: compile error", false},
		{"deterministic", "AssertionError: expected 1 got 2", false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := looksTransientError(test.text); got != test.want {
				t.Fatalf("looksTransientError(%q) = %t, want %t", test.text, got, test.want)
			}
		})
	}
}

func TestTransientToolErrorsDoNotCount(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	for _, output := range []string{
		"HTTP 429 Too Many Requests",
		"503 Service Unavailable",
		"network timeout while contacting registry",
	} {
		body := toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, output, true)
		decision := detector.ObserveRequest(body)
		if decision.Tripped {
			t.Fatalf("transient tool error %q tripped the breaker", output)
		}
		// The upstream API call carrying the tool result itself succeeded.
		detector.Complete(decision.Token, false)
	}
	deterministic := toolCallBody("claude-sonnet-5", "Bash", `{"command":"go test ./..."}`, "AssertionError: expected 1 got 2", true)
	if decision := detector.ObserveRequest(deterministic); decision.Tripped {
		t.Fatal("first deterministic failure tripped")
	}
	if decision := detector.ObserveRequest(deterministic); !decision.Tripped {
		t.Fatal("deterministic failures did not trip after transient errors were ignored")
	}
}

func TestExactAndContentFreeModesSkipTransientToolErrors(t *testing.T) {
	clock := startClock()
	body := toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, "HTTP 429 Too Many Requests", true)
	for _, mode := range []Mode{ModeExact, ModeContentFree} {
		t.Run(string(mode), func(t *testing.T) {
			detector := New(Config{Threshold: 1, Window: DefaultWindow, Mode: mode, Now: clock.Now})
			decision := detector.ObserveRequest(body)
			if decision.Tripped {
				t.Fatalf("%s mode counted a transient tool error", mode)
			}
			detector.Complete(decision.Token, false)
		})
	}
}

func TestTransientToolErrorBacksOffNextRetry(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, "HTTP 429 Too Many Requests", true)

	transient := detector.ObserveRequest(body)
	if transient.Tripped {
		t.Fatal("transient tool error tripped")
	}
	detector.Complete(transient.Token, false) // the API call itself succeeded

	retry := detector.ObserveRequest(body)
	if retry.Tripped {
		t.Fatal("retry after a transient tool error tripped")
	}
	if retry.Backoff < backoffBase || retry.Backoff > backoffBase+backoffBase/2 {
		t.Fatalf("retry backoff = %s, want [%s, %s]", retry.Backoff, backoffBase, backoffBase+backoffBase/2)
	}
	detector.Complete(retry.Token, false)
}

func TestTransientUpstreamBackoffAndReset(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := toolCallBody("claude-sonnet-5", "Bash", `{"command":"pytest"}`, "AssertionError: expected 1 got 2", true)

	first := detector.ObserveRequest(body)
	if first.Tripped {
		t.Fatal("first deterministic failure tripped")
	}
	detector.Complete(first.Token, true) // upstream 429: discard the observation

	retry1 := detector.ObserveRequest(body)
	if retry1.Tripped {
		t.Fatal("retry after 429 tripped")
	}
	if retry1.Backoff < backoffBase || retry1.Backoff > backoffBase+backoffBase/2 {
		t.Fatalf("first backoff = %s, want [%s, %s]", retry1.Backoff, backoffBase, backoffBase+backoffBase/2)
	}
	detector.Complete(retry1.Token, true)

	retry2 := detector.ObserveRequest(body)
	if retry2.Tripped {
		t.Fatal("second retry after 429 tripped")
	}
	if retry2.Backoff <= retry1.Backoff {
		t.Fatalf("backoff did not grow: %s then %s", retry1.Backoff, retry2.Backoff)
	}
	if max := 2 * (backoffBase + backoffBase/2); retry2.Backoff > max {
		t.Fatalf("second backoff = %s, want <= %s", retry2.Backoff, max)
	}
	detector.Complete(retry2.Token, false) // upstream success clears the transient streak

	after := detector.ObserveRequest(body)
	if after.Tripped {
		t.Fatal("first failure after transient recovery tripped")
	}
	detector.Complete(after.Token, false)
	if decision := detector.ObserveRequest(body); !decision.Tripped {
		t.Fatal("second deterministic failure after recovery did not trip")
	}
}

func TestToolOutputTextExtraction(t *testing.T) {
	tests := []struct {
		raw  string
		want string
	}{
		{`{"error":"boom"}`, "boom"},
		{`{"message":"bad input"}`, "bad input"},
		{`{"stderr":"line 1"}`, "line 1"},
		{`"plain text"`, "plain text"},
		{`[{"type":"text","text":"hello"}]`, "hello"},
		{`{"ok":false}`, `{"ok":false}`},
	}
	for _, test := range tests {
		if got := toolOutputText(json.RawMessage(test.raw)); got != test.want {
			t.Fatalf("toolOutputText(%s) = %q, want %q", test.raw, got, test.want)
		}
	}
}

func TestDetectorRollbackRemovesObservation(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := chatBody("claude-sonnet-5", "same failing test")

	first := detector.ObserveRequest(body)
	second := detector.ObserveRequest(body)
	if first.Tripped || second.Tripped {
		t.Fatal("requests tripped before the threshold")
	}
	detector.Rollback(second.Token)

	third := detector.ObserveRequest(body)
	if third.Tripped {
		t.Fatal("a rolled-back observation still counted toward the threshold")
	}
	fourth := detector.ObserveRequest(body)
	if !fourth.Tripped || !fourth.Signal.First || fourth.Signal.Count != 3 {
		t.Fatalf("decision = %+v, want the third counted observation to trip", fourth)
	}

	// A Complete arriving after Rollback must not decrement twice.
	detector.Complete(second.Token, false)
	if fifth := detector.ObserveRequest(body); !fifth.Tripped {
		t.Fatal("Complete after Rollback disturbed the counter")
	}
}

func TestDetectorRollbackClearsConsecutiveFailure(t *testing.T) {
	clock := startClock()
	detector := New(Config{
		Threshold: 10,
		Window:    DefaultWindow,
		Mode:      ModeSmart,
		Now:       clock.Now,
	})
	body := toolCallBody("claude-sonnet-5", "Bash", `{"command":"go test ./..."}`, "AssertionError: expected 1 got 2", true)

	first := detector.ObserveRequest(body)
	if first.Tripped {
		t.Fatal("first deterministic failure tripped")
	}
	detector.Rollback(first.Token)

	second := detector.ObserveRequest(body)
	if second.Tripped {
		t.Fatal("a rolled-back failure left a consecutive-failure streak")
	}
	third := detector.ObserveRequest(body)
	if !third.Tripped {
		t.Fatal("two consecutive failures after the rollback did not trip")
	}
}

func TestSmartModeDistinguishesStructuredErrors(t *testing.T) {
	clock := startClock()
	detector := newTestDetector(clock)
	body := func(errText string) []byte {
		return []byte(fmt.Sprintf(`{
			"model":"gemini-2.5-flash",
			"contents":[
				{"role":"model","parts":[{"functionCall":{"name":"run_command","args":{"command":"pytest"}}}]},
				{"role":"user","parts":[{"functionResponse":{"name":"run_command","response":{"error":%q}}}]}
			]
		}`, errText))
	}

	if _, tripped := detector.Observe(body("expected 1 got 2")); tripped {
		t.Fatal("first structured error tripped")
	}
	if _, tripped := detector.Observe(body("expected 3 got 4")); tripped {
		t.Fatal("different structured error collapsed into the same hash")
	}
	if _, tripped := detector.Observe(body("expected 3 got 4")); !tripped {
		t.Fatal("repeated structured error did not trip")
	}
}
