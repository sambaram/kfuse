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
		if attempt < len(arguments)-1 && tripped {
			t.Fatalf("attempt %d tripped early", attempt+1)
		}
		if attempt == len(arguments)-1 && !tripped {
			t.Fatal("same failing tool call with reordered arguments did not trip")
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
	for attempt := 0; attempt < DefaultThreshold-1; attempt++ {
		errorBody := openAIToolBody("gpt-5.4", fmt.Sprintf("error_%d", attempt), "run_tests", `{"package":"./..."}`, "exit code 1")
		successBody := openAIToolBody("gpt-5.4", fmt.Sprintf("success_%d", attempt), "run_tests", `{"package":"./..."}`, "ok", false)
		if _, tripped := detector.Observe(errorBody); tripped {
			t.Fatalf("error retry %d tripped early", attempt+1)
		}
		if _, tripped := detector.Observe(successBody); tripped {
			t.Fatalf("successful retry %d tripped", attempt+1)
		}
	}
	body := openAIToolBody("gpt-5.4", "error_final", "run_tests", `{"package":"./..."}`, "exit code 1")
	if _, tripped := detector.Observe(body); !tripped {
		t.Fatal("third failing tool call did not trip")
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
	if _, tripped := detector.Observe(openAIToolBody("gpt-5.4", "new_2", "run_tests", `{"package":"./internal/guard"}`, "Error: test failed")); tripped {
		t.Fatal("second fresh tool error tripped early")
	}
	if _, tripped := detector.Observe(openAIToolBody("gpt-5.4", "new_3", "run_tests", `{"package":"./internal/guard"}`, "Error: test failed")); !tripped {
		t.Fatal("third fresh tool error did not trip")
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

	for i := 0; i < DefaultThreshold-1; i++ {
		if _, tripped := detector.Observe(anthropic(fmt.Sprintf("toolu_%d", i))); tripped {
			t.Fatal("Anthropic tool error tripped early")
		}
		if _, tripped := detector.Observe(responses(fmt.Sprintf("call_%d", i))); tripped {
			t.Fatal("Responses tool error tripped early")
		}
	}
	if _, tripped := detector.Observe(anthropic("toolu_final")); !tripped {
		t.Fatal("repeated Anthropic failing tool call did not trip")
	}
	if _, tripped := detector.Observe(responses("call_final")); !tripped {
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
	for attempt := 0; attempt < DefaultThreshold-1; attempt++ {
		if _, tripped := detector.Observe(body()); tripped {
			t.Fatalf("Gemini tool error retry %d tripped early", attempt+1)
		}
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

func TestSuccessfulCommandResetsFileEditCounter(t *testing.T) {
	clock := startClock()
	detector := New(Config{Threshold: 10, Window: DefaultWindow, Mode: ModeSmart, Now: clock.Now})
	edit := func(version int) []byte {
		args := fmt.Sprintf(`{"file_path":"internal/api/handler.go","content":"v%d"}`, version)
		return toolCallBody("claude-sonnet-5", "write_file", args, "ok", false)
	}
	success := toolCallBody("claude-sonnet-5", "Bash", `{"command":"go test ./..."}`, "ok", false)

	for i := 0; i < FileEditTripCount-1; i++ {
		detector.Observe(edit(i))
	}
	if _, tripped := detector.Observe(success); tripped {
		t.Fatal("a successful command tripped the breaker")
	}
	for i := 0; i < FileEditTripCount-1; i++ {
		if _, tripped := detector.Observe(edit(100 + i)); tripped {
			t.Fatal("file-edit counter was not reset by the successful command")
		}
	}
	if _, tripped := detector.Observe(edit(200)); !tripped {
		t.Fatal("six edits after the reset should trip")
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
	for i := 0; i < FileEditTripCount-1; i++ {
		if _, tripped := detector.Observe(edit(100 + i)); tripped {
			t.Fatal("expired file edits still counted")
		}
	}
	if _, tripped := detector.Observe(edit(200)); !tripped {
		t.Fatal("six edits inside a fresh window should trip")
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
