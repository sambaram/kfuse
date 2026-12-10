package main

import (
	"bytes"
	"testing"

	"github.com/sambaram/kfuse/internal/config"
)

func TestWatchEndpointsIncludeAllProvidersAndCustomRoutes(t *testing.T) {
	cfg := config.Default()
	cfg.Port = 9999
	cfg.CustomUpstreams = map[string]string{
		"litellm": "http://127.0.0.1:4000",
		"zeta":    "http://127.0.0.1:5000",
	}
	cfg.Upstreams = map[string]string{
		"my-vllm": "http://127.0.0.1:8000",
		"groq":    "https://api.groq.com",
	}
	endpoints := watchEndpoints(cfg)
	want := []struct {
		name string
		url  string
	}{
		{"anthropic", "http://127.0.0.1:9999/anthropic"},
		{"openai", "http://127.0.0.1:9999/openai"},
		{"gemini", "http://127.0.0.1:9999/gemini"},
		{"openrouter", "http://127.0.0.1:9999/openrouter"},
		{"grok", "http://127.0.0.1:9999/grok"},
		{"deepseek", "http://127.0.0.1:9999/deepseek"},
		{"upstream", "http://127.0.0.1:9999/upstream/<host>"},
		{"custom/litellm", "http://127.0.0.1:9999/custom/litellm"},
		{"custom/zeta", "http://127.0.0.1:9999/custom/zeta"},
		{"groq", "http://127.0.0.1:9999/groq"},
		{"my-vllm", "http://127.0.0.1:9999/my-vllm"},
	}
	if len(endpoints) != len(want) {
		t.Fatalf("endpoints = %+v", endpoints)
	}
	for i, expected := range want {
		if endpoints[i].Name != expected.name || endpoints[i].URL != expected.url {
			t.Fatalf("endpoint[%d] = %+v, want %+v", i, endpoints[i], expected)
		}
	}
}

func TestWatchCommandRejectsArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := watchCommand([]string{"extra"}, &stdout, &stderr); code != 2 {
		t.Fatalf("watch with argument = %d, want 2", code)
	}
}
