# IDE and OpenAI-compatible clients

```bash
kfuse serve --port 8787
```

`kfuse serve` binds `127.0.0.1` and applies the same guards as `kfuse -- <cmd>`.

| Client | Base URL |
| --- | --- |
| Anthropic-compatible (Claude Code, Cline, Cursor) | `http://127.0.0.1:8787/anthropic` |
| OpenAI-compatible | `http://127.0.0.1:8787/openai/v1` |
| Built-in routes | `/gemini`, `/deepseek`, `/openrouter`, `/grok` |
| Dynamic host | `/upstream/{host}/...` |
| Configured alias | `/<alias>/...` |
| Custom upstream | `/custom/<name>/...` |

`kfuse doctor` checks that the global and project configs parse, whether the canonical daemon port (read from `~/.kfuse/proxy.url`, default `8787`) can be bound, and prints the current `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` values with copy-paste setup for Claude Code, Cursor, and Cline using that actual canonical port. If a shell base URL does not match the canonical daemon URL, `kfuse doctor` and `kfuse status` warn that the terminal/editor may have opened before install (open a new terminal/window or reload the editor) or that a GUI plugin needs its base URL override updated. `kfuse audit --since YYYY-MM-DD --summary` exports the sanitized JSONL trail. `kfuse watch` tails live alerts.

`Authorization` headers, query strings, and the response stream are forwarded unchanged. Every request is still scanned, loop-checked, and priced. Dynamic targets are limited to public hosts plus loopback. Private, link-local, multicast, reserved, and metadata addresses are rejected before dialing and re-checked at dial time.

Unknown model IDs are never billed at `$0.00`. The complete OpenRouter catalog is embedded, cached at `~/.kfuse/pricing.json`, and refreshed at most daily with no user data. Exact `usage.cost` wins, variants inherit their longest family rate, and unknown or self-hosted models use a conservative fallback you can override:

```yaml
fallback_input_per_1m: 1.00
fallback_output_per_1m: 3.00
```

```bash
# DeepSeek, or any built-in route
export OPENAI_BASE_URL=http://127.0.0.1:8787/deepseek/v1

# Groq, Together, Fireworks, or any other host
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/api.groq.com/v1

# local Ollama
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/localhost:11434/v1

# local vLLM
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/127.0.0.1:8000/v1
```

Or name it once in `.kfuse.yaml` and call `http://127.0.0.1:8787/my-vllm/v1`:

```yaml
upstreams:
  my-vllm: http://127.0.0.1:8000
```
