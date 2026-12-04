# kfuse

### Never wake up to a $200 Claude Code bill.

`kfuse` is a local, zero-dependency budget circuit breaker and secret redactor
for AI coding agents. Run Claude Code behind it with `kfuse run`, or point
Cline, Roo Code, Cursor, Gemini, OpenRouter, or an internal gateway at
`kfuse serve`. It meters Anthropic, OpenAI, Gemini, and OpenRouter usage,
enforces session and persistent daily USD caps, and keeps a sanitized audit
trail. One static binary, no account, no telemetry — every inspected byte stays
on `127.0.0.1`.

[![Release](https://img.shields.io/github/v/release/sambaram/kfuse?sort=semver)](https://github.com/sambaram/kfuse/releases/latest)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Local only](https://img.shields.io/badge/egress-127.0.0.1_only-2ea44f)](#how-it-works)

![kfuse demo: secrets redacted and a runaway agent hard-stopped](assets/demo.gif)

**15-second demo:** kfuse redacts leaked AWS and Anthropic keys from an
outbound tool result, then hard-stops a runaway stream with HTTP 429 at its
$1.00 limit. Reproduce with `make demo` ([`demo.tape`](demo.tape)).

Anything honoring `ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL` works, as do native
`/gemini/...`, `/openrouter/...`, and `/custom/<name>/...` clients.

---

## Install

```sh
brew install sambaram/tap/kfuse    # macOS/Linux
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
go install github.com/sambaram/kfuse/cmd/kfuse@latest   # Go 1.22+
```

Pin a release with `... | sh -s -- v0.2.0`. The installer detects
`darwin`/`linux` and `amd64`/`arm64`, verifies SHA-256 against `checksums.txt`,
and installs to `/usr/local/bin` when writable, otherwise `~/.local/bin` —
never via `sudo`. Override with `KFUSE_INSTALL_DIR`; preview with `--dry-run`.

**Windows:** download the `.zip` from
[Releases](https://github.com/sambaram/kfuse/releases/latest) and put
`kfuse.exe` on `PATH`.

## Quickstart & Common Commands

```sh
kfuse init            # writes ~/.kfuse/config.yaml once; prints agent snippets
kfuse run -- claude   # proxy + env injection, then launches Claude Code
```

`kfuse run` injects `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic` and
`OPENAI_BASE_URL=http://127.0.0.1:<port>/openai` into the child, inherits its
stdin/stdout/stderr, and prints a session summary to stderr on exit.

| Want | Run |
| --- | --- |
| Session hard limit | `kfuse run --budget 1.50 -- claude` |
| Persistent daily hard limit | `kfuse run --daily-budget 10.00 -- claude` |
| Block instead of redact | `kfuse run --mode block -- claude` |
| Fixed-port proxy for IDEs | `kfuse serve --port 8787` |
| Today's spend and counts | `kfuse status` |
| Live 500 ms monitor | `kfuse watch` |
| Sanitized audit export | `kfuse audit --since 2026-12-01 --summary` |

## What It Protects

### Secrets

Every outbound JSON string and sensitive URL query value is scanned before
forwarding. Matches are replaced with `[KFUSE_REDACTED:<TYPE>]` by default, or
the request gets HTTP 403 and upstream is never contacted with `--mode block`.

| Type | Rule |
| --- | --- |
| Anthropic | `sk-ant-...` |
| OpenAI | `sk-...`, `sk-proj-...` |
| AWS | `AKIA...`, `ASIA...` |
| GitHub | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` |
| Stripe | `sk_live_...` |
| Generic | `Bearer <long token>` |
| URL query | sensitive keys such as `access_token` |
| `.env` / entropy | `KEY=<value>`, case-insensitive variable names, Shannon entropy ≥ 3.5 bits/byte |

Base64-wrapped credentials are narrowly decoded and scanned; benign data is
unchanged. Malformed JSON is rescanned as raw text; compressed request
bodies get HTTP 415. Authentication headers — and Gemini's `?key=` — are never
scanned. Alerts record only type and count. Vendor documentation fixtures are
allowlisted by default; add case-sensitive substrings or `re:` regexes under
`allowlist`.

### Budget

SSE streams are parsed incrementally (at most one partial line in memory;
chunks are not delayed) for Anthropic `message_start`/`message_delta` including
cache tokens, OpenAI Chat Completions and Responses API, Gemini
`usageMetadata` including cached and thinking tokens, and OpenRouter's usage
plus authoritative `usage.cost` (token pricing is the fallback). Successful
HTTP 200 JSON responses are priced from `usage`/`usageMetadata` too; bodies up
to 32 MiB with identity encoding are forwarded unchanged. Custom
`/custom/<name>` routes auto-detect all four usage shapes.

For streaming OpenAI/OpenRouter Chat Completions,
`stream_options.include_usage=true` is injected after scanning, preserving
existing fields and recalculating `Content-Length`; other endpoints are
untouched. High-water marks prevent double billing, and cached tokens are
normalized so they are not charged twice.

At `--budget` or `--daily-budget`, active streams are aborted and every later
request receives HTTP 429 with
`{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}`. An
already-billed non-streaming response finishes in full; the next request gets
429. Daily spend persists across processes in `~/.kfuse/state.json` with atomic
locked updates. Prices live in
[`internal/budget/pricing.go`](internal/budget/pricing.go) — first-party
USD/MTok rates verified 2026-12-04; unknown models use a conservative fallback.

### How it works

`kfuse run` binds `127.0.0.1:0`; `kfuse serve` binds `127.0.0.1:<port>`; never
`0.0.0.0`. There is no account, telemetry, cloud service, or third-party Go
dependency. Live alerts go to `~/.kfuse/latest.log`, not the agent's terminal,
so full-screen TUIs are not corrupted. Request bodies are never written to
disk.

## Provider Setup & Routing

`kfuse serve` runs the same proxy without a child on a fixed loopback port:

| Agent | Base URL |
| --- | --- |
| Claude Code | `http://127.0.0.1:8787/anthropic` (or `kfuse run`) |
| Cline / Roo Code | Anthropic: `http://127.0.0.1:8787/anthropic`; OpenAI Compatible: `http://127.0.0.1:8787/openai/v1` |
| Cursor | Settings → Models → Override OpenAI Base URL → `http://127.0.0.1:8787/openai/v1` (no Anthropic override) |
| Gemini client | `http://127.0.0.1:8787/gemini`; keep `?key=...` auth |
| OpenRouter client | `http://127.0.0.1:8787/openrouter` or `http://127.0.0.1:8787/openrouter/api/v1` |
| LiteLLM / Ollama / internal | `http://127.0.0.1:8787/custom/<name>/...` after configuring `custom_upstreams` |

| Local path | Upstream | Config key |
| --- | --- | --- |
| `/anthropic/...` | `https://api.anthropic.com/...` | `anthropic_upstream` |
| `/openai/...` | `https://api.openai.com/...` | `openai_upstream` |
| `/gemini/...` | `https://generativelanguage.googleapis.com/...` | `gemini_upstream` |
| `/openrouter/...` | `https://openrouter.ai/api/...` | `openrouter_upstream` |
| `/custom/<name>/...` | configured origin, suffix preserved | `custom_upstreams` |

Local prefixes are stripped. OpenAI and OpenRouter accept `/v1` and unversioned
forms; known unversioned OpenAI paths normalize to `/v1`, and OpenRouter always
adds `/api`. Custom routes preserve the suffix after `/custom/<name>`. The proxy
forces `Accept-Encoding: identity` and `FlushInterval: -1`, so SSE chunks arrive
immediately and no complete stream is buffered.

## Configuration & Local Files

`kfuse init` writes `~/.kfuse/config.yaml` once and never overwrites it.
Without a config, the fallback is a $2.00 session budget and no daily cap.

```yaml
# ~/.kfuse/config.yaml
budget: 5.00
daily_budget: 0.00          # 0 disables the cap; spend is still recorded
mode: redact
port: 8787
custom_upstreams:
  litellm: http://127.0.0.1:4000
allowlist: "re:^sk-ant-fixture-[0-9]+$"
```

Flat `key: value` lines, full-line `#` comments, optional quotes, and one
indented `custom_upstreams` block; unknown keys are ignored and flags override
config. Upstreams must be absolute `http(s)` origins without path, query,
fragment, or user info. Custom names are 1–64 letters, digits, `-`, or `_`, and
must be unique.

| Path | Purpose |
| --- | --- |
| `~/.kfuse/latest.log` | truncated per session; sanitized live alerts |
| `~/.kfuse/state.json` | daily/session spend, finding and trip counts; atomic locked updates |
| `~/.kfuse/audit.jsonl` | append-only JSONL: `timestamp` (RFC3339), `event_type`, `provider`, `model`, `estimated_cost_usd`, `secret_type`, `action_taken` |

All are mode `0600` inside a `0700` directory and never contain bodies, prompts,
or secrets. State and audit are machine-local: deleting `state.json` resets
today's counter; deleting `audit.jsonl` erases history. `kfuse status` is
read-only; `kfuse watch` refreshes every 500 ms and restores the cursor on
Ctrl+C. Both read `port` and `daily_budget` from config, so CLI-only overrides
are not reflected. `kfuse audit` emits JSONL (or CSV with `--format csv --out
file`) and supports `--since` and `--summary`.

## Limitations & Build from Source

**Limitations**

- **Not an OS sandbox.** kfuse protects one HTTP egress path; it cannot prevent
  disk writes, shell side effects, or non-HTTP exfiltration.
- Only `application/json` and `+json` request bodies are scanned. Non-JSON
  bodies pass through; sensitive query values are still inspected.
- Authentication headers, and Gemini's `?key=`, are deliberately not scanned.
- Compressed request bodies get HTTP 415; compressed SSE responses are refused.
- Non-streaming responses larger than 32 MiB or with a non-identity
  `Content-Encoding` are forwarded without accounting, and only HTTP 200 JSON
  is charged.
- Prices are estimates: batch, fast-mode, data-residency, long-context, cloud,
  and 1-hour Anthropic cache-write rates are not modeled (5-minute rate used).
  Gemini thinking bills at the output rate; OpenRouter `usage.cost` wins; unknown
  models use a conservative fallback that can undercount.
- Prebuilt binaries: macOS Intel/Apple Silicon, Linux x86_64, Windows x86_64.
  Linux arm64 builds from source.

**Build from source** (Go 1.22+, no third-party dependencies)

```sh
git clone https://github.com/sambaram/kfuse.git && cd kfuse
make build && ./bin/kfuse init && ./bin/kfuse run -- claude
go install github.com/sambaram/kfuse/cmd/kfuse@latest
make test test-race vet
```

On Windows the binary is `kfuse.exe`; the same commands work in PowerShell.
See [CLAUDE.md](CLAUDE.md) for architecture and invariants. `make demo` records
the GIF locally with synthetic credentials (requires
[VHS](https://github.com/charmbracelet/vhs)).

## License

MIT. Copyright (c) 2026 Sam.

---

If kfuse saves you from one runaway loop, consider starring the repo so the
next developer finds it before their bill does.
