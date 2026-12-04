# kfuse

### Never wake up to a $200 Claude Code bill.

`kfuse` is a local, zero-dependency budget circuit breaker and secret redactor
for AI coding agents. Run Claude Code behind it with `kfuse run`, or point
Cline, Roo Code, Cursor, Gemini, OpenRouter, or an internal gateway at
`kfuse serve`. It meters Anthropic, OpenAI, Google Gemini, and OpenRouter
usage, enforces per-session and persistent daily USD caps, and keeps a
sanitized audit trail. One static binary, no account, no telemetry — every
inspected byte stays on `127.0.0.1`.

[![Release](https://img.shields.io/github/v/release/sambaram/kfuse?sort=semver)](https://github.com/sambaram/kfuse/releases/latest)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Local only](https://img.shields.io/badge/egress-127.0.0.1_only-2ea44f)](#how-it-works)

<!-- Record with ./scripts/record-demo.sh and commit assets/demo.gif. -->

![kfuse demo: secrets redacted and a runaway agent hard-stopped](assets/demo.gif)

**15-second demo:** `kfuse` catches a leaked `.env`-style AWS key and Anthropic
key in an outbound tool result, rewrites them before anything leaves localhost,
then terminates the stream and returns HTTP 429 when the runaway demo loop hits
its $1.00 limit. Reproduce it with `make demo`; the VHS tape lives in
[`demo.tape`](demo.tape).

Works with Claude Code, Cline, Roo Code, Cursor, and anything else that honors
`ANTHROPIC_BASE_URL` or `OPENAI_BASE_URL`, plus native `/gemini/...`,
`/openrouter/...`, and `/custom/<name>/...` clients.

---

## Install

### Homebrew (macOS / Linux)

```sh
brew install sambaram/tap/kfuse
```

### One-line installer (macOS / Linux, no Go required)

```sh
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
```

Pin a specific release:

```sh
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh -s -- v0.2.0
```

The installer detects `darwin`/`linux` and `amd64`/`arm64`, downloads the exact
GoReleaser archive, verifies its SHA-256 against the release's `checksums.txt`,
and installs to `/usr/local/bin` when writable, otherwise `~/.local/bin`. It
never calls `sudo`. Published targets are macOS Intel/Apple Silicon and Linux
x86_64; Linux arm64 gets a clear build-from-source message. Override the
destination with `KFUSE_INSTALL_DIR="$HOME/bin"`, or print the resolved plan
with `sh install.sh --dry-run`.

> **Windows:** download the `.zip` from
> [Releases](https://github.com/sambaram/kfuse/releases/latest) and put
> `kfuse.exe` on your `PATH`. The shell installer targets macOS and Linux.

<sub>The Homebrew tap is updated by each tagged release. If the formula is not
published yet, use the installer or build from source below.</sub>

## 10-second setup

```sh
kfuse init
kfuse run -- claude
```

That is the whole setup. `kfuse init` writes `~/.kfuse/config.yaml` once and
prints copy-pasteable snippets for Claude Code, Cline, Cursor, Gemini,
OpenRouter, and custom upstreams. `kfuse run` starts a loopback proxy, injects
`ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` into Claude Code's environment, and
then launches your agent normally.

Every outbound JSON body and sensitive query value now passes the scanner, and
every streamed and non-streamed usage event is priced in real time. When Claude
Code exits, `kfuse` prints the session summary to stderr.

| Want | Run |
| --- | --- |
| A different session hard limit | `kfuse run --budget 1.50 -- claude` |
| A persistent daily hard limit | `kfuse run --daily-budget 10.00 -- claude` |
| Strict mode (block, never forward) | `kfuse run --mode block -- claude` |
| A long-lived proxy for an IDE | `kfuse serve --port 8787` |
| Today's spend and secret counts | `kfuse status` |
| A live terminal monitor | `kfuse watch` |
| A sanitized audit export | `kfuse audit --since 2026-12-01 --summary` |

> **v0.2 is a safety net, not a sandbox.** It protects the HTTP egress path that
> goes through the proxy. It cannot stop an agent from writing a secret to a
> local file, sending a non-JSON body, or using another network path. Keep
> reading the [limitations](#limitations).

## Why developers wrap their agents

- **The bill arrives after the loop.** Agents retry, re-read large files, and
  stream tokens long after you stopped watching. kfuse prices usage from SSE
  chunks and JSON responses as it arrives and hard-stops spend at a session or
  persistent daily USD limit instead of after the damage.
- **Agents read `.env` files and paste them into prompts.** kfuse inspects every
  string in outbound JSON bodies plus sensitive URL query values, then redacts
  or blocks credentials before the request leaves localhost.
- **A safety tool should not phone home.** No account, no telemetry, no cloud,
  no third-party Go dependencies. `kfuse run` binds an ephemeral loopback port;
  `kfuse serve` binds a fixed loopback port. Never `0.0.0.0`.

## How it works

```text
Claude Code / Cline / Cursor
        │  ANTHROPIC_BASE_URL / OPENAI_BASE_URL
        ▼
┌─────────────────────────────────────────────────────────┐
│ 127.0.0.1:<port>  kfuse                                 │
│  1. scan outbound JSON strings + sensitive query values │
│  2. redact them, or block the request entirely          │
│  3. price SSE and JSON usage as it arrives              │
│  4. persist daily spend + sanitized audit events        │
│  5. abort active streams + HTTP 429 at either limit     │
└─────────────────────────────────────────────────────────┘
        │
        ▼
api.anthropic.com / api.openai.com /
generativelanguage.googleapis.com / openrouter.ai / custom origins
```

The child inherits stdin, stdout, stderr, and the rest of its environment.
`kfuse run` adds:

```text
ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic
OPENAI_BASE_URL=http://127.0.0.1:<port>/openai
```

While it runs, live alerts (secret findings, budget trips, proxy errors) go to
`~/.kfuse/latest.log`, never to the agent's terminal, so full-screen TUIs such
as Claude Code are not corrupted. Request bodies are never written to disk.

### Routing

| Local path | Upstream | Config key |
| --- | --- | --- |
| `/anthropic/...` | `https://api.anthropic.com/...` | `anthropic_upstream` |
| `/openai/...` | `https://api.openai.com/...` | `openai_upstream` |
| `/gemini/...` | `https://generativelanguage.googleapis.com/...` | `gemini_upstream` |
| `/openrouter/...` | `https://openrouter.ai/api/...` | `openrouter_upstream` |
| `/custom/<name>/...` | configured origin, path preserved | `custom_upstreams` |

The local prefix is stripped. Because OpenAI and OpenRouter clients disagree
about whether their base URL includes `/v1`, both versioned and unversioned
forms are accepted; known unversioned OpenAI service paths are normalized to
their `/v1/...` form. OpenRouter routes are rooted at its `/api` prefix, so
`/openrouter/v1/chat/completions`, `/openrouter/chat/completions`, and
`/openrouter/api/v1/chat/completions` all reach
`https://openrouter.ai/api/v1/chat/completions`. Custom routes preserve the
path after `/custom/<name>`, which suits LiteLLM, Ollama, and internal
gateways. The proxy requests identity encoding and uses `FlushInterval: -1`,
so SSE chunks reach the agent immediately. It never buffers a complete SSE
response.

Gemini clients often authenticate with `?key=...`. For the built-in Gemini
route that query value is treated exactly like an `Authorization` or
`x-api-key` header: it is excluded from secret scanning and forwarded intact.
Other sensitive query values and all outbound JSON strings are still scanned,
redacted, or blocked normally.

## Secret detection

The scanner decodes outbound JSON, walks every string key and value, and also
inspects sensitive request URL query parameters.

| Type | Rule |
| --- | --- |
| Anthropic | `sk-ant-...` |
| OpenAI | `sk-...`, `sk-proj-...` |
| AWS | `AKIA...`, `ASIA...` access-key IDs |
| GitHub | `ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`, `github_pat_...` |
| Stripe | `sk_live_...` |
| Generic bearer | `Bearer <long token>` |
| URL query credential | sensitive keys such as `access_token=...` |
| `.env` / high entropy | `KEY=<value>` lines with case-insensitive variable names and Shannon entropy ≥ 3.5 bits/byte |

Known credentials wrapped in base64 are detected by narrowly decoding bounded
candidates and scanning the result. Benign base64 data is left byte-for-byte
unchanged.

| Mode | On a match | Upstream |
| --- | --- | --- |
| `--mode redact` (default) | Replaces the credential with `[KFUSE_REDACTED:<TYPE>]` | Request is forwarded |
| `--mode block` | Returns HTTP 403 with sanitized finding types | Upstream is never contacted |

Both modes append a sanitized alert to the session log: credential type and
count, never the value. Nothing is printed to the agent's terminal while it
runs.

The scanner intentionally does **not** inspect `Authorization`, `x-api-key`, or
other headers; those must reach the upstream API for authentication. Malformed
JSON is rescanned as raw text rather than skipped, and compressed request
bodies are rejected with HTTP 415 instead of being forwarded uninspected.

### Allowlist

Vendor documentation examples are allowed by default, so fixtures such as
`AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE` do not trigger alerts or redaction.
The built-in entries are:

- `AKIAIOSFODNN7EXAMPLE`
- `AKIAI44QH8DHBEXAMPLE`
- `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`

Add your own under the `allowlist` key in `~/.kfuse/config.yaml`. Each entry is
a case-sensitive substring of the candidate credential; prefix it with `re:` to
use a regular expression. Repeat the key or use a YAML list:

```yaml
allowlist: AKIAIOSFODNN7EXAMPLE
allowlist: "re:^sk-ant-fixture-[0-9]+$"

allowlist:
  - my-test-token
  - "re:^AKIA[A-Z0-9]*FIXTURE$"
```

Empty entries and invalid regular expressions fail config loading. An
allowlisted match is left untouched and is not counted. Add entries narrowly:
a broad substring weakens detection.

## Budget enforcement

Anthropic, OpenAI, Gemini, OpenRouter, and custom-gateway SSE streams are
parsed incrementally. The parser keeps at most one partial line in memory,
never buffers a complete response, and does not delay chunks.

It understands:

- Anthropic `message_start` and `message_delta` usage, including
  `cache_creation_input_tokens` and `cache_read_input_tokens`;
- OpenAI Chat Completions usage chunks (`prompt_tokens`, `completion_tokens`,
  and `prompt_tokens_details.cached_tokens`);
- OpenAI Responses API `response.completed` usage;
- Gemini `usageMetadata` (`promptTokenCount`, `candidatesTokenCount`,
  `cachedContentTokenCount`, and `thoughtsTokenCount`); and
- OpenRouter's OpenAI-shaped usage plus its reported `usage.cost`.

Non-streaming `application/json` responses are inspected too. On a successful
(HTTP 200) response, the top-level `usage` object (or Gemini's
`usageMetadata`) is priced with the same table and normalization, including
Anthropic cache tokens, OpenAI cached prompt tokens, and Gemini cached-content
tokens. The response body, status, and headers are forwarded to the client
unchanged. Responses larger than 32 MiB or returned with a non-identity
`Content-Encoding` are forwarded without accounting.

OpenRouter responses normally include an authoritative `usage.cost` in USD.
kfuse charges that value, and only falls back to the local token table when the
field is absent. Repeated or cumulative cost events are charged once per
stream.

Streaming Chat Completions clients do not have to know about
`stream_options.include_usage`. When an OpenAI or OpenRouter Chat Completions
request sets `"stream": true`, kfuse adds
`"stream_options": {"include_usage": true}` after scanning and redacting the
body, preserves any `stream_options` fields the client already sent, and
recalculates `Content-Length` before forwarding. Other endpoints, including
the OpenAI Responses API and custom routes, are left untouched.

Per-stream high-water marks mean repeated or cumulative usage events are
charged only once. Anthropic input, cache-write, and cache-read tokens are
priced separately; OpenAI cached tokens are subtracted from `prompt_tokens`
before input is charged.

Prices live in [`internal/budget/pricing.go`](internal/budget/pricing.go) and
are standard first-party USD/MTok rates verified on **2026-12-04**. Gemini
rates come from Google's published Gemini API pricing. Unknown
model IDs use a conservative fallback, so a new model name cannot silently
bypass the fuse.

When cumulative estimated spend for the session reaches `--budget`, or
persisted spend for the local day reaches `--daily-budget`, active SSE
responses are aborted immediately and every later request receives exactly:

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/json

{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}
```

A non-streaming response that crosses the limit is delivered in full because it
has already been billed; the breaker still trips, so the next request receives
the same HTTP 429.

### Persistent daily budget

`--daily-budget` adds a cap that spans every kfuse process for the local
calendar day:

```sh
kfuse run --budget 2.00 --daily-budget 10.00 -- claude
kfuse serve --port 8787 --daily-budget 10.00
```

Set `daily_budget: 10.00` in `~/.kfuse/config.yaml` for a persistent default,
or `0` to disable the cap while still recording daily spend. Whichever limit
(`--budget` or `--daily-budget`) is reached first trips the same hard stop:
active streams are terminated and later requests receive the exact HTTP 429
body above. A daily cap exhausted by another kfuse instance is detected at the
next request admission.

Daily and active-session spend are stored in `~/.kfuse/state.json` (mode
`0600` inside a `0700` directory). Updates use a portable lock file plus an
atomic temp-file rename, so concurrent kfuse processes cannot corrupt the file
or lose charges. The file also records sanitized redacted/blocked secret
counts by type and budget-trip counts. It never contains request bodies,
prompts, or secret values.

Inspect the persisted state with:

```sh
kfuse status   # today's spend vs. daily_budget, active/recent sessions, counts
kfuse watch    # 500ms full-screen monitor; Ctrl+C restores the cursor
```

`kfuse watch` shows a daily-budget progress bar, active sessions, configured
endpoints, and the latest sanitized lines from `~/.kfuse/latest.log`.

### Cost-model limitations

- Costs are estimates based on token counts delivered by the provider.
- Non-streaming responses larger than 32 MiB or returned with a non-identity
  `Content-Encoding` are forwarded without usage accounting.
- Only successful (HTTP 200) JSON responses are inspected for usage; error
  responses are not charged.
- Batch, fast-mode, data-residency, long-context, provider-specific cloud
  pricing, and 1-hour Anthropic cache writes are not modeled. Anthropic cache
  writes use the 5-minute rate.
- Gemini thinking tokens are priced at the output rate. Gemini's cached
  content is treated as a subset of the prompt, matching the API's
  `usageMetadata`.
- OpenRouter uses its reported `usage.cost` when present; otherwise it falls
  back to the local table after stripping the vendor prefix from the model ID.
- Custom `/custom/<name>` routes auto-detect Anthropic, OpenAI, Gemini, and
  OpenRouter usage shapes. Models absent from the price table use the
  conservative fallback.
- If an unknown model is more expensive than the fallback, the estimate can be
  too low.

Keep `--budget` and `--daily-budget` conservative and treat kfuse as a safety
net, not a billing system.

## IDE setup (`kfuse serve`)

`kfuse serve` runs the same proxy without a child process on a fixed loopback
port, so IDE extensions can use it continuously:

```sh
kfuse serve --port 8787 --budget 5.00 --mode redact
```

The banner prints the endpoints:

```text
Anthropic   : http://127.0.0.1:8787/anthropic
OpenAI      : http://127.0.0.1:8787/openai  (with /v1: http://127.0.0.1:8787/openai/v1)
Gemini      : http://127.0.0.1:8787/gemini
OpenRouter  : http://127.0.0.1:8787/openrouter
Custom      : http://127.0.0.1:8787/custom/<name>
```

| Agent | Where to put it |
| --- | --- |
| Claude Code | Set `ANTHROPIC_BASE_URL` to the Anthropic endpoint, or use `kfuse run` |
| Cline / Roo Code (VS Code) | Anthropic provider → custom base URL `http://127.0.0.1:8787/anthropic` |
| Cline / Roo Code (VS Code) | OpenAI Compatible → base URL `http://127.0.0.1:8787/openai/v1` |
| Cursor | Settings → Models → Override OpenAI Base URL → `http://127.0.0.1:8787/openai/v1` |
| Gemini API client | Set the API base/origin to `http://127.0.0.1:8787/gemini`; keep `?key=...` auth |
| OpenRouter client | Base URL `http://127.0.0.1:8787/openrouter` or `.../openrouter/api/v1` |
| LiteLLM / Ollama / internal gateway | Add a `custom_upstreams` entry and use `/custom/<name>` |

Example custom routing for a local LiteLLM gateway:

```yaml
# ~/.kfuse/config.yaml
custom_upstreams:
  litellm: http://127.0.0.1:4000
```

Then point the client at `http://127.0.0.1:8787/custom/litellm/v1/...`. The
path after `/custom/litellm` is forwarded to the configured origin unchanged.
OpenRouter and Gemini origins can be overridden with `openrouter_upstream` and
`gemini_upstream`; the OpenRouter `/api` path prefix is always applied.

Cursor does not expose an Anthropic base URL override; use its OpenAI-compatible
setting. Enter your normal provider API key in the agent. kfuse forwards
authentication headers unchanged and never scans them.

`kfuse serve` is a foreground process, not an installed daemon. Press Ctrl+C to
stop it; the summary prints after shutdown.

## Configuration

`kfuse init` writes `~/.kfuse/config.yaml` with `budget: 5.00`,
`daily_budget: 0.00`, `mode: redact`, and `port: 8787`. It never overwrites an
existing file. The built-in fallback when no config exists is a $2.00 session
budget and no daily cap.

```yaml
# ~/.kfuse/config.yaml
budget: 2.00
daily_budget: 0.00          # 0 disables the cap; spend is still recorded
mode: redact
port: 8787

anthropic_upstream: https://api.anthropic.com
openai_upstream: https://api.openai.com
gemini_upstream: https://generativelanguage.googleapis.com
openrouter_upstream: https://openrouter.ai

custom_upstreams:           # /custom/<name>/... routes
  litellm: http://127.0.0.1:4000

allowlist: AKIAIOSFODNN7EXAMPLE
allowlist: "re:^sk-ant-fixture-[0-9]+$"
```

The parser is intentionally small: flat `key: value` lines, full-line `#`
comments, optional quotes, and one nested mapping block for
`custom_upstreams`. Entries in that block must be indented; the next
non-indented key ends the block. Unknown keys are ignored so newer config
files remain usable with older binaries. Command-line flags override config
values. Upstreams must be absolute `http`/`https` origin URLs without a path,
query, fragment, or user info. Custom route names are 1-64 letters, digits,
`-`, or `_`; duplicate names fail config loading.

## Local files, status, and audit

| Path | Purpose |
| --- | --- |
| `~/.kfuse/latest.log` | truncated at session start; sanitized live alerts |
| `~/.kfuse/state.json` | daily/session spend, sanitized finding counts, trip counts |
| `~/.kfuse/audit.jsonl` | append-only sanitized JSONL audit trail |

All three are created mode `0600` inside a `0700` directory. None ever contains
request bodies, prompts, or secret values.

`latest.log` receives every live alert: secret findings, budget trips, upstream
failures, and HTTP server errors. Alerts contain only the credential type,
count, and action. If the log cannot be opened, kfuse disables live alerts
rather than writing them to the child's terminal, and reports the reason in the
final summary. The summary itself is always printed to stderr after the child
exits or `serve` stops.

### Status and live monitor

```sh
kfuse status
kfuse watch
```

`kfuse status` is read-only. It prints today's persisted spend against
`daily_budget`, active and most recent session spend, sanitized
redacted/blocked counts by credential type, and the number of budget hard
stops. `kfuse watch` refreshes every 500 ms with a daily progress bar, active
sessions, configured endpoints, and recent sanitized alerts. Ctrl+C restores
the terminal cursor and exits.

### Audit export

`kfuse audit` reads the append-only audit log and writes either JSONL
(default) or CSV:

```sh
kfuse audit                                   # JSONL to stdout
kfuse audit --format csv --out audit.csv      # CSV to a 0600 file
kfuse audit --since 2026-12-01                # local-date cutoff
kfuse audit --since 2026-12-01 --summary      # aggregate report
```

Every audit record has exactly these fields: `timestamp` (RFC3339),
`event_type`, `provider`, `model`, `estimated_cost_usd`, `secret_type`, and
`action_taken`. Event types are `session_summary`, `budget_trip`,
`secret_redacted`, and `secret_blocked`. Secret events are emitted once per
detected credential occurrence, so summary counts match the number of secrets
handled. The summary aggregates session spend, redaction/block counts by type,
and budget-trip count without double counting cumulative session totals.

## Limitations

- **Not a sandbox.** kfuse protects one HTTP egress path. It cannot prevent
  disk writes, shell side effects, or non-HTTP exfiltration.
- Only `application/json` and `+json` request bodies are inspected. Non-JSON
  bodies pass through unscanned; sensitive query values are inspected.
- Authentication headers are deliberately not scanned. On the built-in Gemini
  route, the `?key=` query parameter is treated the same way.
- Batch, fast-mode, data-residency, long-context, cloud-specific, and 1-hour
  cache-write pricing are not modeled; unknown models use a conservative
  fallback. Gemini and custom-gateway rates follow the same table.
- Compressed request bodies get HTTP 415, and compressed SSE responses are
  refused rather than forwarded uninspected.
- Prebuilt binaries cover macOS Intel/Apple Silicon, Linux x86_64, and Windows
  x86_64. Linux arm64 users should build from source.
- `kfuse run` and `kfuse serve` bind only `127.0.0.1`. This is intentional.
- Daily state and audit are local to this machine. Deleting `state.json`
  resets the daily counter; deleting `audit.jsonl` deletes audit history.
  Neither file is synced or uploaded.
- `kfuse status`/`watch` read `port` and `daily_budget` from the config. CLI
  overrides such as `--port` and `--daily-budget` are process-local; save the
  same values in the config for accurate endpoint and cap display.

## Build from source

Requires Go 1.22 or newer. There are no third-party Go dependencies.

```sh
git clone https://github.com/sambaram/kfuse.git
cd kfuse
make build
./bin/kfuse init
./bin/kfuse run -- claude
```

Or install the latest tagged module directly:

```sh
go install github.com/sambaram/kfuse/cmd/kfuse@latest
```

On Windows, the binary is `kfuse.exe`; the same commands work in PowerShell.

## Development

```sh
make test             # go test -count=1 ./...
make test-race        # race detector
make vet              # go vet ./...
make install-script   # offline installer tests (dry-run matrix + checksum)
make demo             # record assets/demo.gif with vhs
```

`make demo` requires [Charmbracelet VHS](https://github.com/charmbracelet/vhs).
The recording uses a local mock upstream and synthetic credentials; it never
calls a real provider API.

See [CLAUDE.md](CLAUDE.md) for the architecture and invariants.

## Releases

Pushing a tag such as `v0.2.0` triggers
[`.github/workflows/release.yml`](.github/workflows/release.yml). The workflow
runs `go vet`, `go test -race`, and the installer test, then GoReleaser builds
`darwin/amd64`, `darwin/arm64`, `linux/amd64`, and `windows/amd64` binaries
(CGO disabled), packages them with SHA-256 checksums, and publishes a GitHub
Release. The version is injected via ldflags.

The same release publishes the Homebrew formula to
`sambaram/homebrew-tap` when a `HOMEBREW_TAP_GITHUB_TOKEN` repository secret is
configured. That token must be allowed to write to the tap: a fine-grained PAT
with **Contents: Read and write** and `sambaram/homebrew-tap` in its repository
access list, or a classic PAT with the `repo` scope.

Without the secret, the tap update is skipped and the GitHub Release still
publishes normally. With a token that is set but under-scoped, the GitHub
Release publishes and then the job fails at the `homebrew formula` step with
`403 Resource not accessible by personal access token`; re-run the job once the
secret is corrected (the formula is written to `dist/homebrew/` either way).

## License

kfuse is released under the [MIT license](LICENSE). Copyright (c) 2026 Sam.

A verbatim copy of the [Apache License 2.0](LICENSE-APACHE) text is also kept in
this repository. It does not alter the terms of the MIT license above.

---

If kfuse saves you from one runaway loop, consider starring the repo so the
next developer finds it before their bill does.
