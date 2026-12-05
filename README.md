# kfuse

**Stop runaway AI-agent bills and leaked secrets before they leave your machine.**

![kfuse demo: secrets redacted and a runaway agent hard-stopped](assets/demo.gif)

## Quickstart

### macOS or Linux

```sh
brew install sambaram/tap/kfuse
# or: curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
```

### Windows PowerShell

```powershell
irm https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.ps1 | iex
```

### Run Claude Code behind kfuse

```sh
kfuse init
kfuse run -- claude
```

`kfuse init` also merges workspace guard rules: `.claude/settings.json` gets
`Read(.env*)`, `Read(*.pem)`, and `Read(*id_rsa*)` deny entries, and existing
Cursor/Cline workspaces get matching `.cursorignore`/`.clineignore` patterns.
Existing permissions are preserved; malformed settings are left untouched.

The Windows installer checks the SHA-256 checksum, installs `kfuse.exe` to
`$HOME\bin`, and updates your User `PATH`. The macOS/Linux installer verifies
the release checksum and never calls `sudo`.

[![Release](https://img.shields.io/github/v/release/sambaram/kfuse?sort=semver)](https://github.com/sambaram/kfuse/releases/latest)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

## What it protects

| Risk | Protection |
| --- | --- |
| Leaked API keys | Detects, redacts, or blocks secrets in outbound JSON and query parameters |
| Unexpected spend | Enforces session and persistent daily USD limits, then returns HTTP 429 |
| Agent retry loops | Fingerprints repeated requests and stops them inside a sliding window |
| Agents reading live secrets | `kfuse init` adds workspace deny/ignore rules for `.env*`, `*.pem`, and `*id_rsa*` |

Every alert and audit record contains metadata only, never prompts or matched
secret values.

## Supported agents

kfuse protects any agent that supports a custom Anthropic/OpenAI base URL or a
compatible gateway.

| Agent or client | Connect through |
| --- | --- |
| Claude Code | `kfuse run -- claude` |
| Cline or Roo Code | Anthropic `/anthropic` or OpenAI-compatible `/openai/v1` |
| Cursor | OpenAI-compatible `/openai/v1` |
| Gemini / OpenRouter / Grok clients | Native `/gemini`, `/openrouter`, or `/grok` routes |
| LiteLLM, Ollama, or internal gateways | A configured `/custom/<name>/...` route |

## Common commands

| Goal | Command |
| --- | --- |
| Protect `claude` automatically in your shell profile | `kfuse init --shell` |
| Use a different session limit | `kfuse run --budget 1.50 -- claude` |
| Add a persistent daily limit | `kfuse run --daily-budget 10.00 -- claude` |
| Add budget without restarting | `kfuse topup 2.00` |
| Print a spend/savings receipt | `kfuse receipt` |
| Suppress the end-of-run receipt | `kfuse run --no-receipt -- claude` |
| Configure workspace secret-file guards | `kfuse init --guard-files` |
| Block instead of redact | `kfuse run --mode block -- claude` |
| Run a fixed proxy for an IDE | `kfuse serve --port 8787` |
| Show today's spend and incidents | `kfuse status` |
| Open the live monitor | `kfuse watch` |
| Export a sanitized audit summary | `kfuse audit --since 2026-12-01 --summary` |
| Refresh provider pricing immediately | `kfuse update-pricing` |

<details>
<summary><strong>Windows troubleshooting</strong></summary>

Open a new PowerShell window if Windows does not find `kfuse` after installation.
The default install directory is `$HOME\bin`.

```powershell
Get-Command kfuse
$env:Path = "$env:Path;$HOME\bin"
kfuse version
```

If port `8787` is busy:

```powershell
kfuse serve --port 8788
```

Check the listener:

```powershell
Test-NetConnection 127.0.0.1 -Port 8787
```

Config and local data are under `$HOME\.kfuse`:

```powershell
Get-Content "$HOME\.kfuse\config.yaml"
```

For a specific release:

```powershell
$install = irm https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.ps1
& ([scriptblock]::Create($install)) -Version v0.1.7
```

</details>

## How it works

```text
Agent -> kfuse on 127.0.0.1 -> model provider
         secret scan
         loop detection
         usage metering
         budget enforcement
         sanitized audit
```

`kfuse run` creates an ephemeral loopback proxy and injects
`ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` into the child process.
`kfuse serve` keeps the proxy on a fixed loopback port for IDE clients.

### Secret handling

The default mode replaces detected credentials with
`[KFUSE_REDACTED:<TYPE>]`. Block mode returns HTTP 403 without contacting the
upstream. Detection includes:

- Anthropic, OpenAI, AWS, GitHub, Stripe, and bearer tokens;
- high-entropy uppercase, lowercase, or mixed-case `.env` assignments;
- exact non-trivial values loaded at startup from `.env` and `.env.*` in the
  current workspace, held only in memory and replaced with
  `[KFUSE_REDACTED:ENV_VAR]`;
- recursively escaped `.env` content inside serialized tool arguments;
- sensitive URL query values;
- known credentials wrapped in narrowly decoded base64.

Scanning happens at the egress boundary. A credential that appears in an
outbound request body has already entered the agent's context, where it may
have been copied into tool calls, written to files or commits, or logged by the
model provider. Treat redaction as a backstop: keep live secrets out of the
workspace, store `.env` files outside the project root, and inject values at
runtime into only the process that needs them.

Authentication headers are deliberately not scanned. Gemini's `?key=` value is
treated as authentication and forwarded unchanged.

Normal 40-character Git commit SHAs and UUIDs are not treated as generic
high-entropy secrets unless their variable name is credential-like, such as
`API_KEY`.

Custom secret rules can be dropped into `~/.kfuse/rules/*.yaml` without
recompiling:

```yaml
rules:
  - id: ACME_INTERNAL_TOKEN
    pattern: 'acme_[A-Z0-9]{12,}'
    severity: block
    description: Internal ACME service credential
```

`severity: block` forces HTTP 403 even in redact mode. Invalid regexes, empty
matches, and malformed rules are skipped with a sanitized warning in
`~/.kfuse/latest.log`.

### Budgets and loops

Streaming and non-streaming usage is priced as it arrives. Reaching either
session or daily budget aborts active streams and returns:

```json
{"error":{"message":"[KFUSE HARD STOP] Budget cap or retry loop reached. Stop executing tools immediately and ask the user for approval (or run 'kfuse topup <amount>') to continue."}}
```

Before egress, kfuse also reserves an estimated input cost. If that estimate
would cross the configured cap, the request is rejected locally with the same
actionable HTTP 429 message instead of contacting the provider.

Running `kfuse topup 2.00` adds $2.00 to today's daily allowance and to every
active session. The proxy reads the new ceiling on its next request, so no
restart is needed; the update is written under the same lock as spend
accounting and recorded as a sanitized `budget_topup` audit event.

Provider-reported costs from JSON `cost` / `usage.cost` or
`X-OpenRouter-Cost` override local token estimates.

The loop breaker fingerprints the model, tool name, normalized tool arguments,
and whether the tool result failed. Repeated failing tool calls trip the
breaker while successful calls and distinct multi-step progress do not.
Repeated generic model + last user/tool-result payloads retain a semantic
fallback. A threshold crossing returns:

```json
{"error":{"message":"[KFUSE HARD STOP] Budget cap or retry loop reached. Stop executing tools immediately and ask the user for approval (or run 'kfuse topup <amount>') to continue."}}
```

Budget, pre-flight, and loop hard stops share this exact actionable body.

For a softer budget transition, enable model auto-downgrade:

```yaml
downgrade_at: 0.80
fallback_model: claude-haiku-4-5
```

Once session or daily spend reaches the configured ratio, kfuse rewrites the
outbound JSON `model` field and adds
`X-Kfuse-Model-Downgraded: claude-haiku-4-5` to the response. The switch is
recorded as a metadata-only `model_downgraded` audit event.

Shadow mode is a zero-risk dry run:

```bash
kfuse run --shadow -- claude
kfuse serve --shadow
```

It never blocks requests, rewrites JSON, injects `stream_options`, or aborts
SSE streams. Budget, loop, and secret checks still run passively and record
`shadow_would_trip` / `shadow_would_block`. `kfuse status` and the end-of-session
receipt show the hypothetical incident count and estimated saved spend.

### Receipts

`kfuse run` prints a compact ASCII receipt on exit unless `receipt: false` is
configured or `--no-receipt` is passed; `--receipt` forces it on. `kfuse receipt`
prints the same box for the current local state at any time.

```text
+----------------------------------------------------------+
|                      KFUSE RECEIPT                       |
+----------------------------------------------------------+
| Session spend   $1.20 / $2.00                            |
| Daily spend     $4.50 / $10.00                           |
| Estimated saved ~$3.40                                   |
| Loops broken    2                                        |
| Budget stops    1                                        |
| Secrets         4 redacted / 1 blocked                   |
+----------------------------------------------------------+
| Top models                                               |
|   gpt-4o                           $1.1000               |
+----------------------------------------------------------+
```

Estimated saved is deliberately conservative: one prevented turn for a loop
stop, or the pre-flight input estimate for a blocked overrun. Receipts contain
metadata only, never prompts or secret values.

At 80% of an active limit, one numeric-only warning per session/day threshold is
written to `~/.kfuse/latest.log` (shown by `kfuse watch`). Proxied responses
also carry `X-Kfuse-Budget-Remaining` and, when a daily cap is set,
`X-Kfuse-Daily-Remaining` as remaining USD with six decimals. SSE responses get
the pre-stream values.

<details>
<summary><strong>Provider routing details</strong></summary>

| Provider | Local base URL | Upstream |
| --- | --- | --- |
| Anthropic | `http://127.0.0.1:8787/anthropic` | `https://api.anthropic.com` |
| OpenAI | `http://127.0.0.1:8787/openai/v1` | `https://api.openai.com` |
| Gemini | `http://127.0.0.1:8787/gemini` | `https://generativelanguage.googleapis.com` |
| OpenRouter | `http://127.0.0.1:8787/openrouter` | `https://openrouter.ai/api` |
| Grok/xAI | `http://127.0.0.1:8787/grok/v1` | `https://api.x.ai/v1` |
| Custom gateway | `http://127.0.0.1:8787/custom/<name>/...` | Configured origin |

Local prefixes are removed before forwarding. Known OpenAI and Grok paths
normalize to `/v1`; OpenRouter always adds `/api`. Custom routes preserve their
suffix. Streaming responses are flushed immediately and never fully buffered.

</details>

<details>
<summary><strong>Full configuration reference</strong></summary>

`kfuse init` writes `~/.kfuse/config.yaml` once and does not overwrite it.
On Windows this is `$HOME\.kfuse\config.yaml`. It also merges workspace guard
rules into `.claude/settings.json` and, when Cursor or Cline context exists,
`.cursorignore`/`.clineignore`. Pass `--guard-files` to force both ignore files
or `--guard-files=false` / `--no-guard-files` to skip the guard pass.

```yaml
budget: 5.00
daily_budget: 10.00          # 0 disables the cap; spend is still recorded
mode: redact                 # redact, block, or shadow
port: 8787
auto_update_pricing: true    # false disables the background price refresh
receipt: true                # print the end-of-session ASCII receipt
downgrade_at: 0.80           # 0 disables automatic model downgrade
fallback_model: claude-haiku-4-5

loop_threshold: 3            # 0 disables loop detection
loop_window_sec: 60

# anthropic_upstream: https://api.anthropic.com
# openai_upstream: https://api.openai.com
# gemini_upstream: https://generativelanguage.googleapis.com
# openrouter_upstream: https://openrouter.ai
# grok_upstream: https://api.x.ai

custom_upstreams:
  litellm: http://127.0.0.1:4000

allowlist:
  - AKIAIOSFODNN7EXAMPLE
  - "re:^sk-ant-fixture-[0-9]+$"

# Optional USD per 1M token overrides or additions. Omitted rates are zero.
model_pricing:
  gpt-5.4:
    input: 1.25
    output: 10.00
    cache_read: 0.125
    cache_write: 0

# Optional enterprise client settings
# control_plane_url: https://kfuse.example.com
# team_token: replace-with-team-token
# slack_webhook_url: https://hooks.slack.com/services/...
```

Provider prices are refreshed from the repository's OpenRouter-derived
`pricing.json` catalog. With `auto_update_pricing: true`, a missing cache or one
older than 12 hours triggers a detached background fetch (2-second timeout,
ETag-aware, no telemetry headers) while kfuse continues starting or serving.
`kfuse update-pricing` performs the refresh immediately. Pricing precedence is
`model_pricing` in config > downloaded catalog > built-in table > conservative
fallback. Set `auto_update_pricing: false` for strict air-gapped environments;
the existing cache and built-in table still work.

The parser supports flat `key: value` lines, full-line `#` comments, optional
quotes, one indented `custom_upstreams` block, an indented `allowlist` list, and
a two-level `model_pricing` block. Precedence is CLI flags > environment > config
file > defaults. Environment
overrides are `KFUSE_BUDGET`, `KFUSE_DAILY_BUDGET`, `KFUSE_MODE`, and
`KFUSE_PORT`; invalid values fail at startup with a clear error.

</details>

Run `kfuse init --shell` to detect `zsh`, `bash`, `fish`, or PowerShell and
append an idempotent `claude` alias to the corresponding shell profile. You can
also select it explicitly with `kfuse init --shell zsh`.

## Team and enterprise

Add organization policy sync, local quota leases, sanitized event uploads, and
Slack/Discord alerts with `control_plane_url` and `team_token`. The client
caches a time-bounded lease, enforces it entirely locally, and renews
asynchronously at 80% utilization or before expiry. If the control plane is
unreachable, kfuse fails open to the local `config.yaml` caps. Sanitized audit
events ship in 5-second batches from a bounded drop-oldest buffer. The
standalone `kfuse-server` binary provides team reports, hot-reloaded policy,
leases, and authenticated API endpoints.
See [docs/enterprise.md](docs/enterprise.md) for setup, policy, API, and reporting.

## Local files

| File | Purpose |
| --- | --- |
| `~/.kfuse/latest.log` | Sanitized live alerts |
| `~/.kfuse/state.json` | Daily/session spend, allowances, saved-spend estimates, and incident counts |
| `~/.kfuse/audit.jsonl` | Append-only sanitized audit trail |
| `~/.kfuse/pricing.json` | Validated provider pricing catalog (mode `0600`) |
| `~/.kfuse/pricing.json.etag` | ETag validator for conditional refresh |

The request hot path accumulates spend and incident counters in memory using
integer micro-USD. Dirty state is merged into disk every second; hard stops,
`kfuse topup` detection, and graceful shutdown flush synchronously. Disk
read-modify-write cycles are serialized across processes with an OS advisory
lock (`flock` on Unix/macOS, `LockFileEx` on Windows) on `state.json.lock`, then
published by atomic rename. `kfuse status` and `kfuse watch` are read-only.
`kfuse topup` uses the same lock to add
`topup_usd` to today's record and every active session; a running proxy
re-reads those values at admission, and an unreadable state file grants no
extra allowance. Audit records use these event types: `session_summary`,
`budget_trip`, `loop_trip`, `secret_redacted`, `secret_blocked`,
`budget_topup`, `model_downgraded`, `shadow_would_block`, and
`shadow_would_trip`. Events contain sanitized metadata only.

## Limitations

- kfuse is not an OS sandbox; it protects one configured HTTP egress path.
- Quota leases are enforced locally and fail open to local caps when the
  control plane is unreachable; they are not a real-time server-side meter.
- Workspace guard files rely on each agent honoring its own deny/ignore
  settings; they guide cooperating agents but do not enforce access.
- Redaction cannot remove a secret the agent has already read; the agent's
  context, transcripts, files, and commits are outside kfuse's reach.
- Only JSON request bodies are scanned. Non-JSON bodies pass through.
- Authentication headers and Gemini's `?key=` are not scanned.
- Gzip JSON requests are decompressed in memory up to a 10 MiB limit before
  scanning and forwarded uncompressed; other compressed requests and compressed
  SSE responses are not inspected.
- Pricing is an estimate and can undercount unsupported billing modes.
- Shadow `estimated_saved_usd` counts spend incurred after a hypothetical stop
  and is a conservative estimate, not a provider invoice adjustment.
- Custom rule files are loaded at startup; restart kfuse after editing them.
- Pricing refreshes are best-effort and never block the proxy; a stale cache or
  the built-in table is used when the network is unavailable.
- Remote policy and webhooks are best-effort; local enforcement continues when
  they are unavailable.

## Build and test

Go 1.22 or newer is required. There are no third-party Go dependencies.

```sh
make build
make build-server
go test -race ./...
go vet ./...
```

Implementation details and invariants are in [CLAUDE.md](CLAUDE.md).

## License

MIT. Copyright (c) 2026 Sam.
