# kfuse

### Budget, secret, and loop protection for AI coding agents

`kfuse` is a local, zero-dependency safety layer for AI coding agents. It sits
between your agent and the model provider, then:

- redacts or blocks secrets before they leave your machine;
- enforces session and daily USD spending limits;
- detects identical retry loops and stops them before more spend occurs;
- records a sanitized audit trail without storing prompts or secret values.

It supports Anthropic, OpenAI, Gemini, OpenRouter, xAI Grok, and custom
OpenAI/Anthropic-compatible gateways. The default proxy uses only loopback
networking and sends no telemetry.

[![Release](https://img.shields.io/github/v/release/sambaram/kfuse?sort=semver)](https://github.com/sambaram/kfuse/releases/latest)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Local only](https://img.shields.io/badge/egress-127.0.0.1_only-2ea44f)](#how-it-works)

![kfuse demo: secrets redacted and a runaway agent hard-stopped](assets/demo.gif)

The demo shows leaked credentials being redacted, followed by a hard stop when
the synthetic agent reaches its `$1.00` budget. The GIF is stored at
[`assets/demo.gif`](assets/demo.gif) and can be regenerated with `make demo`
using [`demo.tape`](demo.tape).

## Contents

- [Quick start](#quick-start)
- [Windows guide](#windows-guide)
- [Supported agents and clients](#supported-agents-and-clients)
- [Secret protection](#secret-protection)
- [Budget enforcement](#budget-enforcement)
- [Retry-loop protection](#retry-loop-protection)
- [Configuration](#configuration)
- [Team and enterprise](#team-and-enterprise)
- [State and audit](#state-status-and-audit)
- [Limitations](#important-limitations)
- [Build and test](#build-and-test-from-source)

## Quick start

### Windows: install and run

Windows uses the prebuilt `.zip` archive. The macOS/Linux shell installer is
not supported on Windows.

1. Download the latest Windows archive from
   [GitHub Releases](https://github.com/sambaram/kfuse/releases/latest).
2. Open PowerShell in the download folder and install `kfuse.exe` into your
   user profile:

```powershell
$dest = Join-Path $HOME "bin"
New-Item -ItemType Directory -Force $dest | Out-Null

$zip = Get-ChildItem ".\kfuse_*_windows_amd64.zip" |
    Sort-Object LastWriteTime -Descending |
    Select-Object -First 1

Expand-Archive -LiteralPath $zip.FullName -DestinationPath $dest -Force

$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
if ($userPath -notlike "*$dest*") {
    [Environment]::SetEnvironmentVariable("Path", "$userPath;$dest", "User")
}
$env:Path = "$env:Path;$dest"

kfuse version
```

3. Initialize configuration and launch Claude Code through kfuse:

```powershell
kfuse init
kfuse run --budget 2.00 -- claude
```

If you already have Go 1.22 or newer, the alternative Windows installation is:

```powershell
go install github.com/sambaram/kfuse/cmd/kfuse@latest
$env:Path = "$env:Path;$(go env GOPATH)\bin"
kfuse version
```

Open a new PowerShell window if Windows does not find `kfuse` immediately after
updating `PATH`. The binary must be named `kfuse.exe` and its directory must be
on `PATH`.

### macOS and Linux: install and run

Homebrew:

```sh
brew install sambaram/tap/kfuse
kfuse init
kfuse run --budget 2.00 -- claude
```

Installer:

```sh
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
kfuse init
kfuse run --budget 2.00 -- claude
```

The installer detects macOS/Linux and `amd64`/`arm64`, verifies the archive's
SHA-256 checksum, and installs to `/usr/local/bin` when writable, otherwise
`~/.local/bin`. It never uses `sudo`.

Pin a release or preview the installation:

```sh
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh -s -- v0.1.6
sh scripts/install.sh --dry-run
```

Use `KFUSE_INSTALL_DIR` to select a different destination:

```sh
KFUSE_INSTALL_DIR="$HOME/bin" sh scripts/install.sh
```

## Common commands

| Goal | Command |
| --- | --- |
| Create the default config once | `kfuse init` |
| Run Claude Code behind kfuse | `kfuse run -- claude` |
| Set a `$1.50` session limit | `kfuse run --budget 1.50 -- claude` |
| Set a `$10` daily limit across processes | `kfuse run --daily-budget 10.00 -- claude` |
| Block requests containing secrets | `kfuse run --mode block -- claude` |
| Start a fixed proxy for an IDE | `kfuse serve --port 8787` |
| Show today's spend and security counts | `kfuse status` |
| Open the live terminal monitor | `kfuse watch` |
| Export a sanitized audit summary | `kfuse audit --since 2026-12-01 --summary` |

`kfuse run` automatically injects these variables into the child process:

```text
ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic
OPENAI_BASE_URL=http://127.0.0.1:<port>/openai
```

Everything after `--` is executed as the agent command. For example:

```powershell
kfuse run --budget 5.00 -- my-agent.exe
```

## Supported agents and clients

kfuse does not choose a model or act as an agent. It protects an agent's HTTP
traffic when that agent supports a configurable base URL or custom gateway.

| Agent or client | Connection |
| --- | --- |
| Claude Code | `kfuse run -- claude`, or `/anthropic` |
| Cline | Anthropic `/anthropic`, or OpenAI-compatible `/openai/v1` |
| Roo Code | Anthropic `/anthropic`, or OpenAI-compatible `/openai/v1` |
| Cursor | OpenAI-compatible `/openai/v1` |
| Gemini-compatible clients | `/gemini`; keep `?key=...` authentication |
| OpenRouter-compatible clients | `/openrouter` or `/openrouter/api/v1` |
| Grok/xAI-compatible clients | `/grok` or `/grok/v1` |
| LiteLLM | A configured `/custom/<name>/...` route |
| Ollama or another compatible gateway | A configured `/custom/<name>/...` route |
| Any Anthropic-compatible app | `ANTHROPIC_BASE_URL` |
| Any OpenAI-compatible app | `OPENAI_BASE_URL` or a custom base URL |

Clients with hardcoded provider URLs and no proxy or gateway setting cannot be
placed behind kfuse.

## Windows guide

### Configuration and data locations

On Windows, `$HOME` is normally your user profile directory.

| Item | PowerShell path |
| --- | --- |
| Main config | `$HOME\.kfuse\config.yaml` |
| Live alerts | `$HOME\.kfuse\latest.log` |
| Daily/session state | `$HOME\.kfuse\state.json` |
| Sanitized audit trail | `$HOME\.kfuse\audit.jsonl` |

View the config:

```powershell
notepad "$HOME\.kfuse\config.yaml"
```

### Manual environment setup for `kfuse serve`

`kfuse run` injects the proxy URLs automatically. If `kfuse serve` is already
running, set the variables manually for the current PowerShell session:

```powershell
$env:ANTHROPIC_BASE_URL = "http://127.0.0.1:8787/anthropic"
$env:OPENAI_BASE_URL    = "http://127.0.0.1:8787/openai"

claude
```

Environment changes apply only to the current PowerShell session unless you
set them permanently through Windows settings or your profile.

### Windows troubleshooting

**`kfuse` is not recognized**

```powershell
$env:Path = "$env:Path;$HOME\bin"
kfuse version
```

If that works, update the user `Path` variable and open a new terminal.

**Port 8787 is already in use**

```powershell
kfuse serve --port 8788
```

Then use `http://127.0.0.1:8788/...` as the client base URL.

**Check whether the proxy is listening**

```powershell
Test-NetConnection 127.0.0.1 -Port 8787
```

**Inspect the executable and config**

```powershell
Get-Command kfuse
Get-Content "$HOME\.kfuse\config.yaml"
```

## How it works

```text
AI coding agent
     |
     | Anthropic / OpenAI / Gemini / OpenRouter / Grok / custom URL
     v
kfuse on 127.0.0.1
  1. detect secrets in outbound JSON and sensitive query values
  2. redact them, or block the request
  3. detect repeated retry payloads
  4. meter streamed and non-streamed usage
  5. enforce session and daily budgets
  6. write sanitized local state and audit events
     |
     v
Model provider or configured gateway
```

`kfuse run` binds `127.0.0.1:0` and selects an available port.
`kfuse serve` binds `127.0.0.1:<port>` and defaults to port `8787`. Neither
command exposes the proxy on `0.0.0.0`.

## Secret protection

Every outbound JSON string and sensitive URL query value is scanned before it
is forwarded.

| Credential family | Examples |
| --- | --- |
| Anthropic | `sk-ant-...` |
| OpenAI | `sk-...`, `sk-proj-...` |
| AWS | `AKIA...`, `ASIA...` |
| GitHub | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_` |
| Stripe | `sk_live_...` |
| Bearer token | `Bearer <long token>` |
| URL query credential | `access_token`, `api_key`, `password`, and similar keys |
| `.env`/high entropy | `app_secret=...`, `DATABASE_PASSWORD=...`, and other `KEY=VALUE` lines |

The `.env` rule accepts uppercase, lowercase, and mixed-case variable names,
but the value must meet the documented length and entropy threshold.

| Mode | Behavior |
| --- | --- |
| `redact` | Replaces a credential with `[KFUSE_REDACTED:<TYPE>]` and forwards the request |
| `block` | Returns HTTP 403 without contacting the upstream |

Additional behavior:

- Known credentials inside narrowly decoded base64 candidates are detected.
- Malformed JSON is scanned as raw text instead of being forwarded blindly.
- Compressed request bodies are rejected with HTTP 415.
- Authentication headers are deliberately not scanned.
- Gemini's `?key=` authentication value is preserved and not treated as a leak.
- Vendor documentation examples can be allowlisted by substring or `re:` regex.
- Alerts and audit records contain credential types and counts, never values.

## Budget enforcement

Streaming and non-streaming usage is priced continuously for Anthropic, OpenAI,
Gemini, OpenRouter, Grok, and compatible custom gateways.

At either configured limit:

- active streams are aborted;
- future requests receive HTTP 429;
- the response body is:

```json
{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}
```

An already-billed non-streaming response is returned in full, then the breaker
stops the next request.

`--daily-budget` applies across kfuse processes for the current local day.
Spending is stored in `~/.kfuse/state.json`; a value of `0` disables only the
daily cap while spend is still recorded.

Pricing is an estimate based on provider token usage. Batch, fast-mode,
data-residency, long-context, cloud-specific, and 1-hour Anthropic cache-write
pricing are not modeled. Unknown models use a conservative fallback.

## Retry-loop protection

The loop breaker fingerprints the model and the last user/tool-result content.
If the same payload repeats inside a sliding window, kfuse stops it with:

```json
{"error":{"message":"[KFUSE HARD STOP] Infinite agent loop detected"}}
```

Defaults:

```yaml
loop_threshold: 3
loop_window_sec: 60
```

Set either value to `0` to disable loop detection. Loop trips are recorded as
`loop_trip` audit events.

## Provider routing

With `kfuse serve`, configure the client with one of these base URLs:

| Provider | Local base URL |
| --- | --- |
| Anthropic | `http://127.0.0.1:8787/anthropic` |
| OpenAI | `http://127.0.0.1:8787/openai/v1` |
| Gemini | `http://127.0.0.1:8787/gemini` |
| OpenRouter | `http://127.0.0.1:8787/openrouter` |
| Grok/xAI | `http://127.0.0.1:8787/grok/v1` |
| Custom gateway | `http://127.0.0.1:8787/custom/<name>/...` |

| Local path | Upstream | Config key |
| --- | --- | --- |
| `/anthropic/...` | `https://api.anthropic.com/...` | `anthropic_upstream` |
| `/openai/...` | `https://api.openai.com/...` | `openai_upstream` |
| `/gemini/...` | `https://generativelanguage.googleapis.com/...` | `gemini_upstream` |
| `/openrouter/...` | `https://openrouter.ai/api/...` | `openrouter_upstream` |
| `/grok/...` | `https://api.x.ai/v1/...` | `grok_upstream` |
| `/custom/<name>/...` | Configured origin | `custom_upstreams` |

OpenAI and Grok accept versioned and unversioned known paths. OpenRouter always
adds its `/api` prefix. Custom routes preserve the suffix after
`/custom/<name>`.

## Configuration

`kfuse init` creates `~/.kfuse/config.yaml` once and never overwrites it.
Without a config, the default session budget is `$2.00` and the daily cap is
disabled.

Example configuration:

```yaml
# ~/.kfuse/config.yaml
budget: 5.00
daily_budget: 10.00          # 0 disables the cap; spend is still recorded
mode: redact                 # redact or block
port: 8787

loop_threshold: 3            # 0 disables loop detection
loop_window_sec: 60

# Optional provider origin overrides
# anthropic_upstream: https://api.anthropic.com
# openai_upstream: https://api.openai.com
# gemini_upstream: https://generativelanguage.googleapis.com
# openrouter_upstream: https://openrouter.ai
# grok_upstream: https://api.x.ai

custom_upstreams:
  litellm: http://127.0.0.1:4000

# Plain substrings or regular expressions prefixed with "re:"
allowlist:
  - AKIAIOSFODNN7EXAMPLE
  - "re:^sk-ant-fixture-[0-9]+$"

# Optional enterprise client settings
# control_plane_url: https://kfuse.example.com
# team_token: replace-with-team-token
# slack_webhook_url: https://hooks.slack.com/services/...
```

The config parser intentionally supports only:

- flat `key: value` lines;
- full-line `#` comments;
- optional single or double quotes;
- one indented `custom_upstreams` block;
- an indented `allowlist` list.

Command-line flags override config values. Unknown keys are ignored for forward
compatibility.

## Team and enterprise

kfuse has two optional enterprise layers:

1. The local `kfuse` client can fetch organization policy, upload sanitized
   events, and send sanitized Slack/Discord alerts.
2. `kfuse-server` is a standalone control plane for policy and organization
   reporting.

### Enterprise client configuration

Set both values together:

```yaml
control_plane_url: https://kfuse.example.com
team_token: replace-with-team-token
slack_webhook_url: https://hooks.slack.com/services/...
```

The client refreshes `GET /v1/policy` every 30 seconds. Remote policy can
override `daily_budget`, `mode`, `allowlist`, and organization
`custom_patterns`. If the control plane is unavailable or returns an invalid
policy, local enforcement continues with the last known-good settings.

Sanitized events are posted asynchronously to `POST /v1/events`. Webhooks carry
only event metadata, hostname, user, and timestamp. They never include prompts,
request bodies, or secret values.

### Build and run `kfuse-server`

Build the server:

```powershell
git clone https://github.com/sambaram/kfuse.git
Set-Location kfuse
go build -o .\bin\kfuse-server.exe .\cmd\kfuse-server
```

Create `org-policy.yaml`:

```yaml
default_daily_budget: 25.00
enforce_mode: block

custom_patterns:
  - "^CORP-[A-Z0-9]{20}$"

allowlist:
  - "re:^fixture-[0-9]+$"

tokens:
  tok_alice: "alice@company.com"
  tok_bob: "bob@company.com"
```

Start the server. Prefer the environment variable for the admin key:

```powershell
$env:KFUSE_ADMIN_KEY = "replace-with-a-long-random-admin-key"

.\bin\kfuse-server.exe `
  --addr 127.0.0.1:9090 `
  --policy .\org-policy.yaml `
  --data-dir .\kfuse-server-data
```

The policy can be updated without restarting the server. On Windows and all
other platforms, a file mtime change triggers reload. On Unix-like systems,
`SIGHUP` also triggers a reload. An invalid update is rejected and the previous
valid policy remains active.

### Control-plane API

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `GET /v1/policy` | Team token | Return the active organization policy |
| `POST /v1/events` | Team token | Store a sanitized audit event |
| `GET /v1/summary` | Admin key | Return today/all-time spend and incidents |

Event bodies are limited to 64 KiB. The server assigns the developer label from
the bearer token, so clients cannot forge another developer identity. Events are
stored in `org-audit.jsonl` inside the data directory.

### Organization report

```powershell
.\bin\kfuse-server.exe report --since 2026-12-01 --format table
.\bin\kfuse-server.exe report --format csv --data-dir .\kfuse-server-data
.\bin\kfuse-server.exe report --format json
```

Reports group spend, model usage, secret leak blocks, and loop trips by
developer label.

For a server reachable beyond localhost, place `kfuse-server` behind TLS and
appropriate network controls. The binary provides bearer authentication, not a
complete internet-facing security perimeter.

## State, status, and audit

| File | Purpose |
| --- | --- |
| `~/.kfuse/latest.log` | Sanitized live alerts; truncated at session start |
| `~/.kfuse/state.json` | Daily/session spend, finding counts, trip counts |
| `~/.kfuse/audit.jsonl` | Append-only sanitized JSONL audit trail |

The three files are created with restricted permissions where supported. They
never contain request bodies, prompts, or matched secret values.

Useful commands:

```sh
kfuse status
kfuse watch
kfuse audit --since 2026-12-01 --summary
kfuse audit --format csv --out audit.csv
```

Audit event types are:

- `session_summary`
- `budget_trip`
- `loop_trip`
- `secret_redacted`
- `secret_blocked`

## Important limitations

- **Not an OS sandbox.** kfuse protects one configured HTTP egress path. It
  cannot prevent disk writes, shell actions, or traffic sent through another
  network path.
- Only `application/json` and `+json` request bodies are scanned. Non-JSON
  bodies pass through; sensitive query parameters are still inspected.
- Authentication headers and Gemini's `?key=` are intentionally not scanned.
- Compressed requests are rejected; compressed SSE responses are refused.
- Non-streaming responses over 32 MiB or with non-identity encoding are
  forwarded without usage accounting.
- Prices are estimates and can undercount unsupported billing modes.
- Remote policy and webhooks are best-effort and fail open. Local protection
  continues during control-plane or webhook failures.
- Prebuilt client binaries cover macOS Intel/Apple Silicon, Linux x86_64, and
  Windows x86_64. Linux arm64 builds from source.

## Build and test from source

Requirements: Go 1.22 or newer. There are no third-party Go dependencies.

macOS/Linux:

```sh
make build
make build-server
make test
go test -race ./...
go vet ./...
```

Windows with Go:

```powershell
go build -trimpath -o .\bin\kfuse.exe .\cmd\kfuse
go build -trimpath -o .\bin\kfuse-server.exe .\cmd\kfuse-server
go test ./...
go test -race ./...
go vet ./...
```

Architecture notes and implementation invariants are in
[`CLAUDE.md`](CLAUDE.md).

## License

MIT. Copyright (c) 2026 Sam.

---

If kfuse prevents one runaway bill or one leaked credential, consider starring
the repository so the next developer can find it before their agent does.
