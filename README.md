# kfuse

A local Go binary that caps agent spend, stops retry loops, and rejects tool calls before they run.

![Release v0.3.6](https://img.shields.io/badge/release-v0.3.6-2ea44f)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

![kfuse catching spend, dangerous tool calls, and secret leaks](assets/demo.gif)

```bash
brew install sambaram/tap/kfuse
kfuse -- claude
```

kfuse sits between your coding agent and its provider. It caps spend, breaks retry loops, and rejects dangerous tool calls before they execute. Since v0.3.4 it also isolates the agent's child process with Linux Landlock, macOS Seatbelt, an outbound allowlist, and streaming secret redaction. On Linux and macOS, an agent that ignores the proxy still cannot read `.env` or reach `evil.com`.

No account, daemon, telemetry, or config file is required. A zero-config run starts with a $10 session cap. `kfuse init` writes the policy you can commit beside your code.

## Defense in depth (v0.3.4)

The proxy checks the provider stream. The kernel confines the child process.

| Layer | What it stops | Where it is enforced |
| --- | --- | --- |
| **Hard USD caps** | Session and daily overspend, even mid-stream | Pre-flight reservation from input-token estimates, then actual provider usage; `HTTP 429` at the boundary |
| **Retry-loop breaker** | Infinite retries and repeated failing tool calls | Fingerprints in a 60s window; a repeated failing call trips at 2, six edits to one file trip, transient `408/429/5xx` are backoff-only |
| **Pre-execution tool firewall** | `rm -rf`, `git push --force`, writes to `deny_paths` | SSE tool blocks are held (≤256 KiB), policy-checked, and denied blocks become a plain assistant turn (`end_turn` on Anthropic, `finish_reason: stop` on OpenAI) |
| **OS kernel sandbox** | Reading `.env`, `~/.ssh`, `~/.aws`, or writing outside the repo | Linux Landlock LSM (5.13+), macOS Seatbelt via `sandbox-exec`; writes limited to the workspace, `/tmp`, and `/dev`; system paths read-only |
| **Env scrubbing** | Credentials inherited by child processes | `*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `AWS_*`, `GCP_*`, `AZURE_*`, `DATABASE_URL` are removed before `exec` |
| **Network allowlist** | Exfiltration to arbitrary hosts and cloud metadata | Loopback forward proxy (`netguard`); `169.254.169.254` and unlisted domains get `403` plus a tripwire |
| **Streaming redactor** | Secrets printed by tools or split across packets | Aho-Corasick + Shannon entropy, 128-byte rolling overlap, deterministic `[REDACTED_N]`, binary pass-through |

```bash
# Kernel sandbox + allowlist (Linux Landlock, macOS Seatbelt)
kfuse --sandbox enforce -- claude

# Kernel network lockdown: only loopback and the kfuse proxy are reachable
kfuse --no-net -- claude

# Dry run: report every violation, block nothing
kfuse --dry-run -- claude
```

`--sandbox auto` (default) enforces where a kernel backend exists and says so plainly where one does not. `KFUSE_SANDBOX_REQUIRED=1` turns a missing backend into a hard failure instead of a warning.

## Threat model

```text
coding agent (child process)
        |
        | Linux Landlock, or macOS Seatbelt
        | writes limited to the workspace, /tmp, and /dev
        | credential env vars removed before exec
        |
        v
   127.0.0.1
        |
        +-- provider API, kfuse reverse proxy
        |     1. Budget cap
        |     2. Loop breaker
        |     3. Pre-exec SSE tool firewall
        |     4. Streaming secret redactor
        |
        +-- child HTTP(S), netguard forward proxy
              5. Outbound domain allowlist
```

Stages 1 to 4 inspect the provider stream. Stage 5 is the child's loopback forward proxy. They fail separately.

kfuse is **two layers**, and they fail independently:

1. **HTTP-stream pre-execution guard** (`internal/guard`, `internal/proxy`). The provider's response is inspected before your client receives a completed tool block. A denied `rm -rf`, a write to `.github/workflows/`, or a `Read` of `.env` never reaches the client's executor, including under `--dangerously-skip-permissions` or headless runs that skip confirmation. `text_delta` events are forwarded as soon as an SSE line completes. Only active tool blocks are held.
2. **OS and network containment** (`internal/sandbox`, `internal/netguard`, `pkg/redactor`). The child process runs under Landlock or Seatbelt with a workspace-only writable root (plus `/tmp` and `/dev`), denied paths withheld, credential env vars scrubbed, and HTTP(S) pointed at a loopback allowlist proxy. A statically linked binary that ignores `HTTP_PROXY` is still confined by the kernel when `--no-net` is paired with Landlock ABI ≥ 4.

Policy travels with the repo. The audit log records stable rule IDs such as `destructive_shell`, `protected_path`, and `retry_loop`; it never records the raw command, path, prompt, request body, or matched secret. Shadow and audit modes evaluate the same policy while forwarding the original stream.

Limits:

- The agent must use the proxy endpoints kfuse provides. The egress proxy is advisory for clients that ignore `HTTP_PROXY` unless `--no-net` is on.
- Windows has no kernel backend yet: env scrubbing and the allowlist still apply, and the CLI prints that the kernel sandbox is unavailable.
- Kernels older than 5.13 warn and continue; `KFUSE_SANDBOX_REQUIRED=1` fails closed. Landlock excludes denied paths by enumerating workspace entries; above 50,000 entries it falls back to a whole-workspace grant with a warning.
- If your agent authenticates only via environment variables (`ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`), add those names to `env_allowlist`. kfuse forwards the agent's `Authorization` header but does not mint credentials.

Platform details, guarantees, and caveats live in **[docs/sandboxing.md](docs/sandboxing.md)**.

## What the pre-execution firewall blocks

- **Destructive shell.** Context-aware `rm -r` / `rm -rf`, PowerShell `Remove-Item -Recurse`, and CMD `rd`/`rmdir`/`del /s` are blocked outside the workspace; known build and cache directories stay usable. Wrapped commands (`bash -lc`, `sh -c`, `powershell -Command`, `cmd /c`) are re-tokenized. Malformed quoting, substitutions, newlines, `eval`, and `--encodedcommand` fail closed.
- **Protected paths.** `deny_paths` applies to `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `Glob`, `LS`, and equivalents. A literal path, a glob such as `.e?v`, an inline `python3 -c`, or a redirect aimed at a protected file is refused before the client can run it.
- **Credential searches.** A broad search whose query hunts for keys, `.env`, or file names like `id_rsa` is blocked outright; anything a permitted search returns is scrubbed on the way back out by the request scanner (`[REDACTED_BY_KFUSE]`).
- **Retry loops.** Smart mode normalizes error text, ignores volatile timestamps/UUIDs/attempt counters, and tracks consecutive failures per tool. Varied arguments that fail with the same normalized error share a signature. Transient upstream failures get jittered backoff (250 ms → 2 s) instead of a hard stop.

## Install

| Method | Command | Notes |
| --- | --- | --- |
| Homebrew | `brew install sambaram/tap/kfuse` | macOS and Linux |
| Script | one-line install (see below) | Verifies SHA-256, no sudo required |
| Go | `go install github.com/sambaram/kfuse/cmd/kfuse@latest` | Go 1.26+ |
| Source | `go build -trimpath -o kfuse ./cmd/kfuse` | `CGO_ENABLED=0`; linux/darwin amd64+arm64 |

```bash
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh | sh
brew install sambaram/tap/kfuse
go install github.com/sambaram/kfuse/cmd/kfuse@latest

kfuse init
kfuse -- claude
kfuse --no-net -- claude
kfuse receipt --share
```

## Quickstart

```bash
kfuse init                 # commented ~/.kfuse/config.yaml; --local for a repo file
kfuse -- claude            # budget + loop breaker + tool firewall + egress allowlist
kfuse --no-net -- claude   # also deny every non-loopback destination
kfuse --dry-run -- claude  # log would-be blocks, change nothing
kfuse receipt --share      # spend, avoided spend, blocked threats, install card
```

Commit a project policy when you want the guardrail reviewed with the code:

```yaml
# .kfuse.yaml
budget: 5.00
loop_threshold: 3
guardrails: true
deny_shell:
  - rm -r
  - git push --force
  - git reset --hard
deny_paths:
  - .github/workflows/
  - .git/
  - .kfuse.yaml
allowed_domains:
  - registry.npmjs.org
sandbox: auto
no_net: false
scrub_env: true
```


## Configuration

kfuse reads the nearest `.kfuse.yaml` from the current directory up to the git repository root. Project values override `~/.kfuse/config.yaml`; explicit CLI flags still win.

| Key | Default | Meaning |
| --- | --- | --- |
| `budget` | `2.00` (`10.00` with no config) | Hard session cap in USD |
| `daily_budget` | `15.00` | Hard local-day cap across processes; explicit `0` disables |
| `loop_threshold` | `3` | Repeated fingerprints in the window before a hard stop; `0` disables |
| `guardrails` | `true` | Pre-execution tool firewall; `false` forwards completed tool calls unchanged |
| `deny_shell` | built-ins | Extra destructive phrases; empty keeps context-aware checks |
| `deny_paths` | `.github/workflows/`, `.git/`, `.kfuse.yaml` | Paths the tool firewall refuses |
| `allowed_domains` | safe registry list | Egress allowlist for the child proxy; empty uses the defaults |
| `sandbox` | `auto` | `auto`, `off`, `warn`, or `enforce` (Landlock / Seatbelt) |
| `no_net` | `false` | Deny every non-loopback destination |
| `scrub_env` | `true` | Strip credential env vars before `exec` |
| `env_allowlist` | empty | Variable names that survive scrubbing |
| `custom_secrets` | empty | Extra regexes for output redaction |
| `mode` | `redact` | `redact`, `block`, `shadow` (aliases: `enforce` → block, `audit` → shadow) |
| `night_mode` | `false` | Floor budget at $50, `loop_threshold: 2`, guardrails on, `on_limit: block` |
| `on_limit` | `block` | `block`, or `ask` for a $5 interactive top-up |
| `warn_at` | `0.5` | One-time stderr warning when session spend crosses this fraction of `budget`; `0` disables |
| `max_hourly_rate` | `0` | Hard USD/hour ceiling from recent spend; `0` disables |
| `burn_rate_multiplier` | `0` | Trips when projected USD/hour exceeds this multiple of steady spend; `0` disables |
| `burn_rate_window_sec` | `300` | Seconds of spend history for burn-rate projection |
| `incident_buffer_size` | `15` | Per-session incident ring capacity; `0` disables flush |
| `upstreams` | empty | `/<alias>/...` OpenAI-compatible routes, e.g. `my-vllm: http://127.0.0.1:8000` |
| `webhook_url` | empty | Slack/Discord alerts for `destructive_shell`, `protected_path`, `retry_loop`, `budget`, `daily_budget`, `burn_rate`, `budget_warning` |

Also supported: `loop_window_sec`, `loop_mode` (`smart`, `content-free`, `exact`), `port`, `receipt`, `auto_update_pricing`, `offline`, `downgrade_at`/`fallback_model`, `fallback_input_per_1m`/`fallback_output_per_1m`, `model_pricing`, `custom_upstreams`, `anthropic_upstream` and friends, and `audit`.

```yaml
budget: 10.00
daily_budget: 25.00
loop_threshold: 5
guardrails: true
mode: redact
sandbox: auto
no_net: false
scrub_env: true
env_allowlist:
  - ANTHROPIC_AUTH_TOKEN
allowed_domains:
  - registry.npmjs.org
custom_secrets:
  - "corp-[0-9a-f]{32}"
on_limit: block
night_mode: false
upstreams:
  my-vllm: http://127.0.0.1:8000
webhook_url: ""
```

An empty `deny_shell` keeps the built-in context-aware checks; an empty `deny_paths` protects workflow files, `.git/`, and `.kfuse.yaml` in the proxy layer. The kernel sandbox additionally withholds `.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, and `.kube/` by default, and never grants `$HOME`.

`on_limit: ask` pauses an interactive session at the cap: `Hit session cap ($X/$Y). Press [Enter] to add $5.00 and continue, or 'q' to stop:`. `night_mode` forces `on_limit: block` so an unattended run never waits on a prompt.

## Sandbox and egress details

- **Linux:** Landlock ruleset installed by a re-exec helper between fork and exec. Writes are limited to the workspace, `/tmp`, and `/dev`; `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/opt`, and `/proc` stay read-only. Denied paths are excluded per entry, symlinks are skipped, and an ancestor of the workspace (`/tmp`) is never granted over it. With `--no-net` and ABI ≥ 4, TCP egress is confined to the kfuse proxy port and bind is denied.
- **macOS:** a generated Seatbelt profile is preflighted with `sandbox-exec`, then applied to the child with `deny default`, workspace-only writes, and explicit denies after the allows.
- **Egress:** the child gets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and lowercase equivalents pointing at `127.0.0.1`. Defaults allow loopback, GitHub, the Go module proxy, npm, PyPI, Anthropic, and OpenAI; anything else receives `403` with a three-line tripwire. Cloud metadata (`169.254.169.254`) is never allowlisted.
- **Redaction paths:** outbound request bodies go through the JSON-aware scanner (`[REDACTED_BY_KFUSE]`, including base64 payloads). `--redact-output` additionally streams the child's stdout/stderr through `pkg/redactor`, which emits deterministic `[REDACTED_N]` tokens, keeps JSON/SSE valid, and passes binary streams through untouched. Throughput for that stream is in [Benchmarks and overhead](#benchmarks--overhead).


## Benchmarks & Overhead

Numbers below are from one Windows host (13th Gen Intel Core i5-13420H, 12 logical CPUs, Go 1.27.4, `windows/amd64`). Redactor runs are the median of 5, with the range in parentheses. `go test` reported no benchmark failures. There is no CPU profile. The hit-path bench allocates about 59,000 times per pass, against 135 on the clean path, so the slower hit rate is allocation work inside the timed `io.Copy`.

| Path | Result |
| --- | --- |
| SSE `text_delta` forwarding | Not timed. The assembler releases a text line when the SSE line completes. It holds only an open tool block, up to 256 KiB. |
| Clean-path streaming redactor | 284 MB/s (264 to 311). `BenchmarkStreamRedactor`, 4 MiB payload, 32 harvested secrets, one core. |
| Secret-hit streaming redactor | 148 MB/s (142 to 152). `BenchmarkStreamRedactorWithHits`, one known secret on every line of the same 4 MiB shape. |
| Process start | `kfuse version`, `CGO_ENABLED=0` `-trimpath` build. Median 27 ms over 5 runs (17 to 93 ms). |
| Idle `kfuse serve --offline` | One sample, taken after the listening line and before any request. Working set 11.8 MB. Private bytes 48 MB. Wall time to the listening line was 423 ms, including process start. |

```bash
go test -bench 'BenchmarkStreamRedactor' -benchmem -count=5 -benchtime=1s ./pkg/redactor/
```

## IDE clients

```bash
kfuse serve --port 8787
```

| Client | Base URL |
| --- | --- |
| Anthropic-compatible (Claude Code, Cline, Cursor) | `http://127.0.0.1:8787/anthropic` |
| OpenAI-compatible | `http://127.0.0.1:8787/openai/v1` |
| Built-in routes | `/gemini`, `/deepseek`, `/openrouter`, `/grok` |
| Dynamic host | `/upstream/{host}/...` |
| Configured alias | `/<alias>/...` |

`kfuse doctor` checks config parsing, port availability, and prints copy-paste setup for Claude Code, Cursor, and Cline. `kfuse audit --since YYYY-MM-DD --summary` exports the sanitized JSONL trail; `kfuse watch` tails live alerts.

## Any OpenAI-compatible provider

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/deepseek/v1
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/api.groq.com/v1
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/localhost:11434/v1   # Ollama
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/127.0.0.1:8000/v1    # vLLM
```

`Authorization` headers, query strings, and the response stream are forwarded unchanged; every request is still scanned, loop-checked, and priced. Dynamic targets are limited to public hosts plus loopback: private, link-local, multicast, reserved, and metadata addresses are rejected before dialing and re-checked at dial time.

Unknown model IDs are never billed at `$0.00`. The complete OpenRouter catalog is embedded, cached at `~/.kfuse/pricing.json`, and refreshed at most daily with no user data. Exact `usage.cost` wins, variants inherit their longest family rate, and unknown or self-hosted models use a conservative fallback you can override:

```yaml
fallback_input_per_1m: 1.00
fallback_output_per_1m: 3.00
```

## Presets and receipts

```bash
kfuse init --list-presets
kfuse init --preset nextjs
kfuse init --preset python-ml
kfuse init --preset strict-prod
kfuse init --local
kfuse receipt --share
```

Presets are compiled into the binary from `presets/`. The receipt prints session and total spend, estimated savings, threats blocked, secrets redacted, and an install footer; cumulative counters live in `~/.kfuse/stats.json`. Exit codes and `SIGINT`/`SIGTERM` are forwarded so `kfuse` stays transparent in CI and interactive shells.

## Teams & Enterprise

The CLI is local-first, MIT licensed, and complete on its own. For centralized team policy, org-wide budgets, audit export, and Slack alerts, visit [kfuse.dev/teams](https://kfuse.dev/teams) or email [founder@kfuse.dev](mailto:founder@kfuse.dev).

## Development

```bash
go vet ./...
go test -race ./...
go build -trimpath ./cmd/kfuse

# real-kernel sandbox proof (WSL or a Linux host)
sh scripts/verify-linux.sh ./bin/kfuse-linux
```

Release builds are `CGO_ENABLED=0` for linux/amd64, linux/arm64, darwin/amd64, and darwin/arm64. Architecture details: [docs/architecture.md](docs/architecture.md); sandbox guarantees and caveats: [docs/sandboxing.md](docs/sandboxing.md).

## License

MIT

