# kfuse

Local spend, loop, secret, and egress controls for AI coding agents.

![Release v0.3.7](https://img.shields.io/badge/release-v0.3.7-2ea44f)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Never wake up to a $200 Claude Code bill.

![kfuse catching spend, dangerous tool calls, and secret leaks](assets/demo.gif)

## Measured overhead and coverage

| Path | Median time | Memory per operation | Guard result |
| --- | --- | --- | --- |
| Clean-stream SSE forwarding, 64 lines and 7.7 KiB | 0.03 ms | 8.2 KB, 1 allocation | Text passes through; a 300 KiB padded tool call becomes a valid denial on Anthropic and OpenAI streams |
| Pricing preflight, `gpt-5.4` | 0.0017 ms | 260 B, 24 allocations | Catalog indexed once at startup with `sync.Once`; exact lookup is O(1) |
| Loop guard, 4 payloads over 12 observations | 0.156 ms | 172 KB, 221 allocations | 100% blocked in `BenchmarkLoopGuardBlockRate` |
| Secret redaction, one secret per case | 0.0025 ms | 576 B, 8 allocations | 100% redacted in `BenchmarkSecretRedactionBlockRate` |
| Redaction pass, 4 MiB clean stream | ~7 ms (7.72 ms), 543.15 MB/s | 1.2 KB, 2 allocations | No secret leak; clean bytes forwarded |
| Redaction pass, 4 MiB with hits | ~23 ms (22.96 ms), 182.65 MB/s | 67.4 KB, 802 allocations | Every split secret redacted |
| Single binary, `windows/amd64` | Not applicable | ~9 MB on disk; ~3.8 MB compressed download | CGO-free static executable with no runtime dependencies |
| Idle `kfuse serve --offline` | Not applicable | 11.7 MiB working set | One sample after the listening banner |

The guard, pricing, loop, and secret paths are all below 0.5 ms. Forwarding a clean SSE stream adds about 0.03 ms per 64-line chunk; the redaction pass takes about 7 ms over a clean 4 MiB payload (about 23 ms with hits). kfuse ships as a single ~9 MB static binary, with a ~3.8 MB compressed release download. Numbers are medians from five runs on Windows, `windows/amd64`, a 13th Gen Intel Core i5-13420H with 12 logical CPUs, and Go 1.27.4. The host was not isolated. Full ranges, allocation deltas, and reproduction commands are in [benchmarks](docs/benchmarks.md).

## Quickstart

### Install

| Platform | Command |
| --- | --- |
| Windows PowerShell | `irm https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.ps1 \| iex` |
| macOS or Linux | `curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh \| sh` |
| Homebrew | `brew install sambaram/tap/kfuse` |
| Go 1.26 or newer | `go install github.com/sambaram/kfuse/cmd/kfuse@latest` |

The install scripts download the release archive and verify its SHA-256 checksum before installing.

### Choose a project preset

`kfuse init --preset nextjs|python-ml|strict-prod` writes a project `.kfuse.yaml` without prompting or touching the network. It never overwrites an existing file.

| Project | Command | Default posture |
| --- | --- | --- |
| Next.js | `kfuse init --preset nextjs` | $5 session cap, redaction, guards for `.env*`, Next config, and workflows |
| Python ML | `kfuse init --preset python-ml` | $15 session cap, redaction, guards for datasets and model weights |
| Production | `kfuse init --preset strict-prod` | $5 session cap, block mode, loop threshold 2, stricter shell denies |

You can skip presets. `kfuse -- claude` and `kfuse -- codex` work with zero config.

### Run an agent

For a single process on a random loopback port:

```bash
kfuse -- claude
kfuse -- codex
```

For Claude Code, Codex CLI, DeepSeek, and IDE clients, keep one proxy running:

```bash
kfuse serve --port 8787
```

Then use the matching one-liner in a second terminal:

```bash
# Claude Code
ANTHROPIC_BASE_URL=http://127.0.0.1:8787/anthropic claude

# OpenAI Codex CLI
OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1 codex

# DeepSeek through an OpenAI-compatible CLI
OPENAI_BASE_URL=http://127.0.0.1:8787/deepseek/v1 OPENAI_API_KEY="$DEEPSEEK_API_KEY" codex

# Cursor
OPENAI_BASE_URL=http://127.0.0.1:8787/openai/v1 cursor .
```

In Cursor, you can also set **Settings, Models, Override OpenAI Base URL** to `http://127.0.0.1:8787/openai/v1`. In PowerShell, set the matching environment variable with `$env:OPENAI_BASE_URL = "http://127.0.0.1:8787/openai/v1"` before launching the client.

`kfuse serve` binds `127.0.0.1` only. It forwards provider authentication headers unchanged and never sends telemetry.

## What it stops

- **Runaway spend.** Session and persistent daily USD limits return HTTP 429 before the upstream call. Unknown models use conservative pricing instead of billing at zero.
- **Retry loops.** Repeated request, failing tool call, and file-edit fingerprints trip the breaker before the next upstream request. Transient provider errors do not count toward the threshold.
- **Secret egress.** Credential patterns, high-entropy values, workspace `.env` canaries, URL query values, and narrowly encoded payloads are scanned or redacted at the tool boundary. Child credential environment variables are scrubbed unless allowlisted; standard provider API keys are allowlisted by default so wrapped CLIs authenticate through kfuse's proxy.
- **Dangerous tool calls.** Completed SSE tool blocks are held up to 256 KiB, inspected, then released or replaced with a plain text denial. Oversized blocks fail closed with `[kfuse: blocked tool call exceeding 256 KiB inspection limit]` on Anthropic and OpenAI shaped streams. Shell rules cover destructive deletes, remote-code pipes, Base64 decode to shell, PowerShell encoded or dynamic execution, and inline interpreter reads aimed at traversal, home or root paths, and credential artifacts.
- **Child process spread.** Windows children start suspended, enter a Job Object with a 64 active-process cap and kill-on-close when the OS allows it, then resume. `--sandbox enforce` labels the workspace tree Low Integrity `(OI)(CI)L` so the child can write inside the project, refuses drive roots, Windows system directories, and the user home directory, and requests a Low Integrity token at `S-1-16-4096`.
- **Process egress.** An injected loopback forward proxy applies an allowlist to child HTTP and HTTPS traffic when the client honors proxy environment variables.

## Share a receipt

Every `kfuse run` session ends with a local receipt. `kfuse receipt` renders the detailed breakdown from `~/.kfuse/state.json`. `kfuse share` and `kfuse receipt --share` render a compact card for X or Hacker News.

```bash
kfuse receipt
kfuse share
kfuse receipt --share
```

```text
╭──────────────────────────────────────────────────────╮
│ KFUSE                                                │
├──────────────────────────────────────────────────────┤
│ SESSION                             $0.40 / $2.00    │
│ TOTAL SPEND                                $20.00    │
│ ~$12.34 saved from 7 retry loops cut                 │
│ THREATS BLOCKED                                 2    │
│ SECRETS REDACTED                                3    │
├──────────────────────────────────────────────────────┤
│ brew install sambaram/tap/kfuse                      │
│ https://github.com/sambaram/kfuse                    │
╰──────────────────────────────────────────────────────╯
```

The share card contains aggregate counts only. It omits prompts, paths, project names, hostnames, model names, and secret values. Post the card with the loop or spend it stopped. If kfuse saves spend or catches a secret, star the repository so the next developer finds it.

## Threat model

kfuse is a local HTTP safety fuse with optional process containment. It is not a general-purpose OS sandbox.

It protects against accidental credential egress in inspected JSON and query values, repeated agent retries that burn tokens, spend beyond local session or daily limits, common destructive or evasive shell commands in completed tool calls, credential leakage from the child environment, and Windows process trees that outlive the parent.

It does not inspect traffic that a client sends outside its proxy endpoints. A binary that ignores injected proxy variables also bypasses the advisory allowlist unless a kernel network sandbox is active. Static command inspection covers known patterns and fails closed on unparseable commands, but it cannot prove the safety of arbitrary obfuscated code. Once an agent has read or written a secret locally, kfuse cannot undo that access.

Windows Job Objects limit process count and terminate descendants, but they do not provide per-path filesystem allowlists. If Job Object assignment fails, kfuse prints a warning and resumes the child without that limit. Low Integrity restricts writes to Lower Integrity objects, so `--sandbox enforce` labels only the workspace tree `(OI)(CI)L`: writes inside the project succeed while writes elsewhere stay denied. kfuse refuses to relabel drive roots, Windows system directories, or the user's home directory and asks you to run inside a project subdirectory. If token creation or process launch is unsupported, kfuse prints a warning and continues with Job Object containment only. `--no-net` requires a kernel filesystem and network sandbox and is refused on Windows. Linux uses Landlock on kernel 5.13 or newer, with a warning and whole-workspace fallback above 50,000 entries. macOS uses a generated Seatbelt profile. Inline interpreter checks use conservative substring matches, so harmless code that contains terms such as `seed` or `wallet` can be denied. See [security](docs/security.md) and [sandboxing](docs/sandboxing.md) for the exact boundaries.

## Configuration

```yaml
budget: 2.00
daily_budget: 15.00
mode: redact
loop_threshold: 3
guardrails: true
sandbox: auto
no_net: false
```

The nearest `.kfuse.yaml` overlays `~/.kfuse/config.yaml`, then CLI flags win. See [configuration](docs/configuration.md) for every key and the precedence order.

## Docs

[Configuration](docs/configuration.md) · [Clients](docs/clients.md) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Sandboxing](docs/sandboxing.md) · [Benchmarks](docs/benchmarks.md) · [MIT License](LICENSE) · [founder@kfuse.dev](mailto:founder@kfuse.dev)
