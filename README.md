# kfuse

A local Go binary that caps agent spend, stops retry loops, and rejects tool calls before they run.

![Release v0.3.6](https://img.shields.io/badge/release-v0.3.6-2ea44f)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Never wake up to a $200 Claude Code bill.

![kfuse catching spend, dangerous tool calls, and secret leaks](assets/demo.gif)

```bash
brew install sambaram/tap/kfuse
kfuse -- claude
```

No account, daemon, telemetry, or config file is required. A zero-config run uses a $10.00 session cap and a $15.00 daily cap in `redact` mode.

## What it stops

- **Runaway spend and retry loops.** Session and daily caps apply mid-stream. Repeated payloads and repeated edits to one file trip the loop breaker.
- **Destructive tool calls before they run.** Shell and path checks hold the provider stream. A denied block never reaches the client executor.
- **Credential and network leaks.** Credential env vars are scrubbed, secrets are redacted on the stream, and child HTTP(S) goes through an outbound allowlist.

## Install & Quickstart

| Method | Command |
| --- | --- |
| Homebrew | `brew install sambaram/tap/kfuse` |
| Script | `curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh \| sh` |
| Go | `go install github.com/sambaram/kfuse/cmd/kfuse@latest` |
| Source | `go build -trimpath -o kfuse ./cmd/kfuse` |

Homebrew is macOS and Linux. The script verifies SHA-256 and does not need sudo. `go install` needs Go 1.26+. Source builds are `CGO_ENABLED=0` for linux/darwin amd64 and arm64.

```bash
kfuse init
kfuse --no-net -- claude
kfuse --dry-run -- claude
kfuse receipt --share
```

## Minimal policy

```yaml
# .kfuse.yaml
budget: 5.00
daily_budget: 15.00
loop_threshold: 3
guardrails: true
deny_paths:
  - .github/workflows/
sandbox: auto
no_net: false
```

The nearest `.kfuse.yaml` overrides `~/.kfuse/config.yaml`. CLI flags still win. Full key table: [docs/configuration.md](docs/configuration.md).

## How it works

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

Two layers, and they fail separately.

1. **HTTP-stream guard.** The provider response is inspected before the client receives a completed tool block. `text_delta` lines forward as soon as the SSE line completes. Only an open tool block is held, up to 256 KiB.
2. **OS and network containment.** Landlock or Seatbelt limits writes to the workspace, `/tmp`, and `/dev`. Credential env vars are scrubbed. Child HTTP(S) points at a loopback allowlist.

Limits:

- The agent must use the proxy endpoints kfuse injects. The egress proxy is advisory for clients that ignore `HTTP_PROXY` unless `--no-net` is on with a kernel backend.
- Windows has no kernel sandbox. Auto mode scrubs the environment and prints that the kernel sandbox is unavailable. `--sandbox enforce` and `--no-net` refuse to start.
- Kernels older than 5.13 warn and continue unless `KFUSE_SANDBOX_REQUIRED=1`. Landlock falls back to a whole-workspace grant above 50,000 entries.
- Token-only auth (`ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`) must be named in `env_allowlist`. kfuse forwards `Authorization` and does not mint credentials.

Details: [docs/sandboxing.md](docs/sandboxing.md).

## IDE & OpenAI-compatible clients

```bash
kfuse serve --port 8787
```

Point the client at `http://127.0.0.1:8787/anthropic` or `http://127.0.0.1:8787/openai/v1`. Routes, aliases, and dynamic hosts: [docs/clients.md](docs/clients.md).

## Docs & License

- [Architecture](docs/architecture.md)
- [Sandboxing](docs/sandboxing.md)
- [Configuration](docs/configuration.md)
- [Benchmarks](docs/benchmarks.md)
- [Clients](docs/clients.md)
- [MIT](LICENSE)
- [Teams](https://kfuse.dev/teams) ([founder@kfuse.dev](mailto:founder@kfuse.dev))
