# kfuse

Local spend, loop, secret, and egress controls for AI coding agents.

![Release v0.3.6](https://img.shields.io/badge/release-v0.3.6-2ea44f)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

Never wake up to a $200 Claude Code bill.

![kfuse catching spend, dangerous tool calls, and secret leaks](assets/demo.gif)

## Quickstart

| Install | Command |
| --- | --- |
| Homebrew | `brew install sambaram/tap/kfuse` |
| Script | `curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh \| sh` |
| Go | `go install github.com/sambaram/kfuse/cmd/kfuse@latest` |
| Source | `go build -trimpath -o kfuse ./cmd/kfuse` |

The install script targets macOS and Linux and verifies the archive's SHA-256. `go install` and source builds require Go 1.26.0 or newer (`go.mod`).

```bash
kfuse -- claude
```

No config file is required: this uses a $10.00 session cap, a $15.00 daily cap, and `redact` mode.

## What it stops

- **Spend and loops.** Hard session and persistent daily USD caps return HTTP 429 before upstream; repeated request or tool fingerprints trip the loop breaker.
- **Pre-exec SSE tools.** Completed tool blocks are held up to 256 KiB, then released or replaced with a text denial before the client receives an executable call.
- **Secrets and egress.** Credential env vars are scrubbed, outbound secrets are redacted by default, and child HTTP(S) is sent through a loopback allowlist proxy.

## Minimal `.kfuse.yaml`

```yaml
budget: 2.00 # built-in when a config file exists
daily_budget: 15.00
mode: redact
loop_threshold: 3
guardrails: true
sandbox: auto
no_net: false
```

The nearest `.kfuse.yaml` overlays `~/.kfuse/config.yaml`; CLI flags still win. See [configuration](docs/configuration.md) for every key and the full precedence order.

## How it works

```text
agent child
  |-- scrubbed env + kernel sandbox (where supported)
  |-- provider API --> loopback reverse proxy --> providers
  |                      budget / loops / secrets / SSE tools
  `-- HTTP(S) ------> loopback forward proxy --> allowlist
```

1. **HTTP stream guard.** The loopback reverse proxy enforces spend and loops before egress, scans and redacts secrets, accounts usage, and holds open SSE tool blocks (up to 256 KiB) until released or denied.
2. **Process and network containment.** Credential-like env vars are scrubbed before exec; enforcing `sandbox` uses Landlock on Linux or Seatbelt on macOS; proxy variables route child HTTP(S) through the loopback allowlist.

## Limits

- **Proxy coverage.** The HTTP guard sees only traffic sent to kfuse's proxy endpoints. The egress allowlist is advisory when a client ignores the injected proxy environment variables; `--no-net` adds kernel enforcement where available.
- **Windows:** no kernel sandbox. `auto` warns, scrubs the environment, and keeps the egress allowlist; `--sandbox enforce` and `--no-net` refuse to start.
- **Linux kernel fallback:** kernels older than 5.13 warn and continue unless `KFUSE_SANDBOX_REQUIRED=1`. After 50,000 workspace entries, Landlock grants the whole workspace and stops excluding denied paths individually.
- **Environment-only auth:** `ANTHROPIC_AUTH_TOKEN` and `OPENAI_API_KEY` must be named in `env_allowlist` when the child needs them. kfuse forwards `Authorization` and does not mint credentials.
- Outbound `CONNECT` allowlisting validates the tunnel destination host without TLS termination; HTTP/2 connection coalescing across shared SAN certificates on the same IP is not inspected per request.

## IDE / OpenAI-compatible mode

```bash
kfuse serve --port 8787
```

`kfuse serve` binds `127.0.0.1`. Flags: `--port` (`8787`), `--budget` (no config: $10.00; built-in: $2.00), `--daily-budget` (`15.00`; `0` disables), `--mode redact|block|shadow` (`redact`), `--shadow` (force `shadow`), `--downgrade-at` (`0` disables), `--fallback-model` (`""`), `--upstream` (explicit upstream origin for `/anthropic` and `/openai`), `--offline` (default `false`).

Base URLs:

```text
http://127.0.0.1:8787/anthropic
http://127.0.0.1:8787/openai/v1
http://127.0.0.1:8787/gemini
http://127.0.0.1:8787/openrouter
http://127.0.0.1:8787/grok/v1
http://127.0.0.1:8787/deepseek/v1
http://127.0.0.1:8787/upstream/{host}/v1
http://127.0.0.1:8787/custom/{name}/...
http://127.0.0.1:8787/{alias}/v1
```

## Docs

[Configuration](docs/configuration.md) · [Clients](docs/clients.md) · [Architecture](docs/architecture.md) · [Security](docs/security.md) · [Sandboxing](docs/sandboxing.md) · [Benchmarks](docs/benchmarks.md) · [MIT License](LICENSE) · [founder@kfuse.dev](mailto:founder@kfuse.dev)
