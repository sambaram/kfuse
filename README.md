# kfuse

**Never wake up to a $200 Claude Code bill.** kfuse is a local-first Go proxy
that enforces hard USD budgets, stops failing tool-call retry loops, and
redacts or blocks secrets before requests reach an AI provider.

<p align="center">
  <img src="./assets/demo.gif" alt="kfuse demo" width="900">
</p>

## Key Features

- Hard session and daily USD budget caps with real-time accounting.
- Smart loop detection for repeated failing commands, tool calls, and file edits.
- Secret redaction or blocking, including workspace `.env` canaries and custom rules.
- Auto-downgrade, shadow mode, audit logs, ASCII receipts, and share cards.

## Quick Start

### 1. Install

macOS or Linux with Homebrew:

```bash
brew install sambaram/tap/kfuse
```

Or install with Go 1.22+:

```bash
go install github.com/sambaram/kfuse/cmd/kfuse@latest
```

### 2. Create the local configuration

```bash
kfuse init
```

### 3. Run your agent behind kfuse

```bash
kfuse run -- claude
```

For IDE clients, start the fixed-port proxy instead:

```bash
kfuse serve --port 8787
```

Then set the client’s OpenAI-compatible base URL to:

```text
http://127.0.0.1:8787/openai/v1
```

## Basic Usage

Enforce a $5 session budget:

```bash
kfuse run --budget 5.00 -- claude
```

Expected startup output:

```text
[KFUSE] listening on 127.0.0.1:49231 (loopback only)
[KFUSE] ANTHROPIC_BASE_URL=http://127.0.0.1:49231/anthropic
[KFUSE] OPENAI_BASE_URL=http://127.0.0.1:49231/openai
[KFUSE] budget $5.00 | mode redact
```

Inspect local protection results:

```bash
kfuse status
kfuse receipt
```

Create optional project-specific limits in `.kfuse.yaml`:

```bash
kfuse init --local
```

```yaml
budget: 10.00
daily_budget: 25.00
loop_threshold: 5
```

Commit `.kfuse.yaml` when the whole team should share the same repository
budget and loop policy. Values there override `~/.kfuse/config.yaml`, while
CLI flags still take precedence.

## kfuse for Teams & Enterprise

kfuse is Open Core. Everything in this repository is the **Local CLI**: MIT
licensed, offline, and complete on its own. Budgets, loop breaks, secret
redaction, and audit logs run on your machine with no account and no telemetry.

The private **Team Cloud** adds the org layer a single laptop cannot hold:

- Org-wide USD budget caps and policy locks pushed to every developer.
- Real-time Slack alerts for retry loops and secret leaks.
- Centralized compliance audit logs across the whole team.

The local CLI is all you need today: `kfuse team` prints the early-access
details. We are onboarding a small pilot group first, so
**[claim one of the 5 free pilot spots](https://tally.so/r/Vp0pvv)**.

## License

MIT
