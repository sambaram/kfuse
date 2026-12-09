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

### 2. Run your agent behind kfuse

No configuration is required. `kfuse -- <command>` runs with a $10.00 session
budget in `redact` mode:

```bash
kfuse -- claude
```

Prefer an explicit configuration file? Create one and use `kfuse run`:

```bash
kfuse init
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

*Using kfuse across an engineering team? [Join the kfuse-cloud Early Access Waitlist →](https://sambaram.github.io/kfuse/teams)*

## Basic Usage

Enforce a $5 session budget:

```bash
kfuse run --budget 5.00 -- claude
```

The same thing without a subcommand:

```bash
kfuse --budget 5.00 -- claude   # shorthand for: kfuse run --budget 5.00 -- claude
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

## Enterprise gateways (LiteLLM, Bedrock, Azure)

Point the built-in routes at your own gateway without editing a config file:

```bash
export ANTHROPIC_UPSTREAM_URL=https://litellm.internal.example.com   # Anthropic-compatible gateway
export OPENAI_UPSTREAM_URL=https://my-resource.openai.azure.com      # Azure OpenAI / OpenAI-compatible
kfuse -- claude
```

Both variables take an http(s) **origin** — no path, query, or user info. The
route prefixes your agent uses stay the same:

| Variable | Route | Typical gateway |
| --- | --- | --- |
| `ANTHROPIC_UPSTREAM_URL` | `http://127.0.0.1:<port>/anthropic` | LiteLLM, Bedrock proxy, Anthropic-compatible gateway |
| `OPENAI_UPSTREAM_URL` | `http://127.0.0.1:<port>/openai` | LiteLLM, Azure OpenAI, vLLM, OpenAI-compatible gateway |

For a gateway with its own path or auth shape (Bedrock runtime, an internal
router), add a custom route instead:

```yaml
# ~/.kfuse/config.yaml
custom_upstreams:
  litellm: http://127.0.0.1:4000
  bedrock: https://bedrock-runtime.us-east-1.amazonaws.com
```

Then point the agent at `http://127.0.0.1:8787/custom/litellm/...`. Budgets, loop
detection, redaction, and the local audit log apply to gateway traffic exactly as
they do to direct provider traffic.

## kfuse for Teams & Enterprise

kfuse is Open Core. Everything in this repository is the **Local CLI**: MIT
licensed, offline, and complete on its own. Budgets, loop breaks, secret
redaction, and audit logs run on your machine with no account and no background
telemetry.

The enterprise control plane is a separate, privately developed product
(`kfuse-cloud`). It adds the org layer a single laptop cannot hold:

- Org-wide USD budget caps and policy locks pushed to every developer.
- Real-time Slack alerts for retry loops and secret leaks.
- Centralized compliance audit logs across the whole team.

> **Request early access.** Org-wide budget locks and Slack alerts are in private early access for engineering leads and security teams.
> [Join the kfuse-cloud Early Access Waitlist →](https://sambaram.github.io/kfuse/teams)

Connect a machine only when you choose to:

```bash
kfuse login --cloud-url https://kfuse.example.com --token <device-token>
kfuse logout
```

After login:

- **Policy Lock** — organization policy is a floor, not a suggestion. A local
  `--budget`, `--daily-budget`, or `--mode` flag (or a `.kfuse.yaml`) can make
  enforcement stricter, never weaker.
- **Metadata-only reporting** — sanitized events (event types, provider and model
  labels, USD amounts, secret *types*) are uploaded to `POST /api/v1/events`.
  Prompts, request bodies, source code, file paths, and secret values never leave
  the machine.
- **Offline stays offline** — without `kfuse login` the CLI makes no
  control-plane calls at all, and a slow or unreachable control plane never
  weakens local enforcement.

Credentials live in `~/.kfuse/cloud.json` with mode `0600` and are never printed.

## License

MIT
