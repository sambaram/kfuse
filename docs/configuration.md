# Configuration

kfuse reads `~/.kfuse/config.yaml` when it exists, then overlays the nearest
project `.kfuse.yaml`, if any. Precedence is:

1. Command-line flags
2. `KFUSE_*` environment variables
3. Project `.kfuse.yaml`
4. `~/.kfuse/config.yaml`
5. Built-in defaults

`kfuse init` creates the global file with mode `0600` and never overwrites an
existing configuration. `kfuse init --local` creates a commented project
template in the current directory, also without overwriting.

No file is required: when neither `~/.kfuse/config.yaml` nor `.kfuse.yaml`
exists, kfuse runs with a `$10.00` session budget in `redact` mode, so
`kfuse -- <command>` works immediately. Once a configuration file exists the
built-in default is `2.00` (`kfuse init` writes `5.00` into its template).

## Starter configuration

```yaml
budget: 5.00
daily_budget: 10.00       # 0 disables the persistent daily cap
mode: redact              # redact, block, or shadow
port: 8787

receipt: true             # print an ASCII receipt after `kfuse run`
auto_update_pricing: true

loop_threshold: 3
loop_window_sec: 60
loop_mode: smart         # smart (default), content-free, or exact

# Optional automatic model downgrade; disabled by default
downgrade_at: 0
fallback_model: ""

# OpenAI-compatible aliases: /<alias>/... -> origin
# upstreams:
#   my-vllm: http://127.0.0.1:8000
#   groq: https://api.groq.com

# Unknown-model fallback rates (USD per 1M tokens). Set both together.
# fallback_input_per_1m: 1.00
# fallback_output_per_1m: 3.00
```

## Project overrides

Put a `.kfuse.yaml` in a repository to override global values for commands run
there. kfuse checks the current working directory and, inside a git repository,
walks up to the repository root, applying the nearest file it finds. Without a
git repository only the current directory is checked, so a stray file in a
parent directory cannot change behavior.

```yaml
budget: 10.00
daily_budget: 25.00
loop_threshold: 5
loop_mode: smart
```

Only keys present in the file change; everything else keeps the global or
built-in value. `custom_upstreams`, `upstreams`, and `model_pricing` merge per
key (a local entry replaces the same-named global entry), and `allowlist` entries
append to the global list. Invalid YAML or values fail startup with the file and
line number.

`kfuse init --local` writes a commented template with mode `0600`. It skips the
global config and workspace guard files, and never overwrites an existing
`.kfuse.yaml`.

## Environment variables

| Variable | Meaning |
| --- | --- |
| `KFUSE_BUDGET` | Positive session budget in USD |
| `KFUSE_DAILY_BUDGET` | Non-negative daily budget; `0` disables |
| `KFUSE_MODE` | `redact`, `block`, or `shadow` |
| `KFUSE_PORT` | Loopback port for `serve` |
| `ANTHROPIC_UPSTREAM_URL` | Origin for the `/anthropic` route (LiteLLM, Bedrock proxy, Anthropic-compatible gateway) |
| `OPENAI_UPSTREAM_URL` | Origin for the `/openai` route (LiteLLM, Azure OpenAI, OpenAI-compatible gateway) |

The two upstream variables must be http(s) origins without a path, query,
fragment, or user info. They take precedence over the config file and are
overridden by an explicit `--budget`-style flag only where a flag exists.

The proxy never replaces an authentication header the client sent. When none is
present, `/anthropic` falls back to `ANTHROPIC_AUTH_TOKEN` or
`ANTHROPIC_API_KEY`, the built-in `/deepseek` route falls back to
`DEEPSEEK_API_KEY`, and every other OpenAI-compatible route falls back to
`OPENAI_API_KEY`.

## Commands and flags

### `kfuse run`

```bash
kfuse run [--budget USD] [--daily-budget USD] \
  [--mode redact|block|shadow] [--shadow] \
  [--downgrade-at RATIO] [--fallback-model MODEL] \
  [--receipt|--no-receipt] -- <command> [args...]
```

`kfuse run` starts an ephemeral proxy on `127.0.0.1:0`, injects
`ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` into the child, forwards the child's
stdio unchanged, and restores the terminal on exit.

### `kfuse serve`

```bash
kfuse serve [--port PORT] [--budget USD] [--daily-budget USD] \
  [--mode redact|block|shadow] [--shadow] \
  [--downgrade-at RATIO] [--fallback-model MODEL]
```

Use this for Cline, Cursor, Roo Code, or another local client:

| Provider | Local base URL |
| --- | --- |
| Anthropic | `http://127.0.0.1:8787/anthropic` |
| OpenAI | `http://127.0.0.1:8787/openai/v1` |
| Gemini | `http://127.0.0.1:8787/gemini` |
| OpenRouter | `http://127.0.0.1:8787/openrouter` |
| Grok | `http://127.0.0.1:8787/grok/v1` |
| DeepSeek | `http://127.0.0.1:8787/deepseek/v1` |
| Any OpenAI-compatible host | `http://127.0.0.1:8787/upstream/{host}/v1` |
| Configured alias | `http://127.0.0.1:8787/{alias}/v1` |
| Custom | `http://127.0.0.1:8787/custom/<name>/...` |

### Inspection commands

```bash
kfuse status
kfuse watch
kfuse receipt
kfuse receipt --share
kfuse share
kfuse audit --format json|csv --since YYYY-MM-DD
kfuse topup 2.00
```

Status, watch, receipt, and share are read-only. They never mutate state.

## Modes

### `redact`

Replaces detected credentials with `[KFUSE_REDACTED:<TYPE>]` and forwards the
request.

### `block`

Returns HTTP 403 before egress for any detected credential.

### `shadow`

Runs budget, loop, and credential checks passively. It never blocks requests,
aborts SSE streams, rewrites JSON, injects stream options, or downgrades models.
Hypothetical events are recorded as `shadow_would_trip` and
`shadow_would_block`.

## Budget enforcement

- Session spend is enforced in real time.
- Daily spend is persisted in `~/.kfuse/state.json`.
- Estimated input cost is reserved before egress to stop parallel requests
  from bypassing the cap.
- Provider-reported USD cost wins over token estimates.
- HTTP 429 is returned before upstream contact when a request would exceed the
  cap.

Proxied responses include:

```text
X-Kfuse-Budget-Remaining: 1.234567
X-Kfuse-Daily-Remaining: 3.456789
```

SSE responses receive pre-stream values.

## Automatic model downgrade

Auto-downgrade is disabled by default:

```yaml
downgrade_at: 0
fallback_model: ""
```

Enable it explicitly:

```yaml
downgrade_at: 0.80
fallback_model: gpt-4o-mini
```

When session or daily spend reaches 80% of its active cap, kfuse rewrites the
top-level outbound JSON `model` field and adds:

```text
X-Kfuse-Model-Downgraded: gpt-4o-mini
```

The audit event records the original and fallback model plus remaining budget.
It never records prompt content.

## Loop detection

kfuse fingerprints:

- model;
- tool name;
- normalized tool arguments;
- whether the tool result failed.

Successful calls and distinct progress do not trip the breaker. Generic traffic
falls back to a content-free fingerprint of the last user/tool-result payload.

`loop_mode: smart` (the default) reduces shell commands to the executable and
primary subcommand with flags and their values stripped. `pytest`,
`pytest -v`, and `pytest --tb=short` therefore share one retry signature, while
`npm test`, `go build`, `git push`, and `cargo check` remain distinct. Smart
mode also hashes the tool result's error text after removing volatile details
such as file paths, line/column numbers, memory addresses, timestamps, and
durations. Two consecutive identical failures of the same command trip
immediately; if the normalized error changes, that command's counter resets so
progress is visible. Editing the same file more than five times inside the
window without a successful command in between also trips.

HTTP `429`, `5xx`, and network timeout failures are transient. They are removed
from the loop counters, and an identical retry receives bounded exponential
backoff with jitter. Error text is normalized and hashed in memory only; it is
never logged or persisted.

For smart deterministic tool failures, the two-consecutive-error rule is the
trip condition; `loop_threshold` still governs generic traffic and the
`content-free`/`exact` modes.

`loop_mode: content-free` keeps command-only signatures without error hashing.
`loop_mode: exact` hashes the full normalized arguments exactly as before.

Set either `loop_threshold` or `loop_window_sec` to `0` to disable detection.

## Workspace `.env` canary

At startup, kfuse scans `.env` and `.env.*` in the current working directory.
Non-trivial values remain only in memory and are redacted if they appear
verbatim in an outbound request.

Values under 8 characters and trivial values such as `true`, `false`, or
`127.0.0.1` are ignored.

## Custom secret rules

Place YAML files in `~/.kfuse/rules/`:

```yaml
rules:
  - id: ACME_INTERNAL_TOKEN
    pattern: 'acme_[A-Z0-9]{12,}'
    severity: block
    description: Internal ACME credential
```

Fields:

| Field | Required | Meaning |
| --- | --- | --- |
| `id` | Yes | 1-64 safe characters; used as the sanitized finding label |
| `pattern` | Yes | Go `regexp` expression; must not match an empty string |
| `severity` | Yes | `redact` or `block` |
| `description` | No | Local documentation only; never logged or persisted |

Invalid rules are skipped individually and reported in `~/.kfuse/latest.log`.
Rules load at startup; restart kfuse after editing them.

## Allowlist

Allowlist entries suppress false positives. They are case-sensitive substrings,
or regular expressions prefixed with `re:`.

```yaml
allowlist:
  - AKIAIOSFODNN7EXAMPLE
  - "re:^sk-ant-fixture-[0-9]+$"
```

Only allowlist values that are definitely non-secret documentation fixtures.

## Pricing overrides

Rates are USD per million tokens.

```yaml
model_pricing:
  internal-fast-model:
    input: 0.50
    output: 2.00
    cache_read: 0.05
    cache_write: 0
```

Omitted rates are zero.

## Custom upstreams

```yaml
custom_upstreams:
  litellm: http://127.0.0.1:4000
```

The route `http://127.0.0.1:8787/custom/litellm/...` forwards to the configured
origin. Custom routes auto-detect Anthropic, OpenAI, Gemini, and OpenRouter
usage shapes.

## OpenAI-compatible upstreams

Two mechanisms cover every OpenAI-compatible provider (DeepSeek, Groq, Together,
Mistral, Ollama, vLLM, LM Studio, LiteLLM, and anything else that speaks the
OpenAI Chat Completions dialect). Both use the OpenAI route semantics: the
`stream_options.include_usage` injection, `text_delta` forwarding, the
`tool_calls` firewall, secret scanning, loop detection, and USD accounting.

### Dynamic `/upstream/{host}`

```bash
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/api.groq.com/v1
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/localhost:11434/v1
```

The first path segment after `/upstream/` is the target host, optionally with a
port. `localhost` and `127.0.0.1` are reached over `http://`; every other host
uses `https://`. The remaining path, the query string, and the original headers
(including `Authorization`) are forwarded unchanged, and a known but unversioned
endpoint such as `/chat/completions` is rewritten to `/v1/chat/completions`.

Only public hosts plus the explicit loopback address are reachable. Private,
link-local, multicast, carrier-grade NAT, documentation, and reserved ranges are
refused with HTTP 403 before any connection is made, internal-only names
(`.internal`, `.local`, `.home.arpa`, `.localhost`) are refused, and every
resolved dial target is validated again so a DNS name cannot reach a private
address. Proxy environment variables (`HTTP_PROXY`, `HTTPS_PROXY`) do not apply
to dynamic targets.

### Configured aliases

```yaml
upstreams:
  my-vllm: http://127.0.0.1:8000
  groq: https://api.groq.com
```

Each alias becomes `http://127.0.0.1:8787/{alias}/...`, so a client base URL
stays stable. Aliases must be http(s) origins without a path, and may not shadow
a built-in route prefix (`anthropic`, `openai`, `gemini`, `openrouter`, `grok`,
`deepseek`, `custom`, `upstream`). Unlike dynamic targets, aliases are explicit
operator configuration and may point at a private address.

### Unknown-model fallback pricing

A model that appears in no pricing source is charged a conservative fallback
rate, never `$0.00`, and kfuse logs one warning per model:

```yaml
fallback_input_per_1m: 1.00
fallback_output_per_1m: 3.00
```

Both keys must be set together and must be positive. They replace the built-in
and catalog fallback rates for unknown models only; exact matches and
`model_pricing` entries still win. `deepseek-chat` and `deepseek-reasoner` are
priced from DeepSeek's published card, including the prompt cache hit rate.

## Control plane (`kfuse login`)

kfuse sends nothing anywhere by default. `kfuse login --cloud-url URL --token
TOKEN` writes `~/.kfuse/cloud.json` (mode `0600`) and enables two optional
behaviors for new sessions:

1. **Policy Lock** via `GET /api/v1/policy`. The organization
   `daily_budget_usd` and `mode` are applied as a floor; a local flag or config
   can be stricter, never weaker. Policy refreshes in the background every 30
   seconds, and any failure falls back to the local limits.
2. **Metadata-only reporting** via `POST /api/v1/events`: timestamps, event
   types, provider and model labels, USD amounts, secret types, and the action
   taken. Never prompts, request or response bodies, source code, file paths, or
   secret values.

`kfuse logout` deletes the credentials file. There is no default endpoint, no
background telemetry, and no implicit enrollment: device tokens are issued by
your organization.

## Files

| Path | Purpose |
| --- | --- |
| `~/.kfuse/config.yaml` | Global configuration |
| `.kfuse.yaml` | Project overrides (nearest, up to the git root) |
| `~/.kfuse/state.json` | Daily/session spend and sanitized counters |
| `~/.kfuse/audit.jsonl` | Append-only sanitized metadata |
| `~/.kfuse/latest.log` | Sanitized live alerts |
| `~/.kfuse/pricing.json` | Validated provider catalog |
| `~/.kfuse/rules/*.yaml` | Custom secret rules |
| `~/.kfuse/cloud.json` | Optional control-plane credentials from `kfuse login` (mode `0600`) |
