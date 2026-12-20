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
warn_at: 0.5              # one-time stderr warning at this fraction of budget; 0 disables
daily_budget: 15.00       # explicit 0 disables the persistent daily cap
mode: redact              # redact, block, or shadow
port: 8787

receipt: true             # print an ASCII receipt after `kfuse run`
auto_update_pricing: true # daily full-catalog refresh; false disables network
offline: false            # true skips the refresh, keeps embedded + local catalog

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

# Burn-rate fuse. 0 disables the matching check. The window must be at least
# 1 second when either check is enabled.
# max_hourly_rate: 0
# burn_rate_multiplier: 0
# burn_rate_window_sec: 300
# incident_buffer_size: 15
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

## Keys

| Key | Default | Meaning |
| --- | --- | --- |
| `budget` | `2.00` (`10.00` with no config) | Hard session cap in USD. `kfuse init` writes `5.00` into its template. |
| `daily_budget` | `15.00` | Hard local-day cap across processes; explicit `0` disables |
| `loop_threshold` | `3` | Repeated fingerprints in the window before a hard stop; `0` disables |
| `guardrails` | `true` | Pre-execution tool firewall; `false` forwards completed tool calls unchanged |
| `deny_shell` | built-ins | Extra destructive phrases; empty keeps context-aware checks |
| `deny_paths` | `.github/workflows/`, `.git/`, `.kfuse.yaml` | Paths the tool firewall refuses |
| `allowed_domains` | safe registry list | Egress allowlist for the child proxy; empty uses the defaults |
| `sandbox` | `auto` | `auto`, `off`, `warn`, or `enforce` (Landlock / Seatbelt) |
| `no_net` | `false` | Deny every non-loopback destination |
| `scrub_env` | `true` | Strip credential env vars before `exec` |
| `env_allowlist` | provider API keys | Variable names that survive scrubbing; prefix `!NAME` to remove a default |
| `custom_secrets` | empty | Extra regexes for output redaction |
| `mode` | `redact` | `redact`, `block`, `shadow` (aliases: `enforce` → block, `audit` → shadow) |
| `night_mode` | `false` | Floor session budget at $50, `loop_threshold: 2`, guardrails on, `on_limit: block`. A disabled daily cap is set to `15.00`. |
| `on_limit` | `block` | `block`, or `ask` for a $5 interactive top-up |
| `warn_at` | `0.5` | One-time stderr warning when session spend crosses this fraction of `budget`; `0` disables |
| `max_hourly_rate` | `0` | Hard USD/hour ceiling from recent spend; `0` disables |
| `burn_rate_multiplier` | `0` | Trips when projected USD/hour exceeds this multiple of steady spend; `0` disables |
| `burn_rate_window_sec` | `300` | Seconds of spend history for burn-rate projection |
| `incident_buffer_size` | `15` | Per-session incident ring capacity; `0` disables flush |
| `upstreams` | empty | `/<alias>/...` OpenAI-compatible routes, e.g. `my-vllm: http://127.0.0.1:8000` |
| `webhook_url` | empty | Slack/Discord alerts for `destructive_shell`, `protected_path`, `retry_loop`, `budget`, `daily_budget`, `burn_rate`, `budget_warning` |

Also supported: `loop_window_sec` (default `60`), `loop_mode` (`smart`, `content-free`, `exact`), `port` (default `8787`), `receipt`, `auto_update_pricing`, `offline`, `downgrade_at`/`fallback_model`, `fallback_input_per_1m`/`fallback_output_per_1m`, `model_pricing`, `custom_upstreams`, `anthropic_upstream` and friends, and `audit`.

`env_allowlist` starts with the standard provider API keys (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `XAI_API_KEY`, `GROK_API_KEY`) so wrapped CLIs authenticate to kfuse's loopback proxy out of the box. User entries add to that list; prefix an entry with `!` (for example `!OPENAI_API_KEY`) to explicitly scrub a default, or set `scrub_env: false` to disable scrubbing.

An empty `deny_shell` keeps the built-in context-aware checks. An empty `deny_paths` protects workflow files, `.git/`, and `.kfuse.yaml` in the proxy layer. The kernel sandbox additionally withholds `.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, and `.kube/` by default, and never grants `$HOME`.

`on_limit: ask` pauses an interactive session at the cap: `Hit session cap ($X/$Y). Press [Enter] to add $5.00 and continue, or 'q' to stop:`. `night_mode` forces `on_limit: block` so an unattended run never waits on a prompt.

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
`DEEPSEEK_API_KEY`, and built-in or configured OpenAI-compatible routes fall
back to `OPENAI_API_KEY`. Dynamic `/upstream/{host}` routes never receive an
environment key: their host comes from the request path, so the client must
send its own `Authorization`/`X-Api-Key` header (or use a configured alias).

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
stdio unchanged, and restores the terminal on exit. The ephemeral port exists
only in the child environment: it is never written to `~/.kfuse/proxy.url`,
daemon config, or persistent user environment variables. When invoked by a PATH
shim, `--upstream-url` supplies the canonical daemon origin read from
`~/.kfuse/proxy.url` (shims never modify that file).

### `kfuse serve`

```bash
kfuse serve [--port PORT] [--budget USD] [--daily-budget USD] \
  [--mode redact|block|shadow] [--shadow] \
  [--downgrade-at RATIO] [--fallback-model MODEL] [--offline]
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
kfuse audit --format json|csv --since YYYY-MM-DD [--summary] [--out FILE]
kfuse topup 2.00
```

Status, watch, receipt, and share are read-only. They never mutate spend state.
`kfuse status` and `kfuse doctor` read the canonical daemon port/origin from
`~/.kfuse/proxy.url` (falling back to `8787`), self-heal a stale daemon PID
from `/health`, and warn when the shell's `ANTHROPIC_BASE_URL` or
`OPENAI_BASE_URL` does not match the canonical daemon URL (for example, when a
terminal or editor opened before `kfuse install`). `kfuse serve` binds the
canonical/requested port: an existing kfuse daemon there is stopped and
replaced, while a non-kfuse listener fails the command with its PID and process
name.

## Modes

### `redact`

Replaces detected credentials with `[REDACTED_BY_KFUSE]` and forwards the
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
- `max_hourly_rate` (default `0`) is a hard USD/hour ceiling from spend inside
  `burn_rate_window_sec` (default `300`). `0` disables it. A single charge can
  trip it. There is no warmup.
- `burn_rate_multiplier` (default `0`) trips when the projected USD/hour exceeds
  that multiple of the median implied rate of recent completed charges. It stays
  idle until five charges have been recorded. `0` disables it.
- A zero window is rejected when either burn check is enabled. With both checks
  disabled, `burn_rate_window_sec: 0` is stored as `300`.
- `incident_buffer_size` (default `15`) is the per-session ring of pricing
  decisions. `0` disables the ring. On `session_budget`, `daily_budget`,
  `burn_rate`, `retry_loop`, `destructive_shell`, or `protected_path`, kfuse
  writes `~/.kfuse/incidents/incident-<timestamp>-<rule>.json` after redacting
  model, tool, summary, and outcome. The directory is created mode `0700` and
  the file mode `0600`.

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
progress is visible. Editing the same file eight times inside 15 minutes also trips. A successful
shell command does not clear that counter. The 60 second window still applies
to identical payloads.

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

## Distinguishing local 429 from upstream 429

- **Upstream 429 (provider rate limit):** forwarded unchanged from Anthropic/OpenAI
  (provider headers, JSON error body, request-id). kfuse treats it as transient:
  it rolls it out of loop counts and applies jittered backoff instead of tripping.
- **Local 429 (kfuse guard):** generated on `127.0.0.1` before dialing upstream
  (no provider request-id). Fires a local rule (budget cap or loop tripwire) and
  appears in `~/.kfuse/latest.log`, `kfuse watch`, `audit.jsonl`, and bumps
  `loops_cut` / `blocked_runs` in `~/.kfuse/stats.json`.

Local stops carry `X-Kfuse-Blocked: kfuse_loop_breaker` or
`X-Kfuse-Blocked: kfuse_budget_breaker` and a provider-shaped JSON error body
whose `type` (Anthropic) or `error.type` (OpenAI-compatible) matches that breaker
name. The message begins with `[KFUSE HARD STOP]` and states that the 429 is a
local guardrail, not an upstream rate limit.

## Tool-call firewall

When `guardrails: true`, kfuse inspects completed shell and file tool blocks
before the agent can execute them. Shell commands are parsed with their quoting
intact and split on `&&`, `||`, `;`, and `|`, so a safe command chained in front
of a destructive one cannot bypass the check. A preceding `cd` in the same
chain is applied when resolving later relative targets.

Destructive shell checks are context-aware and use three tiers:

1. **Hard block (`destructive_command`).** A recursive or forced `rm`, or a
   recursive `Remove-Item -Recurse`, `rd`/`rmdir /s`, or `del /s`, whose target
   resolves outside the current workspace (including `/`, `~`, `..`, globs
   rooted at the workspace, and an unresolvable variable), a network fetch
   piped into a shell or interpreter (`curl ... | sh`, `wget ... | bash`),
   `mkfs`, `dd` writing to a block device, and fork bombs.
2. **Safe allow.** `rm -rf`, `Remove-Item -Recurse`, `rd`/`rmdir /s`, and
   `del /s` on conventional build and cache directories inside the workspace:
   `dist`, `build`, `out`, `target`, `node_modules`, `.next`, `.nuxt`, `tmp`,
   `temp`, `__pycache__`, `coverage`, `.pytest_cache`, and similar. Normal
   non-recursive `rm` and `go clean`, `npm run build`, and `git status` stay
   untouched.
3. **Warn (`high_impact_command`).** `git push --force`/`-f`, `git reset
   --hard`, `DROP TABLE`/`TRUNCATE TABLE` passed to a database client, and
   `docker system prune`. These are allowed by default so normal builds keep
   working. Add the phrase to `deny_shell` (for example `git push --force`) to
   block it outright, or set `BlockHighImpact` when embedding `guard.Policy`.

`deny_shell` phrases remain an explicit opt-in block and return
`destructive_shell`. `deny_paths` wins over every tier, so `rm -rf .git` is
reported as `protected_path`. The workspace root is the directory kfuse was
started in; `guard.Policy.WorkspaceRoot` overrides it for embedders.

The same checks cover the forms a client actually sends:

- Wrapped commands (`bash -lc`, `sh -c`, `powershell -Command`, `cmd /c`) are re-tokenized. Malformed quoting, substitutions, newlines, `eval`, and PowerShell `-EncodedCommand` or `-enc` fail closed.
- Base64 decode stages piped into `sh`, `bash`, or `zsh` are blocked. `Invoke-Expression` and `iex` are blocked in PowerShell commands and wrapped scripts.
- Inline programs passed to `python -c`, `python3 -c`, `node -e`, `ruby -e`, `perl -e`, and `pwsh -c` are inspected for path traversal, `~/`, `/etc/`, `/root/`, `C:\Users\`, and credential artifacts such as `.env`, `.ssh`, `.aws`, `wallet`, `seed`, `solflare`, and `id_rsa`.
- `deny_paths` applies to `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `Glob`, `LS`, and equivalents. A literal path, a glob such as `.e?v`, or a redirect aimed at a protected file is refused before the client can run it.
- A broad search whose query hunts for keys, `.env`, or file names like `id_rsa` is blocked. Anything a permitted search returns is scrubbed on the way back out (`[REDACTED_BY_KFUSE]`).
- Smart mode tracks consecutive failures per tool. Varied arguments that fail with the same normalized error share a signature. Transient upstream failures get jittered backoff from 250 ms to 2 s instead of a hard stop. Eight edits to one file inside 15 minutes trip. A successful shell command does not clear that counter.

SSE tool blocks are held up to 256 KiB, then denied blocks become a plain assistant turn (`end_turn` on Anthropic, `finish_reason: stop` on OpenAI). An oversized block is discarded and receives a valid text denial with `[kfuse: blocked tool call exceeding 256 KiB inspection limit]`. Uninspected tool chunks are never released on enforcing streams.

### Presets

```bash
kfuse init --list-presets
kfuse init --preset nextjs
kfuse init --preset python-ml
kfuse init --preset strict-prod
kfuse init --local
```

Presets are compiled into the binary from `presets/`. `kfuse receipt --share` prints session and total spend, estimated savings, threats blocked, secrets redacted, and an install footer. Cumulative counters live in `~/.kfuse/stats.json`. Exit codes and `SIGINT`/`SIGTERM` are forwarded.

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

## Pricing catalog

kfuse resolves every model in four steps:

1. **Provider-reported cost.** When the response includes an exact USD
   `usage.cost` (OpenRouter and compatible gateways), that value is charged
   directly and no token estimate is added.
2. **Normalized exact match.** The model ID is stripped of provider prefixes
   (`anthropic/`, `openai/`, `deepseek/`, `qwen/`, `~vendor/`), Bedrock/Vertex
   prefixes (`us.anthropic.`, `publishers/google/models/`), variant tags
   (`:free`, `:tee`, `:thinking`, `:batch`), revision suffixes (`-v1:0`), and
   snapshot dates (`-20261109`, `-2026-11-09`) before matching the catalog.
3. **Longest family prefix.** A brand-new version inherits the most
   conservative rate from its closest known family: `claude-fable-5.3` uses the
   `claude-fable-5` family and `gpt-6.4` uses the `gpt-6` family.
4. **Safe fallback.** A model with no exact or family match uses
   `fallback_input_per_1m` / `fallback_output_per_1m` (or the provider's
   conservative fallback), so an unknown or self-hosted model never bills
   `$0.00`.

The catalog itself has three layers:

- `pricing.json` is embedded into the binary, so a fresh install has complete
  coverage with no network wait.
- `~/.kfuse/pricing.json` is loaded synchronously at startup when present and
  overrides the embedded copy.
- A background refresh runs at most once per day when the local cache is
  missing, corrupt, or older than 24 hours. It downloads the public repository
  catalog with a 2-second timeout, atomically replaces the local file, and
  hot-reloads the tracker. The request is a read-only `GET` with no prompts,
  paths, identity, or telemetry.

`auto_update_pricing: false` or `offline: true` (or `kfuse --offline ...`,
`kfuse serve --offline`) disables the background refresh while still loading the
embedded and local catalogs. `kfuse update-pricing` performs an on-demand
refresh.

The daily GitHub Action regenerates the full catalog from OpenRouter, keeping
every vendor and model except `:batch` endpoints.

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
and catalog fallback rates for unknown models only; exact and family matches and
`model_pricing` entries still win. Family matching covers brand-new versions
before this fallback is reached. Free catalog entries are retained for complete
coverage but an all-zero rate is never charged. `deepseek-chat` and
`deepseek-reasoner` are priced from DeepSeek's published card, including the
prompt cache hit rate. Self-hosted vLLM, Ollama, Qwen, and MiniMax models use
the same resolution path through OpenAI-compatible aliases.

### Route-resolved pricing and the served model

Billing and the pre-flight guard use the vendor the route actually reaches.
`/deepseek`, and any route whose configured upstream host names a known vendor
(for example `ANTHROPIC_UPSTREAM_URL=https://api.deepseek.com/anthropic`),
prices from that vendor's card instead of the model name the client sent. A
Claude Code request that hardcodes `claude-sonnet-4-6` is therefore billed at
`$0.28` input / `$0.42` output / `$0.028` cache hit per million tokens.

The model reported by the upstream response (`model` in the JSON body, the first
`message_start` or `chat.completion.chunk`) always wins over the request model.
The request model is used only when the response omits one, and an upstream that
merely echoes the request alias is still priced from the route's card.
Pre-flight reserves only actual input tokens plus a 256-token output buffer, so a
`$0.005` budget is not rejected before the first response arrives.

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
| `~/.kfuse/stats.json` | Cumulative sanitized totals (`loops_cut`, `blocked_runs`, and related counters) |
| `~/.kfuse/audit.jsonl` | Append-only sanitized metadata |
| `~/.kfuse/latest.log` | Sanitized live alerts |
| `~/.kfuse/pricing.json` | Validated provider catalog |
| `~/.kfuse/rules/*.yaml` | Custom secret rules |
| `~/.kfuse/cloud.json` | Optional control-plane credentials from `kfuse login` (mode `0600`) |
| `~/.kfuse/incidents/` | Last-15 incident dumps (directory `0700`, files `0600`) |
