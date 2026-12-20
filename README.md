# kfuse

**Give AI agents autonomy, not root access.**

kfuse is a local-first Zero-Trust Credential Broker and Outbound DLP Engine on `127.0.0.1` for Claude Code, Codex CLI, and Cursor. It keeps provider keys off the agent, redacts secrets on the way out, fail-closes malformed tool streams, and records a hash-chained flight log. Existing latency notes stay in the measurements section below.

![Release v0.5.0](https://img.shields.io/badge/release-v0.5.0-2ea44f)
[![CI](https://github.com/sambaram/kfuse/actions/workflows/ci.yml/badge.svg)](https://github.com/sambaram/kfuse/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/sambaram/kfuse)](https://goreportcard.com/report/github.com/sambaram/kfuse)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

![kfuse v0.4.0 demo](assets/demo.gif)

## Quickstart: one install, always guarded

### 1. Install the binary

| Platform | Command |
| --- | --- |
| Homebrew | `brew install sambaram/tap/kfuse` |
| macOS or Linux | `curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/install.sh \| sh` |
| Windows PowerShell | `irm https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.ps1 \| iex` |
| Go 1.26 or newer | `go install github.com/sambaram/kfuse/cmd/kfuse@latest` |

Release archives are built CGO-free for `darwin`, `linux`, and `windows` on `amd64` and `arm64`. The install scripts download the matching archive and verify its SHA-256 against `checksums.txt` before installing.

### 2. Run `kfuse install` once

```sh
kfuse install
```

```text
Daemon: running at http://127.0.0.1:8787
Shims: installed 2 in /home/you/.kfuse/bin
  /home/you/.kfuse/bin/claude
  /home/you/.kfuse/bin/codex
Auto-wire: shell profiles, Claude Code hook, and environment updated
Open a new shell to load the updated PATH and base URLs.
```

`kfuse install --port PORT` uses your preferred loopback port; the default `--port 0` uses the canonical port `8787`. The daemon never falls back to an ephemeral port: if the canonical port is held by an existing kfuse daemon, `install` reuses a healthy canonical daemon or stops and replaces it; if a non-kfuse process holds the port, `install` fails naming that process and PID. `kfuse serve` applies the same rule on the canonical/requested port. `install` waits for `/health` before writing the same canonical origin to `~/.kfuse/proxy.url`, `~/.kfuse/daemon.pid`, and the auto-wired environment so `proxy.url`, shims, and base URLs can never disagree. Open a new shell to load the updated environment.

`install` builds a three-layer setup:

1. **User-level background HTTP/SSE daemon.** Runs `kfuse serve --port <port>` on `127.0.0.1` only. It is registered as a macOS LaunchAgent (`dev.kfuse.daemon` at `~/Library/LaunchAgents/dev.kfuse.daemon.plist`), a Linux systemd user unit (`~/.config/systemd/user/kfuse.service`, with a detached background-process fallback when user systemd is unavailable), or on Windows a hidden `~/.kfuse/kfuse-serve.vbs` launcher registered as the `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` value `kfuse` through `wscript.exe //B //Nologo` so no console window appears at logon. Runtime files are `~/.kfuse/proxy.url` (mode `0600`, canonical origin), `~/.kfuse/daemon.pid` (written atomically by `kfuse serve` after binding, removed on graceful exit when owned), `~/.kfuse/daemon.log`, and on Windows `~/.kfuse/kfuse-serve.vbs`. `GET /health` returns `200 {"status":"ok"}` with an `X-Kfuse-PID` response header; `kfuse status`, `kfuse doctor`, and `kfuse install` self-heal a stale or missing PID from a healthy daemon, and `kfuse status`/`kfuse doctor` omit dead sessions and read the canonical port from `~/.kfuse/proxy.url` (default `8787`). `kfuse uninstall` stops a live kfuse daemon on the canonical/recorded loopback port even when `daemon.pid` is stale or missing by probing `/health` and falling back to the port's listening process. The daemon handles request scanning, loop/budget accounting, the SSE tool firewall, state, and audit.
2. **Invisible `~/.kfuse/bin` PATH shims.** Installs `claude` and `codex` shims (`.cmd` shims on Windows) into `~/.kfuse/bin`. Each shim reads `~/.kfuse/proxy.url`, finds the real binary later on `PATH` while skipping the shim directory to avoid recursion, and executes:
   ```sh
   kfuse run --upstream-url "<daemon-origin>" -- "<real-binary>" "$@"
   ```
   `--upstream-url` does not open a second proxy: it points the child's `ANTHROPIC_BASE_URL` at `<daemon>/anthropic` and `OPENAI_BASE_URL` at `<daemon>/openai/v1`, while still applying environment scrubbing, the egress-allowlist forward proxy, optional `--redact-output`, and the OS kernel sandbox. Any ephemeral local helper proxy used for egress or containment is scoped to the child process environment only and is never written to `~/.kfuse/proxy.url`, daemon config, or persistent user environment variables; shims pass the canonical daemon origin without modifying `proxy.url`. That is why you can run `claude` or `codex` directly with no `kfuse --` prefix. Query, help/version, and print modes (`--version`, `-v`, `-V`, `--help`, `-h`, `-p`, `--print`) run quietly so stdout and stderr stay machine-readable while enforcement remains active.
3. **Marker-based auto-wire.** Adds an idempotent, kfuse-owned block to `~/.zshrc`, `~/.bashrc`, and any existing PowerShell profile:
   ```text
   # >>> kfuse >>>
   export PATH="/home/you/.kfuse/bin:$PATH"
   export ANTHROPIC_BASE_URL="http://127.0.0.1:8787/anthropic"
   export OPENAI_BASE_URL="http://127.0.0.1:8787/openai/v1"
   # <<< kfuse <<<
   ```
   PowerShell profiles use `$env:Path`, `$env:ANTHROPIC_BASE_URL`, and `$env:OPENAI_BASE_URL`. On Windows, `install` also prepends the shim directory to `HKCU\Environment\Path`, sets `ANTHROPIC_BASE_URL` and `OPENAI_BASE_URL` there, and saves the prior values in `~/.kfuse/autowire.json` (mode `0600`) so `uninstall` can restore or delete them. `~/.claude/settings.json` gets a `PreToolUse` hook group with command `kfuse hook pretooluse`; existing user hooks and settings are preserved, and re-running `install` converges without duplicating entries.

Day-to-day commands:

| Command | Purpose |
| --- | --- |
| `kfuse status` | Read-only snapshot of daily/session spend, secret counts by type, budget trips, avoided spend, canonical daemon URL (~/.kfuse/proxy.url, fallback 8787), daemon health/PID, PATH shim precedence, and auto-wired environment state from `~/.kfuse/state.json`. Dead session records are omitted, a stale `daemon.pid` is healed from a healthy daemon, and a clear warning is printed when the current `ANTHROPIC_BASE_URL`/`OPENAI_BASE_URL` does not match the canonical daemon URL. |
| `kfuse doctor` | Checks global/project config parsing, whether the canonical daemon port (from `~/.kfuse/proxy.url`, default `8787`) is bindable, current base URL variables, daemon/shim/auto-wire diagnostics, every local route, and copy-paste setup for Claude Code, Cline, Cursor, Gemini, OpenRouter, DeepSeek, and custom upstreams. Routes and snippets use the actual canonical port (never a hardcoded 8787), and a stale shell base URL prints guidance that the terminal/editor may have opened before install (reload the terminal/window) or that a GUI plugin needs its base URL override. |
| `kfuse guard [--dir PATH]` | Idempotently adds `.env`, `.env.*`, `*.pem`, and `*.key` to `.cursorignore` and `.clineignore`, and `Read(.env)`, `Read(.env.*)`, `Read(*.pem)`, `Read(*.key)` deny rules to `.claude/settings.json` in the project directory. |
| `kfuse uninstall` | Stops and removes the daemon (including a live daemon on the canonical/recorded port with a stale or missing PID file), PATH shims, shell profile blocks, Claude Code hook, Windows environment overrides, and runtime files. Missing components are ignored. |

Explicit `kfuse -- <command>` and `kfuse run [flags] -- <command>` remain available for debugging and one-off flags. `kfuse run` starts an ephemeral proxy on `127.0.0.1:0` scoped to the child, injects `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic` and `OPENAI_BASE_URL=http://127.0.0.1:<port>/openai/v1`, and forwards signals and stdio to the child; that ephemeral port is never persisted to `~/.kfuse/proxy.url` or user environment variables. Flags include `--budget`, `--daily-budget`, `--mode redact|block|shadow`, `--shadow`, `--downgrade-at`, `--fallback-model`, `--sandbox auto|off|warn|enforce`, `--no-net`, `--dry-run`/`--audit`, `--net-allow`, `--env-allow`, `--no-env-scrub`, `--redact-output`, `--upstream`, `--upstream-url`, `--offline`, `--receipt`, and `--no-receipt`. `kfuse serve` is the foreground fixed-port proxy with the same scanning, accounting, and guardrails. `kfuse init` remains available for creating `~/.kfuse/config.yaml`, project `.kfuse.yaml` templates (`--local`), and presets (`nextjs`, `python-ml`, `strict-prod`).

## Core protection layers

### `.env` secret redaction

The proxy scans every outbound request before forwarding:

- **Bodies and query values.** All parsed JSON strings (including tool results), sensitive URL query parameters, and workspace `.env` / `.env.*` values loaded into memory at startup as canaries. Values under 8 characters and trivial values are ignored. Malformed JSON falls back to a raw-text scan; bodies over 2 MiB use the bounded byte-oriented raw scanner.
- **Detectors.** Built-in credential families for Anthropic, OpenAI, AWS, GitHub, GitLab, Stripe, Replicate, Google, Slack, npm, and Bearer tokens; high-entropy `KEY=VALUE` env lines (minimum 12-character values, Shannon entropy ≥ 3.5); workspace `.env` canaries; bounded escaped-string and base64 decoding; and custom YAML rules loaded at startup from `~/.kfuse/rules/*.yaml` or `*.yml` (`id`, `pattern`, `severity: redact|block`, optional local-only `description`).
- **Modes.** `redact` (default) replaces each credential with `[REDACTED_BY_KFUSE]` and forwards; `block` returns HTTP `403` before any upstream contact; `shadow` performs passive detection, records `shadow_would_block` / `shadow_would_trip`, and never mutates requests or aborts streams.
- **Hard limits and fail-closed handling.** Gzip requests are inspected only up to 10 MiB decompressed and forwarded uncompressed; malformed, oversized, or unsupported compressed bodies get `415`. Chat/completion endpoints require `application/json`; uncompressed JSON over 32 MiB gets `413`; scanner errors get `500` and are not forwarded. Authentication headers are never scanned; on the built-in Gemini route the `?key=` query parameter is treated as authentication and exempted, while every other query value and JSON string stays in scope.
- **Allowlist.** Entries are case-sensitive substrings or `re:` regular expressions. Built-in entries are limited to published documentation examples. Allowlisted candidates are left untouched and uncounted.
- **Output redaction.** `kfuse run --redact-output` streams child stdout/stderr through `pkg/redactor`. It harvests values from workspace `.env`, `.env.*`, `*.env` files (excluding `.env.example`, `.env.sample`, `.env.template`) and sensitive environment variables, then uses one Aho-Corasick automaton plus prefix-family validation and entropy filtering (Anthropic, OpenAI, GitHub, GitLab, AWS, Slack, npm, Replicate, Google prefixes). Replacements are deterministic `[REDACTED_N]` tokens, matched exactly once across a 128-byte rolling overlap, with binary streams passed through unchanged after a 512-byte probe. The measured clean 4 MiB stream pass is 7.72 ms (543.15 MB/s); with one secret per line it is 22.96 ms (182.65 MB/s).

### Fail-closed `tool_use` firewall

When `guardrails: true` (the default), the proxy wraps Anthropic and OpenAI-compatible SSE streams and holds each tool-call block until its block closes:

- **256 KiB inspection cap.** A tool block larger than 256 KiB fails closed with the rule `input_too_large` and a valid text denial `[kfuse: blocked tool call exceeding 256 KiB inspection limit]`. Uninspected tool chunks are never released on enforcing streams.
- **Denial rewrite.** Denied calls are replaced with a plain assistant text turn: `kfuse blocked this tool call (<rule>). Stop and ask the user before retrying.` Anthropic streams get `stop_reason: end_turn`; OpenAI streams get `finish_reason: stop` (allowed parallel tool calls are retained). Denials are recorded in the live log, state counters, audit (`guardrail_blocked`), and optional webhook/cloud alerts.
- **Command analysis.** Shell commands are tokenized with quoting preserved and split across `&&`, `||`, `;`, and `|`; a preceding `cd` updates relative path resolution. Wrapped shells (`bash -lc`, `sh -c`, `powershell -Command`, `cmd /c`) are re-tokenized; malformed quoting, substitutions, newlines, `eval`, PowerShell `-EncodedCommand`/`-enc`, base64 decode-to-shell, and `Invoke-Expression`/`iex` fail closed. Hard blocks cover recursive/forced deletes whose resolved target leaves the workspace, network fetch piped to a shell/interpreter, `mkfs`, `dd` to block devices, and fork bombs; conventional workspace build/cache directory deletions are allowed; `git push --force`, `git reset --hard`, `DROP TABLE`/`TRUNCATE TABLE`, and `docker system prune` are warn-tier (`high_impact_command`) unless added to `deny_shell`. Inline `python -c`, `node -e`, `ruby -e`, `perl -e`, and `pwsh -c` programs are checked for traversal, home/root paths, and credential artifacts.
- **File and search tools.** `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `Glob`, `LS`, and equivalents enforce `deny_paths` on literal paths, globs, and redirects. Broad searches aimed at keys, `.env`, or credential filenames are blocked; secrets returned by permitted searches are redacted on the way back out. Default proxy protected paths are `.github/workflows/`, `.git/`, and `.kfuse.yaml`.
- **PreToolUse hook.** `kfuse install` wires `kfuse hook pretooluse` into `~/.claude/settings.json`. Claude Code sends the hook JSON on stdin (bounded to 4 MiB). The hook loads defaults, `~/.kfuse/config.yaml`, the project `.kfuse.yaml` for the hook `cwd`, environment overrides, and night-mode policy, then evaluates the same guard policy. It exits `0` to allow or `2` to block with a sanitized stderr line `kfuse hook: blocked tool call (<rule>); ask the user for approval before continuing`. Malformed JSON, missing `tool_name`/`tool_input`, oversized input, and config errors all fail closed. When `deny_paths` is empty, the hook also protects the sandbox defaults (`.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, `.kube/`) in addition to `.github/workflows/`, `.git/`, and `.kfuse.yaml`. Commands, paths, and secret values are never echoed.
- **Off-terminal alerts.** While the child agent runs, guardrail and proxy alerts go to `~/.kfuse/latest.log` (and sanitized counters to `state.json`, events to `audit.jsonl`) so full-screen terminals are not corrupted.

### OS kernel sandboxing and process containment

`kfuse install` shims preserve the same child-process controls as `kfuse run`:

- **Environment scrubbing.** Enabled by default (`scrub_env: true`). Removes variables with credential-like names (`*_KEY`, `*_APIKEY`, `*_API_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `*_PASSWD`, `*_PWD`, `*_CREDENTIALS`, `*_CREDS`, `*_PRIVATE_KEY`, `AWS_*`, `GCP_*`, `AZURE_*`, `GOOGLE_API_KEY`, `DATABASE_URL`, `PGPASSWORD`, `MYSQL_PWD`) unless listed in `env_allowlist`; safe config keys such as `AWS_REGION`, `AWS_PROFILE`, `GOOGLE_CLOUD_PROJECT`, and `KFUSE_*` survive. The default allowlist keeps the standard provider API keys (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`, `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`, `XAI_API_KEY`, `GROK_API_KEY`) so wrapped CLIs can authenticate through kfuse's loopback proxy. Prefix an `env_allowlist` entry with `!` (for example `!OPENAI_API_KEY`) to scrub a default, or set `scrub_env: false` / `--no-env-scrub`.
- **Egress allowlist.** Every `kfuse run` child gets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and lowercase equivalents pointing at a loopback forward proxy. Default allowed hosts are loopback, `github.com`, `api.github.com`, `codeload.github.com`, `raw.githubusercontent.com`, `proxy.golang.org`, `sum.golang.org`, `registry.npmjs.org`, `pypi.org`, `files.pythonhosted.org`, `api.anthropic.com`, and `api.openai.com`; extend with `allowed_domains` or `--net-allow` (exact host, `*.example.com`, or `.corp` suffix). Anything else receives HTTP `403` plus a tripwire notice. `--no-net` blocks every non-loopback destination. The proxy is advisory for statically linked clients that ignore proxy variables; use `--no-net` with a kernel network sandbox for kernel enforcement.
- **Sandbox modes.** `sandbox: auto` (default) enforces where a kernel backend exists and warns when one does not; `off` disables OS sandboxing; `warn` reports without enforcing; `enforce` requires the backend (or Low Integrity on Windows). `--dry-run`/`--audit` report violations without blocking and downgrade a requested sandbox `enforce` to `warn`.

| Platform | Backend | Enforcement and fallback |
| --- | --- | --- |
| Linux | Landlock LSM (kernel 5.13+, kernel ABI 1+) | A re-exec helper (`__sandbox-helper`, spec passed in `KFUSE_SANDBOX_SPEC`) installs Landlock between fork and exec. Writes are limited to the workspace, `/tmp`, and `/dev`; `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/opt`, and `/proc` stay read-only. Default denied workspace entries (`.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, `.kube/`) are excluded by per-entry rules, symlinks are skipped, and an ancestor of the workspace is never granted. Trees over 50,000 entries fall back to a whole-workspace grant with a warning. With `--no-net` and Landlock ABI ≥ 4, handled TCP connect is confined to the kfuse proxy port and TCP bind is denied. `KFUSE_SANDBOX_REQUIRED=1` turns an unavailable backend into a hard failure instead of a warning. |
| macOS | Seatbelt (`/usr/bin/sandbox-exec`) | Generates a `(deny default)` Seatbelt profile with read-only system directories, read/write workspace, `/tmp`, `/private/tmp`, and `/dev`, then explicit deny matchers after the allows. The profile is preflighted with `sandbox-exec -f <profile> /usr/bin/true`, written mode `0600`, and removed at exit. `--no-net` denies network access except the loopback kfuse proxy port. |
| Windows | Job Objects + optional Low Integrity token | Children start suspended (`CREATE_SUSPENDED`), join a Job Object with a 64 active-process cap and kill-on-close (`NtResumeProcess` resumes them); assignment failure warns and continues without the job. `--sandbox enforce` labels the workspace tree `(OI)(CI)L` (Low Integrity with object/container inheritance), refuses drive roots, Windows system directories, and the user home directory, and starts the child with a duplicated primary token at Low Integrity `S-1-16-4096`. If token creation or launch fails, kfuse warns and retries with Job Object containment only. Windows has no per-path filesystem allowlist, and `--no-net` is refused. |

### Retry-loop and spend circuit breakers

- **Loop detection.** Fingerprints are content-free SHA-256 hashes over model, tool name, normalized tool arguments, and the tool-error flag; generic requests fall back to the normalized last user/tool-result content. A bounded ring holds at most 4,096 observations, and raw payloads or error text are never retained or persisted. `loop_mode: smart` (default) collapses shell commands to the executable and primary subcommand with flags/values stripped and combines them with an in-memory hash of normalized error text (paths, line/column numbers, memory addresses, timestamps, and durations removed). Two consecutive identical failures trip immediately; a changed error hash resets that command's counter. File edit/write tools keep a secondary `tool name + file path` signature that trips after eight edits to one file inside 15 minutes. `content-free` keeps command-only signatures; `exact` hashes full normalized arguments. Transient upstream `429`, `5xx`, and timeout responses are removed from loop counters, and the next identical retry receives bounded exponential backoff with deterministic jitter (250 ms to 2 s). `loop_threshold` defaults to `3` and `loop_window_sec` to `60`; setting either to `0` disables detection.
- **Local 429 vs upstream 429.** Local stops occur before dialing upstream, carry `X-Kfuse-Blocked: kfuse_loop_breaker` or `X-Kfuse-Blocked: kfuse_budget_breaker`, and return a provider-shaped JSON error whose type is the same breaker name, with a message beginning `[KFUSE HARD STOP]` that states this is a local kfuse guardrail, not an upstream rate limit. The loop message tells the agent to stop and ask for approval; the budget message also mentions `kfuse topup <amount>`. Upstream 429 responses are forwarded unchanged and treated as transient.
- **Spend admission and accounting.** Session and persistent daily caps are enforced at admission, before any upstream contact. Daily spend lives in `~/.kfuse/state.json` under an OS advisory lock and is shared across processes; with `daily_budget > 0`, an unreadable or unwritable state file fails closed. Pre-flight atomically reserves the request's actual input cost plus a 256-token output buffer (never the client's `max_tokens` ceiling) against the session cap so parallel requests cannot all pass the same check; unused reservation is released after the response. Streaming SSE responses are parsed incrementally (Anthropic, OpenAI, Gemini `usageMetadata`, OpenRouter `usage.cost`, and custom-route auto-detection) with high-water deltas so repeated cumulative events are never double-billed. Successful non-streaming JSON responses are buffered up to 32 MiB for `usage` metering only, with body, status, and headers forwarded unchanged. Provider-reported USD cost (`usage.cost`, `X-OpenRouter-Cost`, top-level JSON `cost`) is authoritative and replaces token estimates for that response. Cached-token subsets normalize without double charging (`cached_tokens`, DeepSeek `prompt_cache_hit_tokens`, Gemini `cachedContentTokenCount`), Anthropic input/cache-creation/cache-read are priced separately, and Gemini `thoughtsTokenCount` is billed as output.
- **Pricing.** Embedded `pricing.json` covers every vendor at zero startup latency; `~/.kfuse/pricing.json` overrides it synchronously; a missing, corrupt, or 24-hour-old cache triggers a detached ETag-aware refresh with a 2-second timeout and no telemetry headers. `model_pricing` entries have highest precedence; `fallback_input_per_1m`/`fallback_output_per_1m` override unknown-model fallback only when both are positive. Resolution is: provider-reported cost, normalized exact catalog match, longest family prefix, conservative fallback that is never `$0.00`. Route-resolved vendor pricing bills `/deepseek` and known-vendor upstream hosts from that vendor's card, and the model reported by the upstream response overrides the request model. `offline: true` or `--offline` disables background refresh; `kfuse update-pricing` performs an on-demand validated refresh.
- **Additional fuses and controls.** `warn_at` (default `0.5`) emits one session soft warning; daily spend emits one warning at 80% and re-arms after rollover. `max_hourly_rate`, `burn_rate_multiplier` (needs five completed charges), and `burn_rate_window_sec` add burn-rate hard stops. Auto-downgrade at `downgrade_at` rewrites the top-level JSON `model` to `fallback_model` and returns `X-Kfuse-Model-Downgraded`. Responses carry `X-Kfuse-Budget-Remaining` and `X-Kfuse-Daily-Remaining` (six decimals; pre-stream values for SSE). `kfuse topup <USD>` raises running session and daily allowances under the state lock and re-opens a tripped breaker when spend is below the effective ceiling. `on_limit: ask` offers a $5 interactive top-up on a TTY; `night_mode: true` floors the session budget at `$50`, sets `loop_threshold: 2`, enables guardrails, forces `on_limit: block`, and raises a disabled daily cap to `$15`. `kfuse receipt` renders the local ASCII receipt; `kfuse share` and `kfuse receipt --share` render the aggregate-only social card; `kfuse audit` exports or summarizes sanitized JSONL/CSV; `kfuse watch` tails live state.

### Stateless cloud (`kfuse cloud`)

kfuse has no telemetry client and no default endpoint. Nothing leaves the machine unless you explicitly configure an optional cloud path (aside from the read-only pricing catalog refresh, which `offline: true` / `--offline` disables). `kfuse cloud` connects a team with a stateless relay and no database or hosted policy server:

```sh
# Team admin: creates a self-contained team token and prints the join command.
kfuse cloud init --team "Acme" --slack "https://hooks.slack.com/services/T000/B000/XXXX"
# Prints: kfuse cloud join kf_v1....

# Team member: save the shared token and optional raw-YAML policy URL.
kfuse cloud join kf_v1.... --policy-url "https://raw.githubusercontent.com/acme/policy/main/kfuse.yaml"

kfuse cloud status
kfuse cloud leave
```

- **`cloud init`** calls `POST /v1/init` on the relay (default `https://api.kfuse.dev`, overridden by `KFUSE_CLOUD_URL` or `--cloud-url`), validates the webhook and base URLs, stores `team_token` and `cloud_url` in `~/.kfuse/cloud.json` (mode `0600`), preserves any existing `policy_url`, and prints the join command. It never prints the Slack webhook or token.
- **`cloud join`** saves `team_token`, `cloud_url`, and optional `policy_url` in `~/.kfuse/cloud.json` (mode `0600`). When `policy_url` is set, each new session fetches the raw YAML with a 1.5-second startup timeout, caches it at `~/.kfuse/team-policy.yaml` (mode `0600`), and falls back to the cached copy when offline. The policy is applied as a floor: it can tighten `budget`, `daily_budget`, `mode`, `loop_threshold`, `guardrails`, and `night_mode`, and append `allowlist`, `deny_shell`, `deny_paths`, and `custom_secrets`, but it can never weaken local flags or config, block startup, or replace local enforcement.
- **Metadata-only alerts.** When `cloud.json` has a team token, findings are relayed asynchronously (fire-and-forget goroutine, 2-second timeout) to `POST /v1/alert` with `Authorization: Bearer <team_token>`. The payload contains only `device` (hostname), `event_type`, `rule`, and `saved_usd`. Alerts fire for `secret_redacted`/`secret_blocked`, `guardrail_blocked`, `budget_trip`, and `loop_trip` (with conservative saved USD). Prompts, request bodies, file paths, and secret values are never sent. The relay forwards the alert to the Slack webhook configured at `init`.
- **Status and leave.** `kfuse cloud status` prints the cloud URL, whether a team token and policy URL are configured, and whether the policy cache is present, without printing secrets. `kfuse cloud leave` removes `~/.kfuse/cloud.json`; local enforcement and local audit are unchanged.
- **Legacy control plane.** `kfuse login --cloud-url URL --token TOKEN [--no-verify]` stores a device token in the same `~/.kfuse/cloud.json` (mode `0600`) and enables Policy Lock (`GET /api/v1/policy` at startup with a 3-second bound and every 30 seconds, cached at `~/.kfuse/cloud-policy.json`; `daily_budget_usd` and `mode` apply as a floor; `allowlist`, `custom_patterns`, and `pricing_overrides` are applied) and metadata-only event uploads (`POST /api/v1/events`, drop-oldest queue of 512, batches of 128, flushed every 5 seconds and at shutdown). Uploaded fields are restricted to `timestamp`, `event_type`, `provider`, `model`, `estimated_cost_usd`, `secret_type`, `action_taken`, optional `fallback_model`, and optional `remaining_budget_usd`. Failures fall back to local caps and local audit. `kfuse logout` removes `cloud.json`.

## Measured overhead and coverage

Measured on one Windows host: `windows/amd64`, 13th Gen Intel Core i5-13420H, 12 logical CPUs, Go 1.27.4. The host was not isolated; each value is the median of five runs, with the range in parentheses. Full details and reproduction commands are in [benchmarks](docs/benchmarks.md).

**Guard overhead and coverage**

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Assembler, 64 text-delta lines and 7.7 KiB | 28,867 ns/op, 266.04 MB/s | 28,234 to 30,482 ns/op | 8,201 B/op, 1 alloc/op |
| Assembler, one allowed tool call | 12,939 ns/op | 11,528 to 14,589 ns/op | 2,422 B/op, 17 allocs/op |
| Loop observation, canonical payload | 12,345 ns/op | 12,173 to 12,721 ns/op | 1,568 B/op, 27 allocs/op |
| Loop observation, failing tool call | 52,536 ns/op | 46,594 to 52,912 ns/op | 6,072 B/op, 119 allocs/op |
| Loop block rate, four payloads and 12 observations | 156,085 ns/op, 100% blocked | 111,120 to 158,032 ns/op | 172,409 B/op, 221 allocs/op |

**Redactor**

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Clean 4 MiB stream | 7.72 ms/op, 543.15 MB/s | 6.68 to 14.96 ms/op, 280.43 to 627.82 MB/s | 1,197 B/op, 2 allocs/op |
| 4 MiB stream with one known secret per line | 22.96 ms/op, 182.65 MB/s | 20.52 to 23.25 ms/op, 180.39 to 204.37 MB/s | 67,433 B/op, 802 allocs/op |
| Redact one short payload with one hit | 415.2 ns/op | 349.9 to 425.9 ns/op | 80 B/op, 1 alloc/op |
| Secret block rate, one known secret per case | 2,504 ns/op, 100% redacted | 2,412 to 2,558 ns/op | 576 B/op, 8 allocs/op |

**Pricing**

| Benchmark | Median | Range | Allocation |
| --- | --- | --- | --- |
| Preflight price for `gpt-5.4`, 1,024 input tokens | 1,705 ns/op | 1,637 to 1,751 ns/op | 259 to 260 B/op, 24 allocs/op |

**Process footprint and build size**

| Measurement | Result |
| --- | --- |
| Idle `kfuse serve --port 18787 --offline`, one sample after the listening banner | 12,300,288 bytes working set, 50,036,736 bytes private |
| Stripped `bin/kfuse.exe`, Go 1.27.4 | 9,329,152 bytes |
| ZIP archive containing the stripped executable | 3,857,576 bytes |

The guard, pricing, loop, and secret paths are all below 0.5 ms per operation; forwarding a clean 64-line SSE chunk adds about 0.03 ms, and redacting a clean 4 MiB stream takes about 7.7 ms (about 23 ms with hits). kfuse ships as a single ~9 MB CGO-free static binary and a ~3.8 MB compressed release archive.

```sh
go test -bench . -benchmem -count=5 ./internal/guard
go test -bench . -benchmem -count=5 ./pkg/redactor
go test -bench . -benchmem -count=5 ./internal/budget
go build -trimpath -buildvcs=false -ldflags="-s -w -buildid=" -o bin/kfuse.exe ./cmd/kfuse
```

## Configuration

Precedence is: command-line flags > `KFUSE_*` environment variables > nearest project `.kfuse.yaml` > `~/.kfuse/config.yaml` > built-in defaults. When neither config file exists, kfuse uses a `$10.00` session budget in `redact` mode. `~/.kfuse/config.yaml` is overlaid by the nearest `.kfuse.yaml` found from the current directory up to the git repository root (current directory only outside a repository). Scalars replace the inherited value; `custom_upstreams`, `upstreams`, and `model_pricing` merge per key; list entries append; unknown keys are ignored for forward compatibility, while invalid known values fail startup with `file:line`.

Starter `~/.kfuse/config.yaml`:

```yaml
budget: 5.00
daily_budget: 15.00       # explicit 0 disables the persistent daily cap
mode: redact              # redact, block, or shadow
port: 8787

receipt: true
auto_update_pricing: true
offline: false

loop_threshold: 3
loop_window_sec: 60
loop_mode: smart          # smart, content-free, or exact

warn_at: 0.5              # 0 disables the session soft warning
guardrails: true
sandbox: auto             # auto, off, warn, or enforce
no_net: false
scrub_env: true

# Optional upstream routing
# anthropic_upstream: https://api.anthropic.com
# openai_upstream: https://api.openai.com
# custom_upstreams:
#   litellm: http://127.0.0.1:4000
# upstreams:
#   my-vllm: http://127.0.0.1:8000
# fallback_input_per_1m: 1.00
# fallback_output_per_1m: 3.00
# model_pricing:
#   internal-fast-model:
#     input: 0.50
#     output: 2.00
#     cache_read: 0.05
#     cache_write: 0
```

Supported keys and defaults:

| Key | Default | Meaning |
| --- | --- | --- |
| `budget` (`budget_usd`) | `2.00` (`10.00` with no config; `kfuse init` writes `5.00`) | Positive session cap in USD. |
| `daily_budget` (`daily_budget_usd`) | `15.00` | Persistent local-day cap across processes; `0` disables. |
| `mode` | `redact` | `redact`, `block`, or `shadow` (`enforce` maps to `block`; `audit`/`dry-run` map to `shadow`). |
| `port` | `8787` | Loopback port for `serve`/daemon (`1`–`65535`). |
| `warn_at` | `0.5` | One-time session warning fraction; `0` disables. Daily warning is fixed at 80%. |
| `max_hourly_rate` | `0` | Hard USD/hour ceiling from recent spend; `0` disables. |
| `burn_rate_multiplier` | `0` | Trips when projected USD/hour exceeds this multiple of recent median rate; `0` disables. |
| `burn_rate_window_sec` | `300` | Spend-history window; must be ≥ 1 when either burn check is enabled. |
| `incident_buffer_size` | `15` | Per-session incident ring capacity; `0` disables incident flushing. |
| `downgrade_at` | `0` | Budget ratio (`0`–`1`) for automatic model downgrade; `0` disables. |
| `fallback_model` | `""` | Cheaper model used after `downgrade_at`. |
| `anthropic_upstream` (`anthropic_base_url`) | `https://api.anthropic.com` | `/anthropic` origin; http(s) origin only. |
| `openai_upstream` (`openai_base_url`) | `https://api.openai.com` | `/openai` origin. |
| `gemini_upstream` (`gemini_base_url`) | `https://generativelanguage.googleapis.com` | `/gemini` origin. |
| `openrouter_upstream` (`openrouter_base_url`) | `https://openrouter.ai` | `/openrouter` origin. |
| `grok_upstream` (`grok_base_url`) | `https://api.x.ai` | `/grok` origin. |
| `deepseek_upstream` (`deepseek_base_url`) | `https://api.deepseek.com` | `/deepseek` origin. |
| `fallback_input_per_1m`, `fallback_output_per_1m` | unset | Positive USD/MTok fallback for unknown models; must be set together. |
| `loop_threshold` | `3` | Identical fingerprints before a loop stop; `0` disables. |
| `loop_window_sec` | `60` | Sliding window; `0` disables loop detection. |
| `loop_mode` | `smart` | `smart`, `content-free`, or `exact`. |
| `custom_upstreams` | empty | Mapping `<name>: http(s) origin` served at `/custom/<name>/...`. |
| `upstreams` | empty | Mapping `<alias>: http(s) origin` served at `/<alias>/...` as OpenAI-compatible routes; may not shadow built-in routes. |
| `model_pricing` | empty | Per-model USD/MTok overrides with `input`, `output`, `cache_read`, `cache_write`. |
| `auto_update_pricing` | `true` | Daily background catalog refresh when the cache is missing, corrupt, or older than 24 hours. |
| `offline` | `false` | Disables the background refresh; embedded and local catalogs still load. |
| `receipt` | `true` | Print the end-of-session ASCII receipt after `kfuse run`. |
| `guardrails` | `true` | Enable the SSE tool firewall and tool policy evaluation. |
| `deny_shell` | empty (built-in checks) | Extra destructive shell phrases to block. |
| `deny_paths` (`denied_paths`) | empty (defaults `.github/workflows/`, `.git/`, `.kfuse.yaml`) | Protected paths for file/search/shell tools. |
| `allowed_domains` | empty (registry defaults) | Egress allowlist entries (host, `*.suffix`, or `.suffix`). |
| `env_allowlist` | standard provider API keys | Names that survive env scrubbing; `!NAME` removes a default. |
| `custom_secrets` | empty | Extra regular expressions for `--redact-output` stream redaction. |
| `scrub_env` | `true` | Strip credential-like environment variables before child exec. |
| `sandbox` | `auto` | `auto`, `off`, `warn`, or `enforce` (`audit`/`dry-run` accepted as warning aliases). |
| `no_net` | `false` | Block every non-loopback child destination (requires kernel sandbox; refused on Windows). |
| `audit` (`dry_run`) | `false` | Report violations without blocking (shadow behavior). |
| `allowlist` | empty | Substring or `re:` regex entries suppressed from secret detection. |
| `webhook_url` | empty | Slack/Discord incoming webhook for sanitized guardrail alerts. |
| `on_limit` | `block` | `block`, or `ask` for a $5 interactive top-up on a TTY. |
| `night_mode` | `false` | Floor session budget `$50`, daily cap `$15` if disabled, loop threshold `2`, guardrails on, `on_limit: block`. |

Environment overrides: `KFUSE_BUDGET`, `KFUSE_DAILY_BUDGET`, `KFUSE_MODE`, `KFUSE_PORT`, `ANTHROPIC_UPSTREAM_URL`, `OPENAI_UPSTREAM_URL`, and (for `kfuse cloud`) `KFUSE_CLOUD_URL`. The two upstream URL variables must be http(s) origins without a path, query, fragment, or user info. `KFUSE_SANDBOX_REQUIRED=1` makes a missing Linux sandbox backend fatal.

Local files:

| Path | Purpose |
| --- | --- |
| `~/.kfuse/config.yaml` | Global configuration |
| `.kfuse.yaml` | Project overrides (nearest file up to the git root) |
| `~/.kfuse/state.json` | Daily/session spend, top-ups, and sanitized counters (mode `0600`, locked) |
| `~/.kfuse/stats.json` | Cumulative sanitized totals used by receipt/share cards |
| `~/.kfuse/audit.jsonl` | Append-only sanitized JSONL audit trail |
| `~/.kfuse/latest.log` | Sanitized live alerts |
| `~/.kfuse/pricing.json` / `~/.kfuse/pricing.json.etag` | Validated provider pricing cache and ETag sidecar |
| `~/.kfuse/cloud.json` | Optional control-plane or team credentials (mode `0600`) |
| `~/.kfuse/team-policy.yaml` | Cached raw YAML team policy (mode `0600`) |
| `~/.kfuse/cloud-policy.json` | Last known-good legacy organization policy cache |
| `~/.kfuse/rules/*.yaml`, `*.yml` | Custom secret detection rules |
| `~/.kfuse/incidents/` | Bounded incident dumps (directory `0700`, files `0600`) |
| `~/.kfuse/proxy.url` | Canonical daemon loopback origin (`http://127.0.0.1:8787` by default; mode `0600`) |
| `~/.kfuse/daemon.pid`, `~/.kfuse/daemon.log` | Live daemon PID (written atomically by `kfuse serve`, healed when stale) and log |
| `~/.kfuse/kfuse-serve.vbs` | Hidden Windows logon launcher (`wscript.exe //B //Nologo`) |
| `~/.kfuse/bin/claude`, `~/.kfuse/bin/codex` | Invisible PATH shims (`.cmd` on Windows) |
| `~/.kfuse/autowire.json` | Saved Windows environment values for clean uninstall (mode `0600`) |

Audit records contain only `timestamp` (RFC3339), `event_type`, `provider`, `model`, `estimated_cost_usd`, `secret_type`, `action_taken`, optional `fallback_model`, and optional `remaining_budget_usd`. Event types are `session_summary`, `budget_trip`, `loop_trip`, `secret_redacted`, `secret_blocked`, `budget_topup`, `model_downgraded`, `shadow_would_block`, `shadow_would_trip`, and `guardrail_blocked`. Request bodies, prompts, source paths, hostnames, and secret values never enter local audit.

## Threat model

kfuse is a local HTTP safety fuse with optional process containment and OS kernel backends. It is not a general-purpose OS sandbox.

It protects against accidental credential egress in inspected outbound JSON and query values, repeated agent retries that burn tokens, spend beyond local session or daily limits, common destructive or evasive shell and file tool calls, credential leakage from the child environment, and Windows process trees that outlive the parent. The kernel backends add filesystem/write confinement on Linux (Landlock) and macOS (Seatbelt), and process containment plus optional Low Integrity writes on Windows.

It does not inspect traffic a client sends outside the kfuse proxy endpoints. The `~/.kfuse/bin` shims cover `claude` and `codex` by default; invoking another agent, calling a binary by absolute path, or using an unshimmed IDE client requires pointing that client's base URL at the daemon or using `kfuse -- <command>` explicitly. `kfuse hook pretooluse` only protects clients that execute the `PreToolUse` hook configured in `~/.claude/settings.json`. The HTTP/HTTPS egress allowlist is an advisory forward proxy that a binary ignoring `HTTP_PROXY`/`HTTPS_PROXY` can bypass; `--no-net` requires kernel network enforcement (Linux Landlock ABI ≥ 4) and is refused on Windows. Static command inspection covers known patterns and fails closed on unparseable commands, but it cannot prove the safety of arbitrary obfuscated code; inline interpreter checks are conservative substring matches, so harmless code containing terms such as `seed` or `wallet` can be denied. Once an agent has read or written a secret locally, kfuse cannot undo that access.

On Windows, Job Objects limit process count and terminate descendants, but they do not provide per-path filesystem allowlists; assignment failure prints a warning and resumes the child without the job. Low Integrity restricts writes to Lower Integrity objects, so `--sandbox enforce` labels only the workspace tree `(OI)(CI)L`: writes inside the project succeed while writes elsewhere stay denied. kfuse refuses to relabel drive roots, Windows system directories, the user's home directory itself, and ancestors of the home directory; project subdirectories under home are allowed. If token creation or process launch is unsupported, kfuse warns and continues with Job Object containment only. On Linux, kernels older than 5.13 warn and continue unless `KFUSE_SANDBOX_REQUIRED=1`; workspaces above 50,000 entries fall back to a whole-workspace grant with a warning. On macOS, `sandbox-exec` applies the generated Seatbelt profile. Workspace guard files (`.claude/settings.json`, `.cursorignore`, `.clineignore`) guide cooperating agents but are not an access-control boundary.

Redaction is a backstop: keep live secrets out of the workspace, avoid storing `.env` files in the project root, and inject values only into the process that needs them. Local state and audit are mode `0600` inside a `0700` directory, and findings, warnings, receipts, and audit records contain type labels and counts only. The daemon binds loopback `127.0.0.1` only, forwards provider authentication headers unchanged, and has no remote access surface.

Optional cloud features are explicit and off by default. `kfuse cloud init`/`join` and `kfuse login` write `~/.kfuse/cloud.json` (mode `0600`, never printed); team alerts carry hostname/device, event type, rule label, and saved USD only, and legacy event uploads carry only the sanitized event fields listed above. Neither path sits on the proxy request path; failures fall back to local caps, local audit, and cached policies.

See [configuration](docs/configuration.md), [clients](docs/clients.md), [architecture](docs/architecture.md), [security](docs/security.md), [sandboxing](docs/sandboxing.md), and [benchmarks](docs/benchmarks.md). License: [MIT](LICENSE) · Contact: [founder@kfuse.dev](mailto:founder@kfuse.dev)
