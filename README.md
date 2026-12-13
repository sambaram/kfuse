# kfuse

**Never wake up to a $200 Claude Code bill or a nuked repo.**

kfuse is one local Go binary that puts hard limits and a pre-execution tool
firewall between your coding agent and its provider. It stops runaway spend,
breaks retry loops, catches secrets, and replaces dangerous streamed tool calls
before the agent can execute them.

```bash
brew install sambaram/tap/kfuse
kfuse -- claude
```

No account, daemon, telemetry, or config is required. The zero-config run starts
with a **$10 session cap**. Add a project policy when you want the guardrail
committed beside the code:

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
```

Then run normally:

```bash
kfuse -- claude
kfuse receipt --share   # compact screenshot card
```

<p align="center">
  <img src="./assets/demo.gif" alt="kfuse catching spend and dangerous tool calls" width="900">
</p>

## What It Catches

- **Hard USD caps.** Session and daily budgets are enforced from provider usage,
  including streamed usage events. The tracker charges first and stops on the
  boundary rather than trusting an agent to notice a warning.
- **Retry loops.** Repeated failing commands, tool calls, edits, and equivalent
  payloads trip a local breaker before another paid request goes upstream.
- **Dangerous tool calls.** In enforce mode, kfuse holds each completed
  Anthropic `tool_use` or OpenAI `tool_calls` block for a policy check. Allowed
  blocks are forwarded byte-for-byte. Denied blocks become a normal assistant
  text turn with `end_turn`, so the agent stops cleanly instead of retrying.
  `deny_paths` covers `Read`, `Edit`, `Write`, `MultiEdit`, `Grep`, `Glob`,
  `LS`, and equivalent tools: a direct path, glob, or pattern aimed at a
  protected file is blocked before the client can run it. Broad searches whose
  query hunts for credentials are blocked too, and anything a permitted search
  does return is scrubbed by the redaction pass.
- **Secret egress.** Requests can have detected credentials redacted or blocked
  before they leave your machine. Every string value in the outbound body is
  inspected, so secrets returned by `Read`, `Grep`, or `Bash` are replaced with
  `[REDACTED_BY_KFUSE]` when the tool result is sent to the provider.
- **Accurate pricing for every model.** The complete OpenRouter catalog is
  embedded in the binary and cached at `~/.kfuse/pricing.json`, then refreshed
  at most once a day with no user data. Exact `usage.cost` wins, normalized
  provider/variant IDs match the catalog, brand-new versions inherit their
  longest family rate, and unknown or self-hosted models use a conservative
  fallback instead of `$0.00`.

The tool-call firewall keeps ordinary text streaming zero-latency: `text_delta`
events bypass policy decoding and are forwarded as soon as an SSE line is
complete. Only active tool blocks are held, up to 256 KiB.

## Threat Model

kfuse is an **HTTP-stream pre-execution guard**, not an OS syscall sandbox.

- The guard sees the assistant response before the coding client receives the
  completed tool block. A denied `rm -rf` or a write to `.github/workflows/`
  never reaches the client's executor, including when the agent runs with
  `--dangerously-skip-permissions` or in a headless mode that skips confirmation.
- Repo-local policy travels with the repository. A cloud gateway cannot apply
  this `.kfuse.yaml`, and it sees prompts that kfuse can keep local.
- Tool arguments are inspected in memory. The audit log records only stable rule
  IDs such as `destructive_shell` and `protected_path`; it never records the raw
  command, target path, prompt, request body, or matched secret.
- Shadow mode evaluates and logs the same policy decisions while forwarding the
  original stream unchanged.

This boundary has limits. The agent must use the proxy endpoints kfuse provides.
A tool that is already running can make its own network connection, modify local
state, or bypass the client protocol entirely. kfuse does not constrain kernel
syscalls, containers, SSH sessions, or arbitrary child processes. For hostile
code, use an OS sandbox or disposable VM in addition to kfuse.

The built-in shell parser fails closed for malformed quoting, command
substitution, newlines, `eval`, and denied commands hidden behind
`bash -lc`/`sh -c`, PowerShell `-Command`, or `cmd /c` wrappers. Reads and
searches of a denied path are refused whether they arrive as `cat .env`,
`grep ... .env`, `find ... -delete`, an input/output redirect, or a
`Read`/`Grep`/`Glob`/`LS` tool call. Shell tokenization and path policy are
defense in depth for model-generated tool calls, not a complete shell parser.

## Configuration

kfuse reads the nearest `.kfuse.yaml` from the current directory up to the git
repository root. Values there override `~/.kfuse/config.yaml`; explicit CLI
flags still win.

```yaml
budget: 10.00                  # hard session cap
daily_budget: 25.00            # hard local-day cap; 0 disables
loop_threshold: 5              # repeated failing calls before a hard stop
guardrails: true               # no policy rewriting when false
auto_update_pricing: true      # daily full-catalog refresh; false disables network
offline: false                 # true skips the refresh, keeps embedded + local
webhook_url: ""                # Slack or Discord webhook; empty disables
on_limit: block                # block, or ask for a $5 interactive top-up
night_mode: false              # floor budget at $50, loop_threshold 2, guardrails
                               # on, and force on_limit: block
upstreams:                     # /<alias>/... OpenAI-compatible routes
  my-vllm: http://127.0.0.1:8000
fallback_input_per_1m: 1.00    # unknown-model rate; set with output
fallback_output_per_1m: 3.00
deny_shell:
  - docker rm
deny_paths:
  - secrets/
```

An empty `deny_shell` uses the built-in context-aware destructive checks,
including recursive `rm`, PowerShell `Remove-Item -Recurse`, and CMD
`rd`/`rmdir`/`del /s`; known build/cache directories are allowed while targets
outside the workspace are blocked. An empty
`deny_paths` protects `.github/workflows/`, `.git/`, and `.kfuse.yaml`.

`webhook_url` posts a background alert (5s timeout) for `destructive_shell`,
`protected_path`, `retry_loop`, `budget`, and `daily_budget`. The body works
for Slack (`text`) and Discord (`content`) and includes only the project name,
hostname, rule ID, and USD spent/cap.

`on_limit: ask` applies to an interactive `kfuse -- <command>` session. At the
session cap, kfuse pauses and prompts on stderr:
`Hit session cap ($X/$Y). Press [Enter] to add $5.00 and continue, or 'q' to stop:`

`night_mode: true` raises a positive session budget to at least $50.00, sets
`loop_threshold` to 2, forces `guardrails: true`, and forces `on_limit: block`.
Night mode therefore overrides an `on_limit: ask` from any config file, so an
unattended run (night shift, CI, tmux, or scripted session) hard stops at the
cap instead of waiting on a prompt nobody will answer. An explicit `--budget`
flag still wins.

`kfuse doctor` checks that config files parse, whether port 8787 is free, and
prints `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` with copy-paste setup for
Claude Code, Cursor, and Cline. It also lists every local route, including
`/deepseek`, `/upstream/{host}`, and configured aliases.

```bash
kfuse doctor
kfuse init --list-presets
kfuse init --preset nextjs
kfuse init --preset python-ml
kfuse init --preset strict-prod
kfuse init --local
```

Presets are compiled into the binary from `presets/`. `kfuse receipt --share`
prints session and total spend, estimated savings, threats blocked, secrets
redacted, and an install footer. Cumulative counters live in `~/.kfuse/stats.json`.

`kfuse init --local` writes a commented `.kfuse.yaml` without replacing an existing file.

## Other Ways To Run

Install with Go 1.22 or newer:

```bash
go install github.com/sambaram/kfuse/cmd/kfuse@latest
```

For IDE clients, run the fixed-port proxy:

```bash
kfuse serve --port 8787
```

Point an Anthropic-compatible client at `http://127.0.0.1:8787/anthropic` or an
OpenAI-compatible client at `http://127.0.0.1:8787/openai/v1`. Cline, Cursor,
Gemini, DeepSeek, OpenRouter, Grok, and custom upstream routes are also
supported.

## Any OpenAI-Compatible Provider

`kfuse serve` runs any OpenAI-compatible API through the same budget, retry-loop,
secret-scanning, and tool-call pipeline. No plugin or extra binary is required.

```bash
# DeepSeek has a built-in route
export OPENAI_BASE_URL=http://127.0.0.1:8787/deepseek/v1

# Any other host: /upstream/{host}/{path...}
# localhost and 127.0.0.1 use http://, every other host uses https://
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/api.groq.com/v1
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/api.together.xyz/v1
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/localhost:11434/v1   # Ollama
export OPENAI_BASE_URL=http://127.0.0.1:8787/upstream/127.0.0.1:8000/v1    # vLLM
```

`Authorization` headers, query strings, and the response stream are forwarded
unchanged, and every request is still scanned, loop-checked, and priced.

Dynamic targets are limited to public hosts plus `localhost` and `127.0.0.1`.
Private, link-local, multicast, reserved, and cloud-metadata addresses are
rejected with HTTP 403 before any connection is attempted, and resolved IPs are
re-checked at dial time.

Prefer a stable alias? Register it once in `.kfuse.yaml` or
`~/.kfuse/config.yaml`:

```yaml
upstreams:
  my-vllm: http://127.0.0.1:8000
  groq: https://api.groq.com
```

Then use `http://127.0.0.1:8787/my-vllm/v1` and
`http://127.0.0.1:8787/groq/v1`. An alias may not shadow a built-in route.

Unknown model IDs are never billed at `$0.00`: kfuse applies a conservative
fallback rate and logs one warning per model. Self-hosted models can declare
their own rate:

```yaml
fallback_input_per_1m: 1.00
fallback_output_per_1m: 3.00
```

## Teams & Enterprise

The CLI is local-first, MIT licensed, and complete on its own. For centralized
team policy, org-wide budgets, audit export, and Slack alerts, visit
[kfuse.dev/teams](https://kfuse.dev/teams) or email
[founder@kfuse.dev](mailto:founder@kfuse.dev).

## Development

```bash
go test -race ./...
go build ./...
```

## License

MIT
