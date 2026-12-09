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
- **Secret egress.** Requests can have detected credentials redacted or blocked
  before they leave your machine.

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
`bash -lc`/`sh -c` wrappers. Shell tokenization and path policy are defense in
depth for model-generated tool calls, not a complete shell parser.

## Configuration

kfuse reads the nearest `.kfuse.yaml` from the current directory up to the git
repository root. Values there override `~/.kfuse/config.yaml`; explicit CLI
flags still win.

```yaml
budget: 10.00                  # hard session cap
daily_budget: 25.00            # hard local-day cap; 0 disables
loop_threshold: 5              # repeated failing calls before a hard stop
guardrails: true               # no policy rewriting when false
deny_shell:
  - docker rm
deny_paths:
  - secrets/
```

An empty `deny_shell` uses the built-in destructive shell verbs. An empty
`deny_paths` protects `.github/workflows/`, `.git/`, and `.kfuse.yaml`.

Generate a template with:

```bash
kfuse init --local
```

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
Gemini, OpenRouter, Grok, and custom upstream routes are also supported.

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
