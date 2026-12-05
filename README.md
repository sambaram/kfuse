# kfuse

### Never wake up to a $200 Claude Code bill.

kfuse is a local-first safety fuse for AI coding agents. It sits on
`127.0.0.1`, enforces hard USD budgets, stops repeated failing tool calls, and
redacts or blocks secrets before requests reach a provider.

No daemon. No hosted control plane. No API keys sent to kfuse.

```bash
brew install sambaram/tap/kfuse
kfuse init
kfuse run -- claude
```

Point Cline, Cursor, or any Anthropic/OpenAI-compatible client at
`http://127.0.0.1:8787` with `kfuse serve`.

## What it protects

| Risk | Community Edition behavior |
| --- | --- |
| Runaway spend | Session and daily USD caps with preflight reservations |
| Provider bill shock | Streaming and JSON usage accounting with budget headers |
| Secret leakage | `.env` canaries, known credential patterns, custom rules |
| Retry loops | Smart, content-free fingerprints of failing tool calls and repeated file edits |
| Cost cliffs | Auto-downgrade to a cheaper model at a budget ratio |
| Policy changes | Shadow dry-run before enabling enforcement |
| "Did it help?" | Local status, audit summaries, ASCII receipts, and share cards |

All protection decisions happen locally. kfuse does not forward prompts or
secrets to a control plane.

## Retry loops

Loop detection is content-free and on by default. In `smart` mode, shell
commands are fingerprinted by executable and primary subcommand with flags and
their values stripped, so `pytest`, `pytest -v`, and `pytest --tb=short` share
one retry signature while `npm test`, `go build`, `git push`, and `cargo check`
stay distinct. Editing the same file more than five times in the window without
a successful command in between also trips the breaker. Set `loop_mode: exact`
in `~/.kfuse/config.yaml` to restore byte-identical argument matching.

## Community vs Enterprise

| | **Community Edition** | **Enterprise Edition** |
| --- | --- | --- |
| Price | **Free forever for individual developers** | Paid team/company license |
| License | MIT | Commercial |
| Local budgets, loops, secrets | Yes | Yes |
| Auto-downgrade and shadow mode | Yes | Yes |
| Receipts, audit, share command | Yes | Yes |
| Centralized team budgets | — | Shared quotas and local-first leases |
| SSO / RBAC | — | Organization identity and roles |
| Compliance exports | — | SOC 2 / ISO 27001 audit exports |
| Slack / Teams alerts | — | Managed routing and retention |

The Community CLI is complete on its own. Enterprise is a separate control
plane and never required for individual use.

## The five commands you need

```bash
kfuse init                              # config + workspace secret guards
kfuse run --budget 5.00 -- claude       # protect one agent session
kfuse serve --port 8787                 # protect IDE clients
kfuse status                            # local spend and incidents
kfuse share                             # sanitized impact card
```

Useful additions:

```bash
kfuse run --daily-budget 20 -- claude
kfuse run --downgrade-at 0.80 --fallback-model claude-haiku-4-5 -- claude
kfuse run --shadow -- claude
kfuse receipt
```

## Install

macOS / Linux:

```bash
curl -fsSL https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.sh | sh
```

Windows PowerShell:

```powershell
$install = irm https://raw.githubusercontent.com/sambaram/kfuse/main/scripts/install.ps1
& ([scriptblock]::Create($install)) -Version v0.1.8
```

Or build from source:

```bash
go install github.com/sambaram/kfuse/cmd/kfuse@latest
```

Requires Go 1.22+ only when building from source.

## Privacy

- Local budget, scanner, loop, and receipt data stay under `~/.kfuse/`.
- Audit records contain metadata only.
- Telemetry is **off by default**. During first-time `kfuse init`, pressing
  Enter keeps it off.
- Opt-in impact telemetry sends only aggregate saved USD, loop/secret counts,
  and a coarse agent family. It never sends prompts, secrets, paths, hostnames,
  model names, project names, or user identity.

## Documentation

- [Configuration reference](docs/configuration.md)
- [Architecture and invariants](docs/architecture.md)
- [Security model](docs/security.md)
- [Report a vulnerability](SECURITY.md)
- [Contributing](CONTRIBUTING.md)

## License

MIT. See [LICENSE](LICENSE).
