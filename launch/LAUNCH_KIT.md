# kfuse Launch Kit

## Show HN

**Title**

Show HN: kfuse - a local circuit breaker for $200 AI coding bills

**Post**

I got tired of coding agents failing the same tool call for 20 minutes while
burning tokens, so I built kfuse: a zero-dependency Go proxy that runs on
127.0.0.1 between your agent and Anthropic/OpenAI-compatible APIs.

It does four things locally:

- hard session and daily USD caps, including streaming usage;
- retry-loop detection based on model + tool name + normalized arguments;
- secret redaction/blocking, including workspace `.env` value canaries;
- automatic fallback to a cheaper model at a configurable budget ratio.

There is also a shadow mode that tells you what kfuse would have blocked without
changing a single request. The default install sends no telemetry; opt-in impact
telemetry is aggregate-only and never includes prompts, secrets, paths, models,
or project names.

The client is MIT and free forever for individual developers. The Enterprise
side is a separate control plane for team budgets, leases, SSO/RBAC, audit
exports, and Slack/Teams alerts.

Quickstart:

`brew install sambaram/tap/kfuse`

`kfuse init`

`kfuse run -- claude`

Repo: https://github.com/sambaram/kfuse

I would especially value feedback from people running long agent sessions:
which retry patterns escape the detector, and which scanner false positives are
too aggressive?

## Reddit: r/ClaudeAI

**Title**

I built a local hard-stop for runaway Claude Code spend and retry loops

**Body**

I run Claude Code on large repos and kept seeing two expensive failure modes:
repeated failing tool calls and secrets accidentally copied into a prompt.

kfuse is a small Go proxy on 127.0.0.1 that enforces hard USD caps, detects
failing-tool retry loops, and redacts or blocks known credentials and exact
workspace `.env` values before they leave your machine.

It now also supports:

- model auto-downgrade at 80% of budget;
- shadow mode for zero-risk evaluation;
- custom regex rules in `~/.kfuse/rules`;
- an ASCII receipt and `kfuse share` card.

No hosted account is required. The CLI is MIT and free forever for individual
developers. Telemetry is off unless you explicitly enable it.

```bash
brew install sambaram/tap/kfuse
kfuse init
kfuse run -- claude
```

Repo: https://github.com/sambaram/kfuse

## Reddit: r/cursor

**Title**

A local budget and secret firewall for Cursor, Cline, and OpenAI-compatible agents

**Body**

Cursor and Cline make it easy to create a long agent loop that looks harmless
until you see the bill. kfuse is a local proxy you point the client at:

`http://127.0.0.1:8787/openai/v1`

It enforces session/daily budgets, catches repeated failing tool calls, redacts
or blocks secrets, and can downgrade the requested model when spend crosses a
ratio.

Want to test it without changing behavior? Use shadow mode. kfuse records what
it would have blocked or stopped and keeps every request flowing unchanged.

The Community edition is stdlib Go, MIT, and free forever for individuals.

Repo: https://github.com/sambaram/kfuse

## X / Threads launch thread

**1/4**

AI coding agents rarely fail expensively all at once.

They retry the same failing tool call. Again. Again. Again.

Today I am launching kfuse: a local circuit breaker for AI coding spend.

MIT. stdlib Go. Free forever for individual developers.

**2/4**

kfuse sits on 127.0.0.1 and gives you:

- hard session + daily USD caps
- failing-tool retry detection
- `.env`/secret redaction or blocking
- auto-downgrade at a budget ratio
- zero-risk shadow mode

**3/4**

It also produces a local ASCII receipt:

spend
saved spend
loops broken
secrets redacted/blocked
top models + tools

Then `kfuse share` turns the aggregate numbers into a copy-pasteable impact
card. No prompts or project data included.

**4/4**

Community edition: free forever, MIT, no hosted control plane.

Enterprise: separate control plane for team budgets, leases, SSO/RBAC,
compliance exports, and Slack/Teams alerts.

Try it:

brew install sambaram/tap/kfuse
kfuse init
kfuse run -- claude

https://github.com/sambaram/kfuse

## Cold DM to CTOs / Engineering Managers

Hi [Name] - I’m building kfuse, a local guardrail for AI coding agents. It sets
hard spend caps, breaks retry loops, and prevents secret leaks without proxying
prompts to a vendor service.

We’re looking for 5 design partners for a 14-day Enterprise pilot: centralized
team budgets, local-first quota leases, SSO/RBAC, audit exports, and Slack/Teams
alerts. No migration and no raw prompt collection.

If AI coding spend or secret exposure is on your risk list, I’d value 20
minutes to see whether the pilot is useful.

- [Name], founder, kfuse
