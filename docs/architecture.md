# Architecture

kfuse Community Edition is a zero-dependency Go process. It starts a loopback
HTTP reverse proxy, inspects outbound requests, and accounts for provider usage
without buffering complete SSE streams.

## Open Core boundary

The MIT repository builds exactly one release binary:

```text
cmd/kfuse -> kfuse
```

This repository is the data plane only. The enterprise control plane
(`kfuse-cloud`) is a separate private repository with its own Go module,
database, dashboard, and deployment lifecycle. No control-plane server, lease
issuer, SSO/RBAC, or dashboard ships from here, and this module never imports
the private repository.

### Client to control-plane contract

The only network dependency in the product is optional and explicit. Nothing is
sent until the user runs `kfuse login --cloud-url URL --token TOKEN`, which stores
credentials in `~/.kfuse/cloud.json` (mode 0600). Device tokens are issued by the
organization through the control plane's admin surface; the CLI never enrolls
itself.

After login the CLI implements two of the three contract endpoints:

| Method | Path | Purpose | CLI support |
| --- | --- | --- | --- |
| `GET` | `/api/v1/policy` | Organization policy, applied as a local floor | `kfuse login`, session startup, and a periodic refresh |
| `POST` | `/api/v1/events` | Sanitized, metadata-only audit events | background batch reporter |
| `POST` | `/api/v1/auth/device` | Device enrollment (server-owned) | not called by the CLI |

Invariants of that contract:

- Nothing is sent until the user configures it: no default endpoint, no implicit
  enrollment, and no background telemetry.
- No call sits on the proxy request path. Remote policy refreshes in the
  background, and an unreachable or failing control plane falls back to the local
  caps and the local audit log.
- **Policy Lock.** A remote daily cap and mode are applied as a floor: local
  flags, environment, or `.kfuse.yaml` may make enforcement stricter, never
  weaker. `scanner.PolicyOverride.Locked` lets the cloud policy tighten even a
  scanner started with `--mode shadow`.
- Uploads are metadata only: timestamps, event types, provider and model labels,
  USD amounts, secret *types*, and action taken. Prompts, request or response
  bodies, source code, file paths, project names, hostnames, user identity, and
  secret values never leave the machine.

The OSS client exposes a narrow extension contract in
`internal/extensions/hooks.go`:

```go
type Hook interface {
    TopUps() (sessionUSD, dailyUSD float64, err error)
    Record(Event)
    Close() error
}
```

`extensions.Config` also gives the hook two safe host callbacks: `Spend()` for
in-memory utilization and `ApplyPolicy()` for sanitized organization policy.
A private build registers a `Factory` from an `init` function:

```go
func init() { extensions.Register(NewEnterpriseHook) }
```

The OSS binary registers nothing, so `extensions.New` returns `(nil, nil)` and
core enforcement continues. Core enforcement remains in the OSS module. A
missing or failing extension falls back to local caps and local audit.

A private build that reuses `internal/extensions` must live under the
`github.com/sambaram/kfuse/...` import prefix so the Go toolchain permits the
internal import, then add a build-tagged blank import file under `cmd/kfuse`:

```go
//go:build enterprise

package main

import _ "github.com/sambaram/kfuse/enterprise/runtime"
```

That private build is never published and is not part of the release pipeline in
this repository. The control plane itself is a separate service; it does not
link into the client.

## Request pipeline

1. Match one of the fixed provider routes, a configured `upstreams` alias, or a
   validated dynamic `/upstream/{host}` target.
2. Check local session/daily admission.
3. Inspect JSON and gzip request bodies with bounded memory.
4. Run loop detection before egress.
5. Apply built-in rules, workspace `.env` canaries, and custom rules.
6. Block, redact, or pass through according to mode.
7. Rewrite the model at the downgrade threshold when configured.
8. Reserve actual input cost plus a minimal 256-token output buffer, priced
   against the route's vendor card (never the `max_tokens` ceiling).
9. Recalculate body length and dispatch through `httputil.ReverseProxy`.

`FlushInterval` remains `-1`. Request inspection completes before upstream
contact; no full response stream is inspected before forwarding.

## Distinguishing local 429 from upstream 429

- **Upstream 429 (provider rate limit):** forwarded unchanged from Anthropic/OpenAI
  (provider headers, JSON error body, request-id). kfuse treats it as transient:
  it rolls it out of loop counts (`Complete`) and applies jittered backoff
  instead of tripping.
- **Local 429 (kfuse guard):** generated on `127.0.0.1` before dialing upstream
  (no provider request-id). Fires a local rule (budget cap or loop tripwire) and
  appears in `~/.kfuse/latest.log`, `kfuse watch`, `audit.jsonl`, and bumps
  `LoopsCut` / `BlockedRuns` in `stats.json`.

Local stops also carry `X-Kfuse-Blocked: kfuse_loop_breaker` or
`X-Kfuse-Blocked: kfuse_budget_breaker` plus a provider-shaped JSON error body
whose `type` (Anthropic) or `error.type` (OpenAI-compatible) is the same breaker
name. The body starts with `[KFUSE HARD STOP]` and says the 429 is a local
guardrail, not an upstream rate limit.

## Shadow mode

Shadow mode changes the enforcement policy, not the scanner implementation.

- `Tracker.Tripped()` is false for enforcement.
- `Tracker.WouldTrip()` still reports hypothetical budget exhaustion.
- Scanner findings are counted without mutation.
- Loop detections are counted without returning 429.
- Model downgrade and `stream_options` injection are disabled.
- SSE readers return bytes unchanged and are never aborted by shadow checks.

Saved-spend estimates count provider spend after a simulated stop. They are
conservative and are not corrections to provider invoices.

## Streaming accounting

SSE bodies are wrapped in a reader that parses only the chunk currently passing
through. It retains at most one partial line, capped at 1 MiB.

Supported usage shapes:

- Anthropic Messages token usage;
- OpenAI Chat Completions and Responses token usage;
- Gemini `usageMetadata`;
- OpenRouter reported `usage.cost`;
- custom gateways using any of the above.

Token events are charged as positive deltas. Provider-reported USD cost is
authoritative and is never combined with token estimates for the same response.

The model named by the upstream response always wins over the client payload.
A client such as Claude Code that hardcodes `claude-sonnet-4-6` while routed to
`/deepseek` is billed from DeepSeek's card once the response reports
`deepseek-chat`; the request model is used only when the response omits one.
Reasoning tokens are parsed from `completion_tokens_details.reasoning_tokens`
and are never billed twice: they stay inside `completion_tokens` when that count
already includes them.

## Non-streaming accounting

Successful JSON responses are buffered only for usage inspection, with a 32 MiB
cap. The response body, status, and headers are forwarded unchanged. Oversized
or encoded responses are not billed locally.

## State and audit

`state.Ledger` keeps spend, saved estimates, loop counts, secret counts, model
costs, and tool-loop counts in memory. A ticker merges dirty deltas into
`state.json` under an OS advisory lock; shutdown, hard stops, and top-up
detection flush synchronously.

`audit.jsonl` is append-only JSONL. Events contain metadata only:

```text
timestamp
event_type
provider
model
estimated_cost_usd
secret_type
action_taken
fallback_model
remaining_budget_usd
```

No request body, prompt, project path, hostname, user identity, or secret value
enters local audit.

## Secret scanning

The scanner walks decoded JSON strings. For bodies above 2 MiB it uses a
byte-oriented fallback. Detection can recursively inspect bounded escaped
strings and narrowly decoded base64.

Custom YAML rules compile at startup. Invalid regexes, empty-match expressions,
invalid severities, and unsafe IDs are skipped individually with sanitized
warnings.

## Loop detection

Loop fingerprints are content-free SHA-256 hashes. Exact mode hashes:

```text
model + tool name + normalized arguments + tool-error flag
```

The default `smart` mode reduces shell commands to the executable and primary
subcommand with flags and their values stripped, so `pytest`, `pytest -v`, and
`pytest --tb=short` share one retry signature. It also normalizes tool error
text (stripping paths, line/column numbers, memory addresses, timestamps, and
durations), hashes it in memory, and combines it with the command fingerprint.
Two consecutive identical failures trip; a changed error hash resets the
command's counter. File edit/write tools keep the exact primary hash and add a
secondary `tool name + file path` signature that trips after eight edits to
the same file inside 15 minutes. A successful command does not clear it.

`429`, `5xx`, and network-timeout responses are completed as transient: their
observations are removed from the counters and the next identical retry gets
bounded exponential backoff with deterministic jitter. `content-free` mode
keeps command-only signatures; `exact` mode hashes full normalized arguments.

Generic requests fall back to the last user/tool-result content. A bounded ring
stores at most 4096 observations. Payload text is never retained after
fingerprinting.

## Pricing

Every provider model is covered by a four-step resolver: an exact provider
`usage.cost`, a normalized catalog match (provider prefixes, variant tags,
Bedrock/Vertex namespaces, and snapshot dates stripped), a longest-family-prefix
match for brand-new versions, and finally a conservative fallback that is never
`$0.00`.

Rates are vendor-scoped. `/deepseek`, and any route whose configured upstream
host names a known vendor (for example `ANTHROPIC_UPSTREAM_URL=https://api.deepseek.com/anthropic`),
price from that vendor's card, so an Anthropic model alias is never billed at
Claude rates. OpenRouter, custom gateways, and OpenAI-compatible aliases remain
multi-vendor and search the whole catalog.

The full OpenRouter catalog is embedded into the binary, loaded synchronously
from `~/.kfuse/pricing.json` when present, and refreshed in the background at
most once a day. Refreshes are ETag-aware, non-blocking, bounded to two seconds,
and never run on the proxy request path. `offline: true` and `--offline` keep
using the embedded and local catalogs without any network call.

## Control plane and telemetry

`kfuse login` stores `~/.kfuse/cloud.json` (mode 0600) and enables two optional
behaviors, both off the proxy request path:

1. **Policy Lock.** `GET /api/v1/policy` runs once at startup (bounded by
   `cloud.StartupPolicyTimeout`) and then every `cloud.PolicyRefreshInterval`.
   The returned `daily_budget_usd` and `mode` are applied as a floor, so local
   flags and project config may be stricter but never weaker. A slow, failing, or
   unauthorized control plane logs one warning and leaves local enforcement
   untouched.
2. **Metadata-only reporting.** Sanitized events enter a bounded, drop-oldest
   queue (`cloud.MaxQueuedEvents`) and a background reporter uploads them in
   batches of at most `cloud.MaxBatchEvents`. Shutdown makes one bounded flush
   attempt; ingestion never blocks a request.

There is no telemetry client in this repository and no default endpoint. Without
`kfuse login` the CLI never contacts a control plane, and `kfuse init` never
prompts for anything. The only other background request is the documented
daily `auto_update_pricing` catalog fetch, which is read-only and can be
disabled in config or with `offline: true` / `--offline`.

## Security invariants

- Loopback binding only: `127.0.0.1`.
- No third-party Go modules.
- No secret values in logs or audit.
- Fail closed on uninspectable protected request bodies.
- Authentication headers and Gemini's `?key=` are excluded from scanning.
- Content lengths are recalculated after every rewrite.
- Control-plane failures fail open to local enforcement.

## Development

```bash
go vet ./...
go test -race ./...
go build -trimpath ./cmd/kfuse

# real-kernel sandbox proof (WSL or a Linux host)
sh scripts/verify-linux.sh ./bin/kfuse-linux
```

Release builds are `CGO_ENABLED=0` for linux/amd64, linux/arm64, darwin/amd64, and darwin/arm64.
