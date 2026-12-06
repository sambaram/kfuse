# Architecture

kfuse Community Edition is a zero-dependency Go process. It starts a loopback
HTTP reverse proxy, inspects outbound requests, and accounts for provider usage
without buffering complete SSE streams.

## Open-core boundary

The MIT repository builds exactly one release binary:

```text
cmd/kfuse -> kfuse
```

Enterprise control-plane prototypes are archived under `enterprise-archive/`.
That directory is a separate Go module and is excluded from OSS build, test,
vet, and release workflows.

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
An Enterprise build registers a `Factory` from an `init` function:

```go
func init() { extensions.Register(NewEnterpriseHook) }
```

The OSS binary registers nothing, so `extensions.New` returns `(nil, nil)` and
core enforcement continues. Core enforcement remains in the OSS module. A
missing or failing extension falls back to local caps and local audit.

The private build should live under the `github.com/sambaram/kfuse/...` import
prefix (for example `github.com/sambaram/kfuse/enterprise`) so it can import
`internal/extensions`, then add a build-tagged blank import file under
`cmd/kfuse`:

```go
//go:build enterprise

package main

import _ "github.com/sambaram/kfuse/enterprise/runtime"
```

## Request pipeline

1. Match one of the fixed provider routes.
2. Check local session/daily admission.
3. Inspect JSON and gzip request bodies with bounded memory.
4. Run loop detection before egress.
5. Apply built-in rules, workspace `.env` canaries, and custom rules.
6. Block, redact, or pass through according to mode.
7. Rewrite the model at the downgrade threshold when configured.
8. Reserve estimated input cost.
9. Recalculate body length and dispatch through `httputil.ReverseProxy`.

`FlushInterval` remains `-1`. Request inspection completes before upstream
contact; no full response stream is inspected before forwarding.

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
secondary `tool name + file path` signature that trips after more than five
edits to the same file inside the window without a successful command in
between.

`429`, `5xx`, and network-timeout responses are completed as transient: their
observations are removed from the counters and the next identical retry gets
bounded exponential backoff with deterministic jitter. `content-free` mode
keeps command-only signatures; `exact` mode hashes full normalized arguments.

Generic requests fall back to the last user/tool-result content. A bounded ring
stores at most 4096 observations. Payload text is never retained after
fingerprinting.

## Pricing

The built-in catalog is conservative. A validated `pricing.json` cache may
override it, and user `model_pricing` overrides take precedence.

Background refreshes are ETag-aware, non-blocking, bounded, and never run on the
proxy request path.

## Telemetry

Opt-in telemetry is isolated in `internal/telemetry`. It sends aggregate impact
totals with a one-second timeout after proxy work is complete. It never reads
state files or receipt text and cannot carry project/model/prompt data.

## Security invariants

- Loopback binding only: `127.0.0.1`.
- No third-party Go modules.
- No secret values in logs or audit.
- Fail closed on uninspectable protected request bodies.
- Authentication headers and Gemini's `?key=` are excluded from scanning.
- Content lengths are recalculated after every rewrite.
- Enterprise failures fail open to local enforcement.
