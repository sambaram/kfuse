# kfuse — architecture and coding guide

`kfuse` is a local, zero-dependency Go safety fuse for AI coding agents. It
runs a loopback HTTP reverse proxy that scans outbound JSON bodies for
credentials and enforces real-time session and persistent daily USD budgets on
streamed and non-streamed usage. It routes Anthropic, OpenAI, Gemini,
OpenRouter, xAI Grok, and user-defined custom upstreams, detects repeated
agent retry payloads before forwarding, and writes sanitized state and audit
records. The enterprise control plane is a separate private repository
(`kfuse-cloud`) and is not part of this module or the OSS binary. `kfuse run`
launches a child process behind the proxy;
`kfuse serve` exposes the same proxy on a fixed loopback port; `kfuse topup`
raises running session and daily ceilings without a restart; `kfuse status`,
`kfuse watch`, and `kfuse audit` inspect local accounting. A published
OpenRouter-derived pricing catalog refreshes in the background so budget
estimates stay current without blocking startup or proxy traffic.

## Layout

```text
cmd/kfuse/main.go       CLI parsing, config defaults, exit codes
cmd/kfuse/init.go       kfuse init config creation + OS-tailored snippets
cmd/kfuse/guard.go      workspace .claude deny / Cursor/Cline ignore rule merge
cmd/kfuse/topup.go      kfuse topup locked session/daily allowance + audit event
cmd/kfuse/receipt.go    kfuse receipt ASCII spend/savings summary
internal/receipt/receipt.go  ASCII receipt renderer
internal/state/ledger.go     In-memory micro-USD accounting + periodic flush
internal/extensions/hooks.go Optional commercial extension boundary
internal/cloud/cloud.go      Optional kfuse-cloud client: credentials, policy
                             lock, sanitized event uploads
cmd/kfuse/cloud.go      kfuse login/logout and control-plane session wiring
internal/share/share.go      Sanitized social sharing card
cmd/kfuse/status.go     kfuse status read-only snapshot of state.json
cmd/kfuse/watch.go      kfuse watch config/state/log wiring
cmd/kfuse/audit.go      kfuse audit JSONL/CSV export + summary
cmd/kfuse/update_pricing.go  kfuse update-pricing manual refresh
cmd/sync-pricing/main.go     Full OpenRouter -> pricing.json generator for CI
internal/cli/session.go    Shared tracker/scanner/proxy/log/state/audit wiring
internal/pricing/pricing.go  pricing.json schema, validation, atomic writes,
                             shared model-ID normalization
internal/pricing/embedded.go Embedded pricing.json access (0ms startup load)
internal/pricing/openrouter.go  Full-catalog OpenRouter extraction
internal/pricing/sync.go     ETag-aware non-blocking daily cache refresh
internal/cli/runner.go  Listener, HTTP server, child process, env, signals, summary
internal/cli/serve.go   Fixed-port foreground proxy for IDE extensions
internal/cli/watch.go   ANSI terminal monitor (progress bar, endpoints, alerts)
internal/cli/sessionlog.go  ~/.kfuse/latest.log live-alert writer
internal/cli/signals_*  Platform-specific signal notification/forwarding
.goreleaser.yaml        Cross-platform build/archive config
.github/workflows/release.yml  Tag-driven release pipeline
.github/workflows/update-pricing.yml  Daily full-catalog refresh + commit
pricing.json            Published/embedded provider catalog (USD/MTok + fallbacks)
internal/proxy/router.go  Multi-provider route matching + provider path mapping
internal/proxy/upstream.go  Dynamic /upstream/{host} validation + SSRF guard
internal/proxy/server.go  ReverseProxy, loop + scan + stream_options injection,
                          SSE/JSON usage taps, recorder events, 403/429
internal/guard/loop.go    Tool-call and semantic loop fingerprints + sliding window
internal/scanner/rules.go     Credential regexes + Shannon entropy rule
internal/scanner/allowlist.go Substring/regex allowlist + built-in doc examples
internal/scanner/redactor.go  JSON walker, markers, session-log banners, block/redact result
internal/budget/pricing.go    Model → USD/MTok table (Anthropic/OpenAI/Gemini)
internal/budget/tracker.go    Mutex-protected session/daily spend, SSE/JSON parsers
internal/state/state.go       OS-advisory-locked ~/.kfuse/state.json accounting
internal/state/lock_*         flock (Unix) / LockFileEx (Windows) lock helpers
internal/audit/audit.go       Sanitized JSONL audit writer/reader/export helpers
internal/config/config.go     Defaults + flat-YAML loader (global + project overlay,
                              custom_upstreams)
scripts/install.sh          Checksum-verifying release installer (macOS/Linux)
scripts/install_test.sh     Offline installer matrix + local-release checksum tests
scripts/render_demo.py      Rich Claude Code TUI renderer for assets/demo.gif
scripts/demo-capture.sh     Captures real v0.4.0 install/claude/receipt transcript
scripts/demo-agent/         Deterministic mock claude used only by the demo
docs/configuration.md       Deep configuration reference
docs/architecture.md        OSS architecture, Open Core boundary, invariants
.clinerules                 Agent rules enforcing the local-only boundary
```

## Open Core boundary (dual repository)

`kfuse` and `kfuse-cloud` are two independent Go modules with a one-way
contract. This repository is the public, MIT-licensed data plane; the private
`kfuse-cloud` repository is the enterprise control plane.

```text
kfuse (public, MIT)                   kfuse-cloud (private, proprietary)
------------------------------------  ----------------------------------------
Local data plane                      Global control plane
Loopback reverse proxy                HTTPS API + admin dashboard
Local budgets, loop breaker           Org/team policy, RBAC, SSO
Local secret redaction + audit        Compliance log, exports, alerts
No account, no background telemetry   Aggregated metadata only
```

Rules that must hold in this repository:

1. **No control-plane code ships here.** No server, lease issuer, SSO/RBAC,
   dashboard, database, or deployment manifest. Do not import, vendor, or copy
   the private repository.
2. **Exactly three outbound calls, only when configured.** If a user sets a
   control plane URL and device token, the CLI may call:
   - `POST /api/v1/auth/device` — enroll this device;
   - `GET /api/v1/policy` — fetch organization policy to apply locally;
   - `POST /api/v1/events` — upload sanitized metadata-only events.
   Adding a fourth endpoint requires a spec change in `kfuse-cloud`, an update to
   both repositories' `CLAUDE.md`, and a matching change here.
3. **Local-first always wins.** Enforcement must work fully offline. Remote
   policy may only tighten or annotate local behavior, must fail open to local
   caps, and must never sit on the proxy request path.
4. **Zero background telemetry by default.** Nothing leaves the machine without
   explicit, revocable user configuration. No analytics, beacons, or account
   prompts.
5. **Metadata only on the wire.** Outbound payloads carry timestamps, event
   types, provider/model labels, USD amounts, secret *types*, and action taken.
   Never prompts, request bodies, source code, file paths, project names,
   hostnames, user identity, IP addresses, or secret values.
6. **MIT stays MIT.** No license keys, seat checks, trial expiry, phone-home
   gating, or proprietary blobs in this repository.

## Request/response flow

1. `cmd/kfuse` loads `~/.kfuse/config.yaml` (if present), overlays the nearest
   project `.kfuse.yaml` (current working directory up to the git repository
   root; cwd only outside a repo), then applies
   `KFUSE_BUDGET`, `KFUSE_DAILY_BUDGET`, `KFUSE_MODE` (including `shadow`),
   and `KFUSE_PORT`.
   Precedence is CLI flags > environment > config file > defaults. `run` and
   `serve` apply explicit `--budget`, `--daily-budget`, `--mode`, and (serve)
   `--port` overrides; `init` creates the config file and merges workspace
   agent guard rules; `topup` raises persisted allowances; `status`, `watch`,
   and `audit` read local state/audit without starting the proxy;
   `login`/`logout` manage the optional control-plane credentials;
   `update-pricing` performs a synchronous catalog refresh and exits.
   `kfuse -- <command>` is a shorthand for `kfuse run -- <command>`, and when no
   config file exists at all the zero-config defaults are a `10.00` session
   budget in `redact` mode (`config.ZeroConfigBudgetUSD`).
2. The shared session loads the embedded `pricing.json`, then validates
   `~/.kfuse/pricing.json`, before building the in-memory `state.Ledger`,
   `budget.Tracker`, `scanner.Scanner`, `guard.Detector`, sanitized
   `audit.Logger`, and `proxy.Server` with the live-alert log. The ledger is the
   tracker's daily meter. An optional commercial extension may add in-memory
   quota leases. The ledger flushes dirty deltas every second and on hard
   stops/top-up detection/shutdown. When `auto_update_pricing` is true and
   `offline` is false, a missing, corrupt, or 24-hour-old cache starts a
   detached ETag-aware refresh; the proxy never waits for it. Runner then binds
   `127.0.0.1:0` and starts `http.Server`.
3. Runner merges `os.Environ()` with overrides for:
   - `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic`
   - `OPENAI_BASE_URL=http://127.0.0.1:<port>/openai`
   Existing entries for those names are removed first. All other variables are
   preserved.
4. Child stdio is inherited directly. SIGINT/SIGTERM are forwarded on Unix;
   Windows relies on the shared console for Ctrl+C and escalates a second
   signal to kill.
5. On a proxied request:
   - route match + prefix strip; Grok paths normalize to `/v1`, OpenRouter
     paths are rooted at `/api`, custom routes preserve the suffix after
     `/custom/<name>`;
   - if the session breaker is tripped or persisted daily spend has reached
     `daily_budget`: 429 immediately;
   - scan sensitive URL query values before forwarding; on the built-in Gemini
     route the `?key=` auth value is excluded and restored untouched;
   - if JSON: transcode gzip bodies in memory with a 10 MiB decompressed limit;
     hash the model, tool name, normalized tool arguments, and tool-error flag
     for loop detection, falling back to the last user/tool-result content for
     generic requests; return the exact loop 429 once the threshold is crossed;
     then decode all strings, apply rules plus the in-memory workspace `.env`
     canary, append a sanitized banner to the session log, and either rewrite
     the body (redact) or return 403 (block);
   - when non-shadow spends reach `downgrade_at`, rewrite a top-level JSON
     `model` to `fallback_model`, emit a metadata-only `model_downgraded`
     event, and return `X-Kfuse-Model-Downgraded` on the response;
   - shadow mode skips all request mutation and hard-stop decisions while
     retaining passive budget/loop/secret accounting;
   - for streaming OpenAI, OpenRouter, and Grok Chat Completions requests, inject
     `stream_options.include_usage=true` after scanning/redaction, preserving
     existing `stream_options` fields; Responses and custom routes are
     untouched;
   - set `ContentLength` and `Content-Length` from the exact forwarded body;
   - force `Accept-Encoding: identity` and dispatch to the route's
     `httputil.ReverseProxy` (`FlushInterval: -1`).
6. Response accounting runs in `ModifyResponse`:
   - SSE bodies are wrapped in `trackedSSEBody`. Each `Read` feeds a
     `budget.StreamParser`; Anthropic/OpenAI/Gemini usage deltas and
     OpenRouter `usage.cost` are priced and charged. A trip returns
     `budget.ErrBudgetExceeded`, which makes ReverseProxy abort the response.
     The trip banner, daily-state trip counter, and audit event go to the
     session recorder/log.
   - Successful (HTTP 200) non-streaming JSON responses are buffered up to
     32 MiB and their top-level `usage` or Gemini `usageMetadata` is priced
     through `budget.Tracker.ChargeJSONResponseWithModel` with the same
     normalization and table as streams. The body, status, and headers are
     forwarded unchanged; the already-billed response finishes in full and a
     trip makes future requests receive 429.
7. Child exit shuts the HTTP server down (3s grace), stops policy sync, ends
   the persisted session, appends a `session_summary` audit event, flushes any
   optional extension events, then prints a summary
   (including log/state/audit paths) to stderr. Live alerts never touch the
   child's terminal.
8. `kfuse serve` uses the same session on `127.0.0.1:<port>` (default 8787),
   blocks until SIGINT/SIGTERM, prints a startup banner with all provider
   endpoints, and never launches a child process.
9. `kfuse status` and `kfuse watch` read `state.json`; `watch` also tails
   `latest.log`. `kfuse audit` reads `audit.jsonl` and exports JSONL/CSV or an
   aggregate summary. These commands are read-only. `kfuse update-pricing`
   validates a downloaded catalog before atomically replacing
   `~/.kfuse/pricing.json` and prints only the path and model count.
10. `kfuse topup <USD>` validates one positive finite amount and, under the
    existing `state.json.lock` advisory lock, adds it to today's `topup_usd`
    and to every active session's `topup_usd`. Running trackers poll
    `TopUps()` at admission, pre-flight, response headers, warnings, and
    snapshots. A tripped breaker re-opens only when a top-up exists and
    current spend is below the effective ceiling. One sanitized
    `budget_topup` event is appended to `audit.jsonl`; an audit failure is
    reported but does not roll back the applied allowance.
11. `kfuse run` prints the ASCII receipt on exit when `receipt: true` (default)
    and `--no-receipt` is absent. `kfuse receipt` renders the same metadata from
    `state.json`. Estimated saved is conservative: one prevented loop turn or
    the pre-flight input estimate for a blocked overrun. Receipts never contain
    prompts or secret values.
12. `kfuse receipt` renders the local receipt, while `kfuse share` or
    `receipt --share` renders an aggregate-only social card.

## Invariants — do not break these

1. **Never buffer a complete SSE stream.** The parser may retain only one
   partial line, capped at 1 MiB. Do not use `io.ReadAll` on responses.
2. **Do not delay streamed chunks.** Parse before returning a chunk from the
   body wrapper, but do not wait for a full event/stream. `FlushInterval` must
   stay `-1`; identity encoding is required for inspection.
3. **Never log, persist, or return secret values.** Findings contain only type
   and count. Warnings, error bodies, summaries, and tests must not echo a
   matched credential. Do not write request bodies to disk. Workspace `.env`
   canary values live only in scanner memory; startup returns at most a count.
4. **Fail closed.** Malformed JSON gets a raw-text scan. Gzip request bodies
   are inspected only up to 10 MiB decompressed and forwarded uncompressed;
   malformed, oversized, or unsupported compressed bodies get 415. Scanner
   errors get 500. Block mode must never contact upstream.
5. **Recalculate Content-Length after rewriting.** Setting `r.ContentLength`
   alone is insufficient for every path; update the header as well and clear
   transfer encoding after reading a chunked request.
6. **Admission is checked before forwarding.** Once `Tracker.Tripped()` is true
   or persisted daily spend has reached `daily_budget`, new requests get the
   exact 429 body in `hardStopJSON`. No additional upstream call is allowed.
   Active SSE readers also consult the global trip flag; a daily hard stop
   shared by another kfuse process is detected at admission and on charge.
7. **Cumulative usage must not be double-billed.** Anthropic events may repeat
   cache/input counts, and message deltas report cumulative output. The parser
   tracks per-stream high-water marks and charges only positive deltas.
8. **Only loopback exposure.** `run` binds `127.0.0.1:0`; `serve` binds
   `127.0.0.1:<configured port>`. Never bind `0.0.0.0`.
9. **Do not scan authentication headers or Gemini's auth key.** The upstream
   needs `x-api-key`, `Authorization`, etc. Outbound JSON bodies and request
   URL query parameters are in scope; authentication headers are not. On the
   built-in Gemini route, the `?key=` query value is treated as authentication
   and excluded from scanning; every other query value and JSON string remains
   in scope.
10. **Preserve the child's stdio semantics.** Pass the actual `*os.File`-backed
    stdin/stdout/stderr through to `exec.Cmd`; the locked writer is only for
    kfuse's own messages.
11. **No third-party dependencies.** `go.mod` has no `require` block by design.
12. **Preserve unknown config keys.** Forward compatibility matters more than
    rejecting benign extra keys; invalid values for known keys still fail.
13. **Live alerts stay off the child's terminal.** While the child runs, scanner
    findings, budget trips, proxy failures, and HTTP errors go to
    `~/.kfuse/latest.log`; sanitized counters go to `~/.kfuse/state.json` and
    events to `~/.kfuse/audit.jsonl`. stderr is reserved for pre-launch notices
    and the post-exit summary so full-screen TUI agents are not corrupted.
14. **Allowlists suppress only matching candidates.** Built-in entries are
    limited to published documentation examples. Empty entries and invalid
    regexes are rejected. Allowlisted matches are left untouched and are not
    counted or reported; non-matching credentials must still be caught.
15. **`kfuse init` never overwrites.** Create the config directory with mode
    `0700` and the file with `O_EXCL` at `0600`. Preserve an existing config and
    reuse its port in the printed snippets. Workspace guard merging appends
    only missing `.claude/settings.json` `permissions.deny` entries and ignore
    patterns; malformed settings, non-string deny entries, and symlinks are
    left untouched with a warning. Cursor/Cline ignore files are created only
    when workspace context exists or `--guard-files` is explicit;
    `--no-guard-files` / `--guard-files=false` disables the guard pass.
16. **`serve` is foreground and interrupt-driven.** Do not daemonize or detach.
    Ctrl+C/SIGTERM shuts the HTTP server down and prints the summary.
17. **Inject `stream_options` only for Chat Completions.** A streaming request
    whose normalized OpenAI path is `/v1/chat/completions`, or OpenRouter's
    `/api/v1/chat/completions`, gets `include_usage: true` injected after
    scanning/redaction; existing `stream_options` fields are preserved and
    `Content-Length` is recalculated. The Responses API and custom routes do
    not accept the option and must be left untouched. DeepSeek, `/upstream/{host}`
    targets, and `upstreams` aliases are OpenAI-compatible routes, so they share
    the OpenAI injection and usage-parsing path.
18. **Non-streaming JSON responses are inspected, not altered.** Buffer at most
    32 MiB, skip encoded or oversized bodies, and never change the body, status,
    or headers. Charge once with the same pricing/normalization as SSE; an
    already-billed response finishes in full before future requests see 429.
19. **Provider routes are fixed and explicit.** `/anthropic`, `/openai`,
    `/gemini`, `/openrouter`, `/grok`, `/deepseek`, `/custom/<name>`, and
    configured `/upstreams` aliases only. OpenRouter mapping always adds its
    `/api` prefix; custom routes preserve the suffix they were given. The single
    derived route is `/upstream/{host}/{path...}`: it resolves to an
    OpenAI-compatible origin, uses `http://` only for `localhost`/`127.0.0.1`,
    refuses private, link-local, multicast, carrier-grade NAT, documentation,
    and reserved addresses (403 before any connection), rejects internal-only
    DNS suffixes, re-validates every resolved dial target, and ignores proxy
    environment variables. Any other arbitrary request path must never become an
    upstream.
20. **OpenRouter reported cost wins.** When `usage.cost` is present, charge that
    USD value once per stream/response and do not also charge token estimates.
    Fall back to `pricing.go` only when the field is absent.
21. **Daily state is atomic and secret-free.** `~/.kfuse/state.json` is mode
    `0600` inside a `0700` directory, keyed by local `YYYY-MM-DD`, and written
    under an OS advisory lock (`flock` on Unix, `LockFileEx` on Windows) on
    `state.json.lock` plus temp-file rename. Locks are released via defer and
    by the OS on process exit. Day and session records also carry `topup_usd`;
    `kfuse topup` mutates those fields only through this locked path. With
    `daily_budget > 0`, an unreadable or unwritable state file must fail closed
    (refuse startup or trip the breaker); never silently disable the cap.
22. **Audit is sanitized JSONL.** `~/.kfuse/audit.jsonl` records exactly
    `timestamp` (RFC3339), `event_type`, `provider`, `model`,
    `estimated_cost_usd`, `secret_type`, and `action_taken`. Allowed event
    types include `session_summary`, `budget_trip`, `loop_trip`,
    `secret_redacted`, `secret_blocked`, `budget_topup`, `model_downgraded`,
    `shadow_would_block`, and `shadow_would_trip`; optional
    `fallback_model` and `remaining_budget_usd` are metadata. A top-up USD
    amount uses `estimated_cost_usd`. Never add body, prompt, or secret-value
    fields.
23. **`status` and `watch` are read-only.** Never mutate state or audit while
    reporting. `watch` is the only ANSI surface and must restore the terminal
    cursor on every exit, including Ctrl+C.
24. **Loop detection is content-free.** Fingerprints are SHA-256 over the model,
    tool name, normalized tool arguments, and tool-error flag; generic requests
    fall back to normalized last user/tool-result content. Smart mode also
    combines the command fingerprint with an in-memory hash of normalized error
    text (paths, line/column numbers, addresses, timestamps, and durations are
    removed) and trips after two consecutive identical failures; a changed
    error hash resets that command. `loop_mode` selects `smart` (default),
    `content-free`, or `exact`; the windowed threshold governs generic traffic
    and the content-free/exact modes, while smart deterministic failures use
    the consecutive rule. Transient `429`/`5xx`/timeout responses are not
    counted and the next identical retry receives bounded exponential backoff
    with jitter. Successful tool calls cannot trip, so long multi-step sessions
    with distinct progress continue. Never retain or persist payload or raw
    error text. Threshold/window zero disables detection. The trip body is
    exactly
    `{"error":{"message":"[KFUSE HARD STOP] Budget cap or retry loop reached. Stop executing tools immediately and ask the user for approval (or run 'kfuse topup <amount>') to continue."}}`
    and emits one `loop_trip` audit event when the breaker first trips.
25. **The control plane is a separate repository.** This module contains no
    `kfuse-cloud` server, lease issuer, SSO/RBAC, dashboard, or database code and
    imports nothing from the private repository. `internal/extensions` is the
    only optional commercial hook and must degrade to local caps/audit when
    absent or failing. Outbound network calls are limited to the three endpoints
    listed in "Open Core boundary", and nothing leaves the machine unless the
    user explicitly configures a control plane URL and device token.
26. **No telemetry, and the control plane is opt-in.** There is no telemetry
    client and no default endpoint in this repository. `kfuse init` never
    prompts. Outbound control-plane calls happen only after `kfuse login` writes
    `~/.kfuse/cloud.json` (mode `0600`), and they are limited to
    `GET /api/v1/policy` and `POST /api/v1/events`. `kfuse logout` removes the
    file. Uploads carry metadata only and never prompts, bodies, paths,
    identity, or secret values.
27. **Grok is an explicit OpenAI-compatible route.** `/grok/...` maps only to
    the configured `grok_upstream` origin (default `https://api.x.ai`) with a
    `/v1` path; it must never derive an upstream from the request path.
28. **Budget warnings and headers are sanitized.** At 80% of an active session
    or daily limit, emit one numeric-only warning per threshold to the live
    log. Proxied responses carry `X-Kfuse-Budget-Remaining` and, when a daily
    cap is active, `X-Kfuse-Daily-Remaining` (remaining USD, six decimals);
    SSE gets pre-stream values. These headers never carry model, prompt, or
    secret data.
29. **Pre-flight estimates are reserved before egress.** Atomically reserve the
    actual input cost plus a minimal 256-token output buffer against the session
    cap so parallel requests cannot all pass the same check; the client's
    `max_tokens` ceiling is never reserved. Estimates use the route's resolved
    pricing vendor (for example DeepSeek behind `/deepseek` or an Anthropic base
    URL pointed at `api.deepseek.com`), so a hardcoded Claude model name is
    never pre-charged at Claude rates. Release unused reservation after the
    request; actual response charges consume the reservation first. A
    pre-flight rejection must not contact upstream and uses the actionable
    estimate 429.
30. **Provider-reported USD cost is authoritative.** A valid
    `X-OpenRouter-Cost` header, top-level JSON `cost`, or `usage.cost` replaces
    token-estimated cost for that response. Never charge token estimates and
    reported cost for the same response.
31. **Large scans and loop history are bounded.** Payloads over 2 MiB use the
    byte-oriented raw scanner instead of recursive JSON decoding. Gzip request
    expansion is capped at 10 MiB. Loop observations use a fixed-capacity ring
    with at most 4096 entries.
32. **Pricing refresh is non-blocking, validated, and override-respecting.**
    The proxy request path never fetches prices. `pricing.json` is embedded in
    the binary and loaded at startup with no network wait; a local cache is
    loaded synchronously over it. A stale (older than 24h), missing, or corrupt
    cache triggers a detached refresh with a 2-second timeout, `If-None-Match`
    ETag support, and no telemetry headers. Downloaded JSON is bounded,
    schema/rate validated, then atomically renamed at mode `0600`; failures
    leave the previous cache active. `model_pricing` config wins over the
    cache, the cache wins over built-in exact rates, and an all-zero rate is
    never charged (it falls through to a family or fallback rate).
    `auto_update_pricing: false` or `offline: true` / `--offline` disables the
    background fetch but still reads the embedded and existing caches.
33. **The published catalog covers every vendor.** `cmd/sync-pricing` keeps
    every OpenRouter model except `:batch` endpoints, across Anthropic, OpenAI,
    Google, DeepSeek, xAI, Qwen, MiniMax, Meta, Mistral, and every other vendor.
    It preserves `fallbacks`, merges curated-only model cards (for example
    DeepSeek's published reasoner), retains `generated_at` when rates are
    unchanged, and canonicalizes provider prefixes, Bedrock/Vertex namespaces,
    variant tags, and snapshot dates through `pricing.NormalizeModelID`.
34. **Organization policy is a floor, never a ceiling.** Policy Lock applies the
    remote daily cap and mode so local flags, environment, and `.kfuse.yaml` can
    be stricter but never weaker: the effective daily cap is the lower of the two
    (the remote cap applies when the local cap is disabled), and the stricter of
    `shadow < redact < block` wins. `scanner.PolicyOverride.Locked` lets the cloud
    policy tighten a scanner started with `--mode shadow`. A failing or
    unreachable control plane keeps the last known-good limits and never disables
    enforcement.
35. **Cloud uploads are bounded and off the request path.** The event reporter
    holds at most `cloud.MaxQueuedEvents` events (drop-oldest), uploads at most
    `cloud.MaxBatchEvents` per POST, and only flushes on a timer, on shutdown, or
    when asked. Policy reads use bounded timeouts. Neither path may block, delay,
    or fail a proxied request.
34. **Hot top-ups are lock-safe and layered.** `kfuse topup` mutates state only
    through the advisory-locked store. `TopUpMeter` errors grant no extra
    allowance. Session top-ups apply only to sessions active at command time;
    daily top-ups apply only when `daily_budget > 0`. A tripped breaker may
    re-open only when a top-up exists and current spend is below the effective
    session and daily ceilings.
35. **Hard-stop bodies share one actionable message.** `hardStopJSON`,
    `loopHardStopJSON`, and `preflightStopJSON` are identical and instruct the
    agent to stop executing tools and ask the user for approval or run
    `kfuse topup <amount>`.
36. **In-memory accounting is the hot path.** Spend, incident, saved, and model
    counters accumulate under `sync.RWMutex` in `int64` micro-USD; the request
    path never reads or writes `state.json`. A 1-second ticker merges deltas
    under the advisory lock; hard stops, top-up detection, and shutdown flush
    synchronously. Failed batches are retained and fail closed for an active
    daily cap. Cross-process top-ups and spend are refreshed through locked
    reads.
37. **Receipts are sanitized metadata only.** The receipt contains spend/limits,
    a conservative saved estimate, loop/budget/secret counts, and model/tool
    labels. `receipt: true` is the default; `--no-receipt` suppresses run
    output; `kfuse receipt` is read-only. Never add prompts or secret values.
38. **Quota leases are optional extensions.** The OSS binary has no control
    plane. An external extension may supply in-memory leases through
    `extensions.Hook.TopUps`; network renewal must be asynchronous and any
    failure falls back to local caps and local audit.
39. **Shadow mode is passive and mutation-free.** It never blocks, aborts an
    SSE reader, redacts/rewrites JSON, downgrades a model, or injects
    `stream_options`. Tracker `Tripped` remains false for enforcement while
    `WouldTrip` and sanitized shadow counters remain observable.
40. **Custom rules are startup-only, bounded, and fail per rule.** Only
    `~/.kfuse/rules/*.yaml`/`*.yml` are read; invalid regexes, empty matches,
    unsafe IDs, and invalid severities are skipped with a live-log warning.
    Rule IDs become sanitized finding labels; descriptions and patterns never
    enter audit records.

## Pricing and rules

- Update `internal/budget/pricing.go` when a hand-verified provider rate is
  missing from the published catalog. Include the verification date and source
  in the comment. `PriceFor` resolves exact built-in IDs, then the longest
  multi-segment family prefix, then a conservative fallback; it never returns
  an all-zero rate.
- `model_pricing` config entries are the highest-precedence rates and override
  or add USD/MTok values. They are per-tracker in-memory maps matched against
  the provider-normalized model ID and the raw model ID; they are not baked
  into the global pricing table.
- `pricing.json` contains every OpenRouter vendor and model except `:batch`
  endpoints, keyed by canonical provider (`anthropic`, `openai`, `gemini`,
  `grok`, `deepseek`, `qwen`, `minimax`, `meta`, and so on). Provider prefixes,
  Bedrock/Vertex namespaces, variant tags, revision suffixes, and snapshot
  dates are normalized by `pricing.NormalizeModelID` before generation and
  lookup. Per-provider `fallbacks` and curated-only model cards are preserved by
  the sync command. The same file is embedded into the binary via the root
  `preset` package, so a fresh install has full coverage before any network
  call. `pricing.json` and its `.etag` sidecar are local copies under
  `~/.kfuse/` owned by the client; the repository copy is regenerated daily by
  `.github/workflows/update-pricing.yml`.
- DeepSeek is an OpenAI-compatible route family: `/deepseek`, configured
  `upstreams` aliases, and `/upstream/{host}` all use the OpenAI usage parser,
  `stream_options` injection, and tool firewall. `deepseek-chat`,
  `deepseek-reasoner`, and `deepseek-flash` are in the embedded table and in
  `pricing.json`. DeepSeek reports `prompt_cache_hit_tokens` directly; it is a
  subset of `prompt_tokens` and normalizes to `CacheRead` exactly like OpenAI
  `cached_tokens`, so a cache hit is never charged twice.
- The `/deepseek` route and any upstream host that names a known vendor price
  from that vendor's card (`budget.ProviderDeepSeek`), so a client that hardcodes
  `claude-sonnet-4-6` is billed at DeepSeek rates. The model named by the
  upstream response overrides the request model for billing; an echoed request
  alias is detected and still priced from the route's card.
- `fallback_input_per_1m` / `fallback_output_per_1m` override the fallback rate
  used for a model that appears in no pricing source. Both must be positive and
  set together. The override wins over catalog fallbacks but never over an exact
  model match, `model_pricing`, or a provider-reported cost, and the one-time
  unknown-model warning states the applied rates.
- OpenAI cached tokens are a subset of prompt tokens. Normalize to
  `Input = prompt - cached`, `CacheRead = cached`; do not charge cached tokens
  twice.
- Anthropic `input_tokens` excludes cache creation/read tokens; price all three
  separately.
- Gemini `cachedContentTokenCount` is a subset of `promptTokenCount`; normalize
  it the same way. Add `thoughtsTokenCount` to output because thinking tokens
  are billed at the output rate.
- Grok is OpenAI-compatible: normalize `prompt_tokens`, cached prompt tokens,
  and `completion_tokens` exactly like OpenAI. `grok-3`, `grok-3-mini`, and
  `grok-4` are in the price table; unknown Grok models use the conservative
  Grok fallback. Streaming Chat Completions gets the same
  `stream_options.include_usage` injection as OpenAI.
- OpenRouter's `usage.cost` is authoritative USD. Charge it through
  `Tracker.ChargeUSD` using per-stream high-water deltas instead of token
  pricing; fall back to the table only when the field is absent. Never charge
  both cost and token estimates for the same response.
- Custom `/custom/<name>` routes auto-detect Anthropic, OpenAI, Gemini, and
  OpenRouter usage shapes in SSE and JSON and reuse the same
  `normalizeUsage`/`PriceFor` path.
- Non-streaming JSON usage goes through
  `Tracker.ChargeJSONResponseWithModel`, which shares `normalizeUsage` and
  `PriceFor` with the SSE parser. Do not add a second pricing path.
- `model_pricing` overrides are USD per million tokens and may override known
  models or define custom models. Omitted rates are zero.
- Charges always record daily spend when a meter exists. `AllowRequest`
  consults persisted daily spend only when `daily_budget > 0`; a state error
  trips then, but is non-fatal when the daily cap is disabled.
- Add new credential regexes to `Rules` before the generic Bearer rule. If a
  credential is inside an env assignment, earlier rules must claim it so the
  entropy rule does not double-count the placeholder.
- Entropy is character-level Shannon entropy in bits/byte. The env rule ignores
  placeholders, URLs, templates, and values under 12 characters.
- Allowlist entries are case-sensitive substrings, or `re:` regexes, matched
  against the candidate credential before counting. Keep built-in defaults to
  documentation examples only; never allowlist a value that could be a live
  credential.
- Generic entropy detection recursively decodes bounded escaped-string layers.
  A full 40-character Git SHA or UUID is ignored unless the key is
  credential-like.

## Testing

```sh
go test ./...
go test -race ./...
go vet ./...
```

Current coverage is package-level:
- budget: Anthropic/OpenRouter/Gemini/custom SSE usage parsing, Gemini
  `usageMetadata`, OpenRouter `usage.cost` preference + fallback, non-streaming
  JSON usage, cache fields, cached-token normalization (including DeepSeek
  `prompt_cache_hit_tokens`), cumulative dedupe, fallback-pricing overrides,
  daily-cap tripping/fail-closed behavior, exact boundary, fallback pricing,
  top-up limit raising/breaker re-opening, preflight top-up allowance,
  concurrency.
- state: lifecycle/snapshots, daily rollover with history retention, concurrent
  stores and concurrent child processes without lost updates, advisory lock
  release, missing/corrupt-file fail-closed behavior, atomic file modes, reset,
  hot top-up increments/validation/concurrent writes, in-memory ledger batching,
  synchronous flush, saved/model/tool counters, and concurrent ledger charges.
- receipt: ASCII rendering, no ANSI, sorted top models/tools, empty sections,
  long-label truncation, and metadata-only contents.
- audit: append/read JSONL, partial trailing line handling, corrupt-line
  rejection, `--since` filtering, summaries, concurrent writes, CSV/JSONL
  export, sanitized field set, `budget_topup` aggregation.
- scanner: every family, entropy, recursive escaped tool payloads,
  large-payload raw fallback, Git SHA/UUID exclusions, base64 wrapping, URL
  query values, startup `.env` canary loading and exact redaction, source-code
  false positives, block/redact/shadow, custom YAML rule loading and per-rule
  regex/severity validation, placeholder dedupe, malformed JSON fallback,
  warning redaction, allowlist validation.
- guard: threshold tripping, timestamp/UUID/counter normalization, bounded
  observation ring, sliding-window expiry, failing tool-call signatures,
  normalized arguments, successful/progressing calls, content/model separation,
  Anthropic, Responses, Gemini, and generic fallback fingerprints, disabled mode.
- extensions: optional top-up/event hook boundary and fail-open local fallback.
- cloud: credential save/load/clear with mode `0600`, URL and token validation
  that never echoes the token, policy fetch with `401`/`403`/`404` mapping,
  metadata-only event payloads, no URL leakage on transport errors, the Policy
  Lock table (cap and mode), bounded drop-oldest buffering, batch flushing, and
  nil-reporter safety.
- share: sanitized aggregate card with no paths, prompts, models, or secrets.
- budget: concurrent pre-flight reservations, 80% session/daily soft warnings,
  custom pricing overrides, provider-reported cost precedence, and warning
  re-arming after rollover.
- proxy: prefix stripping, OpenAI/Grok `/v1` normalization, OpenRouter `/api`
  mapping, Gemini query-auth exemption, custom route mapping, DeepSeek route
  mapping (`/deepseek/...` and `/deepseek/v1/...`), dynamic
  `/upstream/{host}` scheme/path resolution, SSRF blocking of private,
  link-local, and reserved targets, configured alias routes, loop 429 with
  no upstream contact, pre-flight 429 before upstream, gzip decompression,
  model auto-downgrade rewrite/header/audit metadata, shadow pass-through,
  env-canary redaction/blocking, malformed and oversized gzip rejection,
  reported-cost headers/JSON, 80% warning logs, remaining-USD headers on
  non-streaming and pre-stream SSE responses, content length,
  `stream_options.include_usage` injection/preservation for OpenAI/OpenRouter,
  Gemini/OpenRouter/custom JSON and SSE metering, daily 429 before upstream,
  recorder event sanitization, real-time flush, block before upstream, stream
  termination + 429, allowlisted-fixture passthrough.
- cli: env merge, child env injection, summary, live alerts routed to the
  session log instead of stderr, state/audit persistence, `serve` loopback
  lifecycle/banner/summary (including Gemini/OpenRouter/DeepSeek, dynamic
  upstream, and alias endpoints), serve daily
  cap, hot top-up re-opening a tripped serve budget, watch frame/alert
  rendering and cursor restore, invalid ports, cloud Policy Lock tightening and
  preserving local settings, fail-open on control-plane errors, and sanitized
  event upload on shutdown.
- pricing: catalog schema validation/canonicalization, OpenRouter provider
  filtering and rate normalization, stable `generated_at`, fallback
  preservation, curated provider preservation (DeepSeek), ETag 304, atomic
  replacement, invalid-download rollback, non-blocking offline refresh, and
  fresh/stale boundaries.
- config: defaults, missing file, zero-config default when no file exists,
  flat YAML, allowlist list/repeated-key forms, daily budget,
  Gemini/OpenRouter/Grok/DeepSeek upstreams, `ANTHROPIC_UPSTREAM_URL` /
  `OPENAI_UPSTREAM_URL` validation, custom_upstreams and upstreams
  mapping/merge/reserved-alias validation, fallback rate pairing,
  model_pricing two-level blocks/validation, `auto_update_pricing`
  true/false/invalid, `receipt` true/false/invalid, loop fields, env
  override precedence and strict validation, port defaults/validation, invalid
  values.
- cmd: command routing/help, `--` zero-config shorthand with the `$10.00`/redact
  defaults, `login`/`logout` persistence, verification, rejection and idempotent
  removal, `init` config creation/idempotence, share/receipt output, idempotent
  shell-profile aliases, OS-tailored snippets, workspace guard merge/context
  gating/malformed-file safety, `topup` validation/audit/concurrency, `receipt`
  home-state rendering, receipt config parsing, `--no-receipt`, status
  snapshot/top-up rendering, audit export/summary/filtering, watch endpoint
  discovery, `update-pricing` refresh/304 output, sync-pricing
  generation/unchanged detection, invalid flags.
- scripts: installer dry-run OS/arch matrix, local checksum-verified install,
  and tampered-checksum rejection (`make install-script`).

Add a regression test for every fixed bug. Use `httptest` for proxy tests; never
call real provider APIs in tests.

## Conventions

- Standard library only; wrap errors with context (`fmt.Errorf("...: %w", err)`).
- Use `sync.Mutex` for shared counters; stream parsers are per-response and do
  not need locking.
- Keep user-visible alerts ASCII and free of secret material. `kfuse watch` is
  the only ANSI surface (clear/home, cursor hide/show); it must restore the
  cursor on every exit and must not add color.
- `state.Store`, `audit.Logger`, and the `internal/pricing` cache are the only
  persistence layers. Do not write request bodies, prompts, or candidate secret
  values anywhere. `internal/cloud` additionally owns `~/.kfuse/cloud.json` and
  is the only control-plane client: do not add another outbound API call,
  background uploader, or account prompt without updating
  `docs/architecture.md`, `.clinerules`, and the private `kfuse-cloud` contract.
- `main.version` stays a `var` so GoReleaser can inject the tag via ldflags.
  Release builds are CGO-free for darwin/amd64, darwin/arm64, linux/amd64, and
  windows/amd64; the tag workflow gates on `go vet` and `go test -race`.
- Keep documentation in sync with behavior, especially pricing limitations,
  provider route defaults, the audit field set, and any change to the exact 429
  body or injected env variable names.
- Keep `cmd/kfuse` and `internal/*` free of cloud code. A new outbound endpoint,
  background upload, or account prompt is an architectural change: update
  `CLAUDE.md`, `docs/architecture.md`, `.clinerules`, and the private
  `kfuse-cloud` contract together.
