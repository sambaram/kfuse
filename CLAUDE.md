# kfuse — architecture and coding guide

`kfuse` is a local, zero-dependency Go safety fuse for AI coding agents. It
runs a loopback HTTP reverse proxy that scans outbound JSON bodies for
credentials and enforces a real-time USD budget on SSE usage. `kfuse run`
launches a child process behind the proxy; `kfuse serve` exposes the same proxy
on a fixed loopback port for IDE extensions.

## Layout

```text
cmd/kfuse/main.go       CLI parsing, config defaults, exit codes
cmd/kfuse/init.go       kfuse init config creation + OS-tailored snippets
internal/cli/session.go    Shared tracker/scanner/proxy/log wiring
internal/cli/runner.go  Listener, HTTP server, child process, env, signals, summary
internal/cli/serve.go   Fixed-port foreground proxy for IDE extensions
internal/cli/sessionlog.go  ~/.kfuse/latest.log live-alert writer
internal/cli/signals_*  Platform-specific signal notification/forwarding
.goreleaser.yaml        Cross-platform build/archive config
.github/workflows/release.yml  Tag-driven release pipeline
internal/proxy/router.go  /anthropic and /openai route matching + path stripping
internal/proxy/server.go  ReverseProxy, request scanning, SSE body tap, 403/429
internal/scanner/rules.go     Credential regexes + Shannon entropy rule
internal/scanner/allowlist.go Substring/regex allowlist + built-in doc examples
internal/scanner/redactor.go  JSON walker, markers, session-log banners, block/redact result
internal/budget/pricing.go    Model → USD/MTok table (input/output/cache)
internal/budget/tracker.go    Mutex-protected spend counter + SSE usage parser
internal/config/config.go     Defaults + flat-YAML loader
scripts/install.sh          Checksum-verifying release installer (macOS/Linux)
scripts/install_test.sh     Offline installer matrix + local-release checksum tests
demo.tape                   VHS recording of redaction + budget hard stop
scripts/demo-agent/         Deterministic mock agent used only by the tape
```

## Request/response flow

1. `cmd/kfuse` loads `~/.kfuse/config.yaml` (if present). `run` and `serve`
   apply `--budget`, `--mode`, and (serve) `--port` overrides; `init` creates
   the config file.
2. The shared session builds `budget.Tracker`, `scanner.Scanner`, and
   `proxy.Server` with the live-alert log. Runner then binds `127.0.0.1:0` and
   starts `http.Server`.
3. Runner merges `os.Environ()` with overrides for:
   - `ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic`
   - `OPENAI_BASE_URL=http://127.0.0.1:<port>/openai`
   Existing entries for those names are removed first. All other variables are
   preserved.
4. Child stdio is inherited directly. SIGINT/SIGTERM are forwarded on Unix;
   Windows relies on the shared console for Ctrl+C and escalates a second
   signal to kill.
5. On a proxied request:
   - route match + prefix strip;
   - if the breaker is tripped: 429 immediately;
   - scan sensitive URL query values before forwarding;
   - if JSON: read the body, decode all strings, apply rules, append a sanitized
     banner to the session log, then either rewrite the body (redact) or return
     403 (block);
   - set `ContentLength` and `Content-Length` from the exact forwarded body;
   - force `Accept-Encoding: identity` and dispatch to the route's
     `httputil.ReverseProxy` (`FlushInterval: -1`).
6. SSE response bodies are wrapped in `trackedSSEBody`. Each `Read` feeds a
   `budget.StreamParser`; usage deltas are priced and charged. A trip returns
   `budget.ErrBudgetExceeded`, which makes ReverseProxy abort the response.
   The trip banner goes to the session log.
7. Child exit shuts the HTTP server down (3s grace), then a summary (including
   the session-log path) is printed to stderr. Live alerts never touch the
   child's terminal.
8. `kfuse serve` uses the same session on `127.0.0.1:<port>` (default 8787),
   blocks until SIGINT/SIGTERM, prints a startup banner and a serve summary,
   and never launches a child process.

## Invariants — do not break these

1. **Never buffer a complete SSE stream.** The parser may retain only one
   partial line, capped at 1 MiB. Do not use `io.ReadAll` on responses.
2. **Do not delay streamed chunks.** Parse before returning a chunk from the
   body wrapper, but do not wait for a full event/stream. `FlushInterval` must
   stay `-1`; identity encoding is required for inspection.
3. **Never log, persist, or return secret values.** Findings contain only type
   and count. Warnings, error bodies, summaries, and tests must not echo a
   matched credential. Do not write request bodies to disk.
4. **Fail closed.** Malformed JSON gets a raw-text scan. Uninspectable
   compressed request bodies get 415. Scanner errors get 500. Block mode must
   never contact upstream.
5. **Recalculate Content-Length after rewriting.** Setting `r.ContentLength`
   alone is insufficient for every path; update the header as well and clear
   transfer encoding after reading a chunked request.
6. **Admission is checked before forwarding.** Once `Tracker.Tripped()` is true,
   new requests get the exact 429 body in `hardStopJSON`. No additional upstream
   call is allowed. Active SSE readers also consult the global trip flag.
7. **Cumulative usage must not be double-billed.** Anthropic events may repeat
   cache/input counts, and message deltas report cumulative output. The parser
   tracks per-stream high-water marks and charges only positive deltas.
8. **Only loopback exposure.** `run` binds `127.0.0.1:0`; `serve` binds
   `127.0.0.1:<configured port>`. Never bind `0.0.0.0`.
9. **Do not scan authentication headers.** The upstream needs `x-api-key`,
   `Authorization`, etc. Outbound JSON bodies and request URL query parameters
   are in scope; authentication headers are not.
10. **Preserve the child's stdio semantics.** Pass the actual `*os.File`-backed
    stdin/stdout/stderr through to `exec.Cmd`; the locked writer is only for
    kfuse's own messages.
11. **No third-party dependencies.** `go.mod` has no `require` block by design.
12. **Preserve unknown config keys.** Forward compatibility matters more than
    rejecting benign extra keys; invalid values for known keys still fail.
13. **Live alerts stay off the child's terminal.** While the child runs, scanner
    findings, budget trips, proxy failures, and HTTP errors go to
    `~/.kfuse/latest.log`. stderr is reserved for pre-launch notices and the
    post-exit summary so full-screen TUI agents are not corrupted.
14. **Allowlists suppress only matching candidates.** Built-in entries are
    limited to published documentation examples. Empty entries and invalid
    regexes are rejected. Allowlisted matches are left untouched and are not
    counted or reported; non-matching credentials must still be caught.
15. **`kfuse init` never overwrites.** Create the config directory with mode
    `0700` and the file with `O_EXCL` at `0600`. Preserve an existing config and
    reuse its port in the printed snippets.
16. **`serve` is foreground and interrupt-driven.** Do not daemonize or detach.
    Ctrl+C/SIGTERM shuts the HTTP server down and prints the summary.

## Pricing and rules

- Update `internal/budget/pricing.go` when provider rates change. Include the
  verification date and source in the comment. `PriceFor` deliberately returns a
  conservative fallback for unknown models.
- OpenAI cached tokens are a subset of prompt tokens. Normalize to
  `Input = prompt - cached`, `CacheRead = cached`; do not charge cached tokens
  twice.
- Anthropic `input_tokens` excludes cache creation/read tokens; price all three
  separately.
- Add new credential regexes to `Rules` before the generic Bearer rule. If a
  credential is inside an env assignment, earlier rules must claim it so the
  entropy rule does not double-count the placeholder.
- Entropy is character-level Shannon entropy in bits/byte. The env rule ignores
  placeholders, URLs, templates, and values under 12 characters.
- Allowlist entries are case-sensitive substrings, or `re:` regexes, matched
  against the candidate credential before counting. Keep built-in defaults to
  documentation examples only; never allowlist a value that could be a live
  credential.

## Testing

```sh
go test ./...
go test -race ./...
go vet ./...
```

Current coverage is package-level:
- budget: Anthropic/OpenAI usage parsing, cache fields, cumulative dedupe,
  exact boundary, fallback pricing, concurrency.
- scanner: every family, entropy, env values, JSON-escaped multiline values,
  base64 wrapping, URL query values, common source-code false positives,
  block/redact, placeholder dedupe, malformed JSON fallback, warning redaction,
  allowlist defaults/substring/regex/fail-closed validation.
- proxy: prefix stripping, OpenAI `/v1` normalization, content length,
  real-time flush, block before upstream, stream termination + 429,
  allowlisted-fixture passthrough.
- cli: env merge, child env injection, summary, live alerts routed to the
  session log instead of stderr, `serve` loopback lifecycle/banner/summary,
  serve block-before-upstream, invalid ports.
- config: defaults, missing file, flat YAML, allowlist list/repeated-key forms,
  port defaults/validation, invalid values.
- cmd: command routing, `init` config creation/idempotence, OS-tailored
  snippets, invalid `serve` flags without binding.
- scripts: installer dry-run OS/arch matrix, local checksum-verified install,
  and tampered-checksum rejection (`make install-script`).

Add a regression test for every fixed bug. Use `httptest` for proxy tests; never
call real provider APIs in tests.

## Conventions

- Standard library only; wrap errors with context (`fmt.Errorf("...: %w", err)`).
- Use `sync.Mutex` for shared counters; stream parsers are per-response and do
  not need locking.
- Keep user-visible alerts ASCII and free of secret material.
- Do not add ANSI color or TUI features to the v0.1 CLI.
- `main.version` stays a `var` so GoReleaser can inject the tag via ldflags.
  Release builds are CGO-free for darwin/amd64, darwin/arm64, linux/amd64, and
  windows/amd64; the tag workflow gates on `go vet` and `go test -race`.
- Keep documentation in sync with behavior, especially pricing limitations and
  any change to the exact 429 body or injected env variable names.
