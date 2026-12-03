# kfuse

`kfuse` is a local, zero-dependency safety fuse for AI coding agents. Use it to
wrap a terminal agent such as Claude Code (`kfuse run`), or as a foreground
proxy for IDE extensions such as Cline, Roo Code, and Cursor (`kfuse serve`).
It:

- blocks or redacts credentials in outbound JSON bodies and sensitive URL
  query values;
- streams API responses without buffering them;
- prices token usage in real time; and
- hard-stops the session with HTTP 429 once a USD budget is exhausted.

Everything runs on `127.0.0.1`. There is no account, telemetry, or cloud
service, and `kfuse serve` is a foreground process rather than an installed
daemon. `kfuse init` writes `~/.kfuse/config.yaml` once; at runtime, the only
file kfuse writes is a local session log of sanitized live alerts at
`~/.kfuse/latest.log`; request bodies are never persisted.

> **Status:** v0.1 is a developer tool, not a sandbox. It protects a specific
> egress path. It cannot stop an agent from writing a secret to a local file,
> putting a secret in a non-JSON body, or using a non-HTTP egress path.

## Requirements

- Windows, macOS, or Linux
- Go 1.22 or newer to build from source (or a prebuilt binary from Releases)
- An agent/CLI that honors `ANTHROPIC_BASE_URL` and/or `OPENAI_BASE_URL`, or an
  IDE extension with a custom base URL setting

## Quick start

```sh
go build -trimpath -ldflags="-s -w" -o kfuse ./cmd/kfuse

# One-time setup: creates ~/.kfuse/config.yaml and prints copy-paste snippets.
./kfuse init

# Wrap Claude Code with the configured session budget.
./kfuse run -- claude

# Run the foreground proxy for IDE extensions on 127.0.0.1:8787.
./kfuse serve
```

On Windows PowerShell:

```powershell
go build -trimpath -ldflags="-s -w" -o kfuse.exe ./cmd/kfuse
.\kfuse.exe init
.\kfuse.exe run -- claude
.\kfuse.exe serve
```

`kfuse` listens on `127.0.0.1:0` (an ephemeral loopback port), then launches the
child with these two variables added to the inherited environment:

```text
ANTHROPIC_BASE_URL=http://127.0.0.1:<port>/anthropic
OPENAI_BASE_URL=http://127.0.0.1:<port>/openai
```

The child inherits stdin, stdout, stderr, and the rest of the environment.
Live alerts produced while it runs (secret findings, budget trips, proxy
errors) are appended to `~/.kfuse/latest.log` so they never disturb a
full-screen terminal UI such as Claude Code. When the child exits, `kfuse`
prints a summary to stderr with the total estimated spend, breaker state,
secret counts, and the session-log path.

## Background proxy (`kfuse serve`)

`kfuse serve` runs the same proxy without a child process, on a fixed loopback
port, so IDE extensions can keep using it:

```sh
./kfuse serve --port 8787 --budget 5.00 --mode redact
```

```text
Anthropic base URL : http://127.0.0.1:8787/anthropic
OpenAI base URL    : http://127.0.0.1:8787/openai
With /v1           : http://127.0.0.1:8787/openai/v1
```

- **Claude Code**: set `ANTHROPIC_BASE_URL` to the Anthropic endpoint, or keep
  using `kfuse run`.
- **Cline / Roo Code** (VS Code): choose the Anthropic provider with the custom
  base URL above, or OpenAI Compatible with the `/openai/v1` URL.
- **Cursor**: Settings → Models → Override OpenAI Base URL to
  `http://127.0.0.1:8787/openai/v1`.

The port, budget, and mode default to `~/.kfuse/config.yaml` (`port: 8787`).
Press Ctrl+C to stop; kfuse prints the session summary and has already written
sanitized alerts to `~/.kfuse/latest.log`.

## Onboarding (`kfuse init`)

`kfuse init` creates `~/.kfuse/config.yaml` when it does not exist:

```yaml
budget: 5.00
mode: redact
port: 8787
```

It never overwrites an existing config. It then prints copy-pasteable setup
snippets for Claude Code (PowerShell on Windows, `export` on macOS/Linux),
Cline, and Cursor. CLI flags still override config values.

## Secret handling

The scanner decodes outbound JSON and inspects every string key and value,
including sensitive request URL query parameters. It detects:

| Type | Examples / rule |
| --- | --- |
| Anthropic | `sk-ant-...` |
| OpenAI | `sk-...`, `sk-proj-...` |
| AWS | `AKIA...`, `ASIA...` access-key IDs |
| GitHub | `ghp_...`, `gho_...`, `ghu_...`, `ghs_...`, `ghr_...`, `github_pat_...` |
| Stripe | `sk_live_...` |
| Generic bearer | `Bearer <long token>` |
| URL query credential | sensitive query keys such as `access_token=...` |
| `.env` / high entropy | `KEY=<value>` lines with Shannon entropy ≥ 3.5 bits/byte |

`--mode redact` (default) replaces the credential with
`[KFUSE_REDACTED:<TYPE>]` and forwards the request. `--mode block` returns
HTTP 403 and never contacts the upstream. Both modes append a sanitized alert
to the session log (type and count, never the value); nothing is written to the
agent's terminal while it runs.

Known credentials wrapped in base64 are detected by narrowly decoding bounded
candidates and scanning the result. Benign base64 data is left unchanged.

The scanner intentionally does not inspect `Authorization`, `x-api-key`, or
other headers: those must reach the upstream API for authentication. It does
not persist payloads or log secrets to disk. Compressed JSON request bodies are
rejected with HTTP 415 rather than forwarded without inspection.

### Allowlist

Vendor documentation examples are allowed by default, so fixtures such as
`AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE` do not trigger alerts or redaction.
The built-in entries are:

- `AKIAIOSFODNN7EXAMPLE`
- `AKIAI44QH8DHBEXAMPLE`
- `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`

Add your own entries under the `allowlist` key in `~/.kfuse/config.yaml`. Each
entry is a case-sensitive substring of the candidate credential; prefix it with
`re:` to use a regular expression. Repeat the key or use a YAML list:

```yaml
allowlist: AKIAIOSFODNN7EXAMPLE
allowlist: "re:^sk-ant-fixture-[0-9]+$"

allowlist:
  - my-test-token
  - "re:^AKIA[A-Z0-9]*FIXTURE$"
```

Empty entries and invalid regular expressions fail config loading. An
allowlisted match is left untouched and is not counted in findings or the
summary. Add entries narrowly: a broad substring weakens detection.

## Budget enforcement

Anthropic and OpenAI SSE streams are parsed incrementally. The parser understands:

- Anthropic `message_start` and `message_delta` usage, including
  `cache_creation_input_tokens` and `cache_read_input_tokens`;
- OpenAI Chat Completions usage chunks (`prompt_tokens`, `completion_tokens`,
  and `prompt_tokens_details.cached_tokens`); and
- OpenAI Responses API `response.completed` usage.

Prices live in `internal/budget/pricing.go` and are standard first-party
USD/MTok rates verified on 2026-12-03. Unknown model IDs use a conservative
fallback so a new model name cannot silently bypass the fuse.

When cumulative estimated spend reaches or exceeds `--budget`, the active SSE
response is aborted immediately and every later request receives:

```http
HTTP/1.1 429 Too Many Requests
Content-Type: application/json

{"error":{"message":"[KFUSE HARD STOP] Session budget limit exceeded"}}
```

### Cost-model limitations

- Costs are estimates based on the token counts delivered by the provider.
- Non-streaming responses are not parsed for usage in v0.1, so a provider call
  that returns ordinary JSON does not update the budget counter.
- OpenAI Chat Completions only reports streaming usage when the client requests
  it with `stream_options.include_usage=true`. The proxy does not rewrite
  client requests to add that option.
- Batch, fast-mode, data-residency, long-context, provider-specific cloud
  pricing, and 1-hour Anthropic cache writes are not modeled. Anthropic cache
  writes use the 5-minute rate.
- If an unknown model is more expensive than the fallback, the estimate can be
  too low.

Keep `--budget` conservative and treat this as a safety net, not a billing
system.

## Optional config

Create `~/.kfuse/config.yaml` for defaults. The parser is intentionally small:
flat `key: value` lines, full-line `#` comments, and optional quotes.

```yaml
# ~/.kfuse/config.yaml
budget: 2.00
mode: redact
port: 8787
anthropic_upstream: https://api.anthropic.com
openai_upstream: https://api.openai.com
allowlist: AKIAIOSFODNN7EXAMPLE
allowlist: "re:^sk-ant-fixture-[0-9]+$"
```

CLI flags override config values. Upstreams must be absolute `http`/`https`
origin URLs; tests use local `httptest` servers.

## Session log

`~/.kfuse/latest.log` is truncated at each session start and receives every
live alert: secret findings, budget trips, upstream failures, and HTTP server
errors. Alerts contain only the credential type, count, and action; the log
never contains request bodies or secret values. It is created with mode `0600`
inside a `0700` directory.

If the log cannot be opened, kfuse disables live alerts rather than writing them
to the child's terminal, and reports the reason in the final summary. The
summary itself is always printed to stderr after the child exits or `serve`
stops.

## Routing

| Local path | Upstream |
| --- | --- |
| `/anthropic/...` | `https://api.anthropic.com/...` |
| `/openai/...` | `https://api.openai.com/...` |

The local prefix is stripped. Because OpenAI clients vary in whether their base
URL includes `/v1`, both `/openai/v1/chat/completions` and
`/openai/chat/completions` are accepted; known unversioned OpenAI service paths
are normalized to their `/v1/...` form. Other paths are forwarded as stripped.

The proxy requests identity encoding and uses `FlushInterval: -1`, so SSE
chunks reach the agent immediately. It never buffers a complete SSE response.

## Development

```sh
make build            # bin/kfuse
make test             # go test -count=1 ./...
make test-race        # race detector; supported platforms/toolchains only
make vet              # go vet ./...
make install          # go install ./cmd/kfuse
```

Or directly:

```sh
go test ./...
go vet ./...
go build -trimpath -ldflags="-s -w" ./cmd/kfuse
```

## Releases

Pushing a tag such as `v0.1.0` triggers `.github/workflows/release.yml`. The
workflow runs `go vet ./...` and `go test -race ./...`, then GoReleaser builds
`darwin/amd64`, `darwin/arm64`, `linux/amd64`, and `windows/amd64` binaries
(CGO disabled), packages them with checksums, and publishes a GitHub Release.
The version is injected via ldflags, so no source edit is needed for a release.

See [CLAUDE.md](CLAUDE.md) for the architecture and invariants.

## License

Copyright 2026 Sam.

Licensed under the [Apache License, Version 2.0](LICENSE). You may not use
this project except in compliance with the License. You may obtain a copy of
the License at

```text
http://www.apache.org/licenses/LICENSE-2.0
```

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
License for the specific language governing permissions and limitations under
the License.
