# Security model

kfuse is a local-first Zero-Trust Credential Broker, Outbound DLP Engine, and
Unified Flight Recorder on `127.0.0.1`. Give AI agents autonomy, not root
access. It cannot stop a credential that the agent has already read or written.

## Four-layer defense in depth

1. **Virtual-key broker.** Local agents present `kfuse_vk_` keys to the
   loopback proxy. Real provider keys stay in locked daemon memory
   (`mlock` on Linux and macOS, `VirtualLock` on Windows). Default install
   stays developer-friendly. `--preset strict-prod` requires virtual keys.
2. **Outbound DLP and SSE inspection.** Request JSON is scanned before
   upstream contact. Streaming responses use one assembler. Text deltas fail
   safe. Tool invocations fail closed.
3. **Signed policy lease.** `team-policy.yaml` version `0.5.0` carries
   `org_id`, `lease_expires_at`, `fail_open`, `allowed_tools`,
   `blocked_commands`, and a base64 ed25519 `signature`. A bad signature, or
   an expired lease with `fail_open: false`, locks the proxy into DENY_ALL
   and records `POLICY_TAMPER_OR_EXPIRED`. Unsigned v0.4.2 caches still merge
   when `fail_open` is true.
4. **Tamper-evident flight recorder.** `~/.kfuse/audit-queue.jsonl` is an
   append-only hash chain. `kfuse report --team` reports VERIFIED or BROKEN.

## Threat model

| Threat | Control | Residual risk |
| --- | --- | --- |
| Agent reads a live provider key from the environment | Virtual keys in strict-prod; env scrubbing | Default install still forwards env keys |
| Secret split across SSE chunks | Overlap-window stream redaction | A secret never loaded as a canary can be missed |
| Malformed tool frame | Fail-closed assembler abort | Text deltas with minor JSON errors still pass |
| Tampered team policy | ed25519 verify on load and refresh | Unsigned fail-open caches remain usable for solo installs |
| Audit log edit | SHA-256 hash chain | Local admin can still delete the whole file |
| Direct provider call that skips 127.0.0.1 | PATH shims and doctor bypass checks | Statically linked clients that ignore base URLs |

## OS containment matrix

| Platform | Containment | What it does not do |
| --- | --- | --- |
| Linux | Landlock on kernel >= 5.13 | Older kernels warn and continue unless `KFUSE_SANDBOX_REQUIRED=1` |
| macOS | Seatbelt | Does not replace outbound DLP |
| Windows | Job Object process limits; optional Low Integrity writes | Job Objects and Low Integrity do not block `.env` reads at kernel level |

## What is inspected

- Outbound JSON request bodies, including gzip bodies up to a 10 MiB
  decompressed limit.
- Sensitive URL query values.
- Built-in credential families, high-entropy `.env` assignments, workspace
  `.env` canaries, custom rules, and narrowly decoded base64/escaped layers.

Every string value in an outbound request is in scope, including `tool_result`
content returned by `Read`, `Grep`, `Glob`, `LS`, and `Bash`. A credential in a
tool result is replaced with `[REDACTED_BY_KFUSE]` before the next request is
forwarded, so an agent cannot leak a file indirectly after a read or search.

Authentication headers are deliberately not scanned: the upstream needs
`x-api-key`, `Authorization`, and similar headers. On the built-in Gemini
route, the `?key=` query value is treated as authentication and excluded;
every other query value and JSON string remains in scope.

## Upstream targeting

The built-in, alias, and custom routes use origins from configuration. The one
route that derives its origin from the request is `/upstream/{host}`:

- the host segment must be a DNS name, an IPv4 literal, or `localhost`, with an
  optional numeric port;
- `localhost` and `127.0.0.1` use plain HTTP; every other host uses HTTPS;
- loopback addresses other than `127.0.0.1`, private, link-local, multicast,
  carrier-grade NAT, documentation, and reserved ranges are refused with HTTP
  403 before any connection is attempted;
- internal-only DNS suffixes (`.localhost`, `.local`, `.internal`,
  `.home.arpa`) are refused; use an `upstreams` alias for those;
- every resolved dial target is re-validated, so a public DNS name cannot reach
  a private address, and proxy environment variables are ignored for dynamic
  targets.

Configured `upstreams` aliases are operator-controlled and may point at a
private address on purpose.

## Fail-closed behavior

- Malformed or uninspectable compressed request bodies receive HTTP 415.
- Chat and completion endpoints require `application/json`; a non-JSON body is
  rejected with HTTP 415 before any secret scan, loop check, or pre-flight
  pricing could be bypassed.
- Uncompressed JSON request bodies over 32 MiB receive HTTP 413 instead of
  being buffered without a bound.
- Scanner errors receive HTTP 500 and the request is not forwarded.
- Block mode never contacts upstream.
- A streaming tool block above 256 KiB is discarded and replaced with the inspection-limit text denial before the client receives an executable call.
- A daily budget that cannot be persisted trips the breaker instead of silently
  disabling the cap.
- A missing or failing Enterprise extension falls back to local enforcement.

## Secrets in logs and state

Findings, warnings, audit records, receipts, and share cards contain type
labels and counts only. Request bodies, prompts, candidate values, hostnames,
paths, and project names are never written by the OSS client. `state.json` and
`audit.jsonl` are mode `0600` inside a `0700` directory; state writes use an OS
advisory lock and atomic rename.

Redaction is a backstop. Keep live secrets out of the workspace, avoid storing
`.env` files in the project root, and inject values only into the process that
needs them. Workspace guard files (`.claude/settings.json`, `.cursorignore`,
`.clineignore`) guide cooperating agents but are not an access-control
boundary. The proxy-side `deny_paths` firewall covers file reads, searches,
edits, writes, and shell commands, and it removes secrets from tool results on
the way back out.

## Loop and budget enforcement

Loop fingerprints are content-free SHA-256 hashes over the model, tool name,
normalized arguments, and, in smart mode, an in-memory normalized error hash.
Raw tool output is inspected only long enough to normalize and hash it; it is
never written to state, audit, receipts, or logs. Transient `429`/`5xx`/timeout
failures are not counted toward the breaker. Budget admission, pre-flight
reservations, and daily caps are enforced locally even when a kfuse-cloud
control plane is unreachable.

## No telemetry, optional control plane

The client contains **no telemetry and no default endpoint**. Nothing is sent
anywhere unless the user runs `kfuse login --cloud-url URL --token TOKEN`, which
stores credentials in `~/.kfuse/cloud.json` (mode `0600`, never printed, never
uploaded).

After an explicit login, two things happen and nothing else:

- `GET /api/v1/policy` returns the organization policy, applied as a local
  floor. It cannot weaken local limits.
- `POST /api/v1/events` receives metadata only: timestamps, event types,
  provider/model labels, USD amounts, secret types, and the action taken. It
  never receives prompts, request or response bodies, source code, file paths,
  project names, hostnames, user identity, or secret values.

`kfuse logout` removes the credentials file. Policy and event calls are bounded,
run off the proxy request path, and fail open to local enforcement.

## Enterprise boundary

The MIT client contains a narrow extension hook (`internal/extensions`). A
separate private build may provide local-first quota leases and sanitized event
delivery. Extension failures fail open to local policy. The control plane itself
is a separate private service (`kfuse-cloud`) and is never linked into this
binary.

## Reporting a vulnerability

See [SECURITY.md](../SECURITY.md) for the private reporting policy. Never send
real credentials, prompts, or customer data in a report.
