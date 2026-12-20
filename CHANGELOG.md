# Changelog

## v0.5.0

Security and governance hardening. kfuse stays a local-first Zero-Trust
Credential Broker, Outbound DLP Engine, and Unified Flight Recorder.

### Breaking and behavioral changes from v0.4.2

- Streaming tool frames that are truncated, malformed, or prohibited by
  team policy abort the SSE stream and inject a synthetic error event.
  Text deltas with minor JSON errors still pass through.
- `team-policy.yaml` version `0.5.0` adds `org_id`, `lease_expires_at`,
  `fail_open`, `allowed_tools`, `blocked_commands`, and `signature`.
- A bad signature, or an expired lease with `fail_open: false`, puts the
  proxy in DENY_ALL for external AI calls.
- Unsigned v0.4.2 caches still merge when `fail_open` is true. Unsigned
  policy with `fail_open: false` is DENY_ALL.
- Default `kfuse install` stays in redact mode and does not require virtual
  keys.
- `kfuse-cloud` and `kfuse-main` sign and verify the same canonical
  `team-policy.yaml` bytes. A numeric JSON store version no longer forces
  DENY_ALL.
- `kfuse report --team` scores virtual-key versus raw-key requests and lists
  agent/model inventory from `~/.kfuse/audit-queue.jsonl`.
- `mlock` or `VirtualLock` failure logs a warning and keeps the daemon running.

### Migration

1. Upgrade the `kfuse` binary to v0.5.0.
2. Keep existing `~/.kfuse/config.yaml` and `.kfuse.yaml` files. Unknown
   keys remain ignored.
3. To require virtual keys, run `kfuse install --preset strict-prod` or set
   `virtual_keys: true` and `fail_open: false`.
4. For signed team policy, publish `policy.pub` to `~/.kfuse/policy.pub` or
   set `KFUSE_POLICY_PUBKEY`.
5. Existing `kfuse audit` still reads `~/.kfuse/audit.jsonl`. The new hash
   chain lives in `~/.kfuse/audit-queue.jsonl`.

### New CLI flags

- `kfuse install --preset strict-prod`
- `kfuse doctor --security`
- `kfuse doctor --json`
- `kfuse report --team [--days 14] [--format markdown|json]`
