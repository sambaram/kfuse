# Sandboxing and egress control

kfuse enforces the agent boundary at the OS and network layer. Shell-string
matching is treated as a fast pre-filter, never as the security boundary.

## Layers

| Layer | Enforced by | Bypassed by | Notes |
| --- | --- | --- | --- |
| Environment scrubbing | `internal/sandbox` | nothing local | Removes `*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `AWS_*`, `GCP_*`, `AZURE_*`, `DATABASE_URL` from the child env unless allowlisted. |
| Filesystem | Linux Landlock LSM / macOS Seatbelt | kernel bug | Read/write only inside the workspace plus system binaries, `/etc`, `/tmp`, and `/dev`. `deny_paths` (defaults: `.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, `.kube/`) are withheld; `$HOME` is never granted, so `~/.ssh`, `~/.aws`, and `~/.kube` are unreachable. |
| Egress | built-in loopback forward proxy | `--no-net` off and a client that ignores `HTTP_PROXY` | Allowlist defaults to loopback, GitHub, Go module proxy, npm, PyPI, Anthropic, and OpenAI. Unapproved hosts receive HTTP 403 plus a tripwire alert. |
| Kernel network | Landlock ABI ≥ 4 with `--no-net` | kernel < 5.13 | Handled TCP connect/bind rights are confined to the kfuse proxy port. |
| Output redaction | `pkg/redactor` (`--redact-output`) | streams larger than the binary probe | Aho-Corasick exact secrets + entropy-validated prefixes, 128-byte rolling overlap, deterministic `[REDACTED_N]` tokens, binary pass-through. |

## Guarantees

- The secret never has to exist on the agent's filesystem: `kfuse run` injects
  only the loopback base URLs, and scrubbing happens before `exec`.
- A symlink inside the workspace cannot re-open a denied file. Landlock has no
  deny rules, so kfuse grants workspace entries individually, skips symlinks,
  and never grants an ancestor of the workspace (for example `/tmp`).
- Streaming redaction is boundary-safe: a secret split across any chunk size is
  redacted exactly once, verified for 1-byte writes upward.

## Honest limitations

- Windows has no kernel backend yet. Environment scrubbing and the egress
  proxy still apply, and the CLI says so explicitly.
- The forward proxy is advisory for statically linked binaries that ignore
  `HTTP_PROXY`. Use `--no-net` for a kernel-enforced stop (Landlock ABI ≥ 4).
- The Linux helper warns and continues on kernels older than 5.13. Set
  `KFUSE_SANDBOX_REQUIRED=1` to fail closed instead.
- Landlock excludes denied paths by enumeration; a workspace with more than
  50,000 entries falls back to a whole-workspace grant with a warning.
- If an agent authenticates only through environment variables (for example
  `ANTHROPIC_AUTH_TOKEN` or `OPENAI_API_KEY`), add those names to
  `env_allowlist`. kfuse forwards the agent's `Authorization` header to the
  provider but does not mint credentials, so scrubbing them unconditionally
  would break a purely env-based login.

## Verification

```sh
go test -race ./...
go test ./pkg/redactor -run '^$' -bench BenchmarkStreamRedactor
sh scripts/verify-linux.sh ./bin/kfuse-linux   # WSL or a Linux host
```

`scripts/verify-linux.sh` proves on a real kernel that `.env` is unreadable, an
ordinary workspace file is readable, and a credential env var never reaches the
child process.
