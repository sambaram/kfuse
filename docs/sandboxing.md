# Sandboxing and egress control

kfuse applies filesystem, process, and network controls where the platform
supports them. Shell-string inspection is defense in depth, not a proof that
arbitrary code is safe.

## Layers

| Layer | Enforced by | Bypassed by | Notes |
| --- | --- | --- | --- |
| Environment scrubbing | `internal/sandbox` | nothing local | Removes `*_KEY`, `*_SECRET`, `*_TOKEN`, `*_PASSWORD`, `AWS_*`, `GCP_*`, `AZURE_*`, `DATABASE_URL` from the child env unless allowlisted. |
| Filesystem | Linux Landlock LSM / macOS Seatbelt | kernel bug | Read/write only inside the workspace plus system binaries, `/etc`, `/tmp`, and `/dev`. `deny_paths` (defaults: `.env`, `.env*`, `*.pem`, `*id_rsa*`, `.ssh/`, `.aws/`, `.kube/`) are withheld; `$HOME` is never granted, so `~/.ssh`, `~/.aws`, and `~/.kube` are unreachable. Windows has no equivalent per-path allowlist. |
| Process containment | Windows Job Object / optional Low Integrity token | Windows API refusal with warning | The child starts suspended, enters a job with a 64 active-process cap, then resumes. Closing the job kills the child tree. If job assignment fails, kfuse warns and resumes without the job. `--sandbox enforce` labels the workspace tree `(OI)(CI)L`, refuses to relabel drive roots, Windows system directories, or the user's home directory, duplicates the current token at Low Integrity `S-1-16-4096`, and falls back with a warning if token creation or launch is unsupported. |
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
- On Windows, kfuse starts the child suspended and attempts to assign it to a
  Job Object with active-process limits and kill-on-close before resuming it.
  Enforced mode also labels the workspace tree `(OI)(CI)L` and requests a Low
  Integrity child token, so the child can create and modify project files while
  writes outside the workspace stay denied.

## Honest limitations

- Windows has no kernel filesystem or network allowlist. `--sandbox auto`
  applies Job Object containment, environment scrubbing, and the egress proxy,
  and prints that the kernel sandbox is unavailable. `--sandbox enforce`
  requests Low Integrity and warns if the OS refuses it. Low Integrity limits
  writes to objects labeled Low or lower: kfuse labels only the workspace tree,
  and refuses drive roots, Windows system directories, and the user's home
  directory, asking you to run inside a project subdirectory. It is not a
  per-path sandbox. Job Objects and Low Integrity do not block `.env` reads at
  kernel level. `--no-net` refuses to start because it needs kernel network
  enforcement.
- If the Windows Job Object assignment fails, kfuse prints a warning and
  resumes the child without that job. Low Integrity and job limits are not a
  substitute for per-path filesystem access control.
- The forward proxy is advisory for statically linked binaries that ignore
  `HTTP_PROXY`. Use `--no-net` for a kernel-enforced stop (Landlock ABI ≥ 4).
- The Linux helper warns and continues on kernels older than 5.13. Set
  `KFUSE_SANDBOX_REQUIRED=1` to fail closed instead.
- Landlock excludes denied paths by enumeration; a workspace with more than
  50,000 entries falls back to a whole-workspace grant with a warning.
- Standard provider API keys (`ANTHROPIC_API_KEY`, `ANTHROPIC_AUTH_TOKEN`,
  `OPENAI_API_KEY`, `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `OPENROUTER_API_KEY`,
  `XAI_API_KEY`, `GROK_API_KEY`) are allowlisted by default so wrapped CLIs can
  authenticate through kfuse's loopback proxy. Add other names to
  `env_allowlist`, or prefix a default with `!` (for example
  `!ANTHROPIC_API_KEY`) to scrub it. kfuse forwards the agent's `Authorization`
  header to the provider but does not mint credentials, so scrubbing every
  env-based key unconditionally would break those logins.

## Platform notes

- **Linux.** Landlock ruleset installed by a re-exec helper between fork and exec. Writes are limited to the workspace, `/tmp`, and `/dev`. `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/etc`, `/opt`, and `/proc` stay read-only. Denied paths are excluded per entry, symlinks are skipped, and an ancestor of the workspace is never granted over it. With `--no-net` and ABI ≥ 4, TCP egress is confined to the kfuse proxy port and bind is denied.
- **macOS.** A generated Seatbelt profile is preflighted with `sandbox-exec`, then applied to the child with `deny default`. Writes are limited to the workspace, `/tmp`, `/private/tmp`, and a few `/dev` nodes. Explicit denies come after the allows.
- **Windows.** kfuse starts each child with `CREATE_SUSPENDED`, assigns it to
  a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and a 64
  active-process limit when the OS allows it, then calls `NtResumeProcess`.
  Assignment failure prints a warning and the child resumes without a job.
  `--sandbox auto` scrubs the environment, keeps the allowlist,
  applies the Job Object, and warns that no kernel filesystem sandbox is
  available. `--sandbox enforce` first recursively labels the workspace tree
  with the Low mandatory integrity level `(OI)(CI)L` (refusing drive roots,
  Windows system directories, and the user's home directory), then duplicates
  the primary token through `OpenProcessToken` and `DuplicateTokenEx`, sets
  `TokenIntegrityLevel` to the Low Mandatory SID `S-1-16-4096`, and starts the
  child with a primary token. If token creation or launch fails, kfuse prints a
  clear warning and retries with Job Object containment only. `--no-net` still
  refuses to start.
- **Egress.** The child gets `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, and lowercase equivalents pointing at `127.0.0.1`. Defaults allow loopback, GitHub, the Go module proxy, npm, PyPI, Anthropic, and OpenAI. Anything else receives `403` with a three-line tripwire. Cloud metadata (`169.254.169.254`) is never allowlisted.
- **Redaction.** Outbound request bodies go through the JSON-aware scanner (`[REDACTED_BY_KFUSE]`, including base64 payloads). `--redact-output` streams the child's stdout and stderr through `pkg/redactor`, which emits deterministic `[REDACTED_N]` tokens, keeps JSON and SSE valid, and passes binary streams through untouched. Throughput is in [benchmarks.md](benchmarks.md).

`--sandbox auto` enforces where a kernel backend exists. `KFUSE_SANDBOX_REQUIRED=1` turns a missing Linux backend into a hard failure instead of a warning.

## Verification

```sh
go test -race ./...
go test ./pkg/redactor -run '^$' -bench BenchmarkStreamRedactor -benchmem
go test ./internal/sandbox -run 'TestLowIntegrity|TestBindJob|TestEnforce'
sh scripts/verify-linux.sh ./bin/kfuse-linux   # WSL or a Linux host
```

`scripts/verify-linux.sh` proves on a real kernel that `.env` is unreadable, an
ordinary workspace file is readable, and a credential env var never reaches the
child process.
