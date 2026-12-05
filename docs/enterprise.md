# Team and enterprise setup

This guide covers the optional team features:

- organization policy sync from `kfuse-server`;
- local-first dynamic quota leases;
- sanitized audit-event batch uploads;
- Slack or Discord hard-stop alerts;
- the standalone `kfuse-server` control plane and organization reports.

The local client remains functional when enterprise services are unavailable.
Remote policy and webhook operations are best-effort and fail open, while local
secret, budget, and loop enforcement remains active.

## Client configuration

Configure `control_plane_url` and `team_token` together in
`~/.kfuse/config.yaml`. Add `slack_webhook_url` to receive sanitized alerts.

```yaml
control_plane_url: https://kfuse.example.com
team_token: replace-with-team-token
slack_webhook_url: https://hooks.slack.com/services/...
```

The client requests `GET /v1/policy` immediately and refreshes it every 30
seconds. A successful response can override:

- `daily_budget`
- `mode`
- `allowlist`
- `custom_patterns`

An unreachable service or invalid response is ignored. kfuse keeps the last
known-good policy and continues enforcing local limits.

Sanitized audit events are buffered in a bounded, drop-oldest in-memory ring
and posted in batches to `POST /v1/events` every 5 seconds. `kfuse` never
blocks the proxy on the control plane; a failed upload is best-effort. Webhooks
receive only event metadata, hostname, user, and timestamp. They never include
prompts, request bodies, or matched secret values.

The client also requests a time-bounded quota lease from `POST /v1/lease`. The
lease is cached in memory and enforced locally at request speed. A renewal is
requested asynchronously at 80% utilization or shortly before expiry. If the
control plane is unreachable, kfuse keeps enforcing the local `config.yaml`
caps and never blocks developer traffic.

## Build and run `kfuse-server`

### Windows

```powershell
git clone https://github.com/sambaram/kfuse.git
Set-Location kfuse
go build -o .\bin\kfuse-server.exe .\cmd\kfuse-server
```

### macOS and Linux

```sh
git clone https://github.com/sambaram/kfuse.git
cd kfuse
make build-server
```

Create `org-policy.yaml` in the directory where the server will run:

```yaml
default_daily_budget: 25.00
enforce_mode: block
lease_grant_usd: 5.00
lease_ttl_sec: 3600

custom_patterns:
  - "^CORP-[A-Z0-9]{20}$"

allowlist:
  - "re:^fixture-[0-9]+$"

tokens:
  tok_alice: "alice@company.com"
  tok_bob: "bob@company.com"
```

The policy supports:

| Key | Meaning |
| --- | --- |
| `default_daily_budget` | Organization daily spending cap in USD |
| `enforce_mode` | `redact` or `block` |
| `lease_grant_usd` | Local spend allowance per lease; defaults to the daily budget |
| `lease_ttl_sec` | Lease lifetime in seconds (1–604800; default 3600) |
| `custom_patterns` | List of company-secret regular expressions |
| `allowlist` | List of allowed strings or `re:` regular expressions |
| `tokens` | Team bearer token mapped to a developer or team label |

Start the server. Using an environment variable keeps the admin key out of the
process command line:

```powershell
$env:KFUSE_ADMIN_KEY = "replace-with-a-long-random-admin-key"

.\bin\kfuse-server.exe `
  --addr 127.0.0.1:9090 `
  --policy .\org-policy.yaml `
  --data-dir .\kfuse-server-data
```

On macOS or Linux:

```sh
export KFUSE_ADMIN_KEY="replace-with-a-long-random-admin-key"
./bin/kfuse-server \
  --addr 127.0.0.1:9090 \
  --policy ./org-policy.yaml \
  --data-dir ./kfuse-server-data
```

Supported flags:

| Flag | Default |
| --- | --- |
| `--addr` | `127.0.0.1:9090` |
| `--policy` | `./org-policy.yaml` |
| `--data-dir` | `./kfuse-server-data` |
| `--admin-key` | `KFUSE_ADMIN_KEY` |

## Policy reload

Policy updates require no restart:

- a file mtime change triggers an automatic reload on every platform;
- `SIGHUP` also triggers a reload on Unix-like systems;
- an invalid update is rejected and the previous valid policy remains active.

## API

| Endpoint | Authentication | Purpose |
| --- | --- | --- |
| `GET /v1/policy` | Team token | Return active policy without token assignments |
| `POST /v1/lease` | Team token | Issue a time-bounded local spend allowance |
| `POST /v1/events` | Team token | Append one or a batch of sanitized events |
| `GET /v1/summary` | Admin key | Return today and all-time totals |

`POST /v1/lease` accepts an optional `{"requested_usd": N}` and returns:

```json
{"lease_id":"...","granted_usd":5,"expires_at":"2026-12-04T13:00:00Z"}
```

The grant is clamped to the policy lease grant (or daily budget), and the
client keeps enforcing locally after expiry. The request path never waits for
the control plane.

Event request bodies are limited to 64 KiB and may contain a single event, a
JSON array, or `{"events":[...]}` (up to 512 events). The server assigns the
developer label from the bearer token, so clients cannot forge another
developer identity. Data is appended to:

```text
<data-dir>/org-audit.jsonl
```

The file is created with restricted permissions where supported.

## Organization reports

Reports group spend, model usage, secret leak blocks, and loop trips by
developer label.

```powershell
.\bin\kfuse-server.exe report --since 2026-12-01 --format table
.\bin\kfuse-server.exe report --format csv --data-dir .\kfuse-server-data
.\bin\kfuse-server.exe report --format json
```

The report command also supports `--data-dir` when the server data directory is
not the default.

## Security notes

- The default listener is loopback-only.
- Bearer authentication does not provide transport encryption by itself.
- Deploy a non-loopback server behind TLS and appropriate network controls.
- Team tokens and webhook URLs are secrets; do not commit them.
- The control plane receives sanitized metadata only.
