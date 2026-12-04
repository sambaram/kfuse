# Team and enterprise setup

This guide covers the optional team features:

- organization policy sync from `kfuse-server`;
- sanitized audit-event uploads;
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

Sanitized audit events are posted asynchronously to `POST /v1/events`.
Webhooks receive only event metadata, hostname, user, and timestamp. They never
include prompts, request bodies, or matched secret values.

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
| `POST /v1/events` | Team token | Append a sanitized event |
| `GET /v1/summary` | Admin key | Return today and all-time totals |

Event request bodies are limited to 64 KiB. The server assigns the developer
label from the bearer token, so clients cannot forge another developer
identity. Data is appended to:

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
