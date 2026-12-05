# kfuse Enterprise Control Plane Specification

## Product boundary

`kfuse-enterprise` is a separately deployed commercial control plane. It must
not be required by, linked into, or silently downloaded by the MIT OSS client.

Responsibilities:

- organization, team, and user administration;
- centralized budget policy and local-first quota leases;
- SSO and role-based access control;
- sanitized event ingestion and retention;
- SOC 2 / ISO 27001 audit exports;
- Slack and Microsoft Teams alert routing;
- web dashboard and API.

The local client remains authoritative for real-time request admission. If the
control plane is unavailable, the client continues enforcing local caps.

## Recommended architecture

```text
Agent / IDE / kfuse CLI
        |
        | HTTPS + organization token
        v
API gateway / TLS terminator
        |
        +---- Auth service -------- OIDC / SAML IdP
        |
        +---- Policy service ------ budget, mode, rules, lease TTL
        |
        +---- Lease service ------- atomic quota reservations
        |
        +---- Event ingest -------- schema validation + queue
        |
        +---- Reporting ----------- dashboard, CSV/JSON exports
        |
        +---- Alert delivery ------ Slack / Teams
        |
        v
Postgres (default hosted) or SQLite (design-partner single node)
```

Recommended runtime:

- Go service, standard HTTP stack, containerized behind a managed load balancer.
- Postgres 15+ for multi-node production.
- SQLite WAL mode for local/single-tenant design-partner installations.
- Redis or Postgres advisory locks for lease issuance in the first version; do
  not add Redis until throughput requires it.
- Object storage only for generated compliance exports, encrypted and expiring.

## Trust boundaries

- The client sends a team/device token only in `Authorization: Bearer`.
- Every upload is metadata-only.
- The control plane must reject unknown payload fields.
- Model labels are accepted for aggregation but never required.
- IP addresses are transport metadata. Do not persist them in customer audit or
  dashboards. If edge logs are required for abuse prevention, retain them in a
  separate security system with a documented retention limit.
- Dashboard sessions use OIDC; no long-lived shared admin password.

## Tenancy model

```text
Organization
  ├── Teams
  │     ├── Members
  │     └── Budget policies
  ├── Devices
  ├── Leases
  ├── Events
  └── Alert routes
```

RBAC roles:

| Role | Capabilities |
| --- | --- |
| Owner | Billing, deletion, SSO, all administration |
| Admin | Teams, members, policies, tokens, alerts |
| Manager | Team budgets and reports for assigned teams |
| Auditor | Read-only compliance exports |
| Developer | Use client, view own usage |

## Lease model

Leases avoid a central database check on every model request.

1. Client requests a time-bounded USD allowance.
2. Server atomically reserves from the organization/team/day quota.
3. Client caches the grant in memory and enforces it locally.
4. Client renews at 80% utilization or near expiry.
5. Unused grants expire; a daily reconciliation job releases residual capacity.

Lease request:

```http
POST /api/v1/lease
Authorization: Bearer <team-token>
Content-Type: application/json

{
  "requested_usd": 5.00,
  "agent_type": "claude",
  "client_version": "0.2.0"
}
```

Response:

```json
{
  "lease_id": "ls_01JABCDEF...",
  "granted_usd": 5.00,
  "expires_at": "2026-12-05T15:00:00Z",
  "quota": {
    "period": "daily",
    "limit_usd": 100.00,
    "reserved_usd": 42.00,
    "spent_usd": 31.25
  }
}
```

## Event ingestion

Events are sanitized audit metadata. The client batches up to 512 events with a
drop-oldest in-memory queue.

```http
POST /api/v1/events/batch
Authorization: Bearer <team-token>
Content-Type: application/json
Idempotency-Key: <uuid>

{
  "events": [
    {
      "timestamp": "2026-12-05T14:00:00Z",
      "event_type": "session_summary",
      "provider": "anthropic",
      "model": "claude-sonnet-4-5",
      "estimated_cost_usd": 1.42,
      "secret_type": "",
      "action_taken": "session_end",
      "fallback_model": "",
      "remaining_budget_usd": 3.58
    }
  ]
}
```

Accepted event types:

- `session_summary`
- `budget_trip`
- `loop_trip`
- `secret_redacted`
- `secret_blocked`
- `budget_topup`
- `model_downgraded`
- `shadow_would_block`
- `shadow_would_trip`

Unknown fields are rejected with HTTP 400. Maximum body size: 512 KiB. Maximum
batch: 512 events.

## REST API

### Authentication

Client endpoints:

```http
Authorization: Bearer <device-or-team-token>
```

Dashboard endpoints:

```http
Authorization: Bearer <short-lived-oidc-access-token>
```

### Core endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `POST` | `/api/v1/lease` | Request a local quota lease |
| `POST` | `/api/v1/events/batch` | Ingest sanitized events |
| `GET` | `/api/v1/policy` | Fetch current org/team policy |
| `POST` | `/api/v1/leases/{id}/release` | Release unused lease |
| `GET` | `/api/v1/me` | Current identity and teams |
| `GET` | `/api/v1/usage` | Aggregate usage with date/team filters |
| `GET` | `/api/v1/incidents` | Budget, loop, and secret incidents |
| `GET` | `/api/v1/exports/audit` | Signed compliance export |
| `POST` | `/api/v1/teams` | Create team |
| `PATCH` | `/api/v1/teams/{id}` | Update team policy |
| `POST` | `/api/v1/tokens` | Create/rotate device token |
| `DELETE` | `/api/v1/tokens/{id}` | Revoke token |
| `POST` | `/api/v1/alert-routes` | Configure Slack/Teams route |

### Error envelope

```json
{
  "error": {
    "code": "quota_exhausted",
    "message": "Daily organization quota is exhausted",
    "request_id": "req_01J..."
  }
}
```

Use RFC3339 timestamps and USD values with at least six decimal places.

## Database schema

Use `TEXT` UUID/ULID identifiers, UTC timestamps, integer micro-USD for money,
and explicit foreign keys.

### Postgres

```sql
CREATE TABLE organizations (
  id                TEXT PRIMARY KEY,
  name              TEXT NOT NULL,
  slug              TEXT NOT NULL UNIQUE,
  sso_provider      TEXT,
  created_at        TIMESTAMPTZ NOT NULL,
  deleted_at        TIMESTAMPTZ
);

CREATE TABLE teams (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  name              TEXT NOT NULL,
  daily_limit_micro BIGINT NOT NULL DEFAULT 0,
  monthly_limit_micro BIGINT NOT NULL DEFAULT 0,
  mode              TEXT NOT NULL DEFAULT 'redact',
  created_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE users (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  email             TEXT NOT NULL,
  display_name      TEXT NOT NULL,
  status            TEXT NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL,
  UNIQUE (org_id, email)
);

CREATE TABLE team_members (
  team_id           TEXT NOT NULL REFERENCES teams(id),
  user_id           TEXT NOT NULL REFERENCES users(id),
  role              TEXT NOT NULL,
  PRIMARY KEY (team_id, user_id)
);

CREATE TABLE devices (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  team_id           TEXT REFERENCES teams(id),
  user_id           TEXT REFERENCES users(id),
  token_hash        BYTEA NOT NULL UNIQUE,
  agent_type        TEXT NOT NULL,
  last_seen_at      TIMESTAMPTZ,
  revoked_at        TIMESTAMPTZ
);

CREATE TABLE leases (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  team_id           TEXT REFERENCES teams(id),
  device_id         TEXT REFERENCES devices(id),
  day               DATE NOT NULL,
  granted_micro     BIGINT NOT NULL,
  consumed_micro    BIGINT NOT NULL DEFAULT 0,
  expires_at        TIMESTAMPTZ NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL
);

CREATE INDEX leases_quota_idx
  ON leases (org_id, team_id, day, expires_at);

CREATE TABLE events (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  team_id           TEXT REFERENCES teams(id),
  device_id         TEXT REFERENCES devices(id),
  event_type        TEXT NOT NULL,
  occurred_at       TIMESTAMPTZ NOT NULL,
  provider          TEXT,
  model             TEXT,
  estimated_micro   BIGINT NOT NULL DEFAULT 0,
  secret_type       TEXT,
  action_taken      TEXT,
  fallback_model    TEXT,
  remaining_micro   BIGINT,
  ingest_key        TEXT NOT NULL,
  received_at       TIMESTAMPTZ NOT NULL,
  UNIQUE (org_id, ingest_key)
);

CREATE INDEX events_org_time_idx ON events (org_id, occurred_at DESC);
CREATE INDEX events_team_time_idx ON events (team_id, occurred_at DESC);

CREATE TABLE alert_routes (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  kind              TEXT NOT NULL,
  secret_ciphertext BYTEA NOT NULL,
  event_types       TEXT[] NOT NULL,
  created_at        TIMESTAMPTZ NOT NULL
);

CREATE TABLE compliance_exports (
  id                TEXT PRIMARY KEY,
  org_id            TEXT NOT NULL REFERENCES organizations(id),
  requested_by      TEXT NOT NULL REFERENCES users(id),
  period_start      TIMESTAMPTZ NOT NULL,
  period_end        TIMESTAMPTZ NOT NULL,
  status            TEXT NOT NULL,
  object_key        TEXT,
  expires_at        TIMESTAMPTZ,
  created_at        TIMESTAMPTZ NOT NULL
);
```

### SQLite

SQLite uses the same logical schema with these changes:

- replace `TIMESTAMPTZ` with `TEXT` RFC3339;
- replace `DATE` with `TEXT YYYY-MM-DD`;
- replace `BYTEA` with `BLOB`;
- store alert event types as JSON text;
- enable `PRAGMA journal_mode=WAL;`
- enable `PRAGMA foreign_keys=ON;`
- serialize lease reservations in `BEGIN IMMEDIATE` transactions.

SQLite is supported for single-node design partners only.

## Compliance export requirements

- Immutable event IDs and received timestamps.
- Hash-chained daily batches or append-only object storage with object lock.
- Export manifest: row count, period, schema version, SHA-256, signer identity.
- CSV and NDJSON formats.
- Configurable 1-7 year retention for Enterprise; default 365 days.
- Deletion and legal-hold workflows require Owner authorization.

## Alerts

Slack and Teams integrations:

- encrypt webhook URLs at rest;
- never log webhook URLs;
- retry with exponential backoff;
- expose delivery status without exposing destination secrets;
- filter by event type, team, and minimum USD threshold.

## Non-goals

- Reading customer prompts.
- Central proxying of model traffic.
- Storing raw request or response bodies.
- Making Enterprise availability a prerequisite for local enforcement.
