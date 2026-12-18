# Device Registry and Enrolment API (T1.1)

This document describes the admin and agent HTTP endpoints implemented
in task T1.1 (`docs/design/t1.1-device-registry.md`).

## Contracts and Services

Two separate OpenAPI 3.1 specifications define the two network surfaces:

1. `api/openapi.yaml` -> `cmd/api-server` (prefix `/api/v1`, Go package
   `internal/api`, console TypeScript types `console/src/api/schema.d.ts`).
2. `api/agent-openapi.yaml` -> `cmd/ingest-gateway` (prefix `/v1/agent`,
   Go package `internal/agentapi`).

All errors return RFC 7807 problem documents (`application/problem+json`).

## Admin Endpoints (`cmd/api-server`)

Authentication uses the fixture admin principal until Phase 3 (T3.1)
wires OpenID Connect (OIDC) sessions and API keys.

| Method and path | Behaviour |
| --- | --- |
| `POST /api/v1/enrolment-tokens` | Creates an enrolment token. Optional body fields: `group_id` (must exist in `device_groups`), `max_uses` (`>= 1` or `null` for unlimited), `expires_at` (RFC 3339 timestamp strictly in the future, or `null` for never). Returns `201` with plaintext `token` (`enr_...`) once; only the SHA-256 digest is stored. |
| `GET /api/v1/enrolment-tokens` | Cursor-paginated list (`?cursor=&limit=`, default 50, max 500) ordered by `created_at DESC, id DESC`. Never returns plaintext tokens or hashes. |
| `POST /api/v1/enrolment-tokens/{token_id}/revoke` | Sets `revoked_at`. Idempotent: revoking an already-revoked token returns `200` unchanged. Unknown token returns `404`. |
| `POST /api/v1/devices/{device_id}/rotate-secret` | Sets `devices.rotate_secret_pending = true` so the device rotates its secret on the next config poll. Returns `200` with `DeviceSummary` (idempotent if already pending), `404` if unknown, `409` if revoked. |

## Agent Control Endpoints (`cmd/ingest-gateway`)

Every `/v1/agent/*` endpoint except `POST /v1/agent/enroll` requires
HMAC-SHA256 authentication headers:

- `X-Device-Id`: the enrolled device ID (`d_...`).
- `X-Numbat-Timestamp`: Unix timestamp in seconds (must be within 300
  seconds of server time in either direction).
- `X-Numbat-Signature`: `sha256=<hex>` computed over
  `<X-Numbat-Timestamp>.<raw body as received>` (empty string body for
  `GET /v1/agent/config`).

Unknown devices and invalid signatures both return one generic `401`
problem response. Revoked devices return `403`.

| Method and path | Behaviour |
| --- | --- |
| `POST /v1/agent/enroll` | Exchanges an enrolment token plus host metadata (`hostname`, `os`, `arch`, `machine_ref`, `agent_version`, optional `force_reenroll`) for `{device_id, device_secret, ingest_url, config}` (`201`). Unknown, expired, or revoked tokens return generic `401`; exhausted tokens return `409` (`token_exhausted`); duplicate active `machine_ref` returns `409` (`already_enrolled`) without consuming a token use unless `force_reenroll: true`. |
| `GET /v1/agent/config` | Returns `device_id`, `ingest_url`, `rotate_secret`, `policy_version`, and resolved `config` (`device -> group -> policy`, fallback to latest policy version, fallback to built-in defaults). Does not update `last_seen_at`. |
| `POST /v1/agent/rotate` | Conditionally replaces the device's encrypted secret when `rotate_secret_pending = true` and returns `{device_id, device_secret, ingest_url}` (`200`) once. Returns `409` (`rotate_not_pending`) when no rotation is pending. |
| `POST /v1/agent/heartbeat` | Updates `last_seen_at`, sets `health = 'ok'`, and updates optional `agent_version` and `numbat_version`. Returns `{device_id, server_time}` (`200`). |
| `POST /v1/agent/inventory` | Replaces all `device_users` rows for the device in one transaction. Returns `{device_id, users, received_at}` (`200`). |

## Configuration

- `cmd/api-server`:
  - `NJ_DATABASE_DSN` (required): PostgreSQL connection string (`nightjar_app` role).
  - `NJ_HTTP_ADDR` (optional, default `:8080`).
- `cmd/ingest-gateway`:
  - `NJ_DATABASE_DSN` (required): PostgreSQL connection string (`nightjar_app` role).
  - `NJ_INGEST_BASE_URL` (required): base `http(s)` URL used to build `ingest_url`.
  - `NJ_SECRET_ENCRYPTION_KEY` (required): base64-encoded 32-byte AES-256-GCM master key (see ADR 0014).
  - `NJ_HTTP_ADDR` (optional, default `:8081`).

## Observability

- Structured JSON logs via `log/slog` include `trace_id` and `device_id`
  when known. Plaintext tokens, device secrets, and master key material
  are never logged.
- Prometheus counters exposed at `GET /metrics` on `cmd/ingest-gateway`:
  - `nightjar_enrolment_requests_total{outcome}`
  - `nightjar_agent_auth_failures_total{reason}`
  - `nightjar_secret_rotations_total{outcome}`
- Every state-changing operation appends an `audit_log` row inside the
  same PostgreSQL transaction under the append-only `nightjar_app` grant.
