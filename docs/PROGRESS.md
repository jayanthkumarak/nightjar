# Nightjar Progress

Living project record. HEAD is `fff2343` (PR #13).

## Summary

Nightjar is an AI agent log anomaly detection platform. It runs as a
customer-managed deployment for a single organisation. There is no
multi-tenancy (ADR 0013).

## Architecture

Numbat (endpoint collector) sends agent activity to the ingest gateway.
The ingest gateway publishes to Kafka (Redpanda in the local stack).
The normalizer maps records to `AgentEvent` rows in ClickHouse. The
Gleaner screen task plus the Guardian Decider (a scoring model) screen
sessions; the investigation worker pursues leads. Alerts go to the web
console and to Microsoft Sentinel. Raw records are archived to object
storage.

Pipeline:

```text
Numbat -> ingest-gateway -> Kafka -> normalizer -> ClickHouse
  -> Gleaner / Guardian Decider -> console / Sentinel
```

## Completed work

| PR | Branch | Content |
| --- | --- | --- |
| #1 | `t0.1-monorepo-scaffold` | T0.1 monorepo scaffold |
| #2 | `t0.2-ci-pipeline` | T0.2 CI pipeline |
| #3 | `t0.3-local-stack` | T0.3 local stack |
| #4 | `t0.4-database-migrations` | T0.4 database migrations |
| #5 | `t0.5-mock-decider` | T0.5 mock Decider |
| #6 | `t0.6-fixture-corpus` | T0.6 fixture corpus |
| #7 | `t0.7-openapi-skeleton` | T0.7 OpenAPI skeleton |
| #8 | `gate0-fixes` | Gate 0 fixes |
| #9 | `tenancy-removal-spec` | Tenancy removal, spec |
| #10 | `tenancy-removal-schema` | Tenancy removal, schema |
| #11 | `tenancy-removal-api` | Tenancy removal, API |
| #12 | `t1.1-device-registry` | T1.1 device registry and enrolment API (ADR 0014) |
| #13 | `ci-gitleaks-secret-scan` | Pinned gitleaks secret scanning in CI and Makefile |

## Service and package status

Status values: `Implemented` (works for its task scope),
`Partial` (works in part; a named task owns the rest),
`Placeholder` (scaffold only; a named task owns the work).

### `cmd/` services

| Directory | Status | What it does today | Remaining work owner |
| --- | --- | --- | --- |
| `cmd/api-server` | Partial | Admin API: health, fixture auth/settings, enrolment tokens (create, list, revoke), and device `rotate-secret` trigger | T3.1 (real auth) and Phase 3 resource APIs |
| `cmd/ingest-gateway` | Partial | Agent control API: enrol, config, rotate, heartbeat, inventory; HMAC-SHA256 auth; AES-256-GCM device secrets; `/metrics` | T1.2 (Numbat batch ingest) |
| `cmd/batch-scheduler` | Placeholder | Scaffold only | T5.4 |
| `cmd/correlator` | Placeholder | Scaffold only | T2.4 |
| `cmd/decider-gateway` | Placeholder | Scaffold only | T2.1 |
| `cmd/investigation-worker` | Placeholder | Scaffold only | T2.5 |
| `cmd/njagent` | Placeholder | Scaffold only | T4.1 |
| `cmd/normalizer` | Implemented | Consumes `raw.numbat`/`raw.sentinel`, dedupes in Redis, maps to `AgentEvent`, enriches from Postgres, writes ClickHouse batches, publishes `events.normalized`/`signals`/`dlq.normalize` (T1.3, see [normalizer.md](normalizer.md)) | None pending for T1.3 |
| `cmd/notifier` | Placeholder | Scaffold only | T2.6 |
| `cmd/screen-worker` | Placeholder | Scaffold only | T2.3 |
| `cmd/sentinel-connector` | Placeholder | Scaffold only | T5.1/T5.2 |

### `internal/` packages

| Directory | Status | What it does today | Remaining work owner |
| --- | --- | --- | --- |
| `internal/agentapi` | Implemented | Generated agent API bindings (`gen.go`) | Regenerated per spec change |
| `internal/api` | Implemented | Generated admin API bindings (`gen.go`) | Regenerated per spec change |
| `internal/auth` | Implemented | Fixture admin principal (dev only) | T3.1 (OIDC sessions, API keys) |
| `internal/ch` | Implemented | ClickHouse batch writer (10,000 rows or 1 s) plus in-memory `ReplacingMergeTree` stand-in for tests (T1.3) | None pending for T1.3 |
| `internal/hmac` | Implemented | HMAC-SHA256 verify, middleware, AES-256-GCM secret cipher | None pending |
| `internal/kafka` | Partial | franz-go producer and manual-commit consumer for the normalizer, keeping the T1.2 producer API (T1.3) | T1.2 (ingest gateway producer and envelope) |
| `internal/normalize` | Implemented | Pure `AgentEvent` mapping, routing, Redis dedupe decision, enrichment cache, batch pipeline (T1.3) | None pending for T1.3 |
| `internal/pg` | Implemented | PostgreSQL store: devices, tokens, policies, audit | Extended per task |
| `internal/redact` | Placeholder | Doc only | T1.3 or later |
| `internal/s3` | Placeholder | Doc only | T1.4 |
| `internal/scaffold` | Partial | Scaffold verification tests | None (test helper) |
| `internal/schema` | Placeholder | Doc only | T1.2 |
| `internal/telemetry` | Implemented | Prometheus metrics, tracing | Extended per service |
| `internal/verdict` | Placeholder | Doc only | T2.5 |

### `tools/`

| Directory | Status | What it does today | Remaining work owner |
| --- | --- | --- | --- |
| `tools/mock-decider` | Implemented | Mock Decisions API server (T0.5) | None pending |
| `tools/fixturegen` | Implemented | Synthetic fixture corpus generator (T0.6) | None pending |
| `tools/eval` | Placeholder | Empty, for the evaluation harness | T2.7 |
| `tools/loadgen` | Placeholder | Empty, for the load generator | T1.6 |

## Open items, waivers, and deferred work

- Gate 0 timed walkthrough is pending on a Docker host. A new
  engineer has not yet gone from clone to running stack in under
  15 minutes using only `README.md`. This is not claimed done.
- `main` branch protection is waived (ADR 0011). Rulesets on this
  private repo require GitHub Pro. CI checks are advisory. Merging
  requires a fully green `gh pr checks` by manual discipline.
- `Idempotency-Key` response storage for
  `POST /api/v1/enrolment-tokens` is deferred to a later
  API-infrastructure task. The token plaintext is returned once and
  caching it safely needs encrypted temporary response storage. The
  `revoke` and `rotate-secret` endpoints are idempotent by design and
  need no key storage.
- Phase 3 auth (OIDC login, API keys) is pending (T3.1). The admin
  API uses a fixture admin principal. There is no real access control
  yet.
- Upstream pins for `numbat`, `gleaner`, and `tokenizer` in
  `versions.yaml` are null. T1.2 pins Numbat. T2.2 pins the Gleaner
  commit and the tokenizer file plus SHA-256.

## Roadmap

Remaining Phase 1 tasks (then Gate 1):

- T1.2: ingest gateway, Numbat batch ingest endpoint.
- T1.3: normalizer (dedupe, map to `AgentEvent`, ClickHouse writer). Implemented on `t1.3-normalizer`; live ClickHouse replay is covered by an `integration`-tagged test for CI (no Docker on the dev machine).
- T1.4: raw archive (Kafka Connect S3 sink or small Go consumer).
- T1.5: lite-mode guide and scripts (`deploy/lite/`).
- T1.6: load test (k6 or Go load generator).

Gate 1: a lab laptop runs Claude Code with Numbat hooks, and every
action appears as a row in `agent_events` within 10 s.

Later phases:

- Phase 2 (weeks 6 to 9): Decider screening and investigation
  (T2.1–T2.7). Gate 2: precision at least 0.8, recall on the 30
  attack sessions at least 0.9, event-to-alert p95 under 60 s.
- Phase 3 (weeks 6 to 12, parallel): console and auth (T3.1–T3.8).
- Phase 4 (weeks 8 to 13, parallel): endpoint agent and packaging
  (T4.1–T4.9).
- Phase 5 (weeks 12 to 16): Sentinel and batch (T5.1–T5.7).
- Phase 6 (weeks 16 to 20): hardening and general availability
  (T6.1–T6.6).
