# ADR 0007: Database migrations, roles and row-level security (T0.4)

Status: accepted for T0.4 (2026-12-17). Informed by an independent
one-shot review by Opus 5.5 via Nous Portal (reviewer alias), whose
citations were each verified against docs/PRODUCT_SPEC.md before
adoption. Three decisions were put to the user and answered:
child tables gain tenant_id, five detailed ClickHouse tables now
(usage deferred), and the goose ClickHouse driver.

Superseded in part by ADR 0013 (2026-12-17): every tenancy and
row-level-security decision below is superseded by complete
removal of tenancy. The remaining migration decisions (goose for
PostgreSQL, versioned SQL for ClickHouse, TEXT ids, timestamptz,
jsonb, append-only audit grants) stand.

## Context

Spec T0.4 requires goose migrations for PostgreSQL and versioned
SQL for ClickHouse covering every table in Data model, migrating
up and down cleanly, with RLS on every tenant table (lines 851-852).
The spec also says every row carries tenant_id as its first key
(line 576), marks audit_log append-only with no update or delete
grants (lines 610, 740), requires migrations backward compatible
for one release (line 796), labels migrations/postgres
"forward-only" (line 1074 — in tension with T0.4's down), and
names a ClickHouse `usage` table at line 581 that the detail table
(lines 619-625) does not describe, while requiring `indicators`
in the normalizer (line 331). The goose ClickHouse dialect doc
requires `-- +goose NO TRANSACTION` first line, idempotent DDL,
and warns it is fully supported only on standalone ClickHouse.

## Decision

- PostgreSQL: 22 sequential goose SQL files (00001-00022), one per
  spec table in dependency order (policies before device_groups),
  Up creates and Down drops. No IF NOT EXISTS in Postgres Ups, so
  a broken Down cannot hide behind a re-run.
- Roles, created idempotently in 00001 (cluster-wide; Down leaves
  them): migrator connections run as the table owner; `nightjar_app`
  (LOGIN, no superuser, no BYPASSRLS, owns nothing, DML grants per
  table) is the application role; `nightjar_bypass` (BYPASSRLS) is
  reserved for maintenance. Dev passwords in migrations are
  local-only placeholders. Data migrations that must touch all
  tenants run with `SET LOCAL row_security = off` so they fail
  loudly instead of silently affecting zero rows.
- RLS on 19 tenant tables: ENABLE + FORCE ROW LEVEL SECURITY and
  a `tenant_isolation` policy FOR ALL TO nightjar_app with
  USING and WITH CHECK both
  `tenant_id = current_setting('app.tenant_id', true)` —
  fail-closed when unset (NULL comparison). Application code sets
  the tenant with SET LOCAL / set_config(..., true) inside each
  request transaction, never a pooled session-level SET (spec
  line 615 read accordingly).
- The four child tables the spec lists without tenant_id
  (device_users, connector_cursors, batch_chunks, alert_activity)
  gain `tenant_id TEXT NOT NULL` as first column plus the same
  RLS, per lines 576/733, instead of EXISTS-on-parent policies.
  alert_activity also gains a surrogate `id` (its spec columns
  have no safe natural key).
- audit_log (append-only): separate FOR SELECT and FOR INSERT
  policies, GRANT SELECT/INSERT only to nightjar_app.
- Keys and types: tenant tables PRIMARY KEY (tenant_id, id) (or
  the spec composite), UNIQUE (tenant_id, id) semantics via that
  key, composite FKs (tenant_id, ...) so foreign keys cannot
  cross tenants (Postgres skips RLS for FK checks). Quoted
  `"window"` columns (reserved word). Types beyond text/timestamptz:
  integers/bigints for counters, BOOLEAN zero_retention, DATE
  usage_daily.day, DOUBLE PRECISION confidence, INET audit ip,
  CHECK constraints for the spec's enumerated values.
- ClickHouse: goose driver, 5 files for the detailed tables
  (agent_events, decider_scores, signals, device_health,
  indicators) in database `nightjar`, each starting
  `-- +goose NO TRANSACTION` with IF NOT EXISTS / IF EXISTS DDL.
  The spec's `usage` table is deferred: it has no columns, engine
  or TTL anywhere in the spec, and postgres usage_daily covers
  metering. Production clustered/Cloud ClickHouse needs the
  dialect doc's workarounds either way; revisit then.
- Down migrations exist for dev and CI; production deploys stay
  forward-only (settling line 1074 against line 852), and schema
  changes stay backward compatible for one release (line 796).
- Verification in CI reuses the T0.3 compose stack (make up) plus
  goose up/down-to 0/up for both engines, an empty-schema
  assertion after down-to 0, exact-name RLS catalog checks (19
  forced tables), and a nightjar_app isolation test (unset,
  wrong-tenant, right-tenant, cross-tenant insert refused). This
  diverges from the spec's Testcontainers wording (lines 973,
  1113): the compose stack is already proven by T0.3's CI job and
  avoids new test-only Go dependencies; revisit if local
  integration testing is needed.

## Consequences

App connections must use nightjar_app and set app.tenant_id per
transaction; connecting as the owner/superuser (as local compose
does) bypasses RLS and is dev-only. FORCE makes even a
non-superuser owner subject to policies, which the
row_security=off convention for data migrations must respect.
Any future child table needs tenant_id from day one. The deferred
ClickHouse `usage` table and the spec's forward-only wording are
recorded here rather than silently dropped.
