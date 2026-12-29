# ADR 0013: Remove tenancy completely (supersedes ADR 0012)

Status: accepted 2026-12-17 (owner confirmation after independent
Gemini Neon review of the tenancy question)

## Context

ADR 0012 recorded single-tenant customer-managed deployment with
the tenant schema retained inert (Option A). The owner then asked
whether tenancy should be removed completely, and referred the
question to an independent review (Gemini Neon via Nous Portal).
The review recommended complete removal now, before T1.1: the
product's core functions do not depend on multi-tenancy; forced
RLS on 19 tables makes "inert" tenancy a permanent runtime cost
(tenant session setting on every transaction, tenant_id threaded
through keys, envelopes, topics, and tests) for zero isolation
benefit in a one-organisation database; and no production data or
product code depends on the schema yet. The owner confirmed the
review's decision statement.

## Decision

- **Remove tenancy completely.** Delete `tenant_id` from all
  PostgreSQL and ClickHouse tables, delete the `tenants` and
  `memberships` tables and all RLS policies, delete the
  `internal/tenancy` package, and remove tenant concepts from the
  OpenAPI skeleton (replaced by deployment settings), Kafka
  envelope/topic key designs in the spec, and CI tenant-isolation
  assertions.
- Replace `tenants` with a one-row `deployment_settings` table
  (singleton `id = 'default'`); the user role moves onto `users`;
  `usage_daily` is keyed by `day` alone and remains for the
  customer's own decider spend tracking.
- Preserve the non-owner `nightjar_app` role and its least-
  privilege grants after RLS removal — in particular `SELECT,
  INSERT` only on `audit_log`, which is what enforces append-only
  audit immutability. CI must prove `UPDATE`/`DELETE` on
  `audit_log` fail as `nightjar_app`.
- Apply the per-section spec amendments proposed in the review to
  `docs/PRODUCT_SPEC.md` (the owner authorised amending the spec
  for this decision, overriding the usual no-edit rule for this
  change only). Delete task T3.9 (partner/MSP tenants) and the
  MSP console section. The commercial licensing unit remains an
  open owner decision, recorded as such in the spec's decisions
  list.
- ADR 0012 is superseded by this ADR. ADR 0007's tenancy/RLS
  clauses are superseded; its remaining migration decisions
  (goose for PostgreSQL, plain versioned SQL for ClickHouse,
  TEXT ids, timestamptz, jsonb) stand.

## Consequences

Every table, query, message key, and test from Phase 1 onward is
simpler: no tenant context to thread or test. A future pooled
SaaS would require reintroducing tenancy as a designed change;
dedicated per-customer stacks (the anticipated hosted form) work
unchanged. Execution order, verification steps, and risks are
planned in the Phase 1 entry plan reviewed by the same reviewer
before implementation begins.
