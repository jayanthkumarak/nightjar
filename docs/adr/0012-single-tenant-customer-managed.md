# ADR 0012: Single-tenant, customer-managed deployment (no multi-tenancy, no MSSP)

Status: superseded by ADR 0013 (2026-12-17). Retained for the
decision history: single-tenant customer-managed deployment,
schema retained inert. ADR 0013 removes tenancy completely
instead.

## Context

The product spec is written for a multi-tenant SaaS: tenants,
per-tenant data separation by `tenant_id` + RLS, tenant picker,
usage metering per tenant, and partner (MSP) nesting with a
cross-tenant queue (T3.9). The owner has decided the actual
deployment model is different: **customer-managed software. Every
deployment serves exactly one organisation. There is no MSSP-style
orchestration** — no partner nesting, no cross-tenant queue, no
roll-up across customers.

## Decision

- One deployment = one organisation. The deployment is initialised
  with exactly one tenant row (the owning organisation), created at
  install/bootstrap time by the customer's administrator. Enrolment
  tokens, devices, and all other rows belong to that tenant.
- Keep the Phase 0 schema as built: `tenant_id` columns, composite
  keys, and FORCE RLS stay (Option A from the design discussion).
  With one tenant row they are inert — they separate nothing — but
  removing them would mean rewriting merged T0.4 migrations and
  tests for no functional gain, and would foreclose a future
  multi-tenant edition. The tenant is resolved from deployment
  configuration, never from a request parameter (unchanged rule).
- Drop from scope: MSP partner nesting, cross-tenant queue and
  roll-ups (spec T3.9), tenant picker as an end-user feature
  (Phase 3), and per-tenant usage metering as a billing feature.
  Where the spec text says "tenant admin creates...", read: the
  customer organisation's administrator, in their own deployment.
- The device registry and enrolment API remain in T1.1 scope.
  They are per-device mechanisms (known-device list, per-device
  secret issue/revocation, last-seen, inventory), not multi-tenancy
  mechanisms. Without them, Phase 4 `njagent` has no credential to
  enrol with and no config/heartbeat/inventory channel.

## Consequences

Phase 3 work simplifies: no tenant picker, no cross-tenant views.
Phase 5 metering, if built, meters the single customer's own usage
for their planning, not for multi-customer billing. Any future
return to multi-tenancy is a deployment-topology change (one
database holding many tenant rows), which the retained schema
already supports. This ADR supersedes the multi-tenant passages of
the spec for this programme per the hand-off rule that deliberate
deviations are recorded here; `docs/PRODUCT_SPEC.md` is unchanged.
