# Nightjar

AI agent log anomaly detection platform. See `docs/PRODUCT_SPEC.md`
for the full product spec. Do not edit that file without being asked.

## Quickstart

This is the Gate 0 path: clone to a running local stack, in order.

Prerequisites:

- Git.
- Go 1.26 or newer (`go.mod` floor; needed to build and test).
- Docker with Compose v2 (`docker compose version` works). Needed
  for the local stack and migrations. First `make up` pulls images
  and can take a few minutes; after that, bring-up is under a minute.
- Optional, only for console work: Node 24+ and pnpm 12.15.0
  (`npm install --global pnpm@12.15.0`, matching `packageManager`).

```sh
git clone https://github.com/jayanthkumarak/nightjar.git
cd nightjar
make up
```

`make up` starts six services and waits until all are healthy
(90s budget after images are pulled). Verify with:

```sh
docker compose -f deploy/compose/docker-compose.yml ps
make test   # Go tests; no Docker needed
make down   # stop the stack and remove its volumes
```

Host ports in the local stack:

| Service | Host port(s) | Notes |
| --- | --- | --- |
| Redpanda (Kafka API) | 9092 | Host clients dial `localhost:9092`; inside compose use `redpanda:9092` |
| PostgreSQL 16 | 5432 | user/password/db `nightjar` (local only) |
| ClickHouse | 8123 (HTTP), 9000 (native) | user/password `nightjar` (local only) |
| Object storage (Silo, MinIO-compatible) | 9100 (API), 9101 (console) | user `nightjar` (local only) |
| Redis | 6379 | |
| Mailpit | 1025 (SMTP), 8025 (UI) | fake mail server for local testing |

## Status

Phase 0 is complete: T0.1–T0.7 merged as PRs #1–#7 (scaffold, CI,
local stack, database migrations + RLS, mock Decider, fixture
corpus, OpenAPI skeleton). Most product services in `cmd/` are still
placeholders; the real pieces so far are the compose stack, the
migrations, `tools/mock-decider` + `tools/fixturegen`, and the API
skeleton server in `cmd/api-server` (fixture identity/tenant data
until Phase 3 auth). `make e2e` is still a stub: it needs the
Phase 1/2 pipeline (see `docs/adr/0002-stubbed-up-down-e2e.md`).

Branch protection on `main` is waived, not enabled: repository
rulesets on this private repo require GitHub Pro (API returned 403
on 2026-12-17). See `docs/adr/0011-branch-protection-waived-plan-gated.md`.
CI therefore runs on every PR but does not block merges by itself;
check `gh pr checks` is fully green before merging.

## Build and test

```sh
make build
make lint
make test
make generate   # regenerate API bindings from api/openapi.yaml
```

On a clean checkout these should pass on macOS. Linux is checked
by CI (see below).

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every pull
request and on pushes to `main`: golangci-lint, eslint + TypeScript
check for the console, `make test` (including generated-binding
drift checks for Go and TypeScript), govulncheck, the container
`local-stack` and `migrations` jobs, a `mock-decider-e2e` job that
builds pinned Gleaner and proves the screen-shaped task end to end
against the mock Decider over HTTPS, and per-service image builds
scanned with Trivy (gated on critical fixes) with a Syft SBOM
artifact each. On `main` only, images are also pushed to GHCR
(`ghcr.io/jayanthkumarak/nightjar-<service>:<commit-sha>`).
See `docs/adr/0004-dockerfile-builder-toolchain.md`,
`docs/adr/0005-ci-pinning-and-scope.md`, and
`docs/adr/0011-branch-protection-waived-plan-gated.md` (why checks
are advisory until the repo plan changes).

## Migrations

PostgreSQL migrations are goose SQL files in `migrations/postgres/`
(numbered, one per table, with Down sections for dev and CI —
production deploys stay forward-only). ClickHouse migrations are
goose SQL files in `migrations/clickhouse/` (each starts with
`-- +goose NO TRANSACTION`). With the local stack running:

```sh
go install github.com/pressly/goose/v3/cmd/goose@v3.30.2  # pinned in versions.yaml
goose -dir migrations/postgres postgres "postgres://nightjar:nightjar@localhost:5432/nightjar?sslmode=disable" up
goose -dir migrations/clickhouse clickhouse "tcp://nightjar:nightjar@localhost:9000/nightjar" up
```

Tenant tables carry `tenant_id` first and RLS policies keyed on
`current_setting('app.tenant_id', true)`; application connections
use the `nightjar_app` role (never the table owner). See
`docs/adr/0007-database-migrations-and-rls.md`.

## Layout

- `cmd/` — one Go entrypoint per service, from the spec appendix.
- `internal/` — shared Go packages. Most are placeholders for now;
  `internal/api/` holds the generated OpenAPI bindings.
- `console/` — React app placeholder, wired as a pnpm workspace.
  The real app scaffold arrives in Phase 3. Generated API types
  and client live in `console/src/api/` (T0.7).
- `api/openapi.yaml` — OpenAPI 3.1 contract (health, auth,
  tenant). `internal/api/gen.go` and
  `console/src/api/schema.d.ts` are generated from it
  (`make generate`); CI fails on drift (T0.7, ADR 0010).
- `deploy/compose/` — local dev stack (`make up` / `make down`, T0.3).
- `testdata/numbat/` — synthetic fixture corpus, 130 labelled
  sessions (T0.6, see its README).
- `policy/`, `eval/` — empty directories for their tasks.
  (`api/events/`, `migrations/` and `tools/` hold earlier tasks'
  files alongside placeholders for later ones.)
- `docs/adr/` — architecture decision records for deviations.

## Repository state

Remote: `github.com/jayanthkumarak/nightjar` (private). `main`
carries merged PRs #1–#7 (Phase 0, T0.1–T0.7); git history is the
work record. See `docs/adr/` for decisions.

Pinned versions live in `versions.yaml` and are filled in by the
tasks that first use each component (goose, oapi-codegen, the
Gleaner commit, and the compose images are pinned; the Numbat
binary, Guardian model, and tokenizer top-level pins land with the
tasks that first use them, T1.2/T2.2).

Never commit secrets. `.env` files are git-ignored. Local-stack
credentials above are for local development only.
