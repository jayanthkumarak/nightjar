# Nightjar

AI agent log anomaly detection platform. See `docs/PRODUCT_SPEC.md`
for the full product spec. Do not edit that file without being asked.

## Status

T0.1 (scaffold) and T0.2 (CI) are merged. The Go command and
internal packages are still placeholders with empty `main`
functions; nothing of the product runs yet.

`make up` starts the local dev stack (T0.3, see below).
`make down` stops it and removes volumes. `make e2e` is still a
stub: it needs the T0.5 mock Decider and the Phase 1/2 pipeline.
See `docs/adr/0002-stubbed-up-down-e2e.md`.

## Build and test

You need Go 1.23 or newer. Node and pnpm are only needed later,
for the console.

```sh
make build
make lint
make test
```

On a clean checkout these should pass on macOS. Linux is checked
by CI (see below).

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every pull
request and on pushes to `main`: golangci-lint, eslint for the
console, `make test`, govulncheck, and per-service image builds
scanned with Trivy (gated on critical fixes) with a Syft SBOM
artifact each. A `mock-decider-e2e` job builds pinned Gleaner and
proves the screen-shaped task end to end against the mock Decider
(`tools/mock-decider/`) over HTTPS. On `main` only, images are also pushed to GHCR
(`ghcr.io/jayanthkumarak/nightjar-<service>:<commit-sha>`).
See `docs/adr/0004-dockerfile-builder-toolchain.md` and
`docs/adr/0005-ci-pinning-and-scope.md`.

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
- `internal/` — shared Go packages. Each is a placeholder for now.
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

Remote: `github.com/jayanthkumarak/nightjar` (private).
`main` carries merged PR #1 (T0.1) and PR #2 (T0.2); git history
is the work record. See `docs/adr/` for decisions.

Pinned upstream versions (Numbat, Gleaner, Guardian model,
tokenizer) will live in `versions.yaml`. Values are filled in
by the tasks that first use each component.

Never commit secrets. `.env` files are git-ignored.
