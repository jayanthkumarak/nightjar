# Nightjar

Nightjar is an AI agent log anomaly detection platform. It runs as a
customer-managed deployment for a single organisation. Endpoint agents
(Numbat) collect agent activity. Gleaner runs the screen task and the
Guardian Decider (a model that scores sessions for malicious behaviour)
screens and investigates sessions. Alerts go to the web console and to
Microsoft Sentinel. There is no multi-tenancy (see
`docs/adr/0013-remove-tenancy-completely.md`).

## Architecture

![Nightjar architecture — built pipeline vs. T1.3 normalizer](docs/architecture/nightjar-t1.3.svg)

Solid gray is already built; orange/blue with a ★ is what the T1.3
normalizer added in PR #16; dashed gray is future work that does not
exist yet. See [Architecture diagrams](docs/architecture/README.md)
for the full breakdown, and edit the source at
[nightjar-t1.3.excalidraw](docs/architecture/nightjar-t1.3.excalidraw)
(open it at excalidraw.com, then re-export the SVG). This figure uses
a relative path on purpose: on this private repo a
`raw.githubusercontent.com` embed returns 404 to anonymous fetchers
(including GitHub's image proxy), while a committed relative path
renders for signed-in readers.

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

Phase 0 (tasks T0.1–T0.7) is merged as PRs #1–#7. Gate 0 fixes are
merged (PR #8). Tenancy is removed completely (PRs #9–#11, ADR 0013).
Phase 1 task T1.1 (device registry and enrolment API) is merged
(PR #12, ADR 0014). Pinned `gitleaks` secret scanning is merged
(PR #13). HEAD is `fff2343`.

Implemented now:

- `cmd/api-server`: admin API. Creates, lists, and revokes
  enrolment tokens. Triggers device secret rotation
  (`POST /api/v1/devices/{device_id}/rotate-secret`). Uses a fixture
  admin principal until Phase 3 auth (T3.1) wires OpenID Connect
  (OIDC, a login standard) and API keys.
- `cmd/ingest-gateway`: agent control API. Verifies requests with
  HMAC-SHA256 (Hash-based Message Authentication Code using SHA-256).
  Stores device secrets encrypted with AES-256-GCM (Advanced
  Encryption Standard with 256-bit keys in Galois/Counter Mode).
  Serves Prometheus metrics (a `/metrics` endpoint for monitoring).
- `internal/auth`, `internal/hmac`, `internal/pg`,
  `internal/telemetry`, `internal/api`, `internal/agentapi`:
  supporting packages for the two servers above. `internal/api` and
  `internal/agentapi` hold generated OpenAPI bindings.
- `tools/mock-decider`, `tools/fixturegen`: mock Decider server and
  synthetic fixture corpus generator.

Every other directory under `cmd/` is a scaffold placeholder. Each
placeholder names the spec task that implements it. Next task is T1.2
(ingest gateway: Numbat batch ingest endpoint under
`/v1/ingest/numbat/`).

Open items and waivers:

- The Gate 0 timed walkthrough (clone to running stack in under
  15 minutes, spec line 848) is still pending on a Docker host. It is
  not claimed done.
- `main` branch protection is waived, not enabled. Rulesets on this
  private repo require GitHub Pro (ADR 0011). CI is advisory only, so
  check `gh pr checks` is fully green before merging.

## Build, test, and security checks

```sh
make build             # compile all Go packages
make lint              # golangci-lint if present, else go vet
make test              # run all Go unit and contract tests
make test-integration  # run Go integration tests (requires Docker; uses testcontainers-go)
make secret-scan       # scan git history for secrets (pinned gitleaks, see versions.yaml)
make generate          # regenerate API bindings (see below)
```

`make generate` regenerates three files from the two OpenAPI specs:
`internal/api/gen.go`, `internal/agentapi/gen.go`, and
`console/src/api/schema.d.ts`. CI fails on drift.

On a clean checkout these should pass on macOS. Linux is checked
by CI (see below).

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every pull
request and on pushes to `main`. It has 10 jobs, 20 checks in total:

- `lint-go`, `lint-console`, `test`, `test-integration`,
  `secret-scan` (pinned gitleaks v8.30.1), `govulncheck`,
  `local-stack`, `migrations`, `mock-decider-e2e`.
- `images`: one check per service (11 services). Each builds its
  image, gates on Trivy (a vulnerability scanner) CRITICAL findings,
  and uploads a Syft SBOM (Software Bill of Materials) artifact.

On `main` only, images are also pushed to GHCR
(`ghcr.io/jayanthkumarak/nightjar-<service>:<commit-sha>`).
See `docs/adr/0004-dockerfile-builder-toolchain.md`,
`docs/adr/0005-ci-pinning-and-scope.md`, and
`docs/adr/0011-branch-protection-waived-plan-gated.md` (why checks
are advisory until the repo plan changes).

## Migrations

PostgreSQL migrations are goose (a database migration tool) SQL files
in `migrations/postgres/`, numbered `00001`–`00022` (one per table or
change, with Down sections for dev and CI; production deploys stay
forward-only). ClickHouse migrations are goose SQL files in
`migrations/clickhouse/`, numbered `00001`–`00005` (each starts with
`-- +goose NO TRANSACTION`). With the local stack running:

```sh
go install github.com/pressly/goose/v3/cmd/goose@v3.30.2  # pinned in versions.yaml
goose -dir migrations/postgres postgres "postgres://nightjar:nightjar@localhost:5432/nightjar?sslmode=disable" up
goose -dir migrations/clickhouse clickhouse "tcp://nightjar:nightjar@localhost:9000/nightjar" up
```

Application connections use the non-owner `nightjar_app` role with
least-privilege grants per table (only the grants each table needs).
On `audit_log`, grants are `SELECT` and `INSERT` only, enforcing
append-only. See
`docs/adr/0013-remove-tenancy-completely.md`.

## Layout

- `cmd/` — one Go entrypoint per service, from the spec appendix.
  `api-server` and `ingest-gateway` are implemented; the rest are
  scaffold placeholders naming their owner task.
- `internal/` — shared Go packages. `internal/api/` and
  `internal/agentapi/` hold the generated OpenAPI bindings.
  `internal/auth`, `internal/hmac`, `internal/pg`, and
  `internal/telemetry` back the two live servers. The rest are
  placeholders for their tasks.
- `console/` — React app placeholder, wired as a pnpm workspace.
  The real app scaffold arrives in Phase 3. Generated API types
  and client live in `console/src/api/` (T0.7).
- `api/openapi.yaml` — admin OpenAPI 3.1 contract (auth, settings,
  enrolment, devices) for `cmd/api-server`.
- `api/agent-openapi.yaml` — agent OpenAPI 3.1 contract (enrol,
  config, rotate, heartbeat, inventory) for `cmd/ingest-gateway`.
- `.gitleaks.toml` / `.gitleaksignore` — secret-scan config and
  allowlist (PR #13).
- `docs/PROGRESS.md` — living project progress record.
- `docs/device-registry.md` — T1.1 endpoint reference.
- `docs/design/` — per-task design documents (currently
  `t1.1-device-registry.md`).
- `docs/adr/` — architecture decision records for deviations.
- `deploy/compose/` — local dev stack (`make up` / `make down`, T0.3).
- `testdata/numbat/` — synthetic fixture corpus, 130 labelled
  sessions (T0.6, see its README).
- `policy/`, `eval/` — empty directories for their tasks.
  (`api/events/`, `migrations/` and `tools/` hold earlier tasks'
  files alongside placeholders for later ones.)

## Documentation

- [docs/PRODUCT_SPEC.md](docs/PRODUCT_SPEC.md) — full product spec (do not edit
  without being asked).
- [docs/PROGRESS.md](docs/PROGRESS.md) — living progress record: completed work,
  service status, open items, roadmap.
- [docs/device-registry.md](docs/device-registry.md) — T1.1 endpoint reference (admin and
  agent APIs).
- [docs/design/t1.1-device-registry.md](docs/design/t1.1-device-registry.md) — T1.1 design (endpoints,
  storage, HMAC auth, deferred items).
- [docs/adr/README.md](docs/adr/README.md) — index of all architecture decision records.

## Repository state

Remote: `github.com/jayanthkumarak/nightjar` (private). `main`
carries merged PRs #1–#13 (Phase 0, Gate 0 fixes, tenancy removal,
T1.1, gitleaks scanning); git history is the work record. See
`docs/adr/` for decisions.

Pinned versions live in `versions.yaml` and are filled in by the
tasks that first use each component (goose, oapi-codegen, the
Gleaner commit, gitleaks, and the compose images are pinned; the
Numbat, Gleaner, and tokenizer top-level pins land with the
tasks that first use them, T1.2/T2.2).

Never commit secrets. `.env` files are git-ignored. Local-stack
credentials above are for local development only.
