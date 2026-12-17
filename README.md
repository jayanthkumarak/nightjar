# Nightjar

AI agent log anomaly detection platform. See `docs/PRODUCT_SPEC.md`
for the full product spec. Do not edit that file without being asked.

## Status (T0.1)

This is a scaffold only. The layout from the spec exists. The Go
command and internal packages are placeholders with empty `main`
functions. Nothing runs yet.

`make up`, `make down` and `make e2e` are stubs. They say so and
exit non-zero. The local stack arrives in T0.3. The mock Decider
arrives in T0.5. See `docs/adr/0002-stubbed-up-down-e2e.md`.

## Build and test

You need Go 1.23 or newer. Node and pnpm are only needed later,
for the console.

```sh
make build
make lint
make test
```

On a clean checkout these should pass on macOS. Linux is checked
by CI from T0.2 onward. There is no CI yet.

## CI

GitHub Actions (`.github/workflows/ci.yml`) runs on every pull
request and on pushes to `main`: golangci-lint, eslint for the
console, `make test`, govulncheck, and per-service image builds
scanned with Trivy (gated on critical fixes) with a Syft SBOM
artifact each. On `main` only, images are also pushed to GHCR
(`ghcr.io/jayanthkumarak/nightjar-<service>:<commit-sha>`).
See `docs/adr/0004-dockerfile-builder-toolchain.md` and
`docs/adr/0005-ci-pinning-and-scope.md`.

## Layout

- `cmd/` — one Go entrypoint per service, from the spec appendix.
- `internal/` — shared Go packages. Each is a placeholder for now.
- `console/` — React app placeholder, wired as a pnpm workspace.
  The real app scaffold arrives in Phase 3.
- `api/`, `migrations/`, `policy/`, `deploy/`, `tools/`,
  `testdata/`, `eval/` — empty directories for their tasks.
- `docs/adr/` — architecture decision records for deviations.

## Repository state

Remote: `github.com/jayanthkumarak/nightjar`. T0.1 work is on
branch `t0.1-monorepo-scaffold` for PR review. See
`docs/adr/0001-local-repo-before-remote.md`.

Pinned upstream versions (Numbat, Gleaner, Guardian model,
tokenizer) will live in `versions.yaml`. Values are filled in
by the tasks that first use each component.

Never commit secrets. `.env` files are git-ignored.
