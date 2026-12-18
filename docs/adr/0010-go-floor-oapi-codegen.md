# ADR 0010: Go floor raised to 1.26 for oapi-codegen v2.9 (T0.7)

Status: accepted for T0.7 (2026-12-17)

## Context

T0.7 generates Go server stubs from `api/openapi.yaml` with
oapi-codegen in stdlib + strict-server mode. The current release,
v2.9.0, states in its README that installation requires Go 1.26+
and that the generated code requires Go 1.26+ as well. The repo's
`go.mod` floor was 1.23 (T0.1, ADR 0003 provisional). The spec
requires "Go 1.23+" for backend services, and the Docker builder
pin is already `golang:1.27.5-bookworm` (ADR 0004).

## Decision

- Raise the `go.mod` language floor from 1.23 to 1.26. This still
  satisfies the spec's "Go 1.23+" wording (1.26 is within it) and
  matches the builder image. CI's setup-go reads the floor from
  `go.mod`, so local and CI toolchains move together.
- Pin oapi-codegen v2.9.0 (versions.yaml `oapi_codegen`) and run it
  via `go run ...@v2.9.0` from the Makefile `generate-go` target —
  no tool dependency block in go.mod, no global install needed.
- Generated Go lives in `internal/api/gen.go` (committed, header
  marked DO NOT EDIT) and generated TypeScript types in
  `console/src/api/schema.d.ts`. CI regenerates both and fails on
  any diff (`generate-go` in the test job, `generate-ts` in the
  lint-console job), per upstream's recommendation to commit
  generated code and check freshness in CI.
- A contract test (`cmd/api-server/server_test.go`) exercises the
  stub server over HTTP and validates every response body against
  the schemas in `api/openapi.yaml`, so server/spec divergence
  fails `make test` even before the drift check runs.

## Consequences

Contributors need Go >= 1.26 locally (the Makefile and CI already
assume newer toolchains in practice). When oapi-codegen's Go floor
rises again, bump `go.mod`, the pin, and this ADR together.
Downgrading the generator to loosen the floor was rejected:
v2.9.0 is current, stdlib strict-server output is what the
hand-off config specifies, and the builder image already exceeds
the new floor.
