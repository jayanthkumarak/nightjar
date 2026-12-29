# ADR 0003: Provisional Go module name, and `go vet` as T0.1 lint

Status: accepted for T0.1 (2026-12-17)

## Context

The Go module path normally starts with the hosting owner, for
example `github.com/<owner>/nightjar`. The owner and remote URL
are not known yet (see ADR 0001). The spec puts golangci-lint
and eslint in CI at T0.2. Neither tool is installed on this
machine (checked 2026-12-17: `golangci-lint` not found).

## Decision

Use the bare module name `nightjar` in `go.mod` for now. Nothing
imports it yet, so renaming later is a one-line change. Use
`go vet ./...` as the `lint` target for T0.1. Add golangci-lint
in T0.2 when the CI pipeline lands.

## Consequences

`make lint` passes locally without network installs. Lint is
weaker than the spec's CI lint until T0.2. Say so in the T0.1 PR
description rather than claiming full lint coverage.

Update 2026-12-17: remote supplied
(`github.com/jayanthkumarak/nightjar`), so `go.mod` now uses
`module github.com/jayanthkumarak/nightjar` before first commit.
