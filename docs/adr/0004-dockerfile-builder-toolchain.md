# ADR 0004: Supported Go builder image for the parameterised Dockerfile

Status: accepted for T0.2 (2026-12-17)

## Context

T0.2 CI builds service images before any per-service Dockerfile
task exists (the spec's first is T2.2). Research for T0.2 checked
upstream sources: GoogleContainerTools/distroless README and
examples/go/Dockerfile, docker-library/golang on Docker Hub, and
golang/go's release policy (each major supported until two newer
majors exist). Findings: `golang:1.23.12-bookworm` exists but Go
1.23 was last pushed over a year ago and its layer page lists
stdlib CVEs, so a builder on 1.23 risks permanently tripping
T0.2's own Trivy CRITICAL gate. `golang:1.27.5-bookworm` is a
currently listed supported tag. Distroless `static-debian13`
(nonroot) is the currently published static variant; debian12
tags are deprecated there. `go.mod` declares `go 1.23`, which the
spec states as a floor ("Go 1.23+"), and a newer toolchain can
build a module declaring an older language version.

## Decision

One parameterised `Dockerfile` at the repo root: `SERVICE`
build-arg with no default (build fails if unset), builder
`golang:1.27.5-bookworm`, `CGO_ENABLED=0`, runtime
`gcr.io/distroless/static-debian13:nonroot` with a vector-form
entrypoint. `go.mod`'s 1.23 floor is unchanged. Image names in
CI are `nightjar-<service>` for all 11 `cmd/*` placeholders.

## Consequences

CI and Docker build with a supported toolchain while local and
CI `go test` still honour the 1.23 floor from `go.mod` (setup-go
`go-version-file: go.mod`). Toolchains diverge until someone
raises the floor; revisit when the first real service lands.
Base images are pinned by tag, not digest: no registry pull was
available locally to resolve digests (no Docker on this machine),
so digest pinning is deferred to the first task that needs it.
If a later service needs cgo, distroless/static is insufficient
and that service needs a glibc runtime instead.
