# ADR 0002: Stub `up`, `down` and `e2e` Makefile targets in T0.1

Status: accepted for T0.1 (2026-12-17), confirmed by the user

## Context

T0.1 requires Makefile targets `build`, `test`, `lint`, `up`,
`down`, `e2e`. The local stack those targets would drive does
not exist until T0.3 (`deploy/compose/docker-compose.yml`). The
mock Decider needed for end-to-end tests does not exist until
T0.5.

## Decision

Create all six targets in T0.1. `build`, `test` and `lint` work.
`up`, `down` and `e2e` print that they are not yet implemented,
name T0.3 and T0.5, and exit non-zero. Wire them for real in
T0.3 and T0.5.

## Consequences

`make build lint test` passes now. `make up` fails loudly instead
of pretending to start a stack that is not there. This is a
deviation from a plain reading of T0.1, recorded here as required.
