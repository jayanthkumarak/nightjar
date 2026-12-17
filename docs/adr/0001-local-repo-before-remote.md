# ADR 0001: Local git only until a GitHub remote is supplied

Status: accepted for T0.1 (2026-12-17)

## Context

The Project NIGHTJAR folder held only the spec and a study guide.
It had no git repository and no remote. The task instructions ask
for one PR per task, titled `T<id>: <summary>`.

## Decision

Initialise git locally in `nightjar/` with no remote. Do the T0.1
work locally. Defer opening the T0.1 PR until a human creates the
GitHub repository and supplies its remote URL.

## Consequences

T0.1 is verifiable locally with `make build lint test`, but it is
not reviewable as a PR yet. The PR description (acceptance
checklist and evidence) is prepared in the handoff report instead.
No upstream code or docs were relied on for T0.1, so there is no
upstream file to quote for this task.

Update 2026-12-17: the remote `github.com/jayanthkumarak/nightjar`
was supplied by the user. T0.1 now proceeds on branch
`t0.1-monorepo-scaffold` and the PR is opened against it.
