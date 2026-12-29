# ADR 0005: CI pinning and scope for T0.2

Status: accepted for T0.2 (2026-12-17), informed by the T0.2 research

## Context

T0.2 requires GitHub Actions CI: golangci-lint, eslint, unit
tests, image builds, Trivy scan, Syft SBOM, push to a registry on
`main`, with a failing test or critical CVE blocking a PR. The
spec's conventions also mention gitleaks, govulncheck, cosign
signing and SBOM per release. Research checked GitHub's secure-use
guidance (pin actions to a full-length commit SHA), the upstream
READMEs/releases of each action used, and the Trivy/Syft input
tables. It also found that branch-protection rulesets on a
*private* repo require GitHub Pro/Team/Enterprise (public repos
work on Free), so server-side enforcement may be unavailable on
this personal private repo.

## Decision

- Every `uses:` is pinned to a full 40-character commit SHA with
  the version in a trailing comment. SHAs were resolved from the
  upstream tags via the GitHub API at implementation time.
- eslint runs via setup-node + pinned pnpm + frozen install +
  the console `lint` script, not a third-party eslint action
  (the npm `@eslint/github-action` is deprecated upstream).
- Trivy gates on CRITICAL only (`severity: 'CRITICAL'`,
  `exit-code: '1'`, `ignore-unfixed: true`): a PR is blocked by
  fixed criticals, while HIGH and below stay visible in the
  table output without failing the job.
- SBOM (Syft, SPDX-JSON) is a workflow artifact per service.
- govulncheck runs as its own job (named in the spec conventions).
- Deferred to a release workflow: cosign signing, SBOM as a
  release asset, SARIF upload, and gitleaks as a separate action
  (revisit if native secret scanning stays unavailable).
- Dependabot covers github-actions, gomod, npm and docker
  (weekly). Note Dependabot *alerts* do not fire for SHA-pinned
  actions; version-update PRs still work.
- Local `make lint` uses golangci-lint when installed and falls
  back to `go vet` with a printed notice; CI always runs the
  real golangci-lint (pinned binary v2.16.0).
- Branch protection: attempt a `main` ruleset via the API once
  CI checks are green, requiring the stable check names defined
  in the workflow. If the plan rejects it, checks remain
  advisory and the PR body lists the exact repo settings for
  the owner to enable. Nothing may claim `main` is protected
  until the API accepts the ruleset.

## Consequences

Supply-chain risk from mutable action tags is removed, at the
cost of Dependabot alert coverage for actions. The CRITICAL-only
Trivy gate matches the T0.2 acceptance wording ("critical CVE")
but hides unfixed criticals (`ignore-unfixed`), a deliberate
tradeoff recorded here. Enforcement of the acceptance criterion
("blocked") depends on the account plan; the workflow makes it
true the moment a ruleset can be created, and false-green is
avoided by saying so in the PR body.
