# ADR 0011: Branch protection waived — private-repo rulesets need GitHub Pro (Gate 0)

Status: accepted waiver, 2026-12-17 (owner instruction: proceed with the
three Gate 0 fixes from the independent Phase 0 review)

## Context

Gate 0 fix 2 (from the Neon gate review, CONDITIONAL-GO conditions)
required `main` branch protection requiring CI checks, because T0.2's
acceptance criterion is "a PR with a failing test or a critical CVE is
blocked" (spec line 848) and without protection CI is advisory only.
The ruleset prepared in T0.2 (pull-request rule, no-delete/no-force-push,
18 required status-check contexts covering every CI job) was submitted
to the GitHub API on 2026-12-17:

```
POST /repos/jayanthkumarak/nightjar/rulesets
→ HTTP 403 "Upgrade to GitHub Pro or make this repository public to
  enable this feature."
```

Repository rulesets on a private repository owned by a personal
account require GitHub Pro. The repository is private
(`jayanthkumarak/nightjar`), so enforcement is plan-gated, not merely
unconfigured.

## Decision

- Accept an explicit owner waiver of server-side merge blocking for
  `main` until the repository plan changes (upgrade to Pro, make the
  repo public, or move it under a plan/org where rulesets are
  available). The prepared payload is retained in the Gate 0 fix PR
  record and can be resubmitted unchanged once eligible.
- Interim mitigation: every PR's checks are verified fully green
  (`gh pr checks`) before the owner merges, as has been the practice
  for PRs #1–#7. This is discipline, not enforcement, and is recorded
  as such.
- Secret scanning (`gitleaks`, conventions line 1115) remains deferred
  from T0.2/ADR 0005; it is not waived by this ADR and should land
  before Phase 1 secret-handling code (T1.1 enrolment/HMAC) merges.
  That sequencing is now a named Phase 1 entry condition.

## Consequences

T0.2's criterion stays formally unmet on the server side; the Phase 0
gate review's CONDITIONAL-GO condition 2 is satisfied by waiver, not
by enforcement. Revisit triggers: any plan upgrade, repo visibility
change, or the start of Phase 1 secret-handling work — whichever
comes first should re-raise both branch protection and `gitleaks`.
