# Nightjar — Agent Learnings & Handoff (30 Dec 2026)

Purpose: everything a fresh frontier model needs to pick this project up and keep moving
without re-deriving it from transcripts. Companion docs: `docs/roadmap-v1.0.md` (plan),
`docs/capsem-compatibility-assessment-2026-12-30.md` (Capsem research),
`docs/pentest-report-2026-12-29.md` (NJ-RT-01..26, all fixed).

## 0. State at handoff

- Repo: github.com/jayanthkumarak/nightjar, branch `main`, release candidate **`v1.0.0-rc.1`** (Apache-2.0 `LICENSE` added).
- Platform posture (locked by owner): **macOS + Linux GA, Windows Preview**.
- Capsem posture (locked by owner): **v1.5 target** (assessment errata synced; no integration code in v1.0).
- Local checkout: `Documents/Research/Project NIGHTJAR/nightjar`. A second checkout at
  `~/src/nightjar` mirrors `main` for the live LaunchAgent install (see §7).
- User-owned untracked files that must never be committed/deleted:
  `docs/remind-me.md` and root `nightjar` binary.
- Live service: LaunchAgent `com.nightjar.agent` runs `~/.local/bin/nightjar watch`
  on `127.0.0.1:7744` (currently stamped `bb3c279`, post-rc.1 judge-wave code).
- Post-rc.1 additions on `main`: Guardian firehose budget (2,400/hr · 20,000/day ·
  $5/day), Sessions/Activity Explorer over all normalized events, quota circuit
  breaker, IncidentStory narrative, 3-tab Cockpit consolidation. CI 6/6 green at
  `7e39724` (incl. Windows path-separator fix in `shortenHomePath`).

## 1. What Nightjar is

Single static Go binary (Go 1.26, CGO-free, modernc SQLite WAL) that tails Numbat
0.5.0 NDJSON telemetry (`~/.numbat/records.ndjson`), runs deterministic hunts,
scores with the Perplexity Guardian Decider (L1), reconciles Muse/OMP/AgentAPI/
generic-HTTP L2/L3 triage, and serves a loopback Cockpit UI. Companion tools:
Numbat (host hooks/rules), Gleaner (batch audit + detector comparison, repaired —
see §4), Capsem (assessed only, not integrated — see §9).

## 2. Hard invariants (do not regress)

1. Deterministic floors are not negotiable: L2/L3/Guardian can raise or annotate,
   never silently lower severity below `SeverityFloor`, and disagreement stays
   visible (`TriageDisagreement` + persisted `DisagreementReason`) even when L3
   resolves it — resolution goes in the reason trail, flag preserved.
2. Privacy: operator `IgnorePaths` filter events before every external egress
   (Guardian slice, triage prompts/workspaces, Agent API, Gleaner export).
   All-ignored sessions alert locally only (zero egress). Redaction is
   pattern-based and NOT exhaustive; the local DB stores source fields as
   received (README says so honestly — do not re-add blanket pre-storage claims).
3. Loopback Cockpit trust boundary: Host allowlist on all methods, Origin==Host
   + Sec-Fetch-Site for browser mutations, per-process CSRF token required when
   Origin present, JSON Content-Type on body mutations. No-Origin local CLI/Tern
   calls are exempt by design — that is NOT operator authentication; any future
   privileged control (e.g. Capsem stop) needs a real authenticated channel first.
4. No silent mutation: hooks, services, shell edits, auto-update, model egress
   are explicit opt-ins. Installers never sudo/UAC, never edit profiles.
5. Unsupported ≠ benign: missing/failed/cooled-down/not-configured analyst stages
   render as those states (persisted in `triage_stages`), never as clean results.

## 3. Triage architecture (Milestone 3, landed)

- One `triage.Runner` interface (RunL2/RunL3). `NewTieredRunner(l2, l3)` composes
  different providers per tier; CLI: `--triage` legacy alias sets both,
  `--l2-provider`/`--l3-provider` override per tier. Defaults: **watch `off`,
  scan `off`, cockpit `off`** (zero-account baseline; configurable via `~/.nightjar/config.yaml` and `nightjar init`).
- Providers: `muse` (CLI subprocess), `omp` (CLI), `perplexity-agent` (Agent API),
  `openai-compat` (`internal/triage/http_openai.go`):
  HTTPS required off-loopback, redirects disabled (even for custom `Client`), TLS 1.2+,
  IMDS (`169.254.0.0/16`, `fe80::/10`) and NAT64 (`64:ff9b::/96`) ALWAYS blocked even under
  `AllowPrivate: true`, CGNAT `100.64.0.0/10` / benchmarking / reserved / doc ranges blocked
  when `AllowPrivate: false`, 4 MiB body cap, metadata-first L3 budgeting with `[TRUNCATED]`
  marker, nonce-fenced inline case files, stateless `BuildL3InlinePromptWithNonce`, and
  `ModelsCorrelated()` helper. `ReconcileTriage`/`ReconcileL3` enforce real confidence thresholds
  (`0.70`/`0.60`/`0.65`) and never emit false `"guardian+l2+l3 benign consensus"` when L2 disagreed.
  No vendor-domain bans in product code (owner may choose any endpoint).
- Credentials by reference only: `--triage-api-key-env NAME` (env var name, never
  the value), keychain on macOS, none for loopback. Keys never in argv/logs/config.
  Subprocesses get filtered env (unrelated cloud secrets stripped; Muse/OMP still
  inherit more than the HTTP runner — known residual, see §10).
- Budgets are one shared pool: `ExecCounterStore` in SQLite (200/day, 180
  non-critical reserve via `dailyCapLimit`), charged on execution start/receipt.
  MuseRunner re-reads the store on every acquire (no stale cache). HTTP runner
  additionally has in-flight concurrency caps (`MaxConcurrentExecs` default 2,
  L2 reservation semantics mirror Muse). `wireTriageExecStore` must be called for
  every runner construction site (watch/scan/cockpit — all wired now).
- Every attempt persists a `triage_stages` row (tier/provider/model/status/
  disposition/severity/confidence/headline/error_class/times) via engine AND
  cockpit deep-triage (`triage.ProviderName`/`ErrorClass` exported — do not
  re-duplicate these helpers; that duplication was judge finding #1).
- `--zdr`/`NIGHTJAR_ZDR=1|true` (exact match, case-sensitive) refuses Gleaner
  audit+tune, and forces openai-compat offline (loopback only). `--triage-offline`/
  `NIGHTJAR_TRIAGE_OFFLINE` does the same without ZDR semantics. ZDR does NOT
  enforce retention inside external `muse`/`omp` CLIs — documented, don't oversell.
- Agent API runner: `web_search`/`fetch_url` are opt-in fields (default off);
  when no tools are selected it bypasses `AskWebGrounded` (which silently
  defaults empty tools to web_search) via direct `Client.Create`.

## 4. Gleaner contract (repaired, commit 12f90fe + judge wave)

- Real CLI is flat: `gleaner [--batch] <TASK_ROOT>`, input on stdin, committed
  `.gleaner/<name>/task.json` must byte-match Git HEAD. Nightjar bundles three
  task roots under `policy/gleaner/` embedded via `policy/policy.go`; the default
  (no `--config`) root is byte-compared to the embedded task so a merely-cloned
  repo cannot redirect the endpoint/key. Explicit `--config` = operator-trusted.
- Audit: async batch (`decider.batch.mode: resume`, model `pplx-decider-v1.3`).
  `--status` polls (`--batch-status`, no input). `--resume` REPLAYS the retained
  redacted export (`~/.nightjar/gleaner/resume/<sha256(root)>/`) because upstream
  rebuilds cases by byte-matching the submitting run's stdin — empty stdin
  yields zero cases. Single retained snapshot per task: submit and resume
  sequentially; a second submission replaces the snapshot and orphans the first
  batch (documented in cli-and-config.md).
- Tune: event records only (event_id required), comparison command anchored to
  `numbat rules test --json` via Gleaner records mapping; shell form allowed only
  in exact anchored shapes (optional `exec`, exact flags, no newlines, no env
  wrapper, binary/expansions from a whitelist). `plan.comparison.prepare` rejected.
  Repo-relative `--rules-dir` only (absolute/escaping rejected, incl. symlink-resolved).
  `shell_parse` must be `"ok"` — degraded parses fail closed (documented; Gleaner
  has no unknown-coverage class, and counting them as misses would lie).
- Exports: decoded-JSON scrubbing (embedded JSON strings recursed, valid JSON
  guaranteed), O_EXCL 0600 files in 0700 dirs, per-run temp dirs, stdout spilled
  losslessly >1MiB to `output_path`, stderr bounded+scrubbed in errors.
- `--canary open-prs` REPLAYS approved existing PRs in a clone; it never opens
  PRs. It runs PR code as the user — explicit opt-in only.
- Updater: Gleaner has no `--version` (probe `--help`); release installs clear the
  stale cargo `.gleaner.rev` identity; `.release` sidecar is hash-bound.

## 5. Numbat rules (policy/rules/)

Four single-rule files (Numbat 0.3.0 rejects multi-rule `rules:` files):
`nightjar.mcp.config_tamper` (critical, enforce), `nightjar.agent.settings_override`
(critical, enforce), `nightjar.agent.rules_file_tamper` (high),
`nightjar.credential.egress_via_command` (critical, monitor-only).
Enforce-capable rules use PARSED shell semantics (`shell_commands`: redirect
targets, tee/cp/mv/install destinations, sed -i targets incl. combined clusters
like `-Ei`/`-ni`; attached `curl -o<path>`/`--output=<path>`/`wget -O<path>` forms).
Readers/copy-sources/quoted examples must NOT match — companion `*_tests.yaml`
fixtures pin this (54 tests). `enforce: true` only blocks when the operator has
separately installed Numbat hooks with `--enforce`; a rule match alone blocks nothing.

## 6. Cockpit

- Timeline per alert: Detected(L1) -> L2 stage(s) -> L3 stage(s) -> Consensus ->
  Human review (feedback + Escalate to L3 button). Stages from `triage_stages`;
  legacy alerts show prior dossier + unavailable-history note.
- `disagreement_reason` persisted on alerts (additive column) and synced in
  UpsertAlert ONLY when the upsert carries triage JSON — a non-triage re-eval
  must not wipe a real disagreement (cooldown-skipped evaluations carry none).
- Web investigations persist server-side (`investigations` table,
  `GET /api/alerts/{id}/investigations`); UI hydrates from server, memory cache
  is fallback only.
- Deep-triage (`POST /api/alerts/{id}/deep-triage`) is at parity with engine L3:
  IgnorePaths on packet, webIntel scrubbed, stage rows (completed/failed/
  skipped_cooldown), ReconcileL3 with floor = max(stored, recomputed), upsert
  failure after successful L3 returns 500 (never silent stale success).

## 7. Deployment / live instance

- Cross-compile verified: darwin/linux/windows x amd64/arm64. Windows file
  identity uses NTFS file index via `GetFileInformationByHandle`
  (`internal/hunt/fileid_windows.go`); unix uses exact Dev/Ino. Single-instance
  lock: flock (unix) / LockFileEx (windows), build-tagged in `cmd/nightjar/`.
- `nightjar version` works (ldflags `-X main.version=`; plain `go build` prints
  `dev`). Standalone binary: purple fixtures embedded (`internal/purple/testdata`),
  checkout fixtures win in-tree.
- Release pipeline (`.github/workflows/release.yml`): `verify` job (read-only:
  vet/test/purple) -> `release` job (contents+id-token+attestations write):
  6-target builds, checksums.txt, attestation **tag pushes only**, gh release.
  Actions SHA-pinned (attest/upload-artifact pins verified via `gh api` lookups).
  No tag has been cut yet — first tag needs owner decisions (below).
- Installers: `scripts/install.sh` / `install.ps1` — user-scoped, checksum
  fail-closed, attestation when `gh` authed (warns otherwise), `.prev` retained,
  `--uninstall` preserves data. CI `installer-smoke` replays against a loopback
  fixture with a curl shim (no base-URL override in production scripts).
  install.ps1 has no local pwsh parse here; CI windows-test exercises -Help/-Uninstall.
- Live update procedure (used repeatedly): in `~/src/nightjar` (separate checkout,
  LaunchAgent `com.nightjar.agent` runs `~/.local/bin/nightjar watch`):
  `git pull --ff-only`, `go build -ldflags "-X main.version=<shortsha>"`,
  copy to `nightjar.new` + atomic `mv`, `launchctl kickstart -k gui/$(id -u)/com.nightjar.agent`,
  verify `curl localhost:7744/api/overview`.

## 8. Verification map (commands that prove claims)

- `go vet ./...` — clean. `make test` — go test -race ./... (20 pkgs).
  `make purple` — 5 suites. `numbat rules check --rules-dir policy/rules` — 55 rules, 54 tests.
- Real-binary Gleaner/Numbat tests in `internal/gleaner/real_cli_test.go` run the
  installed CLIs against a loopback mock (skip cleanly if absent). Never claim
  live-Perplexity verification from these.
- GitHub CI: 6 jobs incl. windows-test (all but gleaner/demo shell-fixture pkgs)
  and installer-smoke. Public repo => Actions minutes free; private repos hit
  billing blocks when the free quota/payment fails (jobs die in ~7s with
  "payments have failed or spending limit" annotations — check annotations first
  before debugging code when CI "fails" instantly on a private repo).

## 9. Capsem (assessed, NOT integrated)

Full assessment: `docs/capsem-compatibility-assessment-2026-12-30.md` (+PDF).
Facts: Capsem 0.8.0 local gateway (port discovered, bearer token, operator vs
delegated scopes), timeline (5 layers, bounded, no cursor) + history (exec+audit,
offset-paged — not redundant), security/latest routes exist in source but were
absent from the generated OpenAPI examined, `/events` WS is operator-only
wake-up (no replay), pending asks carry summaries only (no command/body/args),
guest audit cannot be blocked retroactively, stop deletes temporary VMs.
Recommendation stands: optional read-only adapter first, only after a
disposable-VM proof and a Cockpit control-auth decision. Corporate OTLP in
0.8.0 is metrics-only; Sigma sender not wired. Do not build Capsem code until
the owner answers the §11 decisions.

## 10. Process learnings (how work was orchestrated, what bit us)

- Model routing: default changed over time by owner directive. Current: ALL
  subagents (task/scout/reviewer/security-reviewer) on
  `openrouter/meta/muse-ember-1.1:max` (session override; a saved fallback chain
  muse-code->openrouter also exists in cfg). Gemini Neon is NOT used anymore
  except when the owner explicitly asks for a Neon judging pass (one was done
  via OpenRouter Neon high; its findings drove the judge wave). If Neon is
  blocked/lost, cut losses quickly — a parked reviewer produced nothing once.
- Subagent pattern that worked: edit-only workers (no tests/gofmt/commits),
  disjoint file ownership per agent, orchestrator runs gofmt+vet+tests once at
  phase end, corrective agents for found breakage. Never let two agents edit
  the same file in parallel.
- Commit namespace (`eval commit`) attribution breaks after orchestrator gofmt
  reorders hunks: it produced a PARTIAL commit once (tests/sanitize missing,
  HEAD broken). Recovery used explicit `git add <paths>` + commit, documented in
  the commit body. Prefer whole-file explicit staging for large multi-agent diffs;
  namespace is fine for small clean diffs. Always `git status` after committing
  and verify HEAD tree compiles before pushing.
- Persistent bash session leaks env: an `export HOME=<temp>` from an installer
  smoke test persisted and later made `gh`/`ssh` look logged out ("not logged
  into any GitHub hosts") while pushes mysteriously failed. If auth suddenly
  vanishes mid-session, check `echo $HOME` first. Smoke tests must use
  `env HOME=... cmd` form, never bare `export`.
- Edit tool truncates payloads at some HTML/backtick boundaries in this harness;
  the Cockpit UI agent hit it too and recovered with count-asserted scripted
  replacements. Verify UI diffs line-by-line (`git diff`) after any large UI edit;
  JS runtime errors are invisible to Go tests — check served-page behavior when it matters.
- Reviewer value ordering: independent review AFTER implementation caught real
  blockers twice (Neon: resume empty-stdin, prepare, command grammar; Ember:
  env_var injection, expansion anchors, stale updater identity, sed clusters).
  Judge-style reviews catch cross-path drift (secondary callers missing new
  invariants) better than per-slice reviews. Budget one judge pass per milestone.
- Swarm comms (Letta study + harness facts): OMP already has peer DM
  (`write agent://<id>`, `task.peerMessaging=true` default), main-only broadcast
  (`agent://all`), Agent Hub steering UI, and eval `agent()` handles. There is
  NO persistent shared message board; DMs are point-to-point. Letta found
  message-board peer collaboration wins on long-horizon tasks (real-time
  unblocking, failed-hypothesis sharing) at higher token/context cost;
  orchestrator-only relay (metaharness) was weakest there. Working pattern here:
  orchestrator-owned disjoint slices + peer DMs reserved for blockers/discoveries
  + orchestrator-curated ledger (this file). Do not force board chatter onto
  disjoint parallel slices.

## 11. Open items / post-v1.0-rc.1 decisions

1. Code signing: Apple Developer ID notarization, Windows Authenticode (paid
   identities) — unsigned friction currently documented on `site/index.html` and `docs/getting-started.md`.
2. Website hosting/domain for `site/index.html` (e.g. GitHub Pages or custom domain).
3. Capsem v1.5 proof & authority/retention decisions before any adapter work (§9).
4. Known residuals: Muse/OMP subprocess env inheritance is broader than the
   HTTP runner's; OMP daily caps are process-global; Windows desktop notifications
   remain no-op (browser open now works via loopback-validated `rundll32`);
   Gleaner `audit`/`tune` remain checkout-only with single-snapshot sequential resume;
   degraded `shell_parse` fails tune closed by design; `CostStatus` persistence
   and bounded 429/5xx HTTP retries deferred post-RC.
