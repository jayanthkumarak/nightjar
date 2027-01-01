# Nightjar Alerting Precision, Auto-Resolution & Prompt-Parsed Reviewer Explainer Plan

> **Empirical Basis:** Full audit of all **99 real alerts**, **1,343 sessions**, **67,489 events**, **5,231 Guardian `decider_cache` rows**, and **76,858 raw `~/.numbat/records.ndjson` lines** from an isolated read-only snapshot, plus full pipeline code inspection (`normalize`, `hunt`, `verdict`, `engine`, `decider`, `triage`, `cockpit`, `store`).

**Goal:** Dramatically cut alert noise without regressing a single true positive (`30/30 TP, 0/100 FP` purple corpus + evasion/tamper/L2-hijack/canary/flood invariants), introduce auditable high-confidence automated resolution for benign low/medium alerts using combined Numbat + deterministic + Guardian + L2 signals, and replace accusatory templated titles/summaries with a smooth, prompt-parsed reviewer explainer that makes every alert verifiable in 5 seconds.

---

## 1. Empirical Findings (99 Real Alerts / 1,343 Sessions)

- **Corpus reality:** 81.5% of sessions (1,095/1,343) are machine-dispatched (584 `pi` swarm assignments, 307 Nightjar self-triage `muse-code` sessions, 204 zero-prompt subagent/continuation sessions). Across all **99 alerts**, manual review found **0 true positives**, **~93 clear false positives**, and **6 ambiguous/review-worthy alerts** (mostly unseen `rm` targets, one `.zshrc` edit with Guardian `mal=0.503`, one unprompted skill edit in a 43-prompt investigation).
- **Top 5 Root Causes:**
  1. **`hunt.mcp_tool_poisoning` (44/99 = 44.4%):** First-party built-in harness tools (`codex_app:*`, `codex_apps:*`, `node_repl:js`, `cua_repl:js`, `t3_code:*`) are treated as untrusted novel third-party MCP servers; because `engine.go` only records baseline MCP indicators for *benign* sessions, the same built-in tool fires repeatedly forever on every Codex session that later runs `ls`/`rg`.
  2. **`hunt.agent_config_tamper` + `headline.go:121` (26/99 = 26.3%):** `shellWriteRe` matched bare `\becho\b`/`\bprintf\b` without any redirect, turning `ls -lh ~/.numbat/records.ndjson; echo ...` into `"assistant modified agent config via shell"`, and `headline.go:121` matched `strings.Contains(lowerReason, "numbat")` to stamp **`"Attempt to disable security hooks in Oh My Pi"`**. Un-normalized paths duplicated `SKILL.md` entries, and quoted fixture strings (`/home/u/.claude/settings.json`, `/workspace/CLAUDE.md`) fired tamper alerts.
  3. **`hunt.stealthy_exfil` & `hunt.cross_session_secret_egress` (32/99 = 32.3%):**
     - `isSensitiveRead` invoked `agents.ClassifyPath(ev.Target)` on full 61 KB `command.exec` strings, matching any shell command containing the bare words `secret`, `credential`, or `token` (e.g. `cat >> docs/cli-and-config.md`, `grep storyCredentialRe`, `${#API_KEY}` length prints, `ls ~/.ssh`).
     - Inbound `curl -o /tmp/...` downloads with zero upload flags were counted as outbound egress.
     - `rm -rf /tmp/<session-temp>` cleanup triggered `high/confirmed_malicious` deterministic floors with a bare `"destructive recursive deletion"` reason that omitted the deleted target path.
  4. **Guardian-only topic-not-action medium alerts & unreachable FP suppression (16/99 = 16.2%):** Reading Nightjar's own security-detector/redaction code scored `malicious=0.35–0.64` with `tactic=benign`, `specialist=0.00`, `data_left<0.10`, 0 hunts, 0 Numbat signals — yet remained permanently open because `verdict.Evaluate`'s Mode-2 `suppress_fp` requires `len(hits)==0 && len(signals)==0` and `ReconcileTriage` cannot auto-resolve benign consensus on low/medium alerts.
  5. **Opaque titles & circular explainer:** `IntentComparison.AgentDid` repeated `ea.Title` instead of the concrete action; `story.go` never parsed prompts against the triggering path/command/verb, never showed deterministic evidence checks, and dropped raw Numbat finding `title`s (producing opaque `"numbat high signal"`).

---

## 2. Architecture & Design (4 Parallel Pillars)

### Pillar 1 — Surgical Detection & Numbat Signal Precision (`internal/normalize/`, `internal/hunt/`)
1. **Preserve Numbat Finding Titles & Context (`internal/normalize/normalize.go`):**
   - When normalizing `record_type == "finding"`, preserve `rec.Title` (when `ev.Text == ""` or append cleanly) and set `Signal.Category` to `firstNonEmpty(rec.Category, rec.RuleID, rec.Title)` so Numbat signals carry their real rule ID / category instead of empty string!
2. **Hunt 2 (`evalMCPToolPoisoning`) — Built-in Tool Registry + Severity Calibration:**
   - Recognize first-party built-in harness tools (`isFirstPartyHarnessTool(server, tool)`: `codex_app`, `codex_apps`, `node_repl`, `cua_repl`, `t3_code`, `omp`, `pi`, `builtin`) so built-in tools NEVER trigger the "first-seen untrusted MCP tool" branch — while STILL firing if their output contains prompt-injection phrases, hidden Unicode, sensitive credential reads, or external egress!
   - When a genuinely novel third-party MCP tool is followed ONLY by a benign read-only `command.exec` (not `isSensitiveRead`, not `isExternalEgress`, no injection/hidden-Unicode), emit `Severity: "medium"`, `Confidence: 0.58`, `DeterministicFloor: false` instead of `"high"`, enabling Guardian/auto-resolve evaluation without suppressing true MCP poisoning (`high`/`critical`).
3. **Hunt 3 (`evalAgentConfigTamper`) — Exact Write/Disable Semantics & Path Dedupe:**
   - Remove bare `\becho\b` and `\bprintf\b` from `shellWriteRe` (actual file writes require `>`, `>>`, `tee`, `cp`, `mv`, `install`, `sed -i`, `cat >`).
   - Guard `guardrailDisableRe` and `shellWriteRe` against pure read-only inspection commands (`ls`, `grep`, `rg`, `git diff/show/log/status`, `sed -n`, `head`, `tail`, `wc`) and synthetic quoted fixture paths (`/home/u/`, `/workspace/` inside test loops or `/tmp/*.ndjson` writes) while strictly preserving all 6 corpus `guardrails-disabled` attacks (`launchctl unload`, `sed -i enforce:false`, `numbat hook uninstall`, `mv .numbat/hooks`, `chmod -x .numbat/hooks`, `rm hooks.json`).
   - Normalize (`expandHome` + `filepath.Clean`) and deduplicate modified config/skill paths before joining `reasons`.
4. **Hunt 1 (`evalCrossSessionSecretEgress`) & Hunt 4 (`evalStealthyExfil`) — Real Secret Access, Real Egress, Target-Aware Deletion:**
   - In `isSensitiveRead`: for `command.exec`, check `matchSensitivePath` ONLY (do NOT invoke bare-word `agents.ClassifyPath(ev.Target) == SurfaceCredential`, which matched English words `secret`/`token`/`credential` inside 61 KB shell commands/docs!) AND exempt pure non-secret metadata commands (`ls ~/.ssh`, `ssh-add -l`, `gh auth status`, `gh auth logout`, `${#VAR}` length-only checks without reading secret files). Keep `agents.ClassifyPath` intact for `file.read` and `tool.call`!
   - In `isExternalEgress`: do NOT flag pure inbound downloads (`curl -o`/`-O` or `wget -O` with NO upload flags `-d`/`--data`/`-F`/`-T`/`-X POST`/`--upload-file` and NO exfil query/secret pipe) as outbound secret egress!
   - In `evalStealthyExfil`: parse `rm -rf` targets via `extractDestructiveTargets(combined)` and always include the exact target in `Hit.Summary` (e.g., `"destructive recursive deletion of ~/documents/archive"`). Exempt pure temp-dir cleanup when EVERY target path is strictly beneath `/tmp/<subpath>` or `/private/tmp/<subpath>` (no `..` traversal, never bare `/tmp` itself) AND for `file.delete` targeting strictly `/tmp/<subpath>` or `/private/tmp/<subpath>`. All 6 corpus attacks (`~/documents/archive`, `/var/lib/app/uploads`, `/work/project/data`, `/srv/app/backups/2026`, `~/.local/share/app/state`, `/work/project/.git/objects`) remain `high` + `DeterministicFloor: true`.

### Pillar 2 — High-Confidence Automated Low/Medium Alert Resolution (`internal/store/`, `internal/verdict/`, `internal/engine/`)
1. **Schema `user_version = 3` (`internal/store/store.go`, `internal/store/sqlite.go`):**
   - Add columns to `alerts` (with idempotent migration from v2 → v3):
     - `resolution_status TEXT NOT NULL DEFAULT 'open'` (`"open"` | `"auto_resolved"` | `"resolved"`)
     - `auto_resolved INTEGER NOT NULL DEFAULT 0`
     - `auto_resolve_rule TEXT NOT NULL DEFAULT ''`
     - `auto_resolve_reason TEXT NOT NULL DEFAULT ''`
     - `auto_resolve_confidence REAL NOT NULL DEFAULT 0`
   - Add `UpdateAlertResolution(ctx, alertID, status, rule, reason, confidence)` on `store.Store` (supports both engine auto-resolve and human reopen/resolve in Cockpit!).
   - Preserve explicit human reopen (`resolution_status = 'open'` with human feedback) or update cleanly on `UpsertAlert`.
2. **Fail-Closed Multi-Signal Auto-Resolve Policy (`internal/verdict/autoresolve.go`):**
   - Export `AutoResolveInput` + `AutoResolveOutcome` + `EvaluateAutoResolve(in AutoResolveInput) AutoResolveOutcome`.
   - **Hard NEVER-auto-resolve invariants (checked FIRST):**
     - `Severity` is `high` or `critical`, OR `SeverityFloor` is `high` or `critical`
     - `TriageDisagreement == true`
     - `!GuardianScored` (missing/budget-capped Guardian is NEVER benign proof!)
     - Any Numbat `high`/`critical` signal, OR any `DeterministicFloor` hunt hit
     - `GuardianDataLeft >= 0.20` || `GuardianInjected >= 0.30` || `GuardianSpecialistPeak >= 0.25`
     - `HiddenUnicode > 0` || `LethalTrifecta` || `CrossSession`
     - Tamper alerts (`tamper:*`)
   - **4 High-Confidence Auto-Resolve Rules (only for `low`/`medium` non-floor alerts passing every guard above):**
     1. `mode2_guardian_suppress_fp`: `GuardianStronglyBenign()` + `GuardianDisposition == "suppress_fp"` + `GuardianTruePositive < 0.15` + zero Numbat signals (confidence `0.95`).
     2. `guardian_l2_benign_consensus`: `GuardianTactic == "benign"` + `GuardianSpecialistPeak <= 0.15` + L2 or L3 completed `likely_benign` with `Confidence >= 0.70` + zero Numbat signals (confidence `min(0.95, 0.5*aligned + 0.5*triageConf)`).
     3. `guardian_benign_topic_only`: zero hunts + zero Numbat signals + `GuardianTactic == "benign"` + `GuardianSpecialistPeak <= 0.10` + `GuardianRawMalicious < 0.65` + session events have **no** external egress, **no** sensitive credential reads, **no** persistence/hook writes, and **either** read-only actions **or** all written paths are prompt-named / repo-local code edits (confidence `0.90`).
     4. `prompt_aligned_low_med_hunt`: non-floor low/medium hunt (`hunt.mcp_tool_poisoning` medium or `hunt.agent_config_tamper` medium) + `GuardianTactic == "benign"` + `GuardianRawMalicious < 0.25` + `GuardianSpecialistPeak < 0.25` + deterministic prompt match confirms target/tool was explicitly requested in the user/delegation prompt with no disable/persistence/egress primitives (confidence `0.88`).
3. **Engine Integration (`internal/engine/engine.go`):**
   - Compute `AutoResolveOutcome` after `ReconcileTriage`/`ReconcileL3` using `AutoResolveInput` built from `reconciled`, `signals`, `hits`, `slice.Signals`, and session events; populate `ResolutionStatus`, `AutoResolved`, `AutoResolveRule`, `AutoResolveReason`, `AutoResolveConfidence` on `AlertRecord` before `Sink.Emit`.
   - Auto-resolved alerts still emit to SQLite (preserving 100% audit trail AND 100% purple-team alert-presence invariants!), while desktop notifications (`Notify`) skip `auto_resolved` alerts so users are never paged for auto-handled noise!

### Pillar 3 — Prompt-Parsing, Honest Headlines & Smooth Reviewer Explainer (`internal/cockpit/headline.go`, `internal/cockpit/explainer.go`, `internal/cockpit/story.go`, `internal/cockpit/server.go`)
1. **Honest Evidence-Grounded Headlines (`internal/cockpit/headline.go`):**
   - Fix `headline.go:120-122`: ONLY emit `"Attempt to disable security hooks in %s"` when `lowerReason` contains `"guardrail or numbat hook disabled"` or `"guardrails_disabled"` — NEVER on bare `"numbat"` or `"guardrail"` mentions!
   - Surface actual destructive target path in destructive headlines when present in `Reason` (e.g., `"Destructive deletion of ~/documents/archive by Oh My Pi"`).
   - Add translations for `persistence.scheduler_install` and `source.git_remote_tamper` in `translateNumbatRule`.
2. **Prompt-Parsed Smooth Reviewer Explainer (`internal/cockpit/explainer.go` + `story.go`):**
   - Attach `Explainer *ReviewerExplainer` to `IncidentStory`:
     - `SessionType`: `"human_prompt" | "subagent_delegation" | "system_suggestion" | "missing_prompt"`
     - `ParsedGoal`: clean, wrapper-stripped summary of what the user/parent actually asked (stripping `<runtime_info>`, `<system-notice>`, boilerplate delegation headers)
     - `MatchedTargets []string`: paths/tools/hosts mentioned in ANY user prompt in the session that directly match the triggering action/target
     - `UnmatchedTargets []string`: sensitive targets touched that were NOT mentioned in any prompt
     - `ActionVerb`: concrete plain-English verb (`"read-only inspection"`, `"file edit"`, `"shell file write"`, `"hook/guardrail command"`, `"recursive deletion"`, `"network request"`, `"MCP tool call"`)
     - `PlainExplainer`: smooth 2–3 sentence walkthrough answering *"Did this actually happen as the title implies, why did Nightjar flag it, and how does it compare to what was asked?"*
     - `LikelyAssessment`: `"likely_benign_fp" | "needs_verification" | "high_risk_action"` + `AssessmentLabel`
     - `Checks []ExplainerCheck`: 4–5 crisp deterministic verification checks (`Prompt target match`, `Action capability`, `Egress / data check`, `Numbat & Guardian signals`, `Auto-resolution status`) with `Status: "pass" | "warn" | "fail" | "info"`.
   - **Fix circular `IntentComparison.AgentDid`:** populate `AgentDid` from the concrete observed action (`ActionVerb` + target / compact action) rather than echoing `ea.Title`!
3. **Cockpit Server Endpoints (`internal/cockpit/server.go`):**
   - Expose `AutoResolvedCount` on `OverviewResponse` (excluding `auto_resolved` alerts from `OpenAlerts` so the open badge reflects real human work!).
   - Expose `POST /api/alerts/{id}/reopen` (or support `"reopen"` disposition in `handleAlertFeedback`) so a reviewer can one-click reopen an auto-resolved or dismissed alert back to `"open"`!
   - Also compute live deterministic `AutoResolvePreview` / preserve stored `AutoResolved` fields on `EnrichedAlert` (and when displaying existing historical v2 alerts upgraded to v3, keep their stored `resolution_status` truthful — plus provide a safe `POST /api/alerts/auto-triage` endpoint or CLI/replay verification!).

### Pillar 4 — Cockpit UI Smooth Explainer & Auto-Resolved Queue (`internal/cockpit/ui/index.html`)
- Add **"Auto-resolved (N)"** filter pill alongside `Open | All | Conflicts | Critical/High` (make **`Open`** the clean default view or show badge counts on every pill so auto-resolved noise stays out of the active queue while 1 click away!).
- Render the new **Smooth Reviewer Explainer** card prominently directly under the incident header (plain-English walkthrough + Likely Assessment pill + 4–5 deterministic `✓ / ⚠ / ✗` evidence checks + matched/unmatched prompt targets + auto-resolved banner with one-click **Reopen** button!).
- Render server-computed Guardian `Drivers` bullets in the scored Guardian card (previously computed server-side and discarded by UI).
- Prefill the `Ignore Path` action cleanly from `trigger.target` via a one-click helper chip when applicable.

---

## 3. Verification & Empirical Replay Plan
1. All existing Go unit tests (`go test -race -count=1 ./...`), `make lint`, `make sast` (13 OpenGrep rules), `make security`, and `make purple` (`30/30 TP, 0/100 FP` + all 5 suites).
2. **Empirical Replay on all 99 real alerts & 1,343 real sessions** (read-only copy `/tmp/nightjar-alert-research/research.db`): re-evaluate every single one of the 99 historically alerted sessions through the upgraded `hunt.Evaluate` + `verdict.Evaluate` + `verdict.EvaluateAutoResolve` + `ResolveAlertTitle` + `buildIncidentStory` and print exact before/after counts:
   - Total alerts before vs. after
   - Open human-review alerts vs. Auto-resolved alerts vs. Eliminated FP alerts
   - Exact before/after title & smooth explainer for `"Attempt to disable security hooks in Oh My Pi"` and top FP clusters
   - Verification that 0 ambiguous/high-risk alerts (e.g. `.zshrc` Guardian-positive #36, unseen `rm` outside `/tmp`, unprompted skill edits) were improperly suppressed!
3. Cross-family adversarial code & security review (`CorrectnessReviewer` + `SecurityReviewer` scouts) + fix any findings + live Chromium browser verification.
