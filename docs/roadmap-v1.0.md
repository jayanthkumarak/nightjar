# Nightjar v1.0 Roadmap — Deployment, Modular Triage, and Cockpit

Status: plan, 30 December 2026. Baseline `940f9ad` (includes the Gleaner/Numbat repair `12f90fe`).
This document records verified current behavior, the target v1.0 shape, and the order to build it in.
Nothing here is a claim that a milestone is finished until its acceptance checks pass.

## Principles

1. **Zero-account baseline.** A fresh install works with no API key, no subscription and no network model:
   deterministic Numbat rules + Nightjar hunts + local store + Cockpit. External models are opt-in.
2. **No silent mutation.** Hooks, background services, shell-profile edits, auto-update and model egress
   each require explicit user consent. Default install changes only files under the install/state dirs.
3. **Honest states.** `observed`, `detected`, `pending`, `denied`, `stopped`, `unavailable`, `not configured`
   and `unknown` are distinct, stored and rendered. A missing/failed model stage is never shown as benign.
4. **No duplicate recorders by default.** Where another runtime (for example Capsem) already records an
   activity, Nightjar references and correlates that evidence instead of copying it wholesale.
5. **Deterministic floors are not negotiable.** Model output (L1/L2/L3) can raise, explain or annotate an
   alert; it can never lower a deterministic floor silently. Disagreement is shown, not averaged away.

## Verified current state (30 Dec 2026)

| Area | Verified fact |
| --- | --- |
| Builds | darwin/arm64, darwin/amd64, linux/amd64, linux/arm64 compile. windows/amd64+arm64 **fail**: `syscall.Stat_t` (`internal/hunt/source.go:392`), then `syscall.Flock` in the single-instance lock (`cmd/nightjar/main.go`). |
| Standalone binary | `nightjar purple` fails outside a checkout (reads `testdata/numbat/labels.yaml` and globs fixtures from `--repo`); `nightjar version`/`--version` print usage and exit 2 (no version command). |
| Releases | No LICENSE file, no published Nightjar release, no release workflow. Two archive tags only. Install today = clone + Go 1.26 build. |
| Triage defaults | `--triage` defaults to `muse` for `watch` (`cmd/nightjar/main.go:483`) — new installs depend on the owner's Muse Code subscription. `scan` defaults to `off`. |
| Triage defects (verified) | Prompt scrubbers built with `NewScrubber(nil)` drop `IgnorePaths` (`internal/triage/triage.go:190,261`); Agent API L3 unconditionally enables `fetch_url` (`internal/triage/agentapi.go:68`); Cockpit checks disposition `"CLOSE"` (`internal/cockpit/server.go:1069`) while the rubric/verdict use `"suppress_fp"`; `wireTriageExecStore` is wired only in `watch` (`main.go:568`), not `scan`/`cockpit`; `CooldownGuard.AcquirePriority(..., true)` is never called with `true` outside tests; triage errors/cooldown rejections are swallowed (not persisted); L3 output is never reconciled into the verdict; confidence is dropped before reconciliation. |
| Cockpit | Stages are stacked blocks, not one timeline. Absent vs failed vs not-configured analyst stages are indistinguishable. Web-investigation results live only in browser memory. Server accepts `escalate_l3` feedback; the UI has no button for it. |
| Gleaner | Repaired in `12f90fe`: bundled committed tasks, stdin export, async batch `--status`/`--resume`, anchored `numbat rules test` comparison. Verified against installed binaries with a loopback mock; no live Perplexity call. |
| Capsem | Assessment complete (`docs/capsem-compatibility-assessment-2026-12-30.md` + PDF). No Capsem code in Nightjar. Decision-gated (Section "Capsem track"). |

## Milestone 1 — Cross-platform primitives (builds everywhere)

Goal: `GOOS=windows/amd64`, `windows/arm64`, `linux/*`, `darwin/*` all compile and run the core loop.

- [ ] File identity + single-instance lock behind build tags (unix exact, Windows approximated/documented).
- [ ] `nightjar version` prints a real version (ldflags-injected `main.version`, `--version` alias, exit 0).
- [ ] Standalone `purple`: embed the Numbat fixtures (`go:embed`) or report the corpus suite as unavailable
      with a clear message — never a raw file-not-found failure. `doctor` must pass from any cwd.
- [ ] Windows runtime parity where cheap: `.exe` managed-bin detection, `%LOCALAPPDATA%` dirs,
      `rundll32 url.dll,FileProtocolHandler` browser open, `doctor` managed-path checks with `.exe`.
- [ ] CI: cross-compile matrix job (6 targets) + Windows test job. Acceptance: all builds green; unix tests unchanged.

Out of scope: Windows ACL hardening beyond documented limits, desktop notifications on Windows/Linux
(report as unavailable honestly instead of silent no-op).

## Milestone 2 — Releases, installer, upgrades

Goal: one command installs Nightjar user-scoped on macOS/Linux/Windows; upgrades and uninstall are safe.

- [ ] Release workflow (GoReleaser or plain Go): `CGO_ENABLED=0`, 6 targets, tar.gz (zip on Windows),
      `checksums.txt` (SHA-256). Immutable GitHub Release per tag.
- [ ] Provenance: GitHub artifact attestation (`actions/attest-build-provenance`, `id-token: write`) bound to
      `jayanthkumarak/nightjar`. Checksums alone only prove archive↔checksum consistency (same-origin trust);
      attestation provides the independent publisher identity. Document both tiers honestly.
- [ ] `install.sh` / `install.ps1`: detect OS/arch, download pinned release, verify checksum + attestation
      when `gh` is available (warn, don't silently skip, when it is not), install to `~/.nightjar/bin`
      ( `%LOCALAPPDATA%\Nightjar\bin` on Windows), **no sudo/UAC**, idempotent re-runs, `--uninstall`.
- [ ] Self-update later reuses the same verification; installer re-run is the v1.0 upgrade path.
      Rollback = previous binary retained as `.prev` + installer downgrade instruction.
- [ ] Signing (Apple Developer ID notarization, Windows Authenticode): **owner decision** — needs paid
      identities. Until then, document unsigned-binary friction honestly (Gatekeeper/SmartScreen).

## Milestone 3 — Modular L2/L3 analysts (no personal subscription)

Goal: L2 and L3 are independently selectable; new installs default to `off`; no feature requires Muse Code.

- [ ] Independent provider selection per tier, keeping the legacy combined triage flag as a compatibility alias that sets both. Existing explicit Muse configurations keep working; only the new-install default changes to off.
- [ ] One generic OpenAI-compatible HTTP runner beside the existing Muse, OMP and Perplexity Agent runners. Contract: structured JSON only (reuse the strict report parser), HTTPS required off-loopback, redirects disabled, TLS 1.2+, 4 MiB body cap, private/link-local dial blocked unless allow_private is set, offline mode blocks all non-loopback dials. No vendor domain bans or hard-coded provider lists in product code.
- [ ] Credentials by reference only: env:VAR_NAME, keychain service on macOS, or none for keyless loopback. Never raw secrets in CLI flags or config files, never a Perplexity key reused for a different endpoint, and CLI subprocesses (Muse/OMP) get a minimal env allowlist instead of the full parent environment.
- [ ] Honest cost accounting: each usage record carries measured, estimated, local_free or unknown cost status. Unknown pricing is never recorded as zero while claiming a USD cap; when price is unknown, enforce call and token caps instead and label the UI unpriced.

- [ ] Shared stage guard for all runners: persistent SQLite-backed call/token/day quotas with a critical-floor reserve, stamp-after-slot-acquire cooldowns (already landed), bounded retries (none on 4xx, one on 429/5xx when the deadline allows), and a short per-tier error cooldown so a dead endpoint cannot stall the watcher on every alert.
- [ ] Fix verified defects before broadening providers: thread IgnorePaths (including the Text field) through every prompt/workspace path; make web_search opt-in and fetch_url off by default for the Agent API runner; fix the Cockpit CLOSE/suppress_fp label mismatch; wire the exec store in scan and cockpit as well as watch; call the priority acquire path for deterministic critical floors.
- [ ] Escalation and handoff: L1 deterministic floors always escalate on disagreement or critical hits regardless of L2 confidence; the L3 packet carries the L1 decision, hunt hits, evidence-slice hash, L2 report and the exact disagreement reason (never L2 prose alone). L3 output is reconciled back into the verdict under the same floor rule — it may annotate or confirm, never silently lower.
- [ ] Consensus honesty: two models are not independent proof when they share a provider, rubric or evidence slice. Render agreement, disagreement, unavailable, not-configured, cooled-down and not-required as distinct stored states with provider, model, confidence and timestamps. Correlated agreement is reported as correlated.

## Milestone 4 — Cockpit investigation timeline

Goal: the alert inspector reads as one chronological, evidence-grounded story.

- [ ] Vertical timeline per alert: Detected (L1) -> L2 analyst -> L3 analyst -> Consensus -> Human disposition. Each analyst stage shows tier, provider, model, status, disposition, severity, confidence, headline, citations and error class when present.
- [ ] Persist every stage attempt (completed, failed, skipped_cooldown, not_required, not_configured, running) as additive store records; re-running L3 appends instead of overwriting prior attempts. Legacy alerts render unknown_legacy honestly.
- [ ] Disagreement banner derives from the stored disagreement reason, not hard-coded text. Feedback history gains timestamps and actor; wire the existing escalate_l3 server action into the UI.
- [ ] Persist web-investigation results server-side so they survive refresh. Keep loopback + Host/Origin/CSRF protections; any future privileged Capsem control needs an authenticated operator channel first (see Capsem track).
- [ ] Accessibility: keyboard order follows the timeline, statuses are text (not color-only), reduced-motion respected, focus rings retained.

## Milestone 5 — Website and agent-native install prompt

Goal: a visitor can install Nightjar two ways — the verified installer, or by handing a scoped prompt to their own AI agent.

- [ ] Static site (owner decision: host/domain) with: what Nightjar is, per-OS install commands, verification instructions, and a copyable agent prompt.
- [ ] The prompt must: detect OS/arch first; present a plan and ask consent before hooks, services, shell edits, keys or auto-update; never use sudo/UAC silently; never ask the user to paste secrets into chat (keys are set locally via env or nightjar auth); verify release checksum and attestation when available and stop on mismatch; run doctor + purple + demo as acceptance; print rollback/uninstall steps.
- [ ] The prompt pins repo (jayanthkumarak/nightjar) and a release tag, and instructs the agent to fetch release metadata live rather than trusting embedded hashes. No blind curl-pipe-shell: download to a temp file, verify, then execute.
- [ ] Publish signing/attestation limits honestly on the site: checksum-only installs are same-origin trust; attested installs bind publisher identity (owner/repo + workflow). Unsigned-binary OS friction is documented, not hidden.

## Capsem track (decision-gated, after the assessment)

- [ ] Read-only proof first (disposable VM, no active-VM changes): inventory, timeline + audit history, security matches; measure gaps, duplicates, latency; resolve the zero classified model/tool-call question on the observed VM.
- [ ] Only after proof + Cockpit control authentication: pending-ask review (deny only, generation/deadline-bound) and explicit VM stop with temporary-VM deletion warnings. Completed audit events are never labeled blocked.
- [ ] Keep Numbat for host activity; correlate host/VM only with demonstrated shared identity (trace/session), otherwise show sources side by side.

## Owner decisions required

These cannot be safely defaulted by implementers:

1. License for public releases (none exists today).
2. Code-signing identities: Apple Developer ID notarization and Windows Authenticode (paid certs), or ship unsigned with documented friction.
3. Release authority: who/what may cut tags, and whether attestation verification is mandatory in the installer.
4. New-install triage default (proposed: off) and migration for existing explicit Muse users (proposed: unchanged).
5. Website host/domain and who owns the release-publish step.
6. Capsem authority level (read-only summaries vs operator token) and evidence retention limits.

## Suggested execution order

1. Milestone 1 primitives (in progress: Windows compile fixed; version command and standalone purple next).
2. Milestone 3 defect fixes (IgnorePaths threading, tool defaults, label mismatch, exec-store wiring) — small, independent of M1.
3. Milestone 2 releases/installer once M1 compiles everywhere; CI matrix grows with it.
4. Milestone 3 modular runners + stage guard, then Milestone 4 timeline on the persisted stage records.
5. Milestone 5 site/prompt once releases exist to point at.
6. Capsem proof only when its decisions above are answered.

Every milestone lands with tests named in its bullets, full `make test` + `make purple` green, and docs updated in the same change. No milestone ships on a dry-run or a mocked boundary alone.