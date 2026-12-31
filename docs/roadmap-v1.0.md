# Nightjar v1.0 Roadmap — Deployment, Modular Triage, and Cockpit

Status: **v1.0.0-rc.1 execution sync**, 30 December 2026 (initial plan baseline `940f9ad`).
Milestones 1–5 are implemented for `v1.0.0-rc.1` (macOS + Linux GA, Windows Preview, Apache-2.0); Capsem integration is parked as a **v1.5** target.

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

## Verified current state (v1.0.0-rc.1)

| Area | Verified fact |
| --- | --- |
| Builds & CI | All 6 targets (`darwin/linux/windows × amd64/arm64`) compile (`CGO_ENABLED=0`); CI runs Unix race tests, purple-team, govulncheck, gitleaks, cross-compile, Windows tests (pure-Go `gleaner` included; only POSIX-sh `demo` excluded), and `install.sh` / `install.ps1` smoke checks. |
| Standalone binary | `nightjar version` / `--version` exit 0; `nightjar purple` embeds fixtures; `nightjar doctor` validates embedded custom rules outside a checkout; `nightjar init` writes `~/.nightjar/config.yaml` (`0600`, rejects plaintext API keys). |
| Releases & License | Apache License 2.0 (`LICENSE`); `.github/workflows/release.yml` (verify → release split, SHA-pinned actions, `attestations: write`, tag-only attestation); `scripts/install.{sh,ps1}` smoke-test before swap; `site/index.html` + `docs/agent-install-prompt.md` live; `v1.0.0-rc.1` release target. |
| Triage & Consensus | `watch`/`cockpit`/`scan` default `--triage` to `off`; per-tier `--l2-provider`/`--l3-provider` + hardened `openai-compat` HTTP runner (metadata-first L3 budgeting, nonce fencing, stateless L3 prompt, IMDS/CGNAT/NAT64 SSRF block, shared SQLite exec pool); honest `ReconcileL3` + real confidence thresholds (`0.70`/`0.60`/`0.65`). |
| Cockpit | Vertical `<ol>` decision timeline with rail CSS, stage citations, `completed`/`failed`/`skipped_cooldown`/`not_configured`/`not_required`/`running` statuses, same-model correlation badge, persisted `disagreement_reason`, persisted web investigations, `escalate_l3` button. |
| Gleaner | Flat upstream CLI + stdin export, mode-scoped child env, Windows `Path` handling, atomic pre-submit snapshot guard, `loadTask` duplicate/case key rejection, checkout-only requirement documented honestly; 4 Numbat v0.3.0 rules with `mv`/`-t`/`chmod -x` coverage. |
| Capsem | **v1.5 target** — assessment complete (`docs/capsem-compatibility-assessment-2026-12-30.md` + PDF); no integration code in v1.0. |

## Milestone 1 — Cross-platform primitives (builds everywhere)

Goal: `GOOS=windows/amd64`, `windows/arm64`, `linux/*`, `darwin/*` all compile and run the core loop.

- [x] File identity + single-instance lock behind build tags (Unix Dev/Ino + `flock`; Windows NTFS `GetFileInformationByHandle` + `LockFileEx`).
- [x] `nightjar version` prints a real version (ldflags-injected `main.version`, `--version` alias, exit 0).
- [x] Standalone `purple` (embedded fixtures) and standalone `doctor` (embedded 4 custom Numbat rules, works from any cwd).
- [x] Windows Preview parity: `.exe` managed-bin detection, `%LOCALAPPDATA%` installer path, loopback-validated `rundll32 url.dll,FileProtocolHandler` browser open, `doctor` `.exe` checks, `isSharedDir` `USERPROFILE`/volume-root guard, `ShouldIgnore` drive/UNC root guard.
- [x] CI: 6-target cross-compile matrix + Windows test job + installer smoke jobs.

Out of scope: Windows ACL hardening beyond documented limits, desktop notifications on Windows/Linux
(report as unavailable honestly instead of silent no-op).

## Milestone 2 — Releases, installer, upgrades

Goal: one command installs Nightjar user-scoped on macOS/Linux/Windows; upgrades and uninstall are safe.

- [x] Release workflow (`.github/workflows/release.yml`): `verify` → `release` split, `CGO_ENABLED=0`, 6 targets, `.tar.gz`/`.zip`, `checksums.txt`, SHA-pinned actions.
- [x] Provenance: `actions/attest-build-provenance` with `attestations: write` + `id-token: write` on tag pushes, bound to `jayanthkumarak/nightjar`.
- [x] `scripts/install.sh` & `scripts/install.ps1`: OS/arch detection, SHA-256 + optional `gh` attestation, archive traversal guard, **smoke-test `--version` before swap** with `.prev` rollback safety, zero sudo/UAC, `--uninstall`.
- [x] Upgrade & rollback path via installer re-run + `.prev` retention; `nightjar init` + `~/.nightjar/config.yaml`.
- [ ] Signing (Apple Developer ID notarization, Windows Authenticode): **deferred post-RC** — unsigned-binary friction documented honestly on `site/index.html` and `docs/getting-started.md`.

## Milestone 3 — Modular L2/L3 analysts (no personal subscription)

Goal: L2 and L3 are independently selectable; new installs default to `off`; no feature requires Muse Code.

- [x] Independent provider selection per tier (`--l2-provider`/`--l3-provider`, `--triage` compatibility alias; default `off` across `watch`/`cockpit`/`scan`).
- [x] Generic OpenAI-compatible HTTP runner (`internal/triage/http_openai.go`): strict JSON parser, HTTPS off-loopback, redirects disabled (including custom `Client`), TLS 1.2+, 4 MiB body cap, IMDS always blocked + CGNAT/NAT64/private dial guard, metadata-first L3 budgeting + `[TRUNCATED]`, nonce-fenced inline case contents, stateless L3 prompt, offline mode.
- [x] Credentials by reference only (`triage_api_key_env` in `config.yaml`, Keychain on macOS, none for loopback; plaintext `api_key:` rejected). *(Residual: Muse/OMP subprocess env narrowing deferred post-RC.)*
- [ ] Per-record `CostStatus` persistence (`measured|estimated|local_free|unknown`): deferred post-RC; current HTTP runner enforces shared call caps (`200/day`, `180` non-critical reserve) without claiming fake `$0` USD caps.
- [x] Shared SQLite daily exec pool + in-flight concurrency caps across Muse and HTTP runners (`SetExecStore`, `dailyCapLimit`); *(bounded 429/5xx retry + 3-strike error backoff deferred post-RC).*
- [x] Verified triage defect fixes landed (`IgnorePaths` prompts/workspaces, Agent API tools default-off, `suppress_fp` label, `wireTriageExecStore` in scan/cockpit, critical priority cooldown acquire).
- [x] Escalation, handoff & confidence thresholds: `ReconcileTriage`/`ReconcileL3` preserve floors, escalate low-confidence L2 benign (`<70%`) and high/critical TP (`<60%`), mark low-confidence L3 (`<65%`), and never fabricate `"guardian+l2+l3 benign consensus"` when L2 disagreed.
- [x] Consensus honesty: `completed`/`failed`/`skipped_cooldown`/`not_configured`/`not_required`/`running` stages stored & rendered; same-model L2/L3 correlation flagged on Consensus node.

## Milestone 4 — Cockpit investigation timeline

Goal: the alert inspector reads as one chronological, evidence-grounded story.

- [x] Vertical timeline per alert with rail CSS, status markers, tier/provider/model/status/disposition/severity/confidence/headline/citations/error class.
- [x] Every stage attempt (`completed`, `failed`, `skipped_cooldown`, `not_required`, `not_configured`, `running`) persisted in `triage_stages` with additive citations; legacy alerts retain prior dossier + notice.
- [x] Deduplicated disagreement display driven by persisted `disagreement_reason` on the Consensus node; feedback timestamps + `escalate_l3` button wired.
- [x] Web investigations persisted server-side (`investigations` table + `GET /api/alerts/{id}/investigations`); loopback Host/Origin/CSRF preserved.
- [x] Accessibility: semantic `<ol>`, text status chips, focus rings, `prefers-reduced-motion`.

## Milestone 5 — Website and agent-native install prompt

Goal: a visitor can install Nightjar two ways — the verified installer, or by handing a scoped prompt to their own AI agent.

- [x] Zero-CDN static landing page (`site/index.html`) with macOS/Linux GA + Windows Preview install tabs, verification notes, and 1-click copyable agent prompt.
- [x] Canonical AI-agent-native deploy prompt (`docs/agent-install-prompt.md`) with OS detection, consent gates, checksum/attestation stop-gate, zero secrets in chat, `doctor`+`purple`+`demo` verification, rollback/uninstall.
- [x] Pinned to `jayanthkumarak/nightjar` + `v1.0.0-rc.1`; downloads installer to temp file (no blind `curl | sh`).
- [x] Honest signing/attestation limits & unsigned-binary caveats published on `site/index.html` and `docs/getting-started.md`.

## Capsem track — v1.5 target (decision-gated, after v1.0)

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

## v1.2 wishlist (parked 31 Dec 2026, post-rc.1)

Decisions above superseded where noted: license = Apache-2.0 (done), first tag
`v1.0.0-rc.1` cut, Windows = Preview, watch triage default `auto` / fresh
installs use `nightjar init` (proposed `off`).

### API-only analysis mode

Goal: Nightjar quality should not depend on locally installed agent CLIs or a
personal subscription. One API key (any OpenAI-compatible provider the operator
chooses, e.g. a single aggregator key) drives L1 Guardian + L2 + L3 over HTTPS;
local `muse`/`omp` subprocess runners become optional fallbacks, not requirements.

- [ ] `triage.provider: api` profile in config.yaml: base URL + env-var key
      reference (never raw secrets), per-tier models, the existing SSRF/redirect/
      TLS guards from the generic HTTP runner.
- [ ] Installer/init flow asks for ONE key (name only; value set in env/keychain),
      validates with a cheap live probe, and reports per-provider health in Cockpit.
- [ ] Unified metering: Guardian + L2 + L3 usage in one budget view with
      measured/estimated/unknown cost status (no fake $0 for unpriced models).
- [ ] Offline/air-gap mode stays first-class: `off` remains a supported,
      honest state — API-only must never become API-mandatory.
- [ ] Self-observation hygiene: when triage runs via local CLIs, mark those
      sessions so Nightjar's own analysis traffic is distinguishable from user
      agent traffic in Activity (188 of 447 muse-code sessions on the reference
      laptop are Nightjar triage packets recorded by Numbat hooks).

### Other parked items

- [ ] Windows GA graduation criteria: full-suite windows CI (minus waived
      shell-fixture packages), installer happy-path on clean hosts, ACL review.
- [ ] Capsem v1.5 track (see assessment): read-only adapter proof on a
      disposable VM before any Option B commitment.
- [ ] Multi-host/fleet forwarding (signed, authenticated) — only with the
      Cockpit control-auth decision resolved.