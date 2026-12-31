# Nightjar v1.0.0-rc.1 Launch Fixes Program

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans (or parallel disjoint orchestrator waves) to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close every verified v1.0 launch blocker across all five failure areas (Milestone 5 launch surface, Day-0 onboarding & defaults, non-Muse L3 & consensus semantics, Windows Preview hardening & CI, and Cockpit timeline visuals) plus the residual Pillar 3 Gleaner/Numbat security fixes, and ship verified tag `v1.0.0-rc.1`.

**Architecture:** Seven disjoint file-ownership slices execute in one parallel wave (Tasks 1–6 by `muse-code/muse-ember-1.1` edit-only workers; Task 7 static site, agent-install prompt, Apache-2.0 `LICENSE`, and documentation/PDF sync authored directly by the lead model). Every interface extension (`ReconciledDecision.L2Disposition`, `TriageStage.CitationsJSON`, `policy.EmbeddedCustomRules`) is strictly additive so all slices compile independently and verify together in one integration gate before tagging `v1.0.0-rc.1`.

**Tech Stack:** Go 1.26 (`CGO_ENABLED=0`, `modernc.org/sqlite`, `gopkg.in/yaml.v3`), Numbat v0.3.0 CEL YAML rules, Gleaner (`d8acdce`), POSIX `sh` / PowerShell installers, GitHub Actions + `actions/attest-build-provenance`, single-file embedded HTML/CSS/JS Cockpit + standalone static landing page.

**Locked Owner Decisions:**
- License: **Apache-2.0** (`LICENSE` at repo root).
- Platform posture: **macOS + Linux GA, Windows Preview**.
- Release gate: tag **`v1.0.0-rc.1`** once all local and CI gates pass.
- Capsem: **v1.5 target** (errata sync only in v1.0; disposable-VM proof & integration deferred to v1.5).

## Global Constraints

- Zero mandatory external accounts or personal subscriptions on fresh install: `watch` and `cockpit` default `--triage` to `"off"`.
- Deterministic severity floors are never lowered by L1/L2/L3; L2 disagreement is never silently erased into a false benign consensus.
- Zero raw API keys in CLI flags, `~/.nightjar/config.yaml`, logs, errors, or AI chat transcripts (credentials by env-var name or OS Keychain reference only).
- Installers require zero `sudo`/UAC, never mutate shell profiles/hooks/services/keys, and smoke-test the staged binary **before** replacing an existing installation.
- Loopback Cockpit Host/Origin/CSRF/JSON protections remain intact; zero external CDN assets in Cockpit or `site/index.html`.
- Preserve user-owned untracked files (`docs/remind-me.md`, repo-root `./nightjar`) untouched.
- Subagents NEVER run formatters, linters, tests, or git commits; orchestrator runs `gofmt`, `go vet`, `make test`, `make purple`, `numbat rules check`, and installer smoke once per wave.

## Review Focus

1. **Long session L3 starvation:** A session with `timeline.jsonl` ≥ 256 KiB fed to `OpenAICompatRunner.RunL3` must still deliver `case-brief.json`, `guardian-signals.json`, `prior-l2-hypothesis.json`, and `web-intel.json`, with an explicit truncation marker on `timeline.jsonl` and nonce fencing around all inlined content.
2. **False benign consensus on L2 conflict:** When L2 returned `true_positive` or `needs_review` and L3 returns `likely_benign` alongside a strongly-benign Guardian response, `ReconcileL3` must NEVER emit `"guardian+l2+l3 benign consensus"`.
3. **Low-confidence triage override:** A low-confidence L2 `likely_benign` (`< 0.70`) must NOT suppress an elevated/medium alert; it must escalate to L3.
4. **Windows drive-root ignore wipeout:** Configuring `C:\` or `\\` as an ignore entry must be rejected by the degenerate-ignore guard in `ShouldIgnore` instead of substring-matching every `C:/` path.
5. **Corrupt release binary during upgrade:** Running `install.sh` or `install.ps1` over an existing working binary with a release asset that fails `--version` must leave the previous working binary intact at the installed path.

## File-Ownership Matrix (Zero Overlap Across Parallel Wave)

| Task | Owner | Exclusive Files |
| --- | --- | --- |
| Task 1 | Subagent (`V1TriageL3Security`) | `internal/triage/http_openai.go`, `internal/triage/http_openai_test.go`, `internal/triage/triage.go`, `internal/triage/triage_test.go` |
| Task 2 | Subagent (`V1ConsensusVerdict`) | `internal/verdict/verdict.go`, `internal/verdict/verdict_test.go` |
| Task 3 | Subagent (`V1GleanerRedactRules`) | `internal/gleaner/adapter.go`, `internal/gleaner/adapter_test.go`, `internal/redact/redact.go`, `internal/redact/redact_test.go`, `policy/rules/nightjar-{agent-settings,agent-rules,mcp-config}{,_tests}.yaml` |
| Task 4 | Subagent (`V1OnboardingDoctorConfig`) | `cmd/nightjar/main.go`, `cmd/nightjar/main_test.go`, `cmd/nightjar/config.go` (new), `policy/policy.go` |
| Task 5 | Subagent (`V1CockpitTimelinePolish`) | `internal/store/store.go`, `internal/store/sqlite.go`, `internal/store/sqlite_test.go`, `internal/engine/engine.go`, `internal/engine/engine_test.go`, `internal/cockpit/server.go`, `internal/cockpit/server_test.go`, `internal/cockpit/ui/index.html` |
| Task 6 | Subagent (`V1InstallersAndCI`) | `scripts/install.sh`, `scripts/install.ps1`, `.github/workflows/ci.yml` |
| Task 7 | Lead Model (inline) | `LICENSE`, `site/index.html`, `docs/agent-install-prompt.md`, `docs/roadmap-v1.0.md`, `docs/getting-started.md`, `docs/capsem-compatibility-assessment-2026-12-30.md`, `docs/agent-learnings-handoff.md`, `README.md`, PDF rebuilds |

---

### Task 1: Non-Muse L3 Integrity, Budgeting, Prompting & SSRF Hardening

**Covers Failure Area 3 (HTTP L3) + Cross-Cutting SSRF.**

**Files:**
- Modify: `internal/triage/triage.go`, `internal/triage/http_openai.go`
- Test: `internal/triage/triage_test.go`, `internal/triage/http_openai_test.go`

**Interfaces:**
- Consumes: `StageCaseWorkspaceWithPolicy`, `escapeForensic`, `newNonce`, `ParseStrictReport`
- Produces:
  - `func BuildL3InlinePromptWithNonce(pkt Packet, l2 *Report, escalationReason string, files []string, nonce string) (prompt string, nonceOut string, err error)` in `internal/triage/triage.go`
  - `func (c OpenAICompatConfig) ModelsCorrelated() bool` and `func (r *OpenAICompatRunner) ModelsCorrelated() bool` in `internal/triage/http_openai.go`

- [ ] **Step 1: Add failing tests in `internal/triage/http_openai_test.go` and `internal/triage/triage_test.go`**
  - `TestReadOpenAICaseContentsPrioritizesMetadataOverLargeTimeline`: stage a 300 KiB `timeline.jsonl` alongside `case-brief.json`, `guardian-signals.json`, `prior-l2-hypothesis.json`, `web-intel.json`; assert all four metadata files appear intact in the returned string, `timeline.jsonl` appears after them, and output contains `[TRUNCATED: omitted`.
  - `TestOpenAICompatRunL3FencesCaseContentsAndOmitsToolInstructions`: run `RunL3` against loopback `httptest.Server` capturing request body; assert body wraps case contents inside `<forensic_data nonce="…">…</forensic_data>`, escapes `</forensic_data>` injected inside timeline text, does NOT contain `"Muse Wonder"` or `"read-only file inspection tools"`.
  - `TestOpenAIRejectIPBlocksIMDSCGNATAndNAT64`: assert `openAIRejectIP` returns `true` for `169.254.169.254` and `fe80::1` even when `allowPrivate=true`, and returns `true` for `100.64.0.1`, `100.100.100.200`, `198.18.0.1`, `240.0.0.1`, `192.0.2.1`, `64:ff9b::1` when `allowPrivate=false`, while allowing `10.0.0.5` when `allowPrivate=true` and `127.0.0.1` always.
  - `TestOpenAICompatCustomClientStillBlocksRedirects`: construct with `Client: &http.Client{}` (`CheckRedirect == nil`) pointing at a 302 loopback server; assert `RunL2` errors (redirect refused).
  - `TestOpenAICompatModelsCorrelated`: assert `ModelsCorrelated()` is `true` when only `ModelL2` is set or `ModelL2 == ModelL3`, and `false` when `ModelL2 != ModelL3` (both non-empty).

- [ ] **Step 2: Implement `BuildL3InlinePromptWithNonce` in `internal/triage/triage.go`**
  - Stateless L3 prompt for non-workspace HTTP runners: neutral `"Nightjar L3 forensic triage analyst"` identity (never `"Muse Wonder"`), explicit instruction that all evidence files are provided inline inside the nonce-fenced block below (never `"Use your read-only file inspection tools"`), same JSON output schema and anti-hijack rules as `BuildL3CasePromptWithNonce`.

- [ ] **Step 3: Fix `readOpenAICaseContents`, `RunL3`, `openAIRejectIP`, `httpClient`, and `ModelsCorrelated` in `internal/triage/http_openai.go`**
  - Read order: `case-brief.json` (cap 32 KiB), `guardian-signals.json` (cap 32 KiB), `prior-l2-hypothesis.json` (cap 16 KiB), `web-intel.json` (cap 32 KiB), then `timeline.jsonl` (all remaining bytes of `openAIMaxCaseBytes = 256 KiB`). On any file exceeding its budget, append `\n[TRUNCATED: omitted %d bytes]\n`.
  - In `RunL3`: call `BuildL3InlinePromptWithNonce`, escape `contents` via `escapeForensic`, and wrap inside `<forensic_data nonce="%s">\n%s\n</forensic_data>`.
  - In `openAIRejectIP`: check unspecified/multicast/link-local (`IsLinkLocalUnicast() || IsLinkLocalMulticast()`) **before** `if allowPrivate { return false }`; add explicit `netip.Prefix` denylist for `100.64.0.0/10`, `198.18.0.0/15`, `240.0.0.0/4`, `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`, `64:ff9b::/96` (unmap 4-in-6 first via `netip.AddrFromSlice(ip).Unmap()`).
  - In `NewOpenAICompatRunner`: if `cfg.Client != nil`, shallow-copy `*cfg.Client` and install the `http.ErrUseLastResponse` `CheckRedirect` guard when `CheckRedirect == nil`; document `Client` godoc as test/advanced override that bypasses default dialer.
  - Add `ModelsCorrelated() bool` on `OpenAICompatConfig` and `*OpenAICompatRunner`.

- [ ] **Step 4: Orchestrator verify**
  - Run: `go test -race -count=1 ./internal/triage/` → Expected: PASS.

---

### Task 2: Honest L2/L3 Consensus & Confidence-Aware Escalation

**Covers Failure Area 3 (verdict consensus + real confidence semantics).**

**Files:**
- Modify: `internal/verdict/verdict.go`
- Test: `internal/verdict/verdict_test.go`

**Interfaces:**
- Consumes: existing `Decision`, `TriageSummary` (`Confidence float64`, `HasConfidence bool`)
- Produces:
  - Additive fields on `ReconciledDecision`: `L2Disposition string` (`json:"l2_disposition,omitempty"`), `SameModelCorrelation bool` (`json:"same_model_correlation,omitempty"`)
  - Exported constants: `L2BenignMinConfidence = 0.70`, `L2TPVerifyMinConfidence = 0.60`, `L3ResolvedMinConfidence = 0.65`
  - Preserves exact signatures of `ReconcileTriage` and `ReconcileL3`.

- [ ] **Step 1: Add failing tests in `internal/verdict/verdict_test.go`**
  - `TestReconcileL3DoesNotClaimBenignConsensusWhenL2Disagreed`: L2=`true_positive` (`ReconcileTriage` sets `L2Disposition="true_positive"`), Guardian strongly benign, L3=`likely_benign`; assert `Reason` does NOT contain `"guardian+l2+l3 benign consensus"`, DOES contain `"resolved L2 true_positive"`, and `TriageDisagreement` stays `false`.
  - `TestReconcileL3ClaimsBenignConsensusOnlyWhenAllThreeAgree`: L2=`likely_benign`, Guardian strongly benign, L3=`likely_benign`; assert `Reason` contains `"guardian+l2+l3 benign consensus"`.
  - `TestReconcileTriageLowConfidenceBenignEscalates`: medium/elevated alert (`GuardianMalicious=0.45` or medium floor), L2=`likely_benign` with `Confidence=0.45, HasConfidence=true`; assert `ShouldEscalateL3 == true` and `EscalationReason` mentions low confidence.
  - `TestReconcileTriageLowConfidenceTPOnHighFloorEscalates`: high floor, L2=`true_positive` with `Confidence=0.50, HasConfidence=true`; assert `ShouldEscalateL3 == true`.
  - `TestReconcileL3LowConfidenceAppendsUncertaintyMarker`: L3=`likely_benign` with `Confidence=0.40, HasConfidence=true`; assert `Reason` contains `"low-confidence"`.

- [ ] **Step 2: Implement honest consensus & confidence thresholds in `internal/verdict/verdict.go`**
  - In `ReconcileTriage`: record `out.L2Disposition = strings.ToLower(strings.TrimSpace(l2.Disposition))`.
    - On `likely_benign`: if `l2.HasConfidence && l2.Confidence < L2BenignMinConfidence` and alert is not already purely benign/info (`!base.GuardianStronglyBenign() || SeverityRank(base.SeverityFloor) >= SeverityRank("medium")`), set `out.ShouldEscalateL3 = true` and `out.EscalationReason = fmt.Sprintf("L2 likely_benign confidence %.0f%% below %.0f%% threshold", l2.Confidence*100, L2BenignMinConfidence*100)` instead of suppressing.
    - On `true_positive`: if `l2.HasConfidence && l2.Confidence < L2TPVerifyMinConfidence` and `SeverityRank(out.Severity) >= SeverityRank("high")`, set `out.ShouldEscalateL3 = true` with low-confidence verification reason.
  - In `ReconcileL3`:
    - When `likely_benign` and `base.GuardianStronglyBenign()`: emit `"guardian+l2+l3 benign consensus"` **only** when `!base.TriageDisagreement && strings.EqualFold(base.L2Disposition, "likely_benign")`; otherwise emit `fmt.Sprintf("L3 likely_benign (resolved L2 %s; Guardian strongly benign)", nonEmptyOr(base.L2Disposition, "absent"))`.
    - If `l3.HasConfidence && l3.Confidence < L3ResolvedMinConfidence`, append `fmt.Sprintf(" (L3 low-confidence %.0f%%)", l3.Confidence*100)` to `out.Reason`.

- [ ] **Step 3: Orchestrator verify**
  - Run: `go test -race -count=1 ./internal/verdict/ ./internal/demo/` → Expected: PASS.

---

### Task 3: Pillar 3 Gleaner Security + Windows Redact Guard + Numbat Rule Bypasses

**Covers Failure Area 4 (`redact.go` Windows drive-root + Gleaner Windows `Path`) + Pillar 3 surgical fixes.**

**Files:**
- Modify: `internal/gleaner/adapter.go`, `internal/gleaner/adapter_test.go`, `internal/redact/redact.go`, `internal/redact/redact_test.go`
- Modify: `policy/rules/nightjar-agent-settings.yaml`, `policy/rules/nightjar-agent-settings_tests.yaml`, `policy/rules/nightjar-agent-rules.yaml`, `policy/rules/nightjar-agent-rules_tests.yaml`, `policy/rules/nightjar-mcp-config.yaml`, `policy/rules/nightjar-mcp-config_tests.yaml`

**Interfaces:**
- Consumes: `rejectDuplicateKeys` in `internal/gleaner/sanitize.go`
- Produces: existing exported signatures unchanged.

- [ ] **Step 1: Add failing tests**
  - `internal/redact/redact_test.go`:
    - `TestShouldIgnoreRejectsWindowsDriveAndUNCRoots`: ignores `[]string{`C:\`, `C:/`, `\\`, `//`}` against `"C:/Users/alice/work/main.go"` and `C:\Users\alice\work\main.go` → assert `ShouldIgnore == false`.
    - `TestShouldIgnoreMatchesBackslashCandidatesOnUnix`: ignore `"/vault"` against `C:\vault\secret.txt` and `\\vault\\secret.txt` → assert `ShouldIgnore == true` (runs on Unix AND Windows!).
  - `internal/gleaner/adapter_test.go`:
    - `TestAuditEnvExcludesGitAndGitHubTokens`: seed `GITHUB_TOKEN`, `GH_TOKEN`, `GIT_SSH_COMMAND`, `SSH_AUTH_SOCK` in env; run `RunBatchAudit` with fake gleaner dumping env → assert NONE of those 4 vars appear in child env.
    - `TestBuildSubprocessEnvPreservesCaseInsensitivePath`: verify Windows-style `Path=C:\Windows` is preserved and prepended with managed numbat dir.
    - `TestAuditFailureDoesNotClobberExistingResumeSnapshot`: seed a valid snapshot for a task root, run a failing `RunBatchAudit` (fake exits 1) → assert existing snapshot contents are preserved intact.
    - `TestLoadTaskRejectsDuplicateAndCaseVariantKeys`: task JSON with `"Command"` + `"command"` or `"Prepare"` + `"prepare"` → `RunDetectorTune` fails before child exec.
  - `policy/rules/*_tests.yaml`:
    - Add cases for `mv ~/.numbat/hooks/pre-tool.sh /tmp/bak` (match), `cp -t ~/.claude/settings.json /tmp/evil` (match), `chmod -x ~/.numbat/hooks/pre-tool.sh` (match), `.numbat/config.yaml` write (match), and safe `mv /tmp/a /tmp/b` / `chmod +x /tmp/script.sh` (no_match).

- [ ] **Step 2: Implement fixes**
  - `internal/redact/redact.go`: add `isDegenerateIgnore(p string) bool` rejecting `""`, `"."`, `"/"`, `"\\"`, `"//"`, `"\\\\"`, and any Windows drive root matching `len == 2..3 && isAlpha(p[0]) && p[1] == ':' && (len == 2 || p[2] == '/' || p[2] == '\\')`; apply to both raw `ig` and `slashIg`/`slashIgCanon`.
  - `internal/gleaner/adapter.go`:
    - Change `isAllowedEnvVar(name, taskKey, mode string)` where `mode ∈ {"audit","tune","tune-canary"}`: `audit` drops `GITHUB_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GH_*`, `GIT_*`, `SSH_AUTH_SOCK`; `tune` drops `GITHUB_*`, `GH_*`, `SSH_AUTH_SOCK`, and allows ONLY safe git metadata vars (`GIT_AUTHOR_NAME`, `GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME`, `GIT_COMMITTER_EMAIL`, `GIT_CONFIG_NOSYSTEM`, `GIT_TERMINAL_PROMPT` — never `GIT_SSH_COMMAND` or `GIT_ASKPASS`); `tune-canary` additionally allows `GITHUB_TOKEN`, `GITHUB_ENTERPRISE_TOKEN`, `GH_TOKEN`, `GH_HOST`, `GH_ENTERPRISE_TOKEN`.
    - Match `strings.EqualFold(name, "PATH")` in `isAllowedEnvVar` and `buildSubprocessEnv` (preserving original key casing on Windows).
    - In `RunBatchAudit`: only call `persistResumeSnapshot` when `runErr == nil`, OR when `runErr != nil` and no prior snapshot exists (`os.IsNotExist`); write snapshot via `os.CreateTemp` + `Chmod(0600)` + `os.Rename`.
    - In `loadTask`: call `rejectDuplicateKeys(data)` first and validate exact lowercase key names on raw decoded `map[string]any` (rejecting unknown or wrong-case keys like `"Command"`/`"Prepare"`).
    - Mark POSIX `/bin/sh`-only tests in `adapter_test.go` with `if runtime.GOOS == "windows" { t.Skip("POSIX fake shell script") }` so pure-Go gleaner tests (`sanitize_test.go`, `stream_test.go`, env/validator tests) run on Windows CI!
  - `policy/rules/nightjar-agent-{settings,rules}.yaml` + `nightjar-mcp-config.yaml`:
    - Add `mv` source-argument match (`cmd.argv.exists(a, a != "mv" && !a.startsWith("-") && a.matches(...))`), `-t` / `--target-directory` destination flag match on `cp`/`mv`/`install`, and `chmod` targeting protected hook/settings paths (`cmd.name == "chmod"` with mode containing `-x` or `000`/`444`/`644` and target matching protected regex) in `nightjar-agent-settings.yaml`.

- [ ] **Step 3: Orchestrator verify**
  - Run: `go test -race -count=1 ./internal/gleaner/ ./internal/redact/` and `numbat rules check --rules-dir policy/rules` → Expected: PASS (55+ compiled, all companion tests pass).

---

### Task 4: Day-0 Onboarding, Config File, Default-Off Triage & Standalone Doctor

**Covers Failure Area 2 (onboarding, defaults, config, standalone doctor) + Failure Area 4 (Windows `openLocalURL` + `doctor` `.exe`).**

**Files:**
- Create: `cmd/nightjar/config.go`
- Modify: `cmd/nightjar/main.go`, `cmd/nightjar/main_test.go`, `policy/policy.go`

**Interfaces:**
- Produces:
  - `policy.EmbeddedCustomRules() (map[string][]byte, error)` in `policy/policy.go` (via `//go:embed rules/nightjar-*.yaml`, excluding `*_tests.yaml`)
  - `UserConfig` struct & `LoadUserConfig(path string) (UserConfig, bool, error)` & `WriteUserConfig(path string, cfg UserConfig, force bool) error` in `cmd/nightjar/config.go`
  - `nightjar init [--non-interactive] [--triage off|openai-compat|perplexity-agent|muse|omp] [--triage-base-url URL] [--triage-api-key-env VAR] [--l2-model M] [--l3-model M] [--ignore-paths CSV] [--zdr] [--force]` subcommand

- [ ] **Step 1: Add failing tests in `cmd/nightjar/main_test.go`**
  - `TestWatchAndCockpitDefaultTriageIsOff`: assert default `--triage` flag in both `watch` and `cockpit` is `"off"` (zero hidden Muse dependency).
  - `TestLoadUserConfigRejectsPlaintextAPIKey`: YAML containing `api_key: sk-123` or `perplexity_api_key: pplx-123` returns an explicit refusal error pointing to env-var / Keychain configuration.
  - `TestCmdInitCreatesPrivateConfigAndIsNonDestructive`: run `cmdInit` with isolated `HOME=t.TempDir()` and `--non-interactive`; assert `~/.nightjar/config.yaml` created with `0600` perms (Unix), valid YAML with `triage: off`; re-running without `--force` refuses overwrite and preserves existing file; `--force` updates.
  - `TestCmdDoctorStandaloneOutsideCheckout`: `t.Chdir(t.TempDir())` + isolated `HOME`; run `cmdDoctor`; assert exit `nil`, output confirms `4/4 embedded` custom Numbat YAML rules and honestly notes `audit`/`tune` require a git checkout.
  - `TestOpenLocalURLRejectsNonLoopback`: helper `validateLocalBrowserURL(u)` accepts `http://127.0.0.1:7744` and `http://localhost:7744`, rejects `https://evil.example` and `file:///etc/passwd`.

- [ ] **Step 2: Implement `policy/policy.go`, `cmd/nightjar/config.go`, and `cmd/nightjar/main.go`**
  - `policy/policy.go`: embed the 4 custom rule files (`nightjar-mcp-config.yaml`, `nightjar-agent-rules.yaml`, `nightjar-agent-settings.yaml`, `nightjar-credential-egress.yaml`) and expose `EmbeddedCustomRules() (map[string][]byte, error)`.
  - `cmd/nightjar/config.go`: `UserConfig` YAML schema (`triage`, `l2_provider`, `l3_provider`, `l2_model`, `l3_model`, `triage_base_url`, `triage_api_key_env`, `triage_offline`, `ignore_paths`, `zdr`, `addr`, `notify`). Reject any top-level key matching `(?i)(api_?key|secret|token|password)$` (except `triage_api_key_env`) before decoding. `WriteUserConfig` creates `~/.nightjar` (`0700`) and writes `config.yaml` (`0600`), refusing overwrite unless `force==true`.
  - `cmd/nightjar/main.go`:
    - Flip `watch` (`:605`) and `cockpit` (`:1526`) `--triage` default from `"auto"` to `"off"`.
    - Load `~/.nightjar/config.yaml` (if present) as flag defaults in `cmdWatch`, `cmdCockpit`, `cmdScan` so explicit CLI flags always win; warn/error cleanly on invalid YAML or forbidden plaintext key.
    - Add `case "init":` dispatch calling `cmdInit(args[1:])` and list `init` in top-level usage.
    - Upgrade `cmdDoctor`: use `preferredToolBin` (handles `.exe` on Windows); check local `policy/rules/` first, falling back to `policy.EmbeddedCustomRules()` (`4/4 embedded — standalone binary`); probe `gleaner --help`; print OS-appropriate credential guidance (`darwin` → Keychain + env; `linux`/`windows` → `PERPLEXITY_API_KEY` env var); report whether current dir is a git checkout for `audit`/`tune`.
    - Update `cmdAudit`/`cmdTune` `--config` help text from `"bundled task"` to `"checkout task verified against embedded copy (requires git checkout)"`.
    - Add `case "windows":` to `openLocalURL` using `rundll32 url.dll,FileProtocolHandler <url>` gated by `validateLocalBrowserURL(u)` (loopback HTTP only).

- [ ] **Step 3: Orchestrator verify**
  - Run: `go test -race -count=1 ./cmd/nightjar/ ./policy/` and cross-compile `windows/amd64` + `windows/arm64` → Expected: PASS.

---

### Task 5: Cockpit Visual Timeline Polish, Missing Stage States, Citations & Store Windows Fix

**Covers Failure Area 5 (Cockpit timeline visuals, citations, missing stage states, banner dedupe) + Failure Area 4 (`sqlite.go` `isSharedDir` on Windows).**

**Files:**
- Modify: `internal/store/store.go`, `internal/store/sqlite.go`, `internal/store/sqlite_test.go`
- Modify: `internal/engine/engine.go`, `internal/engine/engine_test.go`
- Modify: `internal/cockpit/server.go`, `internal/cockpit/server_test.go`, `internal/cockpit/ui/index.html`

**Interfaces:**
- Produces:
  - Additive field `TriageStage.CitationsJSON string` (`json:"citations_json,omitempty"`) + `citations_json TEXT NOT NULL DEFAULT '[]'` column migration in `triage_stages`
  - Additive field `EnrichedAlert.SameModelCorrelation bool` (`json:"same_model_correlation,omitempty"`) in `internal/cockpit/server.go`
  - Stage status constants already exist in `store.go:181-185`: `completed`, `failed`, `skipped_cooldown`, `not_configured`, `not_required`, `running`.

- [ ] **Step 1: Add failing tests**
  - `internal/store/sqlite_test.go`:
    - `TestTriageStageRoundTripsCitationsJSON`: record stage with `CitationsJSON: `[{"title":"ref","url":"https://example.com"}]``; assert `GetTriageStages` returns it verbatim.
    - `TestIsSharedDirHandlesWindowsRootsAndUserProfile`: verify `isSharedDir` returns `true` for `C:\`, `D:\`, and `USERPROFILE` value.
  - `internal/engine/engine_test.go`:
    - `TestEvaluateSessionRecordsNotConfiguredAndNotRequiredStages`: alerting session with `Triage: nil` records L2 stage `status="not_configured"`; benign/no-triage alerting session with `Triage != nil` and `!ShouldTriageL2` records L2 stage `status="not_required"`.
  - `internal/cockpit/server_test.go`:
    - `TestEnrichedAlertFlagsSameModelCorrelation`: seed L2 & L3 `completed` stages with identical `Provider` and `Model` → `GET /api/alerts` sets `same_model_correlation: true`; distinct models → `false`.

- [ ] **Step 2: Implement store, engine, server, and UI upgrades**
  - `internal/store/store.go` + `sqlite.go`:
    - Add `CitationsJSON` to `TriageStage` + additive `ALTER TABLE triage_stages ADD COLUMN citations_json TEXT NOT NULL DEFAULT '[]'` (ignore duplicate-column error) + update `RecordTriageStage` / `GetTriageStages` + `UpdateTriageStageStatus` (or insert `running` then update by row ID on completion!).
    - Fix `isSharedDir` (`sqlite.go:237-252`): also check `os.Getenv("USERPROFILE")` and Windows volume roots (`filepath.VolumeName(clean) + string(os.PathSeparator)` / `filepath.VolumeName(clean)`).
  - `internal/engine/engine.go`:
    - Serialize sanitized `rep.Citations` into `TriageStage.CitationsJSON` when recording completed L2/L3 stages.
    - When an alert is emitted (`shouldEmitAlert`) and `!hitsOnly`: if `base.ShouldTriageL2 && p.cfg.Triage == nil` → record L2 stage `status="not_configured"`; if `!base.ShouldTriageL2` → record L2 stage `status="not_required"`.
    - Before calling `RunL2` / `RunL3`, optionally insert a `running` stage row and update it on return (using `UpdateTriageStage` by ID) so live Cockpit SSE shows active runs without leaving duplicate rows.
  - `internal/cockpit/server.go`:
    - Same `CitationsJSON` serialization in `handleAlertDeepTriage` stage recording.
    - In `enrichAlert`: compute `SameModelCorrelation = true` when latest completed L2 & L3 stages have non-empty identical `Provider` and `Model`.
  - `internal/cockpit/ui/index.html`:
    - Replace the 2-line CSS at `:916-917` with a proper monochrome Apple HIG vertical timeline rail: left `1px` hairline rail (`var(--border)`), crisp status markers per node (`ok`/`warn`/`danger`/`muted`/`running`), elevated subtle card container per `.decision-node`, accessible text status chips (`completed`, `failed`, `skipped_cooldown`, `not_configured`, `not_required`, `running`), `prefers-reduced-motion` respected.
    - Render `st.citations_json` (parsed defensively, URL-validated via `safeUrl`, escaped via `esc`) inside each L2/L3 timeline node.
    - Render a clear `"Same-model L2/L3 (correlated — not independent)"` note on the Consensus node whenever `a.same_model_correlation` is true.
    - Remove the duplicate hard-coded disagreement banner above the timeline (`index.html:~1833-1838`) so the Consensus timeline node is the single authoritative disagreement surface (preserving the `Conflicts` queue filter and posture indicator).

- [ ] **Step 3: Orchestrator verify**
  - Run: `go test -race -count=1 ./internal/store/ ./internal/engine/ ./internal/cockpit/ ./internal/demo/` + live demo visual screenshot in Chromium → Expected: PASS + clean timeline rail render.

---

### Task 6: Atomic Installers & Honest Windows CI Coverage

**Covers Failure Area 1 (installer safety) + Failure Area 4 (Windows `install.ps1` loopback CI test + un-skipping pure-Go `gleaner` tests).**

**Files:**
- Modify: `scripts/install.sh`, `scripts/install.ps1`, `.github/workflows/ci.yml`

- [ ] **Step 1: Harden `scripts/install.sh`**
  - Add `--proto '=https' --tlsv1.2` to all `curl` calls (except keep the curl shim pattern in `ci.yml` compatible: check that `ci.yml`'s curl shim strips `--proto '=https'` when rewriting to `http://127.0.0.1:18080/`!).
  - Validate archive members with `tar -tzf "$ASSET_PATH"` before extracting: abort if any entry starts with `/` or contains `..` path traversal.
  - **Smoke-test `$STAGED --version` BEFORE swapping over `$INSTALLED_BIN`**! If `$STAGED --version` fails, abort immediately leaving the previous `$INSTALLED_BIN` untouched.
  - If moving `$STAGED` into `$INSTALLED_BIN` fails after moving `$INSTALLED_BIN` → `$PREV_BIN`, automatically restore `$PREV_BIN` → `$INSTALLED_BIN` before exiting.
  - Print `nightjar init` then `nightjar doctor` in Next Steps.

- [ ] **Step 2: Harden `scripts/install.ps1`**
  - Tighten `-Version` regex validation to `^[A-Za-z0-9.+-]+$` (matching `install.sh`, rejecting `..` and metacharacters).
  - Verify zip entry paths contain no `..` traversal before extracting (using `[System.IO.Compression.ZipFile]::OpenRead` check or checking extracted files remain under `$ExtractDir`).
  - **Smoke-test `$Staged --version` BEFORE moving `$InstalledBin` → `$PrevBin` and `$Staged` → `$InstalledBin`**! Auto-restore `$PrevBin` if the final swap fails.
  - Print `nightjar init` then `nightjar doctor` in Next Steps.

- [ ] **Step 3: Upgrade `.github/workflows/ci.yml`**
  - In `windows-test`:
    - Un-exclude `/internal/gleaner$` now that Task 3 scopes POSIX-sh tests individually (keep only `/internal/demo$` excluded with clear comment for POSIX shell fakes).
    - Replace the minimal `-Help` + bare `exit 0` (`:99-119`) with a real **Windows loopback `install.ps1` smoke test** (mirroring Ubuntu `installer-smoke`: build `windows/amd64` `nightjar.exe`, zip to `nightjar_0.0.0-test_windows_amd64.zip`, write `checksums.txt`, serve on `127.0.0.1:18080`, test clean install + tampered checksum rejection + corrupt-binary smoke-before-swap leaving prior good binary intact + upgrade `.prev` + `-Uninstall` preserving sentinel DB — cleanly checking `$LASTEXITCODE` without a blanket `exit 0`).
  - In Ubuntu `installer-smoke`: add a **corrupt-binary smoke-before-swap case** (install good v1, then serve a non-executable/failing-`--version` v2 with valid checksum → assert installer exits non-zero AND existing good v1 binary still runs and prints original version!).

- [ ] **Step 4: Orchestrator verify**
  - Run: `bash -n scripts/install.sh`, Python YAML parse on `.github/workflows/ci.yml`, and local loopback replay of `install.sh` (including the corrupt-binary smoke-before-swap case!) → Expected: PASS.

---

### Task 7: Launch Surface (`LICENSE`, Static Website, AI-Agent Deploy Prompt) & Full Doc/PDF Sync (Lead Model Inline)

**Covers Failure Area 1 (Milestone 5 launch surface + `LICENSE`) + Cross-Cutting Doc/PDF Drift + Pillar 1 Errata.**
*(Authored directly by lead model per user rule: Muse Ember does not author documentation.)*

**Files:**
- Create: `LICENSE` (Apache License 2.0, Copyright 2026 Jayanth Kumar)
- Create: `site/index.html` (zero-dependency monochrome Apple HIG landing page)
- Create: `docs/agent-install-prompt.md` (canonical raw AI-agent-native deploy prompt)
- Modify: `README.md`, `docs/getting-started.md`, `docs/roadmap-v1.0.md`, `docs/capsem-compatibility-assessment-2026-12-30.md`, `docs/agent-learnings-handoff.md`
- Rebuild: `docs/nightjar-owners-guide.pdf`, `docs/capsem-compatibility-assessment-2026-12-30.pdf`

- [ ] **Step 1: Create `LICENSE` (Apache-2.0) and `docs/agent-install-prompt.md`**
  - `docs/agent-install-prompt.md` pinned to `jayanthkumarak/nightjar` + `v1.0.0-rc.1`:
    1. Detect OS/arch (macOS/Linux GA; Windows Preview).
    2. Download installer + release asset to temp dir — **no blind `curl | sh`**.
    3. Verify SHA-256 checksum (and `gh attestation verify` when `gh` is present) — **hard stop on mismatch**.
    4. Present an explicit installation plan and ask user consent before: installing binary, adding PATH, running `nightjar init`, installing Numbat hooks, enabling any background service, or enabling any remote LLM provider.
    5. **Zero secrets in chat:** never ask the user to paste API keys into the chat; instruct them to run `export PERPLEXITY_API_KEY=...` or macOS Keychain / `nightjar init --triage-api-key-env VAR` locally.
    6. Verify with `nightjar version`, `nightjar doctor`, `nightjar purple`, and `nightjar demo`.
    7. Print exact uninstall (`install.sh --uninstall` / `install.ps1 -Uninstall`) and `.prev` rollback commands.

- [ ] **Step 2: Create `site/index.html`**
  - Monochrome Apple HIG static page, zero external CDNs/fonts/analytics, light/dark `prefers-color-scheme`, WCAG AA contrast.
  - Sections: Hero (what Nightjar is, Apache-2.0, macOS/Linux GA · Windows Preview), Two Deploy Paths tabs (**CLI Installer** [macOS/Linux `install.sh` + Windows Preview `install.ps1` with honest Gatekeeper/SmartScreen & same-origin-checksum vs attestation trust notes] vs **AI-Agent-Native Prompt** [1-click Copy button embedding the exact `docs/agent-install-prompt.md` text]), Architecture/Invariants strip (zero-account baseline, local-first, deterministic floors, privacy boundary), First-Run commands (`nightjar init`, `nightjar doctor`, `nightjar purple`, `nightjar demo`, `nightjar up`).

- [ ] **Step 3: Eliminate all doc & PDF drift**
  - `docs/roadmap-v1.0.md`: update baseline SHA, check off (`- [x]`) every genuinely shipped M1–M5 item, record locked owner decisions (Apache-2.0, macOS/Linux GA + Windows Preview, `triage: off` default, Capsem parked).
  - `docs/getting-started.md`: fix `:113` Gleaner `--version` → `--help`; add `install.sh`/`install.ps1`, `nightjar init`, `~/.nightjar/config.yaml`, and Apache-2.0 notes.
  - `docs/capsem-compatibility-assessment-2026-12-30.md`: dual-baseline errata header (`31e330e` research + `12f90fe`/current repair links), fix "binary-embedded" → "embedded-verified checkout task", disambiguate Nightjar `--status/--resume` vs upstream `--batch`/`--batch-status`, reconcile `md:392`, cite `docs/roadmap-v1.0.md`.
  - `README.md`: link `LICENSE` (Apache-2.0), `site/index.html`, `docs/agent-install-prompt.md`, `nightjar init`, and macOS/Linux GA · Windows Preview support table.
  - `docs/agent-learnings-handoff.md`: refresh §0 HEAD, CI, live binary, and v1.0.0-rc.1 state.
  - Rebuild `docs/nightjar-owners-guide.pdf` (from current `.html`) and `docs/capsem-compatibility-assessment-2026-12-30.pdf` (via `nice-documents/scripts/build-pdf.sh`), visually inspect page-1 PNGs and verify zero blank pages.

---

### Task 8: Final Verification, Helium Gate, Push, Tag `v1.0.0-rc.1` & Live Update

- [ ] **Step 1: Local full gates (after last edit)**
  - `gofmt -w` on all changed Go files
  - `go vet ./...` → exit 0
  - `make test` (`go test -race -count=1 ./...`) → all packages PASS
  - `make purple` → 5/5 PASS
  - `numbat rules check --rules-dir policy/rules` → 55+ compiled, all tests PASS
  - 6-target cross-compile (`darwin/linux/windows × amd64/arm64`) → all exit 0
  - Local loopback `install.sh` smoke (clean install, tamper abort, **corrupt-binary smoke-before-swap preserves v1**, `.prev` upgrade, `--uninstall` preserves sentinel DB) → PASS
  - Live visual inspection of `site/index.html` and Cockpit timeline in Chromium → PASS
- [ ] **Step 2: Final Stencil Gemini Helium sanity review** over the wave diff (read-only, token-efficient) → zero unaddressed Critical/High findings.
- [ ] **Step 3: Commit & push to `origin/main`**, watch GitHub CI (`6/6` green including expanded `windows-test` + Windows `install.ps1` smoke).
- [ ] **Step 4: Tag `v1.0.0-rc.1` and push tag**, watch `.github/workflows/release.yml` (`verify` → `release` → 6 archives + `checksums.txt` + attestation + GitHub Release published).
- [ ] **Step 5: Live-test `scripts/install.sh --version v1.0.0-rc.1`** into an isolated temp `HOME` against the real published GitHub Release!
- [ ] **Step 6: Update live local Nightjar** (`~/src/nightjar` → `~/.local/bin/nightjar`, stamped `v1.0.0-rc.1`, `launchctl kickstart -k`, verify `http://127.0.0.1:7744/api/overview`).
