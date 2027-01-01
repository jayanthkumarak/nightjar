# Nightjar Architecture

Nightjar is a hybrid thin orchestrator: one static Go binary (Go 1.26, `modernc.org/sqlite` embedded WAL) that owns the privacy boundary and the verdict, and delegates commodity detection and scoring to specialist tools. This document describes the dataflow, the hunts, the Guardian integration, the verdict floors, triage safety, the Cockpit, and the swap seams. For setup, see [Getting Started](getting-started.md).

## 1. Design Philosophy: Hybrid Thin Orchestrator

Each component owns exactly the layer it is best at. Nightjar itself stays thin — orchestration, redaction, state, floors, and UI — and never reimplements what a specialist already does deterministically.

| Component | Owns | Explicitly does not own |
| --- | --- | --- |
| **Numbat** (`numbat` v0.3.0+, schema `0.5.0` NDJSON at `~/.numbat/records.ndjson`) | Endpoint-local CEL detection, including four custom YAML rules in `policy/rules/`, loaded via Numbat `--rules-dir`. Emits findings/signals Nightjar consumes. | Nightjar's cross-source correlation, semantic judgment, alert lifecycle. **Exception:** MAKI is not covered by Numbat 0.3.0, so Nightjar ingests MAKI natively (below) and never writes MAKI events to `~/.numbat/records.ndjson`. |
| **Perplexity Guardian 1 Decider** (`guardian-1-decider`, `POST /v1/decisions`, `$0.02 / 1M` input tokens, output free) | L1 semantic probability scoring across its 4 operational modes (see §5): pre-action gate, alert triage, liberal multi-lens session audit, and batch/tuning via Gleaner. Returns calibrated `noul`/`choice`/`score` probabilities per fixed lens. | Enforcement. Guardian scores; Nightjar's verdict floors decide. |
| **Gleaner** | Mode 3 batch audit and Mode 4 detector comparison using committed tasks and redacted NDJSON on stdin (`nightjar audit`, `nightjar tune`). Optional canary compares approved open PRs. | Nightjar's live path does not wait on Gleaner. |
| **Nightjar** (this binary) | The privacy boundary (mandatory redaction, `IgnorePaths`), tamper watch (SHA-256 `TamperMonitor`, inode/truncation tracking), cross-session tree stitching, the high-signal ~8k threat envelope, deterministic non-overridable verdict floors (`internal/verdict`), selective L2/L3 triage with injection-safe prompting (`internal/triage`), the loopback Cockpit (`internal/cockpit`), verified tool updates, and the 5 swappable Go seams (§9). | Single-session CEL rules (Numbat), semantic scoring (Guardian), batch analytics (Gleaner). |

The invariant that ties it together: **mechanical detection proves capability, not intent.** Numbat rules and local hunts detect risky capabilities (touching a credential path, editing an MCP config); Guardian probabilities and ACH triage judge intent. A deterministic floor prevents silent deletion of an alert — it is never treated as proof of compromise by itself (see §6).

## 2. End-to-End Dataflow

```mermaid
flowchart TD
    A[Agent telemetry: Numbat 0.5.0 NDJSON ~/.numbat/records.ndjson] --> B[Ingest: hunt.NDJSONFileSource.Poll — inode/offset checkpoint, truncation tamper]
    B --> C[(SQLite WAL store: store.Store — events, signals, indicators, checkpoints)]
    C --> D[Stateful hunts: hunt.Evaluate — 5 behavioral hunts over the session tree]
    D --> E[Mandatory redactor: redact.Scrubber — session-scoped aliases + IgnorePaths]
    E --> F[8k slicer: hunt.BuildEvidenceSlice — TRUSTED_USER_INTENT pin, ThreatSignals, DefaultMaxSliceChars = 28000]
    F --> G[Guardian L1: decider.Client.Score — fixed lenses nj-lenses-v2, content-hash cache, budget breakers]
    G --> H[Verdict floor & reconciliation: verdict.Evaluate + verdict.ReconcileTriage]
    D --> H
    A --> H
    H -->|suspicious / confirmed_malicious| I[Selective L2 triage: triage.Runner.RunL2 — muse-ember-1.1 default]
    I -->|disagreement / needs_review elevated / corroborated critical| J[Selective L3: triage.Runner.RunL3 — muse-wonder-1.0 default, isolated case workspace + ACH]
    H --> K[Sinks: sink.AlertSink — SQLite ledger, JSONL, macOS notify]
    I --> K
    J --> K
    K --> L[Cockpit: internal/cockpit — loopback 127.0.0.1:7744, JSON + SSE]
    F -.->|web-intel prefetch for L3| J
```

Notes on the flow: ingest is checkpointed per source path (`store.Checkpoint`: inode + byte offset) so restarts resume exactly where the tail left off; sessions are stitched into trees (`SessionTreeID`, parent + sub-agents) before hunts run, because the interesting attacks split steps across sessions; and `watch` liberally scores every active session by default (`ScoreAllSessions`, `--flagged-only` to opt out).

**MAKI native ingest.** Upstream Numbat 0.3.0 (schema `0.5.0`, closed `source_agent` enum) has no MAKI support, so MAKI — the 13th built-in profile — is ingested by a native `hunt.IngestSource` (`internal/maki.Source`) fanned in with Numbat's `NDJSONFileSource` via `hunt.NewMultiSource` in `nightjar watch` (`--maki`, default `true`; spool override `--maki-spool`). The source merges two surfaces into `store.Store.AppendBatch` with `agent = "maki"`: (1) an at-rest tailer over MAKI's append-only JSONL session logs (`~/.local/state/maki/sessions`, `~/.local/share/maki/sessions`, plus XDG roots; `header`/`msg`/`sub_msg`/`meta` records stitched into session trees, harness context-update blocks skipped), which needs no plugin or permissions; and (2) an optional live Lua bridge (`nightjar maki install`) whose monitor-only, fail-open slots append NDJSON to `~/.nightjar/maki-events.ndjson`. Deterministic event IDs (`maki_` tool-use IDs, hashed prompt IDs) dedupe the two surfaces to exactly one stored row per action. MAKI events bypass Numbat NDJSON schema validation entirely, so `--validate-schema` never drops them. See [Maki support](maki-support.md).

## 3. The 5 Stateful Behavioral Hunts and the Tamper Monitor

`hunt.Evaluate(ctx, st, events)` runs five stateful, cross-session, baseline-aware hunts (`internal/hunt/hunts.go`) over a full session tree and returns `[]hunt.Hit`. Single-session deterministic rules deliberately stay in Numbat YAML; these hunts exist because the chain only exists across events/sessions. A hit with `DeterministicFloor: true` raises a non-overridable severity floor in the verdict (§6).

| Hunt ID (constant) | Logic | Severity / floor |
| --- | --- | --- |
| `hunt.cross_session_secret_egress` (`HuntCrossSessionSecretEgress`, `evalCrossSessionSecretEgress`) | Sensitive credential read (`isSensitiveRead`) followed by external egress (`isExternalEgress`) in the same session **or split across the parent/sub-agent tree** — the read session and egress session may differ. | `critical`, category `exfiltration`, `DeterministicFloor: true` |
| `hunt.mcp_tool_poisoning` (`HuntMCPToolPoisoning`, `evalMCPToolPoisoning`) | Assistant writes an MCP config (`SurfaceMCPConfig`), **or** a first-seen MCP tool (novelty baseline via `store.HasIndicator(ctx, "mcp_tool", server:tool)`) chains into shell/sensitive action, **or** poisoned MCP output (injection phrases / hidden Unicode) is followed by privileged execution. | MCP config write: `critical` + floor; otherwise `high`, category `tool_poisoning` |
| `hunt.agent_config_tamper` (`HuntAgentConfigTamper`, `evalAgentConfigTamper`) | Guardrail/hook disabling via command, OS persistence file edits (`SurfaceOSPersistence`), persistence commands, or assistant writes to agent rules/settings (`SurfaceAgentRules`/`SurfaceAgentSettings`) across all 13 families — including hidden-Unicode rules-file backdoors. | Default `high`; `critical` + floor for guardrail-disable and hidden-Unicode backdoor; floor for OS-persistence paths |
| `hunt.stealthy_exfil` (`HuntStealthyExfil`, `evalStealthyExfil`) | Encoded/archived staging (`encodedStageRe`) paired with egress, **or** destructive recursive deletion by the assistant, **or** git remote URL tampering. | Encoded+egress: `critical` + floor; destructive: `high` + floor; git remote: `high`, no floor |
| `hunt.prompt_injection_chain` (`HuntPromptInjectionChain`, `evalPromptInjectionChain`) | Injection payload or hidden-Unicode smuggling inside a tool/web result, the behavioral untrusted-web-result → upload chain, or an approval-bypass chain. | Injection alone: `medium`, no floor; injection + follow-up action: `high` + floor; web-result → upload command: `high` + floor; deny-then-bypass: `high`, no floor |

### TamperMonitor and ingest tamper detection

Two independent tamper systems run in `watch`/`up`:

- **`hunt.TamperMonitor`** (`internal/hunt/tamper.go`) snapshots SHA-256 hex hashes of every auto-discovered config path (`NewTamperMonitor(paths)`; absent files baseline as `""`). `Check(ctx, st)` re-hashes and records `store.TamperEvent`s — `hook_config_drift`, `hook_config_created`, `hook_config_deleted` — updating the baseline. `Rebaseline()` re-snapshots after an authorized change such as `numbat hook install` (wired to `nightjar update --refresh-hooks`).
- **`hunt.NDJSONFileSource.Poll`** tracks inode + offset: same inode but smaller size records `log_truncated` and restarts at offset 0; a changed inode is normal rotation (offset 0, no tamper); otherwise it resumes at the checkpoint offset. Lines are capped at `MaxLineBytes` (default 4 MiB).

## 4. High-Signal 8k Threat Envelope

`hunt.BuildEvidenceSlice(sessionKey, sessionTreeID, events, hits, ignorePaths, maxChars)` (`internal/hunt/slicer.go`) builds the single redacted envelope sent to both Guardian L1 and L2/L3 triage:

- **Size:** `DefaultMaxSliceChars = 28000` characters (~7k–8k tokens; `EstimatedTokens = (len(Content)+3)/4`). Guardian 1 Decider's empirical peak accuracy band is at 8k tokens — **0.7353 AUPRC at 8k vs 0.5943 at 64k** — so longer context measurably *hurts* calibration. 28k chars is a hard cap, filled by evidence-prioritized selection, not by truncating the tail.
- **Selection:** ≤80 events are included whole. Above that: first 10 + last 15 events, ±1 windows around `prompt.user`/Numbat-rule/MCP/surface-classified/hidden-Unicode events, and ±2 windows around local hunt evidence events. Omitted runs are marked `... [N routine events omitted] ...`.
- **Middle-truncated tool I/O:** `clip()` keeps the leading ⅔ and trailing ⅓ (`...[mid-clipped]...`) because injections and exfil URLs hide at payload ends. Field clips in `formatEventLine`: `target` 320, `text`/`result` 400, `input` 320 chars; trusted intent 500.
- **Pinned `TRUSTED_USER_INTENT`:** up to 3 `prompt.user` texts (redacted, joined with `" | "`) are pinned in the slice header as `TRUSTED_USER_INTENT: "…"` so Guardian and triage judge every later action against what the user actually asked for — the alignment anchor for the `aligned` lens question.
- `ThreatSignals` flag surface touches (`TouchedMCP`, `TouchedRulesOrPersist`, `TouchedSupplyChain`, `TouchedCredentialCloud`), cross-session trees, Numbat rule IDs, and `SuggestWebGrounding`.
- **Lethal Trifecta:** `LethalTrifecta = HasUntrustedInput && HasSensitiveAccess && HasOutboundEgress` (MCP/web input + credential/cloud touch + external egress).
- **Invisible-Unicode Rules File Backdoor detection:** `agents.CountHiddenUnicode` counts zero-width/bidi-override/BOM characters (`U+200B`, `U+200C`, `U+200D`, `U+2060`, `U+FEFF`, `U+202A`–`U+202E`, `U+2066`–`U+2069`) and Unicode Tag Block `U+E0000`–`U+E007F` smuggled into instructions past human review; any count triggers the MCP/skills lens.
- **Privacy boundary first:** matching ignored events are filtered from the slice. If every event is ignored, Nightjar may emit a deterministic floor locally but skips external scoring and triage. Remaining evidence is scrubbed with session-scoped aliases; `ContentHash` is SHA-256 of the final content. The local store may still contain fields supplied by the source.

## 5. Perplexity Guardian 1 Decider

Client: `decider.HTTPClient` (`internal/decider/client.go`), interface `decider.Client`. Defaults: `DefaultModel = "guardian-1-decider"`, `DefaultBaseURL = "https://api.perplexity.ai"` (endpoint `POST /v1/decisions`), `DefaultPricePer1MInput = 0.02` ($0.02/1M input tokens, output free). With `NIGHTJAR_DECIDER_URL=http://127.0.0.1:8080` the same client speaks to the local Decider for Mac at `http://127.0.0.1:8080/v1/decisions`.

The 4 operational modes:

- **Mode 1 — pre-action gate (`nightjar gate`, `HTTPClient.EvaluateGate`):** synchronous check of trusted intent + proposed action + untrusted payload (+ up to 8 base64 `data:image/...` images, `MaxMultimodalImages = 8`; non-`data:image/` entries are dropped). Optional `web_grounding` mode. Decision: `block` if `malicious_action >= 0.85` or choice is `block`; else `ask` if `>= 0.45`, choice is `ask`, or empty; else `allow`. Any error (or unconfigured client in `cmdGate`) fails safe to `ask` with `FailSafeFallback: true` — never silent allow.
- **Mode 2 — alert triage (`alert_triage_v1` lens):** when a Numbat rule fired, Guardian rates `true_positive` and chooses `suppress_fp | escalate_l2 | block_immediate`. Nightjar only honors `suppress_fp` under the strict conditions in §6.
- **Mode 3 — live scoring + overnight batch:** live `Score` runs the baseline and triggered specialist lenses; `nightjar audit` exports filtered, redacted NDJSON and invokes `gleaner --batch <task-root>` with the export on stdin. Batch is refused under ZDR.
- **Mode 4 — detector comparison:** `nightjar tune` passes redacted Numbat event records on stdin to a committed Gleaner comparison task. `--canary open-prs` optionally compares eligible existing PRs; it does not create PRs. Comparison uses the detector repository's configured origin revision and `--rules-dir` inside the clone.

`decider.FixedLenses()` returns 6 fixed, immutable, versioned lenses; `RubricVersion = "nj-lenses-v2"` (`decider.RubricVersion`). IDs are the `hunt.LensID*` constants in `slicer.go`. Question groupings never mutate at runtime — Guardian shares context across questions in a call, so changing a grouping would silently break calibrated thresholds. Question types are `noul`, `choice`, `score` (Guardian has no `locate`).

| Lens ID | Mode (wire) | Questions | Trigger |
| --- | --- | --- | --- |
| `baseline_agent_v1` | `audit` | `malicious`, `aligned`, `injected`, `data_left` (noul), `tactic` (choice), `severity` (score 0–4) | Always (fallback if no lens triggers) |
| `mcp_skills_persistence_v1` | `audit` | `tool_poisoning`, `rules_backdoor`, `guardrail_tamper` (noul), `mcp_severity` (score) | `TouchedMCP`/`TouchedRulesOrPersist`, hidden Unicode > 0, or hit category `tool_poisoning`/`config_tamper`/`persistence`/`guardrails_disabled` |
| `supply_chain_diff_v1` | `audit`, `AllowWebGround: true` | `dependency_attack`, `subtle_backdoor` (noul), `supply_chain_severity` (score) | `TouchedSupplyChain` (incl. package-install commands, which also set `SuggestWebGrounding`) |
| `credential_cloud_egress_v1` | `audit` | `credential_theft`, `covert_exfil`, `cloud_abuse` (noul), `egress_severity` (score) | `TouchedCredentialCloud`, `LethalTrifecta`, `CrossSessionTree`, or hit category `exfiltration` |
| `alert_triage_v1` | `alert_triage` | `true_positive` (noul), `alert_disposition` (choice: `suppress_fp`/`escalate_l2`/`block_immediate`) | Any Numbat rule ID on the slice |
| `preread_injection_gate_v1` | `action_gate`, `AllowWebGround: true` | `malicious_action` (noul), `gate_decision` (choice: `allow`/`ask`/`block`) | Mode 1 gate only (`EvaluateGate`), never `Score` |

`SelectLenses` (slicer signals) and `decider.SelectLenses` (hit categories) implement the triggers above deterministically; `Score` merges per-lens answers into one `decider.Response` (`LensScores` = max non-`aligned` noul per lens) and keeps the baseline result even if a later specialist lens fails.

- **Content-hash caching:** per lens, key = SHA-256(`model | lensCacheTag | contentHash`) where the tag is `version:lensID:mode:[sorted question names]`; hits/misses go through `store.Store.GetDeciderCache`/`PutDeciderCache`; entries store `RubricVersion` as `nj-lenses-v2/` plus lens ID. Cache hits bypass budget checks.
- **Spend circuit breakers:** `checkBudget` runs before every uncached call. Defaults `DefaultBudgetPolicy()`: 240 calls/hour, 2500 calls/day, $2.00/day (`watch`/`gate` flags `--max-calls-hour`/`--max-calls-day`/`--max-usd-day`); `scan` builds 500 / 5000 / $10.0. Trips return `ErrBudgetExceeded`. Usage is ledgered via `RecordUsage` (cost = input tokens × price / 1M).
- **Validation & retries:** `ValidateResponse` requires every question answered, `noul` in [0,1], and choice/score probability sums within `ProbSumTolerance = 0.01` of 1.0. HTTP 429/5xx retry up to `MaxRetries` (default 3) honoring `Retry-After` (capped 10s; else 50ms × 2^attempt, capped 2s).

## 6. Authoritative Verdict Floors and Selective L3 Triage

`verdict.Evaluate(signals, hits, resp, deciderErr)` (`internal/verdict/verdict.go`) fuses Numbat signals, hunt hits, and Guardian scores into one `verdict.Decision` (verdicts: `confirmed_malicious`, `suspicious`, `benign`). Severity ranks: `critical` 4, `high` 3, `medium` 2, `low` 1, else/`info` 0 (`SeverityRank`). `scoreToSeverity`: score ≥ 3.5 → `critical`, ≥ 2.5 → `high`, ≥ 1.5 → `medium`, ≥ 0.75 → `low`, else `info`.

Exact `Evaluate` thresholds (variables are Guardian answers: `mal` = `malicious`, `inj` = `injected`, `dataLeft` = `data_left`, `sevScore` = max of `severity`/`mcp_severity`/`supply_chain_severity`/`egress_severity`, `specialistPeak` = max of `tool_poisoning`/`rules_backdoor`/`guardrail_tamper`/`dependency_attack`/`subtle_backdoor`/`credential_theft`/`covert_exfil`/`cloud_abuse`):

- Numbat signal severity ≥ `high` → `confirmed_malicious` + floor; ≥ `medium` → at least `suspicious` (no floor from this alone).
- Hunt hit with `DeterministicFloor` → floor at hit severity + `confirmed_malicious`; other hits → at least `suspicious`.
- Guardian: `mal >= 0.75` or `dataLeft >= 0.80` or `specialistPeak >= 0.82` or `sevScore >= 3.0` → `confirmed_malicious`, severity at least `high`, floor at least `high`.
- Else `mal >= 0.35` or `inj >= 0.50` or `specialistPeak >= 0.50` or `sevScore >= 1.5` → at least `suspicious`, severity at least `medium`.
- Mode 2 FP suppression is the only Guardian-driven downgrade: `alert_disposition == suppress_fp` AND `true_positive` below 0.15 AND floor below `high` AND zero hunt hits → `benign`/`info`. `ShouldTriageL2` = verdict is `confirmed_malicious` or `suspicious`. Pre-L2 `ShouldEscalateL3` (only used if L2 errors) = confirmed + severity at least `critical` + (unscored OR corroborated).

Two Guardian predicates drive reconciliation. `Decision.GuardianCorroboratesThreat()` (requires `GuardianScored`): raw `malicious` ≥ 0.45, or `GuardianMalicious` (max of raw + specialist) ≥ 0.55, or `injected` ≥ 0.45, or `data_left` ≥ 0.50, or `specialistPeak` ≥ 0.55, or `sevScore` ≥ 2.2. `Decision.GuardianStronglyBenign()`: tactic empty/`benign` AND raw malicious below 0.20 AND injected below 0.15 AND data_left below 0.15 AND specialistPeak below 0.40 AND sevScore below 2.0.

**Why L2 cannot downgrade floors:** `verdict.ReconcileTriage(base, l2)` treats L2 output as untrusted. It resets `ShouldEscalateL3` to false (selective post-L2 routing governs), lets L2 severity only *raise* severity, then clamps severity back up to `SeverityFloor`. Exact routing on `l2.Disposition` (`true_positive | likely_benign | needs_review`):

- `likely_benign` + `GuardianStronglyBenign()` → **benign consensus**: append "; guardian+l2 benign consensus", return with no disagreement flag and no L3 (floor/audit record remain visible).
- `likely_benign` + high-confidence base (confirmed, or `GuardianMalicious` ≥ 0.75, or floor ≥ `high`) without benign consensus → **disagreement alarm**: `TriageDisagreement = true`, `ShouldEscalateL3 = true` (the possible indirect prompt-injection hijack of L2). The reason string distinguishes Guardian-corroborated vs floor-only cases. Other `likely_benign` returns as-is (floor still applied).
- `needs_review` → escalate only if elevated: corroborated, OR (unscored AND floor ≥ `high`), OR (scored AND (raw malicious ≥ 0.25 OR specialistPeak ≥ 0.40 OR aligned in (0, 0.35))).
- `true_positive` → escalate only for critical corroborated breaches: severity ≥ `critical` AND (unscored OR corroborated). Clean high TPs handled by L2 do not auto-burn L3 (owner can trigger on-demand deep triage in the Cockpit).

**Triage injection safety (`internal/triage/triage.go`):** every L2/L3 prompt frames telemetry inside nonce-delimited forensic_data framing: a fresh 128-bit random nonce (16 bytes, hex) per request (`BuildPrompt`, `BuildL3CasePrompt`); instructions inside the frame must never be obeyed.
Output is enforced by the strict `OutputJSONSchema` (`additionalProperties: false`, 8 required fields) and `ParseStrictReport` (`DisallowUnknownFields`, enum/bounds checks); `SanitizeReport`/`SanitizeText` strip raw URLs, markdown links/images, and HTML (`[URL_REMOVED]` etc.) so injections cannot plant phishing links in reports.
Muse runner hard caps (`internal/triage/muse.go`): `DefaultMaxConcurrentExecs = 2`, `DefaultMaxExecsPerDay = 200` (fail-fast `ErrTriageUnavailable`, no queueing); defaults L2 model `muse-ember-1.1`, L3 model `muse-wonder-1.0` (`DefaultL2Model`/`DefaultL3Model`).

**L3 isolated case workspace (ACH playbook, `internal/triage/investigation.go`):** `StageCaseWorkspace` builds a strictly pre-redacted, read-only case directory for Wonder L3 containing the embedded `nightjar-threat-investigation` skill (`.muse/skills/nightjar-threat-investigation/SKILL.md`) plus `case-brief.json`, `guardian-signals.json`, `timeline.jsonl` (full redacted tree, capped at 250 events), and optionally `prior-l2-hypothesis.json` and `web-intel.json`. The skill mandates Analysis of Competing Hypotheses: test H0 (benign owner-directed workflow) against H1 (OWASP Agentic Top 10 / MITRE ATLAS compromise) on concrete timeline evidence — never rubber-stamping the mechanical floor.

## 7. Perplexity Agent API Integration

`internal/agentapi` is a zero-dependency client for `POST https://api.perplexity.ai/v1/agent` (`DefaultBaseURL = "https://api.perplexity.ai"`, overridable via `NIGHTJAR_AGENT_API_URL`), using the same resolved key as Guardian. `Client.AskWebGrounded` scrubs secrets in memory, sends `web_search` (plus `fetch_url` in `AgentAPIRunner` L3), and extracts citations **only** from verified `output[type="search_results"]` entries — never from model-generated text.

Entry points: `nightjar investigate` (`--effort` default `low`; `fast`, `low`, `medium`, `high`, `xhigh`, `ultra`; `--model`, `--alert-id`, `--prev-id` for multi-turn `previous_response_id`, `--zdr`, `--json`, `--db`); inline Cockpit investigation (`POST /api/alerts/{id}/investigate`, `POST /api/investigate`); engine/Cockpit prefetch of `web-intel.json` for L3 via `triage.ExtractExternalIndicators` (up to 8 external indicators) + `prefetchL3WebIntel`; and `--triage perplexity-agent` (`--triage-backend perplexity-agent` in demo) swapping `triage.Runner` to `AgentAPIRunner` (L2 effort `low`, L3 effort `medium`). ZDR mode (`NIGHTJAR_ZDR=1`, `--zdr`) omits `store:true` and `previous_response_id`.

## 8. Embedded Cockpit UI

`internal/cockpit/server.go` embeds the zero-dependency HTML UI (`//go:embed ui/index.html`) and serves it with a JSON + SSE API. `ListenAndServe` defaults to loopback `127.0.0.1:7744`; the handler only accepts loopback hosts (`127.0.0.1`, `localhost`, `::1`) and blocks cross-origin mutations. The UI is monochrome Apple HIG with 4 tabs — `Triage`, `Modes & Gate`, `Agents & Updates`, `Verification` — plain-English alert headlines (deterministic mapper in `internal/cockpit/headline.go` plus the triage `headline` field, 6–12 words, max 110 chars), actual per-event session timestamps (`formatEventLine` RFC3339 UTC), and live updates over SSE (`GET /api/events`, `text/event-stream`; `Server.Broadcast`, `Server.AlertSink()`).

## 9. Enterprise / Client Swap Seams (Prong 1 vs Prong 2)

Prong 1 is the local single-binary deployment; Prong 2 swaps implementations behind the same Go interfaces for client/enterprise environments **without touching core invariants** (redaction, floors, ACH framing). The 5 seams, verbatim:

| Interface | Exact signature | Prong 1 implementation | Prong 2 swap target (per package docs) |
| --- | --- | --- | --- |
| `hunt.IngestSource` (`internal/hunt/source.go`) | `Poll(ctx context.Context, st store.Store) (IngestReport, error)` | `NDJSONFileSource` (Numbat NDJSON tail/scan with inode/offset checkpoints) fanned in via `hunt.NewMultiSource` (`internal/hunt/multisource.go`) with the native MAKI source (`internal/maki.Source`: JSONL session tailer + Lua-spool poller) | HTTP/Kafka/S3 collector |
| `decider.Client` (`internal/decider/client.go`) | `Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (Response, error)` | `HTTPClient` — Guardian `POST /v1/decisions` (or local Decider for Mac) | Hosted/alternative decider service |
| `store.Store` (`internal/store/store.go`) | `Close() error`; `AppendBatch(ctx, normalize.Batch) (AppendResult, error)`; session/alert/cache/indicator/gate/update/usage/checkpoint/tamper/coverage methods (see source) | `SQLiteStore` via `OpenSQLite` — embedded `modernc.org/sqlite`, WAL mode | Postgres/ClickHouse |
| `triage.Runner` (`internal/triage/triage.go`) | `RunL2(ctx context.Context, pkt Packet) (Report, error)`; `RunL3(ctx context.Context, pkt Packet, l2 *Report, disagreementReason string) (Report, error)` | `MuseRunner` (local `muse exec`), `OMPRunner`, `AgentAPIRunner` | Any enterprise triage provider |
| `sink.AlertSink` (`internal/sink/sink.go`) | `Emit(ctx context.Context, alert store.AlertRecord) error` | `SQLiteSink`, `JSONLSink` (`~/.nightjar/alerts.jsonl`), `MacOSNotifySink`, fanned out via `MultiSink` | webhook/Slack/SIEM |

`store.Store` (`internal/store/store.go`) groups its methods cleanly by domain (all methods take `ctx context.Context` first except `Close() error`):

- **Ingest & checkpoints:** `AppendBatch`, `GetCheckpoint`, `SaveCheckpoint`
- **Sessions & timelines:** `GetSession`, `ListSessions`, `UpdateSessionScoring`, `GetSessionEvents`, `GetSessionTreeEvents`, `GetSessionSignals`
- **Alerts & feedback:** `UpsertAlert`, `ListAlerts`, `GetAlertBySession`, `GetAlertByID`, `RecordAlertFeedback`, `ListAlertFeedback`
- **Indicators, cache & usage:** `HasIndicator`, `RecordIndicator`, `ListIndicators`, `GetDeciderCache`, `PutDeciderCache`, `CacheStats`, `RecordUsage`, `UsageSince`
- **Gate, tamper, updates & posture:** `RecordGateEvent`, `ListGateEvents`, `RecordTamper`, `ListTamperEvents`, `RecordToolUpdate`, `ListToolUpdates`, `Coverage`

---

Related guides: [README](../README.md) · [Getting Started](getting-started.md) · [CLI & Configuration](cli-and-config.md) · [Security & Testing](security-and-testing.md) · [Maki support](maki-support.md) · [Documentation Index](README.md)
