# Nightjar Performance Evaluation & Optimization Program

> **Method:** Evidence-first profiling (Go `pprof`, SQLite `EXPLAIN QUERY PLAN`, wall-clock HTTP & CLI benchmarks on an isolated 73 MB / 65,252-event / 1,329-session / 93-alert realistic database copy) followed by disjoint parallel optimization waves and identical before/after verification.

**Goal:** Eliminate the three user-reported performance bottlenecks in Nightjar — startup latency (2–3s), post-open Cockpit page load delay, and slow/variable individual alert loading — while preserving 100% of security, redaction, privacy, CSRF/loopback, and API compatibility invariants.

**Tech Stack:** Go 1.26, `modernc.org/sqlite` (WAL SQLite), embedded single-file HTML/CSS/JS Cockpit UI (`internal/cockpit/ui/index.html`), Server-Sent Events (`/api/events`).

---

## 1. Measured Baseline (Pre-Optimization)

Measured against an isolated backup copy of a real 73 MB `~/.nightjar/nightjar.db` (`65,252` events, `1,329` sessions, `93` alerts, `4,016` `decider_cache`, `4,118` `usage_log`, `3,192` `indicators`, `279` `triage_stages`, `10` `alert_enrichments`) compiled from `HEAD` (`180b164`).

### 1.1 Startup Timings
- `OpenSQLite(73 MB)`: **87.6 ms** warm OS cache (up to **507 ms** first cold open), including:
  - 15 `CREATE TABLE IF NOT EXISTS` + 15 `CREATE INDEX IF NOT EXISTS` + 5 expected-to-fail `ALTER TABLE` statements on every boot.
  - Full-table `UPDATE events SET ts_epoch=... WHERE ts_epoch=0` scan on every boot (even when 0 rows match).
  - Synchronous `PruneOldEvents(90d)`: **28.9 ms** warm (unindexed full `SCAN events` + correlated `NOT EXISTS` deletes over `signals` and `sessions`).
- `nightjar cockpit` listen / first overview: **103.5 ms** / **125.5 ms** median (warm), **507 ms / 534 ms** cold disk cache.
- `nightjar watch --cockpit` listen / first overview: **86.4–101.4 ms** / **105.4–124.3 ms** median warm (plus macOS `security` keychain subprocess ~22 ms normal, up to 5 s timeout if keychain prompts/locks, plus `agents.DiscoverInstalled` + SHA-256 `TamperMonitor` baseline serially before listener binds).
- `nightjar demo` (`demo.Start` with purple + seed): **1,127 ms** (5 purple suites run sequentially, synchronous updater check + sequential seeding).

### 1.2 Post-Open Cockpit Endpoints (Cold vs. Warm `surfaceCache`)

| Endpoint | Cold Latency | Warm Latency | Wire Payload | Compression / ETag |
|---|---:|---:|---:|---|
| `GET /` | 1.5 ms | 0.6 ms | 206,337 B | none / no |
| `GET /api/overview` | 24.6 ms | 7.1 ms | 1,385 B | none / no |
| **`GET /api/alerts`** | **12,187.4 ms** | 20.9 ms | **888,419 B** | none / no |
| `GET /api/sessions` | 14.6 ms | 13.8 ms | 33,249 B | none / no |
| `GET /api/modes` | 7.5 ms | 7.2 ms | 1,993 B | none / no |
| `GET /api/agents` | 3.4 ms | 3.2 ms | 19,483 B | none / no |
| `GET /api/updates` | 0.7 ms | 0.5 ms | 9,492 B | none / no |
| `GET /api/purple` | 0.4 ms | 0.4 ms | 18 B | none / no |

### 1.3 Individual Alert Click Latencies (`selectAlert` = `/api/sessions/{key}` then `/api/alerts/{id}/investigations`)
- **Warm `surfaceCache` (25 alerts):**
  - `/api/sessions/{key}`: min **31.7 ms**, med **70.9 ms**, **p95 471.9 ms**, **max 885.2 ms**, avg **162.5 ms**
  - Payload size: min 42 KB, med **160 KB**, max **560 KB** (uncompressed, timeline duplicated as `"timeline"` + `"events"`)
  - `/investigations`: min 0.5 ms, med 0.8 ms, max 1.4 ms (forced sequential after session fetch)
  - Total serial click: med **71.9 ms**, **p95 472.8 ms**, **max 886.6 ms**
- **Cold `surfaceCache` (expired 60 s TTL, 15 alerts):**
  - Total serial click: min **69.0 ms**, med **99.4 ms**, **p95 889.8 ms**, **max 889.8 ms**, avg **188.8 ms**
- **Worst session (`1,443` events) in `pprof`:**
  - Cold surface: **818.2 ms** (`288,630 B`)
  - Warm surface: **493.8 ms** (`288,630 B`)

---

## 2. Root-Cause Findings (`pprof` + `EXPLAIN QUERY PLAN`)

### Finding A (67.9% of `/api/alerts` CPU, 85.3% of `/api/sessions/{key}` CPU): Case-Insensitive Backtracking Regexp Scanning 61 KB `command.exec` Targets
Go `pprof` on cold `/api/alerts` (`12.16 s`, `10.72 s` CPU samples):
1. `regexp.(*Regexp).find` = **7.28 s (67.91%)**, dominated by `tryBacktrack` (35.6%), `MatchRunePos` (17.0%), `unicode.SimpleFold` (6.6%) because `command.exec` and `command.result` events store full shell commands/outputs up to **61,081 bytes** in `ev.Target`!
2. `agents.ClassifyPath(ev.Target)` = **2.80 s (26.1%)** — called **3× per event** (twice in `BuildEvidenceSlice`: `extractThreatSignals` + priority selection; once in `isSensitiveRead`), running 6 huge `(?i)` regexes (`mcpConfigRe`, `agentRulesRe`, `agentCfgRe`, `osPersistRe`, `credPathRe`, `supplyRe`) against 61 KB `command.exec` strings when `ClassifyPath` is meant for paths/command targets and `(?i)` triggers Unicode case-folding across every byte.
3. `cockpit.buildSessionStoryInputs` / `storyCategories` = **3.06 s (28.5%)** — concatenates `Target + ToolInput + Text + MCPServer + MCPTool` (up to 61 KB) and runs 5 large `(?i)` regexes on EVERY event in the session, and doesn't stop scanning when `tier1`/`tier2`/`tier3` are found because `firstDestructive` keeps scanning ALL events even when there are no destructive commands.
4. `hunt.BuildEvidenceSlice` / `extractThreatSignals` = **4.51 s (42.1%)** — calls `ClassifyPath`, `isSensitiveRead`, `isExternalEgress`, `cloudCredRe`, `pkgInstallRe`, `CountHiddenUnicode` (with fresh string concatenations `ev.Text+ev.ToolInput+ev.ToolResult` twice!), plus `sessionSurface` calls `BuildEvidenceSlice` ONLY for `slice.Signals`, throwing away the entire 28 KB formatted/redacted `slice.Content` + SHA-256 hash!
5. `redact.(*Scrubber).Text` / `applyPatterns` = **16% of `/api/sessions/{key}` CPU** — runs all 11 secret regexes + `base64CandidateRe` across every field of every event (even short clean metadata fields like `"file.read"`, `"assistant"`, `"codex"`, and even events beyond the requested pagination page!).

### Finding B (19.2% of `/api/alerts` wall time; 2.41 s across 93 alerts; up to 231 ms per single query): Recursive CTE Full-Table Scans in `GetSessionTreeEvents`
`EXPLAIN QUERY PLAN` proved `GetSessionTreeEvents` executes:
```
RECURSIVE STEP
  |--SCAN e   (full 65,252-row / 73 MB table scan!)
  `--SCAN t
```
Because:
1. There are NO indexes on `events(parent_session_id)` or `events(device_id, session_id)` or `events(session_id)`.
2. Even with indexes, SQLite cannot use indexes for a JOIN with a multi-column `OR` condition — splitting into `UNION` branches per indexed lookup key turns every recursive step into an `O(log N)` index seek!
3. Across the 93 alerts, `GetSessionTreeEvents` took **2,412.9 ms** while indexed `GetSessionEvents` took **77.5 ms** (**31× faster**; **1,245× faster** on tree-ID alerts!).

### Finding C (Single-Connection Serialization & Repeated Startup Migrations/Prune)
1. `SQLiteStore` uses a single connection (`SetMaxOpenConns(1)`) for BOTH reads and writes, forcing every Cockpit HTTP handler to wait behind background 1 s engine writes (`synchronous=FULL` fsyncs) and serializing parallel HTTP requests (`/api/overview`, `/api/alerts`, `/api/sessions`).
2. `OpenSQLite` re-runs schema DDL, 5 failing `ALTER TABLE`s, a full-table `UPDATE events ... WHERE ts_epoch=0`, and synchronous unindexed `PruneOldEvents` on **every boot** instead of using `PRAGMA user_version` + partial/dedicated indexes + async/deferred retention pruning.
3. Missing indexes: `events(parent_session_id)`, `events(device_id, session_id)`, `events(ts_epoch)`, `triage_stages(created_epoch)`, `investigations(created_epoch)`, `signals(session_key, ts)`.

### Finding D (Backend Handler Redundancy, N+1 Queries, Uncached Overview, Missing Gzip/ETag)
1. `handleAlerts` runs N+1 DB queries (`LatestAlertEnrichment` + `GetTriageStages` per alert = 186 extra queries) and computes `sessionSurface` (calling full `BuildEvidenceSlice` + `buildSessionStoryInputs`) with a 60 s TTL and no single-flight protection.
2. `handleSessionDetail` computes `GetSessionTreeEvents` + `BuildEvidenceSlice` + `buildSessionStoryInputs` + `GetTriageStages` **twice** on cache miss, scrubs & sanitizes ALL 1,443 events even when only returning page `[0:300]`, and does not reuse its own `evs` inside `sessionSurface` / `enrichAlert`.
3. `buildOverview` runs ~15 queries + uncached `agents.DiscoverInstalled` filesystem stats on every call (`/api/overview`, `/api/brief`, SSE connect, SSE overview broadcast).
4. Zero gzip compression on HTML (206 KB) and JSON (`/api/alerts` 888 KB, `/api/sessions/{key}` up to 560 KB); no `ETag`/`304` on `GET /`.

### Finding E (Frontend Waterfall, Duplicate Fetches, Uncoalesced SSE Storms, Full DOM Rebuilds)
1. `refreshCore()` blocks SSE + initial render completion on serial `selectAlert()` which itself runs `GET /api/sessions/{key}` THEN serially `GET /api/alerts/{id}/investigations`.
2. `GET /api/events` pushes an `overview` frame on connect; client ignores `e.data` and fires a **duplicate** `GET /api/overview`!
3. Boot unconditionally fetches 4 hidden System-tab endpoints (`/api/modes`, `/api/agents`, `/api/updates`, `/api/purple`) and builds 4 hidden DOM grids.
4. Clicking an alert triggers a **full innerHTML rebuild of 100 alert rows + 100 listener rebinds** just to move `.selected`, makes two sequential uncached fetches with no `AbortController`, no client cache, no loading indicator, and eagerly renders 300 timeline DOM items inside a collapsed `<details>`.
5. SSE `alert`/`gate`/`feedback`/... events invoke `refreshCore()` directly with zero debounce or in-flight coalescing.

---

## 3. Global Constraints & Invariants

1. **Zero security/privacy regressions:** Every secret pattern in `internal/redact`, IgnorePaths filtering, `triage.SanitizeText`, loopback Host check, CSRF protection, `Cache-Control: no-store` on `/api/*`, and `0600`/`0700` file permissions MUST remain intact.
2. **Zero API contract breakage:** All existing JSON keys on `/api/overview`, `/api/alerts`, `/api/sessions`, `/api/sessions/{key}` (including `"timeline"` and `"events"`), `/api/modes`, `/api/agents`, `/api/updates`, `/api/purple` MUST remain backward compatible.
3. **Deterministic redaction aliases & identical threat signals:** Optimizations to `agents.ClassifyPath`, `redact.Scrubber`, `hunt.BuildEvidenceSlice` / `ExtractThreatSignals`, and `story.go` MUST produce the exact same classification, redaction aliases (`[REDACTED:TYPE_N]`), signals, and stories on all existing and adversarial inputs.
4. **SQLite WAL safety:** Separate read pool (`query_only=ON`, WAL mode, `busy_timeout=5000`) + single-writer pool (`MaxOpenConns(1)` for writes) MUST work identically for both file-backed DBs and `:memory:` DBs (in `:memory:`, keep single shared connection so tables are visible!). `PRAGMA synchronous = NORMAL` is WAL-safe against application crashes while eliminating per-commit fsync stalls.
5. **All existing tests (`go test -race -count=1 ./...`), `make lint`, and `make sast` MUST pass.**

---

## 4. Parallel Execution Waves

### Wave 1 — Disjoint Core Hotspots (4 Parallel Subagents)
| Worker | Owned Files (Strict Disjoint Ownership) | Core Changes |
|---|---|---|
| `StorePerfWorker` | `internal/store/store.go`, `internal/store/sqlite.go`, `internal/store/sqlite_test.go` | WAL split read/write pools (file DBs; single conn for `:memory:`); `PRAGMA synchronous=NORMAL`, `cache_size=-32000`, `temp_store=MEMORY`, `mmap_size=268435456`; `PRAGMA user_version` gated migrations; new indexes (`idx_events_parent_session`, `idx_events_dev_session`, `idx_events_ts_epoch`, `idx_signals_session_ts`, `idx_triage_stages_epoch`, `idx_investigations_epoch`); rewrite `GetSessionTreeEvents` recursive CTE into indexed `UNION` branches + fast path when `parent_session_id` has no matches; batch `LatestAlertEnrichments` & `GetTriageStagesBatch` on `Store`; skip startup synchronous `PruneOldEvents` when DB already current or run fast indexed prune; add tests + query-plan assertions. |
| `CPUHotPathWorker` | `internal/agents/registry.go`, `internal/agents/registry_test.go`, `internal/redact/redact.go`, `internal/redact/redact_test.go`, `internal/hunt/slicer.go`, `internal/hunt/hunts.go`, `internal/hunt/slicer_test.go` | Fast ASCII/literal pre-checks in `agents.ClassifyPath` (and byte-guard before unicode-folding regexes) + `CountHiddenUnicode` ASCII fast path (`b < 0x80` loop); export `hunt.ExtractThreatSignals` (lightweight signal extraction without formatting/redacting 28 KB slice text or hashing); eliminate duplicate `ClassifyPath` & string-concat work inside `BuildEvidenceSlice`; fast pre-filters in `redact.Scrubber.Text`/`applyPatterns` (skip base64 regex when no ≥24-char run exists, skip pattern regexes via cheap byte/substring guards, zero false negatives) + fast short-circuit in `Event()` for clean simple values; equivalence & micro-benchmark tests. |
| `CockpitBackendWorker` | `internal/cockpit/server.go`, `internal/cockpit/story.go`, `internal/cockpit/sessions.go`, `internal/cockpit/server_test.go` | Gzip response middleware (skipped for `/api/events` SSE!) + ETag/`Cache-Control: no-cache` + pre-compressed bytes for `GET /`; single-flight + 5 min event-versioned `surfaceCache` (invalidated on alert emit / feedback / ignore change) using lightweight `hunt.ExtractThreatSignals` instead of full `BuildEvidenceSlice` when slice text isn't needed; batch `LatestAlertEnrichments` & `GetTriageStagesBatch` in `handleAlerts`; optimize `storyCategories` & `buildSessionStoryInputs` (fast byte/substring pre-checks, avoid 61 KB concat); eliminate double CTE/slice/story/stages in `handleSessionDetail` + scrub/sanitize only matched page slice (while accurately counting `redacted_secrets` & `counts_by_kind` and filtering `q` safely); short-TTL (2s) cached `buildOverview` + 30s cached `agents.DiscoverInstalled`; unit tests. |
| `StartupDemoWorker` | `cmd/nightjar/main.go`, `internal/demo/demo.go`, `internal/purple/harness.go` | Parallelize independent startup steps in `cmdWatch` / `cmdCockpit` (`OpenSQLite`, `DiscoverInstalled`+`NewTamperMonitor`, `ResolveAPIKey` concurrently); bind Cockpit listener before kicking off heavy background work and defer non-critical startup DB prune to a background goroutine after listen (while keeping explicit `PruneOldEvents` synchronous when called directly); run the 5 independent purple-team suites concurrently in `purple.RunAll` (preserving deterministic suite order); parallelize independent mock/updater/seed steps where safe in `demo.Start`. |

*(Note on Wave 1 interface coordination: `StorePerfWorker` adds two batch methods to `store.Store`; `CPUHotPathWorker` exports `hunt.ExtractThreatSignals`. To guarantee zero merge conflicts and zero compile breaks across parallel workers, we define exact signatures in `local://perf-contract-board.md` upfront, and `CockpitBackendWorker` consumes those exact signatures — orchestrator verifies the unified build & test suite at the Wave 1 join barrier!)*

### Wave 2 — Frontend Cockpit UX & Rendering + Integration Polish
| Worker | Owned Files | Core Changes |
|---|---|---|
| `CockpitUIWorker` | `internal/cockpit/ui/index.html` | Parallelize `selectAlert` fetches (`Promise.all` of session detail + investigations) with `AbortController` + per-alert client LRU cache (invalidated on alert update/feedback/deep-triage/investigate) + subtle loading skeleton + `?limit=100` for alert inspector; move `.selected` via DOM class toggle instead of rebuilding 100 `<li>` rows; lazy-render the collapsed `<details data-key="log">` event timeline on first toggle; parse SSE `overview` `e.data` directly instead of refetching `/api/overview`; debounce & coalesce SSE `refreshCore` (in-flight guard + 400ms trailing debounce); defer System-tab fetches (`loadModes/Agents/Updates/Purple`) until System tab is opened; connect SSE in parallel with initial `refreshCore` instead of after `selectAlert`. |

### Wave 3 — Cross-Family Adversarial Review + Full Verification + Re-Benchmark
1. Run `go test -race -count=1 ./...`, `make lint`, `make sast`, `make build`.
2. Dispatch cross-family `reviewer` + `security-reviewer` on the full diff to audit correctness, redaction invariants, SQLite concurrency, and browser security.
3. Re-run the exact baseline benchmark script against the optimized binary on the identical 73 MB database copy + verify live Cockpit in a real browser (`eval` browser or curl/playwright) and record before/after table.
