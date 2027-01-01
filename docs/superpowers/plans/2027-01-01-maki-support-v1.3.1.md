# Nightjar v1.3.1 — MAKI Harness Support Plan

**Goal:** Ship Nightjar **v1.3.1** with first-class MAKI (https://maki.sh, `github.com/tontinton/maki`) support: native MAKI session ingestion, live Lua plugin bridge, MAKI config/rules/MCP/memory tamper & threat-surface classification, embedded Numbat policy rule coverage, Cockpit labeling/filtering, CLI onboarding, and documentation — even though upstream Numbat 0.3.0 does not support MAKI.

## Ground-Truth Research Summary

1. **Numbat 0.3.0 does NOT support MAKI** (verified via `numbat agents --all`, `numbat hook --help` agent enum, `strings` on `~/.local/bin/numbat`, and upstream `docs/agent-coverage.md` / `internal/hook/install.go`). Numbat's `source_agent` closed enum in schema `0.5.0` has 29 values and omits `maki`. Therefore Nightjar cannot rely on `numbat hook install --agent maki` or `~/.numbat/records.ndjson` for MAKI.
2. **MAKI native surfaces (verified from `tontinton/maki@main` source and `maki.sh/docs`):**
   - **Lua Plugin Bridge:** User config dir `~/.config/maki/`; `init.lua` is the entry script; `require("@self/lua/nightjar")` loads `~/.config/maki/lua/nightjar.lua`, which runs in `init.lua`'s environment (`LoadContext.plugin_dir = ~/.config/maki`), so permission grants come from **`~/.config/maki/plugin.toml` `[permissions]`**.
     - `tool.*.input` slot: `function(prev, input, ctx)` with `ctx.tool`, `ctx.tool_id`, `ctx.tool_kind`, `ctx.origin` (`"model"`|`"nested"`), `ctx.session_id`, `ctx.deadline_ms`; pass through via `return prev(input, ctx)`. Slot permission rule: wrapping `bash` needs `run` + `session_read` + `session_write`; wrapping `read` needs `fs_read` + `session_read` + `session_write`; wrapping `batch`/MCP/tools declaring nothing needs **every permission except `agent` and `input`** (`fs_read`, `fs_write`, `net`, `run`, `env`, `session_read`, `session_write`).
     - `tool.*.output` slot: `ctx` carries `ctx.input` (input that ran), `out.text`, `out.is_error`, `ctx.receipt` (`true` on background-move receipts — skip receipts to avoid duplicate output). Note: output slot does not fire when `edit`, `view_image`, `batch` (outer), or `question` succeeds — the **at-rest session tailer** covers those deterministically.
     - `agent.user_message` slot: `{ text, images, source }`, `ctx.session_id`, `ctx.task_id`, `ctx.model`; pass through via `return prev(msg, ctx)`.
     - Autocmds (`maki.api.create_autocmd("SessionEnd", ...)`): pure notification; `ev.data.session_id` holds the session ID.
     - File write from Lua: `maki.fs.append(path, content .. "\n")` (permission `fs_write`), and JSON via `maki.json.encode(value)`. No subprocess per tool call!
   - **At-Rest Session Logs:** Append-only JSONL at `{state}/sessions/<uuid>.jsonl` (state root `~/.local/state/maki` per `maki-storage/src/paths.rs` + support `~/.local/share/maki/sessions` and `XDG_*` overrides defensively). Tagged records (`#[serde(tag = "t")]`):
     - `{"t":"header","v":2|3,"id":"<uuid>","model":"<provider>/<model>","cwd":"/abs/cwd","created_at":<unix_secs>}`
     - `{"t":"msg","d":{"role":"user"|"assistant","content":[{"type":"text","text":"..."},{"type":"tool_use","id":"t1","name":"bash","input":{...}},{"type":"tool_result","tool_use_id":"t1","content":"...","is_error":false}],"kind":{...}}}`
     - `{"t":"sub_msg","sub":"<sub_id>","d":{...same Message...}}`
     - `{"t":"meta","title":"...","updated_at":<unix>,"subagents":[{"tool_use_id":"...","name":"...","started_at":...,"ended_at":...}]}`
     - Skip directories `archive/`, `data/`, `locks/` under `sessions/`.
     - Human prompts: `role == "user"` text blocks whose message `kind` does **not** contain `context_update` and text does **not** start with `<context-update>` / `<system-reminder>`.
   - **Verified MAKI Built-in Tool Names & Input Keys:** `bash` (`command`), `code_execution` (`code`), `edit` (`path`, `old_string`, `new_string`), `write` (`path`), `read` (`path`), `glob` (`pattern`, `path`), `grep` (`pattern`, `path`), `list` (`path`), `index` (`path`), `webfetch` (`url`), `websearch` (`query`), `task` (`prompt`), `memory` (`command`, `path`), `skill` (`name`), `todo_write`, `question`, `view_image`, `batch` (`items`). MCP tools arrive with server/tool context.
   - **Dedupe Contract:** SQLite `events.dedupe_key TEXT PRIMARY KEY` uses `INSERT OR IGNORE` in `AppendBatch`. Deterministic `EventID`s (`maki_<tool_use_id>` for tool calls, `maki_<tool_use_id>_res` for tool results, prompt-index hash for prompts) make live Lua bridge and at-rest tailer deduplicate cleanly without duplicate rows.

## Shared Interfaces & Ownership

### `internal/maki/mapping.go` (Worker 1 produces; Workers 2, 3, 7 consume)
- `const AgentID = "maki"`, `const AgentDisplayName = "Maki"`
- `func DefaultSpoolPath(homeDir string) string` → `filepath.Join(homeDir, ".nightjar", "maki-events.ndjson")`
- `func DefaultSessionRoots(homeDir string) []string`
- `func MapToolCall(toolName string, input map[string]any) (kind, target, mcpServer, mcpTool, toolInputJSON string)`
- `type MappedEvent struct { EventID, SessionID, ParentSessionID, SessionTreeID, Kind, Target, ToolInput, ToolResult, Text, Model, ModelProvider, ProjectPath, Actor string; TS time.Time; ExitCode int64; IsError bool }`
- `func ToAgentEvent(m MappedEvent, deviceID, capture string, now time.Time) normalize.AgentEvent`

### `internal/maki/sessionlog.go` (Worker 1 produces; Worker 3 consumes)
- `type SessionLogParser struct{ ... }`
- `func NewSessionLogParser(path string) *SessionLogParser`
- `func (p *SessionLogParser) FeedLine(line []byte, fallback time.Time) []MappedEvent`

### `internal/maki/bridge_lua.go` & `install.go` (Worker 2 produces; Worker 7 consumes)
- `const BridgeLuaSource string` (contains `__NIGHTJAR_SPOOL_PATH__` placeholder)
- `type InstallResult struct { PluginPath, PluginTOMLPath, InitLuaPath, SpoolPath string; InitBlockAdded, PermissionsUpdated bool; Warnings []string }`
- `func InstallBridge(homeDir string) (*InstallResult, error)`
- `func UninstallBridge(homeDir string) error`
- `type Status struct { HomeDir, PluginPath, PluginTOMLPath, InitLuaPath, SpoolPath string; PluginInstalled, InitBlockPresent, PluginTOMLHasPermissions bool; SpoolExists bool; SpoolBytes int64; SessionRoots []string; SessionFiles int }`
- `func BridgeStatus(homeDir string) Status`

### `internal/maki/source.go` (Worker 3 produces; Worker 7 consumes)
- `type SourceOptions struct { HomeDir string; Roots []string; SpoolPath string; DeviceID string }`
- `func NewSource(opts SourceOptions) *Source` (implements `hunt.IngestSource`: `Poll(ctx context.Context, st store.Store) (hunt.IngestReport, error)`)

### `internal/hunt/multisource.go` (Worker 3 produces; Worker 7 consumes)
- `func NewMultiSource(sources ...IngestSource) IngestSource`

## Global Constraints
- Preserve purple corpus **30/30 TP, 0/100 FP** and all `make purple` suites.
- Zero OpenGrep SAST findings (13 rules: no `fmt.Sprintf` SQL, `0700` dirs / `0600` files, no world-writable modes, HTTP timeouts/TLS floors, no `eval`/`document.write`/`javascript:` in `index.html`).
- Lua bridge MUST be strictly monitor-only and fail-open (never block or rewrite a tool/prompt; always `return prev(..., ctx)` outside `pcall` while logging runs inside `pcall`).
- Never touch `~/.numbat/records.ndjson` for MAKI events (keeps upstream `source_agent` enum and Numbat pipeline pure).
- Parallel workers edit ONLY their assigned files and skip formatters/tests/lint/commits (orchestrator runs all gates once at join).
