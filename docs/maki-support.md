# MAKI Support

Nightjar v1.3.1 supports [MAKI](https://maki.sh) (`github.com/tontinton/maki`) as
its 13th built-in agent profile (`maki`, display name **Maki**). MAKI sessions
appear in Cockpit under agent `maki` and flow through the same hunts, verdict
floors, evidence slicer, and redactor as every other agent family.

## Upstream Numbat status — read this first

Upstream Numbat **0.3.0 does not support MAKI**. Verified against the 0.3.0
release: `maki` is absent from `numbat agents --all`, from the `numbat hook`
agent list, from `docs/agent-coverage.md`, and from the Numbat schema `0.5.0`
`source_agent` enum (29 values).

Nightjar v1.3.1 therefore ships a **native MAKI adapter** instead of waiting on
upstream:

- MAKI events are ingested directly into Nightjar's SQLite store with
  `source_agent` / `agent = "maki"` and `Capture` = `maki_session` (at-rest
  session log) or `maki_lua_bridge` (live Lua bridge).
- MAKI events are **never written to `~/.numbat/records.ndjson`** and never
  touch Numbat's closed `source_agent` enum validation.
- `--validate-schema` on `~/.numbat/records.ndjson` never drops MAKI events,
  because MAKI events bypass Numbat NDJSON schema validation entirely.
- When upstream Numbat eventually adds MAKI (hook/scan/parser plus
  `source_agent: "maki"` in the schema), Nightjar can consume Numbat MAKI
  records directly or keep its native adapter — content/dedupe keys mean rows
  are never duplicated either way — and `nightjar update --refresh-hooks`
  will rebaseline MAKI configs.

## The three capture surfaces

| Surface | How it works | Plugin/permissions needed? | Command |
| --- | --- | --- | --- |
| **1. Live Lua plugin bridge** | MAKI Lua `tool.*.input` / `tool.*.output` / `agent.user_message` slots append NDJSON via `maki.fs.append` to the spool, polled in near-real time | Yes — one-command install | `nightjar maki install` |
| **2. At-rest session JSONL tailer** | `nightjar watch` polls MAKI's native append-only JSONL session logs directly via `internal/maki.Source`, fanned in with Numbat's source | **No** — zero Lua plugin or permissions required | automatic in `nightjar watch` / `nightjar up` |
| **3. One-shot forensic import** | Imports historical MAKI sessions (and the spool, if present) into the SQLite DB | No | `nightjar maki scan` |

Surfaces 1 and 2 overlap deliberately: the same action reported by both is
stored **exactly once** (see [Dedupe](#dedupe--deterministic-event-ids)).
Surface 2 alone already covers everything MAKI writes to disk, including
`edit`/`batch` results that MAKI's Lua output slot does not fire on. Install
Surface 1 when you also want real-time visibility into nested calls inside
`code_execution` (`ctx.origin == "nested"`).

---

## Surface 1 — Live Lua plugin bridge (optional)

```bash
nightjar maki install            # install bridge + permissions + init.lua loader
nightjar maki status             # inspect bridge, permissions, spool, session roots
nightjar maki uninstall          # remove bridge, restore pristine config, keep spool history
```

Add `--json` to any of these for machine-readable output, and `--home DIR`
to target a non-default home directory.

### What `nightjar maki install` writes

| File | What happens | Mode |
| --- | --- | --- |
| `~/.config/maki/lua/nightjar.lua` | The bridge plugin: hooks MAKI's `tool.*.input` and `tool.*.output` slots, the `agent.user_message` slot, and the `SessionEnd` autocmd | `0600` |
| `~/.config/maki/plugin.toml` | Required `[permissions]` entries are merged in, **preserving existing keys, sections, and comments** (CRLF files keep CRLF endings and are not rewritten when already satisfied). Any permission already present but not `true` is elevated with an explicit warning (see below) | — |
| `~/.config/maki/init.lua` | A marked, idempotent block containing `pcall(require, "@self/lua/nightjar")` is added; re-running install never duplicates it | — |
| `~/.nightjar/maki-events.ndjson` | Append-only NDJSON spool the bridge writes via `maki.fs.append`; Nightjar polls it like any other ingest source | `0600` |
| `~/.nightjar/maki-backups/` (`plugin.toml.bak`/`init.lua.bak`, or empty `.absent` markers) | Pristine pre-install snapshots taken **once**, before install first modifies or creates `plugin.toml`/`init.lua`; re-installs never overwrite them. `nightjar maki uninstall` restores from them and removes them | dir `0700`, files `0600` |

All bridge writes are atomic (temp file + rename) and **symlink-safe**:
if `plugin.toml` or `init.lua` is a symlink (e.g. managed by GNU Stow or
Chezmoi), the write follows it to its real target and the symlink itself is
preserved. A read-only symlink target (e.g. under `/nix/store/`) fails with
an error naming the target instead of silently replacing the link.

### Monitor-only and fail-open, by construction

The bridge is **strictly monitor-only**:

- All capture work runs inside `pcall`, and every slot always ends with
  `return prev(value, ctx)` **outside** the `pcall`. Even if capture fails,
  the original tool call or prompt proceeds untouched — the bridge never
  blocks, denies, or rewrites any tool call or prompt.
- Appends are asynchronous via `maki.fs.append` — **zero subprocess spawns
  per tool call**.
- Background receipts (`ctx.receipt == true`) are skipped.

### Permissions, explained transparently

MAKI's wildcard `tool.*` layers only run on `bash`, `read`, `batch`, and MCP
tools when the plugin is granted `fs_read`, `fs_write`, `net`, `run`, `env`,
`session_read`, and `session_write` in `plugin.toml` — every permission
**except** `agent` and `input`. That is why `nightjar maki install` merges
those seven permissions.

What the bridge code itself actually does is much narrower: it only calls
`maki.fs.append` locally to write the spool. It never makes network calls
(`maki.net`) and never reads environment variables. The broader grants exist
solely because MAKI gates wildcard tool slots on them; granting them enables
the hooks, nothing in the bridge exercises `net`/`run`/`env`.

Escalation is never silent: for every required permission already present
in `[permissions]` with a value other than `true` (e.g. `net = false`),
`nightjar maki install` prints a warning such as
`elevated plugin.toml permission net from false to true (shared by Lua plugins under ~/.config/maki; pristine backup saved and restored by 'nightjar maki uninstall')`.
Permissions that are simply missing are added without a warning; with
`--json` the same warnings travel in the `Warnings` field, keeping stdout
valid JSON.

### Activation and uninstall

After installing (or changing) the bridge, activate it by running `/reload`
inside MAKI, or by starting a new MAKI session.

`nightjar maki uninstall` fully restores the pristine pre-install state
recorded under `~/.nightjar/maki-backups/`:

- **`plugin.toml` is restored byte-for-byte** from `plugin.toml.bak` — or
  **removed entirely** when install created it (`plugin.toml.absent`) — so
  no elevated permissions (`net = true`, `run = true`, …) are ever left
  behind. (Installs predating pristine backups leave `plugin.toml`
  untouched, as before.)
- **`init.lua`** first loses only Nightjar's marked block. If that leaves
  exactly the pristine backup, the backup bytes are restored verbatim;
  if you edited `init.lua` after installing, your edits are preserved and
  only the cleaned content is written back. If install created
  `init.lua`, it is removed once nothing but whitespace remains.
- `lua/nightjar.lua` is deleted (only when it carries Nightjar's
  managed-by marker), the backup dir is removed when empty, and the spool
  audit history at `~/.nightjar/maki-events.ndjson` is always preserved.

---

## Surface 2 — At-rest MAKI session log tailer (automatic)

`nightjar watch` (and `nightjar up`, which prepends watch flags) polls MAKI's
native session logs through a native `hunt.IngestSource`
(`internal/maki.Source` in `internal/maki/source.go`), fanned in with
Numbat's `--file` source via `hunt.NewMultiSource`
(`internal/hunt/multisource.go`). No Lua plugin, no `plugin.toml`
permissions, and no Numbat involvement are required.

### Session roots

All of these are checked if present; missing roots are skipped in O(1):

- `~/.local/state/maki/sessions`
- `~/.local/share/maki/sessions`
- `XDG_STATE_HOME` / `XDG_DATA_HOME` equivalents, when those variables are
  set (resolved by `maki.DefaultSessionRoots`)

The tailer skips `archive/`, `data/`, and `locks/` subdirectories.

### What the tailer understands

MAKI session logs are append-only JSONL `t` records (`header` v2/v3, `msg`,
`sub_msg`, `meta`). The tailer:

- stitches subagent `sub_msg` records into session trees — `parent_session_id`
  plus `session_tree_id` pointing at the root session — so
  `GetSessionTreeEvents` groups parent + subagents and cross-session hunts
  see the whole tree;
- correlates `tool_use` + `tool_result` by `id` / `tool_use_id`;
- skips harness context-update blocks from prompts;
- covers `edit`/`batch` results that MAKI's Lua output slot does not fire on.

Harness context-update blocks inside user prompts (and records with
kind context_update) are excluded so Guardian's TRUSTED_USER_INTENT
reflects real user asks, not harness-injected context.

### Watch flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `--maki` | `true` | Poll MAKI session logs and the Lua spool in `nightjar watch` / `nightjar up` |
| `--maki-spool` | `~/.nightjar/maki-events.ndjson` | Path to the Lua bridge spool to poll |

Disable MAKI polling entirely with `--maki=false`. The spool poller is
part of the same native source, so the live bridge and the at-rest tailer
share one ingest path through `hunt.NewMultiSource`.

---

## Surface 3 — One-shot forensic import

```bash
nightjar maki scan
nightjar maki scan --db ~/.nightjar/nightjar.db
nightjar maki scan --root ~/.local/state/maki/sessions
nightjar maki scan --home ~
```

`nightjar maki scan [--db PATH] [--root DIR]... [--home DIR]` imports
historical MAKI sessions (and the spool, if present) into Nightjar's
SQLite DB, so Cockpit immediately lists them under agent `maki`
(display name `Maki`). `nightjar watch` then re-evaluates the hunts on
the touched sessions. Repeat `--root` to scan additional session roots;
`--home` resolves the default roots and spool under that home.

Pass `--include-spool=false` to import session logs only: the source is
told cleanly to disable spool polling (`DisableSpool`), rather than
pointing it at a fake excluded spool path, so a real spool is never
read, created, or attributed during such a scan.

---

## Dedupe — deterministic event IDs

Both the Lua bridge and the session tailer derive identical event IDs:

- Tool calls: `maki_` + the MAKI tool-use ID.
- Tool results: `maki_` + the tool-use ID + `_res`.
- Prompts: `DeterministicPromptEventID(sessionID, text, promptIndex)` —
  a hash over session ID, per-session 0-based prompt index (counting only
  human prompts), and prompt text. Both surfaces compute the same value
  for the same prompt.

Each event ID maps to a `dedupe_key` built from the device ID and the
event ID, which is the `PRIMARY KEY` under `INSERT OR IGNORE` — so the
same action reported by both surfaces is stored exactly once.

The bridge still earns its keep: nested calls inside `code_execution`
(`ctx.origin == "nested"`) are visible in real time via the live slots,
before the session log lands.

---

## Verified MAKI tool mapping

| MAKI tool | Nightjar kind | Target field |
| --- | --- | --- |
| `bash` | `command.exec` | `command` |
| `read` | `file.read` | `path` |
| `write` | `file.write` | `path` |
| `edit` | `file.edit` | `path` |
| `webfetch` | `network.indicator` | `url` |
| `glob`, `grep`, `list`, `index` | `tool.call` | `path` / `pattern` |
| `code_execution` | `tool.call` | `code_execution`; full `code` in `tool_input` |
| `task` | `tool.call` | `task`; `prompt` in `tool_input` |
| MCP tools (`mcp__` prefix form) | `mcp.call` | `mcp_server`, `mcp_tool` |

Tool results map to `command.result` (from `bash`) or `tool.result`
(other tools). Nested `bash`/`read`/`write` calls inside the
`code_execution` sandbox report their own canonical events via the
`tool.*.input` slots, in addition to the enclosing `code_execution`
`tool.call`.

---

## Tamper monitoring and config/policy protection

MAKI is the 13th built-in profile (`ID: "maki"`, `DisplayName: "Maki"`,
aliases `maki-cli` and `maki_lua`), so the SHA-256 tamper watch and the
`hunt.agent_config_tamper` hunt cover MAKI configs alongside the other
12 families. These MAKI paths stay SHA-256 tamper-watched, but they are
deliberately **not** rebaselined by `nightjar update --refresh-hooks`:
Numbat's hook refresh never writes MAKI files, so hook-managed
rebaselining is scoped to `hook`/`settings` paths only (which also avoids
sweeping in unrelated paths that merely contain the substring `maki`,
such as `/Users/makiko/...`).

| Surface | MAKI paths |
| --- | --- |
| `SurfaceAgentSettings` | `~/.config/maki/init.lua`, `plugin.toml`, `permissions.toml`, `mcp.toml`, `providers.toml`, `lua/nightjar.lua`; project `.maki/init.lua`, `.maki/plugin.toml`, `.maki/permissions.toml` |
| `SurfaceMCPConfig` | `.maki/mcp.toml`, `~/.config/maki/mcp.toml` |
| `SurfaceAgentRules` | `AGENTS.md`, `AGENTS.local.md`, `COPILOT.md`, `CODING_AGENT.md`, `.maki/skills/` |
| `SurfaceAgentMemory` | MAKI `memories/` stores |

The embedded Numbat YAML rules `nightjar.agent.settings_override`,
`nightjar.mcp.config_tamper`, and `nightjar.agent.rules_file_tamper`
match MAKI paths, so Numbat-side detection and Nightjar-side hunts agree.
MAKI plan files (`.maki/plan.md`) are deliberately **excluded** from
settings-tamper matching to prevent false positives in MAKI plan mode.

### Monitoring vs blocking

Live MAKI monitoring in Nightjar is **detection-side**: Nightjar
observes, scores, and alerts in Cockpit. Hard synchronous pre-action
blocking belongs in MAKI's own controls — MAKI has bash-aware
tree-sitter permissions and `permissions.toml` deny rules, and
`maki.api` Lua slot layers can gate actions — which complement
Nightjar's monitoring rather than replacing it.

---

## Command reference

| Command | What it does |
| --- | --- |
| `nightjar maki install [--home DIR] [--json]` | Install the Lua live bridge, merge `plugin.toml` permissions (warning on any escalation from a non-`true` value; pristine backups under `~/.nightjar/maki-backups/`), add the marked `init.lua` loader |
| `nightjar maki status [--home DIR] [--json]` | Inspect bridge files, permissions, spool existence/size, init block, and session roots/file count |
| `nightjar maki uninstall [--home DIR] [--json]` | Remove the marked `init.lua` block and `nightjar.lua`; restore `plugin.toml` byte-for-byte from its pristine backup (or remove it if install created it) and restore `init.lua` while preserving post-install edits; preserves spool history |
| `nightjar maki scan [--home DIR] [--db PATH] [--root DIR]... [--include-spool=false]` | Import MAKI session logs into SQLite (and the spool, unless `--include-spool=false` disables spool polling) |
| `nightjar watch --maki` (default `true`), `--maki-spool PATH` | Live-ingestion flags for the native source (enabled by default) |

---

## Privacy and redaction

MAKI events receive exactly the same treatment as Numbat-sourced events:

- The mandatory redactor (`redact.Scrubber`) scrubs detected secrets with
  session-scoped aliases and honors `IgnorePaths` before any evidence
  leaves the machine for Guardian or triage.
- The spool (`~/.nightjar/maki-events.ndjson`, `0600`) and the SQLite
  database (`0600`) store incoming telemetry fields as received. Treat
  both as sensitive: they contain prompts, commands, file paths, and
  tool outputs until redaction runs at evidence-build time — secrets in
  that telemetry are scrubbed by the mandatory redactor when evidence is
  built for Guardian/triage, but the at-rest spool and DB themselves hold
  the raw fields, hence the `0600` modes. The pristine pre-install
  backups under `~/.nightjar/maki-backups/` (dir `0700`, files `0600`)
  likewise hold your original `plugin.toml`/`init.lua` and should be
  treated as sensitive config.
- Harness context-update blocks are dropped at ingest, so they never
  pollute `TRUSTED_USER_INTENT` or leave the machine as user intent.

---

## Troubleshooting

**Bridge installed but no live events?**

1. Run `nightjar maki status` — confirm the plugin, init block, and
   `plugin.toml` permissions are all present, and note the spool path.
2. Activate the bridge: run `/reload` inside MAKI, or start a new MAKI
   session. A running session does not pick up the new plugin on its own.
3. Check MAKI's own logs/output for permission errors. If the seven
   permissions (`fs_read`, `fs_write`, `net`, `run`, `env`,
   `session_read`, `session_write`) are missing from `plugin.toml`,
   MAKI's wildcard `tool.*` layers will not run on `bash`, `read`,
   `batch`, or MCP tools — re-run `nightjar maki install` to merge them.
4. Confirm the spool file exists and grows:
   `ls -l ~/.nightjar/maki-events.ndjson`.

**No MAKI sessions in Cockpit at all?**

- Run `nightjar maki status` to see which session roots are detected
  (`~/.local/state/maki/sessions`, `~/.local/share/maki/sessions`, plus
  any `XDG_STATE_HOME` / `XDG_DATA_HOME` roots) and how many session
  files were found. Missing roots are skipped silently.
- Import history explicitly with `nightjar maki scan` (add `--root DIR`
  for a non-default session directory).
- Make sure `nightjar watch` is not started with `--maki=false`.

**Duplicate MAKI events?**

There should be none: run `nightjar maki status` and inspect a session
in Cockpit — the deterministic IDs and the `dedupe_key` primary key
under `INSERT OR IGNORE` guarantee each action is stored once even when
both the bridge and the tailer report it.

**Disabling or removing MAKI support**

- `--maki=false` on `nightjar watch` / `nightjar up` stops polling.
- `nightjar maki uninstall` removes the Lua bridge and restores the
  pristine pre-install `plugin.toml`/`init.lua` state from
  `~/.nightjar/maki-backups/` (removing files install created), so no
  elevated permissions are left behind; the at-rest tailer needs no
  uninstall because it installs nothing.
- Deleting `~/.nightjar/maki-events.ndjson` discards spool history.
  Uninstall always preserves the spool; delete it manually if unwanted.

---

## Verification

```bash
# Bridge, permissions, spool, and session roots at a glance
nightjar maki status
nightjar maki status --json

# MAKI is the 13th built-in profile
nightjar agents
nightjar agents --json        # supported_profiles includes maki ("Maki")

# Import history, then watch live (tailer on by default)
nightjar maki scan
nightjar watch --cockpit      # Cockpit lists MAKI sessions under agent maki
nightjar watch --maki=false   # opt out of MAKI polling entirely
```

In Cockpit, MAKI sessions appear in the **Activity** tab under agent
`maki` (display name `Maki`), grouped into session trees with their
subagents, and are scored by the same hunts and verdict floors as every
other family.

See also: [CLI & Configuration](cli-and-config.md),
[Architecture](architecture.md).