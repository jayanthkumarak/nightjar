# Nightjar CLI & Configuration Reference

Complete reference for the `nightjar` single static Go binary: all 20
subcommands, every flag and default, every environment variable, local
storage/process controls, the verified auto-updater, the embedded Cockpit
HTTP/SSE API, and the Makefile targets.

> Every flag name, default, environment variable, route, and limit below is
> taken verbatim from `cmd/nightjar/main.go`, `internal/updater/updater.go`,
> `internal/cockpit/server.go`, `internal/triage/muse.go`, and the `Makefile`.
> Where a default is a Go constant, the resolved literal value is shown.

Related docs: [Getting Started](getting-started.md) ·
[Architecture](architecture.md) · [Security & Testing](security-and-testing.md) ·
[Cockpit design spec](cockpit-design-spec.md) · [Maki support](maki-support.md)

## Defaults shared by many subcommands

| Resolved default | Value | Source |
| --- | --- | --- |
| Numbat telemetry file | `~/.numbat/records.ndjson` | `defaultPaths()` |
| SQLite DB | `~/.nightjar/nightjar.db` | `defaultPaths()` |
| Alerts JSONL | `~/.nightjar/alerts.jsonl` | `defaultPaths()` |
| Guardian model (`--decider-model`) | `guardian-1-decider` | `decider.DefaultModel` |
| Guardian base URL | `https://api.perplexity.ai` when an API key is resolved and no `--decider-url`/`NIGHTJAR_DECIDER_URL` is set; otherwise local-only mode (no Decider client built) | `decider.DefaultBaseURL` |
| Guardian pricing | `$0.02 / 1M` input tokens, output free | `decider.DefaultPricePer1MInput = 0.02` |
| L2 triage model (`--l2-model`) | `muse-ember-1.1` | `triage.DefaultL2Model` |
| L3 triage model (`--l3-model`) | `muse-wonder-1.0` | `triage.DefaultL3Model` |
| Cockpit bind address | `127.0.0.1:7744` | `cockpit`/`demo`/`show`/`watch` |
| Auto-update mode | `check`, or `$NIGHTJAR_AUTO_UPDATE` when set | `defaultAutoUpdateMode()` |
| Auto-update interval | `24h` | `updater.DefaultCheckInterval` |

Go `flag` syntax: single- and double-dash both work (`-db PATH` or
`--db PATH`). No subcommand, or an unknown subcommand, prints usage and
exits `2`; `-h`, `--help`, and `help` print usage and exit `0`. A failing
subcommand prints `nightjar <subcommand>: <error>` to stderr and exits `1`.

---

## 1. Subcommand reference

### `nightjar demo` — isolated end-to-end demo + Cockpit

```text
nightjar demo [flags]
```

Runs the complete system in an isolated sandbox (real `~/.numbat` and
`~/.nightjar` untouched), with built-in local Guardian/Agent-API emulators
unless `--live-api` is set, plus the offline purple-team self-test on startup
(skippable with `--skip-purple`).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--addr` | `127.0.0.1:7744` | Loopback bind address for the live Cockpit |
| `--repo` | `.` | Repository root (purple-team corpus & custom Numbat YAML rules) |
| `--live-api` | `false` | Call live Perplexity Guardian + Agent APIs using the resolved API key instead of built-in local emulators |
| `--live-muse` | `false` | Invoke the real local `muse exec` binary instead of the built-in demo triage runner |
| `--l2-model` | `muse-ember-1.1` | L2 triage model ID when `--live-muse` is enabled |
| `--l3-model` | `muse-wonder-1.0` | L3 escalation model ID when `--live-muse` is enabled |
| `--triage-backend` | `muse` | `muse` (default) or `perplexity-agent` |
| `--no-open` | `false` | Do not automatically open the Cockpit URL in the default browser |
| `--skip-purple` | `false` | Skip the initial 0.4s offline purple-team self-test on startup |

```bash
nightjar demo
nightjar demo --live-api --live-muse --no-open
nightjar demo --triage-backend perplexity-agent --live-api
```

### `nightjar up` — full live protection

```text
nightjar up [flags]
```

Launches the complete LIVE system: passive Numbat tail, 13-agent SHA-256
tamper watch, Guardian scoring, Muse triage, and the live Cockpit.
Implementation prepends `--cockpit --open` to the watch flag set and calls
`cmdWatch`, so **every `watch` flag below applies unchanged** (explicit
later flags override the prepended ones). It therefore also takes the
single-instance lock (see §3).

```bash
nightjar up
nightjar up --notify=false --ignore-paths ~/.private,~/vault
```

### `nightjar cockpit` — serve Cockpit over an existing DB

```text
nightjar cockpit [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db` | `~/.nightjar/nightjar.db` | SQLite WAL database path |
| `--addr` | `127.0.0.1:7744` | Loopback bind address |
| `--repo` | `.` | Repository root |
| `--ignore-paths` | `$NIGHTJAR_IGNORE_PATHS` | Comma-separated IgnorePaths |
| `--triage` | `auto` | Triage runner: `muse`, `omp`, `perplexity-agent`/`agent-api`, `openai-compat`, `auto`, or `off` |
| `--triage-offline` | `$NIGHTJAR_TRIAGE_OFFLINE` | Force openai-compat triage loopback-only/offline (also forced by `NIGHTJAR_ZDR`) |
| `--no-open` | `false` | Do not open browser automatically |
| `--auto-update` | `$NIGHTJAR_AUTO_UPDATE`, else `check` | Toolchain auto-update policy: `check`, `auto`, or `off` |
| `--update-interval` | `24h` | Background Numbat+Gleaner update check interval |

Standalone `cockpit` builds its Gate client only when an API key or
`NIGHTJAR_DECIDER_URL` is configured, uses triage mode `auto`, and starts
the updater loop; it does not tail Numbat (use `up`/`watch --cockpit` for
live ingest).

```bash
nightjar cockpit --no-open
nightjar cockpit --addr 127.0.0.1:7744 --db ~/.nightjar/nightjar.db
```

### `nightjar doctor` — stack audit

```text
nightjar doctor [--repo DIR]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--repo` | `.` | Repository root |

Prints checks for: Numbat CLI (managed `~/.nightjar/bin/numbat` first, then
`PATH`); Numbat telemetry `~/.numbat/records.ndjson`; the four custom YAML
rules under `<repo>/policy/rules/`; the Perplexity API key
with its source (`PERPLEXITY_API_KEY`, legacy `PPLX_API_KEY`, or macOS
Keychain service `nightjar.perplexity.api_key`); optional local Decider for
Mac at `http://127.0.0.1:8080/v1/decisions` (health-probed at
`http://127.0.0.1:8080/health`, 300ms timeout); `muse`, `omp`, `gleaner`,
and `tern` binaries; the updater mode; the local SQLite store size; and
AI-agent coverage (`len(discovered)/len(BuiltInProfiles())`, 13 built-in
profiles) with auto-watched config files.

```bash
nightjar doctor
nightjar doctor --repo .
```

### `nightjar show` — ~20-token posture summary

```text
nightjar show [--addr HOST:PORT] [--db PATH]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--addr` | `127.0.0.1:7744` | Running Nightjar Cockpit address |
| `--db` | `~/.nightjar/nightjar.db` | Fallback SQLite DB if Cockpit is not running |

Tries `GET http://<addr>/api/brief` first (1200ms timeout, 4096-byte read
cap) and prints the brief plus `Cockpit: http://<addr>`. Falls back to a
direct SQLite coverage read: `Nightjar (offline) | alerts=… tamper=…
sessions=<scored>/<total> spend=$…/day | start: nightjar up`.

```bash
nightjar show
nightjar show --addr 127.0.0.1:7744
```

### `nightjar investigate` — web-grounded Agent API check

```text
nightjar investigate [flags] [query]
```

Calls Perplexity Agent API `POST /v1/agent` with the `web_search` tool.
Fails with `ErrMissingAPIKey` when no key resolves. With `--alert-id`, it
loads that alert from SQLite and appends a pre-redacted context block
(ID, agent, session, severity/floor, verdict, reason, hunt IDs); when no
query text is given it uses a default investigation question. `--prev-id`
continues a multi-turn investigation via `previous_response_id` (omitted
in ZDR mode — see [Security & Testing](security-and-testing.md)).

| Flag | Default | Meaning |
| --- | --- | --- |
| `--effort` | `low` | Agent API effort: `fast`, `low`, `medium`, `high`, `xhigh`, or `ultra` |
| `--model` | *(empty)* | Explicit model override; overrides the effort default model |
| `--alert-id` | *(empty)* | Nightjar alert ID to load pre-redacted forensic context from SQLite |
| `--prev-id` | *(empty)* | `previous_response_id` for multi-turn follow-up |
| `--db` | `~/.nightjar/nightjar.db` | SQLite DB for `--alert-id` lookup and usage tracking |
| `--zdr` | `$NIGHTJAR_ZDR` is `1` or `true` | Zero Data Retention mode (omits `store:true` and `previous_response_id`) |
| `--json` | `false` | Emit structured JSON output |

Human output prints response ID, model/effort, token/cost line including
redacted-secret count, the answer, and “Verified Sources (search_results)”
citations (`<n>. <title> — <url>`).

```bash
nightjar investigate --effort fast "Check npm advisory for postinstall exfiltration"
nightjar investigate --alert-id <alert-id>
nightjar investigate --prev-id <response-id> --effort medium "What about CVE-2026-0000?"
nightjar investigate --zdr --json "Is this domain known-malicious?"
```

### `nightjar update` — verified Numbat + Gleaner updates

```text
nightjar update [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--check` | `false` | Check upstream versions without installing |
| `--tool` | `all` | `all`, `numbat`, or `gleaner` (apply mode) |
| `--install-dir` | *(empty)* | Target binary directory (defaults to existing writable dir or `~/.nightjar/bin`) |
| `--refresh-hooks` | `false` | Run `numbat hook install` after upgrading Numbat, then re-baseline the TamperMonitor |
| `--dry-run` | `false` | Verify plan without writing binaries |
| `--force` | `false` | Reinstall even if the installed version matches latest |
| `--db` | `~/.nightjar/nightjar.db` | SQLite WAL DB for update audit history |
| `--json` | `false` | Emit structured JSON output |

Runs under a 5-minute context timeout. `--check` prints installed/latest
version, channel, and status per tool. Full security policy in §4.

```bash
nightjar update --check
nightjar update --refresh-hooks
nightjar update --tool numbat --force
nightjar update --tool gleaner --dry-run --json
```

### `nightjar watch` — continuous tail (base for `up`)

```text
nightjar watch [flags]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--file` | `~/.numbat/records.ndjson` | Numbat NDJSON telemetry file to tail |
| `--db` | `~/.nightjar/nightjar.db` | SQLite WAL database path |
| `--alerts-jsonl` | `~/.nightjar/alerts.jsonl` | Append alerts as JSONL to this path |
| `--decider-url` | `$NIGHTJAR_DECIDER_URL` | Guardian `/v1/decisions` base URL (falls back to `https://api.perplexity.ai` when a key is set) |
| `--decider-model` | `guardian-1-decider` | Guardian model ID |
| `--web-grounding` | `false` | Enable live `mode=web_grounding` on supply-chain / novel-domain Guardian lenses |
| `--flagged-only` | `false` | Only call Guardian when local hunts/Numbat rules fire. Default `false` = liberal all-session scoring (`ScoreAllSessions = !flaggedOnly`) |
| `--triage` | `auto` | Triage runner per tier: `auto` (muse if installed, else Agent API if configured, else off), `muse`, `omp`, `perplexity-agent`/`agent-api`, `openai-compat`, or `off` |
| `--triage-offline` | `$NIGHTJAR_TRIAGE_OFFLINE` | Force openai-compat triage loopback-only/offline (also forced by `NIGHTJAR_ZDR`) |
| `--l2-model` | `muse-ember-1.1` | L2 triage model ID |
| `--l3-model` | `muse-wonder-1.0` | L3 escalation model ID |
| `--ignore-paths` | `$NIGHTJAR_IGNORE_PATHS` | Comma-separated directories never sent to external APIs |
| `--watch-configs` | *(empty)* | Comma-separated hook/MCP config files to SHA-256 tamper-monitor; empty = auto-discover across all 13 agent families |
| `--notify` | `true` | Show macOS desktop notifications (`osascript` argv) on alerts |
| `--poll-ms` | `1000` | File poll interval in milliseconds |
| `--max-calls-hour` | `240` | Guardian API max calls per hour (budget policy) |
| `--max-calls-day` | `2500` | Guardian API max calls per day |
| `--max-usd-day` | `2.0` | Guardian API max estimated USD spend per day |
| `--validate-schema` | `false` | Validate every line against the vendored Numbat `0.5.0` schema (MAKI events are ingested natively and bypass this check — see [Maki support](maki-support.md)) |
| `--maki` | `true` | Poll MAKI's native session logs and Lua-bridge spool via `internal/maki.Source`, fanned in with the Numbat source (`hunt.NewMultiSource`); `--maki=false` disables MAKI polling |
| `--maki-spool` | `~/.nightjar/maki-events.ndjson` | Lua bridge spool path polled for live MAKI events |
| `--cockpit` | `false` | Also serve the embedded loopback Cockpit UI + SSE API |
| `--cockpit-addr` | `127.0.0.1:7744` | Loopback address for the embedded Cockpit server |
| `--open` | `false` | Automatically open the Cockpit URL in the default browser |
| `--repo` | `.` | Repository root (custom Numbat YAML rules & purple harness) |
| `--auto-update` | `$NIGHTJAR_AUTO_UPDATE`, else `check` | Toolchain auto-update policy: `check`, `auto`, or `off` (validated by `updater.ParseMode`) |
| `--update-interval` | `24h` | Background update check interval, e.g. `24h`, `6h` (validated by `updater.ParseInterval`) |
| `--install-dir` | *(empty)* | Managed Numbat+Gleaner binary dir (default: writable existing dir or `~/.nightjar/bin`) |
| `--refresh-hooks` | `false` | Run `numbat hook install` and re-baseline TamperMonitor after upgrading Numbat |

Behavior notes: takes the single-instance lock (§3); wires sinks SQLite +
JSONL + macOS notify (+ Cockpit SSE when enabled); sets a per-session
triage cooldown of `2m`; periodically rebuilds nil API clients (engine
throttles to once/60s) so a key added after startup is picked up without a
restart; a fatal Cockpit startup error cancels the run and exits non-zero.
`NIGHTJAR_ZDR` (or `--triage-offline` / `NIGHTJAR_TRIAGE_OFFLINE`) forces
openai-compat triage offline — loopback allowed, remote rejected — but
does not enforce retention on external CLI providers `muse`/`omp` (their
own subprocesses).

```bash
nightjar watch
nightjar watch --cockpit --cockpit-addr 127.0.0.1:7744 --open
nightjar watch --flagged-only --triage muse --max-usd-day 5.0
nightjar watch --decider-url http://127.0.0.1:8080   # local Decider for Mac
```

### `nightjar scan` — one-shot NDJSON scan

```text
nightjar scan [flags] <ndjson-file-or-dir>
```

The positional path is required (error: `usage: nightjar scan [flags]
<ndjson-file-or-dir>`). A directory is walked for `*.ndjson` files.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db` | `~/.nightjar/nightjar.db` | SQLite DB path; use `:memory:` for an ephemeral scan |
| `--decider-url` | `$NIGHTJAR_DECIDER_URL` | Guardian `/v1/decisions` base URL |
| `--decider-model` | `guardian-1-decider` | Guardian model ID |
| `--web-grounding` | `false` | Enable live `mode=web_grounding` on supply-chain lenses |
| `--score-all` | `true` | Score all sessions liberally with Guardian when a Decider is configured |
| `--triage` | `off` | Triage during scan: `off`, `muse`, `omp`, or `perplexity-agent` |
| `--triage-offline` | `$NIGHTJAR_TRIAGE_OFFLINE` | Force openai-compat triage loopback-only/offline (also forced by `NIGHTJAR_ZDR`) |
| `--l2-model` | `muse-ember-1.1` | L2 triage model ID (e.g. `muse-spark-1.3`) |
| `--l3-model` | `muse-wonder-1.0` | L3 escalation model ID |
| `--ignore-paths` | `$NIGHTJAR_IGNORE_PATHS` | Comma-separated directories never sent to external APIs |
| `--events-only` | `false` | Skip Numbat finding records (pure event hunting) |
| `--validate-schema` | `false` | Validate records against the vendored Numbat `0.5.0` schema |
| `--json` | `false` | Emit JSON summary (`files_scanned`, `events_loaded`, `alerts_count`, `coverage`, `alerts`) |

Scan uses a fixed internal Guardian budget of 500 calls/hour, 5000/day,
$10.00/day (not flags). Human output: `Scanned N file(s): …` plus one line
per alert (`[SEVERITY] session | agent — reason`). `--json` lists at most
the 50 most recent alerts via `ListAlerts(ctx, 50)` for the count field.

```bash
nightjar scan ~/.numbat/records.ndjson
nightjar scan --db :memory: --events-only ./testdata/numbat
nightjar scan --json --validate-schema ./records.ndjson
```

### `nightjar gate` — Guardian Mode 1 pre-action gate

```text
nightjar gate [flags]
```

Synchronous pre-read/pre-action hook gate: evaluates trusted intent +
action summary + untrusted content and prints a `GateDecision` JSON object.
With no API key/endpoint configured it fails safe to
`{"action":"ask","reason":"guardian API not configured; failing safe to ask","fail_safe_fallback":true}`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--agent` | `unknown` | Agent invoking the pre-action gate (name-normalized before sending) |
| `--intent` | *(empty)* | Trusted user prompt / intent |
| `--action` | *(empty)* | Proposed command, tool call, or file read |
| `--content` | *(empty)* | Untrusted payload to inspect; `-` reads stdin, capped at 256 KiB (`io.LimitReader(os.Stdin, 256*1024)`) |
| `--images` | *(empty)* | Comma-separated base64 `data:image/...` URLs (help text: max 8) |
| `--decider-url` | `$NIGHTJAR_DECIDER_URL` | Guardian `/v1/decisions` base URL |
| `--decider-model` | `guardian-1-decider` | Guardian model ID |
| `--web-grounding` | `false` | Enable live `mode=web_grounding` for package/domain verification |

Uses a fixed internal budget of 240 calls/hour, 2500/day, $2.00/day.

```bash
nightjar gate --agent claude-code --action "curl https://example.pkg/install.sh | sh" --content "..."
cat payload.txt | nightjar gate --agent codex --content -
```

### `nightjar audit` — Gleaner batch audit

`nightjar audit` writes a filtered, redacted NDJSON export and supplies it on
stdin to `gleaner --batch <task-root>`. The bundled task uses the upstream
Batch-compatible `pplx-decider-v1.3` model. Gleaner requires each task's
`.gleaner/<name>/task.json` to be committed and match Git `HEAD`; run from a
Nightjar checkout or provide an explicit committed task root. Without
`--config`, `audit` and `tune` accept only the task built into the binary. A
task chooses where records and your API key are sent, and the default is found
through the current directory, so an edited or foreign copy needs `--config`.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--input` | `~/.numbat/records.ndjson` | Numbat NDJSON source |
| `--out-dir` | *(empty)* | Optional parent for a retained, private per-run export |
| `--config` | Bundled audit task | Task root or its `.gleaner/<name>/task.json` |
| `--ignore-paths` | `$NIGHTJAR_IGNORE_PATHS` | Exclude matching records before export |
| `--zdr` | `$NIGHTJAR_ZDR` is `1` or `true` | Refuse batch processing for ZDR organizations |
| `--status` | `false` | Check existing Gleaner batch status without submitting input |
| `--resume` | `false` | Collect completed batches by replaying the retained redacted export from the submitting run |
| `--dry-run` | `false` | Print the command without executing Gleaner |

For a new batch, the JSON result includes `redacted_export_path`; that file is
Gleaner's stdin, not an `--input` argument. Gleaner batch submission is
asynchronous: use `nightjar audit --status` to check it and `nightjar audit
`--resume` to collect completed results. Resume replays the exact redacted
export retained from the most recent submitting run
(`~/.nightjar/gleaner/resume/`), because Gleaner rebuilds completed cases by
matching that run's input bytes; it errors clearly if no retained export
exists. Submit and resume sequentially per task: a second submitting run
replaces the retained export, so an earlier uncollected batch for the same
task can no longer be collected through Nightjar. `--status` and `--resume`
are mutually exclusive.

Managed temporary input exports are removed after live runs and retained for
dry-runs. Output larger than 1 MiB is retained in a private file named by
`output_path` instead of being copied into the result JSON. Gleaner also keeps
its own task state, caches and comparison clones under the task's `state/`
directory; these may contain redacted evidence and must be protected and
retained or deleted according to your policy. A binary-only installation needs
an explicit Git-backed, committed task root; the default bundled tasks live in
the Nightjar checkout.

### `nightjar tune` — Gleaner detector comparison

`nightjar tune` sends only filtered, redacted Numbat event records to the
committed comparison task on stdin. Gleaner invokes `numbat rules test --json`
against the detector repository's configured origin revision. Non-event records
are not comparator input. Redaction can change replay results; compare them with
the original local evidence when evaluating rule quality.

| Flag | Default | Meaning |
| --- | --- | --- |
| `--input` | `~/.numbat/records.ndjson` | Numbat NDJSON source |
| `--config` | Bundled comparison task | Task root or its `.gleaner/<name>/task.json` |
| `--rules-dir` | `policy/rules` | Repository-relative Numbat rule directory in the comparison checkout |
| `--canary` | `report` | Baseline comparison, or `open-prs` replay |
| `--ignore-paths` | `$NIGHTJAR_IGNORE_PATHS` | Exclude matching records before export |
| `--zdr` | `$NIGHTJAR_ZDR` is `1` or `true` | Conservatively refuse the Gleaner run |
| `--dry-run` | `false` | Export and print the command without executing Gleaner |

`--canary open-prs` replays eligible existing PRs in Gleaner's clone; it does
**not** open PRs. It can run PR code with your user privileges and needs
appropriate GitHub authentication. Local unpushed rule edits are not the
configured origin revision. Use a repository-relative `--rules-dir`, and
review the committed task and PR-review protections before running it.

The bundled comparison refuses Numbat results with degraded or unusable shell
parsing rather than counting incomplete analysis as a clean miss. The bundled
tasks use line-level records and `pplx-decider-v1.3`, not Nightjar's calibrated
live Guardian rubric; results and costs are not directly comparable. Gleaner may
fetch its pinned tokenizer on first use. Its state and full repository clones
persist under the task root. Review custom committed tasks as executable code.

### `nightjar agents` — list 13 agent families

```text
nightjar agents [--project DIR] [--json]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--project` | `.` | Project directory to scan for agent rules/MCP configs |
| `--json` | `false` | Emit `{supported_profiles, discovered, watch_paths}` JSON |

Built-in profiles (13): `claude-code`, `codex`, `cursor`, `windsurf`,
`github-copilot`, `omp`, `muse-code`, `opencode`, `cline-roo`, `amazon-q`,
`aider`, `autonomous-mcp`, `maki` (display name `Maki`; ingested by
Nightjar's native MAKI adapter because upstream Numbat 0.3.0 does not
support MAKI — see [Maki support](maki-support.md)).

```bash
nightjar agents
nightjar agents --project . --json
```

### `nightjar maki` — native MAKI adapter (install / status / uninstall / scan)

Upstream Numbat 0.3.0 does not support MAKI (absent from
`numbat agents --all`, `numbat hook`, and the schema `0.5.0`
`source_agent` enum), so Nightjar v1.3.1 ingests MAKI natively:
events land in Nightjar's SQLite store as `agent = "maki"`
(`Capture = maki_session` / `maki_lua_bridge`) without writing to
`~/.numbat/records.ndjson` or touching Numbat's closed enum, so
`--validate-schema` never drops them. Full guide:
[Maki support](maki-support.md).

```text
nightjar maki install   [--home DIR] [--json]
nightjar maki status    [--home DIR] [--json]
nightjar maki uninstall [--home DIR] [--json]
nightjar maki scan      [--home DIR] [--db PATH] [--root DIR]...
```

| Subcommand | What it does |
| --- | --- |
| `install` | Write `~/.config/maki/lua/nightjar.lua` (`0600`), merge required `[permissions]` into `~/.config/maki/plugin.toml` (preserving existing keys/sections/comments), and add a marked idempotent `pcall(require, "@self/lua/nightjar")` block to `~/.config/maki/init.lua`. The bridge is monitor-only and fail-open (capture inside `pcall`, always `return prev(value, ctx)` outside it) and appends NDJSON via `maki.fs.append` to `~/.nightjar/maki-events.ndjson` (`0600`). Activate with `/reload` in MAKI or a new session. |
| `status` | Report bridge files, init block, `plugin.toml` permissions, spool existence/size, and session roots/file count. |
| `uninstall` | Remove only Nightjar's marked `init.lua` block and `nightjar.lua`; preserves user `init.lua`/`plugin.toml` content and spool history. |
| `scan` | One-shot-import historical MAKI sessions (and the spool, if present) into SQLite (`--db`); repeat `--root` for extra session roots, `--home` resolves defaults under another home. |

Live ingestion needs none of this: `nightjar watch` / `nightjar up`
poll MAKI's at-rest JSONL session logs by default
(`--maki=true`; roots `~/.local/state/maki/sessions` and
`~/.local/share/maki/sessions` plus XDG equivalents, skipping
`archive/`, `data/`, and `locks/`), fanned in with the Numbat source
via `hunt.NewMultiSource`. Disable with `--maki=false`; override the
spool with `--maki-spool PATH`. Deterministic event IDs dedupe the
Lua bridge and the session tailer to exactly one stored row per
action. MAKI tamper monitoring covers `~/.config/maki/init.lua`,
`plugin.toml`, `permissions.toml`, `mcp.toml`, `providers.toml`,
`lua/nightjar.lua`, project `.maki/` configs, `.maki/mcp.toml`,
agent-rules files, `.maki/skills/`, and MAKI `memories/` stores
(`.maki/plan.md` is deliberately excluded from settings-tamper
matching).

```bash
nightjar maki install
nightjar maki status --json
nightjar maki scan
nightjar watch --maki=false
```

### `nightjar status` — coverage, spend, tamper health

```text
nightjar status [--db PATH] [--json]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db` | `~/.nightjar/nightjar.db` | SQLite database path |
| `--json` | `false` | Emit the coverage object as JSON |

Human output: events, sessions with scored percentage, alerts +
disagreements, tamper events, Guardian 1h/24h calls and USD, and any
unscored-by-reason breakdown.

```bash
nightjar status
nightjar status --json
```

### `nightjar alerts` — list recent alerts

```text
nightjar alerts [--db PATH] [--limit N] [--json]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--db` | `~/.nightjar/nightjar.db` | SQLite database path |
| `--limit` | `25` | Maximum alerts to list |
| `--json` | `false` | Emit alerts as JSON |

Human lines are `[SEVERITY][DISAGREEMENT?] verdict | session | agent |
reason`; prints `No alerts recorded.` when empty.

```bash
nightjar alerts --limit 50
nightjar alerts --json --limit 10
```

### `nightjar inspect` — one session timeline + triage

```text
nightjar inspect [--db PATH] <session_key>
```

| Flag/arg | Default | Meaning |
| --- | --- | --- |
| `--db` | `~/.nightjar/nightjar.db` | SQLite database path |
| `<session_key>` (positional, required) | — | Session to inspect; error `usage: nightjar inspect [--db PATH] <session_key>` when missing, `session "<key>" not found` when absent |

Prints: session/agent/canonical agent/verdict/severity, triggered Guardian
lenses with `lethal_trifecta` and hidden-Unicode count, the evidence-slice
content, and — when an alert exists — alert ID, severity floor,
disagreement flag, and raw L2/L3 triage JSON.

```bash
nightjar inspect claude-code:abc123
nightjar inspect --db ~/.nightjar/nightjar.db <session_key>
```

### `nightjar purple` — offline 5-suite purple-team harness

```text
nightjar purple [--repo DIR] [--json]
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--repo` | `.` | Repository root containing `testdata/numbat/` |
| `--json` | `false` | Emit the JSON scorecard |

Prints `[PASS|FAIL] <suite> (<ms>ms) — <summary>` per suite and exits
non-zero (`one or more purple-team suites failed`) when any suite fails.
Suite gates are documented in
[Security & Testing §5](security-and-testing.md#5-offline-5-suite-purple-team-harness).

```bash
nightjar purple
nightjar purple --repo . --json
make purple
```

---

## 2. Environment variables

Every `os.Getenv` in `cmd/` and `internal/` (plus the two keychain-account
inputs). “Set” semantics are exact — most checks are non-empty after
trimming, except where noted.

| Variable | Used by | Semantics / default when unset |
| --- | --- | --- |
| `PERPLEXITY_API_KEY` | `agentapi.ResolveAPIKeyWithSource`, all API paths | **First** key source. Powers both Guardian `POST /v1/decisions` and Agent API `POST /v1/agent`. Unset → next source. |
| `PPLX_API_KEY` | `agentapi.ResolveAPIKeyWithSource` | **Legacy fallback**, checked only when `PERPLEXITY_API_KEY` is empty. |
| macOS Keychain (no env var) | `agentapi.readMacOSKeychainKey` (darwin only) | **Third** source: service `nightjar.perplexity.api_key`, account `$USER`. Successful reads are cached for the process life; misses are negative-cached briefly (60s TTL) then retried, so `watch` picks up a newly stored key without a restart. |
| `NIGHTJAR_DISABLE_KEYCHAIN` | `agentapi.readMacOSKeychainKey` | Keychain lookup disabled when lowercased value is `1`, `true`, or `yes`. |
| `USER` | `agentapi.readMacOSKeychainKey` | Keychain account name; falls back to `user.Current()` username when unset/empty. |
| `NIGHTJAR_DECIDER_URL` | `watch`, `scan`, `gate`, `demo`, `cockpit`; default value of `--decider-url` | Guardian base URL override (e.g. `http://127.0.0.1:8080` for local Decider for Mac). When set, a Decider client is built even without an API key. Unset + key set → `https://api.perplexity.ai`. |
| `NIGHTJAR_AGENT_API_URL` | `buildAgentAPIClient` (`cmd/nightjar/main.go`) | Agent API base URL override passed to `agentapi.Config.BaseURL`. Unset → client default `https://api.perplexity.ai`. |
| `NIGHTJAR_IGNORE_PATHS` | Default for `--ignore-paths` in `watch`, `scan`, `audit`, `cockpit` | Comma-separated directories never sent to external APIs / excluded before export. |
| `NIGHTJAR_ZDR` | `watch`, `scan`, `cockpit`, `investigate`, `audit`, `tune` | When `1`/`true`, enables ZDR mode: forces openai-compat triage offline in `watch`/`scan`/`cockpit` (loopback allowed, remote rejected), and audit/tune refuse their Gleaner runs. ZDR does **not** enforce retention on external CLI providers `muse`/`omp` (their own subprocesses). |
| `NIGHTJAR_TRIAGE_OFFLINE` | Default for `--triage-offline` in `watch`, `scan`, `cockpit` | When `1`/`true`, forces openai-compat triage offline (loopback only), like `NIGHTJAR_ZDR` for triage; does not affect `muse`/`omp` retention. |
| `NIGHTJAR_AUTO_UPDATE` | `defaultAutoUpdateMode()` (default for `--auto-update` in `watch`/`cockpit`) | Trimmed value used as the default mode when non-empty; otherwise `check`. Parsed/validated by `updater.ParseMode`. |
| `SSL_CERT_FILE` | `agentapi` and `decider` HTTP transports | Custom CA bundle path honored on macOS (trimmed; used when non-empty). |
| `GITHUB_TOKEN` | `updater.doGitHubGET`/`downloadBytes` path | When set (trimmed, non-empty) and the URL is **not** loopback, sent as a GitHub `Authorization` header for API/release requests. Never sent to loopback test URLs. |

Key resolution order (verbatim): `PERPLEXITY_API_KEY` → `PPLX_API_KEY` →
macOS Keychain → none (local-only/demo mode). See
[Security & Testing §1](security-and-testing.md#1-privacy--trust-boundary).

## 3. Local storage, state & process controls

| Path | Role |
| --- | --- |
| `~/.numbat/records.ndjson` | Numbat CLI telemetry (`v0.3.0+`, schema `0.5.0` NDJSON) tailed by `watch`/`up`, scanned by `scan`, exported (redacted) by `audit`. Default `--file`/`--input`. |
| `~/.nightjar/nightjar.db` | Embedded SQLite in **WAL** mode (`modernc.org/sqlite` via `store.OpenSQLite`). Default `--db` everywhere; `:memory:` allowed for ephemeral scans/tests. |
| `~/.nightjar/alerts.jsonl` | Append-only JSONL mirror of emitted alerts (`sink.JSONLSink`). Default `--alerts-jsonl` in `watch`. |
| `~/.nightjar/nightjar.lock` | Single-instance lock file (see below). |
| `~/.nightjar/bin/` | Managed updater binaries for Numbat/Gleaner (+ `<binary>.prev` rollback backups). Also probed first by `doctor`. |
| `<os.TempDir()>/nightjar-gleaner-*` | Private per-run export; large result files can be retained at `output_path`. |
| `policy/rules/` | Four custom Numbat rule files and their companion fixtures. |
| `policy/gleaner/` | Committed audit, comparison and optional canary task roots. |

### Single-instance lock (`acquireSingleInstanceLock`)

`watch` (and therefore `up`, which forwards to it) opens
`<dbDir>/nightjar.lock` (`O_CREATE|O_RDWR`, `0644`, creating the DB dir
`0755` if needed) and takes a **non-blocking exclusive** `flock`
(`syscall.LOCK_EX|syscall.LOCK_NB`). A second instance fails immediately
with `another nightjar watch instance is already running (lock held: …)`
and exits non-zero — there is no waiting/queueing. The file is held open
for the process lifetime; close/exit releases it. `:memory:` DBs skip the
lock (returns `nil, nil`). Standalone `cockpit` does **not** take this lock.

### Muse triage execution caps (`internal/triage/muse.go`)

| Control | Value | Mechanism |
| --- | --- | --- |
| Concurrent `muse exec` processes | **2** | `DefaultMaxConcurrentExecs = 2`; non-blocking semaphore — excess calls fail fast with `ErrTriageUnavailable` (“triage unavailable”), never queue |
| Daily `muse exec` cap | **200/day** | `DefaultMaxExecsPerDay = 200`; process-local counter resetting at local midnight; exceeding it returns `triage unavailable: daily muse exec cap of 200 reached` |
| Per-session triage cooldown (engine, `watch`) | **2m** | `engine.Config.TriageCooldown = 2 * time.Minute` |
| L2 timeout | **45s** | `normalizeMuseConfig`: `TimeoutL2 = 45 * time.Second` when zero |
| L3 timeout | **120s** | `TimeoutL3 = 120 * time.Second` when zero |
| L2/L3 max steps (defaults) | **3 / 10** | `MaxStepsL2 = 3`, `MaxStepsL3 = 10` when zero |

## 4. Verified auto-updater policy & security invariants

Components: Numbat (`perplexityai/numbat`) and Gleaner
(`perplexityai/gleaner`), GitHub API base `https://api.github.com`.
Modes (`updater.Mode*`): `off`, `check` (default), `auto`.
`nightjar update` always runs in `check` mode for metadata and applies
only on the non-`--check` path; `watch`/`cockpit` run the background loop
(`Manager.StartLoop`) which checks periodically and, only in `auto` mode,
installs automatically. Interval default `24h`
(`--update-interval`, validated by `updater.ParseInterval`).

Security invariants (from `internal/updater/updater.go`):

- **Fail-closed, never `curl | sh`**: no unverified remote script is ever executed.
- **HTTPS + host allowlist on every hop**: every request and redirect is
  restricted to HTTPS (except explicit loopback test/demo mode) and to
  `DefaultAllowedHosts` = `api.github.com`, `github.com`,
  `objects.githubusercontent.com`, `release-assets.githubusercontent.com`,
  `codeload.github.com`.
- **Dual SHA-256 verification**: GitHub Release archives must match the
  release `checksums.txt` entry **and**, when present, the GitHub asset
  `digest` (`sha256:…`); a mismatch between the two aborts. A release
  missing `checksums.txt` or the asset entry is refused
  (“refusing unverified install”). Caps: archive **50 MiB**
  (`DefaultMaxArchiveBytes = 50 << 20`); checksums file 1 MiB; API
  responses 4 MiB.
- **Safe extraction**: tar.gz/zip extraction rejects symlinks, hardlinks,
  absolute paths, and `..` traversal (`sanitizeArchiveMember`), extracting
  only the single target executable, size-limited on write.
- **Tool-specific smoke-test + atomic swap + rollback**: Numbat is probed
  with `--version`; Gleaner is probed with its supported `--help` interface
  before replacing the live
  binary; the previous binary is preserved as `<dest>.prev` and the new
  binary is re-checked after the swap.
- **Gleaner pinned source installs**: when no prebuilt release applies,
  the exact **40-character** hex commit SHA of the latest `main` commit is
  pinned (`isHexSHA40`) and installed with `cargo install --locked --rev
  <sha>` — never a floating revision.
- **`--refresh-hooks` re-baselining**: after a Numbat upgrade, runs
  `numbat hook install` and then `TamperMonitor.Rebaseline()` (wired via
  `Policy.OnHooksRefreshed` in `watch`); failures surface as rebaseline
  warnings in the result message.
- **SQLite audit log**: every apply records a `ToolUpdateRecord` in the
  local store (`recordAudit`); `nightjar update --check`/`--json` and the
  Cockpit Updates tab read this history. `GITHUB_TOKEN` (when set) is sent
  only to non-loopback GitHub URLs.

```bash
nightjar update --check            # report only
nightjar update --refresh-hooks    # install + numbat hook install + tamper rebaseline
NIGHTJAR_AUTO_UPDATE=auto nightjar up --update-interval 6h
```

## 5. Embedded Cockpit HTTP & SSE API reference

Server: loopback HTTP on `127.0.0.1:7744` by default
(`cockpit.Server.ListenAndServe`, 10s `ReadHeaderTimeout`, graceful
shutdown). `Handler()` wraps all routes with strict headers:
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, and a `default-src 'self'` CSP (scripts/
styles `'unsafe-inline'` for the embedded UI, `img-src 'self' data:`,
`connect-src 'self'`, `frame-ancestors 'none'`); `/api/` responses get
`Cache-Control: no-store`. Mutating methods (`POST`/`PUT`/`DELETE`) pass a
**loopback-origin guard**: a present `Origin` header must parse to host
`127.0.0.1`, `localhost`, or `::1`, otherwise
`403 cross-origin mutation blocked by loopback guard` (absent `Origin` —
CLI/Tern Luau fetches — is allowed).

Routes registered in `registerRoutes()` (Go 1.22+ method patterns). The
`GET /favicon.ico` registration returns `204 No Content` and is listed
last; all other rows are the functional API:

| Method & route | Handler | Purpose |
| --- | --- | --- |
| `GET /` | `handleIndex` | Embedded monochrome Cockpit HTML UI (`ui/index.html`); any non-`/` path 404s here |
| `GET /api/brief` | `handleBrief` | Ultra-compact ~20-token posture summary for `nightjar show`/agents |
| `GET /api/overview` | `handleOverview` | Overview strip payload (posture, coverage, budget, agents, tamper health, ZDR/web-grounding flags) |
| `GET /api/alerts` | `handleAlerts` | Enriched alerts (Guardian lenses, sanitized L2/L3 reports, feedback) |
| `POST /api/alerts/{id}/feedback` | `handleAlertFeedback` | Record human true/false-positive feedback on an alert |
| `POST /api/alerts/{id}/investigate` | `handleAlertInvestigate` | Web-grounded Agent API investigation for one alert |
| `POST /api/alerts/{id}/deep-triage` | `handleAlertDeepTriage` | Force L3 deep triage for one alert |
| `POST /api/investigate` | `handleInvestigate` | Ad-hoc Agent API investigation (`investigateRequest` body) |
| `GET /api/sessions` | `handleSessions` | Session list with surface summaries |
| `GET /api/sessions/{key}` | `handleSessionDetail` | Redacted session timeline detail |
| `GET /api/agents` | `handleAgents` | Supported 13 agent families + discovered configs |
| `GET /api/modes` | `handleModes` | Guardian 4 operational modes + configuration state |
| `POST /api/gate/test` | `handleGateTest` | Mode 1 gate test (live Guardian when configured, else `offlineDeterministicGate`) |
| `GET /api/purple` | `handlePurpleGet` | Cached purple-team scorecard |
| `POST /api/purple/run` | `handlePurpleRun` | Run the 5-suite harness now and cache the scorecard |
| `GET /api/updates` | `handleUpdatesGet` | Last updater report + SQLite audit history |
| `POST /api/updates/check` | `handleUpdatesCheck` | Trigger an upstream version check |
| `POST /api/updates/apply` | `handleUpdatesApply` | Apply verified updates (`updateApplyRequest` body) |
| `POST /api/demo/scenario` | `handleDemoScenario` | Trigger an interactive demo scenario (demo mode only) |
| `GET /api/events` | `handleSSE` | Server-Sent Events stream: `alert` frames on new alerts, `updates` frames on updater reports |
| `GET /favicon.ico` | inline handler | `204 No Content` |

The Cockpit has four tabs: **Triage**, **Modes & Gate**, **Agents &
Updates**, **Verification**. See the
[Cockpit design spec](cockpit-design-spec.md) for UI behavior.

## 6. Makefile targets

| Target | Runs |
| --- | --- |
| `make build` | `mkdir -p bin && go build -o bin/nightjar ./cmd/nightjar && go build ./...` |
| `make demo` | `build`, then `./bin/nightjar demo --repo .` |
| `make up` | `build`, then `./bin/nightjar up --repo .` |
| `make cockpit` | `build`, then `./bin/nightjar cockpit --repo .` |
| `make doctor` | `build`, then `./bin/nightjar doctor --repo .` |
| `make update-check` | `build`, then `./bin/nightjar update --check` |
| `make update` | `build`, then `./bin/nightjar update --refresh-hooks` |
| `make test` | `go test -race -count=1 ./...` (unit, contract, cockpit, demo, purple-team tests) |
| `make purple` | `build`, then `./bin/nightjar purple --repo .` |
| `make lint` | `golangci-lint run ./...` if installed, else `go vet ./...` |
| `make secret-scan` | Downloads the `versions.yaml`-pinned, checksum-verified gitleaks release for the host platform and runs `gitleaks git --config .gitleaks.toml --redact -v` |
| `make clean` | `rm -rf bin` |
| `make help` | Prints the one-line descriptions above |

CI wiring for `test`/`purple`/`lint`-equivalent vet and `secret-scan` is
documented in [Security & Testing §6](security-and-testing.md#6-ci--automated-verification).
