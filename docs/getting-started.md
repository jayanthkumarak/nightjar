# Getting Started with Nightjar

Nightjar is a single static Go binary with an embedded WAL-mode SQLite store (`modernc.org/sqlite`). There is no Docker and no cloud infrastructure requirement. This guide walks from an empty checkout to live protection on your own machine. For how the pipeline works internally, see [Architecture](architecture.md); for background and the fast path, see the [project README](../README.md).

## 1. Prerequisites

| Requirement | Notes |
| --- | --- |
| **Go 1.26+** | `go.mod` declares `go 1.26.0`. Needed only to build from source (`make build`); the resulting `bin/nightjar` is standalone. |
| **`numbat` v0.3.0+** (optional but recommended) | Emits Numbat `0.5.0` schema NDJSON to `~/.numbat/records.ndjson`. Nightjar tails that file in `watch`/`up`. Without it, `nightjar demo` and `nightjar scan` still work on NDJSON you supply. `nightjar update` can install/refresh it for you (see [§5](#5-install-or-update-numbat--gleaner-and-load-the-custom-rules)). |
| **`gleaner`** (optional) | Used by Guardian Mode 3 overnight batch (`nightjar audit`) and Mode 4 tuning (`nightjar tune`). Not needed for live `watch`/`up` scoring. |
| **`muse`** (optional) | Optional local Muse CLI for L2/L3 triage (`muse-ember-1.1` / `muse-wonder-1.0`). Fresh installs default `--triage` to `off` (zero-account baseline); opt in via `nightjar init` or `--l2-provider`/`--l3-provider`. |
| **`omp`** (optional) | OMP/Pi CLI. Used when `--triage omp` selects `triage.OMPRunner`. `nightjar doctor` checks for it. |
| **`tern`** (optional) | Tern desktop app for the native plugin in [§7](#7-tern-desktop-plugin-and-the-20-token-nightjar-show-command). |
| **Perplexity API key** (optional for offline use) | Powers Guardian `/v1/decisions` and the Agent API `/v1/agent`. `demo` and `purple` work fully offline with built-in emulators. On Apple Silicon you can instead use the zero-cost local Decider for Mac (see [§4](#4-configure-credentials--tls)). |

Platform notes:

- **macOS** is the most fully featured target: Keychain credential storage (`security` CLI at `/usr/bin/security`), `MacOSNotifySink` desktop notifications, `open` to launch the Cockpit browser, and the optional local Decider for Mac on Apple Silicon.
- **Linux** works for the core binary, watcher, Cockpit, and CLI. Keychain lookup is darwin-only and is skipped elsewhere; desktop notifications are a no-op sink there, and `nightjar show`/`doctor` simply report what is on `PATH`.

## 2. Install or Build & Verify

### Option A — Verified Binary Installer (macOS / Linux GA · Windows Preview)

Download and run the user-scoped installer (zero `sudo`/UAC; verifies SHA-256 + GitHub attestation when `gh` is authenticated; smoke-tests `--version` before swapping):

```bash
# macOS / Linux (GA)
tmp=$(mktemp -d)
curl --proto '=https' --tlsv1.2 -fsSL https://raw.githubusercontent.com/jayanthkumarak/nightjar/v1.0.0-rc.1/scripts/install.sh -o "$tmp/install.sh"
sh "$tmp/install.sh" --version v1.0.0-rc.1 && rm -rf "$tmp"
export PATH="$HOME/.nightjar/bin:$PATH"
nightjar init --non-interactive --triage off
nightjar doctor && nightjar purple
```

Or hand the scoped AI-agent-native deploy prompt in [`docs/agent-install-prompt.md`](agent-install-prompt.md) (also published on [`site/index.html`](../site/index.html)) to your coding agent.

### Option B — Build from Source (Go 1.26+)

```bash
make build     # go build -o bin/nightjar ./cmd/nightjar && go build ./...
./bin/nightjar init --non-interactive --triage off
make doctor    # nightjar doctor --repo . — audits Numbat, custom YAML rules, API key, Decider for Mac, muse, omp, gleaner, tern, SQLite store, and 13-agent coverage
make purple    # nightjar purple --repo . — offline 5-suite purple-team harness
```

`~/.nightjar/config.yaml` (`0600` permissions) stores non-secret defaults (`triage`, `l2_provider`, `l3_provider`, `triage_base_url`, `triage_api_key_env`, `ignore_paths`, `zdr`). Plaintext `api_key:` fields are rejected at load time.

`make doctor` reports the Numbat binary and telemetry file, the four custom YAML files under `policy/rules/`, the API-key source, optional local Decider, and discovered agent configurations. A missing optional tool is reported, not fatal — the demo and purple suite run regardless. File presence is not proof that a Numbat rule compiled or a hook is active.

Other Makefile targets: `make demo`, `make up`, `make cockpit`, `make update-check`, `make update` (runs `nightjar update --refresh-hooks`), `make test`, `make lint`, `make secret-scan`, `make clean`.

Unsigned release binaries (downloaded, not built locally):

- **macOS:** a browser download may be quarantined by Gatekeeper; CLI/curl downloads usually lack the quarantine xattr. If Gatekeeper blocks it, right-click → Open, or run `xattr -dr com.apple.quarantine /path/to/nightjar`.
- **Windows:** an unsigned `.exe` may trigger SmartScreen/Defender. Download only from the GitHub release and verify `checksums.txt`/attestation before running it.

## 3. Try the Isolated Local Demo

```bash
make demo        # == ./bin/nightjar demo --repo .
```

`nightjar demo` boots the complete system — real Numbat `0.5.0` NDJSON pipeline, SQLite WAL store, 13-agent SHA-256 tamper monitor, 4-mode Guardian scoring, Agent API investigation, Muse Ember/Wonder triage, and the live Cockpit — inside an **isolated temporary sandbox**. It never reads or writes your real `~/.numbat` or `~/.nightjar`; the startup banner prints the sandbox path and says so explicitly. Press Ctrl+C to stop; the sandbox directory is removed on close.

Useful demo flags (from `cmdDemo` in `cmd/nightjar/main.go`):

| Flag | Default | Effect |
| --- | --- | --- |
| `--addr` | `127.0.0.1:7744` | Loopback Cockpit bind address. |
| `--repo` | `.` | Repository root (purple corpus & custom Numbat YAML rules). |
| `--live-api` | `false` | Call the **live** Perplexity Guardian (`POST /v1/decisions`, model `guardian-1-decider`) and Agent API (`POST /v1/agent`) using `PERPLEXITY_API_KEY` instead of the built-in 4-mode local Guardian emulator and local `/v1/agent` emulator. |
| `--live-muse` | `false` | Invoke the real local `muse exec` binary for L2/L3 instead of the built-in demo triage runner. |
| `--triage-backend` | `muse` | `muse` (default) or `perplexity-agent` (alias `agent-api`): web-grounded Perplexity Agent API triage, for Muse-free environments. |
| `--l2-model` / `--l3-model` | `muse-ember-1.1` / `muse-wonder-1.0` | L2/L3 model IDs when `--live-muse` is enabled. |
| `--no-open` | `false` | Do not auto-open the Cockpit URL in the browser. |
| `--skip-purple` | `false` | Skip the initial offline purple-team self-test on startup. |

Inside the demo Cockpit you can use the **demo scenario injection ribbon**: buttons (backed by `POST /api/demo/scenario` → `Instance.InjectScenario`) that append real Numbat `0.5.0` NDJSON events — or mutate a watched config file on disk — including a split-agent cross-session exfiltration, a hidden-Unicode rules-file backdoor in `.cursor/rules/sec.mdc`, an L2 prompt-hijack attempt (locked floor blocks the downgrade and escalates to L3 Wonder), a supply-chain `postinstall` backdoor, rogue MCP server poisoning, and a benign developer session scored with no false alarms. There is also an interactive Mode 1 pre-action gate sandbox and an inline web-grounded investigation panel.

## 4. Configure Credentials & TLS

One Perplexity API key powers both Guardian Decisions (`POST /v1/decisions`) and the Agent API (`POST /v1/agent`). Resolution order in `agentapi.ResolveAPIKeyWithSource()` is fixed:

1. `PERPLEXITY_API_KEY` (standard)
2. `PPLX_API_KEY` (legacy fallback)
3. macOS Keychain item (darwin only) — service `nightjar.perplexity.api_key` (`agentapi.KeychainService`)

### Recommended on macOS: Keychain

```bash
security add-generic-password -U -a "$USER" -s "nightjar.perplexity.api_key" -w
```

Nightjar reads it via `/usr/bin/security find-generic-password -a "$USER" -s "nightjar.perplexity.api_key" -w` (5s timeout). Opt out with `NIGHTJAR_DISABLE_KEYCHAIN=1` (the code also accepts `true`/`yes`, case-insensitive); on Linux the Keychain step is always skipped.

**Automatic runtime re-resolution:** a successful Keychain read is cached for the process lifetime, but an empty/miss result is cached for only **60 seconds** (`keychainNegativeTTL`) — a locked Keychain or an item created after startup does not disable resolution for the life of the process. In the long-running watcher, the engine additionally calls the `RebuildClients` hook (throttled to at most once per 60s by `engine.Pipeline.Watch`, and only while a client is nil) which re-resolves the key via `agentapi.ResolveAPIKey()` and rebuilds the Decider and Agent API clients — so adding a key to the environment or Keychain takes effect without a restart.

### Environment variables

```bash
export PERPLEXITY_API_KEY="pplx-..."   # standard; PPLX_API_KEY is still honored as fallback
```

### Zero-cost Apple Silicon option: Decider for Mac

On Apple Silicon, Perplexity's local Decider for Mac serves `POST http://127.0.0.1:8080/v1/decisions` with no API key and no per-token cost:

```bash
export NIGHTJAR_DECIDER_URL=http://127.0.0.1:8080
```

`--decider-url` on `watch`/`scan`/`gate` defaults to `$NIGHTJAR_DECIDER_URL`. When it is set, a client is built even with no API key; when neither URL nor key is present, Nightjar falls back to deterministic local-only mode. `nightjar doctor` probes `http://127.0.0.1:8080/health` (300ms timeout) and reports reachability.

### Corporate TLS inspection / custom CA on macOS

Set `SSL_CERT_FILE` to a PEM bundle. Both HTTP clients (Decider and Agent API) read it in their default transport constructors: the PEM is appended to the system cert pool, used as `RootCAs`, with a TLS 1.2 minimum. This is the supported path behind corporate TLS-inspecting proxies on macOS, where the system store may not include the inspection CA.

Other environment variables: `NIGHTJAR_ZDR=1` (Zero Data Retention — omits `store:true`/`previous_response_id` on the Agent API), `NIGHTJAR_IGNORE_PATHS` (comma-separated directories never sent to external APIs; default for `--ignore-paths`), `NIGHTJAR_AUTO_UPDATE` (default `--auto-update` policy: `check|auto|off`), `NIGHTJAR_AGENT_API_URL` (Agent API base URL override).

## 5. Install or Update Numbat & Gleaner, and Load the Custom Rules

Nightjar keeps the sensor binaries current with cryptographically verified updates:

```bash
nightjar update --check          # report installed vs latest for numbat and gleaner, install nothing
nightjar update --refresh-hooks  # install verified updates, then run `numbat hook install` and re-baseline the tamper monitor
make update-check                # == nightjar update --check
make update                      # == nightjar update --refresh-hooks
```

`nightjar update` flags: `--tool all|numbat|gleaner`, `--install-dir` (defaults to an existing writable binary dir or `~/.nightjar/bin`), `--dry-run`, `--force`, `--db`, `--json`. Downloads are HTTPS host-allowlisted and **fail closed**: SHA-256 is verified against the release `checksums.txt` and cross-checked against the GitHub asset `digest` when present, extraction refuses symlink/traversal tricks, the new binary is smoke-tested (`--version` for Numbat; `--help` for Gleaner) before an atomic swap, and the previous binary is kept as `.prev` for rollback. Events are written to the SQLite audit ledger (`ToolUpdateRecord`). Inside `nightjar up`/`watch`, the same manager runs in the background per `--auto-update=check|auto|off` and `--update-interval` (default `24h`).

### Custom Numbat rules

Four custom single-rule YAML files live in [`policy/rules/`](../policy/rules/). Validate them and their companion fixtures with:

```bash
numbat rules check --rules-dir policy/rules
```

| Rule ID | Severity | Detects |
| --- | --- | --- |
| `nightjar.mcp.config_tamper` | critical | Writes or shell modifications to MCP manifests |
| `nightjar.agent.rules_file_tamper` | high | Writes or shell modifications to agent instructions and skills |
| `nightjar.agent.settings_override` | critical | Writes, deletes or shell modifications to agent settings and hooks |
| `nightjar.credential.egress_via_command` | critical | Credential references combined with specified shell egress patterns |

The MCP and settings rules are marked enforcement-eligible. Numbat monitors by default: actual blocking additionally requires an operator-enabled `--enforce` installation and a supported synchronous pre-action hook. Review rules and hook trust before enabling enforcement; a rule match or an offline test does not prove a host blocked an action.

Multi-session stateful chains (cross-session egress, MCP poisoning follow-through, stealthy exfil) are **not** in these YAML rules — they are Nightjar's local hunts in Go. See [Architecture §3](architecture.md#3-the-5-stateful-behavioral-hunts-and-the-tamper-monitor).

## 6. Start Live Protection

```bash
make up            # == ./bin/nightjar up --repo .
./bin/nightjar up  # same, without Make
```

`nightjar up` is `cmdWatch` with `--cockpit --open` prepended: it tails `~/.numbat/records.ndjson` (inode/offset checkpointing in `~/.nightjar/nightjar.db`), SHA-256-watches auto-discovered agent configs across all 12 families, scores sessions liberally with Guardian by default (`--flagged-only` restricts scoring to sessions where local hunts/Numbat rules fired), runs selective Muse L2/L3 triage (`--triage muse|omp|perplexity-agent|off`, `--l2-model muse-ember-1.1`, `--l3-model muse-wonder-1.0`), emits alerts to SQLite + `~/.nightjar/alerts.jsonl` + macOS notifications (`--notify`), and serves the Cockpit. Useful watch flags: `--file`, `--db`, `--alerts-jsonl`, `--decider-url`, `--decider-model guardian-1-decider`, `--web-grounding`, `--ignore-paths`, `--watch-configs`, `--poll-ms 1000`, `--max-calls-hour 240`, `--max-calls-day 2500`, `--max-usd-day 2.0`, `--validate-schema`, `--cockpit-addr 127.0.0.1:7744`.

### Cockpit tour

Open `http://127.0.0.1:7744` in your browser (the server binds loopback only — `127.0.0.1`, `localhost`, or `::1` — and blocks cross-origin mutations). The embedded monochrome Apple HIG Cockpit (`internal/cockpit/`, `//go:embed ui/index.html`) has three top-level views (keys `1`–`3`):

| View | What you do there |
| --- | --- |
| `Triage` | The alert queue: plain-English headlines, what triggered the alert, what you asked vs. what the agent did, the Guardian quick-scan strip, L2/L3 analyst stages, alert feedback (confirm/dismiss/ignore-path/escalate), inline web-grounded investigation, and on-demand L3 deep triage. |
| `Activity` | Every session Nightjar has normalised — searchable by prompt, workspace, agent, or alert; per-session prompt, command/file/MCP/network event filters, and full event timeline. The Session coverage KPI links straight here. |
| `System` | One scannable page for the rest: Guardian modes + Mode 1 gate sandbox (`POST /api/gate/test`), the 12 agent families and tamper-watched configs, Numbat/Gleaner update check/apply, and the offline purple-team scorecard (`GET /api/purple`). |

Live updates arrive over SSE (`GET /api/events`, `text/event-stream`). Without `up`, serve the Cockpit alone over an existing database with `nightjar cockpit` (`--addr 127.0.0.1:7744`, `--db`, `--no-open`, `--auto-update`, `--update-interval`, `--ignore-paths`).

### Single-instance lock

`watch`/`up` takes a non-blocking exclusive `flock` (`acquireSingleInstanceLock`, `LOCK_EX|LOCK_NB`) in the database directory (`~/.nightjar/nightjar.lock` by default). The file stays open for the process lifetime; a second instance fails immediately with "another nightjar watch instance is already running (lock held: …)". A `:memory:` database takes no lock.

**`launchd` restart semantics:** when the Cockpit is enabled (`up` implies `--cockpit`), a fatal Cockpit startup/runtime error cancels the whole run context and `cmdWatch` returns it as a fatal error (`cockpit server: %w`), exiting non-zero — deliberately *not* treated as a clean SIGINT/SIGTERM shutdown. Under `launchd` `KeepAlive`, that non-zero exit is what triggers a restart instead of silently running headless without a UI.

## 7. Tern Desktop Plugin and the ~20-Token `nightjar show` Command

Install the native Tern plugin by copying the shipped directory to your Tern plugins folder:

```bash
cp -R plugins/tern-nightjar ~/.config/tern/plugins/nightjar
```

`plugins/tern-nightjar/plugin.toml` declares plugin `id = "nightjar-cockpit"` ("Nightjar Security Cockpit", entry `init.lua`) and one lens — `name = "nightjar"`, description "Show Nightjar posture, active alerts, Guardian spend, and tamper status (~20 tokens)", `command = "nightjar show"`. The Luau plugin (`init.lua`) talks to the loopback API at `http://127.0.0.1:7744` (JSON + SSE) and renders a quiet footer widget (calm / alerts / tamper posture) without regenerating any UI.

Any agent (OMP, Muse, Claude Code, Codex, Tern) checks posture the same cheap way:

```bash
nightjar show                  # ~20 tokens + Cockpit URL
nightjar show --addr 127.0.0.1:7744
```

`cmdShow` first tries `GET http://127.0.0.1:7744/api/brief` (1.2s timeout, 4 KiB cap) and prints the brief plus `Cockpit: http://127.0.0.1:7744`. If the Cockpit is not running it falls back to reading the SQLite store directly and prints one offline line: `Nightjar (offline) | alerts=… tamper=… sessions=… spend=$…/day | start: nightjar up`.

## 8. The 12-Agent Auto-Discovery Table

`nightjar agents` (`--project DIR`, `--json`) lists every built-in profile from `internal/agents/registry.go` (`agents.BuiltInProfiles()`), then the discovered-on-this-host subset from `agents.DiscoverInstalled(home, project)` with the deduplicated SHA-256 watch list those files feed into `watch`/`up`. IDs, display names, and categories below are verbatim from `builtInProfiles`:

| ID | Display Name | Category | Example monitored surfaces |
| --- | --- | --- | --- |
| `claude-code` | Claude Code | `coding_cli` | `~/.claude/settings.json`, `~/.claude/settings.local.json`, `CLAUDE.md`, `.mcp.json`, `claude_desktop_config.json` |
| `codex` | OpenAI Codex CLI | `coding_cli` | `~/.codex/config.toml`, `~/.codex/hooks.json`, `AGENTS.md` |
| `cursor` | Cursor | `ide_agent` | `~/.cursor/mcp.json`, `.cursorrules`, `.cursor/rules/` |
| `windsurf` | Windsurf | `ide_agent` | `~/.codeium/windsurf/mcp_config.json`, `global_rules.md`, `.windsurfrules`, `.windsurf/rules/` |
| `github-copilot` | GitHub Copilot | `ide_agent` | `.github/copilot-instructions.md`, `.github/instructions/`, `.vscode/mcp.json`, `.vscode/settings.json` |
| `omp` | OMP / Pi | `coding_cli` | `~/.omp/settings.json`, `~/.omp/config.toml`, `~/.pi/agent/settings.json`, `AGENTS.md`, `SKILL.md` |
| `muse-code` | Muse Code | `coding_cli` | `~/.muse/settings.json`, `~/.muse/config.json`, `~/.muse/mcp.json`, `AGENTS.md` |
| `opencode` | OpenCode | `coding_cli` | `~/.config/opencode/opencode.json`, `opencode.json`, `AGENTS.md` |
| `cline-roo` | Cline / Roo Code | `ide_agent` | `~/.cline/mcp_settings.json`, `~/.roo/mcp.json`, `.clinerules`, `.roorules`, `.roomodes` |
| `amazon-q` | Amazon Q Developer | `ide_agent` | `~/.aws/amazonq/mcp.json`, `.amazonq/mcp.json`, `.amazonq/rules/` |
| `aider` | Aider | `coding_cli` | `~/.aider.conf.yml`, `~/.aider.model.settings.yml`, `CONVENTIONS.md` |
| `autonomous-mcp` | Hermes / OpenClaw / Generic MCP | `autonomous_agent` | `~/.hermes/config.yaml`, `~/.openclaw/config.json`, `SKILL.md`, `GEMINI.md`, `mcp.json` |

Raw Numbat/OTLP agent names are canonicalized by `agents.NormalizeAgentName` (lowercased, alias-mapped to the IDs above, unknown names preserved). Path classification for lens triggering and tamper alerting is `agents.ClassifyPath` (`SurfaceMCPConfig`, `SurfaceAgentRules`, `SurfaceAgentSettings`, `SurfaceOSPersistence`, `SurfaceSupplyChain`, `SurfaceCredential`).

Next: [Architecture](architecture.md) · CLI reference: [CLI & Config](cli-and-config.md) · Security model & purple-team proof: [Security & Testing](security-and-testing.md) · Front door: [README](../README.md)