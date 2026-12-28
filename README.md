# Nightjar

Thin, local-first AI agent security orchestrator. One static Go binary, embedded WAL SQLite, zero Docker, zero cloud infrastructure required — built to protect your own machine first (Prong 1) and swap cleanly into client environments next (Prong 2).

## Clean Architecture (Hybrid Thin Orchestrator)

1. **Broad Multi-Agent Coverage (12 Built-In Profiles)**: Covers Claude Code, OpenAI Codex CLI, Cursor, Windsurf, GitHub Copilot, OMP / Pi, Muse Code, OpenCode, Cline / Roo Code, Amazon Q Developer, Aider, and Hermes / OpenClaw / generic MCP agents via `internal/agents`, with automatic installed-config SHA-256 tamper discovery (`nightjar agents`).
2. **Numbat 0.3.0 + Custom Rules**: Tails `~/.numbat/records.ndjson` with inode/offset checkpointing and log-truncation detection. Single-session deterministic rules live in Numbat's 51 built-in CEL rules plus `policy/rules/nightjar-agent-surface.yaml` (`--rules-dir`).
3. **Mandatory Redaction & High-Signal 8k Threat Envelope**: Scrubs credentials, private keys, JWTs, and base64-encoded secrets with deterministic session-scoped aliases before storage or egress, enforces hard `IgnorePaths`, stitches parent/sub-agent session trees, pins `TRUSTED_USER_INTENT`, detects Lethal Trifecta chains and invisible-Unicode Rules File Backdoors, and caps slices at ~8k tokens (Perplexity Guardian's empirical `0.7353` AUPRC peak band).
4. **All 4 Perplexity Guardian 1 Decider Modes (`$0.02 / 1M` input tokens)**:
   - **Mode 1 (`nightjar gate`)**: Synchronous pre-read / pre-action hook supporting optional `mode: "web_grounding"` and up to 8 base64 images (`allow | ask | block`, fail-safe `ask`).
   - **Mode 2 (`alert_triage_v1`)**: Calibrated alert triage on Numbat findings with fail-safe escalation on critical floors.
   - **Mode 3 (Liberal Multi-Lens Live + `nightjar audit`)**: Liberally scores every active session by default using fixed, versioned branched-attention lenses (`baseline_agent_v1`, `mcp_skills_persistence_v1`, `supply_chain_diff_v1`, `credential_cloud_egress_v1`), plus pre-redacted overnight `gleaner --batch` sweeps.
   - **Mode 4 (`nightjar tune`)**: Thin Gleaner adapter for detector comparison and `canary: "open-prs"` Numbat YAML rule replay.
5. **Perplexity Agent API Web-Grounded Investigation (`POST /v1/agent`)**: Complements Guardian Decisions using the same `PERPLEXITY_API_KEY` — run `nightjar investigate` from CLI, trigger live web-grounded CVE/IOC/advisory checks directly inside any Cockpit alert (with multi-turn `previous_response_id` follow-ups and verified `search_results` citations), or swap L2/L3 triage to `--triage perplexity-agent` in Prong 2 / Muse-free environments.
6. **Verified Numbat + Gleaner Auto-Updater (`nightjar update`)**: Keeps Numbat and Gleaner up to date via HTTPS host-allowlisted downloads, dual SHA-256 verification (`checksums.txt` + GitHub immutable asset `digest`), safe symlink/traversal-free extraction, pre-swap `--version` smoke-testing, `.prev` rollback backups, pinned 40-char commit `cargo install --locked` for Gleaner (automatically switching to prebuilt releases when published), optional `numbat hook install` + `TamperMonitor.Rebaseline()`, background `--auto-update=check|auto|off` scheduling, and SQLite audit logging.
7. **Authoritative Verdict Floor & Swappable Prong 2 Seams**: Deterministic severity floors that downstream LLMs cannot downgrade, automatic L1/L2 disagreement escalation, and clean Go interfaces (`IngestSource`, `store.Store`, `decider.Client`, `triage.Runner`, `sink.AlertSink`) so Prong 2 client deployments can replace Triage and Cockpit modules without touching core invariants.

## Quickstart

### 1. Run the Full End-to-End Local Demo (One Command, Zero Setup)

Boots the complete Nightjar system inside an isolated temporary sandbox (never touches your real `~/.numbat` or `~/.nightjar` data) and opens the live Cockpit at `http://127.0.0.1:7744`:

```bash
make demo
```

Inside the demo you get:
- Real Numbat 0.5.0 telemetry stream + SQLite WAL store + 12-agent SHA-256 tamper monitor
- Real 4-mode Guardian scoring + Perplexity Agent API `/v1/agent` investigation (built-in local emulators by default, or pass `--live-api` with `PERPLEXITY_API_KEY` for live Perplexity Guardian + Agent API)
- Real Muse Ember/Wonder triage pipeline (reproducing an indirect prompt-injection L2 hijack, locked verdict floor, URL stripping, and automatic L3 Wonder escalation — or pass `--live-muse` to invoke local `muse exec`, or `--triage-backend perplexity-agent` to use web-grounded Perplexity Agent API triage)
- Interactive Mode 1 Pre-Action Gate Sandbox, inline Web-Grounded Alert Investigation panel, live Demo Attack Injection buttons (including real on-disk `.claude/settings.json` hook tamper), and a live 5-suite Purple-Team Proof tab

### 2. Run Live Protection & Web-Grounded Investigation on Your Machine

Create one API key in the Perplexity API Console (`https://console.perplexity.ai`) and export it in your terminal (never commit or paste keys):

```bash
make doctor                                     # Check Numbat, PERPLEXITY_API_KEY, Decider for Mac, Muse, OMP, Gleaner, Tern, and 12 agents
export PERPLEXITY_API_KEY="pplx-..."            # Single key powers both Guardian (/v1/decisions) and Agent API (/v1/agent)
./bin/nightjar investigate --effort fast "Summarize OWASP ASI01 agent goal hijack mitigations"
make up                                         # Starts live watcher + tamper guard + Cockpit at http://127.0.0.1:7744
```

(Legacy `PPLX_API_KEY` is still honored as a fallback; on Apple Silicon Macs, Perplexity's local Decider for Mac at `http://127.0.0.1:8080/v1/decisions` also works for Mode 1-4 Decisions with no API key via `NIGHTJAR_DECIDER_URL=http://127.0.0.1:8080`.)

### 3. Compact Agent & Tern Integration (~20 Tokens)

Any agent (OMP, Muse, Claude Code, Codex) can check live posture without regenerating a UI:

```bash
./bin/nightjar show
```

To install the native Tern 1.0.5 Luau plugin (quiet status footer + `nightjar` command lens), copy `plugins/tern-nightjar` into `~/.config/tern/plugins/nightjar`.

## Subcommands

- `nightjar demo` — Full isolated end-to-end demo (real pipeline + 4-mode Guardian + Agent API + Muse L2/L3 + live Cockpit at `127.0.0.1:7744`). Supports `--live-api`, `--live-muse`, and `--triage-backend perplexity-agent`.
- `nightjar up` — One-command live protection (Numbat watcher + 12-agent SHA-256 tamper guard + Guardian + Agent API + Muse + live Cockpit).
- `nightjar cockpit` — Serve the embedded loopback Cockpit UI (`127.0.0.1:7744`) over an existing SQLite DB.
- `nightjar doctor` — Audit local environment health (Numbat, custom rules, `PERPLEXITY_API_KEY`, Decider for Mac, Muse, OMP, Gleaner, Tern, and 12-agent configs).
- `nightjar show` — Print a ~20-token posture brief + Cockpit URL for AI agents and Tern.
- `nightjar investigate` — Web-grounded security investigation via Perplexity Agent API (`POST /v1/agent`) with `--effort`, `--model`, `--alert-id`, `--prev-id`, `--zdr`, and `--json`.
- `nightjar update` — Check (`--check`) or install SHA-256-verified Numbat and Gleaner updates (`--tool all|numbat|gleaner`, `--refresh-hooks`, `--install-dir`, `--dry-run`, `--json`). Also runs periodically inside `nightjar up` / `nightjar watch` via `--auto-update=check|auto|off` and `--update-interval=24h`.
- `nightjar watch` — Tail Numbat telemetry with liberal all-session 8k Guardian scoring and auto-discovered multi-agent tamper monitoring (`--cockpit` optional).
- `nightjar scan <path>` — One-shot scan of an NDJSON file or directory.
- `nightjar gate` — Guardian Mode 1 synchronous pre-read / pre-action hook gate.
- `nightjar audit` — Guardian Mode 3 pre-redacted overnight batch sweep via Gleaner.
- `nightjar tune` — Guardian Mode 4 detector comparison and canary PR replay via Gleaner.
- `nightjar agents` — List all 12 supported AI agent families and discovered local tamper targets.
- `nightjar status` / `alerts` / `inspect <session>` — Coverage, Guardian spend, triggered lenses, and triage inspection.
- `nightjar purple` — Run the 5-suite offline purple-team pentest harness (`TP=30/30, FP=0/100`, 6/6 evasion & tamper vectors, 0/8 canary leaks).

## Documentation & Archive

- Visual Owner's Guide (HTML + PDF with Excalidraw architecture diagrams): `docs/nightjar-owners-guide.html` and `docs/nightjar-owners-guide.pdf`.
- Native Tern 1.0.5 Luau plugin: `plugins/tern-nightjar/` (`plugin.toml` + `init.lua`).
- Original Phase 1 multi-service enterprise scaffold is preserved intact on git branch `archive/phase1-enterprise-infra` and tag `phase1-enterprise-infra-archive`.
