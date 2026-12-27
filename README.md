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
5. **Authoritative Verdict Floor & Swappable Prong 2 Seams**: Deterministic severity floors that downstream LLMs cannot downgrade, automatic L1/L2 disagreement escalation, and clean Go interfaces (`IngestSource`, `store.Store`, `decider.Client`, `triage.Runner`, `sink.AlertSink`) so Prong 2 client deployments can replace Triage and Cockpit modules without touching core invariants.

## Quickstart

```bash
make build
make purple
./bin/nightjar agents
./bin/nightjar scan --db :memory: --events-only testdata/numbat
./bin/nightjar watch
```

## Subcommands

- `nightjar watch` — Tail Numbat telemetry with liberal all-session 8k Guardian scoring and auto-discovered multi-agent tamper monitoring.
- `nightjar scan <path>` — One-shot scan of an NDJSON file or directory.
- `nightjar gate` — Guardian Mode 1 synchronous pre-read / pre-action hook gate.
- `nightjar audit` — Guardian Mode 3 pre-redacted overnight batch sweep via Gleaner.
- `nightjar tune` — Guardian Mode 4 detector comparison and canary PR replay via Gleaner.
- `nightjar agents` — List all 12 supported AI agent families and discovered local tamper targets.
- `nightjar status` / `alerts` / `inspect <session>` — Coverage, Guardian spend, triggered lenses, and triage inspection.
- `nightjar purple` — Run the 5-suite offline purple-team pentest harness (`TP=30/30, FP=0/100`, 6/6 evasion & tamper vectors, 0/8 canary leaks).

## Documentation & Archive

- Visual Owner's Guide (HTML + PDF with Excalidraw architecture diagrams): `docs/nightjar-owners-guide.html` and `docs/nightjar-owners-guide.pdf`.
- Original Phase 1 multi-service enterprise scaffold is preserved intact on git branch `archive/phase1-t1.4-raw-archive` and tag `archive/phase1-enterprise-infra`.
