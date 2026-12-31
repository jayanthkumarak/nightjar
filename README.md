# Nightjar

AI coding and autonomous agents now run with real credentials, real files, and outbound network tools. A prompt injection in a repository file, a poisoned MCP tool response, a hidden-Unicode rules-file backdoor, or a silently disabled hook can turn a developer's assistant into an exfiltration channel.

**Nightjar** is a thin, local-first security orchestrator that watches AI agent activity on your workstation — one static Go binary (Apache-2.0), an embedded WAL-mode SQLite database, zero Docker, and zero cloud infrastructure required. Fresh installs run with `--triage off` (zero mandatory accounts); Guardian L1 and modular L2/L3 analysts are opt-in. **macOS & Linux: GA · Windows: Preview.**

## How it works

```mermaid
flowchart TD
    Agents["12 AI Agent Families<br/>(Claude Code, Codex, Cursor, Windsurf, Copilot, OMP, Muse, …)"] --> Numbat["Numbat CLI (v0.3.0+)<br/>0.5.0-schema NDJSON · built-in CEL + 4 custom YAML rules"]
    Agents --> Tamper["SHA-256 Tamper Monitor<br/>auto-discovered agent configs & hooks"]
    Numbat --> Redact["Mandatory Secret Redactor + Hard IgnorePaths<br/>11 pattern classes + base64 decode · session aliases"]
    Tamper --> Redact
    Redact --> Slice["~8k-Token Threat Envelope + 5 Stateful Hunts<br/>TRUSTED_USER_INTENT · Lethal Trifecta · Hidden Unicode"]
    Slice --> Guardian["Perplexity Guardian 1 Decider<br/>4 operational modes · 6 fixed lenses (nj-lenses-v2)"]
    Guardian --> Floor["Authoritative Verdict Floor<br/>downstream LLMs cannot downgrade severity"]
    Floor --> Triage["Selective L2 / L3 Triage<br/>Muse Ember/Wonder (ACH) · OMP · Perplexity Agent API"]
    Triage --> Cockpit["Monochrome Loopback Cockpit<br/>http://127.0.0.1:7744 (JSON + SSE)"]
    Triage --> Sinks["Local Sinks<br/>SQLite WAL · JSONL · macOS Notify · Tern plugin"]
```

1. **Collect & watch for tampering.** Numbat streams normalized agent telemetry (`~/.numbat/records.ndjson`, schema `0.5.0`) with inode/offset checkpointing and log-truncation detection, while Nightjar continuously SHA-256 hashes installed hook, MCP, and rules files across all 12 agent families.
2. **Scrub before external analysis.** Credential-pattern and base64 inspection replace detected literals with session-scoped aliases (`[REDACTED:AWS_KEY_1]`); operator `IgnorePaths` filter matching evidence. The local database stores incoming fields as received, so protect it as sensitive data. Pattern-based redaction is not a guarantee that every secret is detected.
3. **Slice to the empirical accuracy peak.** Related parent and sub-agent sessions are stitched into session trees, evaluated by 5 stateful cross-session hunts, pinned with `TRUSTED_USER_INTENT`, and capped at ~8,000 tokens (`28,000` chars) — Guardian 1 Decider's measured peak band (`0.7353` AUPRC at 8k vs `0.5943` at 64k).
4. **Score across all 4 Guardian modes.** Six immutable, versioned branched-attention lenses (`nj-lenses-v2`) power Mode 1 pre-action gating, Mode 2 alert triage, Mode 3 liberal multi-lens live + overnight batch audits, and Mode 4 closed-loop rule tuning.
5. **Lock the floor, escalate selectively.** Deterministic severity floors prevent prompt-injected L2 models from dismissing real compromises. Benign Guardian + L2 consensus avoids noisy wakeups; genuine L1/L2 disagreements, elevated `needs_review` cases, and corroborated critical breaches auto-escalate to an isolated L3 case workspace running an Analysis of Competing Hypotheses (ACH) playbook.
6. **Investigate and operate locally.** Alert headlines, optional Perplexity Agent API (`POST /v1/agent`) investigations, Mode 1 gate testing, tool updates, and the offline 5-suite purple-team harness run from the loopback Cockpit (`http://127.0.0.1:7744`) or CLI.

## 60-second quickstart

### 0. Install a verified release binary or use the AI-agent prompt

- **macOS / Linux (GA):** [`scripts/install.sh`](scripts/install.sh) (verifies SHA-256 + `gh` attestation, smoke-tests before swap, zero `sudo`)
- **Windows (Preview):** [`scripts/install.ps1`](scripts/install.ps1)
- **AI-Agent-Native Deploy:** copy [`docs/agent-install-prompt.md`](docs/agent-install-prompt.md) (or open [`site/index.html`](site/index.html)) — explicit consent gates, zero secrets in chat.
- **Initialize local config:** `nightjar init --non-interactive --triage off` writes `~/.nightjar/config.yaml` (`0600`, rejects plaintext API keys).

### 1. Run the isolated demo (zero setup, touches nothing on disk)

```bash
make demo
```

Boots the full pipeline inside a temporary sandbox with built-in Guardian and Agent API emulators and opens the live Cockpit at `http://127.0.0.1:7744`. Real `~/.numbat` and `~/.nightjar` files are never touched. Use the demo ribbon to trigger live attacks — including an on-disk `.claude/settings.json` hook tamper and an L2 prompt-hijack attempt — or pass `--live-api`, `--live-muse`, or `--triage-backend perplexity-agent`.

### 2. Start live workstation protection

```bash
make doctor
```

Configure a key from the [Perplexity API Console](https://console.perplexity.ai) using **macOS Keychain** (recommended) or an environment variable (resolution order: `PERPLEXITY_API_KEY` → `PPLX_API_KEY` → macOS Keychain):

```bash
# Recommended on macOS (prompts for secret; picked up automatically within 60s)
security add-generic-password -U -a "$USER" -s "nightjar.perplexity.api_key" -w

# Alternative: environment variable (Linux or macOS)
export PERPLEXITY_API_KEY="pplx-..."
```

On Apple Silicon Macs you can also point Nightjar at Perplexity's local Decider for Mac (`export NIGHTJAR_DECIDER_URL=http://127.0.0.1:8080`) for zero-cost local Mode 1–4 Decisions without an API key. Then start live protection:

```bash
make up
```

### 3. Check posture from any AI agent or Tern (~20 tokens)

```bash
./bin/nightjar show
```

Prints a compact status line plus the Cockpit URL for OMP, Muse, Claude Code, Codex, and the native Tern terminal plugin (`plugins/tern-nightjar/`). See [`docs/getting-started.md`](docs/getting-started.md) for full setup, custom Numbat YAML rules, `SSL_CERT_FILE`, and Tern installation.

## Key capabilities

- **12 built-in agent profiles:** Claude Code, OpenAI Codex CLI, Cursor, Windsurf, GitHub Copilot, OMP / Pi, Muse Code, OpenCode, Cline / Roo Code, Amazon Q Developer, Aider, and Hermes / OpenClaw / generic MCP agents — with automatic config discovery (`nightjar agents`) and four custom Numbat CEL rules in [`policy/rules/`](policy/rules/).
- **Privacy controls:** Secret-pattern and base64 inspection, `IgnorePaths`, and ZDR-aware processing (ZDR/`--triage-offline` forces openai-compat triage loopback-only; it does not enforce retention on the `muse`/`omp` subprocesses). The local database may contain sensitive source fields; redaction is not exhaustive.
- **4-mode Guardian + web-grounded Agent API:** Fast L1 scoring at `$0.02 / 1M` input tokens (`guardian-1-decider`) paired with live citation-backed CVE/IOC investigation (`nightjar investigate` and inline Cockpit drawer via `POST /v1/agent`).
- **Hardened triage & process controls:** Non-overridable severity floors, 128-bit nonce framing, strict JSON schema + URL stripping, Muse runner caps (`2` concurrent / `200` per day), and an exclusive single-instance `flock` (`~/.nightjar/nightjar.lock`).
- **Toolchain updater:** Numbat release archives are checksum-verified; Gleaner is built with Cargo from a pinned commit. Each tool uses its supported smoke-test interface. Hook refresh is optional.
- **Offline purple-team proof:** `make purple` runs 5 adversarial suites (`TP=30/30, FP=0/100`, `6/6` evasion/tamper vectors, `0/8` canary leaks, L2 hijack defense, and `5,000`-event flood/recovery) in under a second with zero network calls.
- **Swappable enterprise seams:** `hunt.IngestSource`, `store.Store`, `decider.Client`, `triage.Runner`, and `sink.AlertSink` isolate workstation defaults from fleet/SIEM backends.

## CLI overview

All 17 subcommands (`./bin/nightjar <command>`):

| Group | Command | Purpose |
| --- | --- | --- |
| **Run** | `demo` | Isolated end-to-end sandbox demo with built-in emulators and live Cockpit |
| **Run** | `up` | Live local protection: Numbat watcher, tamper guard, triage, and Cockpit |
| **Run** | `cockpit` | Serve the loopback Cockpit UI and JSON/SSE API over an existing SQLite DB |
| **Run** | `watch` | Tail `~/.numbat/records.ndjson` with liberal all-session Guardian scoring; `--triage` defaults to `off` (override via `~/.nightjar/config.yaml` or `--l2-provider`/`--l3-provider`), `--triage-offline` forces openai-compat loopback-only |
| **Setup** | `init` | Write non-destructive `~/.nightjar/config.yaml` (`0600`, rejects plaintext API keys) |
| **Meta** | `version` | Print binary version and `goos/goarch` |
| **Run** | `scan` | One-shot scan of a Numbat NDJSON file or directory |
| **Inspect** | `doctor` | Audit Numbat, custom YAML rules, API key / Keychain, local Decider, tools, and 12 agents |
| **Inspect** | `show` | Print a ~20-token posture brief + Cockpit URL for AI agents and Tern |
| **Inspect** | `status` | Show event/session coverage, Guardian spend, and tamper counts |
| **Inspect** | `alerts` | List recent alerts from the local SQLite ledger |
| **Inspect** | `inspect` | Inspect a session's redacted timeline, triggered lenses, and L2/L3 triage |
| **Inspect** | `agents` | List all 12 built-in agent profiles and auto-discovered tamper targets |
| **Investigate** | `investigate` | Run web-grounded threat lookups via Perplexity Agent API (`POST /v1/agent`) |
| **Guardian** | `gate` | Mode 1 synchronous pre-read / pre-action hook gate (`allow \| ask \| block`) |
| **Guardian** | `audit` | Mode 3 pre-redacted overnight batch sweep via Gleaner |
| **Guardian** | `tune` | Compare Numbat rules through Gleaner; optionally replay approved open PRs |
| **Maintain** | `update` | Check or install Numbat releases and the pinned Gleaner source build |
| **Verify** | `purple` | Run the 5-suite offline purple-team self-test harness |

Full flag tables, environment variables, storage paths, and Cockpit routes: [`docs/cli-and-config.md`](docs/cli-and-config.md).

## Documentation

- [Documentation Index](docs/README.md) — map of active guides, specs, and archived Phase 1 records
- [Getting Started](docs/getting-started.md) — prerequisites, `make demo`, Keychain / Decider for Mac / `SSL_CERT_FILE`, Numbat rules, and Tern plugin
- [Architecture](docs/architecture.md) — hybrid thin orchestrator, 5 hunts, 8k threat envelope, 6 fixed lenses, verdict floors, ACH L3 triage, and swap seams
- [CLI & Configuration](docs/cli-and-config.md) — all 17 subcommands, flags, environment variables, auto-updater invariants, and Cockpit HTTP/SSE API
- [Security & Testing](docs/security-and-testing.md) — privacy boundary, 11 secret redaction classes, ZDR vs. Batch API, purple-team harness, and CI
- Visual Owner's Guide: [HTML](docs/nightjar-owners-guide.html) · [PDF](docs/nightjar-owners-guide.pdf)
- Launch page & AI-agent prompt: [`site/index.html`](site/index.html) · [`docs/agent-install-prompt.md`](docs/agent-install-prompt.md)
- Roadmap: [`docs/roadmap-v1.0.md`](docs/roadmap-v1.0.md) · Capsem v1.5 Assessment: [`docs/capsem-compatibility-assessment-2026-12-30.md`](docs/capsem-compatibility-assessment-2026-12-30.md)
- License: [Apache License 2.0](LICENSE) · Native Tern 1.0.5 Luau plugin: [`plugins/tern-nightjar/`](plugins/tern-nightjar/)

## Archive

Nightjar's original Phase 1 multi-service enterprise scaffold (Kafka/Redpanda, ClickHouse, PostgreSQL, Redis, Docker Compose) is preserved intact under [`docs/archive/phase1/`](docs/archive/phase1/), on git branch `archive/phase1-enterprise-infra`, and at tag `phase1-enterprise-infra-archive`.
