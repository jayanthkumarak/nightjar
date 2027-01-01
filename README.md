# Nightjar

**Local-first security monitoring for AI coding agents.**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
![Platforms: macOS & Linux GA · Windows Preview](https://img.shields.io/badge/Platforms-macOS_%26_Linux_GA_%C2%B7_Windows_Preview-2ea44f)
![Single Go Binary · Zero Cloud Required](https://img.shields.io/badge/Runtime-Single_Go_Binary-555555)

AI coding agents read your files, hold your credentials, run shell commands, and install tools. A hidden prompt injection in a repo file, a tampered MCP config, or a silently disabled hook can turn an assistant into a data-exfiltration path.

**Nightjar** is a single static binary that runs quietly on your laptop with an embedded database and a local browser dashboard (**Cockpit** at `http://127.0.0.1:7744`). No Docker, no cloud account, and no paid subscription required to start.

---

## How it works

```mermaid
flowchart LR
    A["AI Coding Agents<br/>Claude · Codex · Cursor · Maki · 13 families"] --> B["Local Watch & Redact<br/>Numbat rules · tamper check · secret scrub"]
    B --> C["Verdict & Optional Triage<br/>Locked severity floor · modular L1/L2/L3"]
    C --> D["Local Cockpit<br/>http://127.0.0.1:7744 · decision timeline"]
```

1. **Watch locally:** Reads normalized agent activity (via [Numbat](https://github.com/perplexityai/numbat)) and continuously checks your agent configs, hooks, and MCP manifests for unexpected edits.
2. **Protect privacy first:** Scrubs detected secrets and filters out directories you mark in `IgnorePaths` before any optional external model sees evidence.
3. **Lock the floor:** Deterministic rules and cross-session hunts set a minimum severity floor that downstream AI models can explain or escalate — never silently dismiss.
4. **Review in one calm view:** Every alert shows a chronological decision timeline in your local loopback Cockpit, with optional web-grounded investigation and one-click feedback. The **Activity** tab lists every session Nightjar has seen — searchable by prompt, command, file, or workspace — so quiet sessions are as inspectable as alerted ones.

---

## Get started in 60 seconds

### Option 1 — Ask your AI coding agent to install it

Copy the scoped prompt from **[`docs/agent-install-prompt.md`](docs/agent-install-prompt.md)** (or open **[`site/index.html`](site/index.html)**) and paste it into Claude Code, Codex, Cursor, Windsurf, OMP, or Muse.

It enforces explicit human consent before every change, verifies SHA-256 checksums and GitHub attestations, uses zero `sudo`, and **never asks you to paste an API key into chat**.

### Option 2 — Install with the verified CLI script

**macOS & Linux (GA):**

```bash
tmp=$(mktemp -d)
curl --proto '=https' --tlsv1.2 -fsSL \
  https://raw.githubusercontent.com/jayanthkumarak/nightjar/v1.0.0-rc.1/scripts/install.sh \
  -o "$tmp/install.sh"
sh "$tmp/install.sh" --version v1.0.0-rc.1 && rm -rf "$tmp"

export PATH="$HOME/.nightjar/bin:$PATH"
nightjar init --non-interactive --triage off
nightjar doctor && nightjar purple
```

<details>
<summary>Windows PowerShell (Preview) &amp; Build from Source</summary>

**Windows PowerShell (Preview):**

```powershell
$tmp = New-Item -ItemType Directory -Path ([System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "nj-" + [guid]::NewGuid().ToString("N")))
Invoke-WebRequest -UseBasicParsing `
  https://raw.githubusercontent.com/jayanthkumarak/nightjar/v1.0.0-rc.1/scripts/install.ps1 `
  -OutFile "$tmp\install.ps1"
& "$tmp\install.ps1" -Version v1.0.0-rc.1
Remove-Item -Recurse -Force $tmp

$env:PATH = "$env:LOCALAPPDATA\Nightjar\bin;$env:PATH"
nightjar init --non-interactive --triage off
nightjar doctor
nightjar purple
```

**Build from source (requires Go 1.26+):**

```bash
git clone https://github.com/jayanthkumarak/nightjar.git
cd nightjar
make build
./bin/nightjar init --non-interactive --triage off
make doctor && make purple
```

</details>

### Option 3 — Try the zero-risk interactive demo

```bash
nightjar demo
```

Launches an isolated sandbox with built-in emulators and opens the live Cockpit at `http://127.0.0.1:7744` — your real files and configs are never touched. Trigger simulated attacks (hook tampering, secret exfiltration, and an AI triage hijack attempt) directly from the demo bar.

---

## Why Nightjar

- **Zero-account baseline:** Fresh installs default `--triage` to `off`. Local rules, 5 stateful cross-session hunts, SQLite storage, and Cockpit run completely offline at `$0`.
- **Modular AI analysis when you want it:** Optionally add Perplexity Guardian (L1, firehose-tuned defaults: 2,400 calls/hr · 20,000/day · $5/day at $0.02/1M tokens) and pick any independent L2/L3 provider (`openai-compat`, `perplexity-agent`, `muse`, `omp`) in `~/.nightjar/config.yaml`. Plaintext API keys in `config.yaml` are rejected at load time.
- **Every session browsable:** The Cockpit **Activity** tab exposes the full normalized event stream (tens of thousands of events across 1,300+ sessions on a busy laptop) with per-session prompt, command/file/network filters — alerts are only the tip of what Nightjar records.
- **Built-in self-verification:** `nightjar purple` runs 5 offline adversarial test suites (detection accuracy, evasion/tamper, prompt-injection hijack defense, secret-leak canaries, and crash recovery) in under a second with zero network calls.
- **13 AI agent families supported:** Claude Code, OpenAI Codex CLI, Cursor, Windsurf, GitHub Copilot, OMP / Pi, Muse Code, OpenCode, Cline / Roo Code, Amazon Q Developer, Aider, Hermes / OpenClaw / generic MCP agents, and **Maki** via Nightjar's native adapter — upstream Numbat 0.3.0 does not yet support Maki, so MAKI events ingest directly into Nightjar's store (live Lua bridge + at-rest session tailer) without touching `~/.numbat/records.ndjson`. See **[Maki support](docs/maki-support.md)**.
- **Honest privacy boundaries:** Pattern-based redaction and `IgnorePaths` run before external calls (all-ignored sessions alert locally only). The local SQLite database (`0600`) stores incoming telemetry fields as received and should be treated as sensitive.

---

## Everyday commands

| Command | What it does |
| --- | --- |
| `nightjar demo` | Run the isolated sandbox demo and open Cockpit |
| `nightjar init` | Create private `~/.nightjar/config.yaml` (`0600`, no raw keys) |
| `nightjar up` | Start live monitoring, tamper watch, and Cockpit |
| `nightjar doctor` | Check tools, embedded rules, credentials, and discovered agents |
| `nightjar show` | Print a compact ~20-token status line for terminals and AI agents |
| `nightjar purple` | Run the 5-suite offline purple-team self-test |
| `nightjar update` | Check or install verified Numbat and Gleaner updates |

<details>
<summary>All 20 CLI commands</summary>

| Group | Command | Purpose |
| --- | --- | --- |
| **Run** | `demo`, `up`, `watch`, `cockpit`, `scan` | Sandbox demo, live protection, headless watcher, UI server, one-shot scan |
| **Setup** | `init`, `version`, `maki` | Initialize `~/.nightjar/config.yaml`; print version and platform; install/inspect/remove/import the native MAKI adapter (see [Maki support](docs/maki-support.md)) |
| **Inspect** | `doctor`, `show`, `status`, `alerts`, `inspect`, `agents` | Health check, ~20-token brief, coverage/spend, alerts, session timeline, 13 agent profiles |
| **Investigate** | `investigate` | Optional web-grounded CVE/IOC lookups (`POST /v1/agent`) |
| **Guardian** | `gate`, `audit`, `tune` | Pre-action hook gate (`allow\|ask\|block`), Gleaner batch audit, Numbat rule comparison |
| **Maintain** | `update`, `purple` | Sensor toolchain updater and offline purple-team scorecard |

Full flag reference, environment variables, and HTTP/SSE API: **[`docs/cli-and-config.md`](docs/cli-and-config.md)**.

</details>

---

## Platform support

| Platform | Status | Notes |
| --- | --- | --- |
| **macOS** (`arm64`, `amd64`) | **GA** | Full stack: Keychain, notifications, Cockpit, standalone `purple`, optional local Decider for Mac |
| **Linux** (`amd64`, `arm64`) | **GA** | Full core stack: env credentials, Cockpit, standalone `purple`, Numbat/Gleaner updater |
| **Windows** (`amd64`, `arm64`) | **Preview** | Core binary, NTFS checkpointing, LockFileEx, Cockpit, standalone `purple`; Gleaner `tune` &amp; native notifications deferred |

---

## Documentation

| Guide | Best for |
| --- | --- |
| **[Getting Started](docs/getting-started.md)** | Step-by-step setup, Keychain / env keys, corporate CA (`SSL_CERT_FILE`), custom Numbat rules, Tern plugin |
| **[Architecture](docs/architecture.md)** | How hunts, 8k slicing, verdict floors, L2/L3 escalation, and enterprise swap seams work |
| **[CLI &amp; Configuration](docs/cli-and-config.md)** | Complete command, flag, `config.yaml`, env var, and Cockpit API reference |
| **[Maki support](docs/maki-support.md)** | Native MAKI adapter: live Lua bridge, at-rest session tailer, `nightjar maki install/status/uninstall/scan` |
| **[Security &amp; Testing](docs/security-and-testing.md)** | Privacy boundary, secret redaction, ZDR handling, purple-team suites, OpenGrep SAST &amp; CI |
| **[Owner's Guide](docs/nightjar-owners-guide.html)** ([PDF](docs/nightjar-owners-guide.pdf)) | Visual architecture walkthrough |
| **[Launch Page](site/index.html) &amp; [Agent Prompt](docs/agent-install-prompt.md)** | Copyable installer commands and AI-agent-native deploy prompt |
| **[Roadmap](docs/roadmap-v1.0.md)** | `v1.0` status and `v1.5` Capsem compatibility track ([assessment](docs/capsem-compatibility-assessment-2026-12-30.md)) |

Licensed under the **[Apache License 2.0](LICENSE)**.
