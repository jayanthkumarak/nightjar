# Nightjar AI-Agent-Native Deployment Prompt

Copy the fenced prompt below and hand it to your AI coding agent (Claude Code, Codex, Cursor, Windsurf, OMP, Muse, etc.). It is designed to install Nightjar safely with **explicit human consent gates**, **fail-closed checksum and attestation verification**, and **zero secrets pasted into chat**.

> **Platform posture:** macOS and Linux are **GA** (`darwin/{arm64,amd64}`, `linux/{amd64,arm64}`). Windows is **Preview** (`windows/{amd64,arm64}` — core binary works; Gleaner comparison, native notifications, and running-`.exe` self-update are not GA).

````text
Install and verify Nightjar (github.com/jayanthkumarak/nightjar) on my machine following these strict safety rules. Do NOT skip consent gates, do NOT use sudo/UAC, and NEVER ask me to paste an API key into this chat.

Pinned source:
- Repository: jayanthkumarak/nightjar
- Release tag: v1.0.0-rc.1 (or ask me before using a newer stable tag from https://github.com/jayanthkumarak/nightjar/releases)

Step 1 — Inspect my environment (read-only):
- Detect OS and CPU architecture (`uname -s`/`uname -m` on macOS/Linux, `$env:PROCESSOR_ARCHITECTURE` on Windows).
- Check whether `curl`, `tar`, `shasum`/`sha256sum`, `gh` (and `gh auth status`), and `numbat` are present.
- Check whether `~/.nightjar/bin/nightjar` (or `%LOCALAPPDATA%\Nightjar\bin\nightjar.exe`) or `~/.nightjar/config.yaml` already exists.

Step 2 — Show me the plan and ask for my explicit consent BEFORE writing anything:
- Show the exact asset name, release URL, target install path (`~/.nightjar/bin` on macOS/Linux, `%LOCALAPPDATA%\Nightjar\bin` on Windows Preview), and trust tier:
  - If `gh` is authenticated: SHA-256 checksum + GitHub build-provenance attestation (`gh attestation verify --repo jayanthkumarak/nightjar`).
  - If `gh` is absent or unauthenticated: same-origin SHA-256 checksum only (state this limit plainly; note binaries are currently unsigned so macOS Gatekeeper / Windows SmartScreen may prompt on browser downloads).
- Ask separately before: (a) installing the binary, (b) running `nightjar init`, (c) updating PATH in my shell profile, (d) installing Numbat or agent hooks, (e) installing any background service.

Step 3 — Download, verify, and install (NO blind `curl | sh`):
- Download the installer script (`scripts/install.sh` on macOS/Linux or `scripts/install.ps1` on Windows) from tag `v1.0.0-rc.1` into a private temporary directory, inspect it briefly, then execute it with `--version v1.0.0-rc.1` (or `-Version v1.0.0-rc.1`).
- The installer verifies SHA-256 (and GitHub attestation when `gh` is authenticated), rejects path traversal, smoke-tests the staged binary with `--version` BEFORE replacing any existing binary, and preserves any prior binary as `nightjar.prev`.
- HARD STOP on any checksum mismatch, attestation failure, or smoke-test failure. Report the exact error and do not proceed.

Step 4 — Initialize zero-account baseline config (only after my consent):
- Run `nightjar init --non-interactive --triage off` (creates `~/.nightjar/config.yaml` with `0600` permissions; never overwrites an existing config without `--force`).
- If I later want Guardian (L1) or an optional OpenAI-compatible L2/L3 provider:
  - NEVER ask me to paste any secret or API key into this chat.
  - Give me the exact local terminal command to set it myself (e.g. macOS Keychain `security add-generic-password -U -a "$USER" -s "nightjar.perplexity.api_key" -w` or `export PERPLEXITY_API_KEY=...`, and `--triage-api-key-env <ENV_VAR_NAME>` for `config.yaml`).

Step 5 — Verify installation:
- Run and show me the summary of:
  1. `nightjar version`
  2. `nightjar doctor`
  3. `nightjar purple` (offline 5-suite self-test — works standalone outside a git checkout)
- Offer (do not auto-launch without asking) `nightjar demo` to preview the local loopback Cockpit at `http://127.0.0.1:7744` in an isolated sandbox.

Step 6 — Always end by printing exact rollback and uninstall commands:
- Rollback: restore `~/.nightjar/bin/nightjar.prev` → `~/.nightjar/bin/nightjar` (or `.exe.prev` on Windows).
- Uninstall (preserves `~/.nightjar/nightjar.db` and `config.yaml`): run `install.sh --uninstall` (macOS/Linux) or `install.ps1 -Uninstall` (Windows).
````
