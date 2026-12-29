# Nightjar Documentation

Current guides describe the shipped single-binary, local-first Go + embedded WAL SQLite orchestrator on `main`. Historical records from the earlier multi-service Phase 1 enterprise scaffold are preserved separately under `archive/phase1/`.

## Current Guides

- [Getting Started](getting-started.md) — prerequisites, `make demo`, macOS Keychain / `PERPLEXITY_API_KEY` / Decider for Mac / `SSL_CERT_FILE`, Numbat CLI + custom YAML rules, live `make up`, Cockpit tour, and the Tern plugin.
- [Architecture](architecture.md) — hybrid thin-orchestrator design, 5 stateful hunts, 8k-token threat envelope, 4 Guardian modes and 6 fixed lenses (`nj-lenses-v2`), authoritative verdict floors, selective L3 ACH triage, Perplexity Agent API integration, and the 5 enterprise swap seams.
- [CLI & Configuration](cli-and-config.md) — complete reference for all 17 subcommands, flags, environment variables, local state & `flock` locking, Muse runner caps, SHA-256 auto-updater invariants, Cockpit HTTP/SSE routes, and Makefile targets.
- [Security & Testing](security-and-testing.md) — privacy boundary, 11 secret redaction classes + base64 second pass, ZDR vs. Batch API constraints, prompt-injection hardening, the offline 5-suite purple-team harness, and GitHub Actions CI.

## Visual Owner's Guide

- [Owner's Guide (HTML)](nightjar-owners-guide.html) — illustrated architecture walkthrough with Excalidraw diagrams.
- [Owner's Guide (PDF)](nightjar-owners-guide.pdf) — print-ready version of the Owner's Guide.

## Design Specifications

- [Cockpit Design Spec](cockpit-design-spec.md) — unified UI specification and audit for the embedded monochrome Apple HIG Cockpit (`127.0.0.1:7744`).

## Archived Phase 1 Records

- [Phase 1 Archive](archive/phase1/README.md) — original multi-service enterprise specs, progress log, service docs, T1.3 diagrams, and ADRs `0001`–`0014` corresponding to branch `archive/phase1-enterprise-infra` and tag `phase1-enterprise-infra-archive`.
