# Nightjar

Local-first AI agent security protection. One static Go binary, embedded WAL SQLite, zero Docker, zero cloud infrastructure required.

## Pipeline (Prong 1)

1. **Ingest**: Tails `~/.numbat/records.ndjson` with inode/offset checkpointing and log-truncation tamper detection.
2. **Local Threat Hunts**: 5 stateful cross-session behavioral hunts (`cross_session_secret_egress`, `mcp_tool_poisoning`, `agent_config_tamper`, `stealthy_exfil`, `prompt_injection_chain`) plus SHA-256 hook-config tamper monitoring.
3. **Mandatory Redaction**: Scrubs credentials, private keys, tokens, and base64-encoded secrets with session-scoped deterministic aliasing before anything leaves the host, and enforces operator `IgnorePaths`.
4. **L1 Guardian Decider**: Direct Go `/v1/decisions` client with SQLite content-hash caching, probability validation, retries, and hourly/daily spend circuit breakers.
5. **Authoritative Verdict Floor**: Deterministic severity floors that L2 triage cannot downgrade, with automatic `triage_disagreement` detection.
6. **L2 / L3 Triage**: Sandboxed, tool-disabled, `--no-session-log` headless triage via Muse Code (`muse-ember-1.1` for L2, `muse-wonder-1.0` for L3) or OMP fallback, with randomized nonce delimiters, strict JSON schema validation, and URL/markdown stripping.

## Quickstart

```bash
make build
make purple
./bin/nightjar scan --db :memory: --events-only testdata/numbat
./bin/nightjar watch
```

## Subcommands

- `nightjar watch` — Continuously protect this host by tailing Numbat telemetry.
- `nightjar scan <path>` — One-shot scan of an NDJSON file or directory.
- `nightjar status` — Capture/scoring coverage, Guardian spend, and tamper counts.
- `nightjar alerts` — List alerts from the local SQLite ledger.
- `nightjar inspect <session_key>` — Inspect redacted timeline, hunts, and triage reports.
- `nightjar purple` — Run the 5-suite offline purple-team pentest harness.

## Archive Note

The original Phase 1 multi-service enterprise scaffold (Kafka, Postgres, ClickHouse, OpenAPI console) is preserved intact on git branch `archive/phase1-t1.4-raw-archive` and annotated tag `archive/phase1-enterprise-infra`. Prong 1 keeps clean interface seams (`IngestSource`, `Store`, `DeciderClient`, `Runner`, `AlertSink`) so Prong 2 client deployments can swap backends without rewriting detection, redaction, or triage.
