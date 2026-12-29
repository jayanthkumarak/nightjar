# Archived Phase 1 Enterprise Documentation

> **Historical record only.** The documents in this directory describe Nightjar's original Phase 1 multi-service enterprise architecture (Kafka/Redpanda, ClickHouse, PostgreSQL, Redis, Docker Compose, and separate `cmd/*` services).

The full Phase 1 enterprise codebase is preserved intact on git branch [`archive/phase1-enterprise-infra`](../../../tree/archive/phase1-enterprise-infra) and git tag `phase1-enterprise-infra-archive`.

The active `main` branch ships the single-binary, local-first Go + embedded WAL SQLite orchestrator. Start with the current documentation:

- [Repository README](../../../README.md)
- [Current Documentation Index](../../README.md)
- [Architecture](../../architecture.md)

## Contents

- `PRODUCT_SPEC.md` — Original Phase 1 product specification
- `PROGRESS.md` — Phase 1 milestone log (through PR #13)
- `ingest-gateway.md`, `device-registry.md`, `normalizer.md` — Phase 1 service docs
- `design/` — T1.1 device registry and T1.2 ingest gateway design docs
- `architecture/` — T1.3 Excalidraw architecture diagram (`nightjar-t1.3.svg` / `.excalidraw`)
- `adr/` — Architecture Decision Records `0001`–`0014`
