# ADR 0006: Local stack object storage is Silo, not MinIO; exact image pins

Status: accepted for T0.3 (2026-12-17). The four decision questions were
put to the user with recommendations; the round timed out unanswered
while the user had said to start the work, so the recommended defaults
below were taken. Override any of them and this ADR gets superseded.

## Context

T0.3 requires a local compose stack with MinIO. Upstream checks on
2026-12-17 found that MinIO community images no longer exist:
`hub.docker.com/v2/repositories/minio/minio` returns "object not
found", Quay refuses anonymous pulls, and the project is archived
(corroborated by https://exe.dev/deploy/minio and
https://silo.pgsty.com/compatibility/migration/, which documents
replacing `minio/minio` with `docker.io/pgsty/silo`, keeping the
service name `minio`, the `server /data --console-address ":9001"`
command, `MINIO_ROOT_USER`/`MINIO_ROOT_PASSWORD` env, and a
`silo healthcheck ready` probe). The dev machine has no Docker
installed, so the 90s acceptance must be proven on the GitHub
ubuntu runner (as T0.2 proved the Linux half of T0.1). ClickHouse
native protocol and the MinIO/S3 API both default to port 9000.

## Decision

- The `minio` compose service runs Silo:
  `docker.io/pgsty/silo:RELEASE.2026-12-16T00-00-00Z` (tag verified
  active on Docker Hub, digest `sha256:e4c99e23...`). Local dev only;
  production/self-hosted object storage is revisited before Phase 6
  (the spec's deployment table lists MinIO as the self-hosted
  alternative, which is now stale).
- Exact image tags for every service, verified 2026-12-17:
  `redpandadata/redpanda:v26.1.22`, `postgres:16-alpine`,
  `clickhouse/clickhouse-server:26.9.59-alpine`, `redis:7-alpine`,
  `axllent/mailpit:v1.34.1`. Recorded in `versions.yaml` under
  `local_stack`. Dependabot's docker ecosystem proposes bumps.
- Redpanda runs the documented single-node pattern (dual
  internal/external Kafka listeners; upstream:
  https://www.redpanda.com/blog/real-time-cdc-my-sql and
  https://docs.redpanda.com/streaming/24.2/console/_attachments/docker-compose.yml),
  external listener container port 19092 published as host 9092.
- Host ports stay canonical except MinIO/Silo: API host 9100,
  console host 9101 (ClickHouse keeps native host 9000). Inside the
  compose network all container ports are canonical.
- `make up` is `docker compose ... up -d --wait --wait-timeout 90`;
  `make down` is `down -v`. A CI `local-stack` job runs both on
  every PR and asserts the `nightjar-dev_` volumes are gone.
- All credentials in the compose file are local-development only.

## Consequences

Later tasks keep addressing object storage as `minio:9000` inside
compose networks, unchanged from the spec. Anyone following the spec
literally (`image: minio/minio`) will fail to pull; this ADR is the
pointer. Silo is an unofficial fork (AGPL): acceptable for a dev
stack, not a production endorsement. The 90s budget bounds the
healthy-wait after containers start (`--wait-timeout`); first-time
image pulls on a cold machine can take longer than that and are
outside the budget's meaning — CI measures the same way.
