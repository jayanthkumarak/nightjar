# Ingest gateway

`POST /v1/ingest/numbat/{device_id}/{user_ref}` receives Numbat NDJSON
batches (`numbat ship`) and produces envelopes to Kafka. One organisation
per deployment; no multi-tenancy. See `docs/design/t1.2-ingest-gateway.md`
for the full design and `docs/PRODUCT_SPEC.md` for the product contract.

## Endpoint contract

`POST /v1/ingest/numbat/{device_id}/{user_ref}`

- `device_id`: server-issued device identifier (`d_` + 16 lowercase hex).
  Must match the authenticated device: the HMAC key lookup and the bearer
  token lookup both resolve to exactly this device, otherwise `401`.
- `user_ref`: opaque per-user string (salted username hash). Required,
  non-empty, at most 256 characters. Recorded verbatim in every envelope;
  no lookup is performed.
- Transport: TLS 1.2+ terminated at the load balancer. No redirects
  (Numbat never follows them).

Request headers consumed:

| Header | Meaning |
| --- | --- |
| `Content-Type: application/x-ndjson` | Required; anything else is `400`. |
| `X-Numbat-Timestamp` + `X-Numbat-Signature` | HMAC-SHA256 mode. Both required; if either is present the HMAC branch runs. Signature is `sha256=<hex>` over `<unix-seconds>.<exact-wire-body>` (compressed bytes when gzipped). Freshness window ±300 s. |
| `Authorization: Bearer <token>` | Bearer mode (lite devices). Used only when no HMAC headers are present. |
| `Content-Encoding: gzip` | Selects gzip decompression. Any other non-empty value is `400`. |

Success: `200` with `{"accepted": n, "rejected": m, "ingest_id": "<ULID>"}`,
where `n` counts envelopes produced to `raw.numbat`, `m` counts lines
routed to `dlq.ingest`, and `ingest_id` is one ULID shared by every
envelope of the batch. `200` is answered only after every envelope of the
batch is acknowledged by Kafka (`acks=all`), because `ship` advances its
checkpoint on any `2xx`.

Errors use RFC 7807 problem documents (`application/problem+json`,
`type: about:blank`):

| Status | Code | Meaning |
| --- | --- | --- |
| `400` | — | Malformed body or headers (wrong content type, bad gzip, bad user_ref). |
| `401` | — | One generic document for unknown device, bad signature, stale timestamp, missing credentials, or wrong device mode. The cause is never disclosed. |
| `403` | `device_revoked` | Device is revoked. |
| `413` | `body_too_large` | Over either size cap, with zero Kafka produces. |
| `429` | `rate_limited` | Over the rate limit, with a `Retry-After` header (seconds, minimum 1) and zero Kafka produces. |
| `503` | `kafka_unavailable` | Any Kafka produce error (including DLQ produces), so `ship` replays the whole batch. Nothing is cached in the replay cache. |

## Authentication

- **HMAC-SHA256 (full mode).** `LookupDeviceAuth` by path `device_id`:
  unknown `401`, revoked `403`, `mode != "full"` `401`. The stored secret
  is decrypted with `NJ_SECRET_ENCRYPTION_KEY` and verified in constant
  time against the raw wire body (compressed bytes when gzipped).
- **Bearer (lite mode).** `LookupDeviceAuth` by path `device_id`:
  unknown `401`, revoked `403`, `mode != "lite"` `401`. The presented
  token's SHA-256 digest (`sha256:<hex>`) is compared in constant time
  against `devices.secret_hash`. Plaintext tokens are never stored or
  logged; issuance arrives with T1.5.
- When both credential types are present, HMAC wins.
- **Redis replay cache (HMAC only).** Key
  `numbat:replay:{device_id}:{timestamp}:{signature-hex}`, value is the
  exact success JSON, TTL 10 minutes (`SET NX EX`). Checked after auth and
  before any Kafka work: a hit returns the stored body with `200` and zero
  produces (`accepted`/`rejected`/`ingest_id` are the stored values, not
  new ones). Redis errors fail open (increment
  `nightjar_ingest_redis_errors_total`, warn with `trace_id`/`device_id`,
  proceed); the T1.3 dedupe on `dedupe_key` removes duplicates admitted
  during an outage.

## Size and rate limits

- Compressed cap: 4 MiB on the request body as received (`413`, zero
  produces). Enforced with `http.MaxBytesReader` plus an explicit length
  check naming the `compressed` cap.
- Decompressed cap: 8 MiB. Gzip bodies stream through a limit reader at
  8 MiB + 1 byte; uncompressed bodies are bounded by the same cap
  (`413`, zero produces, `decompressed` counter). This is the zip-bomb
  guard: `ship` splits a `413` batch at record boundaries and retries the
  halves, so a `413` must never ingest part of the request.
- Rate limiting: in-memory deployment-wide token bucket (default 5000
  records/s, burst 20000) plus an optional bounded per-device bucket map
  (bounded at 10000 entries with simple eviction). Gated per admitted
  NDJSON line, after auth and before validation; the whole request is
  rejected `429` when the bucket empties mid-batch (partial acceptance
  would break `ship`'s "2xx means the whole request was accepted" rule).

## Validation, DLQ, and Kafka commit

- NDJSON is split on `\n`. The single trailing empty line after the final
  newline is ignored; every other line — including empty lines, invalid
  JSON, non-objects, and lines missing `schema_version`/`record_type` —
  goes to `dlq.ingest` with reason `malformed`.
- Well-shaped lines validate against the vendored schemas for `0.4.0` and
  `0.5.0` (`api/events/numbat/`). Unknown `schema_version` routes to
  `dlq.ingest` with reason `unknown_schema_version`; unknown record type
  or schema failure with `schema_invalid`. A batch in which every line is
  bad still answers `200 {"accepted": 0, "rejected": m, ...}` — a bad line
  never fails the whole batch, or `ship` would retry it forever.
- DLQ record (`dlq.ingest`, keyed by `device_id`):
  `{device_id, user_ref, ingest_id, received_at, schema_version,
  record_type, reason, error (validator message, truncated to 1 KiB),
  line_sha256, raw_line (truncated to 64 KiB)}`.
- Valid lines produce envelopes to `raw.numbat` (keyed by `device_id`,
  `record` byte-identical to the submitted line) with `dedupe_key`
  derivation: `event` → `{device}:event:{event_id}`; `finding` →
  `{device}:finding:{finding_id}`; `enforcement` →
  `{device}:enforcement:{decision_id}`; `indicator` →
  `{device}:indicator:{run_id}:{type}:{value}`; `diagnostic` and
  `scan_summary` → `{device}:{type}:sha256:{hex of line}`.
- Commit rule: `200` only after every raw and DLQ produce is acknowledged
  (idempotent producer, `acks=all`). Any produce error is `503`, so `ship`
  replays the whole batch; duplicates carry identical `dedupe_key` values
  and are removed by the T1.3 normalizer dedupe.

## Configuration (`NJ_` prefix, parsed once at start-up, fail fast)

| Variable | Required | Default |
| --- | --- | --- |
| `NJ_KAFKA_BROKERS` | yes (comma-separated) | — |
| `NJ_REDIS_ADDR` | yes (e.g. `redis:6379`) | — |
| `NJ_KAFKA_CLIENT_ID` | no | `nightjar-ingest-gateway` |
| `NJ_INGEST_MAX_COMPRESSED_BYTES` | no | `4194304` |
| `NJ_INGEST_MAX_DECOMPRESSED_BYTES` | no | `8388608` |
| `NJ_INGEST_RATE_PER_SECOND` | no (positive int) | `5000` |
| `NJ_INGEST_RATE_BURST` | no (positive int) | `20000` |
| `NJ_INGEST_DEVICE_RATE_PER_SECOND` | no (0 = disabled) | `0` |

Plus the existing T1.1 vars (`NJ_HTTP_ADDR`, `NJ_DATABASE_DSN`,
`NJ_INGEST_BASE_URL`, `NJ_SECRET_ENCRYPTION_KEY`), unchanged.

## Metrics and logs

Prometheus (see `internal/telemetry`):
`nightjar_ingest_records_total{outcome}` (`accepted`, `dlq_malformed`,
`dlq_schema_invalid`, `dlq_unknown_version`),
`nightjar_ingest_batches_total{outcome}` (`success`, `rejected_4xx`,
`rate_limited`, `kafka_error`),
`nightjar_ingest_size_rejections_total{cap}` (`compressed`,
`decompressed`), `nightjar_ingest_redis_errors_total{op}`,
`nightjar_ingest_kafka_errors_total{topic}`,
`nightjar_ingest_request_duration_seconds{outcome}`.

Structured `slog` logs carry `trace_id` and `device_id` (`user_ref` may
appear; it is a salted hash). Auth failures log at warn with the reason
only. Record content, raw lines, secrets, tokens, and signatures are
never logged.

## Testing

- Unit: `go test ./cmd/ingest-gateway/` (no Docker) — table-driven auth
  matrix, gzip wire-signature check, 4 MiB / 8 MiB / 8 MiB+1 / 9 MiB caps,
  `429` with `Retry-After`, DLQ routing and counting, Kafka `503`,
  replay-cache hit and Redis fail-open, per-device limiter eviction bound.
- Integration (`//go:build integration`, needs Docker):
  `go test -tags=integration ./cmd/ingest-gateway/` starts PostgreSQL 16
  (goose migrations), Redpanda, and Redis via testcontainers. Redpanda is
  not produce-ready when its ports map or its process starts: the harness
  creates `raw.numbat`/`dlq.ingest` explicitly (testcontainers renders
  `auto_create_topics_enabled=false` by default, so nothing else creates
  them) and polls metadata until both topics have a partition leader
  before the gateway is called; the producer also retries a transient
  produce failure a bounded number of times before answering `503`. It covers
  end-to-end HMAC/bearer ingest, replay suppression, DLQ routing, `503`
  on broker failure, and the `TestIntegrationNumbatShipAcceptance` run:
  real `numbat ship` (`NJ_NUMBAT_BIN`, `NJ_ACCEPTANCE_RECORDS`, default
  100000) delivering zero-loss/zero-duplicate `dedupe_key`s to
  `raw.numbat`, plus tampered-signature `401` and 9 MiB `413` with zero
  produces.
