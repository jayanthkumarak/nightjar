# Normalizer (T1.3)

The normalizer consumes ingest envelopes from `raw.numbat` and
`raw.sentinel` (Kafka key `device_id`, consumer group
`nightjar-normalizer`) and produces one internal `AgentEvent` per
record. It runs as `cmd/normalizer`.

## Pipeline

For each fetched batch:

1. Parse the T1.2 envelope (`json.RawMessage` keeps the original
   record byte-identical). Malformed envelopes go to `dlq.normalize`
   with a short reason and no record content.
2. Dedupe in Redis: `SET nj:dedupe:<dedupe_key> 1 NX EX 604800`. A hit
   drops the record and still counts as handled. A Redis error is not
   a hit: the record continues and `ReplacingMergeTree` is the
   backstop. The prefix keeps these keys clear of the ingest replay
   cache.
3. The dedupe key is trusted from the envelope. When it is missing it
   is computed as `{device_id}:event:{event_id}`,
   `{device_id}:finding:{finding_id}`,
   `{device_id}:enforcement:{decision_id}`,
   `{device_id}:indicator:{run_id}:{type}:{value}`, or
   `{device_id}:diagnostic|scan_summary:sha256:{hex of original line}`.
4. Map the record to an `AgentEvent` (spec mapping table).
   `tool_input` and `tool_result` are truncated to 8 KB. `ts` is the
   record timestamp, else `received_at`. `expire_at` is
   `received_at + retention_days` (default 90).
   `session_key` is `device_id:session_id`, or `device_id:run_id`
   when there is no session.
5. Enrich from a cached Postgres lookup (60 s TTL by default):
   device hostname, device group id, OS user display name, policy
   version, retention days. Enrichment failures never fail the
   pipeline; the fields stay empty.
6. Route:
   - `event`, `finding`, `enforcement` become `agent_events` rows and
     are published to `events.normalized` keyed by `session_key`.
   - `finding` also writes a `nightjar.signals` row and publishes to
     `signals` keyed by `session_key`, with source `numbat_rule`,
     score 1.0, severity from the finding, and category from the
     finding when present (empty otherwise; current findings carry no
     category field).
   - `indicator` writes a `nightjar.indicators` row. The table is
     `ReplacingMergeTree(count)`, so the highest count wins after
     merge. No `agent_events` row is written for indicators.
   - `diagnostic` and `scan_summary` write a `nightjar.device_health`
     row with the record JSON in `payload`. `ship_lag_bytes` is 0 and
     `hook_status` empty when the record has no such fields.
7. Write to ClickHouse in batches of up to 10,000 rows or 1 second,
   whichever comes first. Offsets are committed only after the
   ClickHouse flush and the Kafka publishes for the batch succeed.
   Failed batches are not committed and are redelivered.

Enforcement records are mapped to an `AgentEvent` with kind
`enforcement` and published like events; they are never dropped.

## Display name and project_path policy

No clear flag exists in the policy JSON today. The normalizer
recognises `allow_display_name` and `allow_project_path` (top level or
under a `normalizer` object in the policy JSON) and defaults both to
false. Until a flag is defined and set, the OS user display name and
`project_path` are omitted. Hostname, device group id and policy
version are always included in the published normalized event; they
are not `agent_events` columns.

## Replay acceptance

Dedupe plus `ReplacingMergeTree(received_at)` on `agent_events`
(ORDER BY `device_id, session_key, ts, event_id`) meet the replay
criterion: replaying the same corpus twice leaves row counts
unchanged after `OPTIMIZE ... FINAL`. Indicators rely on
`ReplacingMergeTree(count)` the same way.

On machines without ClickHouse this is covered by stand-ins:

- Golden-file tests map a committed subset of `testdata/numbat/`
  (first 10 events per file plus every finding and indicator) and
  compare against
  `internal/normalize/testdata/golden/numbat_subset.jsonl`.
  Regenerate with `go test ./internal/normalize/ -update`.
- Unit tests cover a Redis dedupe hit dropping a record, a miss
  passing it, a Redis error passing it, and a second identical write
  being a no-op at the writer interface
  (`ch.MemoryWriter`, which mirrors `ReplacingMergeTree` semantics).
- `internal/ch/integration_test.go` (build tag `integration`, not in
  `make test`) replays the corpus twice against a real ClickHouse
  from `NJ_CLICKHOUSE_DSN` and checks counts after
  `OPTIMIZE ... FINAL` when CI provides one.

## Config

All config comes from `NJ_` environment variables. The process fails
fast when a required variable is missing.

| Variable | Required | Default |
| --- | --- | --- |
| `NJ_KAFKA_BROKERS` | yes | — |
| `NJ_REDIS_ADDR` | yes | — |
| `NJ_CLICKHOUSE_DSN` | yes | — |
| `NJ_POSTGRES_DSN` | yes | — |
| `NJ_KAFKA_CLIENT_ID` | no | `nightjar-normalizer` |
| `NJ_CH_BATCH_ROWS` | no | `10000` |
| `NJ_CH_BATCH_INTERVAL` | no | `1s` |
| `NJ_ENRICH_CACHE_TTL` | no | `60s` |

## Packages

- `cmd/normalizer`: main, env config, Postgres enrichment queries,
  wiring. Fails fast on missing required config.
- `internal/normalize`: pure mapping, routing, dedupe decision,
  enrichment cache and the batch pipeline behind interfaces. No
  network in unit tests.
- `internal/ch`: ClickHouse batch writer behind the
  `normalize.Writer` interface, plus an in-memory
  `ReplacingMergeTree` stand-in for tests.
- `internal/kafka`: franz-go producer and consumer. It keeps the
  T1.2 producer API (`Message`, `Producer`, `FranzProducer`) and adds
  the `events.normalized`, `signals`, `raw.sentinel` and
  `dlq.normalize` topics and a manual-commit consumer. If T1.2 lands
  first on rebase, keep its `Envelope` and producer and merge the
  consumer and topic constants in.

Record content, raw lines, secrets and signatures are never logged.
DLQ messages carry only device id, ingest id and a short reason.
