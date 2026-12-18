# Raw archive (T1.4)

The raw archiver consumes ingest envelopes from `raw.numbat` (Kafka
key `device_id`, consumer group `nightjar-raw-archiver`) and writes
each record, byte-identical to the ingested line, into the
`archive/raw/` object layout. It runs as `cmd/raw-archiver`. The
archive is the durable raw copy behind the 7-day Kafka retention:
replays, investigations, and audits read it after Kafka has expired
the topic.

## Why a Go consumer, not Kafka Connect

The spec allowed "Kafka Connect S3 sink (or a small Go consumer)".
T1.4 implements the Go consumer:

- Kafka Connect needs a JVM Connect runtime and plugin management on
  a customer-managed single host. Every other Nightjar service ships
  as one Go binary/image from the single parameterised Dockerfile.
- The Connect S3 sink names files by topic/partition/offset. Emitting
  `<ingest_id>.ndjson.zst` per ingest batch would need custom SMTs
  and partitioning logic outside the sink's model.
- The sink would have to unwrap `record` from the envelope
  byte-identically, then zstd-compress with no added headers or
  schema. That extraction is exactly what is fragile in Connect and
  trivial in Go: the gateway stores the original line verbatim as the
  envelope `record` (a `json.RawMessage`, see `docs/normalizer.md`),
  so the archiver appends those bytes untouched.

The Go consumer reuses `internal/kafka`'s manual-commit consumer and
the franz-go producer, and deploys like every other service.

## Pipeline

For each fetched batch:

1. Parse the T1.2 envelope. Take `record` bytes verbatim — no
   re-marshal, no normalisation. The only fields the archiver reads
   are `record`, `ingest_id`, `received_at`, and (for the DLQ)
   `device_id`.
2. Append `record` bytes plus `\n` to the in-memory zstd stream for
   the record's bucket `(date, hour, ingest_id)`, where date/hour
   derive from `received_at` in UTC.
3. Flush (below) closes each zstd stream, PUTs one object per bucket,
   produces any pending DLQ notices, and only then commits offsets.

Malformed envelopes — unparseable, or missing `record`, `ingest_id`,
or `received_at` — go to `dlq.archive` with device id, ingest id when
present, and a short reason, never record content. They count as
handled (see Flush and commit), so a poison message cannot wedge the
partition. If the DLQ produce fails, those offsets are not committed.

## Key layout

```text
archive/raw/date=<yyyy-mm-dd>/hour=<hh>/<ingest_id>.ndjson.zst
```

One object holds every record of one ingest batch that arrived in
one flush, in consumption order, one original line per line of the
decompressed stream. Decompressing any archive object yields exactly
the input lines for its share of the batch:

```sh
zstd -dc archive-object.ndjson.zst   # or any zstd decoder
```

Bucket retention follows the deployment retention setting through
bucket lifecycle rules. Lifecycle is an operator concern; the
archiver never deletes objects.

## Flush and commit

Buffers are in-memory, keyed by `(date, hour, ingest_id)`. All
buffers flush together — a flush-barrier commit like the
normalizer's commit-after-flush — on the first of:

- any buffer reaching `NJ_ARCHIVE_FLUSH_BYTES` of uncompressed
  records (default 32 MiB),
- `NJ_ARCHIVE_FLUSH_INTERVAL` elapsing with data pending (default
  5s),
- graceful shutdown (SIGINT/SIGTERM drains with a final flush).

A flush closes every zstd stream, PUTs every object, produces every
pending `dlq.archive` notice, and only then commits the offsets of
every message fetched up to that flush. Offsets are never committed
before a successful PUT covering the message. A PUT or DLQ failure
aborts the run with the error and leaves offsets uncommitted, so
Kafka redelivers and the next process rebuilds the buffers.

### No-clobber suffix rule

An ingest batch can span flushes (interval or size), so a second
flush for the same `(date, hour, ingest_id)` is normal. The first
flush writes `<ingest_id>.ndjson.zst`; later flushes for the same
bucket write `<ingest_id>-2.ndjson.zst`, `<ingest_id>-3.ndjson.zst`,
and so on. A later flush therefore never overwrites an earlier
object with a partial subset of the batch. The archiver never does
read-modify-write appends to S3 objects: every PUT is one complete,
immutable zstd stream. The suffix counter is in-memory, per process;
see the replay note below.

## At-least-once and replay duplicates

Delivery is at-least-once everywhere and the archiver does not
dedupe. If the process dies after a PUT but before the offset
commit, redelivery rewrites the same lines: with the same flush
boundaries that overwrites an object with identical bytes, and with
different boundaries it can add a suffixed object holding a
duplicate copy of some lines. Consumers of the archive must treat
the layout as a set of line sets, not a unique stream — the same
contract the normalizer's dedupe absorbs downstream. Compression is
deterministic for identical input, so a boundary-identical rewrite
is byte-identical too.

## Config

All config comes from `NJ_` environment variables. The process fails
fast when a required variable is missing.

| Variable | Required | Default |
| --- | --- | --- |
| `NJ_KAFKA_BROKERS` | yes | — |
| `NJ_ARCHIVE_S3_BUCKET` | yes | — |
| `NJ_ARCHIVE_S3_ENDPOINT` | no | AWS S3 (empty) |
| `NJ_ARCHIVE_S3_REGION` | no | `us-east-1` |
| `NJ_ARCHIVE_S3_ACCESS_KEY` | no | SDK default chain |
| `NJ_ARCHIVE_S3_SECRET_KEY` | no | SDK default chain |
| `NJ_KAFKA_CLIENT_ID` | no | `nightjar-raw-archiver` |
| `NJ_ARCHIVE_CONSUMER_GROUP` | no | `nightjar-raw-archiver` |
| `NJ_ARCHIVE_FLUSH_INTERVAL` | no | `5s` |
| `NJ_ARCHIVE_FLUSH_BYTES` | no | `33554432` (32 MiB) |

The S3 access and secret keys must be set together; with neither
set, the AWS SDK default credential chain applies. Locally, point
`NJ_ARCHIVE_S3_ENDPOINT` at the compose Silo service (host port
9100) with the published dev credentials from
`deploy/compose/docker-compose.yml`. The bucket is created at
startup when missing (an existing bucket is tolerated).

## Logs and counters

Structured JSON logs via `slog` carry `device_id` and `ingest_id`
where applicable (malformed-envelope warnings) and flush summaries
(files, records, uncompressed bytes, and running totals for records
archived, files flushed, and malformed envelopes). Record content,
raw lines, and secrets are never logged. DLQ notices carry only
device id, ingest id, and a short reason.

## Packages

- `cmd/raw-archiver`: env config, the buffering/flush/commit
  archiver behind the `ObjectStore` (`Put`) and DLQ producer
  interfaces, and service wiring. Fails fast on missing required
  config.
- `internal/s3`: AWS SDK Go v2 S3 client with path-style addressing
  and a configurable endpoint, plus create-if-missing bucket setup.
  Archive objects are its only payload today.
- `internal/kafka`: adds the `dlq.archive` topic and
  `nightjar-raw-archiver` consumer-group constants beside the T1.2
  producer and T1.3 consumer.

## Tests

Unit tests (no network, no Docker) cover the zstd round-trip with
whitespace, key-order, and unicode variants; UTC key derivation;
the no-clobber suffix; commit-only-after-PUT ordering with fakes,
including failed PUT and failed DLQ produce leaving offsets
uncommitted; malformed envelopes producing content-free DLQ notices;
and config fail-fast/defaults:

```sh
go test ./cmd/raw-archiver/ ./internal/s3/
```

The integration test (`//go:build integration`) self-provisions
Redpanda and Silo with testcontainers, produces envelopes whose
`record` bytes are known original lines, runs the archiver until it
flushes, then GETs the object and asserts byte-identical decompressed
lines and the exact `archive/raw/date=.../hour=.../<ingest_id>.ndjson.zst`
key. It runs in the CI `test-integration` job (Docker on the runner,
no `NJ_*` env needed, never skips):

```sh
go test -tags=integration -v ./cmd/raw-archiver/...
# or, as CI runs it:
make test-integration
```
