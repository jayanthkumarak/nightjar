package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"sort"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/jayanthkumarak/nightjar/internal/kafka"
)

// ObjectStore writes one complete archive object. The production
// implementation is internal/s3; unit tests fake this single method.
type ObjectStore interface {
	Put(ctx context.Context, key string, data []byte) error
}

// DLQProducer publishes malformed-envelope notices to dlq.archive.
// kafka.Producer satisfies it.
type DLQProducer interface {
	ProduceBatch(ctx context.Context, msgs []kafka.Message) error
}

const (
	defaultFlushInterval = 5 * time.Second
	defaultFlushBytesCap = 32 << 20 // 32 MiB uncompressed per buffer
)

// bucketKey identifies one in-memory archive buffer. Date and hour
// derive from the envelope received_at in UTC, so one ingest batch
// maps to exactly one bucket per hour it spans.
type bucketKey struct {
	Date     string
	Hour     string
	IngestID string
}

func bucketFor(env kafka.Envelope) bucketKey {
	t := env.ReceivedAt.UTC()
	return bucketKey{Date: t.Format("2006-01-02"), Hour: t.Format("15"), IngestID: env.IngestID}
}

// bucketDateHour returns "<date>/<hour>" for a timestamp in UTC.
func bucketDateHour(t time.Time) string {
	u := t.UTC()
	return u.Format("2006-01-02") + "/" + u.Format("15")
}

// objectKey returns the S3 key for the seq-th flush of a bucket. The
// first flush uses <ingest_id>.ndjson.zst; later flushes use
// <ingest_id>-<n>.ndjson.zst so a second flush never overwrites an
// earlier object with a partial subset of the batch.
func objectKey(b bucketKey, seq int) string {
	name := b.IngestID
	if seq > 1 {
		name = fmt.Sprintf("%s-%d", b.IngestID, seq)
	}
	return fmt.Sprintf("archive/raw/date=%s/hour=%s/%s.ndjson.zst", b.Date, b.Hour, name)
}

// parseEnvelope parses one raw.numbat value and derives its archive
// bucket. An envelope is malformed when it is unparseable or missing
// record, ingest_id, or received_at.
func parseEnvelope(value []byte) (kafka.Envelope, bucketKey, error) {
	var env kafka.Envelope
	if err := json.Unmarshal(value, &env); err != nil {
		return kafka.Envelope{}, bucketKey{}, fmt.Errorf("unparseable envelope: %w", err)
	}
	if len(env.Record) == 0 {
		return kafka.Envelope{}, bucketKey{}, fmt.Errorf("missing record")
	}
	if env.IngestID == "" {
		return kafka.Envelope{}, bucketKey{}, fmt.Errorf("missing ingest_id")
	}
	if env.ReceivedAt.IsZero() {
		return kafka.Envelope{}, bucketKey{}, fmt.Errorf("missing received_at")
	}
	return env, bucketFor(env), nil
}

// probeIDs best-effort extracts device and ingest ids for a DLQ
// notice, falling back to the Kafka key for the device id. It never
// returns record content.
func probeIDs(value, kafkaKey []byte) (deviceID, ingestID string) {
	var probe struct {
		DeviceID string `json:"device_id"`
		IngestID string `json:"ingest_id"`
	}
	_ = json.Unmarshal(value, &probe)
	deviceID = probe.DeviceID
	if deviceID == "" {
		deviceID = string(kafkaKey)
	}
	return deviceID, probe.IngestID
}

func dlqMessage(deviceID, ingestID, reason string) kafka.Message {
	payload, _ := json.Marshal(map[string]string{
		"device_id": deviceID,
		"ingest_id": ingestID,
		"reason":    truncate(reason, 512),
	})
	return kafka.Message{Topic: kafka.TopicDLQArchive, Key: deviceID, Value: payload}
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max]
}

// bucketBuffer accumulates record bytes for one bucket as a single
// zstd stream. The compressed bytes are materialised once at flush;
// data caches them so a failed PUT can be retried byte-identically.
type bucketBuffer struct {
	compressed   bytes.Buffer
	enc          *zstd.Encoder
	data         []byte
	uncompressed int64
	records      int
}

func newBucketBuffer() (*bucketBuffer, error) {
	b := &bucketBuffer{}
	enc, err := zstd.NewWriter(&b.compressed)
	if err != nil {
		return nil, fmt.Errorf("new zstd encoder: %w", err)
	}
	b.enc = enc
	return b, nil
}

func (b *bucketBuffer) appendRecord(record []byte) error {
	if _, err := b.enc.Write(record); err != nil {
		return fmt.Errorf("zstd write record: %w", err)
	}
	if _, err := b.enc.Write([]byte("\n")); err != nil {
		return fmt.Errorf("zstd write newline: %w", err)
	}
	b.uncompressed += int64(len(record)) + 1
	b.records++
	return nil
}

func (b *bucketBuffer) finalize() ([]byte, error) {
	if b.data != nil {
		return b.data, nil
	}
	if err := b.enc.Close(); err != nil {
		return nil, fmt.Errorf("close zstd stream: %w", err)
	}
	b.data = append([]byte(nil), b.compressed.Bytes()...)
	return b.data, nil
}

// Archiver buffers raw.numbat envelopes into per-bucket zstd streams
// and flushes them to object storage. Offsets are committed only
// after every PUT (and DLQ produce) covering the fetched messages
// has succeeded: a flush-barrier commit, like the normalizer's.
type Archiver struct {
	consumer kafka.Consumer
	store    ObjectStore
	producer DLQProducer
	logger   *slog.Logger

	flushBytes    int64
	flushInterval time.Duration
	now           func() time.Time

	buffers   map[bucketKey]*bucketBuffer
	flushSeq  map[bucketKey]int
	pending   []kafka.Consumed
	dlqPend   []kafka.Message
	lastFlush time.Time

	recordsArchived int64
	bytesArchived   int64
	filesFlushed    int64
	malformed       int64
}

// NewArchiver builds an Archiver. Non-positive flush limits fall back
// to the spec defaults (32 MiB, 5s).
func NewArchiver(consumer kafka.Consumer, store ObjectStore, producer DLQProducer, flushBytes int64, flushInterval time.Duration, logger *slog.Logger) *Archiver {
	if flushBytes <= 0 {
		flushBytes = defaultFlushBytesCap
	}
	if flushInterval <= 0 {
		flushInterval = defaultFlushInterval
	}
	if logger == nil {
		logger = slog.Default()
	}
	a := &Archiver{
		consumer:      consumer,
		store:         store,
		producer:      producer,
		logger:        logger,
		flushBytes:    flushBytes,
		flushInterval: flushInterval,
		now:           time.Now,
		buffers:       map[bucketKey]*bucketBuffer{},
		flushSeq:      map[bucketKey]int{},
	}
	a.lastFlush = a.now()
	return a
}

func (a *Archiver) log() *slog.Logger {
	if a.logger != nil {
		return a.logger
	}
	return slog.Default()
}

func (a *Archiver) hasPending() bool {
	return len(a.buffers) > 0 || len(a.dlqPend) > 0
}

// ProcessBatch handles one fetched batch: records are buffered (or
// routed to the DLQ when malformed) and offsets stay uncommitted
// until a flush covers them. A buffer crossing the size threshold
// flushes every buffer.
func (a *Archiver) ProcessBatch(ctx context.Context, msgs []kafka.Consumed) error {
	for _, msg := range msgs {
		a.pending = append(a.pending, msg)
		env, bucket, err := parseEnvelope(msg.Value)
		if err != nil {
			deviceID, ingestID := probeIDs(msg.Value, msg.Key)
			reason := "malformed envelope: " + truncate(err.Error(), 256)
			a.dlqPend = append(a.dlqPend, dlqMessage(deviceID, ingestID, reason))
			a.malformed++
			a.log().Warn("archiver: malformed envelope routed to dlq.archive",
				"device_id", deviceID, "ingest_id", ingestID, "reason", reason)
			continue
		}
		_ = env // envelope fields beyond bucket/record are not archived
		buf, ok := a.buffers[bucket]
		if !ok {
			nb, berr := newBucketBuffer()
			if berr != nil {
				return berr
			}
			buf = nb
			a.buffers[bucket] = buf
		}
		if err := buf.appendRecord(env.Record); err != nil {
			return err
		}
	}
	if a.sizeDue() {
		return a.Flush(ctx)
	}
	return nil
}

func (a *Archiver) sizeDue() bool {
	for _, b := range a.buffers {
		if b.uncompressed >= a.flushBytes {
			return true
		}
	}
	return false
}

// Flush writes every buffered bucket to object storage, produces any
// pending DLQ notices, and only then commits the offsets of every
// message fetched up to this flush. A failed PUT or DLQ produce
// leaves offsets uncommitted for redelivery and returns the error.
func (a *Archiver) Flush(ctx context.Context) error {
	if !a.hasPending() {
		a.lastFlush = a.now()
		return nil
	}
	keys := make([]bucketKey, 0, len(a.buffers))
	for k := range a.buffers {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return objectKey(keys[i], 1) < objectKey(keys[j], 1)
	})

	stagedSeq := make(map[bucketKey]int, len(keys))
	var flushedRecords, flushedBytes int64
	for _, bk := range keys {
		buf := a.buffers[bk]
		data, err := buf.finalize()
		if err != nil {
			return err
		}
		seq := a.flushSeq[bk] + 1
		key := objectKey(bk, seq)
		if err := a.store.Put(ctx, key, data); err != nil {
			return fmt.Errorf("put archive object %s: %w", key, err)
		}
		stagedSeq[bk] = seq
		flushedRecords += int64(buf.records)
		flushedBytes += buf.uncompressed
	}
	if len(a.dlqPend) > 0 {
		if a.producer == nil {
			return fmt.Errorf("produce %s: no dlq producer configured", kafka.TopicDLQArchive)
		}
		if err := a.producer.ProduceBatch(ctx, a.dlqPend); err != nil {
			return fmt.Errorf("produce %s: %w", kafka.TopicDLQArchive, err)
		}
	}
	if err := a.consumer.Commit(ctx, a.pending); err != nil {
		return fmt.Errorf("commit offsets: %w", err)
	}
	for bk, seq := range stagedSeq {
		a.flushSeq[bk] = seq
	}
	a.recordsArchived += flushedRecords
	a.bytesArchived += flushedBytes
	a.filesFlushed += int64(len(keys))
	a.buffers = map[bucketKey]*bucketBuffer{}
	a.dlqPend = nil
	a.pending = nil
	a.lastFlush = a.now()
	if len(keys) > 0 {
		a.log().Info("archiver: flushed archive objects",
			"files", len(keys), "records", flushedRecords, "bytes_uncompressed", flushedBytes,
			"records_archived_total", a.recordsArchived, "files_flushed_total", a.filesFlushed,
			"malformed_total", a.malformed)
	}
	return nil
}

// Run fetches, buffers, and flushes until ctx is cancelled. On
// cancellation it drains: a final flush with a fresh context commits
// only after its PUTs succeed. A flush, PUT, produce, or commit
// failure aborts the run with the error so the process exits and
// Kafka redelivers the uncommitted offsets.
func (a *Archiver) Run(ctx context.Context) error {
	for {
		msgs, err := a.consumer.Fetch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				if ferr := a.Flush(context.Background()); ferr != nil {
					return ferr
				}
				return nil
			}
			return fmt.Errorf("fetch: %w", err)
		}
		if len(msgs) > 0 {
			if err := a.ProcessBatch(ctx, msgs); err != nil {
				return err
			}
		}
		if a.hasPending() && a.now().Sub(a.lastFlush) >= a.flushInterval {
			if err := a.Flush(ctx); err != nil {
				return err
			}
		}
		if ctx.Err() != nil {
			if ferr := a.Flush(context.Background()); ferr != nil {
				return ferr
			}
			return nil
		}
	}
}
