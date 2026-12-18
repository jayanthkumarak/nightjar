package kafka

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
)

// Topic constants for the ingest gateway (spec Kafka topics table).
const (
	// TopicRawNumbat carries accepted envelopes to the normalizer.
	TopicRawNumbat = "raw.numbat"
	// TopicDLQIngest carries rejected lines for operator inspection.
	TopicDLQIngest = "dlq.ingest"
	// TopicRawSentinel carries Sentinel envelopes to the normalizer.
	TopicRawSentinel = "raw.sentinel"
	// TopicEventsNorm carries mapped AgentEvents from the normalizer.
	TopicEventsNorm = "events.normalized"
	// TopicSignals carries high-confidence signals from the normalizer.
	TopicSignals = "signals"
	// TopicDLQNormalize carries records the normalizer could not map.
	TopicDLQNormalize = "dlq.normalize"
	// TopicDLQArchive carries envelopes the raw archiver could not archive.
	TopicDLQArchive = "dlq.archive"
	// ConsumerGroupNormal is the normalizer consumer group.
	ConsumerGroupNormal = "nightjar-normalizer"
	// ConsumerGroupArchive is the raw archiver consumer group.
	ConsumerGroupArchive = "nightjar-raw-archiver"
)

// SourceNumbat is the envelope source label for Numbat records.
const SourceNumbat = "numbat"

// EnvelopeVersion is the current envelope schema version.
const EnvelopeVersion = 1

// Envelope wraps one accepted Numbat line (spec lines 292-305).
// Record holds the original line byte-identical via json.RawMessage.
// MarshalJSON splices Record verbatim so insignificant whitespace,
// key order, and unicode inside the record survive encoding exactly.
// Record must remain the last field of Envelope for this encoding to
// be valid: MarshalJSON anchors the splice to the trailing field.
type Envelope struct {
	EnvelopeVersion int             `json:"envelope_version"`
	IngestID        string          `json:"ingest_id"`
	DeviceID        string          `json:"device_id"`
	UserRef         string          `json:"user_ref"`
	ReceivedAt      time.Time       `json:"received_at"`
	Source          string          `json:"source"`
	SchemaVersion   string          `json:"schema_version"`
	RecordType      string          `json:"record_type"`
	DedupeKey       string          `json:"dedupe_key"`
	Record          json.RawMessage `json:"record"`
}

// MarshalJSON encodes the envelope with the Record bytes spliced in
// verbatim. encoding/json would compact a json.RawMessage, rewriting
// insignificant whitespace inside the original line, so the record is
// inserted after marshaling the remaining fields. The alias type is
// derived from Envelope itself, so field names, order, and types track
// the struct definition without duplicating it.
//
// Call MarshalJSON directly (or MarshalEnvelope) to produce Kafka wire
// bytes: json.Marshal(env) invokes MarshalJSON but then compacts its
// result, so it does not preserve the record verbatim.
func (e Envelope) MarshalJSON() ([]byte, error) {
	if e.Record != nil && !json.Valid(e.Record) {
		// Surface the same kind of failure json.Marshal returns for an
		// invalid RawMessage (invalid JSON or an empty non-nil slice).
		var probe bytes.Buffer
		if err := json.Compact(&probe, e.Record); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("json: invalid record")
	}
	// Marshal a copy with a null placeholder for record; the placeholder
	// keeps the field present and in struct order while the verbatim
	// bytes are spliced in below.
	type Alias Envelope
	aux := Alias(e)
	aux.Record = json.RawMessage("null")
	data, err := json.Marshal(aux)
	if err != nil {
		return nil, err
	}
	if e.Record == nil {
		return data, nil
	}
	// Record must remain the last field of Envelope for this encoding
	// to be valid. The auxiliary envelope must therefore end with the
	// placeholder as its trailing field; splice the verbatim bytes at
	// that position only. Never search the whole document for the
	// placeholder: an earlier field value could otherwise divert the
	// splice and corrupt the envelope. Fail closed if the suffix is
	// absent (e.g. a future field is added after record).
	suffix := []byte(`,"record":null}`)
	if !bytes.HasSuffix(data, suffix) {
		return nil, fmt.Errorf("json: envelope marshal: record field not found as trailing field")
	}
	cut := len(data) - len("null}")
	out := make([]byte, 0, len(data)-len("null")+len(e.Record))
	out = append(out, data[:cut]...)
	out = append(out, e.Record...)
	out = append(out, '}')
	return out, nil
}

// MarshalEnvelope encodes env with its Record bytes verbatim; it is the
// canonical way to produce raw.numbat wire bytes. It delegates to
// Envelope.MarshalJSON directly so the result is not re-compacted by
// encoding/json.
func MarshalEnvelope(e Envelope) ([]byte, error) {
	return e.MarshalJSON()
}

// DLQMessage is a rejected line routed to dlq.ingest for inspection.
// RawLine is truncated to 64 KiB and Error to 1 KiB by the ingest
// gateway before constructing this.
type DLQMessage struct {
	IngestID      string    `json:"ingest_id"`
	DeviceID      string    `json:"device_id"`
	UserRef       string    `json:"user_ref"`
	ReceivedAt    time.Time `json:"received_at"`
	Reason        string    `json:"reason"`
	Error         string    `json:"error,omitempty"`
	LineSHA256    string    `json:"line_sha256,omitempty"`
	SchemaVersion string    `json:"schema_version"`
	RecordType    string    `json:"record_type"`
	RawLine       string    `json:"raw_line"`
}

// Message is one Kafka record to produce.
type Message struct {
	Topic string
	Key   string
	Value []byte
}

// Producer batches records to Kafka. It is broker-free in unit tests
// via in-memory fakes; FranzProducer is the production implementation.
type Producer interface {
	ProduceBatch(ctx context.Context, msgs []Message) error
	Close()
}

// FranzProducer implements Producer with franz-go (pure Go, idempotent,
// acks=all). The zero value is not usable; construct with NewFranzProducer.
type FranzProducer struct {
	client *kgo.Client
}

// NewFranzProducer dials brokers with an idempotent producer and
// RequiredAcks(AllISRAcks). It does not block on broker reachability;
// ProduceBatch surfaces delivery failures.
func NewFranzProducer(brokers []string, clientID string) (*FranzProducer, error) {
	if len(brokers) == 0 {
		return nil, errors.New("kafka brokers are required")
	}
	opts := []kgo.Opt{
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(clientID),
		// Durability: answer 200 only after every produce is acked.
		kgo.RequiredAcks(kgo.AllISRAcks()),
		// Idempotent producer is franz-go's default (EOS-safe,
		// exactly-once within a partition); acks=all completes it.
		kgo.ProducerLinger(0),
	}
	if clientID == "" {
		opts = append(opts, kgo.ClientID("nightjar-ingest-gateway"))
	}
	client, err := kgo.NewClient(opts...)
	if err != nil {
		return nil, fmt.Errorf("new kafka client: %w", err)
	}
	return &FranzProducer{client: client}, nil
}

// produceTimeout bounds one ProduceBatch call. franz-go's ProduceSync
// otherwise waits indefinitely for a broker that never answers (a refused
// port blocks past 30s), so without this a down broker hangs the request
// instead of surfacing 503 promptly for ship to replay. A healthy
// acks=all batch lands in well under a second; 10s leaves ample headroom.
const produceTimeout = 10 * time.Second

// produceRetryBackoffs bounds the in-request retry of a transient produce
// failure: 3 attempts in total, so a broker that is still starting (or
// briefly unreachable during a deploy) does not fail a whole batch, while
// a down broker still surfaces 503 promptly for ship to replay.
var produceRetryBackoffs = []time.Duration{200 * time.Millisecond, 500 * time.Millisecond}

// isTransientProduceError reports whether a produce failure may clear on a
// prompt retry. Kafka errors franz-go marks non-retriable (too large,
// authorization, invalid config, ...) are permanent and never retried.
// Non-Kafka errors here are dial/metadata/timeout failures from a broker
// that is not yet accepting produces, which are transient by nature.
func isTransientProduceError(err error) bool {
	var kerrErr *kerr.Error
	if errors.As(err, &kerrErr) {
		return kerrErr.Retriable
	}
	return true
}

// produceWithRetry runs attempt until it succeeds, fails permanently, the
// context ends, or the bounded backoff schedule is exhausted.
func produceWithRetry(ctx context.Context, backoffs []time.Duration, attempt func(context.Context) error) error {
	var err error
	for i := 0; ; i++ {
		if err = attempt(ctx); err == nil {
			return nil
		}
		if ctx.Err() != nil || !isTransientProduceError(err) || i >= len(backoffs) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(backoffs[i]):
		}
	}
}

// ProduceBatch produces every message and returns an error if any record
// fails, so the handler can answer 503 and let ship replay the batch. A
// transient failure is retried a bounded number of times first (see
// produceRetryBackoffs); permanent errors return immediately.
//
// Retry safety: franz-go's idempotent producer already dedupes retries
// inside one ProduceSync call. A re-attempt here is a new ProduceSync, so
// if the first attempt landed but its ack was lost, the broker may store
// the records twice. That is the same duplicate ship's whole-batch replay
// after a 503 already creates: every envelope carries an identical
// dedupe_key and the T1.3 normalizer dedupes on it, so no new semantic
// duplicate is introduced.
func (p *FranzProducer) ProduceBatch(ctx context.Context, msgs []Message) error {
	if p == nil || p.client == nil {
		return errors.New("kafka producer is not initialized")
	}
	if len(msgs) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, produceTimeout)
	defer cancel()
	return produceWithRetry(ctx, produceRetryBackoffs, func(ctx context.Context) error {
		records := make([]*kgo.Record, 0, len(msgs))
		for _, m := range msgs {
			records = append(records, &kgo.Record{
				Topic: m.Topic,
				Key:   []byte(m.Key),
				Value: m.Value,
			})
		}
		results := p.client.ProduceSync(ctx, records...)
		for _, r := range results {
			if r.Err != nil {
				return fmt.Errorf("produce to %s: %w", r.Record.Topic, r.Err)
			}
		}
		return nil
	})
}

// Close flushes and shuts down the client.
func (p *FranzProducer) Close() {
	if p != nil && p.client != nil {
		p.client.Close()
	}
}

// ingestEntropy is shared across NewIngestID calls so IDs generated in the
// same millisecond stay strictly monotonic (a fresh monotonic reader per
// call would draw new random entropy and could sort backwards).
var (
	ingestEntropyMu sync.Mutex
	ingestEntropy   = ulid.Monotonic(rand.Reader, 0)
)

// NewIngestID returns a ULID identifying one ingest request batch.
func NewIngestID() string {
	// ulid.Monotonic entropy is not safe for concurrent use.
	ingestEntropyMu.Lock()
	defer ingestEntropyMu.Unlock()
	return ulid.MustNew(ulid.Now(), ingestEntropy).String()
}
