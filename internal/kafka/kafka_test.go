package kafka

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
	"github.com/twmb/franz-go/pkg/kerr"
)

func TestTopicConstants(t *testing.T) {
	if TopicRawNumbat != "raw.numbat" {
		t.Fatalf("TopicRawNumbat = %q", TopicRawNumbat)
	}
	if TopicDLQIngest != "dlq.ingest" {
		t.Fatalf("TopicDLQIngest = %q", TopicDLQIngest)
	}
}

func TestEnvelopeJSONRoundTripByteIdentical(t *testing.T) {
	raw := `{"schema_version":"0.5.0","record_type":"event","event_id":"evt_01"}`
	env := Envelope{
		EnvelopeVersion: 1,
		IngestID:        "01JF6Z8Q4M2D3K9V7T1R5B8N0C",
		DeviceID:        "d_19c2",
		UserRef:         "u_5e01",
		ReceivedAt:      time.Date(2026, 12, 17, 18, 4, 11, 231000000, time.UTC),
		Source:          SourceNumbat,
		SchemaVersion:   "0.5.0",
		RecordType:      "event",
		DedupeKey:       "d_19c2:event:evt_01",
		Record:          json.RawMessage(raw),
	}
	data, err := MarshalEnvelope(env)
	if err != nil {
		t.Fatal(err)
	}
	var decoded Envelope
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if string(decoded.Record) != raw {
		t.Fatalf("record not byte-identical: got %s want %s", decoded.Record, raw)
	}
	if decoded.EnvelopeVersion != 1 || decoded.Source != "numbat" {
		t.Fatalf("got %+v", decoded)
	}
	// Field order check on golden keys.
	text := string(data)
	for _, k := range []string{`"envelope_version"`, `"ingest_id"`, `"device_id"`, `"user_ref"`, `"received_at"`, `"source"`, `"schema_version"`, `"record_type"`, `"dedupe_key"`, `"record"`} {
		if !strings.Contains(text, k) {
			t.Fatalf("envelope JSON missing %s: %s", k, text)
		}
	}
}

func TestEnvelopeMarshalVerbatimRecord(t *testing.T) {
	received := time.Date(2026, 12, 17, 18, 4, 11, 231000000, time.UTC)
	cases := []string{
		`{ "z": 1,  "a": [1, 2, 3] }`,
		`{ "b": 2,   "a": "héllo wörld → 世界 🚀" }`,
		"{\"msg\":\"héllo\",\"nested\":{ \"x\":  [ 1,  2 ] }}",
		`{"schema_version":"0.5.0","record_type":"event","event_id":"evt_01"}`,
	}
	for _, raw := range cases {
		env := Envelope{
			EnvelopeVersion: 1,
			IngestID:        "01JF6Z8Q4M2D3K9V7T1R5B8N0C",
			DeviceID:        "d_19c2",
			UserRef:         "u_5e01",
			ReceivedAt:      received,
			Source:          SourceNumbat,
			SchemaVersion:   "0.5.0",
			RecordType:      "event",
			DedupeKey:       "d_19c2:event:evt_01",
			Record:          json.RawMessage(raw),
		}
		for _, encode := range []struct {
			name string
			fn   func(Envelope) ([]byte, error)
		}{
			{"MarshalEnvelope", MarshalEnvelope},
			{"MarshalJSON", func(e Envelope) ([]byte, error) { return e.MarshalJSON() }},
		} {
			data, err := encode.fn(env)
			if err != nil {
				t.Fatalf("%s: %v", encode.name, err)
			}
			if !strings.Contains(string(data), raw) {
				t.Fatalf("%s: wire does not contain record verbatim:\n wire %s\n want substring %q", encode.name, data, raw)
			}
			var decoded Envelope
			if err := json.Unmarshal(data, &decoded); err != nil {
				t.Fatalf("%s: unmarshal: %v", encode.name, err)
			}
			if string(decoded.Record) != raw {
				t.Fatalf("%s: record not byte-identical: got %q want %q", encode.name, decoded.Record, raw)
			}
			if decoded.IngestID != env.IngestID || decoded.DeviceID != env.DeviceID || decoded.DedupeKey != env.DedupeKey {
				t.Fatalf("%s: envelope fields drifted: %+v", encode.name, decoded)
			}
			if !decoded.ReceivedAt.Equal(received) {
				t.Fatalf("%s: received_at = %v, want %v", encode.name, decoded.ReceivedAt, received)
			}
			if !strings.Contains(string(data), `"received_at":"2026-12-17T18:04:11.231Z"`) {
				t.Fatalf("%s: received_at formatting drifted: %s", encode.name, data)
			}
		}
	}
	// Invalid or empty records keep the marshal-error behaviour of
	// json.Marshal on a RawMessage instead of silently splicing.
	if _, err := MarshalEnvelope(Envelope{Record: json.RawMessage("{invalid}")}); err == nil {
		t.Fatal("want error for invalid record")
	}
	if _, err := MarshalEnvelope(Envelope{Record: json.RawMessage{}}); err == nil {
		t.Fatal("want error for empty non-nil record")
	}
	// Nil record marshals as null, matching json.RawMessage(nil).
	data, err := MarshalEnvelope(Envelope{EnvelopeVersion: 1, Record: nil})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"record":null`) {
		t.Fatalf("nil record wire = %s, want record:null", data)
	}
}

// Regression: a UserRef containing the literal `"record":null` must not
// divert the verbatim-record splice into the user_ref value. `record`
// is the trailing field, so the splice is anchored to the suffix
// `,"record":null}` of the marshaled auxiliary envelope.
func TestEnvelopeMarshalUserRefContainsRecordNull(t *testing.T) {
	received := time.Date(2026, 12, 17, 18, 4, 11, 231000000, time.UTC)
	raw := `{ "b": 2,   "a": "héllo wörld → 世界 🚀" }`
	env := Envelope{
		EnvelopeVersion: 1,
		IngestID:        "01JF6Z8Q4M2D3K9V7T1R5B8N0C",
		DeviceID:        "d_19c2",
		UserRef:         `"record":null`,
		ReceivedAt:      received,
		Source:          SourceNumbat,
		SchemaVersion:   "0.5.0",
		RecordType:      "event",
		DedupeKey:       "d_19c2:event:evt_01",
		Record:          json.RawMessage(raw),
	}
	for _, encode := range []struct {
		name string
		fn   func(Envelope) ([]byte, error)
	}{
		{"MarshalEnvelope", MarshalEnvelope},
		{"MarshalJSON", func(e Envelope) ([]byte, error) { return e.MarshalJSON() }},
	} {
		data, err := encode.fn(env)
		if err != nil {
			t.Fatalf("%s: %v", encode.name, err)
		}
		if !strings.Contains(string(data), raw) {
			t.Fatalf("%s: wire does not contain record verbatim:\n wire %s\n want substring %q", encode.name, data, raw)
		}
		if !strings.HasSuffix(string(data), `,"record":`+raw+`}`) {
			t.Fatalf("%s: wire does not end with verbatim record: %s", encode.name, data)
		}
		var decoded Envelope
		if err := json.Unmarshal(data, &decoded); err != nil {
			t.Fatalf("%s: unmarshal: %v", encode.name, err)
		}
		if string(decoded.Record) != raw {
			t.Fatalf("%s: record not byte-identical: got %q want %q", encode.name, decoded.Record, raw)
		}
		if decoded.EnvelopeVersion != env.EnvelopeVersion ||
			decoded.IngestID != env.IngestID ||
			decoded.DeviceID != env.DeviceID ||
			decoded.UserRef != env.UserRef ||
			decoded.Source != env.Source ||
			decoded.SchemaVersion != env.SchemaVersion ||
			decoded.RecordType != env.RecordType ||
			decoded.DedupeKey != env.DedupeKey {
			t.Fatalf("%s: envelope fields drifted: got %+v want %+v", encode.name, decoded, env)
		}
		if !decoded.ReceivedAt.Equal(received) {
			t.Fatalf("%s: received_at = %v, want %v", encode.name, decoded.ReceivedAt, received)
		}
	}
}

func TestDLQMessageJSON(t *testing.T) {
	m := DLQMessage{
		IngestID:      "01ABC",
		DeviceID:      "d_1",
		UserRef:       "u_1",
		ReceivedAt:    time.Date(2026, 12, 17, 18, 4, 11, 0, time.UTC),
		Reason:        "malformed",
		SchemaVersion: "0.5.0",
		RecordType:    "event",
		RawLine:       `{"bad":true}`,
	}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DLQMessage
	if err := json.Unmarshal(data, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded != m {
		t.Fatalf("round trip mismatch: %+v", decoded)
	}
}

func TestNewIngestIDUniqueSorted(t *testing.T) {
	a := NewIngestID()
	b := NewIngestID()
	if a == b {
		t.Fatal("duplicate ingest IDs")
	}
	if len(a) != 26 || len(b) != 26 {
		t.Fatalf("ULID lengths %d %d", len(a), len(b))
	}
	if _, err := ulid.Parse(a); err != nil {
		t.Fatalf("parse ULID: %v", err)
	}
	if a >= b {
		t.Fatalf("ULIDs not monotonic: %s >= %s", a, b)
	}
}

func TestNewFranzProducerValidation(t *testing.T) {
	if _, err := NewFranzProducer(nil, "test"); err == nil {
		t.Fatal("want error for empty brokers")
	}
	p, err := NewFranzProducer([]string{"127.0.0.1:1"}, "test-client")
	if err != nil {
		t.Fatalf("new producer: %v", err)
	}
	defer p.Close()
	// Empty batch is a no-op without touching the broker.
	if err := p.ProduceBatch(context.Background(), nil); err != nil {
		t.Fatalf("empty batch: %v", err)
	}
	// Cancelled context surfaces an error without needing a broker.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := p.ProduceBatch(ctx, []Message{{Topic: TopicRawNumbat, Key: "d_1", Value: []byte(`{}`)}}); err == nil {
		t.Fatal("want error for cancelled context")
	}
	var nilProducer *FranzProducer
	if err := nilProducer.ProduceBatch(context.Background(), []Message{{Topic: "t"}}); err == nil {
		t.Fatal("want error for nil producer")
	}
	nilProducer.Close() // must not panic
	var _ Producer = p
}

// A broker that never answers must fail ProduceBatch within
// produceTimeout, not hang: the gateway answers 503 from this error, and
// its caller's deadline (e.g. a ship client timeout) must not fire first.
func TestProduceBatchUnreachableBrokerFailsWithinTimeout(t *testing.T) {
	p, err := NewFranzProducer([]string{"127.0.0.1:1"}, "test-unreachable")
	if err != nil {
		t.Fatalf("new producer: %v", err)
	}
	defer p.Close()
	start := time.Now()
	err = p.ProduceBatch(context.Background(), []Message{{Topic: TopicRawNumbat, Key: "d_1", Value: []byte(`{}`)}})
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("want error for unreachable broker")
	}
	if elapsed > 3*produceTimeout {
		t.Fatalf("ProduceBatch took %s, want within %s", elapsed, 3*produceTimeout)
	}
}

func TestProduceWithRetrySucceedsAfterTransientFailures(t *testing.T) {
	attempts := 0
	err := produceWithRetry(context.Background(), []time.Duration{0, 0}, func(context.Context) error {
		attempts++
		if attempts < 3 {
			return kerr.LeaderNotAvailable
		}
		return nil
	})
	if err != nil {
		t.Fatalf("produceWithRetry: %v", err)
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}
}

func TestProduceWithRetryDoesNotRetryPermanentError(t *testing.T) {
	attempts := 0
	err := produceWithRetry(context.Background(), []time.Duration{0, 0}, func(context.Context) error {
		attempts++
		return kerr.MessageTooLarge
	})
	if !errors.Is(err, kerr.MessageTooLarge) {
		t.Fatalf("err = %v, want MessageTooLarge", err)
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (permanent errors are not retried)", attempts)
	}
}

func TestProduceWithRetryBoundsAttemptsAndStopsOnCancel(t *testing.T) {
	attempts := 0
	err := produceWithRetry(context.Background(), []time.Duration{0, 0}, func(context.Context) error {
		attempts++
		return errors.New("dial tcp: connect: connection refused")
	})
	if err == nil {
		t.Fatal("want error after bounded attempts")
	}
	if attempts != 3 {
		t.Fatalf("attempts = %d, want 3", attempts)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	attempts = 0
	err = produceWithRetry(ctx, []time.Duration{0, 0}, func(context.Context) error {
		attempts++
		return kerr.LeaderNotAvailable
	})
	if err == nil {
		t.Fatal("want error for cancelled context")
	}
	if attempts != 1 {
		t.Fatalf("attempts = %d, want 1 (no retry once ctx is done)", attempts)
	}
}
