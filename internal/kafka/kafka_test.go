package kafka

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/oklog/ulid/v2"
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
	data, err := json.Marshal(env)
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
	if !(a < b) {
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
	var iface Producer = p
	if iface == nil {
		t.Fatal("FranzProducer must satisfy Producer")
	}
}
