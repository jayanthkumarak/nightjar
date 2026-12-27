package normalize_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

type fakeDeduper struct {
	hit bool
	err error
}

func (f fakeDeduper) Contains(_ context.Context, _ string) (bool, error) { return f.hit, f.err }
func (f fakeDeduper) Mark(_ context.Context, _ []string) error           { return nil }

type fakePublisher struct{ msgs []normalize.Outgoing }

func (f *fakePublisher) Publish(_ context.Context, msgs []normalize.Outgoing) error {
	f.msgs = append(f.msgs, msgs...)
	return nil
}

type failingOnceWriter struct {
	failed bool
	inner  *normalize.MemoryWriter
}

func (w *failingOnceWriter) Write(ctx context.Context, b normalize.Batch) error {
	if !w.failed {
		w.failed = true
		return errors.New("transient disk failure")
	}
	return w.inner.Write(ctx, b)
}

func (w *failingOnceWriter) Flush(ctx context.Context) error { return w.inner.Flush(ctx) }

func envelopeValue(t *testing.T) []byte {
	t.Helper()
	env := normalize.Envelope{
		EnvelopeVersion: 1, DeviceID: "d_1", UserRef: "u_1",
		ReceivedAt: time.Date(2026, 12, 17, 18, 4, 11, 0, time.UTC),
		Source:     "numbat", SchemaVersion: "0.5.0", RecordType: "event",
		DedupeKey: "d_1:event:evt_1",
		Record:    json.RawMessage(`{"record_type":"event","run_id":"run_1","event_id":"evt_1","source_agent":"claude-code","source_type":"hook","timestamp":"2026-12-17T14:00:20Z","session_id":"ses_1","event_type":"session.start"}`),
	}
	b, err := env.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestProcessDedupeHitDropsAndMissPasses(t *testing.T) {
	ctx := context.Background()
	writer, pub := normalize.NewMemoryWriter(), &fakePublisher{}
	svc := &normalize.Service{Deduper: fakeDeduper{hit: false}, Writer: writer, Publisher: pub}
	if err := svc.Process(ctx, [][]byte{envelopeValue(t)}); err != nil {
		t.Fatal(err)
	}
	if writer.EventCount() != 1 || len(pub.msgs) != 1 {
		t.Fatalf("miss: events=%d published=%d", writer.EventCount(), len(pub.msgs))
	}
	if pub.msgs[0].Topic != normalize.TopicEventsNormalized || pub.msgs[0].Key != "d_1:ses_1" {
		t.Fatalf("published: %+v", pub.msgs[0])
	}

	writer2, pub2 := normalize.NewMemoryWriter(), &fakePublisher{}
	svc2 := &normalize.Service{Deduper: fakeDeduper{hit: true}, Writer: writer2, Publisher: pub2}
	if err := svc2.Process(ctx, [][]byte{envelopeValue(t)}); err != nil {
		t.Fatal(err)
	}
	if writer2.EventCount() != 0 || len(pub2.msgs) != 0 {
		t.Fatalf("hit must drop: events=%d published=%d", writer2.EventCount(), len(pub2.msgs))
	}

	writer3 := normalize.NewMemoryWriter()
	svc3 := &normalize.Service{Deduper: fakeDeduper{err: errors.New("deduper down")}, Writer: writer3, Publisher: &fakePublisher{}}
	if err := svc3.Process(ctx, [][]byte{envelopeValue(t)}); err != nil {
		t.Fatal(err)
	}
	if writer3.EventCount() != 1 {
		t.Fatalf("deduper error must not drop: events=%d", writer3.EventCount())
	}
}

// Regression test for the Phase 1 critical dedupe-before-write bug:
// a transient write error must NOT mark keys seen, so redelivery succeeds.
func TestProcessFailedWriteDoesNotDropRedelivery(t *testing.T) {
	ctx := context.Background()
	deduper := normalize.NewMemoryDeduper()
	writer := &failingOnceWriter{inner: normalize.NewMemoryWriter()}
	svc := &normalize.Service{Deduper: deduper, Writer: writer}

	v := envelopeValue(t)
	if err := svc.Process(ctx, [][]byte{v}); err == nil {
		t.Fatal("expected first write to fail")
	}
	if err := svc.Process(ctx, [][]byte{v}); err != nil {
		t.Fatalf("redelivery failed: %v", err)
	}
	if writer.inner.EventCount() != 1 {
		t.Fatalf("events after redelivery = %d, want 1", writer.inner.EventCount())
	}
	// Third delivery is now a true duplicate and should be skipped.
	if err := svc.Process(ctx, [][]byte{v}); err != nil {
		t.Fatalf("third delivery failed: %v", err)
	}
	if writer.inner.EventCount() != 1 {
		t.Fatalf("events after duplicate = %d, want 1", writer.inner.EventCount())
	}
}

func TestSecondIdenticalWriteIsNoOp(t *testing.T) {
	ctx := context.Background()
	writer := normalize.NewMemoryWriter()
	svc := &normalize.Service{Deduper: normalize.NewMemoryDeduper(), Writer: writer, Publisher: &fakePublisher{}}
	v := envelopeValue(t)
	if err := svc.Process(ctx, [][]byte{v}); err != nil {
		t.Fatal(err)
	}
	first := writer.EventCount()
	if err := svc.Process(ctx, [][]byte{v}); err != nil {
		t.Fatal(err)
	}
	if writer.EventCount() != first || first != 1 {
		t.Fatalf("replay changed row count: first=%d after=%d", first, writer.EventCount())
	}
}

func TestProcessMalformedGoesToDLQ(t *testing.T) {
	writer, pub := normalize.NewMemoryWriter(), &fakePublisher{}
	svc := &normalize.Service{Deduper: fakeDeduper{}, Writer: writer, Publisher: pub}
	if err := svc.Process(context.Background(), [][]byte{[]byte("{not json")}); err != nil {
		t.Fatal(err)
	}
	if len(pub.msgs) != 1 || pub.msgs[0].Topic != normalize.TopicDLQNormalize {
		t.Fatalf("dlq: %+v", pub.msgs)
	}
	if writer.EventCount() != 0 {
		t.Fatalf("malformed wrote events")
	}
	if string(pub.msgs[0].Value) == "" {
		t.Fatal("empty dlq payload")
	}
}
