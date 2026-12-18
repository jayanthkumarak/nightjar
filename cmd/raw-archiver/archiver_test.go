package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/jayanthkumarak/nightjar/internal/kafka"
)

// --- fakes ---

type eventLog struct {
	mu     sync.Mutex
	events []string
}

func (l *eventLog) add(e string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, e)
}

func (l *eventLog) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.events...)
}

type fakeStore struct {
	mu      sync.Mutex
	log     *eventLog
	objects map[string][]byte
	putKeys []string
	err     error
}

func (s *fakeStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.objects)
}

func (s *fakeStore) Put(_ context.Context, key string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.err != nil {
		return s.err
	}
	if s.objects == nil {
		s.objects = map[string][]byte{}
	}
	s.objects[key] = append([]byte(nil), data...)
	s.putKeys = append(s.putKeys, key)
	if s.log != nil {
		s.log.add("put:" + key)
	}
	return nil
}

type fakeProducer struct {
	log  *eventLog
	msgs []kafka.Message
	err  error
}

func (p *fakeProducer) ProduceBatch(_ context.Context, msgs []kafka.Message) error {
	if p.err != nil {
		return p.err
	}
	p.msgs = append(p.msgs, msgs...)
	if p.log != nil {
		for _, m := range msgs {
			p.log.add("dlq:" + m.Topic)
		}
	}
	return nil
}

func (p *fakeProducer) Close() {}

type fakeConsumer struct {
	mu      sync.Mutex
	log     *eventLog
	batches [][]kafka.Consumed
	commits [][]kafka.Consumed
}

func (c *fakeConsumer) Fetch(ctx context.Context) ([]kafka.Consumed, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if len(c.batches) == 0 {
		// Avoid a hot spin in Run tests while staying responsive.
		time.Sleep(5 * time.Millisecond)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, nil
	}
	b := c.batches[0]
	c.batches = c.batches[1:]
	return b, nil
}

func (c *fakeConsumer) Commit(_ context.Context, msgs []kafka.Consumed) error {
	c.mu.Lock()
	c.commits = append(c.commits, append([]kafka.Consumed(nil), msgs...))
	c.mu.Unlock()
	if c.log != nil {
		c.log.add("commit")
	}
	return nil
}

func (c *fakeConsumer) Close() {}

func (c *fakeConsumer) committed() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, b := range c.commits {
		n += len(b)
	}
	return n
}

// --- helpers ---

var testReceived = time.Date(2026, 12, 17, 18, 4, 11, 231_000_000, time.UTC)

func envelopeBytes(t *testing.T, ingestID, deviceID string, receivedAt time.Time, record string) []byte {
	t.Helper()
	// Splice the record into the envelope verbatim, mirroring the
	// gateway's kafka.MarshalEnvelope encoding: the Kafka wire
	// carries the original line byte-identical (see
	// docs/normalizer.md), and this helper produces the same wire
	// bytes while letting tests omit fields for malformed cases.
	var b strings.Builder
	b.WriteString(`{"envelope_version":1,"ingest_id":`)
	writeJSONString(&b, ingestID)
	b.WriteString(`,"device_id":`)
	writeJSONString(&b, deviceID)
	b.WriteString(`,"user_ref":"u_test"`)
	if !receivedAt.IsZero() {
		b.WriteString(`,"received_at":`)
		writeJSONString(&b, receivedAt.UTC().Format(time.RFC3339Nano))
	}
	b.WriteString(`,"source":"numbat","schema_version":"0.5.0","record_type":"event","dedupe_key":`)
	writeJSONString(&b, deviceID+":event:evt_1")
	b.WriteString(`,"record":`)
	b.WriteString(record)
	b.WriteString(`}`)
	return []byte(b.String())
}

func writeJSONString(b *strings.Builder, s string) {
	enc, _ := json.Marshal(s)
	b.Write(enc)
}

func consumed(key string, value []byte) kafka.Consumed {
	return kafka.Consumed{Topic: kafka.TopicRawNumbat, Key: []byte(key), Value: value}
}

func newTestArchiver(store *fakeStore, prod *fakeProducer, cons *fakeConsumer) *Archiver {
	return NewArchiver(cons, store, prod, 32<<20, 5*time.Second, nil)
}

func decompressLines(t *testing.T, data []byte) []string {
	t.Helper()
	dec, err := zstd.NewReader(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	raw, err := io.ReadAll(dec)
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if text == "" {
		return nil
	}
	if !strings.HasSuffix(text, "\n") {
		t.Fatalf("decompressed output %q does not end with newline", text)
	}
	return strings.Split(strings.TrimSuffix(text, "\n"), "\n")
}

// A pass-through fake producer must satisfy kafka.Producer for wiring tests.
var _ kafka.Producer = (*fakeProducer)(nil)
var _ kafka.Consumer = (*fakeConsumer)(nil)

// --- tests ---

func TestArchiveRoundTripByteIdentical(t *testing.T) {
	records := []string{
		`{"schema_version":"0.5.0","record_type":"event","event_id":"evt_1","msg":"plain"}`,
		`{ "z": 1,  "a": [1, 2, 3], "nested": {"b": true} }`,
		"{\"msg\":\"héllo wörld → 世界\",\"emoji\":\"🚀\",\"accent\":\"café\"}",
		`{"path":"C:\\Users\\test","quote":"say \"hi\"","empty":""}`,
		`{"n":1e10,"f":0.30000000000000004,"arr":[{"x":null}]}`,
	}
	store := &fakeStore{}
	prod := &fakeProducer{}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, prod, cons)

	var msgs []kafka.Consumed
	for _, r := range records {
		msgs = append(msgs, consumed("d_19c2", envelopeBytes(t, "01JF6Z8Q4M2D3K9V7T1R5B8N0C", "d_19c2", testReceived, r)))
	}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	if len(store.objects) != 0 {
		t.Fatalf("objects flushed before threshold/flush: %v", store.putKeys)
	}
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	wantKey := "archive/raw/date=2026-12-17/hour=18/01JF6Z8Q4M2D3K9V7T1R5B8N0C.ndjson.zst"
	data, ok := store.objects[wantKey]
	if !ok {
		t.Fatalf("object %q not found, puts: %v", wantKey, store.putKeys)
	}
	got := decompressLines(t, data)
	if len(got) != len(records) {
		t.Fatalf("lines = %d, want %d: %q", len(got), len(records), got)
	}
	for i := range records {
		if got[i] != records[i] {
			t.Fatalf("line %d not byte-identical:\n got %q\nwant %q", i, got[i], records[i])
		}
	}
	if cons.committed() != len(records) {
		t.Fatalf("committed = %d, want %d", cons.committed(), len(records))
	}
	if a.recordsArchived != int64(len(records)) || a.filesFlushed != 1 {
		t.Fatalf("counters records=%d files=%d", a.recordsArchived, a.filesFlushed)
	}
}

func TestObjectKeyDerivationUTC(t *testing.T) {
	// 23:30 at -02:00 is 01:30 UTC the next day; hour must be zero-padded UTC.
	store := &fakeStore{}
	a := newTestArchiver(store, &fakeProducer{}, &fakeConsumer{})
	loc := time.FixedZone("UTC-2", -2*60*60)
	received := time.Date(2026, 12, 17, 23, 30, 0, 0, loc)
	msgs := []kafka.Consumed{consumed("d_1", envelopeBytes(t, "INGEST9", "d_1", received, `{"a":1}`))}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "archive/raw/date=2026-12-18/hour=01/INGEST9.ndjson.zst"
	if _, ok := store.objects[want]; !ok {
		t.Fatalf("puts = %v, want key %q", store.putKeys, want)
	}

	// Single-digit morning hour is zero-padded.
	store2 := &fakeStore{}
	a2 := newTestArchiver(store2, &fakeProducer{}, &fakeConsumer{})
	received2 := time.Date(2026, 1, 5, 5, 7, 0, 0, time.UTC)
	if err := a2.ProcessBatch(context.Background(), []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "INGEST9", "d_1", received2, `{"a":1}`)),
	}); err != nil {
		t.Fatal(err)
	}
	if err := a2.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	want2 := "archive/raw/date=2026-01-05/hour=05/INGEST9.ndjson.zst"
	if _, ok := store2.objects[want2]; !ok {
		t.Fatalf("puts = %v, want key %q", store2.putKeys, want2)
	}
	if got := bucketDateHour(received2); got != "2026-01-05/05" {
		t.Fatalf("bucketDateHour = %q", got)
	}
	if got := objectKey(bucketKey{Date: "2026-01-05", Hour: "05", IngestID: "INGEST9"}, 1); got != want2 {
		t.Fatalf("objectKey seq1 = %q, want %q", got, want2)
	}
	if got := objectKey(bucketKey{Date: "2026-01-05", Hour: "05", IngestID: "INGEST9"}, 3); got != "archive/raw/date=2026-01-05/hour=05/INGEST9-3.ndjson.zst" {
		t.Fatalf("objectKey seq3 = %q", got)
	}
}

func TestSecondFlushUsesSuffixNoClobber(t *testing.T) {
	store := &fakeStore{}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, &fakeProducer{}, cons)
	line1 := `{"event_id":"evt_1"}`
	line2 := `{"event_id":"evt_2"}`
	line3 := `{"event_id":"evt_3"}`

	flushWith := func(line string) {
		t.Helper()
		if err := a.ProcessBatch(context.Background(), []kafka.Consumed{
			consumed("d_1", envelopeBytes(t, "SAMEINGEST", "d_1", testReceived, line)),
		}); err != nil {
			t.Fatal(err)
		}
		if err := a.Flush(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	flushWith(line1)
	base := "archive/raw/date=2026-12-17/hour=18/SAMEINGEST.ndjson.zst"
	firstBytes := append([]byte(nil), store.objects[base]...)
	flushWith(line2)
	flushWith(line3)

	wantKeys := []string{
		base,
		"archive/raw/date=2026-12-17/hour=18/SAMEINGEST-2.ndjson.zst",
		"archive/raw/date=2026-12-17/hour=18/SAMEINGEST-3.ndjson.zst",
	}
	if len(store.putKeys) != 3 {
		t.Fatalf("puts = %v", store.putKeys)
	}
	for i, k := range wantKeys {
		if store.putKeys[i] != k {
			t.Fatalf("put %d = %q, want %q (all puts %v)", i, store.putKeys[i], k, store.putKeys)
		}
	}
	if !bytes.Equal(store.objects[base], firstBytes) {
		t.Fatal("first object was overwritten by a later flush")
	}
	if got := decompressLines(t, store.objects[wantKeys[0]]); len(got) != 1 || got[0] != line1 {
		t.Fatalf("base object lines = %v", got)
	}
	if got := decompressLines(t, store.objects[wantKeys[1]]); len(got) != 1 || got[0] != line2 {
		t.Fatalf("suffix-2 object lines = %v", got)
	}
	if got := decompressLines(t, store.objects[wantKeys[2]]); len(got) != 1 || got[0] != line3 {
		t.Fatalf("suffix-3 object lines = %v", got)
	}
	if cons.committed() != 3 {
		t.Fatalf("committed = %d, want 3", cons.committed())
	}
}

func TestSeparateBucketsSeparateFiles(t *testing.T) {
	store := &fakeStore{}
	a := newTestArchiver(store, &fakeProducer{}, &fakeConsumer{})
	hourLater := testReceived.Add(time.Hour)
	msgs := []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "INGESTA", "d_1", testReceived, `{"n":1}`)),
		consumed("d_1", envelopeBytes(t, "INGESTB", "d_1", testReceived, `{"n":2}`)),
		consumed("d_1", envelopeBytes(t, "INGESTA", "d_1", hourLater, `{"n":3}`)),
		consumed("d_1", envelopeBytes(t, "INGESTA", "d_1", testReceived, `{"n":4}`)),
	}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.objects) != 3 {
		t.Fatalf("objects = %v, want 3 buckets", store.putKeys)
	}
	kA := "archive/raw/date=2026-12-17/hour=18/INGESTA.ndjson.zst"
	if got := decompressLines(t, store.objects[kA]); len(got) != 2 || got[0] != `{"n":1}` || got[1] != `{"n":4}` {
		t.Fatalf("INGESTA hour=18 lines = %v", got)
	}
	if a.filesFlushed != 3 || a.recordsArchived != 4 {
		t.Fatalf("counters files=%d records=%d", a.filesFlushed, a.recordsArchived)
	}
}

func TestFlushCommitsOnlyAfterPut(t *testing.T) {
	log := &eventLog{}
	store := &fakeStore{log: log}
	prod := &fakeProducer{log: log}
	cons := &fakeConsumer{log: log}
	a := newTestArchiver(store, prod, cons)
	msgs := []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "ING1", "d_1", testReceived, `{"a":1}`)),
		consumed("d_1", envelopeBytes(t, "ING1", "d_1", testReceived, `{"a":2}`)),
	}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	if cons.committed() != 0 {
		t.Fatal("offsets committed before flush/PUT")
	}
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	events := log.snapshot()
	if len(events) != 2 || !strings.HasPrefix(events[0], "put:") || events[1] != "commit" {
		t.Fatalf("events = %v, want [put:..., commit]", events)
	}
	if len(cons.commits) != 1 || len(cons.commits[0]) != 2 {
		t.Fatalf("commits = %v", cons.commits)
	}
}

func TestFailedPutDoesNotCommit(t *testing.T) {
	store := &fakeStore{err: errors.New("s3 unavailable")}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, &fakeProducer{}, cons)
	if err := a.ProcessBatch(context.Background(), []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "ING1", "d_1", testReceived, `{"a":1}`)),
	}); err != nil {
		t.Fatal(err)
	}
	err := a.Flush(context.Background())
	if err == nil {
		t.Fatal("expected flush error for failed PUT")
	}
	if cons.committed() != 0 {
		t.Fatalf("committed %d offsets after failed PUT", cons.committed())
	}
	// A retry after the store recovers PUTs the same key (no suffix bump
	// before success) and only then commits.
	store.err = nil
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := "archive/raw/date=2026-12-17/hour=18/ING1.ndjson.zst"
	if len(store.putKeys) != 1 || store.putKeys[0] != want {
		t.Fatalf("puts = %v, want [%q]", store.putKeys, want)
	}
	if cons.committed() != 1 {
		t.Fatalf("committed = %d, want 1", cons.committed())
	}
}

func TestMalformedGoesToDLQWithoutRecordContent(t *testing.T) {
	secretLine := `{"event_id":"evt_secret","token":"DO_NOT_ARCHIVE_THIS"}`
	cases := []struct {
		name  string
		value []byte
		key   string
	}{
		{"unparseable", []byte(`{not json`), "d_bad"},
		{"missing record", envelopeBytes(t, "INGX", "d_1", testReceived, ""), "d_1"},
		{"missing ingest id", envelopeBytes(t, "", "d_1", testReceived, secretLine), "d_1"},
		{"missing received_at", envelopeBytes(t, "INGX", "d_1", time.Time{}, secretLine), "d_1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			// envelopeBytes with an empty record marshals "record":null;
			// normalise that case to a truly missing record field.
			value := tc.value
			if tc.name == "missing record" {
				value = []byte(`{"envelope_version":1,"ingest_id":"INGX","device_id":"d_1","received_at":"2026-12-17T18:04:11Z","source":"numbat"}`)
			}
			store := &fakeStore{}
			prod := &fakeProducer{}
			cons := &fakeConsumer{}
			a := newTestArchiver(store, prod, cons)
			if err := a.ProcessBatch(context.Background(), []kafka.Consumed{consumed(tc.key, value)}); err != nil {
				t.Fatal(err)
			}
			if err := a.Flush(context.Background()); err != nil {
				t.Fatal(err)
			}
			if len(store.objects) != 0 {
				t.Fatalf("malformed record was archived: %v", store.putKeys)
			}
			if len(prod.msgs) != 1 {
				t.Fatalf("dlq messages = %d, want 1", len(prod.msgs))
			}
			msg := prod.msgs[0]
			if msg.Topic != kafka.TopicDLQArchive {
				t.Fatalf("dlq topic = %q, want %q", msg.Topic, kafka.TopicDLQArchive)
			}
			payload := string(msg.Value)
			if strings.Contains(payload, "DO_NOT_ARCHIVE_THIS") || strings.Contains(payload, "evt_secret") {
				t.Fatalf("dlq payload leaks record content: %s", payload)
			}
			var dlq struct {
				DeviceID string `json:"device_id"`
				IngestID string `json:"ingest_id"`
				Reason   string `json:"reason"`
			}
			if err := json.Unmarshal(msg.Value, &dlq); err != nil {
				t.Fatalf("dlq payload not JSON: %v (%s)", err, payload)
			}
			if dlq.Reason == "" {
				t.Fatalf("dlq payload missing reason: %s", payload)
			}
			if a.malformed != 1 {
				t.Fatalf("malformed counter = %d, want 1", a.malformed)
			}
			// Handled: offsets commit after the DLQ produce so a poison
			// message cannot wedge the partition.
			if cons.committed() != 1 {
				t.Fatalf("committed = %d, want 1 (poison handled)", cons.committed())
			}
			if msg.Key == "" {
				t.Fatal("dlq message key is empty, want device id")
			}
		})
	}
}

func TestMalformedDLQCarriesIDsWhenPresent(t *testing.T) {
	store := &fakeStore{}
	prod := &fakeProducer{}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, prod, cons)
	// Missing record but device/ingest present: both must be carried.
	value := []byte(`{"envelope_version":1,"ingest_id":"INGKNOWN","device_id":"d_known","received_at":"2026-12-17T18:04:11Z","source":"numbat"}`)
	if err := a.ProcessBatch(context.Background(), []kafka.Consumed{consumed("d_known", value)}); err != nil {
		t.Fatal(err)
	}
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(prod.msgs) != 1 {
		t.Fatalf("dlq messages = %d", len(prod.msgs))
	}
	var dlq struct {
		DeviceID string `json:"device_id"`
		IngestID string `json:"ingest_id"`
	}
	if err := json.Unmarshal(prod.msgs[0].Value, &dlq); err != nil {
		t.Fatal(err)
	}
	if dlq.DeviceID != "d_known" || dlq.IngestID != "INGKNOWN" {
		t.Fatalf("dlq ids = %+v", dlq)
	}
	if prod.msgs[0].Key != "d_known" {
		t.Fatalf("dlq key = %q", prod.msgs[0].Key)
	}
}

func TestFailedDLQProduceDoesNotCommit(t *testing.T) {
	store := &fakeStore{}
	prod := &fakeProducer{err: errors.New("kafka unavailable")}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, prod, cons)
	msgs := []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "ING1", "d_1", testReceived, `{"a":1}`)),
		consumed("d_1", []byte(`{broken`)),
	}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	if err := a.Flush(context.Background()); err == nil {
		t.Fatal("expected flush error for failed DLQ produce")
	}
	if cons.committed() != 0 {
		t.Fatalf("committed %d after failed DLQ produce", cons.committed())
	}
}

func TestSizeThresholdFlushesAllBuffers(t *testing.T) {
	store := &fakeStore{}
	cons := &fakeConsumer{}
	prod := &fakeProducer{}
	// Each record line is >16 bytes uncompressed, so one record crosses
	// a 16-byte per-buffer threshold.
	a := NewArchiver(cons, store, prod, 16, time.Hour, nil)
	msgs := []kafka.Consumed{
		consumed("d_1", envelopeBytes(t, "INGA", "d_1", testReceived, `{"event_id":"evt_aaaaaaaaaaaaaaaa"}`)),
		consumed("d_1", envelopeBytes(t, "INGB", "d_1", testReceived, `{"x":1}`)),
	}
	if err := a.ProcessBatch(context.Background(), msgs); err != nil {
		t.Fatal(err)
	}
	// No explicit Flush call: the size threshold must have flushed ALL
	// buffers (including the small INGB buffer) and committed.
	if len(store.objects) != 2 {
		t.Fatalf("objects = %v, want both buckets flushed on size threshold", store.putKeys)
	}
	if cons.committed() != 2 {
		t.Fatalf("committed = %d, want 2", cons.committed())
	}
}

func TestFlushWithNothingPendingIsNoop(t *testing.T) {
	store := &fakeStore{}
	cons := &fakeConsumer{}
	a := newTestArchiver(store, &fakeProducer{}, cons)
	if err := a.Flush(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(store.putKeys) != 0 || cons.committed() != 0 {
		t.Fatalf("puts=%v commits=%d", store.putKeys, len(cons.commits))
	}
}

func TestParseEnvelopeValidation(t *testing.T) {
	if _, _, err := parseEnvelope(envelopeBytes(t, "ING1", "d_1", testReceived, `{"a":1}`)); err != nil {
		t.Fatalf("valid envelope rejected: %v", err)
	}
	bad := [][]byte{
		[]byte(`{`),
		[]byte(`{"ingest_id":"I","device_id":"d","received_at":"2026-12-17T18:04:11Z"}`),        // no record
		[]byte(`{"device_id":"d","received_at":"2026-12-17T18:04:11Z","record":{"a":1}}`),       // no ingest
		[]byte(`{"ingest_id":"I","device_id":"d","record":{"a":1}}`),                            // no received_at
		[]byte(`{"ingest_id":"I","device_id":"d","received_at":"not-a-time","record":{"a":1}}`), // bad time
	}
	for i, b := range bad {
		if _, _, err := parseEnvelope(b); err == nil {
			t.Fatalf("case %d: expected error for %s", i, b)
		}
	}
}

func TestRunIntervalFlushCommitsThenDrainsOnCancel(t *testing.T) {
	store := &fakeStore{}
	prod := &fakeProducer{}
	cons := &fakeConsumer{batches: [][]kafka.Consumed{
		{consumed("d_1", envelopeBytes(t, "INGRUN", "d_1", testReceived, `{"run":true}`))},
	}}
	a := NewArchiver(cons, store, prod, 32<<20, 30*time.Millisecond, nil)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx) }()

	deadline := time.Now().Add(5 * time.Second)
	for cons.committed() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if cons.committed() != 1 {
		cancel()
		t.Fatalf("interval flush did not commit within deadline; stored objects=%d", store.count())
	}
	if store.count() != 1 {
		t.Fatalf("stored objects = %d, want 1 interval-flushed object", store.count())
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run after cancel: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return after cancel (drain hung)")
	}
}

func TestRunSurfacesPutFailureWithoutCommit(t *testing.T) {
	store := &fakeStore{err: errors.New("s3 down")}
	cons := &fakeConsumer{batches: [][]kafka.Consumed{
		{consumed("d_1", envelopeBytes(t, "INGFAIL", "d_1", testReceived, `{"a":1}`))},
	}}
	// Tiny interval so the buffered record flushes promptly.
	a := NewArchiver(cons, store, &fakeProducer{}, 32<<20, time.Millisecond, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := a.Run(ctx); err == nil {
		t.Fatal("expected Run to surface the PUT failure")
	}
	if cons.committed() != 0 {
		t.Fatalf("committed %d after PUT failure in Run", cons.committed())
	}
}
