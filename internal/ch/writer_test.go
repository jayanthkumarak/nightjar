package ch_test

import (
	"context"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/ch"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

func eventBatch() normalize.Batch {
	ts := time.Date(2026, 12, 17, 14, 0, 20, 0, time.UTC)
	return normalize.Batch{
		Events:     []normalize.AgentEvent{{DeviceID: "d_1", SessionKey: "d_1:ses_1", TS: ts, ReceivedAt: ts, EventID: "evt_1"}},
		Indicators: []normalize.Indicator{{Type: "domain", Value: "x.example", Count: 2, FirstSeen: ts, LastSeen: ts}},
	}
}

func TestBatchWriterFlushesAtMaxRowsAndOnFlush(t *testing.T) {
	var flushed []normalize.Batch
	w := ch.NewBatchWriter(func(_ context.Context, b normalize.Batch) error {
		flushed = append(flushed, b)
		return nil
	}, 3, time.Hour)
	ctx := context.Background()
	if err := w.Write(ctx, eventBatch()); err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 0 {
		t.Fatalf("flushed early: %d", len(flushed))
	}
	if err := w.Write(ctx, eventBatch()); err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 1 || flushed[0].Rows() != 4 {
		t.Fatalf("flush at max rows: %+v", flushed)
	}
	// Explicit flush of an empty buffer is a no-op.
	if err := w.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if len(flushed) != 1 {
		t.Fatalf("empty flush wrote: %d", len(flushed))
	}
}

func TestMemoryWriterSecondWriteNoOpAndIndicatorKeepsHighest(t *testing.T) {
	ctx := context.Background()
	w := ch.NewMemoryWriter()
	b := eventBatch()
	if err := w.Write(ctx, b); err != nil {
		t.Fatal(err)
	}
	if err := w.Write(ctx, b); err != nil {
		t.Fatal(err)
	}
	if w.EventCount() != 1 || w.IndicatorCount() != 1 {
		t.Fatalf("counts = %d/%d", w.EventCount(), w.IndicatorCount())
	}
	// A lower indicator count does not replace the higher one.
	lower := eventBatch()
	lower.Indicators[0].Count = 1
	if err := w.Write(ctx, lower); err != nil {
		t.Fatal(err)
	}
	if w.IndicatorCount() != 1 {
		t.Fatalf("indicator count rows = %d", w.IndicatorCount())
	}
}
