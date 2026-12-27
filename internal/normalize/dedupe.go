package normalize

import (
	"context"
	"sync"
)

// Deduper checks whether a dedupe key has already been persisted and
// records keys only after durable storage succeeds.
type Deduper interface {
	Contains(ctx context.Context, key string) (bool, error)
	Mark(ctx context.Context, keys []string) error
}

// MemoryDeduper is a thread-safe in-memory Deduper for tests and local runs.
type MemoryDeduper struct {
	mu   sync.RWMutex
	seen map[string]struct{}
}

func NewMemoryDeduper() *MemoryDeduper {
	return &MemoryDeduper{seen: make(map[string]struct{})}
}

func (d *MemoryDeduper) Contains(_ context.Context, key string) (bool, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	_, ok := d.seen[key]
	return ok, nil
}

func (d *MemoryDeduper) Mark(_ context.Context, keys []string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, k := range keys {
		d.seen[k] = struct{}{}
	}
	return nil
}

// MemoryWriter is an idempotent in-memory Writer for unit tests.
type MemoryWriter struct {
	mu         sync.Mutex
	events     map[string]AgentEvent
	signals    []Signal
	indicators []Indicator
	health     []DeviceHealth
}

func NewMemoryWriter() *MemoryWriter {
	return &MemoryWriter{events: make(map[string]AgentEvent)}
}

func (w *MemoryWriter) Write(_ context.Context, b Batch) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ev := range b.Events {
		w.events[ev.DedupeKey] = ev
	}
	w.signals = append(w.signals, b.Signals...)
	w.indicators = append(w.indicators, b.Indicators...)
	w.health = append(w.health, b.Health...)
	return nil
}

func (w *MemoryWriter) Flush(_ context.Context) error { return nil }

func (w *MemoryWriter) EventCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.events)
}
