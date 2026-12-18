package ch

import (
	"context"
	"fmt"
	"sync"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"
	"github.com/ClickHouse/clickhouse-go/v2/lib/driver"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

const DefaultMaxRows = 10000

// FlushFunc persists one accumulated batch.
type FlushFunc func(ctx context.Context, b normalize.Batch) error

// BatchWriter buffers rows and flushes at MaxRows or Interval, or on
// an explicit Flush. It implements normalize.Writer.
type BatchWriter struct {
	flush    FlushFunc
	maxRows  int
	interval time.Duration
	now      func() time.Time

	mu      sync.Mutex
	pending normalize.Batch
	last    time.Time
}

func NewBatchWriter(flush FlushFunc, maxRows int, interval time.Duration) *BatchWriter {
	if maxRows <= 0 {
		maxRows = DefaultMaxRows
	}
	if interval <= 0 {
		interval = time.Second
	}
	return &BatchWriter{flush: flush, maxRows: maxRows, interval: interval, now: time.Now, last: time.Now()}
}

func (w *BatchWriter) Write(ctx context.Context, b normalize.Batch) error {
	w.mu.Lock()
	w.pending.Events = append(w.pending.Events, b.Events...)
	w.pending.Signals = append(w.pending.Signals, b.Signals...)
	w.pending.Indicators = append(w.pending.Indicators, b.Indicators...)
	w.pending.Health = append(w.pending.Health, b.Health...)
	due := w.pending.Rows() >= w.maxRows || w.now().Sub(w.last) >= w.interval
	w.mu.Unlock()
	if due {
		return w.Flush(ctx)
	}
	return nil
}

func (w *BatchWriter) Flush(ctx context.Context) error {
	w.mu.Lock()
	b := w.pending
	w.pending = normalize.Batch{}
	w.last = w.now()
	w.mu.Unlock()
	if b.Rows() == 0 {
		return nil
	}
	if w.flush == nil {
		return fmt.Errorf("clickhouse flush function is not configured")
	}
	return w.flush(ctx, b)
}

// Writer is the production ClickHouse writer.
type Writer struct {
	*BatchWriter
	conn driver.Conn
}

// NewWriter opens a native ClickHouse connection and wraps it in a BatchWriter.
func NewWriter(dsn string, maxRows int, interval time.Duration) (*Writer, error) {
	opts, err := clickhouse.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("parse clickhouse dsn: %w", err)
	}
	conn, err := clickhouse.Open(opts)
	if err != nil {
		return nil, fmt.Errorf("open clickhouse: %w", err)
	}
	w := &Writer{conn: conn}
	w.BatchWriter = NewBatchWriter(w.insert, maxRows, interval)
	return w, nil
}

func (w *Writer) Close() error {
	if w == nil || w.conn == nil {
		return nil
	}
	return w.conn.Close()
}

func (w *Writer) insert(ctx context.Context, b normalize.Batch) error {
	if len(b.Events) > 0 {
		batch, err := w.conn.PrepareBatch(ctx, `INSERT INTO nightjar.agent_events (
			device_id, user_ref, session_key, session_id, session_tree_id, parent_session_id, run_id,
			ts, received_at, event_id, agent, capture, kind, actor, target, mcp_server, mcp_tool,
			decision, approval_status, approval_actor, exit_code, model, model_provider, project_path,
			text, tool_input, tool_result, numbat_rule_id, severity, expire_at, raw)`)
		if err != nil {
			return err
		}
		for _, e := range b.Events {
			if err := batch.Append(e.DeviceID, e.UserRef, e.SessionKey, e.SessionID, e.SessionTreeID,
				e.ParentSessionID, e.RunID, e.TS, e.ReceivedAt, e.EventID, e.Agent, e.Capture, e.Kind,
				e.Actor, e.Target, e.MCPServer, e.MCPTool, e.Decision, e.ApprovalStatus, e.ApprovalActor,
				e.ExitCode, e.Model, e.ModelProvider, e.ProjectPath, e.Text, e.ToolInput, e.ToolResult,
				e.NumbatRuleID, e.Severity, e.ExpireAt, e.Raw); err != nil {
				return err
			}
		}
		if err := batch.Send(); err != nil {
			return err
		}
	}
	if len(b.Signals) > 0 {
		batch, err := w.conn.PrepareBatch(ctx, `INSERT INTO nightjar.signals (
			session_key, ts, signal_id, event_id, source, score, category, severity)`)
		if err != nil {
			return err
		}
		for _, s := range b.Signals {
			if err := batch.Append(s.SessionKey, s.TS, s.SignalID, s.EventID, s.Source, s.Score, s.Category, s.Severity); err != nil {
				return err
			}
		}
		if err := batch.Send(); err != nil {
			return err
		}
	}
	if len(b.Indicators) > 0 {
		batch, err := w.conn.PrepareBatch(ctx, `INSERT INTO nightjar.indicators (
			type, value, count, first_seen, last_seen, sample_event_id)`)
		if err != nil {
			return err
		}
		for _, i := range b.Indicators {
			if err := batch.Append(i.Type, i.Value, i.Count, i.FirstSeen, i.LastSeen, i.SampleEventID); err != nil {
				return err
			}
		}
		if err := batch.Send(); err != nil {
			return err
		}
	}
	if len(b.Health) > 0 {
		batch, err := w.conn.PrepareBatch(ctx, `INSERT INTO nightjar.device_health (
			device_id, ts, payload, ship_lag_bytes, hook_status)`)
		if err != nil {
			return err
		}
		for _, h := range b.Health {
			if err := batch.Append(h.DeviceID, h.TS, h.Payload, h.ShipLagBytes, h.HookStatus); err != nil {
				return err
			}
		}
		if err := batch.Send(); err != nil {
			return err
		}
	}
	return nil
}

// MemoryWriter is an in-memory stand-in for ClickHouse used by unit
// tests. Agent events key on the table ORDER BY (device_id,
// session_key, ts, event_id) and keep the row with the latest
// received_at, mirroring ReplacingMergeTree(received_at) after
// OPTIMIZE ... FINAL. Indicators key on (type, value) and keep the
// highest count, mirroring ReplacingMergeTree(count).
type MemoryWriter struct {
	mu         sync.Mutex
	events     map[string]normalize.AgentEvent
	indicators map[string]normalize.Indicator
	Signals    []normalize.Signal
	Health     []normalize.DeviceHealth
	Writes     int
}

func NewMemoryWriter() *MemoryWriter {
	return &MemoryWriter{
		events:     make(map[string]normalize.AgentEvent),
		indicators: make(map[string]normalize.Indicator),
	}
}

func (m *MemoryWriter) Write(_ context.Context, b normalize.Batch) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.Writes++
	for _, e := range b.Events {
		key := fmt.Sprintf("%s\x00%s\x00%s\x00%s", e.DeviceID, e.SessionKey, e.TS.Format(time.RFC3339Nano), e.EventID)
		if old, ok := m.events[key]; !ok || e.ReceivedAt.After(old.ReceivedAt) || e.ReceivedAt.Equal(old.ReceivedAt) {
			m.events[key] = e
		}
	}
	for _, ind := range b.Indicators {
		key := ind.Type + "\x00" + ind.Value
		if old, ok := m.indicators[key]; !ok || ind.Count >= old.Count {
			m.indicators[key] = ind
		}
	}
	m.Signals = append(m.Signals, b.Signals...)
	m.Health = append(m.Health, b.Health...)
	return nil
}

func (m *MemoryWriter) Flush(_ context.Context) error { return nil }

// EventCount returns the deduplicated agent_events row count.
func (m *MemoryWriter) EventCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.events)
}

// IndicatorCount returns the deduplicated indicators row count.
func (m *MemoryWriter) IndicatorCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.indicators)
}
