//go:build integration

package ch_test

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/ClickHouse/clickhouse-go/v2"

	"github.com/jayanthkumarak/nightjar/internal/ch"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// TestReplayTwiceKeepsRowCounts replays the fixture corpus twice
// against a real ClickHouse and asserts the agent_events row count is
// unchanged after OPTIMIZE ... FINAL. Requires NJ_CLICKHOUSE_DSN.
// Not run by `make test`; CI runs it with -tags=integration.
func TestReplayTwiceKeepsRowCounts(t *testing.T) {
	dsn := os.Getenv("NJ_CLICKHOUSE_DSN")
	if dsn == "" {
		t.Skip("NJ_CLICKHOUSE_DSN not set")
	}
	ctx := context.Background()
	opts, err := clickhouse.ParseDSN(dsn)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := clickhouse.Open(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if err := conn.Exec(ctx, `TRUNCATE TABLE nightjar.agent_events`); err != nil {
		t.Fatal(err)
	}

	writer, err := ch.NewWriter(dsn, 10000, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()

	replay := func() {
		files, _ := filepath.Glob("../../testdata/numbat/*/*.ndjson")
		sort.Strings(files)
		for _, f := range files {
			fh, err := os.Open(f)
			if err != nil {
				t.Fatal(err)
			}
			sc := bufio.NewScanner(fh)
			sc.Buffer(make([]byte, 1024*1024), 1024*1024)
			for sc.Scan() {
				var probe struct {
					RecordType string `json:"record_type"`
					Endpoint   struct {
						DeviceID string `json:"device_id"`
					} `json:"endpoint"`
				}
				line := append([]byte(nil), sc.Bytes()...)
				if err := json.Unmarshal(line, &probe); err != nil {
					t.Fatal(err)
				}
				env := normalize.Envelope{
					EnvelopeVersion: 1, DeviceID: probe.Endpoint.DeviceID, UserRef: "u_test",
					ReceivedAt: time.Date(2026, 12, 17, 18, 4, 11, 0, time.UTC),
					Source:     "numbat", SchemaVersion: "0.5.0", RecordType: probe.RecordType,
					Record: json.RawMessage(line),
				}
				batch, err := normalize.Map(env, normalize.Enrichment{})
				if err != nil {
					t.Fatal(err)
				}
				if err := writer.Write(ctx, batch); err != nil {
					t.Fatal(err)
				}
			}
			fh.Close()
		}
		if err := writer.Flush(ctx); err != nil {
			t.Fatal(err)
		}
	}
	count := func() uint64 {
		if err := conn.Exec(ctx, `OPTIMIZE TABLE nightjar.agent_events FINAL`); err != nil {
			t.Fatal(err)
		}
		var n uint64
		if err := conn.QueryRow(ctx, `SELECT count() FROM nightjar.agent_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	replay()
	first := count()
	if first == 0 {
		t.Fatal("first replay wrote no rows")
	}
	replay()
	if second := count(); second != first {
		t.Fatalf("replay changed row count: first=%d second=%d", first, second)
	}
}
