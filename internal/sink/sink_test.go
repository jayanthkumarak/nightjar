package sink

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

func TestMultiSinkSQLiteAndJSONL(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	jsonlPath := filepath.Join(t.TempDir(), "alerts.jsonl")
	ms := &MultiSink{Sinks: []AlertSink{
		&SQLiteSink{Store: st},
		&JSONLSink{Path: jsonlPath},
	}}

	a := store.AlertRecord{
		AlertID:       "alt_1",
		SessionKey:    "dev:ses_1",
		Agent:         "codex",
		Verdict:       "confirmed_malicious",
		Severity:      "critical",
		SeverityFloor: "critical",
		Reason:        "secret exfil",
	}
	if err := ms.Emit(ctx, a); err != nil {
		t.Fatalf("Emit: %v", err)
	}

	alerts, err := st.ListAlerts(ctx, 10)
	if err != nil || len(alerts) != 1 || alerts[0].AlertID != "alt_1" {
		t.Fatalf("unexpected SQLite alerts: %+v err=%v", alerts, err)
	}
	raw, err := os.ReadFile(jsonlPath)
	if err != nil || !strings.Contains(string(raw), `"alert_id":"alt_1"`) {
		t.Fatalf("unexpected JSONL output: %q err=%v", string(raw), err)
	}
}
