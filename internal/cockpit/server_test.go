package cockpit_test

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/cockpit"
	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func TestCockpitSSEBroadcastAndModesEndpoint(t *testing.T) {
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "nightjar.db"))
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	defer st.Close()

	srv, err := cockpit.New(cockpit.Config{
		Store:            st,
		Budget:           decider.DefaultBudgetPolicy(),
		RepoRoot:         "../..",
		ScoreAllSessions: true,
	})
	if err != nil {
		t.Fatalf("cockpit.New: %v", err)
	}

	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Connect an SSE client and verify AlertSink().Emit broadcasts an alert frame.
	sseCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, ts.URL+"/api/events", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect /api/events: %v", err)
	}
	defer resp.Body.Close()

	linesCh := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			linesCh <- sc.Text()
		}
		close(linesCh)
	}()

	// Emit a real alert through the pluggable sink adapter.
	_ = srv.AlertSink().Emit(context.Background(), store.AlertRecord{
		AlertID:    "alt_sse_test",
		SessionKey: "sess_sse_1",
		Agent:      "claude-code",
		Severity:   "high",
		CreatedAt:  time.Now().UTC(),
		UpdatedAt:  time.Now().UTC(),
	})

	gotAlertEvent := false
	for !gotAlertEvent {
		select {
		case ln, ok := <-linesCh:
			if !ok {
				t.Fatalf("SSE stream closed before alert event arrived")
			}
			if strings.Contains(ln, "alt_sse_test") {
				gotAlertEvent = true
			}
		case <-sseCtx.Done():
			t.Fatalf("timed out waiting for SSE alert broadcast")
		}
	}

	// 2. Verify /api/modes exposes all 4 Guardian operational modes.
	mResp, err := http.Get(ts.URL + "/api/modes")
	if err != nil {
		t.Fatalf("GET /api/modes: %v", err)
	}
	defer mResp.Body.Close()
	var modes map[string]any
	if err := json.NewDecoder(mResp.Body).Decode(&modes); err != nil {
		t.Fatalf("decode /api/modes: %v", err)
	}
	for _, k := range []string{"mode1_gate", "mode2_alert_triage", "mode3_session_audit", "mode4_canary_tuning"} {
		if _, ok := modes[k]; !ok {
			t.Fatalf("missing %s from /api/modes response", k)
		}
	}
}
