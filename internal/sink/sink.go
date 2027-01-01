// Package sink defines the AlertSink seam (Prong 1: SQLite ledger, local
// JSONL log, macOS desktop notification; Prong 2: webhook/Slack/SIEM).
package sink

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

// AlertSink is the Prong-1 / Prong-2 alert delivery seam.
type AlertSink interface {
	Emit(ctx context.Context, alert store.AlertRecord) error
}

// SQLiteSink persists alerts durably into Store.
type SQLiteSink struct {
	Store store.Store
}

func (s *SQLiteSink) Emit(ctx context.Context, alert store.AlertRecord) error {
	if s.Store == nil {
		return nil
	}
	return s.Store.UpsertAlert(ctx, alert)
}

// JSONLSink appends one compact JSON line per alert to a local file.
type JSONLSink struct {
	Path string
	mu   sync.Mutex
}

func (s *JSONLSink) Emit(_ context.Context, alert store.AlertRecord) error {
	if s.Path == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if dir := filepath.Dir(s.Path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(s.Path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return err
}

// MacOSNotifySink shows a local macOS Notification Center banner using
// AppleScript argv parameters (zero shell interpolation).
type MacOSNotifySink struct {
	Enabled bool
}

func (s *MacOSNotifySink) Emit(ctx context.Context, alert store.AlertRecord) error {
	if alert.AutoResolved || alert.ResolutionStatus == store.AlertResolutionAutoResolved {
		return nil
	}
	if !s.Enabled || runtime.GOOS != "darwin" {
		return nil
	}
	title := fmt.Sprintf("Nightjar [%s]", strings.ToUpper(alert.Severity))
	if alert.TriageDisagreement {
		title = "Nightjar [TRIAGE DISAGREEMENT]"
	}
	body := fmt.Sprintf("%s (%s): %s", alert.Verdict, alert.Agent, clipNotify(alert.Reason, 160))
	// Pass title and body as argv to AppleScript `on run argv` so untrusted
	// text can never escape quotes or inject AppleScript code.
	script := `on run argv
display notification (item 2 of argv) with title (item 1 of argv)
end run`
	osascript := "osascript"
	if _, err := os.Stat("/usr/bin/osascript"); err == nil {
		osascript = "/usr/bin/osascript"
	}
	cmd := exec.CommandContext(ctx, osascript, "-e", script, title, body)
	_ = cmd.Run() // best-effort desktop notification
	return nil
}

func clipNotify(s string, max int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= max {
		return s
	}
	return s[:max] + "..."
}

// MultiSink fans out alerts to every configured sink.
type MultiSink struct {
	Sinks []AlertSink
}

func (m *MultiSink) Emit(ctx context.Context, alert store.AlertRecord) error {
	var firstErr error
	for _, sk := range m.Sinks {
		if sk == nil {
			continue
		}
		if err := sk.Emit(ctx, alert); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
