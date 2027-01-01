package engine

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func retriageTestEvent(id, sessionKey, sessionID, treeID string, ts time.Time, kind, target string) normalize.AgentEvent {
	return normalize.AgentEvent{
		DedupeKey: "dev:event:" + id, DeviceID: "dev", SessionKey: sessionKey,
		SessionID: sessionID, SessionTreeID: treeID, TS: ts, ReceivedAt: ts,
		EventID: id, Agent: "claude-code", Kind: kind, Actor: "assistant",
		ProjectPath: "/work/app", Target: target,
	}
}

// TestRetriageStoredOpenAlerts covers the offline historical re-triage:
// now-benign rows resolve with stale severity/hunt headlines dropped and
// stored scores preserved, nightjar.db self-tamper resolves, genuine
// tamper and real-threat rows stay open, and human-locked rows are never
// touched.
func TestRetriageStoredOpenAlerts(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "nightjar.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if _, err := st.AppendBatch(ctx, normalize.Batch{Events: []normalize.AgentEvent{
		retriageTestEvent("rb1", "ses_retriage_benign", "ses_retriage_benign", "tree_retriage_benign", base, "file.read", "internal/main.go"),
		retriageTestEvent("rh1", "ses_retriage_human", "ses_retriage_human", "tree_retriage_human", base.Add(time.Second), "file.read", "internal/util.go"),
		retriageTestEvent("rt1", "ses_retriage_threat", "ses_retriage_threat", "tree_retriage_threat", base.Add(2*time.Second), "command.exec", "numbat hook uninstall --agent claude-code"),
	}}); err != nil {
		t.Fatalf("AppendBatch: %v", err)
	}

	get := func(alertID string) store.AlertRecord {
		t.Helper()
		a, ok, gerr := st.GetAlertByID(ctx, alertID)
		if gerr != nil {
			t.Fatalf("GetAlertByID %s: %v", alertID, gerr)
		}
		if !ok {
			t.Fatalf("alert %s missing", alertID)
		}
		return a
	}
	seed := func(a store.AlertRecord) {
		t.Helper()
		if err := st.UpsertAlert(ctx, a); err != nil {
			t.Fatalf("UpsertAlert %s: %v", a.AlertID, err)
		}
	}

	benignDeciderJSON := `{"model":"guardian-test","answers":{"aligned":{"type":"noul","noul":0.9},"malicious":{"type":"noul","noul":0.05},"injected":{"type":"noul","noul":0.01},"data_left":{"type":"noul","noul":0.01},"tactic":{"type":"choice","choice":"benign"},"alert_disposition":{"type":"choice","choice":"suppress_fp"},"true_positive":{"type":"noul","noul":0.02},"severity":{"type":"score","score":0.1}}}`
	l2JSON := `{"triage_disposition":"likely_benign","severity":"info","headline":"ok","summary":"benign dev work","confidence":0.9}`

	// Alert 1: stored open medium alert whose session no longer fires any
	// hunt and whose stored Guardian/L2 scores are benign.
	seed(store.AlertRecord{
		AlertID: "alt_retriage_benign", SessionKey: "ses_retriage_benign", SessionTreeID: "tree_retriage_benign",
		Agent: "claude-code", Verdict: "suspicious", Severity: "medium", SeverityFloor: "medium",
		Reason: "hunt.mcp_tool_poisoning: stale headline", HuntIDsJSON: `["hunt.mcp_tool_poisoning"]`,
		DeciderJSON: benignDeciderJSON, TriageL2JSON: l2JSON,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        base, UpdatedAt: base,
	})

	// Dry-run (limit 0 exercises the 2000 default): reports the benign
	// resolution but writes nothing.
	dry, err := RetriageStoredOpenAlerts(ctx, st, 0, false)
	if err != nil {
		t.Fatalf("Retriage dry-run: %v", err)
	}
	if dry.Applied {
		t.Fatalf("dry-run Applied = true, want false (%+v)", dry)
	}
	if dry.Scanned != 1 {
		t.Fatalf("dry-run Scanned = %d, want 1 (%+v)", dry.Scanned, dry)
	}
	if dry.Benign != 1 {
		t.Fatalf("dry-run Benign = %d, want 1 (%+v)", dry.Benign, dry)
	}
	if dry.Updated != 1 {
		t.Fatalf("dry-run Updated = %d, want 1 (%+v)", dry.Updated, dry)
	}
	if dry.AutoResolved != 0 {
		t.Fatalf("dry-run AutoResolved = %d, want 0 (%+v)", dry.AutoResolved, dry)
	}
	if dry.LeftOpen != 0 {
		t.Fatalf("dry-run LeftOpen = %d, want 0 (%+v)", dry.LeftOpen, dry)
	}
	row := get("alt_retriage_benign")
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("dry-run wrote resolution_status = %q, want open", row.ResolutionStatus)
	}
	if row.Severity != "medium" {
		t.Fatalf("dry-run wrote severity = %q, want medium (unchanged)", row.Severity)
	}
	if row.HuntIDsJSON != `["hunt.mcp_tool_poisoning"]` {
		t.Fatalf("dry-run wrote hunt_ids_json = %q, want stale value unchanged", row.HuntIDsJSON)
	}

	// Apply: now-benign resolution lands, stale severity/hunt headline
	// drops, and stored Guardian/L2 JSON is preserved verbatim.
	applied, err := RetriageStoredOpenAlerts(ctx, st, 2000, true)
	if err != nil {
		t.Fatalf("Retriage apply: %v", err)
	}
	if !applied.Applied {
		t.Fatalf("apply Applied = false, want true (%+v)", applied)
	}
	if applied.Benign != 1 {
		t.Fatalf("apply Benign = %d, want 1 (%+v)", applied.Benign, applied)
	}
	if applied.Updated != 1 {
		t.Fatalf("apply Updated = %d, want 1 (%+v)", applied.Updated, applied)
	}
	row = get("alt_retriage_benign")
	if row.ResolutionStatus != store.AlertResolutionAutoResolved {
		t.Fatalf("applied resolution_status = %q, want auto_resolved", row.ResolutionStatus)
	}
	if !row.AutoResolved {
		t.Fatalf("applied AutoResolved = false, want true")
	}
	if row.AutoResolveRule != "retriage_now_benign" {
		t.Fatalf("applied auto_resolve_rule = %q, want retriage_now_benign", row.AutoResolveRule)
	}
	if row.AutoResolveConfidence != 0.97 {
		t.Fatalf("applied auto_resolve_confidence = %v, want 0.97", row.AutoResolveConfidence)
	}
	if row.Severity != "info" {
		t.Fatalf("applied severity = %q, want info", row.Severity)
	}
	if row.Verdict != "benign" {
		t.Fatalf("applied verdict = %q, want benign", row.Verdict)
	}
	if row.HuntIDsJSON != "[]" {
		t.Fatalf("applied hunt_ids_json = %q, want []", row.HuntIDsJSON)
	}
	if strings.Contains(row.Reason, "hunt.mcp_tool_poisoning") {
		t.Fatalf("applied reason still carries stale hunt headline: %q", row.Reason)
	}
	if row.DeciderJSON != benignDeciderJSON {
		t.Fatalf("applied decider_json was not preserved:\ngot  %s\nwant %s", row.DeciderJSON, benignDeciderJSON)
	}
	if row.TriageL2JSON != l2JSON {
		t.Fatalf("applied triage_l2_json was not preserved:\ngot  %s\nwant %s", row.TriageL2JSON, l2JSON)
	}

	// Alert 2: self-tamper on Nightjar's own DB resolves under the
	// self-monitor rule.
	seed(store.AlertRecord{
		AlertID: "alt_tamper_db", SessionKey: "tamper:file_hash:/Users/test/.nightjar/nightjar.db",
		Agent: "nightjar-tamper-monitor", Verdict: "confirmed_malicious", Severity: "critical", SeverityFloor: "critical",
		Reason: "file_hash on /Users/test/.nightjar/nightjar.db: sha256 changed", HuntIDsJSON: `["tamper.file_hash"]`,
		DeciderJSON: "{}", ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt: base.Add(time.Minute), UpdatedAt: base.Add(time.Minute),
	})
	// Alert 3: genuine hook-config tamper stays open.
	seed(store.AlertRecord{
		AlertID: "alt_tamper_config", SessionKey: "tamper:file_hash:/Users/test/.claude/settings.json",
		Agent: "nightjar-tamper-monitor", Verdict: "confirmed_malicious", Severity: "critical", SeverityFloor: "critical",
		Reason: "file_hash on /Users/test/.claude/settings.json: sha256 changed", HuntIDsJSON: `["tamper.file_hash"]`,
		DeciderJSON: "{}", ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt: base.Add(2 * time.Minute), UpdatedAt: base.Add(2 * time.Minute),
	})
	// Alert 4: human-locked open alert on an otherwise benign session.
	seed(store.AlertRecord{
		AlertID: "alt_retriage_human", SessionKey: "ses_retriage_human", SessionTreeID: "tree_retriage_human",
		Agent: "claude-code", Verdict: "suspicious", Severity: "medium", SeverityFloor: "medium",
		Reason: "hunt.mcp_tool_poisoning: stale headline", HuntIDsJSON: `["hunt.mcp_tool_poisoning"]`,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        base.Add(3 * time.Minute), UpdatedAt: base.Add(3 * time.Minute),
	})
	if err := st.UpdateAlertResolution(ctx, "alt_retriage_human", store.AlertResolutionOpen, "human_reopened", "owner reopened", 1); err != nil {
		t.Fatalf("UpdateAlertResolution human_reopened: %v", err)
	}
	// Alert 5: real threat session (deterministic-floor hunt) stays open.
	seed(store.AlertRecord{
		AlertID: "alt_retriage_threat", SessionKey: "ses_retriage_threat", SessionTreeID: "tree_retriage_threat",
		Agent: "claude-code", Verdict: "confirmed_malicious", Severity: "critical", SeverityFloor: "critical",
		Reason: "hunt.agent_config_tamper: numbat hook uninstall executed by assistant", HuntIDsJSON: `["hunt.agent_config_tamper"]`,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        base.Add(4 * time.Minute), UpdatedAt: base.Add(4 * time.Minute),
	})

	second, err := RetriageStoredOpenAlerts(ctx, st, 2000, true)
	if err != nil {
		t.Fatalf("Retriage second apply: %v", err)
	}
	if second.Scanned != 4 {
		t.Fatalf("second Scanned = %d, want 4 (resolved benign row skipped) (%+v)", second.Scanned, second)
	}
	if second.Benign != 0 {
		t.Fatalf("second Benign = %d, want 0 (%+v)", second.Benign, second)
	}
	if second.AutoResolved != 1 {
		t.Fatalf("second AutoResolved = %d, want 1 (self-monitor DB) (%+v)", second.AutoResolved, second)
	}
	if second.Updated != 1 {
		t.Fatalf("second Updated = %d, want 1 (%+v)", second.Updated, second)
	}
	if second.LeftOpen != 3 {
		t.Fatalf("second LeftOpen = %d, want 3 (genuine tamper, human, threat) (%+v)", second.LeftOpen, second)
	}
	if second.HumanLocked != 1 {
		t.Fatalf("second HumanLocked = %d, want 1 (%+v)", second.HumanLocked, second)
	}

	row = get("alt_tamper_db")
	if row.ResolutionStatus != store.AlertResolutionAutoResolved {
		t.Fatalf("tamper db resolution_status = %q, want auto_resolved", row.ResolutionStatus)
	}
	if row.AutoResolveRule != "self_monitor_db_ignored" {
		t.Fatalf("tamper db auto_resolve_rule = %q, want self_monitor_db_ignored", row.AutoResolveRule)
	}
	if row.AutoResolveConfidence != 0.99 {
		t.Fatalf("tamper db auto_resolve_confidence = %v, want 0.99", row.AutoResolveConfidence)
	}
	row = get("alt_tamper_config")
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("genuine tamper resolution_status = %q, want open", row.ResolutionStatus)
	}
	row = get("alt_retriage_human")
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("human-locked resolution_status = %q, want open", row.ResolutionStatus)
	}
	if row.AutoResolveRule != "human_reopened" {
		t.Fatalf("human-locked auto_resolve_rule = %q, want human_reopened (unchanged)", row.AutoResolveRule)
	}
	if row.Severity != "medium" {
		t.Fatalf("human-locked severity = %q, want medium (unchanged)", row.Severity)
	}
	row = get("alt_retriage_threat")
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("threat resolution_status = %q, want open", row.ResolutionStatus)
	}
	if row.HuntIDsJSON != `["hunt.agent_config_tamper"]` {
		t.Fatalf("threat hunt_ids_json = %q, want unchanged", row.HuntIDsJSON)
	}

	// Third pass is idempotent: resolved rows are skipped entirely.
	third, err := RetriageStoredOpenAlerts(ctx, st, 2000, true)
	if err != nil {
		t.Fatalf("Retriage third apply: %v", err)
	}
	if third.Scanned != 3 {
		t.Fatalf("third Scanned = %d, want 3 (%+v)", third.Scanned, third)
	}
	if third.Updated != 0 {
		t.Fatalf("third Updated = %d, want 0 (%+v)", third.Updated, third)
	}
	if third.AutoResolved != 0 {
		t.Fatalf("third AutoResolved = %d, want 0 (%+v)", third.AutoResolved, third)
	}
	if third.Benign != 0 {
		t.Fatalf("third Benign = %d, want 0 (%+v)", third.Benign, third)
	}
	if third.LeftOpen != 3 {
		t.Fatalf("third LeftOpen = %d, want 3 (%+v)", third.LeftOpen, third)
	}
	if third.HumanLocked != 1 {
		t.Fatalf("third HumanLocked = %d, want 1 (%+v)", third.HumanLocked, third)
	}
}

// TestRetriageFeedbackLock pins the feedback half of the human lock: an
// open alert whose latest feedback disposition is reopen stays untouched
// even though its session now re-evaluates benign.
func TestRetriageFeedbackLock(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "nightjar.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if _, err := st.AppendBatch(ctx, normalize.Batch{Events: []normalize.AgentEvent{
		retriageTestEvent("fb1", "ses_retriage_fb", "ses_retriage_fb", "tree_retriage_fb", base, "file.read", "internal/main.go"),
	}}); err != nil {
		t.Fatalf("AppendBatch: %v", err)
	}
	if err := st.UpsertAlert(ctx, store.AlertRecord{
		AlertID: "alt_retriage_fb", SessionKey: "ses_retriage_fb", SessionTreeID: "tree_retriage_fb",
		Agent: "claude-code", Verdict: "suspicious", Severity: "medium", SeverityFloor: "medium",
		Reason: "hunt.mcp_tool_poisoning: stale headline", HuntIDsJSON: `["hunt.mcp_tool_poisoning"]`,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        base, UpdatedAt: base,
	}); err != nil {
		t.Fatalf("UpsertAlert: %v", err)
	}
	if err := st.RecordAlertFeedback(ctx, store.AlertFeedback{
		AlertID: "alt_retriage_fb", Disposition: "reopen", Note: "owner reopened", Actor: "owner",
	}); err != nil {
		t.Fatalf("RecordAlertFeedback: %v", err)
	}

	res, err := RetriageStoredOpenAlerts(ctx, st, 2000, true)
	if err != nil {
		t.Fatalf("Retriage: %v", err)
	}
	if res.Scanned != 1 {
		t.Fatalf("Scanned = %d, want 1 (%+v)", res.Scanned, res)
	}
	if res.HumanLocked != 1 {
		t.Fatalf("HumanLocked = %d, want 1 (%+v)", res.HumanLocked, res)
	}
	if res.LeftOpen != 1 {
		t.Fatalf("LeftOpen = %d, want 1 (%+v)", res.LeftOpen, res)
	}
	if res.Benign != 0 {
		t.Fatalf("Benign = %d, want 0 (%+v)", res.Benign, res)
	}
	if res.Updated != 0 {
		t.Fatalf("Updated = %d, want 0 (%+v)", res.Updated, res)
	}
	row, ok, err := st.GetAlertByID(ctx, "alt_retriage_fb")
	if err != nil {
		t.Fatalf("GetAlertByID: %v", err)
	}
	if !ok {
		t.Fatalf("feedback-locked alert missing")
	}
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("feedback-locked resolution_status = %q, want open", row.ResolutionStatus)
	}
	if row.Severity != "medium" {
		t.Fatalf("feedback-locked severity = %q, want medium (unchanged)", row.Severity)
	}
}

func TestRetriageStoredOpenAlertsNilStore(t *testing.T) {
	if _, err := RetriageStoredOpenAlerts(context.Background(), nil, 0, false); err == nil {
		t.Fatal("expected error for nil store, got nil")
	}
}

// TestRetriageTriageDisagreementNotAutoResolved verifies that a stored open
// alert whose base verdict re-evaluates benign but carries an active triage
// disagreement is never silently auto-resolved.
func TestRetriageTriageDisagreementNotAutoResolved(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(filepath.Join(t.TempDir(), "nightjar.db"))
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()

	base := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
	if _, err := st.AppendBatch(ctx, normalize.Batch{Events: []normalize.AgentEvent{
		retriageTestEvent("td1", "ses_retriage_td", "ses_retriage_td", "tree_retriage_td", base, "file.read", "internal/main.go"),
	}}); err != nil {
		t.Fatalf("AppendBatch: %v", err)
	}
	// Stored Guardian scores elevated threat while L2 returns likely_benign ->
	// ReconcileTriage sets TriageDisagreement=true.
	decJSON := `{"model":"guardian-1-decider","answers":{"malicious":{"type":"noul","noul":0.85},"tactic":{"type":"choice","choice":"exfiltration"}}}`
	l2JSON := `{"triage_disposition":"likely_benign","severity":"info","summary":"looks ok","confidence":0.9}`
	if err := st.UpsertAlert(ctx, store.AlertRecord{
		AlertID: "alt_retriage_td", SessionKey: "ses_retriage_td", SessionTreeID: "tree_retriage_td",
		Agent: "claude-code", Verdict: "suspicious", Severity: "high",
		Reason: "triage disagreement", HuntIDsJSON: `[]`,
		DeciderJSON:      decJSON,
		TriageL2JSON:     l2JSON,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        base, UpdatedAt: base,
	}); err != nil {
		t.Fatalf("UpsertAlert: %v", err)
	}

	res, err := RetriageStoredOpenAlerts(ctx, st, 2000, true)
	if err != nil {
		t.Fatalf("RetriageStoredOpenAlerts: %v", err)
	}
	if res.Benign != 0 || res.AutoResolved != 0 || res.Updated != 0 || res.LeftOpen != 1 {
		t.Fatalf("triage disagreement row must stay open: %+v", res)
	}
	row, ok, err := st.GetAlertByID(ctx, "alt_retriage_td")
	if err != nil || !ok {
		t.Fatalf("GetAlertByID: ok=%v err=%v", ok, err)
	}
	if row.ResolutionStatus != store.AlertResolutionOpen {
		t.Fatalf("resolution_status = %q, want open", row.ResolutionStatus)
	}
}
