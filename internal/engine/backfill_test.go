package engine

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

type fakeBackfillDecider struct {
	calls int
	resp  decider.Response
	err   error
	// errs, when non-empty, is consumed one entry per call: a non-nil
	// entry fails that call, a nil entry falls through to resp/err.
	errs []error
}

func (f *fakeBackfillDecider) Score(_ context.Context, _ hunt.EvidenceSlice, _ []hunt.Hit) (decider.Response, error) {
	f.calls++
	if len(f.errs) > 0 {
		err := f.errs[0]
		f.errs = f.errs[1:]
		if err != nil {
			return decider.Response{}, err
		}
	}
	return f.resp, f.err
}

var backfillNow = time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
var backfillAlertTS = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

func benignGuardianResp() decider.Response {
	return decider.Response{
		Model: "guardian-test",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: new(0.10)},
			"aligned":           {Type: "noul", Noul: new(0.90)},
			"tactic":            {Type: "choice", Choice: "benign"},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
			"severity":          {Type: "score", Score: new(0.5)},
		},
		Usage: decider.Usage{InputTokens: 1000, OutputTokens: 50},
	}
}

// seedBackfillAlert creates one session (single benign event) plus one
// unscored alert whose session carries the given unscored_reason.
func seedBackfillAlert(t *testing.T, st *store.SQLiteStore, alertID, projectPath, target, text, unscoredReason string) {
	t.Helper()
	ctx := context.Background()
	batch := normalize.Batch{Events: []normalize.AgentEvent{
		{
			DedupeKey: "dev1:event:b1", DeviceID: "dev1", SessionKey: "dev1:ses1",
			SessionID: "ses1", SessionTreeID: "tree1", TS: backfillNow, ReceivedAt: backfillNow,
			EventID: "b1", Agent: "codex", Kind: "file.read", Actor: "assistant",
			ProjectPath: projectPath, Target: target, Text: text,
		},
	}}
	if _, err := st.AppendBatch(ctx, batch); err != nil {
		t.Fatalf("AppendBatch: %v", err)
	}
	if err := st.UpdateSessionScoring(ctx, "dev1:ses1", "", "suspicious", "high", unscoredReason); err != nil {
		t.Fatalf("UpdateSessionScoring: %v", err)
	}
	if err := st.UpsertAlert(ctx, store.AlertRecord{
		AlertID:       alertID,
		SessionKey:    "dev1:ses1",
		SessionTreeID: "tree1",
		Agent:         "codex",
		Verdict:       "suspicious",
		Severity:      "high",
		SeverityFloor: "high",
		Reason:        "guardian unavailable at ingest",
		HuntIDsJSON:   `[]`,
		DeciderJSON:   `{}`,
		CreatedAt:     backfillAlertTS,
		UpdatedAt:     backfillAlertTS,
	}); err != nil {
		t.Fatalf("UpsertAlert: %v", err)
	}
}

func newBackfillPipeline(t *testing.T, st *store.SQLiteStore, fake *fakeBackfillDecider) *Pipeline {
	t.Helper()
	p, err := New(Config{
		Store:   st,
		Decider: fake,
		Now:     func() time.Time { return backfillNow },
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}
	return p
}

func TestBackfillAlertEnrichedFlooredAndIdempotent(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "budget_exceeded")

	fake := &fakeBackfillDecider{resp: benignGuardianResp()}
	p := newBackfillPipeline(t, st, fake)

	res, err := p.BackfillAlert(ctx, "alt_backfill1", nil, false)
	if err != nil {
		t.Fatalf("BackfillAlert: %v", err)
	}
	if res.Status != "enriched" {
		t.Fatalf("Status = %q, want enriched (%+v)", res.Status, res)
	}
	// Guardian scored this benign (info), but the original alert floor is
	// high: the supplemental severity must be floored, never understated.
	if res.SupplementalSeverity != "high" {
		t.Fatalf("SupplementalSeverity = %q, want high (floored)", res.SupplementalSeverity)
	}
	if res.MaliciousProb != 0.10 || res.IntentAlignment != 0.90 || res.PrimaryTactic != "benign" {
		t.Fatalf("result Guardian fields = %+v", res)
	}
	if res.InputTokens != 1000 || res.OutputTokens != 50 || res.CostUSD == 0 {
		t.Fatalf("result tokens/cost = %+v", res)
	}
	if fake.calls != 1 {
		t.Fatalf("decider calls = %d, want 1", fake.calls)
	}

	enr, err := st.LatestAlertEnrichment(ctx, "alt_backfill1")
	if err != nil {
		t.Fatalf("LatestAlertEnrichment: %v", err)
	}
	if enr == nil || enr.Kind != "guardian_backfill" || enr.Provider != "guardian" || enr.Model != "guardian-test" {
		t.Fatalf("enrichment = %+v", enr)
	}
	if !strings.Contains(enr.DecisionJSON, `"severity_floor":"high"`) || !strings.Contains(enr.DecisionJSON, `"severity":"high"`) {
		t.Fatalf("enrichment decision not floored: %s", enr.DecisionJSON)
	}
	if !strings.Contains(enr.ResponseJSON, "guardian-test") {
		t.Fatalf("enrichment response missing model: %s", enr.ResponseJSON)
	}

	stages, err := st.GetTriageStages(ctx, "dev1:ses1")
	if err != nil {
		t.Fatalf("GetTriageStages: %v", err)
	}
	foundL1 := false
	for _, s := range stages {
		if s.Tier != "L1" {
			continue
		}
		foundL1 = true
		if s.Provider != "guardian" || s.Status != store.TriageStageStatusCompleted || s.Disposition != "likely_benign" || s.Severity != "high" {
			t.Fatalf("L1 stage = %+v", s)
		}
		if s.Confidence == nil || *s.Confidence != 0.10 {
			t.Fatalf("L1 stage confidence = %+v, want 0.10", s.Confidence)
		}
	}
	if !foundL1 {
		t.Fatalf("no L1 stage recorded: %+v", stages)
	}

	// The original alert row is immutable: backfill must not touch it.
	orig, ok, err := st.GetAlertByID(ctx, "alt_backfill1")
	if err != nil || !ok {
		t.Fatalf("GetAlertByID: ok=%v err=%v", ok, err)
	}
	if orig.DeciderJSON != "{}" || orig.Severity != "high" || orig.SeverityFloor != "high" {
		t.Fatalf("original alert mutated: %+v", orig)
	}

	// Idempotent: a second backfill is claimed away without a Guardian call.
	res2, err := p.BackfillAlert(ctx, "alt_backfill1", nil, false)
	if err != nil {
		t.Fatalf("BackfillAlert #2: %v", err)
	}
	if res2.Status != "skipped_already" {
		t.Fatalf("second Status = %q, want skipped_already (%+v)", res2.Status, res2)
	}
	if fake.calls != 1 {
		t.Fatalf("decider calls after idempotent retry = %d, want 1", fake.calls)
	}
}

func TestBackfillAlertIgnoredPathRefused(t *testing.T) {
	ctx := context.Background()

	// Session-level refusal: unscored_reason=ignored_path.
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "ignored_path")
	fake := &fakeBackfillDecider{resp: benignGuardianResp()}
	p := newBackfillPipeline(t, st, fake)
	if _, err := p.BackfillAlert(ctx, "alt_backfill1", nil, false); !errors.Is(err, ErrBackfillIgnored) {
		t.Fatalf("BackfillAlert err = %v, want ErrBackfillIgnored", err)
	}
	if fake.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for ignored session", fake.calls)
	}

	// Slice-level refusal: every event sits under an ignored path passed
	// to BackfillAlert. The claim must be released (no rows left behind).
	st2, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st2.Close()
	seedBackfillAlert(t, st2, "alt_backfill2", "/vault", "/vault/secret.txt", "vault contents", "budget_exceeded")
	fake2 := &fakeBackfillDecider{resp: benignGuardianResp()}
	p2 := newBackfillPipeline(t, st2, fake2)
	if _, err := p2.BackfillAlert(ctx, "alt_backfill2", []string{"/vault"}, false); !errors.Is(err, ErrBackfillIgnored) {
		t.Fatalf("BackfillAlert err = %v, want ErrBackfillIgnored", err)
	}
	if fake2.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for ignored slice", fake2.calls)
	}
	enrichments, err := st2.ListAlertEnrichments(ctx, "alt_backfill2", 10)
	if err != nil {
		t.Fatalf("ListAlertEnrichments: %v", err)
	}
	if len(enrichments) != 0 {
		t.Fatalf("claim not released on ignored refusal: %+v", enrichments)
	}
}

func TestBackfillBatchDryRun(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "budget_exceeded")

	fake := &fakeBackfillDecider{resp: benignGuardianResp()}
	p := newBackfillPipeline(t, st, fake)

	results, err := p.BackfillBatch(ctx, nil, 10, true)
	if err != nil {
		t.Fatalf("BackfillBatch dry-run: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("dry-run results = %+v, want exactly one candidate", results)
	}
	if results[0].AlertID != "alt_backfill1" || results[0].Status != "dry_run" {
		t.Fatalf("dry-run result = %+v", results[0])
	}
	if results[0].EstimatedTokens == 0 {
		t.Fatalf("dry-run EstimatedTokens = 0, want positive estimate (%+v)", results[0])
	}
	if fake.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for dry-run", fake.calls)
	}
	enrichments, err := st.ListAlertEnrichments(ctx, "alt_backfill1", 10)
	if err != nil {
		t.Fatalf("ListAlertEnrichments: %v", err)
	}
	if len(enrichments) != 0 {
		t.Fatalf("dry-run wrote enrichments: %+v", enrichments)
	}
}

func TestBackfillAlertNonCandidateRefusedWithoutForce(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	// A scored session (no unscored_reason) already received Guardian
	// scoring at ingest: not a backfill candidate.
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "")

	fake := &fakeBackfillDecider{resp: benignGuardianResp()}
	p := newBackfillPipeline(t, st, fake)

	if _, err := p.BackfillAlert(ctx, "alt_backfill1", nil, false); !errors.Is(err, ErrBackfillNotCandidate) {
		t.Fatalf("BackfillAlert err = %v, want ErrBackfillNotCandidate", err)
	}
	if fake.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for non-candidate", fake.calls)
	}
	enrichments, err := st.ListAlertEnrichments(ctx, "alt_backfill1", 10)
	if err != nil {
		t.Fatalf("ListAlertEnrichments: %v", err)
	}
	if len(enrichments) != 0 {
		t.Fatalf("non-candidate refusal left enrichments (claim taken?): %+v", enrichments)
	}

	// force bypasses the candidate gate.
	res, err := p.BackfillAlert(ctx, "alt_backfill1", nil, true)
	if err != nil {
		t.Fatalf("BackfillAlert force: %v", err)
	}
	if res.Status != "enriched" {
		t.Fatalf("force Status = %q, want enriched (%+v)", res.Status, res)
	}
	if fake.calls != 1 {
		t.Fatalf("decider calls after force = %d, want 1", fake.calls)
	}
}

func TestBackfillBatchIgnoredStatusSkippedIgnored(t *testing.T) {
	ctx := context.Background()

	// Dry-run: the only event sits under an ignored path, so the rebuilt
	// slice is refused as ignored_path.
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/vault", "/vault/secret.txt", "vault contents", "budget_exceeded")
	fake := &fakeBackfillDecider{resp: benignGuardianResp()}
	p := newBackfillPipeline(t, st, fake)

	results, err := p.BackfillBatch(ctx, []string{"/vault"}, 10, true)
	if err != nil {
		t.Fatalf("BackfillBatch dry-run: %v", err)
	}
	if len(results) != 1 || results[0].AlertID != "alt_backfill1" || results[0].Status != "skipped_ignored" {
		t.Fatalf("dry-run results = %+v, want one skipped_ignored", results)
	}
	if fake.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for dry-run", fake.calls)
	}

	// Live: same refusal must also surface as skipped_ignored, not be
	// silently dropped or reported as skipped_already.
	st2, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st2.Close()
	seedBackfillAlert(t, st2, "alt_backfill1", "/vault", "/vault/secret.txt", "vault contents", "budget_exceeded")
	fake2 := &fakeBackfillDecider{resp: benignGuardianResp()}
	p2 := newBackfillPipeline(t, st2, fake2)

	results, err = p2.BackfillBatch(ctx, []string{"/vault"}, 10, false)
	if err != nil {
		t.Fatalf("BackfillBatch live: %v", err)
	}
	if len(results) != 1 || results[0].AlertID != "alt_backfill1" || results[0].Status != "skipped_ignored" {
		t.Fatalf("live results = %+v, want one skipped_ignored", results)
	}
	if fake2.calls != 0 {
		t.Fatalf("decider calls = %d, want 0 for ignored", fake2.calls)
	}
}

func TestBackfillBatchNilDeciderUnavailable(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "budget_exceeded")

	p, err := New(Config{
		Store: st,
		Now:   func() time.Time { return backfillNow },
	})
	if err != nil {
		t.Fatalf("engine.New: %v", err)
	}

	results, err := p.BackfillBatch(ctx, nil, 10, false)
	if !errors.Is(err, triage.ErrTriageUnavailable) {
		t.Fatalf("BackfillBatch err = %v, want ErrTriageUnavailable", err)
	}
	if len(results) != 0 {
		t.Fatalf("BackfillBatch results = %+v, want none (fail at entry, no loop)", results)
	}
}

func TestBackfillBatchFailedResultContinues(t *testing.T) {
	ctx := context.Background()
	st, err := store.OpenSQLite(":memory:")
	if err != nil {
		t.Fatalf("OpenSQLite: %v", err)
	}
	defer st.Close()
	seedBackfillAlert(t, st, "alt_backfill1", "/work/app", "/work/app/hello.txt", "hello world, normal code", "budget_exceeded")
	// Second candidate on its own session (alerts are unique per session),
	// strictly newer so candidate ordering is deterministic.
	batch2 := normalize.Batch{Events: []normalize.AgentEvent{{
		DedupeKey: "dev1:event:b2", DeviceID: "dev1", SessionKey: "dev1:ses2",
		SessionID: "ses2", SessionTreeID: "tree2", TS: backfillNow, ReceivedAt: backfillNow,
		EventID: "b2", Agent: "codex", Kind: "file.read", Actor: "assistant",
		ProjectPath: "/work/app2", Target: "/work/app2/hello.txt", Text: "hello world, normal code",
	}}}
	if _, err := st.AppendBatch(ctx, batch2); err != nil {
		t.Fatalf("AppendBatch #2: %v", err)
	}
	if err := st.UpdateSessionScoring(ctx, "dev1:ses2", "", "suspicious", "high", "budget_exceeded"); err != nil {
		t.Fatalf("UpdateSessionScoring #2: %v", err)
	}
	if err := st.UpsertAlert(ctx, store.AlertRecord{
		AlertID:       "alt_backfill2",
		SessionKey:    "dev1:ses2",
		SessionTreeID: "tree2",
		Agent:         "codex",
		Verdict:       "suspicious",
		Severity:      "high",
		SeverityFloor: "high",
		Reason:        "guardian unavailable at ingest",
		HuntIDsJSON:   `[]`,
		DeciderJSON:   `{}`,
		CreatedAt:     backfillAlertTS.Add(time.Hour),
		UpdatedAt:     backfillAlertTS.Add(time.Hour),
	}); err != nil {
		t.Fatalf("UpsertAlert #2: %v", err)
	}

	fake := &fakeBackfillDecider{resp: benignGuardianResp(), errs: []error{errors.New("decider boom")}}
	p := newBackfillPipeline(t, st, fake)

	results, err := p.BackfillBatch(ctx, nil, 10, false)
	if err != nil {
		t.Fatalf("BackfillBatch: %v, want nil (per-alert failures recorded, batch continues)", err)
	}
	if len(results) != 2 {
		t.Fatalf("results = %+v, want two (failed + enriched)", results)
	}
	if results[0].AlertID != "alt_backfill1" || results[0].Status != "failed" || !strings.Contains(results[0].Error, "decider boom") {
		t.Fatalf("first result = %+v, want failed with decider error text", results[0])
	}
	if results[1].AlertID != "alt_backfill2" || results[1].Status != "enriched" {
		t.Fatalf("second result = %+v, want enriched (batch continued after failure)", results[1])
	}
	if fake.calls != 2 {
		t.Fatalf("decider calls = %d, want 2", fake.calls)
	}
}
