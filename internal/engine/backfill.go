package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

// ErrBackfillIgnored reports that a supplemental backfill was refused
// because the alert's session (or every event in it) sits on an
// operator-ignored path. No Guardian call may be made for such alerts.
var ErrBackfillIgnored = errors.New("backfill refused: alert session is on an ignored path")

// ErrBackfillNotCandidate reports that a supplemental backfill was refused
// because the alert's session was not left unscored by a budget overrun or
// a decider error (the only backfill-eligible unscored reasons). Such
// alerts already received (or deliberately skipped) Guardian scoring;
// force=true bypasses this gate.
var ErrBackfillNotCandidate = errors.New("backfill refused: alert session is not a backfill candidate")

// Backfill statuses recorded in BackfillResult.Status.
const (
	BackfillStatusEnriched       = "enriched"
	BackfillStatusSkippedAlready = "skipped_already"
	BackfillStatusSkippedIgnored = "skipped_ignored"
	BackfillStatusFailed         = "failed"
	BackfillStatusDryRun         = "dry_run"
)

// BackfillResult reports one supplemental Guardian backfill outcome. The
// original alert row is never mutated; enriched results are persisted as a
// separate guardian_backfill enrichment.
type BackfillResult struct {
	AlertID              string  `json:"alert_id"`
	Status               string  `json:"status"` // enriched | skipped_already | skipped_ignored | failed | dry_run
	Error                string  `json:"error,omitempty"`
	SupplementalSeverity string  `json:"supplemental_severity,omitempty"`
	SupplementalVerdict  string  `json:"supplemental_verdict,omitempty"`
	MaliciousProb        float64 `json:"malicious_prob,omitempty"`
	IntentAlignment      float64 `json:"intent_alignment,omitempty"`
	PrimaryTactic        string  `json:"primary_tactic,omitempty"`
	InputTokens          int     `json:"input_tokens,omitempty"`
	OutputTokens         int     `json:"output_tokens,omitempty"`
	CostUSD              float64 `json:"cost_usd,omitempty"`
	Cached               bool    `json:"cached,omitempty"`
	EstimatedTokens      int     `json:"estimated_tokens,omitempty"`
}

// effectiveIgnorePaths resolves the ignore-path set for a backfill call: an
// explicit argument (even empty) wins, otherwise the pipeline config applies.
func (p *Pipeline) effectiveIgnorePaths(ignorePaths []string) []string {
	if ignorePaths != nil {
		return ignorePaths
	}
	return p.cfg.IgnorePaths
}

// buildBackfillInputs mirrors EvaluateSession steps 1-2: fetch the session
// tree events and signals, run the stateful hunts over the FULL tree, scrub
// hunt summaries (redaction scrubber + ignored-path replacement) before
// building the mandatory redacted evidence slice. An ignored_path slice
// refusal is returned as ErrBackfillIgnored.
func (p *Pipeline) buildBackfillInputs(ctx context.Context, alert store.AlertRecord, ses store.SessionRecord, ignorePaths []string) (hunt.EvidenceSlice, []hunt.Hit, []normalize.Signal, error) {
	treeID := ses.SessionTreeID
	if treeID == "" {
		treeID = alert.SessionTreeID
	}
	events, err := p.cfg.Store.GetSessionTreeEvents(ctx, treeID, alert.SessionKey)
	if err != nil {
		return hunt.EvidenceSlice{}, nil, nil, fmt.Errorf("get session tree events: %w", err)
	}
	signals, err := p.cfg.Store.GetSessionSignals(ctx, alert.SessionKey)
	if err != nil {
		return hunt.EvidenceSlice{}, nil, nil, fmt.Errorf("get session signals: %w", err)
	}

	hits := hunt.Evaluate(ctx, p.cfg.Store, events)
	scrubber := redact.NewScrubber(ignorePaths)
	if len(hits) > 0 {
		for i := range hits {
			hits[i].Summary, _ = scrubber.Text(hits[i].Summary)
			hits[i].Summary = replaceIgnoredPaths(hits[i].Summary, ignorePaths)
		}
	}

	slice := hunt.BuildEvidenceSlice(alert.SessionKey, treeID, events, hits, ignorePaths, p.cfg.MaxSliceChars)
	switch slice.SkippedReason {
	case "ignored_path":
		return slice, hits, signals, fmt.Errorf("%w: alert %s", ErrBackfillIgnored, alert.AlertID)
	case "no_events":
		return slice, hits, signals, fmt.Errorf("backfill alert %s: no events in session tree", alert.AlertID)
	case "":
	default:
		return slice, hits, signals, fmt.Errorf("backfill alert %s: evidence slice skipped: %s", alert.AlertID, slice.SkippedReason)
	}
	return slice, hits, signals, nil
}

// BackfillAlert runs one supplemental Guardian L1 scoring pass for an alert
// that never received a Guardian score (e.g. budget_exceeded or decider_error
// at ingest time). The original alert row is never mutated: the result is
// persisted as a guardian_backfill AlertEnrichment plus an L1 triage stage,
// and the deterministic severity floor of the original alert still clamps
// the supplemental decision. Without force the session must have been left
// unscored by budget_exceeded or decider_error, otherwise the call is
// refused with ErrBackfillNotCandidate before any claim; force=true skips
// the enrichment claim and always records a new enrichment row. An
// ignored_path session is refused with ErrBackfillIgnored regardless of force.
func (p *Pipeline) BackfillAlert(ctx context.Context, alertID string, ignorePaths []string, force bool) (BackfillResult, error) {
	res := BackfillResult{AlertID: alertID}
	alert, ok, err := p.cfg.Store.GetAlertByID(ctx, alertID)
	if err != nil {
		return res, fmt.Errorf("get alert %s: %w", alertID, err)
	}
	if !ok {
		return res, fmt.Errorf("backfill alert %s: not found", alertID)
	}
	ses, ok, err := p.cfg.Store.GetSession(ctx, alert.SessionKey)
	if err != nil {
		return res, fmt.Errorf("get session %s: %w", alert.SessionKey, err)
	}
	if !ok {
		return res, fmt.Errorf("backfill alert %s: session %s not found", alertID, alert.SessionKey)
	}
	if ses.UnscoredReason == "ignored_path" {
		return res, fmt.Errorf("%w: alert %s", ErrBackfillIgnored, alertID)
	}
	if !force && ses.UnscoredReason != "budget_exceeded" && ses.UnscoredReason != "decider_error" {
		return res, fmt.Errorf("%w: alert %s (unscored_reason %q)", ErrBackfillNotCandidate, alertID, ses.UnscoredReason)
	}

	ignorePaths = p.effectiveIgnorePaths(ignorePaths)

	// Claim a placeholder enrichment row so concurrent backfills cannot
	// double-spend Guardian calls. force bypasses the claim entirely and
	// records a fresh row on completion.
	var claimID int64
	if !force {
		id, claimed, cerr := p.cfg.Store.ClaimAlertEnrichment(ctx, alertID, alert.SessionKey)
		if cerr != nil {
			return res, fmt.Errorf("claim alert enrichment %s: %w", alertID, cerr)
		}
		if !claimed {
			res.Status = BackfillStatusSkippedAlready
			return res, nil
		}
		claimID = id
	}
	releaseCtx := context.WithoutCancel(ctx)
	release := func() {
		if claimID != 0 {
			_ = p.cfg.Store.ReleaseAlertEnrichment(releaseCtx, claimID)
		}
	}

	slice, hits, signals, err := p.buildBackfillInputs(ctx, alert, ses, ignorePaths)
	if err != nil {
		release()
		return res, err
	}

	deciderCli := p.deciderClient()
	if deciderCli == nil {
		release()
		return res, fmt.Errorf("backfill alert %s: %w", alertID, triage.ErrTriageUnavailable)
	}

	started := p.now()
	resp, err := deciderCli.Score(ctx, slice, hits)
	if err != nil {
		release()
		return res, fmt.Errorf("backfill score alert %s: %w", alertID, err)
	}

	decision := verdict.Evaluate(signals, hits, &resp, nil)
	// The supplemental decision may never understate the original alert's
	// deterministic floor.
	if verdict.SeverityRank(alert.SeverityFloor) > verdict.SeverityRank(decision.SeverityFloor) {
		decision.SeverityFloor = strings.ToLower(alert.SeverityFloor)
	}
	if verdict.SeverityRank(decision.SeverityFloor) > verdict.SeverityRank(decision.Severity) {
		decision.Severity = decision.SeverityFloor
	}

	respJSON, err := json.Marshal(resp)
	if err != nil {
		release()
		return res, fmt.Errorf("marshal decider response: %w", err)
	}
	decJSON, err := json.Marshal(decision)
	if err != nil {
		release()
		return res, fmt.Errorf("marshal backfill decision: %w", err)
	}

	inputTokens := int(resp.Usage.InputTokens)
	outputTokens := int(resp.Usage.OutputTokens)
	costUSD := 0.0
	if !resp.Cached {
		costUSD = float64(resp.Usage.InputTokens) / 1_000_000.0 * decider.DefaultPricePer1MInput
	}

	enrichment := store.AlertEnrichment{
		AlertID:      alertID,
		SessionKey:   alert.SessionKey,
		Kind:         "guardian_backfill",
		Provider:     "guardian",
		Model:        resp.Model,
		ResponseJSON: string(respJSON),
		DecisionJSON: string(decJSON),
		InputTokens:  inputTokens,
		OutputTokens: outputTokens,
		CostUSD:      costUSD,
		CreatedAt:    p.now(),
	}
	if force {
		if _, err := p.cfg.Store.RecordAlertEnrichment(ctx, enrichment); err != nil {
			return res, fmt.Errorf("record alert enrichment %s: %w", alertID, err)
		}
	} else if err := p.cfg.Store.CompleteAlertEnrichment(releaseCtx, claimID, enrichment); err != nil {
		release()
		return res, fmt.Errorf("complete alert enrichment %s: %w", alertID, err)
	}

	maliciousProb := resp.Noul("malicious")
	stage := store.TriageStage{
		SessionKey:    alert.SessionKey,
		Tier:          "L1",
		Provider:      "guardian",
		Model:         resp.Model,
		Status:        store.TriageStageStatusCompleted,
		Disposition:   backfillDisposition(resp.ChoiceVal("alert_disposition")),
		Severity:      decision.Severity,
		Headline:      "Supplemental Guardian L1 backfill",
		Summary:       decision.Reason,
		CitationsJSON: "[]",
		StartedAt:     started,
		CompletedAt:   p.now(),
	}
	if a, ok := resp.Answers["malicious"]; ok && a.Noul != nil {
		stage.Confidence = new(*a.Noul)
	}
	// Best-effort stage bookkeeping, mirroring EvaluateSession: the
	// enrichment row above is the durable record.
	_, _ = p.cfg.Store.RecordTriageStage(releaseCtx, stage)

	res.Status = BackfillStatusEnriched
	res.SupplementalSeverity = decision.Severity
	res.SupplementalVerdict = decision.Verdict
	res.MaliciousProb = maliciousProb
	res.IntentAlignment = resp.Noul("aligned")
	res.PrimaryTactic = resp.ChoiceVal("tactic")
	res.InputTokens = inputTokens
	res.OutputTokens = outputTokens
	res.CostUSD = costUSD
	res.Cached = resp.Cached
	return res, nil
}

// backfillDisposition maps a Guardian Mode-2 alert_disposition choice onto
// the triage stage disposition vocabulary.
func backfillDisposition(choice string) string {
	switch c := strings.ToLower(strings.TrimSpace(choice)); {
	case strings.Contains(c, "suppress"):
		return "likely_benign"
	case strings.Contains(c, "block"):
		return "true_positive"
	default:
		return "needs_review"
	}
}

// BackfillBatch backfills up to limit candidate alerts (oldest first,
// strictly sequentially). With dryRun=true no Guardian call is made: each
// candidate's evidence slice is rebuilt and the estimated token spend
// (slice estimate x selected lens count) is reported. A live run with no
// decider configured fails immediately with ErrTriageUnavailable; per-alert
// failures are recorded as failed results and do not stop the batch.
func (p *Pipeline) BackfillBatch(ctx context.Context, ignorePaths []string, limit int, dryRun bool) ([]BackfillResult, error) {
	if !dryRun && p.deciderClient() == nil {
		return nil, fmt.Errorf("backfill batch: %w", triage.ErrTriageUnavailable)
	}
	candidates, err := p.cfg.Store.BackfillCandidates(ctx, limit)
	if err != nil {
		return nil, fmt.Errorf("backfill candidates: %w", err)
	}
	ignorePaths = p.effectiveIgnorePaths(ignorePaths)
	results := make([]BackfillResult, 0, len(candidates))
	for _, cand := range candidates {
		if dryRun {
			res, derr := p.dryRunBackfill(ctx, cand, ignorePaths)
			if derr != nil {
				if errors.Is(derr, ErrBackfillIgnored) {
					results = append(results, BackfillResult{AlertID: cand.AlertID, Status: BackfillStatusSkippedIgnored})
					continue
				}
				return results, derr
			}
			results = append(results, res)
			continue
		}
		res, berr := p.BackfillAlert(ctx, cand.AlertID, ignorePaths, false)
		if berr != nil {
			if errors.Is(berr, ErrBackfillIgnored) {
				results = append(results, BackfillResult{AlertID: cand.AlertID, Status: BackfillStatusSkippedIgnored})
				continue
			}
			// Per-alert failures are recorded and must not block the
			// rest of the batch.
			results = append(results, BackfillResult{AlertID: cand.AlertID, Status: BackfillStatusFailed, Error: berr.Error()})
			continue
		}
		results = append(results, res)
	}
	return results, nil
}

// dryRunBackfill rebuilds one candidate's evidence slice (hunts + scrub +
// slicer, no decider call) and estimates the Guardian token spend.
func (p *Pipeline) dryRunBackfill(ctx context.Context, alert store.AlertRecord, ignorePaths []string) (BackfillResult, error) {
	res := BackfillResult{AlertID: alert.AlertID, Status: BackfillStatusDryRun}
	ses, ok, err := p.cfg.Store.GetSession(ctx, alert.SessionKey)
	if err != nil {
		return res, fmt.Errorf("get session %s: %w", alert.SessionKey, err)
	}
	if !ok {
		return res, fmt.Errorf("backfill alert %s: session %s not found", alert.AlertID, alert.SessionKey)
	}
	if ses.UnscoredReason == "ignored_path" {
		return res, fmt.Errorf("%w: alert %s", ErrBackfillIgnored, alert.AlertID)
	}
	slice, hits, _, err := p.buildBackfillInputs(ctx, alert, ses, ignorePaths)
	if err != nil {
		return res, err
	}
	lenses := decider.SelectLenses(slice, hits)
	n := len(lenses)
	if n == 0 {
		n = 1
	}
	res.EstimatedTokens = slice.EstimatedTokens * n
	return res, nil
}
