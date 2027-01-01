package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

// RetriageResult summarises one offline historical re-triage pass over
// stored open alerts. Updated counts rows updated to auto_resolved in
// this pass (retriage_now_benign and policy auto-resolutions alike); in
// dry-run mode it counts rows that would be updated, so dry-run and
// --apply report consistent counts.
type RetriageResult struct {
	Applied      bool `json:"applied"`
	Scanned      int  `json:"scanned"`
	Benign       int  `json:"benign"`
	AutoResolved int  `json:"auto_resolved"`
	Updated      int  `json:"updated"`
	Refreshed    int  `json:"refreshed"`
	LeftOpen     int  `json:"left_open"`
	HumanLocked  int  `json:"human_locked"`
}

func retriageTruncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes])
}

func retriageHuntIDsJSON(ids []string) string {
	if ids == nil {
		ids = []string{}
	}
	b, err := json.Marshal(ids)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// RetriageStoredOpenAlerts re-evaluates stored open alerts offline under
// the current detection rules (zero external API calls). It fuses stored
// Guardian/L2/L3 scores exactly like the live pipeline, auto-resolves
// rows that are now benign or policy-safe, and never touches human-locked
// alerts (human_reopened / human_confirmed_tp rules, or latest feedback
// of reopen / confirmed_tp) or genuine tamper alerts. Stored
// decider_json / triage_l2_json / triage_l3_json columns are preserved
// verbatim on every write (Neon Amendment 5).
func RetriageStoredOpenAlerts(ctx context.Context, st store.Store, limit int, apply bool) (RetriageResult, error) {
	var res RetriageResult
	if st == nil {
		return res, errors.New("retriage: nil store")
	}
	if limit <= 0 {
		limit = 2000
	}
	res.Applied = apply

	alerts, err := st.ListAlerts(ctx, limit)
	if err != nil {
		return res, err
	}
	// Oldest-updated first, deterministic (stable for equal timestamps).
	sort.SliceStable(alerts, func(i, j int) bool {
		return alerts[i].UpdatedAt.Before(alerts[j].UpdatedAt)
	})

	// Batch latest human feedback once: ListAlertFeedback with an empty
	// alert_id returns rows newest-first across all alerts, so the first
	// row per alert_id is its latest feedback. Fail closed (before any
	// write) if the batch cannot be read so feedback-locked rows stay
	// untouchable.
	fbLimit := limit
	if fbLimit < 5000 {
		fbLimit = 5000
	}
	fbs, err := st.ListAlertFeedback(ctx, "", fbLimit)
	if err != nil {
		return res, fmt.Errorf("retriage: list alert feedback: %w", err)
	}
	latestFeedback := make(map[string]string, len(fbs))
	for _, fb := range fbs {
		if _, seen := latestFeedback[fb.AlertID]; !seen {
			latestFeedback[fb.AlertID] = fb.Disposition
		}
	}

	var errs error
	// applyUpdate writes (or, in dry-run, only counts) one auto-resolve.
	// upd is a copy of the stored row, so decider/L2/L3 JSON, IDs, session
	// keys, agent and CreatedAt are preserved verbatim. UpsertAlert's SQL
	// lock clause can keep the old resolution fields on human-locked rows,
	// so UpdateAlertResolution runs second to set them deterministically;
	// human-locked rows never reach here anyway.
	applyUpdate := func(upd store.AlertRecord, rule, reason string, confidence float64) {
		if !apply {
			res.Updated++
			return
		}
		upd.ResolutionStatus = store.AlertResolutionAutoResolved
		upd.AutoResolved = true
		upd.AutoResolveRule = rule
		upd.AutoResolveReason = reason
		upd.AutoResolveConfidence = confidence
		upd.UpdatedAt = time.Now().UTC()
		if err := st.UpsertAlert(ctx, upd); err != nil {
			errs = errors.Join(errs, fmt.Errorf("retriage alert %s upsert: %w", upd.AlertID, err))
			return
		}
		if err := st.UpdateAlertResolution(ctx, upd.AlertID, store.AlertResolutionAutoResolved, rule, reason, confidence); err != nil {
			errs = errors.Join(errs, fmt.Errorf("retriage alert %s update resolution: %w", upd.AlertID, err))
			return
		}
		res.Updated++
	}

	for _, a := range alerts {
		if err := ctx.Err(); err != nil {
			if errs == nil {
				return res, err
			}
			return res, errors.Join(errs, err)
		}
		if a.ResolutionStatus != store.AlertResolutionOpen && a.ResolutionStatus != "" {
			continue
		}
		res.Scanned++

		// Human locks are a hard skip: never touch these rows.
		if a.AutoResolveRule == "human_reopened" || a.AutoResolveRule == "human_confirmed_tp" ||
			latestFeedback[a.AlertID] == "reopen" || latestFeedback[a.AlertID] == "confirmed_tp" {
			res.HumanLocked++
			res.LeftOpen++
			continue
		}

		// Tamper pseudo-alerts: Nightjar's own DB is runtime state (the
		// monitor rule no longer watches it), so its self-tamper rows
		// auto-resolve; genuine hook-config tamper stays open forever.
		if strings.HasPrefix(a.SessionKey, "tamper:") {
			if strings.Contains(a.Reason, "nightjar.db") {
				res.AutoResolved++
				applyUpdate(a, "self_monitor_db_ignored",
					"Auto-resolved: Nightjar's own SQLite database file is runtime state, not an agent hook config (monitor rule updated).",
					0.99)
			} else {
				res.LeftOpen++
			}
			continue
		}

		// Offline re-evaluation from stored events + stored scores only.
		evs, evErr := st.GetSessionTreeEvents(ctx, a.SessionTreeID, a.SessionKey)
		sigs, sigErr := st.GetSessionSignals(ctx, a.SessionKey)
		if evErr != nil || sigErr != nil || len(evs) == 0 {
			res.LeftOpen++
			continue
		}
		hits := hunt.Evaluate(ctx, st, evs)

		var decResp *decider.Response
		if a.DeciderJSON != "" {
			var dr decider.Response
			if err := json.Unmarshal([]byte(a.DeciderJSON), &dr); err == nil && len(dr.Answers) > 0 {
				decResp = &dr
			}
		}
		var decErr error
		if decResp == nil && strings.Contains(strings.ToLower(a.Reason), "decider budget") {
			decErr = errors.New("decider budget circuit breaker")
		}
		base := verdict.Evaluate(sigs, hits, decResp, decErr)
		rec := verdict.ReconciledDecision{Decision: base}

		// Fuse stored L2/L3 with the exact TriageSummary mapping the live
		// pipeline uses (HasConfidence always true for a stored report).
		if a.TriageL2JSON != "" {
			var l2 triage.Report
			if err := json.Unmarshal([]byte(a.TriageL2JSON), &l2); err == nil {
				rec = verdict.ReconcileTriage(base, verdict.TriageSummary{
					Disposition:   l2.TriageDisposition,
					Severity:      l2.Severity,
					Summary:       l2.Summary,
					Confidence:    l2.Confidence,
					HasConfidence: true,
				})
			}
		}
		if a.TriageL3JSON != "" {
			var l3 triage.Report
			if err := json.Unmarshal([]byte(a.TriageL3JSON), &l3); err == nil {
				rec = verdict.ReconcileL3(rec, verdict.TriageSummary{
					Disposition:   l3.TriageDisposition,
					Severity:      l3.Severity,
					Summary:       l3.Summary,
					Confidence:    l3.Confidence,
					HasConfidence: true,
				})
			}
		}

		ro, eg, sr, ph, pm := computeAutoResolveContext(evs, hits)
		projPath := ""
		if ses, ok, serr := st.GetSession(ctx, a.SessionKey); serr == nil && ok {
			projPath = ses.ProjectPath
		}
		if projPath == "" {
			for _, ev := range evs {
				if ev.ProjectPath != "" {
					projPath = ev.ProjectPath
					break
				}
			}
		}
		safeLocal := computeSafeLocalActions(evs, eg, sr, ph, projPath)
		thSigs, _, _ := hunt.ExtractThreatSignals(evs, hits, nil)
		ar := verdict.EvaluateAutoResolve(verdict.AutoResolveInput{
			Decision:               rec,
			Signals:                sigs,
			Hits:                   hits,
			ThreatSignals:          thSigs,
			SessionKey:             a.SessionKey,
			ReadOnlyActions:        ro,
			HasExternalEgress:      eg,
			HasSensitiveRead:       sr,
			HasPersistenceOrHookOp: ph,
			PromptTargetsMatched:   pm,
			SafeLocalActions:       safeLocal,
		})

		switch {
		case rec.Verdict == verdict.VerdictBenign && !rec.TriageDisagreement:
			// Neon Amendment 5: now-benign rows resolve under the
			// dedicated retriage rule and drop stale severity / hunt
			// headlines so old false hunts stop rendering.
			res.Benign++
			rule := "retriage_now_benign"
			reason := retriageTruncateRunes(fmt.Sprintf(
				"Re-evaluated benign under current detection rules (previously %s severity, hunts %s).",
				a.Severity, a.HuntIDsJSON), 300)
			upd := a
			upd.Verdict = rec.Verdict
			upd.Severity = rec.Severity
			upd.SeverityFloor = rec.SeverityFloor
			upd.HuntIDsJSON = retriageHuntIDsJSON(rec.HuntIDs)
			if rec.Reason != "" {
				upd.Reason = rec.Reason
			} else {
				upd.Reason = "no threat signals observed under current rules"
			}
			applyUpdate(upd, rule, reason, 0.97)
		case ar.AutoResolved:
			res.AutoResolved++
			upd := a
			// Drop stale high severity / hunt labels only when the fresh
			// floor is info-level (or absent) and severity actually fell.
			if (rec.SeverityFloor == "" || rec.SeverityFloor == "info") &&
				verdict.SeverityRank(rec.Severity) < verdict.SeverityRank(a.Severity) {
				upd.Severity = rec.Severity
				upd.SeverityFloor = rec.SeverityFloor
				upd.HuntIDsJSON = retriageHuntIDsJSON(rec.HuntIDs)
				if len(hits) == 0 {
					upd.Verdict = rec.Verdict
					if rec.Reason != "" {
						upd.Reason = rec.Reason
					}
				}
			}
			applyUpdate(upd, ar.Rule, ar.Reason, ar.Confidence)
		default:
			res.LeftOpen++
			// Keep stored labels consistent with fresh evaluation so removed
			// hunts (e.g. old codex_app false positives) stop rendering stale
			// titles even when the alert legitimately stays open. Never touch
			// human-locked rows or when triage disagreement is active.
			if !rec.TriageDisagreement && apply {
				upd := a
				upd.Verdict = rec.Verdict
				upd.Severity = rec.Severity
				upd.SeverityFloor = rec.SeverityFloor
				upd.HuntIDsJSON = retriageHuntIDsJSON(rec.HuntIDs)
				upd.Reason = rec.Reason
				upd.ResolutionStatus = store.AlertResolutionOpen
				upd.AutoResolved = false
				if err := st.UpsertAlert(ctx, upd); err == nil {
					res.Refreshed++
				} else {
					errs = errors.Join(errs, err)
				}
			}
		}
	}
	return res, errs
}
