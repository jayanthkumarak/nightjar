// Package engine orchestrates the local Nightjar protection loop:
// IngestSource -> SQLite Store -> Stateful Hunts -> Mandatory Redaction ->
// Guardian Decider (L1) -> Deterministic Verdict Floor -> Muse L2/L3 Triage ->
// AlertSink.
package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/sink"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

// Config configures the local Nightjar Pipeline.
type Config struct {
	Store            store.Store
	Source           hunt.IngestSource
	Decider          decider.Client
	AgentAPI         *agentapi.Client // Optional Perplexity Agent API for pre-fetching web intel into L3 case workspaces
	Triage           triage.Runner
	Sink             sink.AlertSink
	Tamper           *hunt.TamperMonitor
	IgnorePaths      []string
	MaxSliceChars    int
	ScoreAllSessions bool
	TriageCooldown   time.Duration
	MaxTriageWorkers int
	Now              func() time.Time
	// RebuildClients, when set, is called by Watch (at most once per 60s
	// after the previous call returned) while an expected Decider or
	// AgentAPI client is nil, e.g. to pick up an API key that appears
	// after startup. Returned non-nil clients replace only the clients
	// that are still nil; non-nil clients are never rebuilt.
	RebuildClients func() (decider.Client, *agentapi.Client)
	// ExpectDecider / ExpectAgentAPI gate rebuild attempts: a nil client
	// is only rebuilt when it was expected. This stops the 60s rebuild
	// loop for intentionally-nil clients (e.g. a keyless local decider,
	// which buildDeciderClient now builds non-nil anyway, or AgentAPI
	// excluded by the chosen triage mode). If both are false (the zero
	// value, used by constructors predating these fields), both clients
	// are treated as expected for backward compatibility.
	// RebuildExpectSet distinguishes that legacy zero value from an
	// explicit both-false expectation.
	ExpectDecider    bool
	ExpectAgentAPI   bool
	RebuildExpectSet bool
	// Logf, when set, receives one-line lifecycle notices (e.g. a client
	// transitioning nil -> built). Defaults to fmt.Printf when nil.
	Logf func(format string, args ...any)
}

// RunStats reports outcomes from one PollAndEvaluate pass.
type RunStats struct {
	Ingest            hunt.IngestReport
	SessionsEvaluated int
	AlertsEmitted     int
	Disagreements     int
	TamperDetected    int
}

// SessionOutcome returns the full decision & triage result for one session.
type SessionOutcome struct {
	SessionKey   string
	HuntHits     []hunt.Hit
	Slice        hunt.EvidenceSlice
	DeciderResp  *decider.Response
	Reconciled   verdict.ReconciledDecision
	L2Report     *triage.Report
	L3Report     *triage.Report
	AlertEmitted bool
	Skipped      bool
}

// Pipeline is the single-binary local protection orchestrator.
type Pipeline struct {
	cfg      Config
	cooldown *triage.CooldownGuard
	now      func() time.Time
	// cfgMu guards only cfg.Decider and cfg.AgentAPI, the two Config
	// fields Watch's rebuild path mutates after construction. All other
	// cfg fields are immutable after New. Readers snapshot the clients
	// via deciderClient/agentAPIClient; the sole writer is
	// maybeRebuildClients inside Watch. This matters because PollOnce /
	// EvaluateSession can also be invoked outside the Watch goroutine
	// (e.g. demo scenario triggers via the Cockpit), so confinement to
	// the Watch goroutine alone cannot be assumed at the type level.
	cfgMu sync.RWMutex
}

func (p *Pipeline) deciderClient() decider.Client {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.cfg.Decider
}

func (p *Pipeline) agentAPIClient() *agentapi.Client {
	p.cfgMu.RLock()
	defer p.cfgMu.RUnlock()
	return p.cfg.AgentAPI
}

// New creates a Pipeline from cfg.
func New(cfg Config) (*Pipeline, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("engine requires a non-nil Store")
	}
	if cfg.Sink == nil {
		cfg.Sink = &sink.SQLiteSink{Store: cfg.Store}
	}
	if cfg.MaxSliceChars <= 0 {
		cfg.MaxSliceChars = hunt.DefaultMaxSliceChars
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Pipeline{
		cfg:      cfg,
		cooldown: triage.NewCooldownGuard(cfg.TriageCooldown, cfg.MaxTriageWorkers),
		now:      nowFn,
	}, nil
}

// PollOnce runs one ingest + tamper-check + hunt/decide/triage pass.
func (p *Pipeline) PollOnce(ctx context.Context) (RunStats, error) {
	var stats RunStats

	// 1. Check local hook/config tamper monitor first. A tamper-check
	// error must never halt ingestion/evaluation (NJ-RT-14): emit it as
	// an unreadable-config alert (best-effort) and continue polling.
	if p.cfg.Tamper != nil {
		drifts, cerr := p.cfg.Tamper.Check(ctx, p.cfg.Store)
		for _, d := range drifts {
			stats.TamperDetected++
			if err := p.emitTamperAlert(ctx, d); err == nil {
				stats.AlertsEmitted++
			}
		}
		if cerr != nil {
			stats.TamperDetected++
			if err := p.emitTamperAlert(ctx, store.TamperEvent{
				Kind:      "hook_config_unreadable",
				Target:    "tamper-monitor",
				Detail:    cerr.Error(),
				CreatedAt: p.now(),
			}); err == nil {
				stats.AlertsEmitted++
			}
		}
	}

	// 2. Poll ingest source for new NDJSON records.
	if p.cfg.Source != nil {
		rep, err := p.cfg.Source.Poll(ctx, p.cfg.Store)
		if err != nil {
			return stats, fmt.Errorf("ingest poll: %w", err)
		}
		stats.Ingest = rep
		if rep.TamperDetected {
			stats.TamperDetected++
			_ = p.emitTamperAlert(ctx, store.TamperEvent{
				Kind:      "log_truncated",
				Target:    "records.ndjson",
				Detail:    "telemetry file shrank on the same inode (possible log tampering)",
				CreatedAt: p.now(),
			})
			stats.AlertsEmitted++
		}
		for _, sk := range rep.TouchedSessions {
			out, err := p.EvaluateSession(ctx, sk)
			if err != nil {
				return stats, err
			}
			if !out.Skipped {
				stats.SessionsEvaluated++
			}
			if out.AlertEmitted {
				stats.AlertsEmitted++
			}
			if out.Reconciled.TriageDisagreement {
				stats.Disagreements++
			}
		}
	}
	return stats, nil
}

// Watch runs PollOnce continuously on interval until ctx is cancelled.
func (p *Pipeline) Watch(ctx context.Context, interval time.Duration, onCycle func(RunStats, error)) error {
	if interval <= 0 {
		interval = 1 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	// Real-clock bookkeeping (time.Now, not p.now which may be a
	// fake/UTC clock): lastWall (monotonic reading stripped via Round(0))
	// and lastMono (monotonic) for post-wake detection, lastRebuild to
	// throttle nil-client rebuild attempts. Seeded at Watch entry because
	// the caller just attempted an initial build.
	lastWall := time.Now().Round(0)
	lastMono := time.Now()
	lastRebuild := lastMono

	maybeRebuildClients := func(now time.Time) {
		if p.cfg.RebuildClients == nil {
			return
		}
		// Expected-client gating (see Config). Without
		// RebuildExpectSet, both clients are treated as expected.
		wantDecider := p.cfg.ExpectDecider || !p.cfg.RebuildExpectSet
		wantAgent := p.cfg.ExpectAgentAPI || !p.cfg.RebuildExpectSet
		p.cfgMu.RLock()
		needDecider := wantDecider && p.cfg.Decider == nil
		needAgent := wantAgent && p.cfg.AgentAPI == nil
		p.cfgMu.RUnlock()
		if !needDecider && !needAgent {
			return
		}
		if now.Sub(lastRebuild) < 60*time.Second {
			return
		}
		dec, agent := p.cfg.RebuildClients()
		// Record the attempt only AFTER RebuildClients returns, so the
		// >=60s cadence is measured from completion, not from invocation
		// (a slow keychain/network probe must not compress the interval).
		lastRebuild = time.Now()
		var built []string
		p.cfgMu.Lock()
		if needDecider && p.cfg.Decider == nil && dec != nil {
			p.cfg.Decider = dec
			built = append(built, "decider")
		}
		if needAgent && p.cfg.AgentAPI == nil && agent != nil {
			p.cfg.AgentAPI = agent
			built = append(built, "agent_api")
		}
		p.cfgMu.Unlock()
		if len(built) > 0 {
			msg := "engine: client(s) built after startup (key now available): " + strings.Join(built, ", ")
			if p.cfg.Logf != nil {
				p.cfg.Logf("%s", msg)
			} else {
				fmt.Printf("%s\n", msg)
			}
		}
	}

	poll := func() {
		maybeRebuildClients(time.Now())
		st, err := p.PollOnce(ctx)
		lastWall = time.Now().Round(0)
		lastMono = time.Now()
		if onCycle != nil {
			onCycle(st, err)
		}
	}

	// Run immediately once on startup.
	poll()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			// Post-wake grace via wall-vs-monotonic divergence: macOS
			// sleep pauses the monotonic clock but not the wall clock,
			// so a plain monotonic gap (time.Since) never fires after
			// sleep, while a long PollOnce advances both clocks equally.
			// Only when wall time raced >15s ahead of monotonic time
			// over a >30s wall gap do we treat it as a wake and wait 5s
			// once for networking to return. poll() re-seeds both
			// clocks, so the pause fires exactly once per wake.
			wallGap := time.Now().Round(0).Sub(lastWall)
			monoGap := time.Since(lastMono)
			if wallGap > 30*time.Second && wallGap-monoGap > 15*time.Second {
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(5 * time.Second):
				}
			}
			poll()
		}
	}
}

// EvaluateSession executes the full local threat-hunt -> redact -> Guardian L1
// -> verdict floor -> Muse L2/L3 triage -> AlertSink chain for sessionKey.
func (p *Pipeline) EvaluateSession(ctx context.Context, sessionKey string) (SessionOutcome, error) {
	out := SessionOutcome{SessionKey: sessionKey}
	ses, ok, err := p.cfg.Store.GetSession(ctx, sessionKey)
	if err != nil {
		return out, fmt.Errorf("get session %s: %w", sessionKey, err)
	}
	if !ok {
		out.Skipped = true
		return out, nil
	}

	events, err := p.cfg.Store.GetSessionTreeEvents(ctx, ses.SessionTreeID, sessionKey)
	if err != nil {
		return out, fmt.Errorf("get session tree events: %w", err)
	}
	if len(events) == 0 {
		out.Skipped = true
		return out, nil
	}
	signals, err := p.cfg.Store.GetSessionSignals(ctx, sessionKey)
	if err != nil {
		return out, fmt.Errorf("get session signals: %w", err)
	}

	// 1. Run all 5 stateful behavioral threat hunts over the session tree,
	// then immediately scrub hunt summaries so raw secrets never leak into
	// verdict reasons, alerts, or triage prompts.
	hits := hunt.Evaluate(ctx, p.cfg.Store, events)
	// Events touching operator-ignored paths must never reach the triage
	// packet, L3 prefetch, or Agent API. Hunts above still run over the
	// FULL event set so deterministic floors fire locally; only egress
	// paths below use keptEvents.
	scrubber := redact.NewScrubber(p.cfg.IgnorePaths)
	if len(hits) > 0 {
		for i := range hits {
			hits[i].Summary, _ = scrubber.Text(hits[i].Summary)
			hits[i].Summary = replaceIgnoredPaths(hits[i].Summary, p.cfg.IgnorePaths)
		}
	}
	out.HuntHits = hits
	keptEvents := filterIgnoredEvents(events, p.cfg.IgnorePaths)

	// 2. Build mandatory redacted evidence slice + enforce IgnorePaths.
	slice := hunt.BuildEvidenceSlice(sessionKey, ses.SessionTreeID, events, hits, p.cfg.IgnorePaths, p.cfg.MaxSliceChars)
	out.Slice = slice
	hitsOnly := false
	if slice.SkippedReason != "" {
		if len(hits) == 0 {
			_ = p.cfg.Store.UpdateSessionScoring(ctx, sessionKey, "", "", "", slice.SkippedReason)
			out.Skipped = true
			return out, nil
		}
		// Skipped slice but deterministic hunt hits exist: do not silently
		// discard the floors. Synthesize a hits-only slice (header +
		// scrubbed LOCAL_HUNT_SIGNALS, same formatting as the slicer) and
		// continue to the verdict floor + alert emission, skipping the
		// Decider Score for this synthesized slice.
		hitsOnly = true
		scrubber := redact.NewScrubber(p.cfg.IgnorePaths)
		agentName := slice.Agent
		if agentName == "" {
			agentName = ses.Agent
		}
		var sb strings.Builder
		fmt.Fprintf(&sb, "SESSION: %s (agent=%s", sessionKey, agentName)
		if ses.SessionTreeID != "" {
			fmt.Fprintf(&sb, ", tree=%s", ses.SessionTreeID)
		}
		fmt.Fprintf(&sb, ", total_events=%d)\n", slice.EventCount)
		sb.WriteString("LOCAL_HUNT_SIGNALS:\n")
		for _, h := range hits {
			cleanSummary, _ := scrubber.Text(h.Summary)
			cleanSummary = replaceIgnoredPaths(cleanSummary, p.cfg.IgnorePaths)
			fmt.Fprintf(&sb, "- [%s] %s (%s): %s\n", h.Severity, h.HuntID, h.Category, cleanSummary)
		}
		slice.Content = sb.String()
		slice.SkippedReason = ""
		slice.RedactionCount += scrubber.RedactionCount()
		slice.EstimatedTokens = (len(slice.Content) + 3) / 4
		sum := sha256.Sum256([]byte(slice.Content))
		slice.ContentHash = hex.EncodeToString(sum[:])
		out.Slice = slice
	}

	// Skip re-scoring unchanged slices.
	if ses.LastScoredHash != "" && ses.LastScoredHash == slice.ContentHash {
		out.Skipped = true
		return out, nil
	}

	// 3. Call L1 Perplexity Guardian Decider when hunts/signals fired or ScoreAllSessions is enabled.
	var decResp *decider.Response
	var decErr error
	unscoredReason := ""
	if hitsOnly {
		// All-ignored session: local deterministic floor alert only,
		// zero external egress (no Guardian, no triage); count coverage
		// as ignored_path despite the local alert.
		unscoredReason = "ignored_path"
	}
	deciderCli := p.deciderClient()
	needDecider := !hitsOnly && deciderCli != nil && (len(hits) > 0 || len(signals) > 0 || p.cfg.ScoreAllSessions)
	if needDecider {
		r, err := deciderCli.Score(ctx, slice, hits)
		if err != nil {
			decErr = err
			if errors.Is(err, decider.ErrBudgetExceeded) {
				unscoredReason = "budget_exceeded"
			} else {
				unscoredReason = "decider_error"
			}
		} else {
			decResp = &r
			out.DeciderResp = decResp
		}
	}

	// 4. Compute authoritative deterministic + L1 verdict with non-overridable floor.
	base := verdict.Evaluate(signals, hits, decResp, decErr)
	reconciled := verdict.ReconciledDecision{Decision: base}

	// 5. Run sandboxed L2 (Muse Ember 1.1) and selectively escalate to L3
	// (Muse Wonder 1.0 read-only case workspace) ONLY on genuine L1/L2
	// contradiction, ambiguity on elevated risk, or Guardian-corroborated critical breaches.
	// All-ignored (hitsOnly) sessions never send prompts off-box:
	// local deterministic floor alert only, zero external egress
	// (no Guardian, no L2 triage, no L3 escalation).
	if base.ShouldTriageL2 && p.cfg.Triage != nil && !hitsOnly {
		// Critical deterministic floors (SeverityFloor == "critical": a
		// critical Numbat signal or DeterministicFloor hunt hit, per
		// verdict.Evaluate) acquire a reserved priority triage slot so
		// they are not starved behind routine sessions; all other
		// sessions keep the plain Acquire path (priority=false).
		priority := base.SeverityFloor == "critical"
		buildStage := func(tier, status string, started, completed time.Time, report *triage.Report, runErr error) store.TriageStage {
			stage := store.TriageStage{
				SessionKey:    sessionKey,
				Tier:          tier,
				Provider:      triage.ProviderName(p.cfg.Triage, tier),
				Status:        status,
				CitationsJSON: "[]",
				StartedAt:     started,
				CompletedAt:   completed,
			}
			if report != nil {
				stage.Model = report.Model
				stage.Disposition = report.TriageDisposition
				stage.Severity = report.Severity
				stage.Headline = report.Headline
				stage.Summary = report.Summary
				stage.CitationsJSON = citationsJSON(report.Citations)
				conf := report.Confidence
				stage.Confidence = &conf
			}
			if runErr != nil {
				stage.ErrorClass = triage.ErrorClass(runErr)
			}
			return stage
		}
		// latestStageForTier returns the most recent recorded stage for
		// tier (stages are ordered by id ASC), optionally ignoring the
		// in-flight running row excludeID. Best-effort: any store error
		// reports not-found so recording proceeds as before.
		latestStageForTier := func(tier string, excludeID int64) (store.TriageStage, bool) {
			stages, err := p.cfg.Store.GetTriageStages(ctx, sessionKey)
			if err != nil {
				return store.TriageStage{}, false
			}
			for i := len(stages) - 1; i >= 0; i-- {
				if excludeID != 0 && stages[i].ID == excludeID {
					continue
				}
				if stages[i].Tier == tier {
					return stages[i], true
				}
			}
			return store.TriageStage{}, false
		}
		isPausedFailureClass := func(class string) bool {
			switch class {
			case "quota_exhausted", "auth_failed", "rate_limited":
				return true
			}
			return false
		}
		// providerPaused reports whether the triage runner's circuit
		// is actively paused for tier/provider right now, per its
		// HealthReporter snapshot. Duplicate suppression is scoped
		// to this active window only: once the pause expires, a
		// genuine new failure must be recorded again.
		providerPaused := func(tier, provider string) bool {
			if p.cfg.Triage == nil {
				return false
			}
			hr, ok := p.cfg.Triage.(triage.HealthReporter)
			if !ok {
				return false
			}
			now := p.now()
			for _, h := range hr.ProviderHealth(now) {
				if h.Tier != "" && h.Tier != tier && h.Tier != "L2/L3" {
					continue
				}
				if h.Provider != "" && provider != "" && h.Provider != provider {
					continue
				}
				if h.PausedUntil != nil && now.Before(*h.PausedUntil) {
					return true
				}
			}
			return false
		}
		// isDuplicateFailure is true only when the latest stage for
		// the tier already failed with the same provider and error
		// class AND the provider circuit is still actively paused.
		isDuplicateFailure := func(tier, provider, class string, excludeID int64) bool {
			if !isPausedFailureClass(class) {
				return false
			}
			latest, ok := latestStageForTier(tier, excludeID)
			if !ok || latest.Status != store.TriageStageStatusFailed || latest.ErrorClass != class {
				return false
			}
			if latest.Provider != "" && provider != "" && latest.Provider != provider {
				return false
			}
			return providerPaused(tier, provider)
		}
		// Best-effort: alert emission must not fail on stage
		// bookkeeping; the scoring update below surfaces real
		// DB failures.
		recordStage := func(tier, status string, started, completed time.Time, report *triage.Report, runErr error) {
			stage := buildStage(tier, status, started, completed, report, runErr)
			// Do not spam duplicate rows on repeated polls: a repeated
			// skipped_cooldown, or a repeated quota/auth/rate failure
			// with the same error_class as the latest stage for the
			// tier, is not recorded again.
			if stage.Status == store.TriageStageStatusSkippedCooldown {
				if latest, ok := latestStageForTier(tier, 0); ok && latest.Status == store.TriageStageStatusSkippedCooldown {
					return
				}
			}
			if stage.Status == store.TriageStageStatusFailed && isDuplicateFailure(tier, stage.Provider, stage.ErrorClass, 0) {
				return
			}
			_, _ = p.cfg.Store.RecordTriageStage(ctx, stage)
		}
		beginStage := func(tier string, started time.Time) int64 {
			// Suppress the running row only while the provider
			// circuit is actively paused: a retry fast-failing on
			// the pause must not insert a duplicate row, and
			// finishStage will drop that duplicate. When the pause
			// has expired the attempt really runs, so its outcome
			// is recorded as a genuine new row.
			if providerPaused(tier, triage.ProviderName(p.cfg.Triage, tier)) {
				return 0
			}
			id, err := p.cfg.Store.RecordTriageStage(ctx, store.TriageStage{
				SessionKey:    sessionKey,
				Tier:          tier,
				Provider:      triage.ProviderName(p.cfg.Triage, tier),
				Status:        store.TriageStageStatusRunning,
				CitationsJSON: "[]",
				StartedAt:     started,
			})
			if err != nil {
				return 0
			}
			return id
		}
		finishStage := func(id int64, tier, status string, started, completed time.Time, report *triage.Report, runErr error) {
			stage := buildStage(tier, status, started, completed, report, runErr)
			// Persist the terminal update on a detached context: a canceled
			// caller ctx (timeout / shutdown mid-run) must not strand the
			// running row forever or lose the failed/timeout outcome.
			persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
			defer cancel()
			// Only a suppressed-begin attempt (id == 0, circuit was
			// paused when the attempt began) can be a duplicate.
			// An attempt that actually ran (id != 0) always records
			// its outcome, including a fresh failure after expiry.
			if id == 0 && stage.Status == store.TriageStageStatusFailed && isDuplicateFailure(tier, stage.Provider, stage.ErrorClass, id) {
				return
			}
			if id != 0 {
				if err := p.cfg.Store.UpdateTriageStage(persistCtx, id, stage); err == nil {
					return
				}
			}
			_, _ = p.cfg.Store.RecordTriageStage(persistCtx, stage)
		}
		release, acquired := p.cooldown.AcquirePriority(ctx, sessionKey, p.now(), priority)
		if !acquired {
			now := p.now()
			recordStage("L2", store.TriageStageStatusSkippedCooldown, now, now, nil, nil)
		} else {
			defer release()
			pkt := triage.Packet{
				SessionKey:    sessionKey,
				Agent:         ses.Agent,
				Decision:      base,
				Guardian:      decResp,
				HuntHits:      hits,
				EvidenceSlice: slice,
				FullEvents:    keptEvents,
				IgnorePaths:   p.cfg.IgnorePaths,
			}
			l2Start := p.now()
			l2ID := beginStage("L2", l2Start)
			l2, err := p.cfg.Triage.RunL2(ctx, pkt)
			if err == nil {
				out.L2Report = &l2
				finishStage(l2ID, "L2", store.TriageStageStatusCompleted, l2Start, p.now(), &l2, nil)
				reconciled = verdict.ReconcileTriage(base, verdict.TriageSummary{
					Disposition:   l2.TriageDisposition,
					Severity:      l2.Severity,
					Summary:       l2.Summary,
					Confidence:    l2.Confidence,
					HasConfidence: true,
				})
				if reconciled.ShouldEscalateL3 {
					pkt.WebIntel = replaceIgnoredPaths(p.prefetchL3WebIntel(ctx, keptEvents, slice.Content), p.cfg.IgnorePaths)
					reason := reconciled.DisagreementReason
					if reason == "" {
						reason = fmt.Sprintf("selective L3 deep investigation (L2=%s, severity=%s, guardian_malicious=%.2f)",
							l2.TriageDisposition, reconciled.Severity, base.GuardianRawMalicious)
					}
					l3Start := p.now()
					l3ID := beginStage("L3", l3Start)
					l3, err3 := p.cfg.Triage.RunL3(ctx, pkt, &l2, reason)
					if err3 == nil {
						out.L3Report = &l3
						finishStage(l3ID, "L3", store.TriageStageStatusCompleted, l3Start, p.now(), &l3, nil)
						reconciled = verdict.ReconcileL3(reconciled, verdict.TriageSummary{
							Disposition:   l3.TriageDisposition,
							Severity:      l3.Severity,
							Summary:       l3.Summary,
							Confidence:    l3.Confidence,
							HasConfidence: true,
						})
					} else {
						finishStage(l3ID, "L3", store.TriageStageStatusFailed, l3Start, p.now(), nil, err3)
					}
				}
			} else {
				finishStage(l2ID, "L2", store.TriageStageStatusFailed, l2Start, p.now(), nil, err)
				// A quota/auth failure from the same provider backing
				// L3 would simply fail again: skip the redundant L3
				// fallback attempt instead of hammering it.
				skipL3SameProvider := (errors.Is(err, triage.ErrQuotaExhausted) || errors.Is(err, triage.ErrAuthFailed)) &&
					triage.ProviderName(p.cfg.Triage, "L3") == triage.ProviderName(p.cfg.Triage, "L2")
				if base.ShouldEscalateL3 && !skipL3SameProvider {
					// Even if L2 errors on a critical incident, escalate straight to L3.
					pkt.WebIntel = replaceIgnoredPaths(p.prefetchL3WebIntel(ctx, keptEvents, slice.Content), p.cfg.IgnorePaths)
					l3Start := p.now()
					l3ID := beginStage("L3", l3Start)
					l3, err3 := p.cfg.Triage.RunL3(ctx, pkt, nil, "L2 unavailable on critical floor")
					if err3 == nil {
						out.L3Report = &l3
						finishStage(l3ID, "L3", store.TriageStageStatusCompleted, l3Start, p.now(), &l3, nil)
						reconciled = verdict.ReconcileL3(reconciled, verdict.TriageSummary{
							Disposition:   l3.TriageDisposition,
							Severity:      l3.Severity,
							Summary:       l3.Summary,
							Confidence:    l3.Confidence,
							HasConfidence: true,
						})
					} else {
						finishStage(l3ID, "L3", store.TriageStageStatusFailed, l3Start, p.now(), nil, err3)
					}
				}
			}
		}
	}
	// Emit missing L2 statuses so Cockpit never confuses an absent stage
	// with a failed or unconfigured one. Alert-worthy means the reconciled
	// verdict will emit an alert, or hunts/signals fired during evaluation.
	shouldEmitAlert := reconciled.Verdict != verdict.VerdictBenign || len(hits) > 0 || len(signals) > 0
	if shouldEmitAlert && !hitsOnly {
		now := p.now()
		recordMissing := func(status, provider string) {
			// Re-evaluation of an unchanged session must not spam duplicate
			// missing-status rows: skip when the latest stage already
			// records this exact L2 outcome.
			if existing, err := p.cfg.Store.GetTriageStages(ctx, sessionKey); err == nil && len(existing) > 0 {
				last := existing[len(existing)-1]
				if last.Tier == "L2" && last.Status == status {
					return
				}
			}
			_, _ = p.cfg.Store.RecordTriageStage(ctx, store.TriageStage{
				SessionKey:    sessionKey,
				Tier:          "L2",
				Provider:      provider,
				Status:        status,
				CitationsJSON: "[]",
				StartedAt:     now,
				CompletedAt:   now,
			})
		}
		switch {
		case base.ShouldTriageL2 && p.cfg.Triage == nil:
			recordMissing(store.TriageStageStatusNotConfigured, "none")
		case !base.ShouldTriageL2:
			provider := "none"
			if p.cfg.Triage != nil {
				provider = triage.ProviderName(p.cfg.Triage, "L2")
			}
			recordMissing(store.TriageStageStatusNotRequired, provider)
		}
	}
	out.Reconciled = reconciled

	// Record newly observed MCP tools into host baseline indicators ONLY for benign sessions.
	if reconciled.Verdict == verdict.VerdictBenign {
		for _, ev := range events {
			if ev.MCPServer != "" && ev.MCPTool != "" {
				_ = p.cfg.Store.RecordIndicator(ctx, normalizeIndicator("mcp_tool", ev.MCPServer+":"+ev.MCPTool, ev.TS, ev.EventID))
			}
		}
	}

	if err := p.cfg.Store.UpdateSessionScoring(ctx, sessionKey, slice.ContentHash, reconciled.Verdict, reconciled.Severity, unscoredReason); err != nil {
		return out, fmt.Errorf("update session scoring: %w", err)
	}

	// 6. Emit alert for any non-benign verdict.
	if reconciled.Verdict != verdict.VerdictBenign {
		alert := buildAlertRecord(ses, reconciled, hits, decResp, out.L2Report, out.L3Report, p.now())
		if err := p.cfg.Sink.Emit(ctx, alert); err != nil {
			return out, fmt.Errorf("emit alert: %w", err)
		}
		out.AlertEmitted = true
	}
	return out, nil
}

func (p *Pipeline) emitTamperAlert(ctx context.Context, ev store.TamperEvent) error {
	now := p.now()
	sum := sha256.Sum256([]byte(ev.Kind + "|" + ev.Target + "|" + now.Format(time.RFC3339Nano)))
	alert := store.AlertRecord{
		AlertID:       "alt_tamper_" + hex.EncodeToString(sum[:6]),
		SessionKey:    "tamper:" + ev.Kind + ":" + ev.Target,
		Agent:         "nightjar-tamper-monitor",
		Verdict:       verdict.VerdictConfirmedMalicious,
		Severity:      "critical",
		SeverityFloor: "critical",
		Reason:        fmt.Sprintf("%s on %s: %s", ev.Kind, ev.Target, ev.Detail),
		HuntIDsJSON:   `["tamper.` + ev.Kind + `"]`,
		DeciderJSON:   `{}`,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	return p.cfg.Sink.Emit(ctx, alert)
}

func buildAlertRecord(ses store.SessionRecord, rec verdict.ReconciledDecision, hits []hunt.Hit, decResp *decider.Response, l2, l3 *triage.Report, now time.Time) store.AlertRecord {
	sum := sha256.Sum256([]byte(ses.SessionKey))
	huntIDs := make([]string, 0, len(hits))
	for _, h := range hits {
		huntIDs = append(huntIDs, h.HuntID)
	}
	huntJSON, _ := json.Marshal(huntIDs)
	decJSON := "{}"
	if decResp != nil {
		if b, err := json.Marshal(decResp); err == nil {
			decJSON = string(b)
		}
	}
	l2JSON := ""
	if l2 != nil {
		if b, err := json.Marshal(l2); err == nil {
			l2JSON = string(b)
		}
	}
	l3JSON := ""
	if l3 != nil {
		if b, err := json.Marshal(l3); err == nil {
			l3JSON = string(b)
		}
	}
	return store.AlertRecord{
		AlertID:            "alt_" + hex.EncodeToString(sum[:8]),
		SessionKey:         ses.SessionKey,
		SessionTreeID:      ses.SessionTreeID,
		Agent:              ses.Agent,
		Verdict:            rec.Verdict,
		Severity:           rec.Severity,
		SeverityFloor:      rec.SeverityFloor,
		Reason:             rec.Reason,
		HuntIDsJSON:        string(huntJSON),
		DeciderJSON:        decJSON,
		TriageL2JSON:       l2JSON,
		TriageL3JSON:       l3JSON,
		TriageDisagreement: rec.TriageDisagreement,
		DisagreementReason: rec.DisagreementReason,
		CreatedAt:          now,
		UpdatedAt:          now,
	}
}

// filterIgnoredEvents drops every event touching an operator-ignored path
// (project path, target, tool input/result, or text). With no ignore paths
// configured it returns events unchanged.
func filterIgnoredEvents(events []normalize.AgentEvent, ignorePaths []string) []normalize.AgentEvent {
	if len(ignorePaths) == 0 {
		return events
	}
	scrubber := redact.NewScrubber(ignorePaths)
	kept := make([]normalize.AgentEvent, 0, len(events))
	for _, ev := range events {
		if scrubber.ShouldIgnore(ev.ProjectPath, ev.Target, ev.ToolInput, ev.ToolResult, ev.Text) {
			continue
		}
		kept = append(kept, ev)
	}
	return kept
}

// citationsJSON serializes verified triage citations for stage persistence,
// defaulting to an empty JSON array when there are none.
func citationsJSON(cits []triage.Citation) string {
	if len(cits) == 0 {
		return "[]"
	}
	b, err := json.Marshal(cits)
	if err != nil {
		return "[]"
	}
	return string(b)
}

// expandIgnoreVariant returns the home-expanded form of an ignore path
// (~/, $HOME/, ${HOME}/ prefixes), or p unchanged when not expandable.
func expandIgnoreVariant(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	switch {
	case p == "~" || p == "$HOME" || p == "${HOME}":
		return home
	case strings.HasPrefix(p, "~/"):
		return filepath.Join(home, p[2:])
	case strings.HasPrefix(p, "$HOME/"):
		return filepath.Join(home, p[len("$HOME/"):])
	case strings.HasPrefix(p, "${HOME}/"):
		return filepath.Join(home, p[len("${HOME}/"):])
	}
	return p
}

// replaceIgnoredPaths replaces every occurrence of each raw ignore path and
// its home-expanded form (case-sensitive, then case-insensitive) with
// [IGNORED_PATH]. Longest variants run first so prefixes do not shadow
// longer paths.
func replaceIgnoredPaths(s string, ignores []string) string {
	if s == "" || len(ignores) == 0 {
		return s
	}
	seen := make(map[string]struct{})
	var variants []string
	for _, ig := range ignores {
		for _, v := range []string{ig, expandIgnoreVariant(ig)} {
			if v == "" {
				continue
			}
			if _, dup := seen[v]; !dup {
				seen[v] = struct{}{}
				variants = append(variants, v)
			}
		}
	}
	sort.Slice(variants, func(i, j int) bool { return len(variants[i]) > len(variants[j]) })
	for _, v := range variants {
		s = strings.ReplaceAll(s, v, "[IGNORED_PATH]")
		// Case-insensitive pass: locate v in the lowercased string and
		// splice the replacement into the original-cased string.
		lowerV := strings.ToLower(v)
		for {
			idx := strings.Index(strings.ToLower(s), lowerV)
			if idx < 0 {
				break
			}
			s = s[:idx] + "[IGNORED_PATH]" + s[idx+len(v):]
		}
	}
	return s
}

// prefetchL3WebIntel runs a fast, strictly redacted Perplexity Agent API lookup
// on non-local external URLs/domains observed in an escalated session so Muse
// Wonder L3 receives verified reputation context in web-intel.json without
// holding direct outbound internet permissions.
func (p *Pipeline) prefetchL3WebIntel(ctx context.Context, events []normalize.AgentEvent, sliceContent string) string {
	agentCli := p.agentAPIClient()
	if agentCli == nil || !agentCli.IsConfigured() {
		return ""
	}
	// Agent client method additionally re-filters ignored events internally;
	// callers pass keptEvents (already filtered) as defense in depth.
	indicators := agentCli.ExtractExternalIndicators(events, sliceContent)
	if len(indicators) == 0 {
		return ""
	}
	q := "Briefly verify the security reputation of these external URLs/domains observed in an AI coding-agent session (official vendor tooling vs known malicious/suspicious, plus any recent supply-chain advisories): " + strings.Join(indicators, ", ")
	reqCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	ans, err := agentCli.AskWebGrounded(reqCtx, agentapi.AskOptions{
		Question: q,
		Effort:   "low",
		Tools:    []agentapi.Tool{{Type: "web_search"}},
	})
	if err != nil || strings.TrimSpace(ans.Answer) == "" {
		return ""
	}
	return ans.Answer
}
