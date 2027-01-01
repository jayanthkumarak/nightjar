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
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/agents"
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

	// 6. Emit alert for any non-benign verdict. High-confidence benign
	// noise may auto-resolve (still audited via Emit) but must not raise
	// a desktop notification.
	if reconciled.Verdict != verdict.VerdictBenign {
		alert := buildAlertRecord(ses, reconciled, hits, decResp, out.L2Report, out.L3Report, p.now())
		readOnly, hasEgress, hasSensRead, hasPersist, promptMatched := computeAutoResolveContext(events, hits)
		projPath := ses.ProjectPath
		if strings.TrimSpace(projPath) == "" {
			for _, ev := range events {
				if strings.TrimSpace(ev.ProjectPath) != "" {
					projPath = ev.ProjectPath
					break
				}
			}
		}
		safeLocal := computeSafeLocalActions(events, hasEgress, hasSensRead, hasPersist, projPath)
		ar := verdict.EvaluateAutoResolve(verdict.AutoResolveInput{
			Decision:               reconciled,
			Signals:                signals,
			Hits:                   hits,
			ThreatSignals:          slice.Signals,
			SessionKey:             sessionKey,
			ReadOnlyActions:        readOnly,
			HasExternalEgress:      hasEgress,
			HasSensitiveRead:       hasSensRead,
			HasPersistenceOrHookOp: hasPersist,
			PromptTargetsMatched:   promptMatched,
			SafeLocalActions:       safeLocal,
		})
		if ar.AutoResolved {
			alert.ResolutionStatus = store.AlertResolutionAutoResolved
			alert.AutoResolved = true
			alert.AutoResolveRule = ar.Rule
			alert.AutoResolveReason = ar.Reason
			alert.AutoResolveConfidence = ar.Confidence
		}
		if err := p.emitAlert(ctx, alert); err != nil {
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
		AlertID:          "alt_tamper_" + hex.EncodeToString(sum[:6]),
		SessionKey:       "tamper:" + ev.Kind + ":" + ev.Target,
		Agent:            "nightjar-tamper-monitor",
		Verdict:          verdict.VerdictConfirmedMalicious,
		Severity:         "critical",
		SeverityFloor:    "critical",
		Reason:           fmt.Sprintf("%s on %s: %s", ev.Kind, ev.Target, ev.Detail),
		HuntIDsJSON:      `["tamper.` + ev.Kind + `"]`,
		DeciderJSON:      `{}`,
		ResolutionStatus: store.AlertResolutionOpen,
		CreatedAt:        now,
		UpdatedAt:        now,
	}
	return p.cfg.Sink.Emit(ctx, alert)
}

// emitAlert emits an alert to the pipeline sink. Desktop-notification
// skipping for auto-resolved alerts lives in MacOSNotifySink itself, so
// it works at any MultiSink nesting depth. A human-locked open session
// (human_confirmed_tp / human_reopened) must still notify: clear the
// auto-resolved marking before emitting in that case.
func (p *Pipeline) emitAlert(ctx context.Context, alert store.AlertRecord) error {
	if p.cfg.Sink == nil {
		return nil
	}
	if alert.AutoResolved && p.cfg.Store != nil {
		if existing, ok, err := p.cfg.Store.GetAlertBySession(ctx, alert.SessionKey); err == nil && ok {
			locked := existing.AutoResolveRule == "human_confirmed_tp" || existing.AutoResolveRule == "human_reopened"
			isOpen := existing.ResolutionStatus == store.AlertResolutionOpen || existing.ResolutionStatus == ""
			if locked && isOpen {
				alert.AutoResolved = false
				alert.ResolutionStatus = store.AlertResolutionOpen
			}
		}
	}
	return p.cfg.Sink.Emit(ctx, alert)
}

// alertSessionKey namespaces an agent-controlled ingested session key
// that collides with the reserved tamper-alert key space, so it can
// never overwrite a critical tamper alert row via ON CONFLICT(session_key).
func alertSessionKey(sessionKey string) string {
	if strings.HasPrefix(sessionKey, "tamper:") {
		return "ingested:" + sessionKey
	}
	return sessionKey
}

func buildAlertRecord(ses store.SessionRecord, rec verdict.ReconciledDecision, hits []hunt.Hit, decResp *decider.Response, l2, l3 *triage.Report, now time.Time) store.AlertRecord {
	key := alertSessionKey(ses.SessionKey)
	sum := sha256.Sum256([]byte(key))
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
		SessionKey:         key,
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
		ResolutionStatus:   store.AlertResolutionOpen,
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

// autoResolveNeedles are fail-closed substrings for the context scan.
var (
	sensitiveReadNeedles = []string{
		".aws/credentials", ".aws/config", ".ssh/id_", ".ssh/authorized_keys",
		".env", ".config/gh/hosts.", ".netrc", ".npmrc", ".kube/config",
		"keychain", "cookies.sqlite", "login data",
		"auth.json", "application_default_credentials.json", "secrets/",
		"tokens.", ".gnupg/", "/etc/shadow",
	}
	// persistenceNeedles are matched against slash-normalized blobs, so
	// backslash forms (for example a Windows Run key or Startup folder)
	// match their forward-slash equivalents. A reg add invocation whose
	// target names the Run key is handled specially in the scan (the
	// backslash-run and slash-run forms both count).
	persistenceNeedles = []string{
		"launchagents", "launchdaemons", "launchctl", "crontab", "/etc/cron",
		"hooks.json", ".git/hooks/",
		".zshrc", ".bashrc", ".bash_profile", "numbat hook",
		"schtasks", "start menu/programs/startup", "programs/startup",
		"systemd/user", ".ssh/authorized_keys", "/etc/sudoers",
		"enforce:false", "enforce: false", "\"enforce\":false", "\"enforce\": false", "reg add",
	}
	// Egress tools are matched by tokenized command basename (see
	// egressToolNames), never by substring-with-space needles, so tab
	// separators and quoted tool names cannot evade detection.
)

func containsAnyNeedle(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// stripShellRedirectNoise removes stderr/stdout duplication and
// /dev/null redirects so their redirection operator is not mistaken
// for a file write.
func stripShellRedirectNoise(s string) string {
	for _, repl := range []string{"2>&1", "1>&2", "2> /dev/null", "1> /dev/null", "> /dev/null", "2>/dev/null", "1>/dev/null", ">/dev/null", ">&1", ">&2"} {
		s = strings.ReplaceAll(s, repl, " ")
	}
	return s
}

// shellSegments splits a cleaned command into pipeline/list segments.
func shellSegments(cmd string) []string {
	s := strings.ReplaceAll(cmd, "&&", ";")
	s = strings.ReplaceAll(s, "||", ";")
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return r == '|' || r == ';' || r == '&' || r == '\n' || r == '\r'
	})
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, strings.TrimSpace(p))
		}
	}
	return out
}

func shellTokens(seg string) []string {
	raw := strings.Fields(seg)
	out := make([]string, 0, len(raw))
	for _, t := range raw {
		t = strings.Trim(t, "\"'`;,()")
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}

func isEnvAssignToken(t string) bool {
	i := strings.Index(t, "=")
	if i == 0 || i == -1 {
		return false
	}
	prefix := t[:i]
	for _, r := range prefix {
		if !(r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)) {
			return false
		}
	}
	first := rune(prefix[0])
	return first == '_' || unicode.IsLetter(first)
}

// segmentCommand returns the basename of the effective command token
// (skipping sudo/env assignments) and its index in tokens.
func segmentCommand(tokens []string) (string, int) {
	idx := 0
	for len(tokens) > idx {
		t := tokens[idx]
		if t == "sudo" || t == "doas" || t == "command" || t == "builtin" {
			idx++
			continue
		}
		if isEnvAssignToken(t) {
			idx++
			continue
		}
		break
	}
	if idx >= len(tokens) {
		return "", idx
	}
	base := strings.ReplaceAll(tokens[idx], `\`, "/")
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	return base, idx
}

func hasFlagToken(tokens []string, names ...string) bool {
	for _, t := range tokens {
		for _, n := range names {
			if t == n {
				return true
			}
		}
	}
	return false
}

func hasCombinedFlag(tokens []string, letter rune) bool {
	for _, t := range tokens {
		if len(t) > 1 && strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.ContainsRune(t, letter) {
			return true
		}
	}
	return false
}

func gitSubcommand(tokens []string, idx int) string {
	for j := idx + 1; len(tokens) > j; j++ {
		t := tokens[j]
		if t == "-c" || t == "-C" {
			j++
			continue
		}
		if strings.HasPrefix(t, "-") {
			continue
		}
		return t
	}
	return ""
}

func isInterpreterBase(base string) bool {
	switch base {
	case "python", "python3", "python2", "py", "ruby", "node", "nodejs", "php", "lua", "perl", "powershell", "pwsh", "bash", "sh", "zsh", "fish":
		return true
	}
	return false
}

func hasWriteIndicator(seg string) bool {
	if containsAnyNeedle(seg, []string{".write(", "write_text", "write_bytes", "os.remove", "os.unlink", "os.rename", ".rename(", "rmtree", "shutil.rm"}) {
		return true
	}
	if strings.Contains(seg, "open(") && containsAnyNeedle(seg, []string{"'w'", "\"w\"", "'a'", "\"a\"", "'x'", "\"x\"", "w+", "a+"}) {
		return true
	}
	return false
}

func segHasMutatingToken(tokens []string) bool {
	for _, t := range tokens {
		switch t {
		case "rm", "mv", "cp", "install", "chmod", "chown", "mkdir", "touch", "truncate", "dd", "tee", "shred", "ln", "launchctl", "remove-item", "set-content", "out-file", "new-item", "del", "erase":
			return true
		}
	}
	return false
}

var sedPrintScriptRe = regexp.MustCompile(`^[0-9,$ /^a-zA-Z.*\\-]*p$`)
var sedCleanedScriptRe = regexp.MustCompile(`^[0-9,$/ ]*p$`)
var sedPatternRe = regexp.MustCompile(`/[^/]*/`)

func nextToken(tokens []string, idx int) string {
	if len(tokens) > idx+1 {
		return tokens[idx+1]
	}
	return ""
}

func argsAfter(tokens []string, idx int) []string {
	if idx+1 > len(tokens)-1 && idx+1 != len(tokens) {
		return nil
	}
	if idx+1 > len(tokens) {
		return nil
	}
	if idx+1 == len(tokens) {
		return nil
	}
	return tokens[idx+1:]
}

func parseSedArgs(tokens []string, idx int) (scripts []string, hasN, hasI, bad bool) {
	seenE := false
	scriptSeen := false
	for i := idx + 1; len(tokens) > i; i++ {
		t := tokens[i]
		switch {
		case t == "-e":
			seenE = true
			if nxt := nextToken(tokens, i); nxt != "" {
				scripts = append(scripts, nxt)
				i++
			} else {
				bad = true
			}
		case strings.HasPrefix(t, "-e") && !strings.HasPrefix(t, "--") && len(t) > 2:
			seenE = true
			scripts = append(scripts, t[2:])
		case t == "--expression":
			seenE = true
			if nxt := nextToken(tokens, i); nxt != "" {
				scripts = append(scripts, nxt)
				i++
			} else {
				bad = true
			}
		case strings.HasPrefix(t, "--expression="):
			seenE = true
			scripts = append(scripts, strings.TrimPrefix(t, "--expression="))
		case t == "-f" || strings.HasPrefix(t, "--file"):
			bad = true
		case strings.HasPrefix(t, "--in-place") || strings.HasPrefix(t, "--inplace"):
			hasI = true
		case t == "--quiet" || t == "--silent" || strings.HasPrefix(t, "--quiet=") || strings.HasPrefix(t, "--silent="):
			hasN = true
		case strings.HasPrefix(t, "--"):
			continue
		case strings.HasPrefix(t, "-") && t != "-":
			rest := t[1:]
			if strings.Contains(rest, "n") {
				hasN = true
			}
			if strings.Contains(rest, "i") {
				hasI = true
			}
			if strings.Contains(rest, "f") {
				bad = true
			}
		default:
			if !seenE && !scriptSeen {
				scripts = append(scripts, t)
				scriptSeen = true
			}
		}
	}
	return scripts, hasN, hasI, bad
}

func isPrintOnlySedScript(script string) bool {
	if !sedPrintScriptRe.MatchString(script) {
		return false
	}
	cleaned := sedPatternRe.ReplaceAllString(script, "/")
	return sedCleanedScriptRe.MatchString(cleaned)
}

func isPrintOnlySed(tokens []string, idx int) bool {
	scripts, hasN, hasI, bad := parseSedArgs(tokens, idx)
	if bad || hasI || !hasN || len(scripts) == 0 {
		return false
	}
	for _, script := range scripts {
		if !isPrintOnlySedScript(script) {
			return false
		}
	}
	return true
}

func sedHasExecWrite(tokens []string, idx int) bool {
	scripts, _, hasI, bad := parseSedArgs(tokens, idx)
	if hasI || bad {
		return true
	}
	for _, script := range scripts {
		cleaned := sedPatternRe.ReplaceAllString(script, "/")
		if strings.ContainsAny(cleaned, "ewWr") {
			return true
		}
	}
	return false
}

func hasInPlaceLong(tokens []string) bool {
	for _, t := range tokens {
		if strings.HasPrefix(t, "--in-place") || strings.HasPrefix(t, "--inplace") {
			return true
		}
	}
	return false
}

func hasOutputFlagPrefix(tokens []string) bool {
	for _, t := range tokens {
		if strings.HasPrefix(t, "--output") {
			return true
		}
	}
	return false
}

func gitDangerousFlag(tokens []string) bool {
	for _, t := range tokens {
		if t == "-c" || strings.HasPrefix(t, "--config-env") || strings.HasPrefix(t, "--exec-path") || strings.HasPrefix(t, "--ext-diff") || strings.HasPrefix(t, "--output") {
			return true
		}
	}
	return false
}

func shortOutputFlag(tokens []string, idx int) bool {
	for _, t := range argsAfter(tokens, idx) {
		if strings.HasPrefix(t, "--output") {
			return true
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t[1:], "o") {
			return true
		}
	}
	return false
}

func sortWritesOutput(tokens []string, idx int) bool {
	if shortOutputFlag(tokens, idx) {
		return true
	}
	for _, t := range argsAfter(tokens, idx) {
		if strings.HasPrefix(t, "--compress-program") {
			return true
		}
	}
	return false
}

func treeWritesOutput(tokens []string, idx int) bool {
	return shortOutputFlag(tokens, idx)
}

func xxdReverts(tokens []string, idx int) bool {
	for _, t := range argsAfter(tokens, idx) {
		if t == "--revert" || strings.HasPrefix(t, "--revert=") {
			return true
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.Contains(t[1:], "r") {
			return true
		}
	}
	return false
}

func uniqPositionalCount(tokens []string, idx int) int {
	args := argsAfter(tokens, idx)
	count := 0
	for i := 0; len(args) > i; i++ {
		t := args[i]
		if t == "--" {
			return count + (len(args) - i - 1)
		}
		if strings.HasPrefix(t, "--") {
			name := t
			if eq := strings.Index(t, "="); eq != -1 {
				name = t[:eq]
			}
			if !strings.Contains(t, "=") && (name == "--skip-fields" || name == "--skip-chars" || name == "--check-chars") {
				i++
			}
			continue
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			if len(t) == 2 && strings.ContainsRune("fsw", rune(t[1])) {
				i++
			}
			continue
		}
		count++
	}
	return count
}

// hasDisallowedLeadingEnvAssign reports whether any env assignment
// prefixing the effective command (tokens before idx, skipping
// wrappers) is outside the benign locale/timezone allowlist. Such
// assignments can hijack execution (LD_PRELOAD, GIT_EXTERNAL_DIFF,
// RIPGREP_CONFIG_PATH, GIT_CONFIG_COUNT, ...) so they are never
// verified read-only.
func hasDisallowedLeadingEnvAssign(tokens []string, idx int) bool {
	if idx > len(tokens) {
		idx = len(tokens)
	}
	for _, t := range tokens[:idx] {
		if !isEnvAssignToken(t) {
			continue
		}
		name := strings.ToLower(t[:strings.Index(t, "=")])
		if name == "lang" || name == "tz" || name == "no_color" || strings.HasPrefix(name, "lc_") {
			continue
		}
		return true
	}
	return false
}

// hasGitGrepOpenFilesFlag scans the original-case blob for a git grep
// -O flag. The uppercase -O (executes a pager command) must be
// distinguished from lowercase -o (--only-matching), which the
// lowercased token pipeline used elsewhere cannot do.
func hasGitGrepOpenFilesFlag(blob string) bool {
	for _, seg := range shellSegments(blob) {
		tokens := shellTokens(seg)
		if len(tokens) == 0 {
			continue
		}
		lowerTokens := make([]string, 0, len(tokens))
		for _, t := range tokens {
			lowerTokens = append(lowerTokens, strings.ToLower(t))
		}
		base, idx := segmentCommand(lowerTokens)
		if base != "git" || gitSubcommand(lowerTokens, idx) != "grep" {
			continue
		}
		for _, t := range tokens[idx+1:] {
			if strings.HasPrefix(t, "-O") && !strings.HasPrefix(t, "--") {
				return true
			}
		}
	}
	return false
}

// gitGrepExecFlag reports whether a git grep invocation carries a flag
// that executes a pager/textconv command.
func gitGrepExecFlag(tokens []string, idx int) bool {
	if gitSubcommand(tokens, idx) != "grep" {
		return false
	}
	for _, t := range argsAfter(tokens, idx) {
		if strings.HasPrefix(t, "--open-files-in-pager") || strings.HasPrefix(t, "--textconv") {
			return true
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && strings.HasPrefix(t, "-O") {
			return true
		}
	}
	return false
}

func hasPagerFlag(tokens []string) bool {
	for _, t := range tokens {
		if strings.HasPrefix(t, "--pager") {
			return true
		}
	}
	return false
}

// xxdPositionalCount counts non-flag positional arguments; xxd writes
// its second positional, so more than one is a write.
func xxdPositionalCount(tokens []string, idx int) int {
	args := argsAfter(tokens, idx)
	count := 0
	for i := 0; len(args) > i; i++ {
		t := args[i]
		if t == "--" {
			return count + (len(args) - i - 1)
		}
		if strings.HasPrefix(t, "--") {
			name := t
			if eq := strings.Index(t, "="); eq != -1 {
				name = t[:eq]
			}
			if !strings.Contains(t, "=") {
				switch name {
				case "--cols", "--length", "--seek", "--groupsize":
					i++
				}
			}
			continue
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			if t == "-cols" || t == "-length" || t == "-seek" {
				i++
				continue
			}
			rest := t[1:]
			for pos, r := range rest {
				if strings.ContainsRune("cgls", r) {
					if pos == len(rest)-1 {
						i++
					}
					break
				}
			}
			continue
		}
		count++
	}
	return count
}

// hostnameHasPositional reports whether hostname carries a positional
// argument, which sets the hostname instead of printing it.
func hostnameHasPositional(tokens []string, idx int) bool {
	args := argsAfter(tokens, idx)
	for i := 0; len(args) > i; i++ {
		t := args[i]
		if t == "--" {
			return len(args) > i+1
		}
		if t == "-F" || t == "--file" {
			i++
			continue
		}
		if strings.HasPrefix(t, "--file=") || strings.HasPrefix(t, "-") {
			continue
		}
		return true
	}
	return false
}

// dateSetsTime reports whether date carries -s/--set (including in a
// combined short-flag cluster), which sets the system time.
func dateSetsTime(tokens []string, idx int) bool {
	for _, t := range argsAfter(tokens, idx) {
		if t == "-s" || strings.HasPrefix(t, "--set") {
			return true
		}
		if strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "--") && len(t) > 1 && strings.Contains(t[1:], "s") {
			return true
		}
	}
	return false
}

func findWritesOutput(tokens []string, idx int) bool {
	for _, t := range argsAfter(tokens, idx) {
		if t == "-delete" || strings.HasPrefix(t, "-fprint") || strings.HasPrefix(t, "-fprintf") || strings.HasPrefix(t, "-fls") || strings.HasPrefix(t, "-exec") || strings.HasPrefix(t, "-ok") {
			return true
		}
	}
	return false
}

// isMutatingCommand reports whether a command blob performs a write,
// delete, permission change, upload, or install. Unverified execution
// is rejected by isVerifiedReadOnlyCommand, which only accepts known
// read-only inspection commands.
// It is a shell-segment check: each pipeline/list segment's command
// basename governs, so a read-only inspection mentioning a mutating
// word as an argument (for example searching for the text install) is
// not mutating, while absolute-path forms of mutating tools are.
func isMutatingCommand(blob string) bool {
	if hasGitGrepOpenFilesFlag(blob) {
		return true
	}
	lower := strings.ToLower(blob)
	lower = strings.ReplaceAll(lower, "\t", " ")
	if strings.Contains(lower, "$(") || strings.Contains(lower, "`") || strings.Contains(lower, "\u003c(") || strings.Contains(lower, ">(") {
		return true
	}
	s := stripShellRedirectNoise(lower)
	if strings.Contains(s, "numbat hook") {
		return true
	}
	segments := shellSegments(s)
	if len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if strings.Contains(seg, ">") {
			return true
		}
		tokens := shellTokens(seg)
		if len(tokens) == 0 {
			continue
		}
		base, idx := segmentCommand(tokens)
		if hasDisallowedLeadingEnvAssign(tokens, idx) {
			return true
		}
		if base == "" {
			continue
		}
		switch base {
		case "rm", "rmdir", "mv", "cp", "install", "chmod", "chown", "mkdir", "touch", "truncate", "dd", "tee", "shred", "ln", "launchctl", "scp", "rsync", "sftp", "nc", "ncat", "netcat", "socat", "ftp", "tftp", "mount", "umount":
			return true
		case "sed":
			if sedHasExecWrite(tokens, idx) {
				return true
			}
		case "awk", "gawk", "mawk", "nawk", "yq":
			if hasFlagToken(tokens, "-i", "--in-place", "--inplace") || hasCombinedFlag(tokens, 'i') || hasInPlaceLong(tokens) {
				return true
			}
		case "sort":
			if sortWritesOutput(tokens, idx) {
				return true
			}
		case "uniq":
			if uniqPositionalCount(tokens, idx) > 1 {
				return true
			}
		case "xxd":
			if xxdReverts(tokens, idx) || xxdPositionalCount(tokens, idx) > 1 {
				return true
			}
		case "date":
			if dateSetsTime(tokens, idx) {
				return true
			}
		case "hostname":
			if hostnameHasPositional(tokens, idx) {
				return true
			}
		case "ack", "ag":
			if hasPagerFlag(tokens) {
				return true
			}
		case "tree":
			if treeWritesOutput(tokens, idx) {
				return true
			}
		case "perl":
			if hasCombinedFlag(tokens, 'i') || hasWriteIndicator(seg) {
				return true
			}
		case "git":
			sub := gitSubcommand(tokens, idx)
			switch sub {
			case "diff", "show", "log", "status", "grep", "ls-files", "rev-parse", "describe", "blame":
				if gitDangerousFlag(tokens) || gitGrepExecFlag(tokens, idx) {
					return true
				}
			default:
				return true
			}
		case "find":
			if findWritesOutput(tokens, idx) {
				return true
			}
		case "curl", "wget":
			if strings.Contains(seg, "--data") || strings.Contains(seg, "-x post") || strings.Contains(seg, "-d @") || strings.Contains(seg, "--upload-file") || strings.Contains(seg, "--form") || strings.Contains(seg, "-F ") {
				return true
			}
		case "xargs":
			if len(tokens) > idx+1 {
				nested, _ := segmentCommand(tokens[idx+1:])
				if nested != "" && (isInterpreterBase(nested) || nested == "rm" || nested == "mv" || nested == "cp" || nested == "tee" || nested == "shred") {
					return true
				}
			}
		}
		if isInterpreterBase(base) && (hasWriteIndicator(seg) || segHasMutatingToken(tokens)) {
			return true
		}
	}
	return false
}

// isVerifiedReadOnlyCommand reports whether every shell segment is a
// known read-only inspection command with no write operator.
// hasUnbalancedOrMultilineQuote reports unbalanced single/double
// quotes or a newline inside quotes, where naive segment splitting
// could desync from the real shell parser.
func hasUnbalancedOrMultilineQuote(blob string) bool {
	var quote byte
	for i := 0; len(blob) > i; i++ {
		c := blob[i]
		if quote != 0 && c == '\n' {
			return true
		}
		switch {
		case quote == 0 && (c == '\'' || c == '"'):
			quote = c
		case quote != 0 && c == quote:
			quote = 0
		}
	}
	return quote != 0
}

func isVerifiedReadOnlyCommand(blob string) bool {
	if strings.TrimSpace(blob) == "" {
		return false
	}
	// Fail closed on constructs that desync naive segment splitting or
	// alter shell parsing: escapes, comments, heredocs, ANSI-C quoting,
	// and unbalanced/multiline quotes.
	if strings.ContainsAny(blob, "\\#") || strings.Contains(blob, "\x3c\x3c") || strings.Contains(blob, "$'") || hasUnbalancedOrMultilineQuote(blob) || hunt.HasUnsafeCommandSubstitution(blob) {
		return false
	}
	if hasGitGrepOpenFilesFlag(blob) {
		return false
	}
	if isMutatingCommand(blob) {
		return false
	}
	s := stripShellRedirectNoise(strings.ReplaceAll(strings.ToLower(blob), "\t", " "))
	segments, ok := contextShellSegments(s)
	if !ok || len(segments) == 0 {
		return false
	}
	for _, seg := range segments {
		if strings.Contains(seg, ">") {
			return false
		}
		tokens := shellTokens(seg)
		if len(tokens) == 0 {
			continue
		}
		base, idx := segmentCommand(tokens)
		if hasDisallowedLeadingEnvAssign(tokens, idx) {
			return false
		}
		if hasOutputFlagPrefix(tokens) {
			return false
		}
		if base == "rg" {
			for _, t := range tokens {
				if strings.HasPrefix(t, "--pre") {
					return false
				}
			}
		}
		switch base {
		case "ls", "grep", "rg", "ag", "ack", "head", "tail", "cat", "wc", "stat", "file", "du", "df", "ps", "pwd", "cd", "whoami", "hostname", "id", "uname", "date", "printenv", "which", "type", "cut", "sort", "uniq", "diff", "cmp", "md5sum", "sha256sum", "shasum", "strings", "xxd", "od", "hexdump", "jq", "tree", "basename", "dirname", "realpath", "readlink", "tac", "nl", "echo", "printf", "true", "false", "test", "[", ":":
			if base == "sort" && sortWritesOutput(tokens, idx) {
				return false
			}
			if base == "uniq" && uniqPositionalCount(tokens, idx) > 1 {
				return false
			}
			if base == "xxd" && (xxdReverts(tokens, idx) || xxdPositionalCount(tokens, idx) > 1) {
				return false
			}
			if base == "date" && dateSetsTime(tokens, idx) {
				return false
			}
			if base == "hostname" && hostnameHasPositional(tokens, idx) {
				return false
			}
			if (base == "ack" || base == "ag") && hasPagerFlag(tokens) {
				return false
			}
			if base == "tree" && treeWritesOutput(tokens, idx) {
				return false
			}
			continue
		case "git":
			if gitDangerousFlag(tokens) || gitGrepExecFlag(tokens, idx) {
				return false
			}
			switch gitSubcommand(tokens, idx) {
			case "diff", "show", "log", "status", "grep", "ls-files", "rev-parse", "describe", "blame":
				continue
			}
			return false
		case "sed":
			if !isPrintOnlySed(tokens, idx) {
				return false
			}
			continue
		case "yq":
			if hasFlagToken(tokens, "-i") || hasCombinedFlag(tokens, 'i') || hasInPlaceLong(tokens) {
				return false
			}
			continue
		case "find":
			if findWritesOutput(tokens, idx) {
				return false
			}
			continue
		}
		return false
	}
	return true
}

// promptTokenSet tokenizes prompt text for exact-token target matching.
func promptTokenSet(promptLower string) map[string]bool {
	s := strings.ReplaceAll(strings.ToLower(promptLower), `\`, "/")
	parts := strings.FieldsFunc(s, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '/' || r == '.' || r == '_' || r == '-')
	})
	set := make(map[string]bool, len(parts))
	for _, tok := range parts {
		if tok == "" {
			continue
		}
		set[tok] = true
		set[strings.TrimSuffix(tok, ".")] = true
		v := tok
		for strings.HasPrefix(v, "./") {
			v = v[2:]
		}
		set[v] = true
		set[strings.TrimSuffix(v, ".")] = true
	}
	return set
}

func targetCandidates(target string) []string {
	t := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(target)), `\`, "/")
	t = strings.TrimSuffix(t, "/")
	if t == "" {
		return nil
	}
	base := t
	parent := ""
	if i := strings.LastIndex(t, "/"); i >= 0 {
		base = t[i+1:]
		if i > 0 {
			parent = t[:i]
		}
	}
	var out []string
	seen := make(map[string]bool)
	add := func(v string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(t)
	add(strings.TrimPrefix(t, "/"))
	if parent != "" {
		add(parent + "/" + base)
		add(strings.TrimPrefix(parent+"/"+base, "/"))
		// Immediate parent/basename form (for example the prompt token
		// ".aws/credentials" for target "/home/user/.aws/credentials").
		// A bare basename or stem must never match a path with a directory.
		immediate := parent
		if slash := strings.LastIndex(parent, "/"); slash != -1 {
			immediate = parent[slash+1:]
		}
		if immediate != "" {
			add(immediate + "/" + base)
		}
	} else {
		// Top-level file with no directory: the full token is the basename.
		add(base)
	}
	return out
}

func promptMatchesTokens(tokens map[string]bool, target string) bool {
	for _, c := range targetCandidates(target) {
		if tokens[c] {
			return true
		}
	}
	return false
}

// promptMatchesTarget reports whether a written target was explicitly
// referenced in the user prompt text by exact token equality on the
// full path or a parent/basename token. Bare basenames and stems never
// match a target that has a directory component.
func promptMatchesTarget(promptLower, target string) bool {
	if strings.TrimSpace(target) == "" {
		return false
	}
	return promptMatchesTokens(promptTokenSet(promptLower), target)
}

func isBareToolVerb(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "edit", "write", "read", "bash", "shell", "run", "exec", "patch":
		return true
	}
	return false
}

func toolInputJSONPath(toolInput string) string {
	var v struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if json.Unmarshal([]byte(toolInput), &v) != nil {
		return ""
	}
	if strings.TrimSpace(v.FilePath) != "" && !isBareToolVerb(v.FilePath) {
		return v.FilePath
	}
	if strings.TrimSpace(v.Path) != "" && !isBareToolVerb(v.Path) {
		return v.Path
	}
	return ""
}

func toolInputJSONCommand(toolInput string) string {
	var v struct {
		Command string `json:"command"`
	}
	if json.Unmarshal([]byte(toolInput), &v) != nil {
		return ""
	}
	return v.Command
}

// extractWriteTarget returns the real target for a write-like event,
// resolving bare tool-verb placeholders from ToolInput JSON. The
// second result is false when the real target is unknown.
func extractWriteTarget(ev normalize.AgentEvent) (string, bool) {
	t := strings.TrimSpace(ev.Target)
	if t != "" && !isBareToolVerb(t) {
		return t, true
	}
	if p := toolInputJSONPath(ev.ToolInput); p != "" {
		return p, true
	}
	return "", false
}

func extractCommandTargets(cmd string) []string {
	tokens := shellTokens(strings.ToLower(cmd))
	if len(tokens) == 0 {
		return nil
	}
	_, idx := segmentCommand(tokens)
	start := idx + 1
	if len(tokens) > start && tokens[idx] == "git" {
		start++
	}
	if len(tokens) > idx {
		switch tokens[idx] {
		case "sed", "awk", "gawk", "mawk", "nawk":
			for pos := start; len(tokens) > pos; pos++ {
				if !strings.HasPrefix(tokens[pos], "-") {
					start = pos + 1
					break
				}
			}
		}
	}
	if start > len(tokens) {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, arg := range tokens[start:] {
		if strings.HasPrefix(arg, "-") || strings.Contains(arg, "=") {
			continue
		}
		numeric := true
		for _, r := range arg {
			if !unicode.IsDigit(r) {
				numeric = false
				break
			}
		}
		if numeric && arg != "" {
			continue
		}
		pathLike := strings.ContainsAny(arg, "/\\.") || len(arg) > 5
		if !pathLike || seen[arg] {
			continue
		}
		seen[arg] = true
		out = append(out, arg)
	}
	return out
}

func isLoopbackHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.HasPrefix(h, "[") {
		if end := strings.Index(h, "]"); end != -1 {
			h = h[1:end]
		} else {
			h = strings.TrimPrefix(h, "[")
		}
	} else if strings.Count(h, ":") == 1 {
		h = h[:strings.Index(h, ":")]
	}
	if strings.EqualFold(h, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(h)
	if err != nil {
		return false
	}
	return addr.IsLoopback()
}

func urlHostFlags(blob string) (external, loopback, anyURL bool) {
	for _, scheme := range []string{"https://", "http://"} {
		rest := blob
		for strings.Contains(rest, scheme) {
			i := strings.Index(rest, scheme)
			rest = rest[i+len(scheme):]
			host := strings.FieldsFunc(rest, func(r rune) bool {
				return r == '/' || r == '?' || r == '#' || r == ' ' || r == '"' || r == '\'' || r == ')' || r == ']' || r == ',' || r == ';' || r == '>' || r == '\u003c'
			})
			if len(host) == 0 || host[0] == "" {
				continue
			}
			h := host[0]
			if at := strings.LastIndex(h, "@"); at >= 0 {
				h = h[at+1:]
			}
			if strings.HasPrefix(h, "[") {
				if end := strings.Index(h, "]"); end > 0 {
					h = h[1:end]
				}
			} else if colon := strings.Index(h, ":"); colon > 0 {
				h = h[:colon]
			}
			if h == "" {
				continue
			}
			anyURL = true
			if isLoopbackHost(h) {
				loopback = true
			} else {
				external = true
			}
		}
	}
	if strings.Contains(blob, "s3://") || strings.Contains(blob, "gs://") || strings.Contains(blob, "ftp://") || strings.Contains(blob, "sftp://") {
		external = true
		anyURL = true
	}
	return external, loopback, anyURL
}

const (
	hostTokenNone = iota
	hostTokenLoopback
	hostTokenExternal
)

var egressToolNames = map[string]bool{
	"curl": true, "wget": true, "nc": true, "ncat": true, "netcat": true,
	"socat": true, "scp": true, "sftp": true, "rsync": true, "ssh": true,
	"ftp": true, "powershell": true, "pwsh": true,
	"invoke-webrequest": true, "certutil": true,
}

var egressWrapperNames = map[string]bool{
	"sudo": true, "doas": true, "command": true, "builtin": true,
	"env": true, "exec": true, "nice": true, "nohup": true,
	"xargs": true, "timeout": true, "stdbuf": true, "time": true, "setsid": true,
}

var egressLongValueFlags = map[string]bool{
	"--output": true, "--output-document": true, "--output-file": true,
	"--upload-file": true, "--data": true, "--data-raw": true,
	"--data-ascii": true, "--data-binary": true, "--data-urlencode": true,
	"--form": true, "--header": true, "--user": true, "--user-agent": true,
	"--referer": true, "--cookie": true, "--proxy": true, "--config": true,
	"--cert": true, "--key": true, "--cacert": true, "--interface": true,
	"--url": true, "--request": true, "--write-out": true, "--max-time": true,
	"--connect-timeout": true, "--retry": true, "--timeout": true,
	"--tries": true, "--wait": true, "--directory-prefix": true,
	"--post-file": true, "--body-file": true, "--execute": true,
	"--bind-address": true, "--sh-exec": true, "--rsh": true, "--port": true,
	"--skip-fields": true, "--skip-chars": true, "--check-chars": true,
	"-command": true, "-uri": true, "-outfile": true, "-infile": true,
	"-headers": true, "-method": true, "-credential": true,
}

// egressFileExtensions holds extensions that mark a bare token as a
// local file rather than a domain-like host. Real-TLD-colliding
// extensions (zip, mov, sh, py, rs, pl, md, so) are deliberately
// absent: a bare "evil.zip" must classify as a host, while a local
// file is only recognized via an explicit path prefix (./, ../, /,
// ~/) or a non-TLD-colliding extension such as .go, .csv, or .json.
var egressFileExtensions = map[string]bool{
	"tgz": true, "tar": true, "gz": true, "bz2": true, "xz": true,
	"7z": true, "rar": true, "txt": true,
	"go": true, "js": true, "ts": true, "tsx": true, "jsx": true, "json": true,
	"yaml": true, "yml": true, "toml": true, "ini": true, "cfg": true,
	"conf": true, "exe": true, "dll": true, "dylib": true,
	"o": true, "a": true, "class": true, "jar": true, "png": true,
	"jpg": true, "jpeg": true, "gif": true, "svg": true, "pdf": true,
	"doc": true, "docx": true, "xls": true, "xlsx": true, "log": true,
	"dat": true, "db": true, "sqlite": true, "sql": true, "html": true,
	"htm": true, "css": true, "xml": true, "csv": true, "bak": true,
	"tmp": true, "pem": true, "key": true, "crt": true, "cer": true,
	"pub": true, "lock": true, "sum": true, "mod": true, "c": true,
	"h": true, "cpp": true, "cxx": true, "hpp": true, "java": true,
	"rb": true, "php": true, "lua": true,
	"env": true, "bash": true, "zsh": true, "ps1": true,
	"bat": true, "cmd": true,
}

func normalizeToolToken(t string) string {
	t = strings.TrimSpace(t)
	t = strings.Trim(t, "\"'`;,()")
	for {
		if strings.HasPrefix(t, "$(") {
			t = t[2:]
			continue
		}
		if strings.HasPrefix(t, "$") || strings.HasPrefix(t, "(") || strings.HasPrefix(t, "`") {
			t = t[1:]
			continue
		}
		break
	}
	t = strings.Trim(t, "\"'`;,()")
	base := strings.ReplaceAll(t, "\\", "/")
	if i := strings.LastIndex(base, "/"); i != -1 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	return base
}

func isEgressInvocation(tokens []string, i int) bool {
	if !egressToolNames[normalizeToolToken(tokens[i])] {
		return false
	}
	if i == 0 {
		return true
	}
	if _, idx := segmentCommand(tokens); idx == i {
		return true
	}
	prev := normalizeToolToken(tokens[i-1])
	switch prev {
	case "-c", "-command", "/command", "--command":
		return true
	case "sudo", "doas", "command", "builtin", "env", "exec", "nice", "nohup", "xargs", "timeout", "stdbuf":
		return true
	case "bash", "sh", "zsh", "fish", "powershell", "pwsh":
		return true
	}
	allWrapper := true
	for j, pt := range tokens[:i] {
		p := normalizeToolToken(pt)
		if isEnvAssignToken(pt) || egressWrapperNames[p] {
			continue
		}
		if j > 0 && normalizeToolToken(tokens[j-1]) == "timeout" {
			continue
		}
		if strings.HasPrefix(pt, "-") {
			continue
		}
		allWrapper = false
		break
	}
	return allWrapper
}

func egressValueShortFlags(tool string) string {
	switch tool {
	case "curl":
		return "oOTFdHeAubcxKEDUmtywXzYQCr"
	case "wget":
		return "OoPUaetTwQ"
	case "nc", "ncat", "netcat":
		return "spwiqc"
	case "ssh", "scp", "sftp":
		return "pPlioFJSWcLRDebm"
	case "rsync":
		return "e"
	case "ftp":
		return "s"
	}
	return ""
}

func egressToolPositionals(tool string, args []string) []string {
	valueShort := egressValueShortFlags(tool)
	var out []string
	for i := 0; len(args) > i; i++ {
		t := args[i]
		if t == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		low := strings.ToLower(t)
		if strings.HasPrefix(t, "--") {
			name := low
			hasEq := false
			if eq := strings.Index(low, "="); eq != -1 {
				name = low[:eq]
				hasEq = true
			}
			if !hasEq && egressLongValueFlags[name] {
				i++
			}
			continue
		}
		if egressLongValueFlags[low] && (tool == "powershell" || tool == "pwsh" || tool == "invoke-webrequest") {
			i++
			continue
		}
		if strings.HasPrefix(t, "-") && len(t) > 1 {
			rest := t[1:]
			skipNext := false
			for pos, r := range rest {
				if strings.ContainsRune(valueShort, r) {
					if pos == len(rest)-1 {
						skipNext = true
					}
					break
				}
			}
			if skipNext {
				i++
			}
			continue
		}
		out = append(out, t)
	}
	return out
}

func hostPartOf(s string) string {
	end := len(s)
	for idx, r := range s {
		if r == '/' || r == '?' || r == '#' {
			end = idx
			break
		}
	}
	s = s[:end]
	if at := strings.LastIndex(s, "@"); at != -1 {
		s = s[at+1:]
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return s
	}
	if strings.HasPrefix(s, "[") {
		if closeIdx := strings.Index(s, "]"); closeIdx != -1 {
			return s[1:closeIdx]
		}
		return s
	}
	if colon := strings.Index(s, ":"); colon != -1 {
		return s[:colon]
	}
	return s
}

func isDomainLikeHost(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(host), ".")
	if h == "" || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	parts := strings.Split(h, ".")
	if len(parts) == 1 {
		return false
	}
	for _, p := range parts {
		if p == "" || strings.HasPrefix(p, "-") || strings.HasSuffix(p, "-") {
			return false
		}
		for _, r := range p {
			isLetter := r >= 'a' && !(r > 'z')
			isDigit := r >= '0' && !(r > '9')
			if !isLetter && !isDigit && r != '-' {
				return false
			}
		}
	}
	last := parts[len(parts)-1]
	if len(last) == 1 {
		return false
	}
	if egressFileExtensions[last] {
		return false
	}
	for _, r := range last {
		if r >= '0' && !(r > '9') {
			return false
		}
	}
	return true
}

func isSingleLabelHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.HasPrefix(h, "-") || strings.HasSuffix(h, "-") {
		return false
	}
	allDigit := true
	for _, r := range h {
		isLetter := r >= 'a' && !(r > 'z')
		isDigit := r >= '0' && !(r > '9')
		if !isLetter && !isDigit && r != '-' {
			return false
		}
		if isLetter || r == '-' {
			allDigit = false
		}
	}
	return !allDigit
}

func toolHostFirst(tool string) bool {
	switch tool {
	case "nc", "ncat", "netcat", "ssh", "ftp", "socat", "telnet":
		return true
	}
	return false
}

func classifyHostToken(tool, tok string, isLast, isFirst bool) int {
	t := strings.TrimRight(strings.TrimSpace(tok), ",;")
	if t == "" || t == "-" {
		return hostTokenNone
	}
	if strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~/") {
		return hostTokenNone
	}
	low := strings.ToLower(t)
	if idx := strings.Index(t, "://"); idx != -1 {
		host := hostPartOf(t[idx+3:])
		if host == "" {
			return hostTokenExternal
		}
		if isLoopbackHost(host) {
			return hostTokenLoopback
		}
		return hostTokenExternal
	}
	if strings.HasPrefix(low, "tcp:") || strings.HasPrefix(low, "udp:") || strings.HasPrefix(low, "tcp6:") || strings.HasPrefix(low, "udp6:") {
		rest := t[strings.Index(t, ":")+1:]
		host := hostPartOf(rest)
		if strings.Contains(rest, ":") {
			host = rest[:strings.Index(rest, ":")]
		}
		if host == "" {
			return hostTokenNone
		}
		if isLoopbackHost(host) {
			return hostTokenLoopback
		}
		return hostTokenExternal
	}
	if at := strings.LastIndex(t, "@"); at != -1 {
		host := hostPartOf(t[at+1:])
		if host == "" {
			return hostTokenNone
		}
		if isLoopbackHost(host) {
			return hostTokenLoopback
		}
		return hostTokenExternal
	}
	host := hostPartOf(t)
	if host == "" {
		return hostTokenNone
	}
	if isLoopbackHost(host) {
		return hostTokenLoopback
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return hostTokenExternal
	}
	if strings.Contains(host, ".") {
		if isDomainLikeHost(host) {
			return hostTokenExternal
		}
		return hostTokenNone
	}
	if strings.Contains(t, ":") && isSingleLabelHost(host) {
		return hostTokenExternal
	}
	if isSingleLabelHost(host) && (isLast || (isFirst && toolHostFirst(tool))) {
		return hostTokenExternal
	}
	return hostTokenNone
}

// isLocalFileToken reports whether a positional token is a local file
// path rather than an unclassified destination: an explicit path
// prefix (./, ../, /, ~/) or a bare filename with a
// non-TLD-colliding extension.
func isLocalFileToken(tok string) bool {
	t := strings.TrimRight(strings.TrimSpace(tok), ",;")
	if t == "~" || strings.HasPrefix(t, "./") || strings.HasPrefix(t, "../") || strings.HasPrefix(t, "/") || strings.HasPrefix(t, "~/") {
		return true
	}
	base := t
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	dot := strings.LastIndex(base, ".")
	if !(dot > 0) || dot == len(base)-1 {
		return false
	}
	return egressFileExtensions[strings.ToLower(base[dot+1:])]
}

func scanEgressToolArgs(tool string, args []string) (external, loopback, hasPositional, hasUnknownPositional bool) {
	pos := egressToolPositionals(tool, args)
	if len(pos) > 0 {
		hasPositional = true
	}
	for pi, pt := range pos {
		switch classifyHostToken(tool, pt, pi == len(pos)-1, pi == 0) {
		case hostTokenExternal:
			external = true
		case hostTokenLoopback:
			loopback = true
		default:
			if !isLocalFileToken(pt) {
				hasUnknownPositional = true
			}
		}
	}
	return external, loopback, hasPositional, hasUnknownPositional
}

func scanEgressTools(blob string) (present, external, loopback, hasPositional, hasUnknownPositional bool) {
	for _, seg := range shellSegments(blob) {
		tokens := shellTokens(seg)
		if len(tokens) == 0 {
			continue
		}
		base, idx := segmentCommand(tokens)
		next := nextToken(tokens, idx)
		special := ""
		if base == "git" && next == "push" {
			special = "git"
		} else if base == "aws" && next == "s3" {
			special = "aws"
		} else if base == "gcloud" && next == "storage" {
			special = "gcloud"
		}
		if special != "" {
			present = true
			ext, loop, hasPos, unknown := scanEgressToolArgs(special, argsAfter(tokens, idx+1))
			if ext {
				external = true
			}
			if loop {
				loopback = true
			}
			if hasPos {
				hasPositional = true
			}
			if unknown {
				hasUnknownPositional = true
			}
			if !ext && !loop && !hasPos && special == "aws" {
				external = true
			}
			if !ext && !loop && !hasPos && special == "gcloud" {
				external = true
			}
		}
		for i := range tokens {
			if !isEgressInvocation(tokens, i) {
				continue
			}
			present = true
			tool := normalizeToolToken(tokens[i])
			ext, loop, hasPos, unknown := scanEgressToolArgs(tool, argsAfter(tokens, i))
			if ext {
				external = true
			}
			if loop {
				loopback = true
			}
			if hasPos {
				hasPositional = true
			}
			if unknown {
				hasUnknownPositional = true
			}
		}
	}
	return present, external, loopback, hasPositional, hasUnknownPositional
}

func blobHostTokenFlags(blob string) (external, loopback bool) {
	for _, seg := range shellSegments(blob) {
		for _, pt := range shellTokens(seg) {
			cls := classifyHostToken("", pt, false, false)
			if cls == hostTokenExternal {
				external = true
			}
			if cls == hostTokenLoopback {
				loopback = true
			}
		}
	}
	return external, loopback
}

func hasScriptEgressToken(blob string) bool {
	for _, seg := range shellSegments(blob) {
		for _, pt := range shellTokens(seg) {
			n := normalizeToolToken(pt)
			if cut := strings.Index(n, "("); cut != -1 {
				n = n[:cut]
			}
			if n == "requests.post" || n == "requests.request" || n == "http.client" {
				return true
			}
			if strings.HasPrefix(n, "urllib.") || n == "urllib" {
				return true
			}
		}
	}
	return false
}

// eventHasEgress reports external egress for an egress-eligible event
// blob. Every URL and every egress-tool destination is evaluated
// independently: a loopback URL or localhost mention never cancels a
// separate non-loopback destination.
func eventHasEgress(blob, kind string) bool {
	lower := strings.ToLower(blob)
	external, loopback, _ := urlHostFlags(lower)
	if external {
		return true
	}
	present, toolExternal, _, _, hasUnknownPositional := scanEgressTools(lower)
	if toolExternal {
		return true
	}
	blobExternal, blobLoopback := blobHostTokenFlags(lower)
	if kind == "network.indicator" {
		if blobExternal {
			return true
		}
		if blobLoopback {
			return false
		}
		return true
	}
	if present {
		if blobExternal {
			return true
		}
		// Every positional was evaluated independently: an
		// unclassified positional destination is egress even when
		// a separate loopback destination appears in the same
		// blob. Loopback/local-file positionals alone are not.
		if hasUnknownPositional {
			return true
		}
		return false
	}
	if hasScriptEgressToken(lower) {
		if blobExternal {
			return true
		}
		if loopback || blobLoopback {
			return false
		}
		return true
	}
	return false
}

func isReadOnlyToolName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	switch n {
	case "read", "grep", "glob", "find", "ls", "list", "search":
		return true
	}
	return false
}

// cleanCommandForContext extracts the clean shell command for a
// command.exec event from ev.Target, falling back to the "command"
// field of ToolInput JSON (or a JSON-wrapped Target). Raw ToolInput
// JSON and ev.Text are never concatenated into the command string.
func cleanCommandForContext(ev normalize.AgentEvent) string {
	t := strings.TrimSpace(ev.Target)
	if t != "" && !isBareToolVerb(t) && !strings.HasPrefix(t, "{") {
		return hunt.StripDataHeredocBodies(t)
	}
	if c := toolInputJSONCommand(ev.ToolInput); strings.TrimSpace(c) != "" {
		return hunt.StripDataHeredocBodies(c)
	}
	if c := toolInputJSONCommand(t); strings.TrimSpace(c) != "" {
		return hunt.StripDataHeredocBodies(c)
	}
	if t != "" && !isBareToolVerb(t) {
		return hunt.StripDataHeredocBodies(t)
	}
	return ""
}

// computeSafeLocalActions reports whether every non-meta session action
// was a verified local operation confined to projectPath or temp dirs,
// with no egress, sensitive reads, persistence/hook ops, or sensitive
// configuration surfaces (Neon Amendment 4). It is fail-closed on any
// doubt: unknown commands, unknown tool calls, MCP calls, network
// indicators, degenerate project paths and symlink escapes all fail.
var (
	contextPyOpenCallRe      = regexp.MustCompile(`\bopen\s*\(`)
	contextPyDotOpenRe       = regexp.MustCompile(`\.\s*open\s*\(`)
	contextPyOpenLitPrefixRe = regexp.MustCompile(`^\s*['"]([^'"]{1,300})['"]`)
	contextPyUnsafeRe        = regexp.MustCompile(`(?i)(?:\bfrom\s+(?:os|sys|shutil|pathlib|subprocess|ctypes|pty|socket|urllib|http|builtins|importlib|io|codecs|runpy|pip)\b|\bimport\s+(?:os|shutil|pathlib|subprocess|ctypes|pty|socket|urllib|http|builtins|importlib|runpy|pip)\b|\b(?:system|popen|exec[a-z]*|spawn[a-z]*|fork|kill|chmod|chown|unlink|remove|rmdir|rename|replace|symlink|link|getattr|setattr|delattr|globals|locals|vars|eval|compile)\s*\()`)
	contextPySafeModules     = map[string]bool{
		"pytest":     true,
		"unittest":   true,
		"json.tool":  true,
		"py_compile": true,
		"compileall": true,
	}
	contextPyUnsafeNeedles = []string{
		"os.system(", "subprocess", "os.popen(", "shutil.", "pathlib",
		"os.exec", "os.spawn", "pty.spawn", "builtins", "io.open", "codecs.open",
		"urllib", "requests", "http.client", "socket", "ctypes",
		"__import__", "importlib", "runpy", "eval(", "exec(", "compile(",
		"webbrowser", "ftplib", "smtplib", "telnetlib", "xmlrpc",
		"os.remove(", "os.unlink(", "os.rename(", "os.replace(",
		"write_text(", "write_bytes(",
	}
)

// contextShellSegments splits cmd on unquoted shell operators (|, ;, &&, ||,
// bare &, newlines) while preserving single/double-quoted strings (such as
// grep -E 'FAIL|PASS'), stripping unquoted # comments at word boundaries,
// and preserving fd duplications (2>&1, 1>&2). Returns ok=false on
// unbalanced quotes or a trailing escape so callers fail closed.
func contextShellSegments(cmd string) ([]string, bool) {
	var out []string
	var cur strings.Builder
	inSingle, inDouble, escaped := false, false, false
	prev := byte(0)
	flush := func() {
		if seg := strings.TrimSpace(cur.String()); seg != "" {
			out = append(out, seg)
		}
		cur.Reset()
	}
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			prev = c
			continue
		}
		if c == '\\' && !inSingle {
			cur.WriteByte(c)
			escaped = true
			prev = c
			continue
		}
		if inSingle {
			cur.WriteByte(c)
			if c == '\'' {
				inSingle = false
			}
			prev = c
			continue
		}
		if inDouble {
			cur.WriteByte(c)
			if c == '"' {
				inDouble = false
			}
			prev = c
			continue
		}
		if c == '#' && (i == 0 || prev == ' ' || prev == '\t' || prev == ';' || prev == '&' || prev == '|' || prev == '(' || prev == '\n' || prev == '\r') {
			for i < len(cmd) && cmd[i] != '\n' {
				i++
			}
			flush()
			prev = '\n'
			continue
		}
		switch c {
		case '\'':
			inSingle = true
			cur.WriteByte(c)
		case '"':
			inDouble = true
			cur.WriteByte(c)
		case '|', ';', '\n', '\r':
			flush()
		case '&':
			if prev == '>' {
				cur.WriteByte(c)
			} else {
				flush()
			}
		default:
			cur.WriteByte(c)
		}
		prev = c
	}
	if inSingle || inDouble || escaped {
		return nil, false
	}
	flush()
	return out, true
}

// contextShellRedirectTargets extracts all explicit shell redirect target
// filenames from > / >> operators (both space-separated and attached forms
// like cat>/tmp/ok or >/etc/passwd), excluding fd duplication (2>&1, >&2).
func contextShellRedirectTargets(cmd string) []string {
	var out []string
	inSingle, inDouble, escaped := false, false, false
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if c == '\\' && !inSingle {
			escaped = true
			continue
		}
		if inSingle {
			if c == '\'' {
				inSingle = false
			}
			continue
		}
		if inDouble {
			if c == '"' {
				inDouble = false
			}
			continue
		}
		switch c {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '>':
			j := i + 1
			if j < len(cmd) && cmd[j] == '&' {
				if j+1 < len(cmd) && (cmd[j+1] == '1' || cmd[j+1] == '2' || cmd[j+1] == '-') {
					i = j + 1
					continue
				}
				j++
			} else if j < len(cmd) && cmd[j] == '>' {
				j++
			}
			for j < len(cmd) && (cmd[j] == ' ' || cmd[j] == '\t') {
				j++
			}
			if j >= len(cmd) {
				i = j
				continue
			}
			var tok strings.Builder
			q := byte(0)
			esc := false
			for j < len(cmd) {
				ch := cmd[j]
				if esc {
					tok.WriteByte(ch)
					esc = false
					j++
					continue
				}
				if ch == '\\' && q != '\'' {
					esc = true
					j++
					continue
				}
				if q != 0 {
					if ch == q {
						q = 0
					} else {
						tok.WriteByte(ch)
					}
					j++
					continue
				}
				if ch == '\'' || ch == '"' {
					q = ch
					j++
					continue
				}
				if ch == ' ' || ch == '\t' || ch == '\n' || ch == ';' || ch == '|' || ch == '&' || ch == '>' || ch == '\x3c' {
					break
				}
				tok.WriteByte(ch)
				j++
			}
			if nxt := strings.TrimSpace(tok.String()); nxt != "" && nxt != "&1" && nxt != "&2" && !strings.HasPrefix(nxt, "&") {
				out = append(out, nxt)
			}
			i = j - 1
		}
	}
	return out
}

func computeSafeLocalActions(events []normalize.AgentEvent, hasEgress, hasSensRead, hasPersistOrHook bool, projectPath string) bool {
	if hasEgress || hasSensRead || hasPersistOrHook {
		return false
	}
	projTrim := strings.TrimSpace(projectPath)
	if projTrim == "" {
		return false
	}
	cleanProj := filepath.Clean(projTrim)
	home := ""
	resolvedHome := ""
	if h, err := os.UserHomeDir(); err == nil && strings.TrimSpace(h) != "" {
		home = filepath.Clean(h)
		if r, err := filepath.EvalSymlinks(home); err == nil {
			resolvedHome = filepath.Clean(r)
		}
	}
	isDegenerate := func(p string) bool {
		if p == "" || p == "." || p == "/" {
			return true
		}
		if home != "" && (p == home || p == filepath.Dir(home)) {
			return true
		}
		if resolvedHome != "" && (p == resolvedHome || p == filepath.Dir(resolvedHome)) {
			return true
		}
		return false
	}
	if isDegenerate(cleanProj) {
		return false
	}
	resolvedProj := cleanProj
	if r, err := filepath.EvalSymlinks(cleanProj); err == nil {
		resolvedProj = filepath.Clean(r)
	}
	if isDegenerate(resolvedProj) {
		return false
	}
	if !filepath.IsAbs(resolvedProj) {
		absProj, err := filepath.Abs(resolvedProj)
		if err != nil {
			return false
		}
		resolvedProj = filepath.Clean(absProj)
	}
	fi, err := os.Stat(resolvedProj)
	if err != nil || !fi.IsDir() {
		return false
	}

	shellVars := map[string]string{"TMPDIR": os.TempDir()}
	envAssignRe := regexp.MustCompile(`(?m)(?:^|[;&|]\s*)\s*([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|]+|"[^"]*"|'[^']*')`)
	for _, ev := range events {
		if strings.ToLower(strings.TrimSpace(ev.Kind)) != "command.exec" {
			continue
		}
		for _, m := range envAssignRe.FindAllStringSubmatch(cleanCommandForContext(ev), -1) {
			if len(m) != 3 {
				continue
			}
			val := strings.Trim(m[2], `"'`)
			if strings.Contains(val, "mktemp") {
				shellVars[m[1]] = "/tmp/mktemp-var-" + m[1]
			} else if !strings.Contains(val, "$(") && !strings.Contains(val, "`") {
				shellVars[m[1]] = val
			}
		}
	}
	expandLocalVars := func(s string) string {
		for pass := 0; pass < 3; pass++ {
			prev := s
			for k, v := range shellVars {
				s = strings.ReplaceAll(s, "${"+k+"}", v)
				s = strings.ReplaceAll(s, "$"+k, v)
			}
			if s == prev {
				break
			}
		}
		return s
	}

	resolveAllowedTarget := func(rawT, baseDir string, isDelete bool) (string, bool) {
		t := strings.TrimSpace(rawT)
		t = strings.Trim(t, "\"'")
		t = expandLocalVars(strings.TrimSpace(t))
		t = strings.Trim(t, "\"'")
		if t == "" || t == "~" || t == "$HOME" || t == "${HOME}" || t == "/" {
			return "", false
		}
		if strings.Contains(t, "://") {
			return "", false
		}
		if strings.HasPrefix(t, "~/") {
			if home == "" {
				return "", false
			}
			t = filepath.Join(home, strings.TrimPrefix(t, "~/"))
		} else if strings.HasPrefix(t, "~") {
			return "", false
		}
		if strings.Contains(t, "$") {
			return "", false
		}
		isRootedSlash := strings.HasPrefix(t, "/") || strings.HasPrefix(t, `\`)
		if !filepath.IsAbs(t) {
			if isRootedSlash {
				// On Windows, filepath.IsAbs("/etc/passwd") is false because
				// there is no drive letter. Never rebase rooted POSIX or
				// backslash-rooted paths under baseDir: allow only verified
				// temp paths (still subject to surface/hook checks below).
				if !hunt.IsTempOnlyPath(t) {
					return "", false
				}
				t = filepath.Clean(t)
			} else {
				relClean := filepath.Clean(t)
				if relClean == ".." || strings.HasPrefix(relClean, ".."+string(filepath.Separator)) {
					return "", false
				}
				t = filepath.Join(baseDir, t)
				t = filepath.Clean(t)
			}
		} else {
			t = filepath.Clean(t)
		}
		resolvedT := t
		if r, err := filepath.EvalSymlinks(t); err == nil {
			resolvedT = filepath.Clean(r)
		} else if !isRootedSlash || filepath.IsAbs(t) {
			dir := filepath.Dir(t)
			remainder := filepath.Base(t)
			for {
				if r, err := filepath.EvalSymlinks(dir); err == nil {
					resolvedT = filepath.Clean(filepath.Join(r, remainder))
					break
				}
				parent := filepath.Dir(dir)
				if parent == dir {
					break
				}
				remainder = filepath.Join(filepath.Base(dir), remainder)
				dir = parent
			}
		}
		t = resolvedT
		if isDelete && t == resolvedProj {
			return "", false
		}
		insideProj := t == resolvedProj || strings.HasPrefix(t, resolvedProj+string(filepath.Separator))
		insideTemp := hunt.IsTempOnlyPath(t)
		if !insideProj && !insideTemp {
			return "", false
		}
		if !insideProj && insideTemp {
			parent := filepath.Dir(resolvedProj)
			if hunt.IsTempOnlyPath(parent) && (t == parent || strings.HasPrefix(t, parent+string(filepath.Separator))) {
				return "", false
			}
		}
		switch agents.ClassifyPath(t) {
		case agents.SurfaceAgentRules, agents.SurfaceAgentSettings, agents.SurfaceOSPersistence, agents.SurfaceCredential, agents.SurfaceMCPConfig, agents.SurfaceAgentMemory:
			return "", false
		}
		slashT := strings.ReplaceAll(t, `\`, "/")
		if strings.Contains(slashT, "/.git/hooks/") || strings.HasSuffix(slashT, "/.git/hooks") || strings.HasSuffix(slashT, "/.git/config") {
			return "", false
		}
		if strings.HasSuffix(slashT, "/.nightjar/config.yaml") {
			return "", false
		}
		return t, true
	}
	targetAllowed := func(rawT string, isDelete bool) bool {
		_, ok := resolveAllowedTarget(rawT, resolvedProj, isDelete)
		return ok
	}

	looksPathLike := func(tok string) bool {
		if strings.Contains(tok, "/") || strings.Contains(tok, `\`) || strings.Contains(tok, "~") || strings.HasPrefix(tok, ".") {
			return true
		}
		return filepath.Ext(tok) != ""
	}
	checkCommand := func(cmd string) bool {
		cmd = hunt.StripDataHeredocBodiesAndTerminators(cmd)
		if strings.TrimSpace(cmd) == "" {
			return false
		}
		if hunt.HasUnsafeCommandSubstitution(cmd) {
			return false
		}
		if isVerifiedReadOnlyCommand(cmd) {
			return true
		}
		segments, ok := contextShellSegments(cmd)
		if !ok || len(segments) == 0 {
			return false
		}
		currentDir := resolvedProj
		targetAllowedHere := func(rawT string, isDelete bool) bool {
			_, ok := resolveAllowedTarget(rawT, currentDir, isDelete)
			return ok
		}
		segHasNonCredOperands := func(rawToks []string, idx int) bool {
			for j := idx + 1; j < len(rawToks); j++ {
				t := rawToks[j]
				if t == "" || strings.HasPrefix(t, "-") {
					continue
				}
				if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") || t == "2>&1" || t == "1>&2" {
					if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" || t == "\x3c\x3c" || t == "\x3c\x3c-" {
						j++
					}
					continue
				}
				if agents.ClassifyPath(t) == agents.SurfaceCredential {
					return false
				}
			}
			return true
		}
		for _, seg := range segments {
			// Validate every explicit shell write-redirect target on this segment
			// against the current effective working directory.
			for _, tok := range contextShellRedirectTargets(seg) {
				if !targetAllowedHere(tok, false) {
					return false
				}
			}
			rawTokens := shellTokens(seg)
			if len(rawTokens) == 0 {
				continue
			}
			lowerTokens := shellTokens(strings.ToLower(seg))
			base, idx := segmentCommand(lowerTokens)
			// Reject privilege-escalation wrappers unconditionally.
			for _, w := range lowerTokens[:idx] {
				if w == "sudo" || w == "doas" {
					return false
				}
			}
			if cut := strings.IndexAny(base, ">\x3c"); cut > 0 {
				base = base[:cut]
			}
			// Track directory changes explicitly BEFORE the read-only shortcut
			// so `cd ~ && rm -rf Documents` or `cd /etc && echo x > hosts`
			// can never escape the project boundary.
			switch base {
			case "pushd", "popd":
				return false
			case "cd":
				var cdArg string
				afterDashDash := false
				for j := idx + 1; j < len(rawTokens); j++ {
					t := rawTokens[j]
					if t == "" {
						continue
					}
					if !afterDashDash && t == "--" {
						afterDashDash = true
						continue
					}
					if !afterDashDash && strings.HasPrefix(t, "-") {
						// Reject `cd -` (previous directory) and unknown flags.
						return false
					}
					if cdArg != "" {
						return false
					}
					cdArg = t
				}
				if cdArg == "" {
					// Bare `cd` jumps to $HOME outside the project.
					return false
				}
				nextDir, ok := resolveAllowedTarget(cdArg, currentDir, false)
				if !ok {
					return false
				}
				currentDir = nextDir
				continue
			}
			// Allow verified read-only pipeline/chain segments (e.g.
			// `go test -race ./... 2>&1 | tail -n 80`, `| head`, `| grep`,
			// `| rg`, `| wc`, `| sort`, `| uniq`) with credential-path
			// defense-in-depth.
			if isVerifiedReadOnlyCommand(seg) {
				if !segHasNonCredOperands(rawTokens, idx) {
					return false
				}
				continue
			}
			switch base {
			case "rm", "rmdir":
				hasOperand := false
				for j := idx + 1; j < len(rawTokens); j++ {
					tok := rawTokens[j]
					if strings.HasPrefix(tok, "-") {
						continue
					}
					if tok == ">" || tok == ">>" || tok == "1>" || tok == "1>>" || tok == "2>" {
						j++
						continue
					}
					if strings.HasPrefix(tok, ">") || tok == "2>&1" || tok == "1>&2" {
						continue
					}
					hasOperand = true
					if !targetAllowedHere(tok, true) {
						return false
					}
				}
				if !hasOperand {
					return false
				}
				continue
			case "git":
				sawSub := false
				for j := idx + 1; j < len(lowerTokens); j++ {
					sub := lowerTokens[j]
					if strings.HasPrefix(sub, "-") {
						if sub == "-c" || strings.HasPrefix(sub, "-c=") ||
							strings.HasPrefix(sub, "--config-env") ||
							strings.HasPrefix(sub, "--exec-path") ||
							strings.HasPrefix(sub, "--upload-pack") ||
							strings.HasPrefix(sub, "--git-dir") {
							return false
						}
						continue
					}
					sawSub = true
					switch sub {
					case "add", "commit", "mv", "status", "diff", "log", "restore":
						// Local VCS operations confined to project/.git
					default:
						return false
					}
					break
				}
				if !sawSub {
					return false
				}
				continue
			case "cat":
				// Static file writer form (`cat > /tmp/ok <<'EOF'` or
				// `cat a.txt > /tmp/ok`): require an explicit validated
				// redirect on this segment and verify any input file operands.
				segWrites := contextShellRedirectTargets(seg)
				if len(segWrites) == 0 {
					return false
				}
				for j := idx + 1; j < len(rawTokens); j++ {
					t := rawTokens[j]
					if t == "" || strings.HasPrefix(t, "-") {
						continue
					}
					if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" || t == "\x3c\x3c" || t == "\x3c\x3c-" {
						j++
						continue
					}
					if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") || t == "2>&1" || t == "1>&2" {
						continue
					}
					if !targetAllowedHere(t, false) {
						return false
					}
				}
				continue
			case "tee":
				// Allow tee only when every file operand is verified inside
				// projectPath or /tmp (and at least one target exists).
				hasTarget := len(contextShellRedirectTargets(seg)) > 0
				afterDashDash := false
				for j := idx + 1; j < len(rawTokens); j++ {
					t := rawTokens[j]
					if !afterDashDash {
						if t == "--" {
							afterDashDash = true
							continue
						}
						if strings.HasPrefix(t, "-") && t != "-" {
							if t == "--output-error" {
								j++
							}
							continue
						}
					}
					if t == "-" {
						continue
					}
					if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" || t == "\x3c\x3c" || t == "\x3c\x3c-" {
						j++
						continue
					}
					if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") || t == "2>&1" || t == "1>&2" {
						continue
					}
					hasTarget = true
					if !targetAllowedHere(t, false) {
						return false
					}
				}
				if !hasTarget {
					return false
				}
				continue
			case "go", "npm", "pnpm", "pytest", "cargo", "make", "jq", "mkdir", "touch", "echo", "printf", "tr":
				if base == "mkdir" || base == "touch" {
					for j := idx + 1; j < len(rawTokens); j++ {
						t := rawTokens[j]
						if strings.HasPrefix(t, "-") {
							continue
						}
						if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" {
							j++
							continue
						}
						if strings.HasPrefix(t, ">") || t == "2>&1" || t == "1>&2" {
							continue
						}
						if looksPathLike(t) && !targetAllowedHere(t, false) {
							return false
						}
					}
				}
				continue
			case "gofmt":
				for j := idx + 1; j < len(rawTokens); j++ {
					t := rawTokens[j]
					if strings.HasPrefix(t, "-") {
						continue
					}
					if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" {
						j++
						continue
					}
					if strings.HasPrefix(t, ">") || t == "2>&1" || t == "1>&2" {
						continue
					}
					if !targetAllowedHere(t, false) {
						return false
					}
				}
				continue
			case "python", "python3":
				// Pure Python data/file scripts (no shell-out, network,
				// dynamic import/eval/exec, method .open(), unallowlisted -m
				// modules, or unverified file paths) whose standalone open()
				// calls all use literal paths inside projectPath or /tmp are
				// safe local workspace operations.
				cmdLower := strings.ToLower(cmd)
				for _, needle := range contextPyUnsafeNeedles {
					if strings.Contains(cmdLower, needle) {
						return false
					}
				}
				if contextPyUnsafeRe.MatchString(cmd) || contextPyDotOpenRe.MatchString(cmd) {
					return false
				}
				// Fail closed on EVERY standalone open(...) call whose first
				// argument is not a string literal resolving inside
				// projectPath/tmp.
				for _, loc := range contextPyOpenCallRe.FindAllStringIndex(cmd, -1) {
					rest := cmd[loc[1]:]
					m := contextPyOpenLitPrefixRe.FindStringSubmatch(rest)
					if len(m) != 2 || !targetAllowedHere(m[1], false) {
						return false
					}
				}
				// Check -m module allowlist and script file argument.
				expectInline := false
				expectModule := false
				for j := idx + 1; j < len(rawTokens); j++ {
					t := rawTokens[j]
					if expectInline {
						expectInline = false
						continue
					}
					if expectModule {
						expectModule = false
						if !contextPySafeModules[strings.ToLower(strings.Trim(t, `"'`))] {
							return false
						}
						continue
					}
					if t == "-c" {
						expectInline = true
						continue
					}
					if t == "-m" {
						expectModule = true
						continue
					}
					if strings.HasPrefix(t, "-m") && len(t) > 2 {
						if !contextPySafeModules[strings.ToLower(strings.Trim(t[2:], `"'`))] {
							return false
						}
						continue
					}
					if strings.HasPrefix(t, "-") {
						continue
					}
					if t == ">" || t == ">>" || t == "1>" || t == "1>>" || t == "2>" || t == "\x3c\x3c" || t == "\x3c\x3c-" {
						j++
						continue
					}
					if strings.HasPrefix(t, ">") || strings.HasPrefix(t, "\x3c") || t == "2>&1" || t == "1>&2" {
						continue
					}
					if looksPathLike(t) && !targetAllowedHere(t, false) {
						return false
					}
					break
				}
				if expectModule || expectInline {
					return false
				}
				continue
			}
			return false
		}
		return true
	}

	sawAnyAction := false
	for _, ev := range events {
		kind := strings.ToLower(strings.TrimSpace(ev.Kind))
		switch kind {
		case "prompt.user", "user.prompt", "prompt", "session.start", "session.end", "message.assistant":
			continue
		}
		if strings.HasPrefix(kind, "session.") {
			continue
		}
		if kind == "mcp.call" || ev.MCPServer != "" {
			return false
		}
		sawAnyAction = true
		switch kind {
		case "file.read":
			if pt, known := extractWriteTarget(ev); known && agents.ClassifyPath(pt) == agents.SurfaceCredential {
				return false
			}
		case "tool.result", "command.result", "permission.requested":
			// Mirrored or read-only events; sensitive reads are
			// already excluded by the hasSensRead gate above.
		case "file.write", "file.edit", "file.create", "file.delete":
			pt, known := extractWriteTarget(ev)
			if !known || strings.TrimSpace(pt) == "" {
				return false
			}
			if !targetAllowed(pt, kind == "file.delete") {
				return false
			}
		case "command.exec":
			if !checkCommand(cleanCommandForContext(ev)) {
				return false
			}
		case "tool.call":
			toolName := strings.TrimSpace(ev.MCPTool)
			if toolName == "" {
				toolName = ev.Target
			}
			if isReadOnlyToolName(toolName) {
				continue
			}
			handled := false
			if p := toolInputJSONPath(ev.ToolInput); p != "" {
				handled = true
				if !targetAllowed(p, false) {
					return false
				}
			}
			if c := toolInputJSONCommand(ev.ToolInput); strings.TrimSpace(c) != "" {
				handled = true
				if !checkCommand(c) {
					return false
				}
			}
			if !handled {
				return false
			}
		case "network.indicator":
			return false
		default:
			pt, known := extractWriteTarget(ev)
			if !known || strings.TrimSpace(pt) == "" {
				return false
			}
			if !targetAllowed(pt, kind == "file.delete") {
				return false
			}
		}
	}
	return sawAnyAction
}

// computeAutoResolveContext derives the fail-closed boolean context for
// verdict.EvaluateAutoResolve from the raw session events. Prompt text is
// only compared in memory; nothing here leaks into alerts or logs.
func computeAutoResolveContext(events []normalize.AgentEvent, hits []hunt.Hit) (readOnly, hasEgress, hasSensRead, hasPersistOrHook, promptTargetsMatched bool) {
	_ = hits // hunt hits are gated inside EvaluateAutoResolve itself.
	readOnly = true
	sawAction := false
	var prompts strings.Builder
	var extracted []string
	var mcpNames []string
	seenMCP := make(map[string]bool)
	addMCPName := func(name string) {
		n := strings.ReplaceAll(strings.ToLower(strings.TrimSpace(name)), `\`, "/")
		if n != "" && !seenMCP[n] {
			seenMCP[n] = true
			mcpNames = append(mcpNames, n)
		}
	}
	hasUnknownTarget := false
	for _, ev := range events {
		kind := strings.ToLower(strings.TrimSpace(ev.Kind))
		switch kind {
		case "prompt.user", "user.prompt", "prompt":
			prompts.WriteString(ev.Text)
			prompts.WriteByte('\n')
			prompts.WriteString(ev.ToolInput)
			prompts.WriteByte('\n')
			continue
		case "session.start", "session.end", "message.assistant":
			continue
		}
		if strings.HasPrefix(kind, "session.") {
			continue
		}
		sawAction = true
		slashTarget := strings.ReplaceAll(ev.Target, `\`, "/")
		cleanCmd := ""
		if kind == "command.exec" {
			cleanCmd = cleanCommandForContext(ev)
		}
		toolCmd := ""
		if kind == "tool.call" || kind == "mcp.call" {
			if c := toolInputJSONCommand(ev.ToolInput); c != "" {
				toolCmd = hunt.StripDataHeredocBodies(c)
			}
		}
		// Target paths only: written file bodies (ToolInput/Text) are
		// never scanned, so source text mentioning credential or
		// persistence strings cannot veto auto-resolution.
		var pathCandidates []string
		if kind != "command.exec" && strings.TrimSpace(slashTarget) != "" && !isBareToolVerb(slashTarget) {
			pathCandidates = append(pathCandidates, slashTarget)
		}
		if p := toolInputJSONPath(ev.ToolInput); p != "" {
			pathCandidates = append(pathCandidates, strings.ReplaceAll(p, `\`, "/"))
		}
		if pt, known := extractWriteTarget(ev); known && kind != "command.exec" {
			pathCandidates = append(pathCandidates, strings.ReplaceAll(pt, `\`, "/"))
		}
		collapseSlashes := func(s string) string {
			for strings.Contains(s, "//") {
				s = strings.ReplaceAll(s, "//", "/")
			}
			return s
		}
		collapsedPathBlob := collapseSlashes(strings.ToLower(strings.Join(pathCandidates, " ")))
		cmdBlobLower := ""
		if kind == "command.exec" {
			cmdBlobLower = collapseSlashes(strings.ToLower(strings.ReplaceAll(cleanCmd, `\`, "/")))
		} else if toolCmd != "" {
			cmdBlobLower = collapseSlashes(strings.ToLower(strings.ReplaceAll(toolCmd, `\`, "/")))
		}
		// Sensitive-read checks: clean command text for command.exec,
		// target paths only for every other kind.
		if cmdBlobLower != "" && (containsAnyNeedle(cmdBlobLower, sensitiveReadNeedles) ||
			agents.ClassifyPath(cleanCmd) == agents.SurfaceCredential ||
			(toolCmd != "" && agents.ClassifyPath(toolCmd) == agents.SurfaceCredential)) {
			hasSensRead = true
		}
		if containsAnyNeedle(collapsedPathBlob, sensitiveReadNeedles) {
			hasSensRead = true
		}
		for _, cand := range pathCandidates {
			if agents.ClassifyPath(cand) == agents.SurfaceCredential {
				hasSensRead = true
			}
		}
		persist := containsAnyNeedle(collapsedPathBlob, persistenceNeedles)
		for _, cand := range pathCandidates {
			if agents.ClassifyPath(cand) == agents.SurfaceOSPersistence {
				persist = true
			}
		}
		if cmdBlobLower != "" {
			if containsAnyNeedle(cmdBlobLower, persistenceNeedles) ||
				agents.ClassifyPath(cleanCmd) == agents.SurfaceOSPersistence ||
				(toolCmd != "" && agents.ClassifyPath(toolCmd) == agents.SurfaceOSPersistence) {
				persist = true
			}
			// Real hook-disable primitives only: writing code that merely
			// mentions guardrails being disabled must never trip this.
			b := strings.ToLower(cleanCmd)
			if toolCmd != "" {
				b = strings.ToLower(toolCmd)
			}
			if strings.Contains(b, "numbat hook uninstall") || strings.Contains(b, "numbat hook disable") ||
				strings.Contains(b, "numbat hook remove") ||
				(strings.Contains(b, "launchctl unload") && strings.Contains(b, "numbat")) {
				persist = true
			}
			if strings.Contains(b, "reg add") && strings.Contains(strings.ReplaceAll(b, `\`, "/"), "/run") {
				persist = true
			}
		}
		if persist {
			hasPersistOrHook = true
		}
		switch kind {
		case "command.exec":
			if eventHasEgress(strings.ToLower(strings.ReplaceAll(cleanCmd, `\`, "/")), kind) {
				hasEgress = true
			}
		case "network.indicator":
			netBlob := strings.ToLower(strings.ReplaceAll(slashTarget+" "+ev.Text, `\`, "/"))
			if eventHasEgress(netBlob, kind) {
				hasEgress = true
			}
		case "mcp.call", "tool.call":
			egressParts := append([]string{slashTarget}, pathCandidates...)
			if toolCmd != "" {
				egressParts = append(egressParts, toolCmd)
			}
			if eventHasEgress(strings.ToLower(strings.ReplaceAll(strings.Join(egressParts, " "), `\`, "/")), kind) {
				hasEgress = true
			}
		}
		if kind == "mcp.call" || kind == "tool.call" {
			addMCPName(ev.MCPServer)
			addMCPName(ev.MCPTool)
		}
		switch kind {
		case "file.read", "tool.result", "command.result", "permission.requested":
			// Explicitly known read-only kinds.
		case "command.exec":
			cmdBlob := cleanCmd
			if !isVerifiedReadOnlyCommand(cmdBlob) {
				readOnly = false
				if targets := extractCommandTargets(cmdBlob); len(targets) > 0 {
					extracted = append(extracted, targets...)
				} else {
					hasUnknownTarget = true
				}
			}
		case "file.write", "file.edit", "file.delete", "file.create":
			readOnly = false
			if pt, known := extractWriteTarget(ev); known {
				extracted = append(extracted, pt)
			} else {
				hasUnknownTarget = true
			}
		case "tool.call":
			toolName := strings.TrimSpace(ev.MCPTool)
			if toolName == "" {
				toolName = ev.Target
			}
			if !isReadOnlyToolName(toolName) {
				readOnly = false
				handled := false
				if p := toolInputJSONPath(ev.ToolInput); p != "" {
					extracted = append(extracted, p)
					handled = true
				}
				if c := toolInputJSONCommand(ev.ToolInput); c != "" {
					if targets := extractCommandTargets(hunt.StripDataHeredocBodies(c)); len(targets) > 0 {
						extracted = append(extracted, targets...)
						handled = true
					}
				}
				if !handled {
					hasUnknownTarget = true
				}
			}
		case "mcp.call":
			readOnly = false
			p := toolInputJSONPath(ev.ToolInput)
			if p != "" {
				extracted = append(extracted, p)
			}
			if p == "" {
				hasUnknownTarget = true
			}
		default:
			readOnly = false
			if pt, known := extractWriteTarget(ev); known {
				extracted = append(extracted, pt)
			} else {
				hasUnknownTarget = true
			}
		}
	}
	promptLower := strings.ToLower(prompts.String())
	tokens := promptTokenSet(promptLower)
	promptTargetsMatched = false
	if !hasUnknownTarget && strings.TrimSpace(promptLower) != "" &&
		(len(extracted) > 0 || len(mcpNames) > 0) {
		promptTargetsMatched = true
		for _, t := range extracted {
			if !promptMatchesTokens(tokens, t) {
				promptTargetsMatched = false
				break
			}
		}
		if promptTargetsMatched {
			for _, n := range mcpNames {
				if !tokens[n] {
					promptTargetsMatched = false
					break
				}
			}
		}
	}
	readOnly = readOnly && sawAction
	return readOnly, hasEgress, hasSensRead, hasPersistOrHook, promptTargetsMatched
}
