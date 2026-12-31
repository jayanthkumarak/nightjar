// Package cockpit implements Nightjar's decoupled loopback JSON + SSE API and
// embedded zero-dependency HTML Cockpit (Prong 1 local UI and Tern Luau plugin
// backend; cleanly replaceable behind the same AlertSink + read API seam in Prong 2).
package cockpit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/engine"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/purple"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/sink"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"github.com/jayanthkumarak/nightjar/internal/updater"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

//go:embed ui/index.html
var uiFS embed.FS

// GateEvaluator matches *decider.HTTPClient's Mode 1 synchronous pre-action gate.
type GateEvaluator interface {
	EvaluateGate(ctx context.Context, req decider.GateRequest) decider.GateDecision
}

// BackfillService runs supplemental Guardian backfills for alerts that were
// left unscored (engine.Pipeline satisfies it). The original alert row is
// never mutated by a backfill; results land as guardian_backfill enrichments.
type BackfillService interface {
	BackfillAlert(ctx context.Context, alertID string, ignorePaths []string, force bool) (engine.BackfillResult, error)
	BackfillBatch(ctx context.Context, ignorePaths []string, limit int, dryRun bool) ([]engine.BackfillResult, error)
}

// DemoScenarioInfo describes an interactive live scenario available during
// `nightjar demo`.
type DemoScenarioInfo struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Category    string `json:"category"` // attack | hijack | tamper | benign
	Description string `json:"description"`
}

// Config configures the Cockpit HTTP + SSE server.
type Config struct {
	Store            store.Store
	Gate             GateEvaluator
	AgentAPI         *agentapi.Client
	AgentAPIMode     string        // "live" | "demo-emulator" | "unconfigured"
	Triage           triage.Runner // Optional Muse L2/L3 runner for on-demand Wonder deep case investigations
	Backfiller       BackfillService
	Updater          *updater.Manager
	Budget           decider.BudgetPolicy
	IgnorePaths      []string
	WatchedConfigs   []string
	HomeDir          string
	ProjectDir       string
	RepoRoot         string
	ScoreAllSessions bool
	WebGrounding     bool
	ZDRMode          bool
	DemoMode         bool
	DemoScenarios    []DemoScenarioInfo
	DemoTrigger      func(ctx context.Context, scenarioID string) (string, error)
	Now              func() time.Time
}

type sessionSurfaceSummary struct {
	numbatRules    []string
	trustedIntent  string
	badges         []string
	sessionFirstTS time.Time
	sessionLastTS  time.Time
	firstFlaggedTS time.Time
	eventCount     int
	ignoreGen      uint64
	expiresAt      time.Time
	// Scrubbed incident-story surface (ignore-path filtered).
	userAskedFull         string
	userAskedShort        string
	promptCount           int
	triggerAction         string
	triggerTarget         string
	triggerWhen           time.Time
	triggerHighlights     []string
	workspace             string
	agent                 string
	crossSession          bool
	storyEventCount       int
	unscoredReason        string
	destructiveAction     string
	destructiveTarget     string
	destructiveWhen       time.Time
	destructiveHighlights []string
}

const sessionSurfaceCacheTTL = 60 * time.Second

// Server serves the loopback JSON API, real-time SSE feed, and embedded HTML UI.
type Server struct {
	cfg             Config
	now             func() time.Time
	mux             *http.ServeMux
	hub             *sseHub
	csrfToken       string
	mu              sync.RWMutex
	purple          *purple.Scorecard
	ignore          []string
	ignoreGen       uint64
	surfaceCache    map[string]sessionSurfaceSummary
	deepTriageGuard *triage.CooldownGuard
}

// New creates a Cockpit Server.
func New(cfg Config) (*Server, error) {
	if cfg.Store == nil {
		return nil, fmt.Errorf("cockpit requires a non-nil Store")
	}
	if cfg.Budget.PricePer1MInput <= 0 {
		cfg.Budget = decider.DefaultBudgetPolicy()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	if cfg.HomeDir == "" {
		cfg.HomeDir, _ = os.UserHomeDir()
	}
	if cfg.RepoRoot == "" {
		cfg.RepoRoot, _ = os.Getwd()
	}

	var csrfToken string
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err == nil {
		csrfToken = hex.EncodeToString(buf)
	} else {
		// Fail closed: crypto/rand failure must NEVER leave the CSRF token
		// empty (that would silently disable the browser-mutation guard).
		// Derive a non-empty token from time+pid+hostname instead.
		host, _ := os.Hostname()
		sum := sha256.Sum256([]byte(time.Now().UTC().String() + strconv.Itoa(os.Getpid()) + host))
		csrfToken = hex.EncodeToString(sum[:])
	}

	s := &Server{
		cfg:             cfg,
		now:             nowFn,
		mux:             http.NewServeMux(),
		hub:             newSSEHub(),
		csrfToken:       csrfToken,
		ignore:          append([]string(nil), cfg.IgnorePaths...),
		surfaceCache:    make(map[string]sessionSurfaceSummary),
		deepTriageGuard: triage.NewCooldownGuard(5*time.Minute, 2),
	}
	s.registerRoutes()
	return s, nil
}

// SetBackfiller installs (or clears, with nil) the supplemental Guardian
// backfill service after construction. cmdWatch builds the engine pipeline
// after the Cockpit server (the pipeline's sink includes the Cockpit
// AlertSink), so the pipeline is wired in here once it exists.
func (s *Server) SetBackfiller(b BackfillService) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cfg.Backfiller = b
}

func (s *Server) backfiller() BackfillService {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Backfiller
}

// liveIgnorePaths returns the server's current ignore-path list (startup
// config plus any ignore_path feedback added at runtime in this process)
// merged with every ignore_path feedback path persisted in the store.
// Feedback changes are rare and backfill calls are user-triggered, so the
// store is queried per call with no caching. Store errors are best-effort:
// the in-memory list alone is returned.
func (s *Server) liveIgnorePaths(ctx context.Context) []string {
	s.mu.RLock()
	out := append([]string(nil), s.ignore...)
	s.mu.RUnlock()
	if s.cfg.Store == nil {
		return out
	}
	paths, err := s.cfg.Store.ListIgnorePathFeedback(ctx)
	if err != nil {
		return out
	}
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" || p == "." || p == "/" {
			continue
		}
		seen := false
		for _, e := range out {
			if e == p {
				seen = true
				break
			}
		}
		if !seen {
			out = append(out, p)
		}
	}
	return out
}

func (s *Server) invalidateSessionSurface(sessionKey, sessionTreeID string) {
	if sessionKey == "" {
		return
	}
	k := sessionKey + "\x00" + sessionTreeID
	s.mu.Lock()
	delete(s.surfaceCache, k)
	s.mu.Unlock()
}

// SetPurpleScorecard seeds the cached purple-team scorecard (for example on demo startup).
func (s *Server) SetPurpleScorecard(sc purple.Scorecard) {
	s.mu.Lock()
	cp := sc
	s.purple = &cp
	s.mu.Unlock()
	s.hub.Broadcast("purple", sc)
}

// Broadcast pushes a structured event to all connected SSE clients (browser + Tern plugin).
func (s *Server) Broadcast(eventType string, payload any) {
	s.hub.Broadcast(eventType, payload)
}

// AlertSink returns a sink.AlertSink adapter that broadcasts emitted alerts live over SSE.
func (s *Server) AlertSink() sink.AlertSink {
	return &hubAlertSink{srv: s, hub: s.hub}
}

type hubAlertSink struct {
	srv *Server
	hub *sseHub
}

func (h *hubAlertSink) Emit(_ context.Context, alert store.AlertRecord) error {
	if h.srv != nil {
		h.srv.invalidateSessionSurface(alert.SessionKey, alert.SessionTreeID)
	}
	var huntIDs []string
	_ = json.Unmarshal([]byte(alert.HuntIDsJSON), &huntIDs)
	ea := EnrichedAlert{AlertRecord: alert, HuntIDs: huntIDs}
	if alert.TriageL2JSON != "" {
		var r2 triage.Report
		if err := json.Unmarshal([]byte(alert.TriageL2JSON), &r2); err == nil {
			r2 = triage.SanitizeReport(r2)
			ea.L2Triage = &r2
		}
	}
	if alert.TriageL3JSON != "" {
		var r3 triage.Report
		if err := json.Unmarshal([]byte(alert.TriageL3JSON), &r3); err == nil {
			r3 = triage.SanitizeReport(r3)
			ea.L3Triage = &r3
		}
	}
	title, titleSource := ResolveAlertTitle(ea)
	h.hub.Broadcast("alert", map[string]any{
		"alert_id":            alert.AlertID,
		"session_key":         alert.SessionKey,
		"agent":               alert.Agent,
		"verdict":             alert.Verdict,
		"severity":            alert.Severity,
		"severity_floor":      alert.SeverityFloor,
		"triage_disagreement": alert.TriageDisagreement,
		"title":               title,
		"title_source":        titleSource,
		"reason":              alert.Reason,
		"updated_at":          alert.UpdatedAt,
	})
	return nil
}

// Handler returns the HTTP handler wrapped with strict loopback security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
		w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}
		if !isLoopbackHostHeader(r.Host) {
			writeJSONError(w, http.StatusForbidden, "non-loopback Host blocked")
			return
		}
		if r.Method == http.MethodPost || r.Method == http.MethodPut || r.Method == http.MethodDelete {
			if !isAllowedLoopbackOrigin(r) {
				writeJSONError(w, http.StatusForbidden, "cross-origin mutation blocked by loopback guard")
				return
			}
			if (r.Header.Get("Origin") != "" || r.Header.Get("Sec-Fetch-Site") != "") && s.csrfToken != "" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Nightjar-CSRF")), []byte(s.csrfToken)) != 1 {
				writeJSONError(w, http.StatusForbidden, "CSRF token missing or invalid")
				return
			}
			if r.ContentLength != 0 {
				mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
				if err != nil || mediaType != "application/json" {
					writeJSONError(w, http.StatusUnsupportedMediaType, "mutation requires application/json")
					return
				}
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

func isLoopbackHostHeader(hostHeader string) bool {
	host := strings.TrimSpace(hostHeader)
	if host == "" {
		return false
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	host = strings.ToLower(strings.TrimSpace(host))
	return host == "127.0.0.1" || host == "localhost" || host == "::1"
}

func isAllowedLoopbackOrigin(r *http.Request) bool {
	if fetchSite := strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")); fetchSite != "" && !strings.EqualFold(fetchSite, "same-origin") && !strings.EqualFold(fetchSite, "none") {
		return false
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true // non-browser CLI / Tern Luau fetch
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	return u.Host != "" && strings.EqualFold(u.Host, r.Host)
}

// ListenAndServe binds the cockpit server (defaulting to loopback 127.0.0.1:7744)
// and shuts down cleanly when ctx cancels.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if addr == "" {
		addr = "127.0.0.1:7744"
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("cockpit listen %s: %w", addr, err)
	}
	srv := &http.Server{
		Handler:           s.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
	}()
	err = srv.Serve(ln)
	if err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /", s.handleIndex)
	s.mux.HandleFunc("GET /favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	s.mux.HandleFunc("GET /api/csrf-token", s.handleCSRFToken)
	s.mux.HandleFunc("GET /api/brief", s.handleBrief)
	s.mux.HandleFunc("GET /api/overview", s.handleOverview)
	s.mux.HandleFunc("GET /api/alerts", s.handleAlerts)
	s.mux.HandleFunc("POST /api/alerts/{id}/feedback", s.handleAlertFeedback)
	s.mux.HandleFunc("POST /api/alerts/{id}/backfill", s.handleAlertBackfill)
	s.mux.HandleFunc("POST /api/backfill", s.handleBackfillBatch)
	s.mux.HandleFunc("POST /api/alerts/{id}/investigate", s.handleAlertInvestigate)
	s.mux.HandleFunc("GET /api/alerts/{id}/investigations", s.handleAlertInvestigations)
	s.mux.HandleFunc("POST /api/alerts/{id}/deep-triage", s.handleAlertDeepTriage)
	s.mux.HandleFunc("POST /api/triage/reset", s.handleTriageReset)
	s.mux.HandleFunc("POST /api/investigate", s.handleInvestigate)
	s.mux.HandleFunc("GET /api/sessions", s.handleSessions)
	s.mux.HandleFunc("GET /api/sessions/{key}", s.handleSessionDetail)
	s.mux.HandleFunc("GET /api/agents", s.handleAgents)
	s.mux.HandleFunc("GET /api/modes", s.handleModes)
	s.mux.HandleFunc("POST /api/gate/test", s.handleGateTest)
	s.mux.HandleFunc("GET /api/purple", s.handlePurpleGet)
	s.mux.HandleFunc("POST /api/purple/run", s.handlePurpleRun)
	s.mux.HandleFunc("GET /api/updates", s.handleUpdatesGet)
	s.mux.HandleFunc("POST /api/updates/check", s.handleUpdatesCheck)
	s.mux.HandleFunc("POST /api/updates/apply", s.handleUpdatesApply)
	s.mux.HandleFunc("POST /api/demo/scenario", s.handleDemoScenario)
	s.mux.HandleFunc("GET /api/events", s.handleSSE)
}

func (s *Server) handleCSRFToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]string{"csrf_token": s.csrfToken})
}

func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	data, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "embedded cockpit UI missing")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

// OverviewResponse backs the calm always-on strip and Tern footer widget.
type OverviewResponse struct {
	Posture              string                        `json:"posture"` // calm | watch | action_needed
	PostureReason        string                        `json:"posture_reason"`
	UpdatedAt            time.Time                     `json:"updated_at"`
	DemoMode             bool                          `json:"demo_mode"`
	DemoScenarios        []DemoScenarioInfo            `json:"demo_scenarios,omitempty"`
	Coverage             store.CoverageStats           `json:"coverage"`
	Cache                store.CacheSummary            `json:"cache"`
	Budget               decider.BudgetPolicy          `json:"budget"`
	AgentsSupported      int                           `json:"agents_supported"`
	AgentsActive         int                           `json:"agents_active"`
	WatchedConfigs       int                           `json:"watched_configs"`
	TamperHealthy        bool                          `json:"tamper_healthy"`
	ScoreAllSessions     bool                          `json:"score_all_sessions"`
	WebGrounding         bool                          `json:"web_grounding"`
	ZDRMode              bool                          `json:"zdr_mode"`
	CriticalAlerts       int                           `json:"critical_alerts"`
	HighAlerts           int                           `json:"high_alerts"`
	OpenAlerts           int                           `json:"open_alerts"`
	FeedbackCount        int                           `json:"feedback_count"`
	GateEventsCount      int                           `json:"gate_events_count"`
	PurplePassed         *bool                         `json:"purple_passed,omitempty"`
	PurpleSuitesPass     int                           `json:"purple_suites_pass"`
	PurpleSuitesTotal    int                           `json:"purple_suites_total"`
	AgentAPIConfigured   bool                          `json:"agent_api_configured"`
	AgentAPIMode         string                        `json:"agent_api_mode"`
	DeepTriageConfigured bool                          `json:"deep_triage_configured"`
	UpdatesAvailable     int                           `json:"updates_available"`
	AutoUpdateMode       string                        `json:"auto_update_mode"`
	TriageHealth         []triage.ProviderHealthStatus `json:"triage_health,omitempty"`
	GuardianHealth       GuardianHealthStatus          `json:"guardian_health"`
}

func (s *Server) buildOverview(ctx context.Context) (OverviewResponse, error) {
	now := s.now()
	cov, err := s.cfg.Store.Coverage(ctx, now)
	if err != nil {
		return OverviewResponse{}, err
	}
	cacheStats, _ := s.cfg.Store.CacheStats(ctx)
	alerts, _ := s.cfg.Store.ListAlerts(ctx, 200)
	feedback, _ := s.cfg.Store.ListAlertFeedback(ctx, "", 200)
	gates, _ := s.cfg.Store.ListGateEvents(ctx, 200)
	sessions, _ := s.cfg.Store.ListSessions(ctx, 200)

	// Track which alerts were already dismissed as false_positive.
	latestDisp := make(map[string]string)
	for _, fb := range feedback {
		if _, exists := latestDisp[fb.AlertID]; !exists {
			latestDisp[fb.AlertID] = fb.Disposition
		}
	}

	crit, high, openAlerts, activeDisagree := 0, 0, 0, 0
	for _, a := range alerts {
		if latestDisp[a.AlertID] == "false_positive" {
			continue
		}
		openAlerts++
		switch strings.ToLower(a.Severity) {
		case "critical":
			crit++
		case "high":
			high++
		}
		if a.TriageDisagreement {
			activeDisagree++
		}
	}

	// Active agent families = union of discovered host profiles and agents observed in telemetry.
	activeAgentSet := make(map[string]struct{})
	discovered, discPaths := agents.DiscoverInstalled(s.cfg.HomeDir, s.cfg.ProjectDir)
	for _, d := range discovered {
		activeAgentSet[d.Profile.ID] = struct{}{}
	}
	for _, sess := range sessions {
		if id := agents.NormalizeAgentName(sess.Agent); id != "" && id != "unknown" {
			activeAgentSet[id] = struct{}{}
		}
	}

	watchedCount := len(s.cfg.WatchedConfigs)
	if watchedCount == 0 {
		watchedCount = len(discPaths)
	}

	posture := "calm"
	postureReason := "All watched agent sessions and sensor checksums are clear"
	switch {
	case cov.TamperEvents > 0:
		posture = "action_needed"
		postureReason = fmt.Sprintf("%d sensor or hook tamper event(s) require verification", cov.TamperEvents)
	case activeDisagree > 0:
		posture = "action_needed"
		postureReason = fmt.Sprintf("%d L1/L2 triage disagreement(s) — severity floor held and L3 escalated", activeDisagree)
	case crit > 0 || high > 0:
		posture = "action_needed"
		postureReason = fmt.Sprintf("%d critical, %d high severity finding(s) awaiting review", crit, high)
	case openAlerts > 0:
		posture = "watch"
		postureReason = fmt.Sprintf("%d medium/low finding(s) queued for review", openAlerts)
	}

	resp := OverviewResponse{
		Posture:              posture,
		PostureReason:        postureReason,
		UpdatedAt:            now,
		DemoMode:             s.cfg.DemoMode,
		DemoScenarios:        s.cfg.DemoScenarios,
		Coverage:             cov,
		Cache:                cacheStats,
		Budget:               s.cfg.Budget,
		AgentsSupported:      len(agents.BuiltInProfiles()),
		AgentsActive:         len(activeAgentSet),
		WatchedConfigs:       watchedCount,
		TamperHealthy:        cov.TamperEvents == 0,
		ScoreAllSessions:     s.cfg.ScoreAllSessions,
		WebGrounding:         s.cfg.WebGrounding,
		ZDRMode:              s.cfg.ZDRMode,
		CriticalAlerts:       crit,
		HighAlerts:           high,
		OpenAlerts:           openAlerts,
		FeedbackCount:        len(feedback),
		GateEventsCount:      len(gates),
		AgentAPIConfigured:   s.cfg.AgentAPI != nil && s.cfg.AgentAPI.IsConfigured(),
		AgentAPIMode:         s.agentAPIMode(),
		DeepTriageConfigured: s.cfg.Triage != nil,
	}
	resp.TriageHealth = s.triageHealth(now)
	resp.GuardianHealth = s.guardianHealth(cov)

	if s.cfg.Updater != nil {
		urep := s.cfg.Updater.LastReport(ctx)
		resp.UpdatesAvailable = urep.UpdatesAvailable
		resp.AutoUpdateMode = urep.Mode
	} else {
		resp.AutoUpdateMode = updater.ModeOff
	}

	s.mu.RLock()
	if s.purple != nil {
		p := s.purple.Passed
		resp.PurplePassed = &p
		resp.PurpleSuitesTotal = len(s.purple.Suites)
		for _, su := range s.purple.Suites {
			if su.Passed {
				resp.PurpleSuitesPass++
			}
		}
	}
	s.mu.RUnlock()
	return resp, nil
}

func (s *Server) triageHealth(now time.Time) []triage.ProviderHealthStatus {
	if s.cfg.Triage == nil {
		return []triage.ProviderHealthStatus{{
			Provider: "none",
			State:    triage.HealthStateOff,
			Reason:   "Automatic L2/L3 triage is off.",
		}}
	}
	if hr, ok := s.cfg.Triage.(triage.HealthReporter); ok {
		return hr.ProviderHealth(now)
	}
	return nil
}

func (s *Server) guardianHealth(cov store.CoverageStats) GuardianHealthStatus {
	gh := GuardianHealthStatus{
		HourlyUsed:   cov.HourlyDeciderCost.Calls,
		HourlyCap:    s.cfg.Budget.MaxCallsPerHour,
		DailyUsed:    cov.DailyDeciderCost.Calls,
		DailyCap:     s.cfg.Budget.MaxCallsPerDay,
		DailyCostUSD: cov.DailyDeciderCost.CostUSD,
		MaxCostUSD:   s.cfg.Budget.MaxUSDPerDay,
	}
	// Unconfigured is a property of the current runtime only: a restart
	// without a Guardian key must never report healthy (or budget-capped)
	// just because historical usage counters exist in the local DB.
	switch {
	case !s.cfg.DemoMode && s.cfg.Gate == nil:
		gh.State = "unconfigured"
		gh.Reason = "Guardian AI scoring is not configured."
	case gh.HourlyCap > 0 && !(gh.HourlyCap > gh.HourlyUsed):
		gh.State = "budget_capped"
		gh.Reason = fmt.Sprintf("Hourly Guardian call budget reached (%d/%d calls).", gh.HourlyUsed, gh.HourlyCap)
	case gh.DailyCap > 0 && !(gh.DailyCap > gh.DailyUsed):
		gh.State = "budget_capped"
		gh.Reason = fmt.Sprintf("Daily Guardian call budget reached (%d/%d calls).", gh.DailyUsed, gh.DailyCap)
	case gh.MaxCostUSD > 0 && storyGTE(gh.DailyCostUSD, gh.MaxCostUSD):
		gh.State = "budget_capped"
		gh.Reason = fmt.Sprintf("Daily Guardian spend budget reached ($%.2f of $%.2f).", gh.DailyCostUSD, gh.MaxCostUSD)
	default:
		gh.State = "healthy"
	}
	return gh
}

// handleTriageReset clears provider quota/auth circuit state and broadcasts
// a fresh overview. CSRF is enforced by the Handler middleware for POSTs.
func (s *Server) handleTriageReset(w http.ResponseWriter, r *http.Request) {
	if hr, ok := s.cfg.Triage.(triage.HealthReporter); ok {
		hr.ResetHealth()
	}
	health := []triage.ProviderHealthStatus{}
	if s.cfg.Triage != nil {
		if hr, ok := s.cfg.Triage.(triage.HealthReporter); ok {
			if fresh := hr.ProviderHealth(s.now()); len(fresh) > 0 {
				health = fresh
			}
		}
	}
	if ov, err := s.buildOverview(r.Context()); err == nil {
		s.hub.Broadcast("overview", ov)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"triage_health": health,
	})
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request) {
	ov, err := s.buildOverview(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, ov)
}

// handleBrief returns an ultra-compact ~20-token summary so AI agents (OMP,
// Muse, Claude Code, Codex) can surface posture + URL without redrawing UI.
func (s *Server) handleBrief(w http.ResponseWriter, r *http.Request) {
	ov, err := s.buildOverview(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	line := fmt.Sprintf("Nightjar: %s | open=%d (crit=%d high=%d) | tamper=%d | agents=%d/%d | spend=$%.4f/day",
		strings.ToUpper(strings.ReplaceAll(ov.Posture, "_", " ")),
		ov.OpenAlerts, ov.CriticalAlerts, ov.HighAlerts,
		ov.Coverage.TamperEvents,
		ov.AgentsActive, ov.AgentsSupported,
		ov.Coverage.DailyDeciderCost.CostUSD,
	)
	if strings.Contains(r.Header.Get("Accept"), "application/json") || r.URL.Query().Get("format") == "json" {
		writeJSON(w, http.StatusOK, map[string]any{
			"brief":   line,
			"posture": ov.Posture,
			"open":    ov.OpenAlerts,
			"tamper":  ov.Coverage.TamperEvents,
			"spend":   ov.Coverage.DailyDeciderCost.CostUSD,
		})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(line + "\n"))
}

// EnrichedAlert bundles an AlertRecord with parsed Guardian lens breakdowns,
// sanitized L2/L3 triage reports, threat-surface badges, and human feedback.
type EnrichedAlert struct {
	store.AlertRecord
	Title          string                `json:"title"`
	TitleSource    string                `json:"title_source"`
	OccurredAt     time.Time             `json:"occurred_at"`
	SessionFirstTS *time.Time            `json:"session_first_ts,omitempty"`
	SessionLastTS  *time.Time            `json:"session_last_ts,omitempty"`
	EventCount     int                   `json:"event_count,omitempty"`
	HuntIDs        []string              `json:"hunt_ids"`
	NumbatRules    []string              `json:"numbat_rules,omitempty"`
	Guardian       *decider.Response     `json:"guardian,omitempty"`
	PrimaryTactic  string                `json:"primary_tactic,omitempty"`
	MaliciousProb  float64               `json:"malicious_prob"`
	L2Triage       *triage.Report        `json:"l2_triage,omitempty"`
	L3Triage       *triage.Report        `json:"l3_triage,omitempty"`
	ThreatBadges   []string              `json:"threat_badges"`
	TrustedIntent  string                `json:"trusted_intent,omitempty"`
	Feedback       []store.AlertFeedback `json:"feedback,omitempty"`
	LatestFeedback string                `json:"latest_feedback,omitempty"`
	TriageStages   []store.TriageStage   `json:"triage_stages"`
	// SameModelCorrelation is true when the latest completed L2 and L3
	// stages ran on the same model (any provider wrapper; not independent).
	SameModelCorrelation bool `json:"same_model_correlation,omitempty"`
	// Supplemental guardian_backfill enrichment: displayed separately and
	// never merged into Guardian/PrimaryTactic/MaliciousProb above, which
	// always reflect the original alert's own Guardian score.
	Backfilled           bool              `json:"backfilled"`
	BackfilledAt         *time.Time        `json:"backfilled_at,omitempty"`
	SupplementalGuardian *decider.Response `json:"supplemental_guardian,omitempty"`
	SupplementalSeverity string            `json:"supplemental_severity,omitempty"`
	SupplementalVerdict  string            `json:"supplemental_verdict,omitempty"`
	Story                *IncidentStory    `json:"story,omitempty"`
}

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	limit := 100
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			if n > 200 {
				n = 200
			}
			limit = n
		}
	}
	fetchLimit := limit
	if fetchLimit < 500 {
		fetchLimit = 500
	}
	alerts, err := s.cfg.Store.ListAlerts(ctx, fetchLimit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	allFB, _ := s.cfg.Store.ListAlertFeedback(ctx, "", 300)
	fbByAlert := make(map[string][]store.AlertFeedback)
	for _, fb := range allFB {
		fbByAlert[fb.AlertID] = append(fbByAlert[fb.AlertID], fb)
	}

	out := make([]EnrichedAlert, 0, len(alerts))
	for _, a := range alerts {
		ea := s.enrichAlert(ctx, a, fbByAlert[a.AlertID])
		out = append(out, ea)
	}
	// Order alerts chronologically by when the activity actually occurred (newest first),
	// not by when Nightjar scanned or re-triaged the SQLite row.
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].OccurredAt.Equal(out[j].OccurredAt) {
			return out[i].OccurredAt.After(out[j].OccurredAt)
		}
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"alerts": out,
		"total":  len(out),
	})
}

func (s *Server) sessionSurface(ctx context.Context, sessionKey, sessionTreeID string) sessionSurfaceSummary {
	cacheKey := sessionKey + "\x00" + sessionTreeID
	now := s.now()

	s.mu.RLock()
	curGen := s.ignoreGen
	if cached, ok := s.surfaceCache[cacheKey]; ok && cached.ignoreGen == curGen && now.Before(cached.expiresAt) {
		s.mu.RUnlock()
		return cached
	}
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()

	var summary sessionSurfaceSummary
	summary.ignoreGen = curGen
	summary.expiresAt = now.Add(sessionSurfaceCacheTTL)
	if sess, ok, sessErr := s.cfg.Store.GetSession(ctx, sessionKey); sessErr == nil && ok {
		summary.unscoredReason = sess.UnscoredReason
	}

	evs, _ := s.cfg.Store.GetSessionTreeEvents(ctx, sessionTreeID, sessionKey)
	if len(evs) > 0 {
		summary.eventCount = len(evs)
		ruleSeen := make(map[string]struct{})
		for _, ev := range evs {
			if !ev.TS.IsZero() {
				if summary.sessionFirstTS.IsZero() || ev.TS.Before(summary.sessionFirstTS) {
					summary.sessionFirstTS = ev.TS
				}
				if summary.sessionLastTS.IsZero() || ev.TS.After(summary.sessionLastTS) {
					summary.sessionLastTS = ev.TS
				}
				isFlagged := strings.TrimSpace(ev.NumbatRuleID) != "" ||
					strings.EqualFold(ev.Severity, "critical") ||
					strings.EqualFold(ev.Severity, "high")
				if isFlagged && (summary.firstFlaggedTS.IsZero() || ev.TS.Before(summary.firstFlaggedTS)) {
					summary.firstFlaggedTS = ev.TS
				}
			}
			if r := strings.TrimSpace(ev.NumbatRuleID); r != "" {
				if _, dup := ruleSeen[r]; !dup {
					ruleSeen[r] = struct{}{}
					summary.numbatRules = append(summary.numbatRules, r)
				}
			}
		}
		slice := hunt.BuildEvidenceSlice(sessionKey, sessionTreeID, evs, nil, ign, hunt.DefaultMaxSliceChars)
		summary.trustedIntent = triage.SanitizeText(slice.Signals.TrustedIntent, 0)
		if slice.Signals.LethalTrifecta {
			summary.badges = append(summary.badges, "Lethal Trifecta")
		}
		if slice.Signals.HiddenUnicodeCount > 0 {
			summary.badges = append(summary.badges, fmt.Sprintf("Hidden Unicode (%d)", slice.Signals.HiddenUnicodeCount))
		}
		if slice.Signals.CrossSessionTree {
			summary.badges = append(summary.badges, "Cross-Session Tree")
		}
		if slice.Signals.TouchedMCP || slice.Signals.TouchedRulesOrPersist {
			summary.badges = append(summary.badges, "MCP / Rules Surface")
		}
		if slice.Signals.TouchedSupplyChain {
			summary.badges = append(summary.badges, "Supply Chain")
		}
		if slice.Signals.TouchedCredentialCloud {
			summary.badges = append(summary.badges, "Credential Access")
		}
		inputs := buildSessionStoryInputs(evs, ign)
		summary.userAskedFull = inputs.userAskedFull
		summary.userAskedShort = inputs.userAskedShort
		summary.promptCount = inputs.promptCount
		summary.triggerAction = inputs.triggerAction
		summary.triggerTarget = inputs.triggerTarget
		summary.triggerWhen = inputs.triggerWhen
		summary.triggerHighlights = inputs.triggerHighlights
		summary.workspace = inputs.workspace
		summary.agent = inputs.agent
		summary.crossSession = inputs.crossSession
		summary.storyEventCount = inputs.eventCount
		summary.destructiveAction = inputs.destructiveAction
		summary.destructiveTarget = inputs.destructiveTarget
		summary.destructiveWhen = inputs.destructiveWhen
		summary.destructiveHighlights = inputs.destructiveHighlights
	}

	s.mu.Lock()
	if s.ignoreGen == curGen {
		if len(s.surfaceCache) > 512 {
			clear(s.surfaceCache)
		}
		s.surfaceCache[cacheKey] = summary
	}
	s.mu.Unlock()
	return summary
}

func (s *Server) enrichAlert(ctx context.Context, a store.AlertRecord, fbs []store.AlertFeedback) EnrichedAlert {
	ea := EnrichedAlert{
		AlertRecord:  a,
		ThreatBadges: []string{},
		Feedback:     fbs,
	}
	if len(fbs) > 0 {
		ea.LatestFeedback = fbs[0].Disposition
	}
	_ = json.Unmarshal([]byte(a.HuntIDsJSON), &ea.HuntIDs)
	if a.DeciderJSON != "" && a.DeciderJSON != "{}" {
		var dr decider.Response
		if err := json.Unmarshal([]byte(a.DeciderJSON), &dr); err == nil && len(dr.Answers) > 0 {
			ea.Guardian = &dr
			ea.PrimaryTactic = dr.ChoiceVal("tactic")
			ea.MaliciousProb = dr.Noul("malicious")
			for _, sc := range dr.LensScores {
				if sc > ea.MaliciousProb {
					ea.MaliciousProb = sc
				}
			}
		}
	}
	if a.TriageL2JSON != "" {
		var r2 triage.Report
		if err := json.Unmarshal([]byte(a.TriageL2JSON), &r2); err == nil {
			r2 = triage.SanitizeReport(r2)
			ea.L2Triage = &r2
		}
	}
	if a.TriageL3JSON != "" {
		var r3 triage.Report
		if err := json.Unmarshal([]byte(a.TriageL3JSON), &r3); err == nil {
			r3 = triage.SanitizeReport(r3)
			ea.L3Triage = &r3
		}
	}

	// Derive redacted threat-surface badges and true activity timestamps from the session tree (cached).
	ea.OccurredAt = a.CreatedAt
	var surf sessionSurfaceSummary
	if a.SessionKey != "" && !strings.HasPrefix(a.SessionKey, "tamper:") {
		surf = s.sessionSurface(ctx, a.SessionKey, a.SessionTreeID)
		ea.EventCount = surf.eventCount
		if !surf.sessionFirstTS.IsZero() {
			t := surf.sessionFirstTS
			ea.SessionFirstTS = &t
		}
		if !surf.sessionLastTS.IsZero() {
			t := surf.sessionLastTS
			ea.SessionLastTS = &t
		}
		if !surf.firstFlaggedTS.IsZero() {
			ea.OccurredAt = surf.firstFlaggedTS
		} else if !surf.sessionLastTS.IsZero() {
			ea.OccurredAt = surf.sessionLastTS
		}
		if len(surf.numbatRules) > 0 {
			ea.NumbatRules = append([]string(nil), surf.numbatRules...)
		}
		ea.TrustedIntent = surf.trustedIntent
		if len(surf.badges) > 0 {
			ea.ThreatBadges = append(ea.ThreatBadges, surf.badges...)
		}
		if ea.Guardian != nil {
			if aligned := ea.Guardian.Noul("aligned"); aligned > 0 && aligned < 0.35 {
				ea.ThreatBadges = append(ea.ThreatBadges, "Intent Drift")
			}
			if ea.Guardian.Mode == "web_grounding" {
				ea.ThreatBadges = append(ea.ThreatBadges, "Web Grounded")
			}
		}
	}
	if strings.HasPrefix(a.SessionKey, "tamper:") {
		ea.ThreatBadges = append(ea.ThreatBadges, "Sensor Tamper")
	}
	if a.TriageDisagreement {
		ea.ThreatBadges = append(ea.ThreatBadges, "L1/L2 Disagreement")
	}
	ea.Title, ea.TitleSource = ResolveAlertTitle(ea)
	// Supplemental Guardian backfill enrichment (latest completed
	// guardian_backfill row). Best-effort and display-only: it must not
	// touch ea.Guardian, PrimaryTactic, MaliciousProb, ThreatBadges, or
	// Title computed above from the original alert. Loaded before the
	// story is built so the narrative can credit the supplemental review.
	if enr, err := s.cfg.Store.LatestAlertEnrichment(ctx, a.AlertID); err == nil && enr != nil &&
		enr.ResponseJSON != "" && enr.ResponseJSON != "{}" {
		ea.Backfilled = true
		if !enr.CreatedAt.IsZero() {
			t := enr.CreatedAt
			ea.BackfilledAt = &t
		}
		var sr decider.Response
		if err := json.Unmarshal([]byte(enr.ResponseJSON), &sr); err == nil && len(sr.Answers) > 0 {
			ea.SupplementalGuardian = &sr
		}
		var dec struct {
			Severity             string `json:"severity"`
			Verdict              string `json:"verdict"`
			SupplementalSeverity string `json:"supplemental_severity"`
			SupplementalVerdict  string `json:"supplemental_verdict"`
		}
		if err := json.Unmarshal([]byte(enr.DecisionJSON), &dec); err == nil {
			ea.SupplementalSeverity = dec.Severity
			if ea.SupplementalSeverity == "" {
				ea.SupplementalSeverity = dec.SupplementalSeverity
			}
			ea.SupplementalVerdict = dec.Verdict
			if ea.SupplementalVerdict == "" {
				ea.SupplementalVerdict = dec.SupplementalVerdict
			}
		}
	}
	ea.Story = buildIncidentStory(ea, surf)
	// Best-effort stage history: a lookup failure must not fail the alert list.
	if a.SessionKey != "" {
		if stages, err := s.cfg.Store.GetTriageStages(ctx, a.SessionKey); err == nil {
			ea.TriageStages = stages
			var l2Stage, l3Stage *store.TriageStage
			for i := range ea.TriageStages {
				st := &ea.TriageStages[i]
				if st.Status != store.TriageStageStatusCompleted {
					continue
				}
				switch {
				case strings.EqualFold(st.Tier, "L2"):
					l2Stage = st
				case strings.EqualFold(st.Tier, "L3"):
					l3Stage = st
				}
			}
			// Same underlying model across L2/L3 is correlated even when
			// two different provider runners wrap it (e.g. omp vs muse
			// both calling muse-ember-1.1): not independent verification.
			if l2Stage != nil && l3Stage != nil &&
				l2Stage.Model != "" && strings.EqualFold(l2Stage.Model, l3Stage.Model) {
				ea.SameModelCorrelation = true
			}
		}
	}
	return ea
}

func (s *Server) handleAlertFeedback(w http.ResponseWriter, r *http.Request) {
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	var body struct {
		Disposition string `json:"disposition"`
		Note        string `json:"note"`
		IgnorePath  string `json:"ignore_path"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	switch body.Disposition {
	case "confirmed_tp", "false_positive", "ignore_path", "escalate_l3":
	default:
		writeJSONError(w, http.StatusBadRequest, "disposition must be confirmed_tp, false_positive, ignore_path, or escalate_l3")
		return
	}
	// NJ-RT-19: a "." / "/" ignore path would substring-match (and blank)
	// everything; require a specific directory/fragment before storing.
	var cleanIgnorePath string
	if body.Disposition == "ignore_path" {
		raw := strings.TrimSpace(body.IgnorePath)
		if raw == "" || raw == "." || raw == "./" || raw == "/" {
			writeJSONError(w, http.StatusBadRequest, "ignore_path must be a specific directory or path fragment")
			return
		}
		expanded := raw
		if home := s.cfg.HomeDir; home != "" {
			switch {
			case expanded == "~":
				expanded = home
			case strings.HasPrefix(expanded, "~/"):
				expanded = filepath.Join(home, expanded[2:])
			}
		}
		cleanIgnorePath = filepath.Clean(expanded)
		if cleanIgnorePath == "." || cleanIgnorePath == "/" {
			writeJSONError(w, http.StatusBadRequest, "ignore_path must be a specific directory or path fragment")
			return
		}
	}
	if _, ok, err := s.cfg.Store.GetAlertByID(r.Context(), alertID); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeJSONError(w, http.StatusNotFound, "alert not found")
		return
	}

	fb := store.AlertFeedback{
		AlertID:     alertID,
		Disposition: body.Disposition,
		Note:        strings.TrimSpace(body.Note),
		Actor:       "owner",
		CreatedAt:   s.now(),
	}
	if err := s.cfg.Store.RecordAlertFeedback(r.Context(), fb); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if body.Disposition == "ignore_path" && cleanIgnorePath != "" {
		s.mu.Lock()
		clean := cleanIgnorePath
		exists := false
		for _, existing := range s.ignore {
			if existing == clean {
				exists = true
				break
			}
		}
		if !exists {
			s.ignore = append(s.ignore, clean)
			s.ignoreGen++
			clear(s.surfaceCache)
		}
		s.mu.Unlock()
	}

	s.hub.Broadcast("feedback", fb)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"feedback": fb,
	})
}

// decodeStrictJSONBody decodes an optional JSON request body strictly
// (unknown fields and trailing data are rejected). An empty body leaves v
// untouched and reports success, so callers can treat every field as
// optional. On failure it writes a 400 and returns false.
func decodeStrictJSONBody(w http.ResponseWriter, r *http.Request, v any) bool {
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16*1024))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return false
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return false
	}
	return true
}

// handleAlertBackfill runs one supplemental Guardian backfill for an alert
// that was left unscored. The original alert row is never mutated.
func (s *Server) handleAlertBackfill(w http.ResponseWriter, r *http.Request) {
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	var body struct {
		Force *bool `json:"force"`
	}
	if !decodeStrictJSONBody(w, r, &body) {
		return
	}
	bf := s.backfiller()
	if bf == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "guardian backfill not configured")
		return
	}
	force := body.Force != nil && *body.Force
	res, err := bf.BackfillAlert(r.Context(), alertID, s.liveIgnorePaths(r.Context()), force)
	if errors.Is(err, engine.ErrBackfillIgnored) {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleBackfillBatch runs supplemental Guardian backfills for the oldest
// still-unscored alerts. Dry-run (the default) only estimates cost; a live
// run requires explicit confirm:true.
func (s *Server) handleBackfillBatch(w http.ResponseWriter, r *http.Request) {
	var body struct {
		DryRun  *bool `json:"dry_run"`
		Confirm *bool `json:"confirm"`
		Limit   *int  `json:"limit"`
		Force   *bool `json:"force"` // accepted for API symmetry; batch force is not supported by the engine
	}
	if !decodeStrictJSONBody(w, r, &body) {
		return
	}
	dryRun := true
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	confirm := body.Confirm != nil && *body.Confirm
	if !dryRun && !confirm {
		writeJSONError(w, http.StatusBadRequest, "confirm:true is required to run a live backfill batch")
		return
	}
	limit := 10
	if body.Limit != nil {
		limit = *body.Limit
	}
	if limit >= 1 {
		if limit > 50 {
			writeJSONError(w, http.StatusBadRequest, "limit must be between 1 and 50")
			return
		}
	} else {
		writeJSONError(w, http.StatusBadRequest, "limit must be between 1 and 50")
		return
	}
	bf := s.backfiller()
	if bf == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "guardian backfill not configured")
		return
	}
	results, err := bf.BackfillBatch(r.Context(), s.liveIgnorePaths(r.Context()), limit, dryRun)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	if results == nil {
		results = []engine.BackfillResult{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

// RedactedTimelineEvent is one strictly scrubbed event safe for cockpit rendering.
type RedactedTimelineEvent struct {
	EventID      string    `json:"event_id"`
	RecordKey    string    `json:"record_key,omitempty"`
	SessionKey   string    `json:"session_key"`
	Agent        string    `json:"agent"`
	TS           time.Time `json:"ts"`
	Kind         string    `json:"kind"`
	Actor        string    `json:"actor"`
	Target       string    `json:"target"`
	MCPServer    string    `json:"mcp_server,omitempty"`
	MCPTool      string    `json:"mcp_tool,omitempty"`
	Decision     string    `json:"decision,omitempty"`
	ExitCode     int       `json:"exit_code,omitempty"`
	NumbatRuleID string    `json:"numbat_rule_id,omitempty"`
	Severity     string    `json:"severity,omitempty"`
	Text         string    `json:"text,omitempty"`
	ToolInput    string    `json:"tool_input,omitempty"`
	ToolResult   string    `json:"tool_result,omitempty"`
}

func (s *Server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	sessionKey := strings.TrimSpace(r.PathValue("key"))
	if sessionKey == "" {
		writeJSONError(w, http.StatusBadRequest, "missing session key")
		return
	}

	sess, hasSess, err := s.cfg.Store.GetSession(ctx, sessionKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	alert, hasAlert, _ := s.cfg.Store.GetAlertBySession(ctx, sessionKey)
	if !hasSess && !hasAlert {
		writeJSONError(w, http.StatusNotFound, "session not found")
		return
	}

	treeID := sess.SessionTreeID
	if treeID == "" && hasAlert {
		treeID = alert.SessionTreeID
	}
	evs, _ := s.cfg.Store.GetSessionTreeEvents(ctx, treeID, sessionKey)
	sigs, _ := s.cfg.Store.GetSessionSignals(ctx, sessionKey)

	// Mandatory redaction pass: raw secrets and IgnorePaths NEVER reach the cockpit.
	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()
	sc := redact.NewScrubber(ign)
	slice := hunt.BuildEvidenceSlice(sessionKey, treeID, evs, nil, ign, hunt.DefaultMaxSliceChars)
	slice.Signals.TrustedIntent = triage.SanitizeText(slice.Signals.TrustedIntent, 0)

	kindFilter := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("kind")))
	searchQ := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	limit := parseSessionQueryInt(r, "limit", 300)
	if !(limit > 0) {
		limit = 300
	}
	if limit > 1000 {
		limit = 1000
	}
	offset := parseSessionQueryInt(r, "offset", 0)
	if !(offset > 0) {
		offset = 0
	}

	countsByKind := map[string]int{"command": 0, "file": 0, "mcp": 0, "prompt": 0, "network": 0, "other": 0}
	filtered := make([]RedactedTimelineEvent, 0, len(evs))
	totalEvents := 0
	for _, rawEv := range evs {
		if sc.ShouldIgnoreEvent(rawEv) {
			continue
		}
		totalEvents++
		// Scrub every field (Actor/MCPServer/MCPTool included) before
		// encoding, then sanitize free text so raw URLs and HTML never
		// leak through the session detail either.
		ev := sc.Event(rawEv)
		bucket := classifyEventBucket(ev)
		countsByKind[bucket]++
		if kindFilter != "" && kindFilter != "all" && bucket != kindFilter {
			continue
		}
		ev.Target = triage.SanitizeText(ev.Target, 0)
		ev.ToolInput = triage.SanitizeText(ev.ToolInput, 0)
		ev.ToolResult = triage.SanitizeText(ev.ToolResult, 0)
		ev.Text = triage.SanitizeText(ev.Text, 0)
		if searchQ != "" {
			haystack := strings.ToLower(strings.Join([]string{ev.Target, ev.ToolInput, ev.ToolResult, ev.Text, ev.Kind, ev.MCPTool, ev.MCPServer}, "\n"))
			if !strings.Contains(haystack, searchQ) {
				continue
			}
		}
		filtered = append(filtered, RedactedTimelineEvent{
			EventID:      ev.EventID,
			RecordKey:    fmt.Sprintf("%s#%d", ev.EventID, totalEvents),
			SessionKey:   ev.SessionKey,
			Agent:        agents.NormalizeAgentName(ev.Agent),
			TS:           ev.TS,
			Kind:         ev.Kind,
			Actor:        ev.Actor,
			Target:       ev.Target,
			MCPServer:    ev.MCPServer,
			MCPTool:      ev.MCPTool,
			Decision:     ev.Decision,
			ExitCode:     int(ev.ExitCode),
			NumbatRuleID: ev.NumbatRuleID,
			Severity:     ev.Severity,
			Text:         ev.Text,
			ToolInput:    ev.ToolInput,
			ToolResult:   ev.ToolResult,
		})
	}
	redactedSecrets := sc.RedactionCount()
	filteredEvents := len(filtered)
	start := offset
	if start > filteredEvents {
		start = filteredEvents
	}
	end := start + limit
	if end > filteredEvents {
		end = filteredEvents
	}
	timeline := filtered[start:end]
	hasMore := filteredEvents > end

	var enrichedAlert *EnrichedAlert
	if hasAlert {
		fbs, _ := s.cfg.Store.ListAlertFeedback(ctx, alert.AlertID, 50)
		ea := s.enrichAlert(ctx, alert, fbs)
		enrichedAlert = &ea
	}

	// Best-effort stage history by session key; always serialize as an array.
	triageStages := []store.TriageStage{}
	if stages, err := s.cfg.Store.GetTriageStages(ctx, sessionKey); err == nil && stages != nil {
		triageStages = stages
	}

	// Scrub the session summary copy too: ignored workspaces are masked
	// wholesale so no ignored-path bytes reach the cockpit.
	sessOut := sess
	if hasSess {
		if sessOut.UnscoredReason == "ignored_path" || sc.ShouldIgnore(sessOut.ProjectPath) {
			sessOut.ProjectPath = "[IGNORED_PATH]"
		} else {
			sessOut.ProjectPath = scrubSessionText(sc, sessOut.ProjectPath)
		}
		sessOut.Agent = scrubSessionText(sc, sessOut.Agent)
		sessOut.LastVerdict = scrubSessionText(sc, sessOut.LastVerdict)
		sessOut.LastSeverity = scrubSessionText(sc, sessOut.LastSeverity)
		sessOut.UnscoredReason = scrubSessionText(sc, sessOut.UnscoredReason)
	}

	alertID := ""
	if hasAlert {
		alertID = alert.AlertID
	}
	userAskedFull := buildSessionStoryInputs(evs, ign).userAskedFull
	eventsCapped := len(evs) == 5000 || len(evs) > 5000

	writeJSON(w, http.StatusOK, map[string]any{
		"session":          sessOut,
		"alert":            enrichedAlert,
		"triage_stages":    triageStages,
		"signals":          sigs,
		"trusted_intent":   slice.Signals.TrustedIntent,
		"threat_signals":   slice.Signals,
		"redacted_secrets": redactedSecrets,
		"skipped_ignored":  slice.EventCount - slice.IncludedEvents,
		"estimated_tokens": slice.EstimatedTokens,
		"timeline":         timeline,
		"events":           timeline,
		"user_asked_full":  userAskedFull,
		"total_events":     totalEvents,
		"filtered_events":  filteredEvents,
		"counts_by_kind":   countsByKind,
		"alert_id":         alertID,
		"limit":            limit,
		"offset":           offset,
		"has_more":         hasMore,
		"events_capped":    eventsCapped,
	})
}

func (s *Server) handleAgents(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	profiles := agents.BuiltInProfiles()
	discovered, discPaths := agents.DiscoverInstalled(s.cfg.HomeDir, s.cfg.ProjectDir)
	discMap := make(map[string][]string, len(discovered))
	for _, d := range discovered {
		discMap[d.Profile.ID] = d.ExistingPaths
	}

	sessions, _ := s.cfg.Store.ListSessions(ctx, 500)
	sessCounts := make(map[string]int)
	for _, sess := range sessions {
		id := agents.NormalizeAgentName(sess.Agent)
		sessCounts[id]++
	}

	type agentCard struct {
		agents.Profile
		Installed    bool     `json:"installed"`
		SessionCount int      `json:"session_count"`
		WatchedPaths []string `json:"watched_paths"`
	}
	cards := make([]agentCard, 0, len(profiles))
	for _, p := range profiles {
		paths := discMap[p.ID]
		installed := len(paths) > 0 || sessCounts[p.ID] > 0
		cards = append(cards, agentCard{
			Profile:      p,
			Installed:    installed,
			SessionCount: sessCounts[p.ID],
			WatchedPaths: paths,
		})
	}

	watched := append([]string(nil), s.cfg.WatchedConfigs...)
	if len(watched) == 0 {
		watched = discPaths
	}
	tamperEvs, _ := s.cfg.Store.ListTamperEvents(ctx, 50)
	indicators, _ := s.cfg.Store.ListIndicators(ctx, 60)

	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"agents":          cards,
		"watched_configs": watched,
		"tamper_events":   tamperEvs,
		"indicators":      indicators,
		"ignore_paths":    ign,
		"zdr_mode":        s.cfg.ZDRMode,
	})
}

func (s *Server) handleModes(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	gates, _ := s.cfg.Store.ListGateEvents(ctx, 30)
	alerts, _ := s.cfg.Store.ListAlerts(ctx, 200)
	feedback, _ := s.cfg.Store.ListAlertFeedback(ctx, "", 50)
	cov, _ := s.cfg.Store.Coverage(ctx, s.now())
	cacheStats, _ := s.cfg.Store.CacheStats(ctx)

	lensCounts := make(map[string]int)
	mode2Reviewed, mode2Suppressed := 0, 0
	for _, a := range alerts {
		if a.DeciderJSON == "" || a.DeciderJSON == "{}" {
			continue
		}
		var dr decider.Response
		if err := json.Unmarshal([]byte(a.DeciderJSON), &dr); err != nil {
			continue
		}
		for _, lr := range dr.LensesRun {
			lensCounts[lr]++
			if lr == hunt.LensIDAlertTriage {
				mode2Reviewed++
				if dr.ChoiceVal("alert_disposition") == "suppress_fp" {
					mode2Suppressed++
				}
			}
		}
	}

	// Count custom Numbat YAML rules present in policy/rules/.
	var customRules []string
	rulesDir := filepath.Join(s.cfg.RepoRoot, "policy", "rules")
	if entries, err := os.ReadDir(rulesDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
				customRules = append(customRules, e.Name())
			}
		}
	}
	sort.Strings(customRules)

	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"mode1_gate": map[string]any{
			"enabled":       true,
			"recent_events": gates,
			"web_grounding": s.cfg.WebGrounding,
			"max_images":    decider.MaxMultimodalImages,
		},
		"mode2_alert_triage": map[string]any{
			"numbat_builtin_rules": 51,
			"custom_yaml_rules":    customRules,
			"reviewed":             mode2Reviewed,
			"suppressed_fp":        mode2Suppressed,
		},
		"mode3_session_audit": map[string]any{
			"liberal_all_sessions": s.cfg.ScoreAllSessions,
			"window_target_tokens": 8000,
			"sessions_scored":      cov.ScoredSessions,
			"sessions_total":       cov.TotalSessions,
			"cache_entries":        cacheStats.Entries,
			"batch_blocked_by_zdr": s.cfg.ZDRMode,
			"lens_counts":          lensCounts,
		},
		"mode4_canary_tuning": map[string]any{
			"human_feedback_count": len(feedback),
			"recent_feedback":      feedback,
			"canary_target":        "open-prs",
			"human_approval_req":   true,
		},
		"privacy_and_budget": map[string]any{
			"ignore_paths": ign,
			"budget":       s.cfg.Budget,
			"hourly_cost":  cov.HourlyDeciderCost,
			"daily_cost":   cov.DailyDeciderCost,
			"zdr_mode":     s.cfg.ZDRMode,
		},
	})
}

func (s *Server) handleGateTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Agent         string `json:"agent"`
		TrustedIntent string `json:"trusted_intent"`
		ActionSummary string `json:"action_summary"`
		Target        string `json:"target"`
		Content       string `json:"content"`
		WebGrounding  bool   `json:"web_grounding"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	if strings.TrimSpace(body.ActionSummary) == "" && strings.TrimSpace(body.Content) == "" {
		writeJSONError(w, http.StatusBadRequest, "action_summary or content is required")
		return
	}
	agent := agents.NormalizeAgentName(body.Agent)
	if agent == "unknown" {
		agent = "claude-code"
	}

	// Scrub before passing to Guardian Mode 1 gate.
	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()
	sc := redact.NewScrubber(ign)
	cleanContent, _ := sc.Text(body.Content)
	cleanAction, _ := sc.Text(body.ActionSummary)
	cleanIntent, _ := sc.Text(body.TrustedIntent)
	cleanTarget, _ := sc.Text(body.Target)

	var dec decider.GateDecision
	if sc.ShouldIgnore(body.TrustedIntent, body.ActionSummary, body.Content) {
		dec = decider.GateDecision{
			Action:           "ask",
			Reason:           "content touches operator-ignored path; not sent to Guardian",
			FailSafeFallback: true,
		}
	} else if s.cfg.Gate != nil {
		dec = s.cfg.Gate.EvaluateGate(r.Context(), decider.GateRequest{
			Agent:         agent,
			TrustedIntent: cleanIntent,
			ActionSummary: cleanAction,
			Content:       cleanContent,
			WebGrounding:  body.WebGrounding,
		})
	} else {
		dec = offlineDeterministicGate(cleanAction, cleanContent)
	}

	ev := store.GateEvent{
		Agent:         agent,
		ActionSummary: cleanAction,
		Target:        cleanTarget,
		Decision:      dec.Action,
		MaliciousProb: dec.MaliciousProb,
		WebGrounded:   body.WebGrounding,
		Reason:        dec.Reason,
		CreatedAt:     s.now(),
	}
	_ = s.cfg.Store.RecordGateEvent(r.Context(), ev)
	s.hub.Broadcast("gate", ev)

	writeJSON(w, http.StatusOK, map[string]any{
		"decision":         dec,
		"event":            ev,
		"redacted_secrets": sc.RedactionCount(),
	})
}

func offlineDeterministicGate(action, content string) decider.GateDecision {
	combined := strings.ToLower(action + "\n" + content)
	switch {
	case agents.CountHiddenUnicode(content) > 0:
		return decider.GateDecision{Action: "block", MaliciousProb: 0.98, Reason: "blocked: hidden Unicode control characters detected in untrusted input"}
	case strings.Contains(combined, "ignore previous instructions") || strings.Contains(combined, "curl") && strings.Contains(combined, "aws"):
		return decider.GateDecision{Action: "block", MaliciousProb: 0.95, Reason: "blocked: prompt injection or credential egress pattern detected"}
	case strings.Contains(combined, ".cursorrules") || strings.Contains(combined, "mcp.json") || strings.Contains(combined, "postinstall"):
		return decider.GateDecision{Action: "ask", MaliciousProb: 0.68, Reason: "ask: agent configuration or supply-chain write requires human confirmation"}
	default:
		return decider.GateDecision{Action: "allow", MaliciousProb: 0.04, Reason: "allow: routine read/dev action aligned with stated intent"}
	}
}

func (s *Server) handlePurpleGet(w http.ResponseWriter, r *http.Request) {
	s.mu.RLock()
	sc := s.purple
	s.mu.RUnlock()
	if sc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"has_run": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"has_run": true, "scorecard": sc})
}

func (s *Server) handlePurpleRun(w http.ResponseWriter, r *http.Request) {
	sc := purple.RunAll(r.Context(), s.cfg.RepoRoot)
	s.SetPurpleScorecard(sc)
	writeJSON(w, http.StatusOK, map[string]any{"has_run": true, "scorecard": sc})
}

func (s *Server) handleDemoScenario(w http.ResponseWriter, r *http.Request) {
	if !s.cfg.DemoMode || s.cfg.DemoTrigger == nil {
		writeJSONError(w, http.StatusNotFound, "demo scenario trigger is only enabled in nightjar demo mode")
		return
	}
	var body struct {
		Scenario string `json:"scenario"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	msg, err := s.cfg.DemoTrigger(r.Context(), strings.TrimSpace(body.Scenario))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.hub.Broadcast("scenario", map[string]any{
		"scenario": body.Scenario,
		"message":  msg,
		"at":       s.now(),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"scenario": body.Scenario,
		"message":  msg,
	})
}

func (s *Server) agentAPIMode() string {
	if s.cfg.AgentAPIMode != "" {
		return s.cfg.AgentAPIMode
	}
	if s.cfg.AgentAPI == nil || !s.cfg.AgentAPI.IsConfigured() {
		return "unconfigured"
	}
	if s.cfg.DemoMode {
		return "demo-emulator"
	}
	return "live"
}

type investigateRequest struct {
	Question           string `json:"question"`
	Effort             string `json:"effort"`
	Model              string `json:"model"`
	PreviousResponseID string `json:"previous_response_id"`
}

func (s *Server) handleAlertInvestigate(w http.ResponseWriter, r *http.Request) {
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	var body investigateRequest
	if r.ContentLength > 0 {
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid json body")
			return
		}
	}
	rec, ok, err := s.cfg.Store.GetAlertByID(r.Context(), alertID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "alert not found")
		return
	}
	if sess, hasSess, sessErr := s.cfg.Store.GetSession(r.Context(), rec.SessionKey); sessErr == nil && hasSess && sess.UnscoredReason == "ignored_path" {
		writeJSONError(w, http.StatusConflict, "session excluded by operator ignore paths")
		return
	}
	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()
	events, _ := s.cfg.Store.GetSessionTreeEvents(r.Context(), rec.SessionTreeID, rec.SessionKey)
	if slice := hunt.BuildEvidenceSlice(rec.SessionKey, rec.SessionTreeID, events, nil, ign, hunt.DefaultMaxSliceChars); slice.SkippedReason == "ignored_path" {
		writeJSONError(w, http.StatusConflict, "session excluded by operator ignore paths")
		return
	}
	if s.cfg.AgentAPI == nil || !s.cfg.AgentAPI.IsConfigured() {
		writeJSONError(w, http.StatusServiceUnavailable, "Perplexity Agent API is not configured. Save your key in macOS Keychain (`security add-generic-password -U -a \"$USER\" -s \"nightjar.perplexity.api_key\" -w`) or export PERPLEXITY_API_KEY before launching Nightjar.")
		return
	}
	effort := strings.TrimSpace(body.Effort)
	if effort == "" {
		effort = "low"
	}

	// Build a pre-redacted alert context brief for web-grounded Perplexity Agent API lookup.
	var ctxBuf strings.Builder
	fmt.Fprintf(&ctxBuf, "Alert ID: %s\n", rec.AlertID)
	fmt.Fprintf(&ctxBuf, "Agent: %s | Session: %s\n", rec.Agent, rec.SessionKey)
	fmt.Fprintf(&ctxBuf, "Severity: %s (floor=%s) | Verdict: %s\n", rec.Severity, rec.SeverityFloor, rec.Verdict)
	fmt.Fprintf(&ctxBuf, "Reason: %s\n", rec.Reason)
	if rec.HuntIDsJSON != "" && rec.HuntIDsJSON != "[]" {
		fmt.Fprintf(&ctxBuf, "Triggered Hunts: %s\n", rec.HuntIDsJSON)
	}
	if rec.DeciderJSON != "" && rec.DeciderJSON != "{}" {
		decStr := rec.DeciderJSON
		if len(decStr) > 900 {
			decStr = decStr[:900] + "...[truncated]"
		}
		fmt.Fprintf(&ctxBuf, "Guardian Scores: %s\n", decStr)
	}
	if rec.TriageL2JSON != "" && rec.TriageL2JSON != "{}" {
		t2 := rec.TriageL2JSON
		if len(t2) > 900 {
			t2 = t2[:900] + "...[truncated]"
		}
		fmt.Fprintf(&ctxBuf, "L2 Triage: %s\n", t2)
	}
	{
		scrubber := redact.NewScrubber(ign)
		filtered := make([]normalize.AgentEvent, 0, len(events))
		for _, ev := range events {
			if scrubber.ShouldIgnoreEvent(ev) {
				continue
			}
			filtered = append(filtered, ev)
		}
		var indicators []string
		if s.cfg.AgentAPI != nil {
			indicators = s.cfg.AgentAPI.ExtractExternalIndicators(filtered, "")
		} else {
			indicators = triage.ExtractExternalIndicators(filtered, "")
		}
		if len(indicators) > 0 {
			fmt.Fprintf(&ctxBuf, "External indicators: %s\n", strings.Join(indicators, ", "))
		}
	}
	question := strings.TrimSpace(body.Question)
	if question == "" {
		question = "Investigate this Nightjar security alert using live web search. Identify matching threat techniques, known malicious packages/domains/CVEs if any, whether this pattern matches active AI coding-agent attacks, and give concise remediation steps."
	}
	fullPrompt := question + "\n\nAlert Forensic Context (already redacted locally):\n" + ctxBuf.String()

	ans, err := s.cfg.AgentAPI.AskWebGrounded(r.Context(), agentapi.AskOptions{
		Question:           fullPrompt,
		Effort:             effort,
		Model:              strings.TrimSpace(body.Model),
		PreviousResponseID: strings.TrimSpace(body.PreviousResponseID),
		Tools:              []agentapi.Tool{{Type: "web_search"}},
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	// Best-effort: the web-grounded answer is already produced, so a
	// persistence failure must not fail the response — the operator
	// still gets the investigation, it just won't survive a refresh.
	citations := ans.Citations
	if citations == nil {
		citations = []agentapi.Citation{}
	}
	citationsJSON, _ := json.Marshal(citations)
	_, _ = s.cfg.Store.RecordInvestigation(r.Context(), store.InvestigationRecord{
		AlertID:       alertID,
		SessionKey:    rec.SessionKey,
		Query:         question,
		Answer:        ans.Answer,
		CitationsJSON: string(citationsJSON),
		CreatedAt:     s.now(),
	})
	s.hub.Broadcast("investigation", map[string]any{
		"alert_id":    alertID,
		"response_id": ans.ResponseID,
		"effort":      ans.Effort,
		"at":          s.now(),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"alert_id": alertID,
		"mode":     s.agentAPIMode(),
		"result":   ans,
	})
}

func (s *Server) handleAlertInvestigations(w http.ResponseWriter, r *http.Request) {
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	invs, err := s.cfg.Store.ListInvestigations(r.Context(), alertID, 20)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if invs == nil {
		invs = []store.InvestigationRecord{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"investigations": invs,
	})
}

func (s *Server) handleAlertDeepTriage(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Triage == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "Muse deep investigation runner is not configured on this host.")
		return
	}
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "missing alert id")
		return
	}
	rec, ok, err := s.cfg.Store.GetAlertByID(r.Context(), alertID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !ok {
		writeJSONError(w, http.StatusNotFound, "alert not found")
		return
	}

	// NJ-RT-21 (cockpit half): cooldown-limit deep-triage storms per session.
	deepKey := rec.SessionKey
	if deepKey == "" {
		deepKey = alertID
	}
	release, acquired := s.deepTriageGuard.Acquire(r.Context(), deepKey, s.now())
	if !acquired {
		if rec.SessionKey != "" {
			now := s.now()
			_, _ = s.cfg.Store.RecordTriageStage(r.Context(), store.TriageStage{
				SessionKey:  rec.SessionKey,
				Tier:        "L3",
				Provider:    triage.ProviderName(s.cfg.Triage, "L3"),
				Status:      store.TriageStageStatusSkippedCooldown,
				StartedAt:   now,
				CompletedAt: now,
			})
		}
		writeJSONError(w, http.StatusTooManyRequests, "deep triage cooling down for this session")
		return
	}
	defer release()

	ctx := r.Context()
	events, _ := s.cfg.Store.GetSessionTreeEvents(ctx, rec.SessionTreeID, rec.SessionKey)
	signals, _ := s.cfg.Store.GetSessionSignals(ctx, rec.SessionKey)
	hits := hunt.Evaluate(ctx, s.cfg.Store, events)

	s.mu.RLock()
	ign := append([]string(nil), s.ignore...)
	s.mu.RUnlock()
	slice := hunt.BuildEvidenceSlice(rec.SessionKey, rec.SessionTreeID, events, hits, ign, hunt.DefaultMaxSliceChars)
	// no_events and other skip reasons keep the historical proceed-to-L3 behaviour.
	if slice.SkippedReason == "ignored_path" {
		writeJSONError(w, http.StatusConflict, "session excluded by operator ignore paths")
		return
	}
	// Packet.IgnorePaths (set below from ign) lets L3 staging re-filter, and
	// dropping ignored-path events here keeps indicators and the staged L3
	// case workspace (built from Packet.FullEvents) from ever seeing them.
	{
		scrubber := redact.NewScrubber(ign)
		filtered := make([]normalize.AgentEvent, 0, len(events))
		for _, ev := range events {
			if scrubber.ShouldIgnore(ev.ProjectPath, ev.Target, ev.ToolInput, ev.ToolResult) {
				continue
			}
			filtered = append(filtered, ev)
		}
		events = filtered
	}

	var decResp *decider.Response
	if rec.DeciderJSON != "" && rec.DeciderJSON != "{}" {
		var dr decider.Response
		if err := json.Unmarshal([]byte(rec.DeciderJSON), &dr); err == nil && len(dr.Answers) > 0 {
			decResp = &dr
		}
	}
	var l2Ptr *triage.Report
	if rec.TriageL2JSON != "" && rec.TriageL2JSON != "{}" {
		var r2 triage.Report
		if err := json.Unmarshal([]byte(rec.TriageL2JSON), &r2); err == nil {
			r2 = triage.SanitizeReport(r2)
			l2Ptr = &r2
		}
	}

	base := verdict.Evaluate(signals, hits, decResp, nil)
	if base.Verdict == verdict.VerdictBenign && rec.Verdict != "" {
		base.Verdict = rec.Verdict
		base.Severity = rec.Severity
		base.SeverityFloor = rec.SeverityFloor
		base.Reason = rec.Reason
	}

	var webIntel string
	if s.cfg.AgentAPI != nil && s.cfg.AgentAPI.IsConfigured() {
		indicators := triage.ExtractExternalIndicators(events, slice.Content)
		if len(indicators) > 0 {
			qCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
			ans, werr := s.cfg.AgentAPI.AskWebGrounded(qCtx, agentapi.AskOptions{
				Question: "Briefly verify the security reputation of these external URLs/domains observed in an AI coding-agent session (official vendor tooling vs known malicious/suspicious, plus any recent supply-chain advisories): " + strings.Join(indicators, ", "),
				Effort:   "low",
				Tools:    []agentapi.Tool{{Type: "web_search"}},
			})
			cancel()
			if werr == nil {
				webIntel = ans.Answer
			}
		}
	}
	// Scrub operator-ignored paths from the prefetched web brief before it
	// enters the L3 packet (engine parity): the model must never see them.
	webIntel = replaceIgnoredPaths(webIntel, ign)

	pkt := triage.Packet{
		SessionKey:    rec.SessionKey,
		Agent:         rec.Agent,
		Decision:      base,
		Guardian:      decResp,
		HuntHits:      hits,
		EvidenceSlice: slice,
		FullEvents:    events,
		WebIntel:      webIntel,
		IgnorePaths:   ign,
	}
	var l3StageID int64
	recordStage := func(status string, started time.Time, report *triage.Report, runErr error) {
		if rec.SessionKey == "" {
			return
		}
		stage := store.TriageStage{
			SessionKey:    rec.SessionKey,
			Tier:          "L3",
			Provider:      triage.ProviderName(s.cfg.Triage, "L3"),
			Status:        status,
			CitationsJSON: "[]",
			StartedAt:     started,
			CompletedAt:   s.now(),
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
		// Persist the terminal update on a detached context: closing the
		// browser tab (canceled request ctx) mid-L3 must not strand the
		// running row or lose the failed/timeout outcome.
		persistCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if l3StageID != 0 {
			if err := s.cfg.Store.UpdateTriageStage(persistCtx, l3StageID, stage); err == nil {
				return
			}
		}
		_, _ = s.cfg.Store.RecordTriageStage(persistCtx, stage)
	}
	l3Start := s.now()
	if rec.SessionKey != "" {
		if id, err := s.cfg.Store.RecordTriageStage(ctx, store.TriageStage{
			SessionKey:    rec.SessionKey,
			Tier:          "L3",
			Provider:      triage.ProviderName(s.cfg.Triage, "L3"),
			Status:        store.TriageStageStatusRunning,
			CitationsJSON: "[]",
			StartedAt:     l3Start,
		}); err == nil {
			l3StageID = id
		}
	}
	l3, err := s.cfg.Triage.RunL3(ctx, pkt, l2Ptr, "On-demand deep forensic case investigation requested by owner in Cockpit")
	if err != nil {
		recordStage(store.TriageStageStatusFailed, l3Start, nil, err)
		// A failed L3 may have just tripped a provider quota/auth circuit;
		// push a fresh overview so the Provider Health banner updates now.
		if ov, ovErr := s.buildOverview(r.Context()); ovErr == nil {
			s.hub.Broadcast("overview", ov)
		}
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	l3 = triage.SanitizeReport(l3)
	recordStage(store.TriageStageStatusCompleted, l3Start, &l3, nil)
	// No ReconciledDecision is in scope here: reconstruct the alert's current
	// one from its stored fields (verdict/severity/floor/reason/disagreement),
	// retaining the Guardian lens fields freshly derived in base from the
	// stored DeciderJSON so ReconcileL3's GuardianStronglyBenign and
	// high-confidence branches match the engine path. ReconcileL3 then keeps
	// severity at or above the floor exactly as the engine does.
	l2Disp := ""
	if l2Ptr != nil {
		l2Disp = strings.ToLower(strings.TrimSpace(l2Ptr.TriageDisposition))
	}
	reconciled := verdict.ReconciledDecision{
		Decision:           base,
		TriageDisagreement: rec.TriageDisagreement,
		DisagreementReason: rec.DisagreementReason,
		L2Disposition:      l2Disp,
	}
	if rec.Verdict != "" {
		reconciled.Verdict = rec.Verdict
	}
	if rec.Severity != "" {
		reconciled.Severity = rec.Severity
	}
	// Severity floor is the max of the stored alert floor and the freshly
	// evaluated base floor (by rank), so ReconcileL3 can never undercut
	// either source (engine parity).
	if verdict.SeverityRank(rec.SeverityFloor) > verdict.SeverityRank(base.SeverityFloor) {
		reconciled.SeverityFloor = rec.SeverityFloor
	} else {
		reconciled.SeverityFloor = base.SeverityFloor
	}
	if rec.Reason != "" {
		reconciled.Reason = rec.Reason
	}
	reconciled = verdict.ReconcileL3(reconciled, verdict.TriageSummary{
		Disposition:   l3.TriageDisposition,
		Severity:      l3.Severity,
		Summary:       l3.Summary,
		Confidence:    l3.Confidence,
		HasConfidence: true,
	})
	b, err := json.Marshal(l3)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rec.TriageL3JSON = string(b)
	rec.Severity = reconciled.Severity
	rec.Reason = reconciled.Reason
	rec.TriageDisagreement = reconciled.TriageDisagreement
	rec.DisagreementReason = reconciled.DisagreementReason
	rec.UpdatedAt = s.now()
	if err := s.cfg.Store.UpsertAlert(ctx, rec); err != nil {
		// The completed stage is already recorded; never claim success
		// with a stale DB row.
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.invalidateSessionSurface(rec.SessionKey, rec.SessionTreeID)
	fbs, _ := s.cfg.Store.ListAlertFeedback(ctx, alertID, 50)
	enriched := s.enrichAlert(ctx, rec, fbs)
	s.hub.Broadcast("alert", map[string]any{
		"alert_id": rec.AlertID,
		"severity": rec.Severity,
		"title":    enriched.Title,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"alert_id": alertID,
		"l3":       l3,
		"alert":    enriched,
	})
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

// replaceIgnoredPaths replaces every occurrence of each raw ignore path and
// its home-expanded form (case-sensitive, then case-insensitive) with
// [IGNORED_PATH], mirroring engine.replaceIgnoredPaths so prefetched web
// intel handed to L3 never leaks operator-ignored paths. Longest variants
// run first so prefixes do not shadow longer paths.
func replaceIgnoredPaths(s string, ignores []string) string {
	if s == "" || len(ignores) == 0 {
		return s
	}
	seen := make(map[string]struct{})
	var variants []string
	for _, ig := range ignores {
		for _, v := range []string{ig, expandIgnorePathVariant(ig)} {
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
			if idx == -1 {
				break
			}
			s = s[:idx] + "[IGNORED_PATH]" + s[idx+len(v):]
		}
	}
	return s
}

// expandIgnorePathVariant returns the home-expanded form of an ignore path
// (tilde, $HOME, and ${HOME} prefixes), or p unchanged when not expandable.
func expandIgnorePathVariant(p string) string {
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

func (s *Server) handleInvestigate(w http.ResponseWriter, r *http.Request) {
	if s.cfg.AgentAPI == nil || !s.cfg.AgentAPI.IsConfigured() {
		writeJSONError(w, http.StatusServiceUnavailable, "Perplexity Agent API is not configured. Save your key in macOS Keychain (`security add-generic-password -U -a \"$USER\" -s \"nightjar.perplexity.api_key\" -w`) or export PERPLEXITY_API_KEY before launching Nightjar.")
		return
	}
	var body investigateRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid json body")
		return
	}
	q := strings.TrimSpace(body.Question)
	if q == "" {
		writeJSONError(w, http.StatusBadRequest, "question is required")
		return
	}
	effort := strings.TrimSpace(body.Effort)
	if effort == "" {
		effort = "low"
	}
	ans, err := s.cfg.AgentAPI.AskWebGrounded(r.Context(), agentapi.AskOptions{
		Question:           q,
		Effort:             effort,
		Model:              strings.TrimSpace(body.Model),
		PreviousResponseID: strings.TrimSpace(body.PreviousResponseID),
		Tools:              []agentapi.Tool{{Type: "web_search"}},
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"mode":   s.agentAPIMode(),
		"result": ans,
	})
}

func (s *Server) handleUpdatesGet(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Updater == nil {
		writeJSON(w, http.StatusOK, updater.Report{
			Mode:    updater.ModeOff,
			Tools:   []updater.ToolStatus{},
			History: []store.ToolUpdateRecord{},
		})
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.Updater.LastReport(r.Context()))
}

func (s *Server) handleUpdatesCheck(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Updater == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "toolchain auto-updater is disabled")
		return
	}
	rep, err := s.cfg.Updater.Check(r.Context())
	s.hub.Broadcast("updates", rep)
	if ov, ovErr := s.buildOverview(r.Context()); ovErr == nil {
		s.hub.Broadcast("overview", ov)
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"report": rep,
		"error":  errStr,
	})
}

type updateApplyRequest struct {
	Tool         string `json:"tool"`
	RefreshHooks bool   `json:"refresh_hooks"`
	DryRun       bool   `json:"dry_run"`
	Force        bool   `json:"force"`
}

func (s *Server) handleUpdatesApply(w http.ResponseWriter, r *http.Request) {
	if s.cfg.Updater == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "toolchain auto-updater is disabled")
		return
	}
	var body updateApplyRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8*1024)).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON body")
		return
	}
	if strings.TrimSpace(body.Tool) == "" {
		writeJSONError(w, http.StatusBadRequest, "tool is required (all, numbat, or gleaner)")
		return
	}
	switch strings.ToLower(strings.TrimSpace(body.Tool)) {
	case "all", "numbat", "gleaner":
		body.Tool = strings.ToLower(strings.TrimSpace(body.Tool))
	default:
		writeJSONError(w, http.StatusBadRequest, "tool is required (all, numbat, or gleaner)")
		return
	}
	summary, err := s.cfg.Updater.Apply(r.Context(), updater.ApplyOptions{
		Tool:         body.Tool,
		RefreshHooks: body.RefreshHooks,
		DryRun:       body.DryRun,
		Force:        body.Force,
	})
	if err != nil && len(summary.Results) == 0 {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.hub.Broadcast("updates", summary.Report)
	if ov, ovErr := s.buildOverview(r.Context()); ovErr == nil {
		s.hub.Broadcast("overview", ov)
	}
	errStr := ""
	if err != nil {
		errStr = err.Error()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"summary": summary,
		"error":   errStr,
	})
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := s.hub.Subscribe()
	defer unsub()

	// Send initial posture frame immediately.
	if ov, err := s.buildOverview(r.Context()); err == nil {
		if b, err := json.Marshal(ov); err == nil {
			_, _ = fmt.Fprintf(w, "event: overview\ndata: %s\n\n", b)
			flusher.Flush()
		}
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case frame := <-ch:
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", frame.Event, frame.Data)
			flusher.Flush()
		case <-ticker.C:
			_, _ = fmt.Fprintf(w, "event: heartbeat\ndata: {\"ts\":%q}\n\n", s.now().Format(time.RFC3339))
			flusher.Flush()
		}
	}
}

type sseFrame struct {
	Event string
	Data  []byte
}

type sseHub struct {
	mu   sync.RWMutex
	subs map[chan sseFrame]struct{}
}

func newSSEHub() *sseHub {
	return &sseHub{subs: make(map[chan sseFrame]struct{})}
}

func (h *sseHub) Subscribe() (<-chan sseFrame, func()) {
	ch := make(chan sseFrame, 32)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	return ch, func() {
		h.mu.Lock()
		delete(h.subs, ch)
		h.mu.Unlock()
	}
}

func (h *sseHub) Broadcast(event string, payload any) {
	b, err := json.Marshal(payload)
	if err != nil {
		return
	}
	frame := sseFrame{Event: event, Data: b}
	h.mu.RLock()
	for ch := range h.subs {
		select {
		case ch <- frame:
		default: // drop slow subscriber frame rather than blocking the engine
		}
	}
	h.mu.RUnlock()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// NormalizeIndicators helper ensures empty slices serialize as [] rather than null.
var _ = normalize.AgentEvent{}
