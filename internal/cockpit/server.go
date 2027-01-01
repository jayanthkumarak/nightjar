// Package cockpit implements Nightjar's decoupled loopback JSON + SSE API and
// embedded zero-dependency HTML Cockpit (Prong 1 local UI and Tern Luau plugin
// backend; cleanly replaceable behind the same AlertSink + read API seam in Prong 2).
package cockpit

import (
	"bytes"
	"compress/gzip"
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
	"sync/atomic"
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
	"github.com/jayanthkumarak/nightjar/internal/threatintel"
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
	ThreatIntel      *threatintel.Service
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
	// Explainer surface (scrubbed, ignore-path filtered via story inputs).
	allPrompts        []string
	writtenPaths      []string
	triggerKind       string
	triggerMCPServer  string
	triggerMCPTool    string
	hasReadOnlyOnly   bool
	hasHookDisableCmd bool
	hasExternalUpload bool
	hasCredFileRead   bool
	triggerCandidates []alertTriggerCandidate
	// Threat-signal surface computed via hunt.ExtractThreatSignals so the
	// session-detail handler can reuse this cache instead of rebuilding an
	// evidence slice (and its formatted content) on every click.
	threatSignals   hunt.ThreatSignals
	keptCount       int
	ignoredCount    int
	estimatedTokens int
}

const (
	sessionSurfaceCacheTTL = 5 * time.Minute
	maxSurfaceCacheEntries = 2048
	overviewCacheTTL       = 2 * time.Second
	discoveredCacheTTL     = 30 * time.Second
	customRulesCacheTTL    = 30 * time.Second
)

// surfaceCall is one in-flight session-surface computation shared by all
// concurrent callers for the same session key (single-flight).
type surfaceCall struct {
	done   chan struct{}
	result sessionSurfaceSummary
	err    error
	wg     sync.WaitGroup
}

// Embedded cockpit UI, read and pre-compressed exactly once per process.
var (
	uiIndexOnce sync.Once
	uiIndexRaw  []byte
	uiIndexGzip []byte
	uiIndexETag string
	uiIndexErr  error
)

func loadUIIndex() {
	uiIndexOnce.Do(func() {
		data, err := uiFS.ReadFile("ui/index.html")
		if err != nil {
			uiIndexErr = err
			return
		}
		uiIndexRaw = data
		sum := sha256.Sum256(data)
		uiIndexETag = "\"" + hex.EncodeToString(sum[:8]) + "\""
		var buf bytes.Buffer
		gw, gerr := gzip.NewWriterLevel(&buf, gzip.BestSpeed)
		if gerr != nil {
			uiIndexErr = gerr
			return
		}
		if _, werr := gw.Write(data); werr != nil {
			uiIndexErr = werr
			return
		}
		if cerr := gw.Close(); cerr != nil {
			uiIndexErr = cerr
			return
		}
		uiIndexGzip = buf.Bytes()
	})
}

// Server serves the loopback JSON API, real-time SSE feed, and embedded HTML UI.
type Server struct {
	cfg                  Config
	now                  func() time.Time
	mux                  *http.ServeMux
	hub                  *sseHub
	csrfToken            string
	mu                   sync.RWMutex
	purple               *purple.Scorecard
	ignore               []string
	ignoreGen            uint64
	surfaceGen           uint64
	surfaceCache         map[string]sessionSurfaceSummary
	surfaceInflight      map[string]*surfaceCall
	iocInflight          map[string]*iocCall
	iocLive              int32
	deepTriageGuard      *triage.CooldownGuard
	tiSvc                *threatintel.Service
	overviewCache        OverviewResponse
	overviewValid        bool
	overviewExpiresAt    time.Time
	overviewGen          uint64
	discoveredCache      []agents.DiscoveredAgent
	discoveredPaths      []string
	discoveredValid      bool
	discoveredExpiresAt  time.Time
	discoveredGen        uint64
	customRulesCache     []string
	customRulesValid     bool
	customRulesExpiresAt time.Time
	customRulesGen       uint64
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
	explicitHomeDir := cfg.HomeDir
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

	loadUIIndex()
	tiSvc := cfg.ThreatIntel
	if tiSvc == nil {
		// Fallback honours an explicit HomeDir's config.yaml (including
		// threat_intel.enabled: false); with no explicit home (unit
		// tests) use the keyless default without reading the user's
		// real ~/.nightjar/config.yaml.
		tiSvc = threatintel.NewService(fallbackThreatIntelConfig(explicitHomeDir), cfg.Store)
		cfg.ThreatIntel = tiSvc
	}
	s := &Server{
		cfg:             cfg,
		now:             nowFn,
		mux:             http.NewServeMux(),
		hub:             newSSEHub(),
		csrfToken:       csrfToken,
		ignore:          append([]string(nil), cfg.IgnorePaths...),
		surfaceCache:    make(map[string]sessionSurfaceSummary),
		surfaceInflight: make(map[string]*surfaceCall),
		iocInflight:     make(map[string]*iocCall),
		deepTriageGuard: triage.NewCooldownGuard(5*time.Minute, 2),
		tiSvc:           tiSvc,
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

// fallbackThreatIntelConfig builds the default threat-intel config for
// servers constructed without an explicit service. An explicit home
// directory is honoured via LoadConfigFromDefault (respecting
// enabled: false in config.yaml); an empty home (unit tests) yields the
// disabled-keychain DefaultConfig so tests never read the user's real
// ~/.nightjar/config.yaml unexpectedly.
func fallbackThreatIntelConfig(homeDir string) threatintel.Config {
	if strings.TrimSpace(homeDir) != "" {
		return threatintel.LoadConfigFromDefault(homeDir)
	}
	return threatintel.DefaultConfig()
}

// iocCall is one in-flight live IOC check shared by concurrent callers
// for the same alert (single-flight).
type iocCall struct {
	finished bool
	summary  threatintel.EnrichmentSummary
}

// threatIntelService returns the IOC reputation service, lazily building
// the keyless default when the server was constructed without one (or
// without going through New).
func (s *Server) threatIntelService() *threatintel.Service {
	s.mu.RLock()
	svc := s.tiSvc
	if svc == nil {
		svc = s.cfg.ThreatIntel
	}
	s.mu.RUnlock()
	if svc != nil {
		return svc
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.tiSvc == nil {
		if s.cfg.ThreatIntel != nil {
			s.tiSvc = s.cfg.ThreatIntel
		} else if s.cfg.Store != nil {
			s.tiSvc = threatintel.NewService(fallbackThreatIntelConfig(s.cfg.HomeDir), s.cfg.Store)
			s.cfg.ThreatIntel = s.tiSvc
		}
	}
	return s.tiSvc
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
	if sessionKey == "" && sessionTreeID == "" {
		return
	}
	k := sessionKey + "\x00" + sessionTreeID
	s.mu.Lock()
	defer s.mu.Unlock()
	// Bump the generation so any leader still computing under the old
	// generation cannot store its (now stale) result, and drop matching
	// in-flight entries so post-invalidation callers start fresh instead
	// of joining a pre-invalidation computation.
	s.surfaceGen++
	delete(s.surfaceCache, k)
	if s.surfaceCache != nil {
		for key := range s.surfaceCache {
			if key == k || (sessionKey != "" && strings.HasPrefix(key, sessionKey+"\x00")) ||
				(sessionTreeID != "" && (strings.HasSuffix(key, "\x00"+sessionTreeID) || strings.Contains(key, "\x00"+sessionTreeID+"\x00"))) {
				delete(s.surfaceCache, key)
			}
		}
	}
	for key := range s.surfaceInflight {
		if key == k || (sessionKey != "" && strings.HasPrefix(key, sessionKey+"\x00")) ||
			(sessionTreeID != "" && (strings.HasSuffix(key, "\x00"+sessionTreeID) || strings.Contains(key, "\x00"+sessionTreeID+"\x00"))) {
			delete(s.surfaceInflight, key)
		}
	}
}

// invalidateAllSurfaces drops every cached/in-flight session surface and
// bumps the surface generation so in-progress leaders cannot repopulate
// stale entries.
func (s *Server) invalidateAllSurfaces() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.surfaceGen++
	clear(s.surfaceCache)
	clear(s.surfaceInflight)
}

func (s *Server) invalidateOverviewCache() {
	s.mu.Lock()
	s.overviewValid = false
	s.overviewGen++
	s.mu.Unlock()
}

func (s *Server) invalidateDiscoveredCache() {
	s.mu.Lock()
	s.discoveredValid = false
	s.discoveredGen++
	s.mu.Unlock()
}

func (s *Server) invalidateCustomRulesCache() {
	s.mu.Lock()
	s.customRulesValid = false
	s.customRulesGen++
	s.mu.Unlock()
}

// invalidateSessionSurfaceForAlert drops the cached surface for the session
// behind alertID (one indexed lookup; backfill paths are user-triggered).
func (s *Server) invalidateSessionSurfaceForAlert(ctx context.Context, alertID string) {
	if alertID == "" || s.cfg.Store == nil {
		return
	}
	if rec, ok, err := s.cfg.Store.GetAlertByID(ctx, alertID); err == nil && ok {
		s.invalidateSessionSurface(rec.SessionKey, rec.SessionTreeID)
	}
}

// discoveredInstalled returns the cached host-agent discovery scan (30s TTL),
// avoiding dozens of os.Stat syscalls on every overview/agents/brief/SSE hit.
func (s *Server) discoveredInstalled() ([]agents.DiscoveredAgent, []string) {
	now := s.now()
	s.mu.RLock()
	if s.discoveredValid && now.Before(s.discoveredExpiresAt) {
		d, p := s.discoveredCache, s.discoveredPaths
		s.mu.RUnlock()
		return d, p
	}
	gen := s.discoveredGen
	s.mu.RUnlock()
	d, p := agents.DiscoverInstalled(s.cfg.HomeDir, s.cfg.ProjectDir)
	s.mu.Lock()
	if s.discoveredGen == gen {
		s.discoveredCache, s.discoveredPaths = d, p
		s.discoveredValid = true
		s.discoveredExpiresAt = s.now().Add(discoveredCacheTTL)
	}
	s.mu.Unlock()
	return d, p
}

// customRuleNames returns the cached sorted custom policy rule filenames.
func (s *Server) customRuleNames() []string {
	now := s.now()
	s.mu.RLock()
	if s.customRulesValid && now.Before(s.customRulesExpiresAt) {
		r := s.customRulesCache
		s.mu.RUnlock()
		return r
	}
	gen := s.customRulesGen
	s.mu.RUnlock()
	var names []string
	rulesDir := filepath.Join(s.cfg.RepoRoot, "policy", "rules")
	if entries, err := os.ReadDir(rulesDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() && (strings.HasSuffix(e.Name(), ".yaml") || strings.HasSuffix(e.Name(), ".yml")) {
				names = append(names, e.Name())
			}
		}
	}
	sort.Strings(names)
	s.mu.Lock()
	if s.customRulesGen == gen {
		s.customRulesCache = names
		s.customRulesValid = true
		s.customRulesExpiresAt = s.now().Add(customRulesCacheTTL)
	}
	s.mu.Unlock()
	return names
}

// SetPurpleScorecard seeds the cached purple-team scorecard (for example on demo startup).
func (s *Server) SetPurpleScorecard(sc purple.Scorecard) {
	s.mu.Lock()
	cp := sc
	s.purple = &cp
	s.overviewValid = false
	s.overviewGen++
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
		h.srv.invalidateOverviewCache()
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
		// Gzip JSON/text API responses when the client accepts it. NEVER
		// wrap the SSE stream (/api/events needs http.Flusher + immediate
		// frames) or GET / (handleIndex serves pre-compressed bytes), and
		// never wrap HEAD (preserves the handler-computed Content-Length).
		if strings.HasPrefix(r.URL.Path, "/api/") && r.URL.Path != "/api/events" &&
			r.Method != http.MethodHead && acceptsGzip(r) {
			grw := gzipResponseWriterPool.Get().(*gzipResponseWriter)
			grw.ResponseWriter = w
			grw.isHead = r.Method == http.MethodHead
			grw.status = 0
			grw.headerWritten = false
			grw.passthroughWritten = false
			grw.started = false
			s.mux.ServeHTTP(grw, r)
			if grw.started {
				_ = grw.gz.Close()
			} else if grw.headerWritten && grw.status != 0 && !grw.passthroughWritten {
				w.WriteHeader(grw.status)
			}
			grw.ResponseWriter = nil
			gzipResponseWriterPool.Put(grw)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

var gzipWriterPool = sync.Pool{
	New: func() any {
		gw, _ := gzip.NewWriterLevel(io.Discard, gzip.BestSpeed)
		return gw
	},
}

// acceptsGzip reports whether the request's Accept-Encoding grants gzip:
// an exact (case-insensitive) "gzip" token, or "*" when gzip is not
// explicitly refused, with no q=0 refusal for gzip itself. Substrings
// such as "xgzip" do not count.
func acceptsGzip(r *http.Request) bool {
	sawGzipRefused := false
	sawWildcard := false
	for _, header := range r.Header.Values("Accept-Encoding") {
		for _, part := range strings.Split(header, ",") {
			fields := strings.Split(part, ";")
			token := strings.ToLower(strings.TrimSpace(fields[0]))
			if token != "gzip" && token != "*" {
				continue
			}
			q := 1.0
			for _, param := range fields[1:] {
				kv := strings.SplitN(strings.TrimSpace(param), "=", 2)
				if len(kv) == 2 && strings.EqualFold(strings.TrimSpace(kv[0]), "q") {
					if v, err := strconv.ParseFloat(strings.TrimSpace(kv[1]), 64); err == nil {
						q = v
					}
				}
			}
			if token == "gzip" {
				if q == 0 {
					sawGzipRefused = true
					continue
				}
				return true
			}
			if q != 0 {
				sawWildcard = true
			}
		}
	}
	return sawWildcard && !sawGzipRefused
}

type gzipResponseWriter struct {
	http.ResponseWriter
	gz                 *gzip.Writer
	isHead             bool
	status             int
	headerWritten      bool
	passthroughWritten bool
	started            bool
}

// Unwrap exposes the underlying writer so http.NewResponseController
// (and middleware that probes for Flusher/Hijacker/etc.) works cleanly.
func (g *gzipResponseWriter) Unwrap() http.ResponseWriter { return g.ResponseWriter }

var gzipResponseWriterPool = sync.Pool{
	New: func() any {
		return &gzipResponseWriter{gz: gzipWriterPool.Get().(*gzip.Writer)}
	},
}

func (g *gzipResponseWriter) WriteHeader(code int) {
	if g.headerWritten {
		return
	}
	g.headerWritten = true
	g.status = code
}

func (g *gzipResponseWriter) Write(b []byte) (int, error) {
	if !g.started {
		status := g.status
		if status == 0 {
			status = http.StatusOK
			g.status = status
			g.headerWritten = true
		}
		if g.isHead || status == http.StatusNoContent || status == http.StatusNotModified {
			if !g.passthroughWritten {
				g.ResponseWriter.WriteHeader(status)
				g.passthroughWritten = true
			}
			g.started = false
			if g.isHead {
				return len(b), nil
			}
			return g.ResponseWriter.Write(b)
		}
		h := g.ResponseWriter.Header()
		h.Add("Vary", "Accept-Encoding")
		h.Set("Content-Encoding", "gzip")
		h.Del("Content-Length")
		g.ResponseWriter.WriteHeader(status)
		g.gz.Reset(g.ResponseWriter)
		g.started = true
	}
	return g.gz.Write(b)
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
	s.mux.HandleFunc("GET /api/threat-intel/status", s.handleThreatIntelStatus)
	s.mux.HandleFunc("GET /api/alerts/{id}/iocs", s.handleAlertIOCs(cacheOnlyForIOCs))
	s.mux.HandleFunc("POST /api/alerts/{id}/ioc-check", s.handleAlertIOCs(liveForIOCs))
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
	loadUIIndex()
	if uiIndexErr != nil || uiIndexRaw == nil {
		writeJSONError(w, http.StatusInternalServerError, "embedded cockpit UI missing")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("ETag", uiIndexETag)
	// no-cache forces revalidation: browsers revalidate with
	// If-None-Match and get an instant 304, while new builds are picked
	// up immediately after a restart changes the ETag.
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Add("Vary", "Accept-Encoding")
	if strings.TrimSpace(r.Header.Get("If-None-Match")) == uiIndexETag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	if acceptsGzip(r) && uiIndexGzip != nil {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", strconv.Itoa(len(uiIndexGzip)))
		w.WriteHeader(http.StatusOK)
		if r.Method != http.MethodHead {
			_, _ = w.Write(uiIndexGzip)
		}
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(uiIndexRaw)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(uiIndexRaw)
	}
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
	AutoResolvedAlerts   int                           `json:"auto_resolved_alerts"`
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

// buildOverview returns the cached overview when fresh (2s TTL via the
// server clock, so fake-clock tests stay deterministic) and invalidates
// immediately on mutations via invalidateOverviewCache.
func (s *Server) buildOverview(ctx context.Context) (OverviewResponse, error) {
	now := s.now()
	s.mu.RLock()
	if s.overviewValid && now.Before(s.overviewExpiresAt) {
		cached := s.overviewCache
		s.mu.RUnlock()
		return cached, nil
	}
	gen := s.overviewGen
	s.mu.RUnlock()
	fresh, cacheable, err := s.buildOverviewFresh(ctx)
	if err != nil {
		return OverviewResponse{}, err
	}
	s.mu.Lock()
	if cacheable && ctx.Err() == nil && s.overviewGen == gen {
		s.overviewCache = fresh
		s.overviewValid = true
		s.overviewExpiresAt = s.now().Add(overviewCacheTTL)
	}
	s.mu.Unlock()
	return fresh, nil
}

// buildOverviewFresh builds the overview without touching the cache. The
// returned cacheable flag is false when any store call errored or ctx was
// cancelled, so a partial/cancelled build can never poison the cache.
func (s *Server) buildOverviewFresh(ctx context.Context) (OverviewResponse, bool, error) {
	now := s.now()
	var firstErr error
	recordErr := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	cov, covErr := s.cfg.Store.Coverage(ctx, now)
	recordErr(covErr)
	cacheStats, cacheErr := s.cfg.Store.CacheStats(ctx)
	recordErr(cacheErr)
	alerts, alertsErr := s.cfg.Store.ListAlerts(ctx, 500)
	recordErr(alertsErr)
	feedback, fbErr := s.cfg.Store.ListAlertFeedback(ctx, "", 500)
	recordErr(fbErr)
	gates, gatesErr := s.cfg.Store.ListGateEvents(ctx, 200)
	recordErr(gatesErr)
	sessions, sessErr := s.cfg.Store.ListSessions(ctx, 200)
	recordErr(sessErr)
	if firstErr != nil {
		return OverviewResponse{}, false, firstErr
	}
	if err := ctx.Err(); err != nil {
		return OverviewResponse{}, false, err
	}

	// Track which alerts were already dismissed as false_positive.
	latestDisp := make(map[string]string)
	for _, fb := range feedback {
		if _, exists := latestDisp[fb.AlertID]; !exists {
			latestDisp[fb.AlertID] = fb.Disposition
		}
	}

	crit, high, openAlerts, activeDisagree, autoResolvedAlerts := 0, 0, 0, 0, 0
	for _, a := range alerts {
		if latestDisp[a.AlertID] == "false_positive" {
			continue
		}
		// resolution_status is the single source of truth for
		// auto-resolved state across server, explainer and UI. The
		// legacy AutoResolved bool is never consulted: reopening or
		// confirming an alert writes an open resolution_status.
		isAuto := a.ResolutionStatus == store.AlertResolutionAutoResolved
		if isAuto {
			autoResolvedAlerts++
		} else {
			openAlerts++
		}
		// KPI critical/high counts exclude auto-resolved alerts so
		// they match the Critical/High filter (which also excludes
		// auto-resolved).
		if !isAuto {
			switch strings.ToLower(a.Severity) {
			case "critical":
				crit++
			case "high":
				high++
			}
		}
		if a.TriageDisagreement {
			activeDisagree++
		}
	}

	// Active agent families = union of discovered host profiles and agents observed in telemetry.
	activeAgentSet := make(map[string]struct{})
	discovered, discPaths := s.discoveredInstalled()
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
		AutoResolvedAlerts:   autoResolvedAlerts,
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
	if err := ctx.Err(); err != nil {
		return resp, false, err
	}
	return resp, true, nil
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
	s.invalidateOverviewCache()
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
			if n > 500 {
				n = 500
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
	allFB, _ := s.cfg.Store.ListAlertFeedback(ctx, "", 500)
	fbByAlert := make(map[string][]store.AlertFeedback)
	for _, fb := range allFB {
		fbByAlert[fb.AlertID] = append(fbByAlert[fb.AlertID], fb)
	}

	// Batched enrichment + triage-stage fetches: one query each for the
	// whole page instead of two N+1 queries per alert. fetchLimit stays
	// at max(limit, 500) because ordering below is by OccurredAt (derived
	// from the session surface), so the newest-by-activity rows may sit
	// beyond the first `limit` rows returned by ListAlerts.
	alertIDs := make([]string, 0, len(alerts))
	sessionKeys := make([]string, 0, len(alerts))
	seenSession := make(map[string]struct{})
	for _, a := range alerts {
		if a.AlertID != "" {
			alertIDs = append(alertIDs, a.AlertID)
		}
		if a.SessionKey != "" {
			if _, dup := seenSession[a.SessionKey]; !dup {
				seenSession[a.SessionKey] = struct{}{}
				sessionKeys = append(sessionKeys, a.SessionKey)
			}
		}
	}
	enrichments, _ := s.cfg.Store.LatestAlertEnrichments(ctx, alertIDs)
	stagesBatch, _ := s.cfg.Store.GetTriageStagesBatch(ctx, sessionKeys)

	out := make([]EnrichedAlert, len(alerts))
	// Enrichment is CPU/DB-bound per alert, but its inputs (fbByAlert,
	// enrichments, stagesBatch) are read-only maps here and
	// sessionSurface is mutex-protected + single-flighted over the WAL
	// reader pool, so alerts enrich safely in parallel into disjoint
	// out[idx] slots. Small pages stay sequential (zero goroutine
	// overhead).
	enrichOne := func(idx int) {
		a := alerts[idx]
		preEnr := &store.AlertEnrichment{} // non-nil sentinel: no batched row
		if enr, ok := enrichments[a.AlertID]; ok && enr != nil {
			preEnr = enr
		}
		var preStages []store.TriageStage
		if a.SessionKey != "" {
			if st, ok := stagesBatch[a.SessionKey]; ok {
				preStages = st
				if preStages == nil {
					preStages = []store.TriageStage{}
				}
			} else {
				preStages = []store.TriageStage{}
			}
		}
		var preSurf *sessionSurfaceSummary
		if a.SessionKey != "" && !strings.HasPrefix(a.SessionKey, "tamper:") {
			surf := s.sessionSurface(ctx, a.SessionKey, a.SessionTreeID)
			preSurf = &surf
		}
		out[idx] = s.enrichAlertWithData(ctx, a, fbByAlert[a.AlertID], preEnr, preStages, preSurf)
	}
	if len(alerts) >= 8 {
		workers := min(4, len(alerts))
		var next atomic.Int64
		var wg sync.WaitGroup
		for range workers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					idx := next.Add(1) - 1
					if idx >= int64(len(alerts)) {
						return
					}
					enrichOne(int(idx))
				}
			}()
		}
		wg.Wait()
	} else {
		for idx := range alerts {
			enrichOne(idx)
		}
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
	return s.sessionSurfaceInternal(ctx, sessionKey, sessionTreeID, nil, store.SessionRecord{}, false, false)
}

// sessionSurfaceFromEvents computes (or reuses) the cached session surface
// from events/session the caller already fetched, avoiding a second DB
// round-trip. sess/hasSess carry the already-fetched session row.
func (s *Server) sessionSurfaceFromEvents(ctx context.Context, sessionKey, sessionTreeID string, evs []normalize.AgentEvent, sess store.SessionRecord, hasSess bool) sessionSurfaceSummary {
	return s.sessionSurfaceInternal(ctx, sessionKey, sessionTreeID, evs, sess, hasSess, true)
}

// sessionSurfaceWithEvents is an alias for sessionSurfaceFromEvents.
func (s *Server) sessionSurfaceWithEvents(ctx context.Context, sessionKey, sessionTreeID string, evs []normalize.AgentEvent, sess store.SessionRecord, hasSess bool) sessionSurfaceSummary {
	return s.sessionSurfaceFromEvents(ctx, sessionKey, sessionTreeID, evs, sess, hasSess)
}

func (s *Server) sessionSurfaceInternal(ctx context.Context, sessionKey, sessionTreeID string, evs []normalize.AgentEvent, sess store.SessionRecord, hasSess bool, evsProvided bool) sessionSurfaceSummary {
	cacheKey := sessionKey + "\x00" + sessionTreeID
	var (
		now             time.Time
		curGen          uint64
		startSurfaceGen uint64
		inflightKey     string
		call            *surfaceCall
		ign             []string
	)
	// Loop re-runs only when a waiter wakes to find the ignore generation
	// or surface generation moved under it: the joined computation is
	// stale and must not be returned.
	for {
		now = s.now()
		s.mu.Lock()
		curGen = s.ignoreGen
		startSurfaceGen = s.surfaceGen
		if cached, ok := s.surfaceCache[cacheKey]; ok && cached.ignoreGen == curGen && now.Before(cached.expiresAt) {
			s.mu.Unlock()
			return cached
		}
		if s.surfaceInflight == nil {
			s.surfaceInflight = make(map[string]*surfaceCall)
		}
		// Key in-flight work by ignore generation so callers after an
		// ignore-path change never join a pre-change computation.
		inflightKey = cacheKey + "\x00" + strconv.FormatUint(curGen, 10)
		if existing, ok := s.surfaceInflight[inflightKey]; ok {
			s.mu.Unlock()
			// Another goroutine is computing this exact surface; share
			// its result instead of duplicating DB+CPU work, but never
			// block past this caller's own cancellation.
			select {
			case <-existing.done:
				s.mu.Lock()
				stale := s.ignoreGen != curGen || s.surfaceGen != startSurfaceGen
				callErr := existing.err
				result := existing.result
				s.mu.Unlock()
				if stale {
					continue
				}
				if callErr != nil {
					return sessionSurfaceSummary{}
				}
				return result
			case <-ctx.Done():
				return sessionSurfaceSummary{}
			}
		}
		call = &surfaceCall{done: make(chan struct{})}
		call.wg.Add(1)
		s.surfaceInflight[inflightKey] = call
		ign = append([]string(nil), s.ignore...)
		s.mu.Unlock()
		break
	}

	var summary sessionSurfaceSummary
	summary.ignoreGen = curGen
	summary.expiresAt = now.Add(sessionSurfaceCacheTTL)
	// The leader's DB fetches run on a detached context: one client
	// disconnecting must never kill or poison the shared computation
	// other callers (and the cache) depend on.
	var fetchErr error
	if !evsProvided {
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 15*time.Second)
		fetched, ok, sessErr := s.cfg.Store.GetSession(fetchCtx, sessionKey)
		if sessErr != nil {
			fetchErr = sessErr
		} else if ok {
			sess = fetched
			hasSess = true
		}
		fetchedEvs, evErr := s.cfg.Store.GetSessionTreeEvents(fetchCtx, sessionTreeID, sessionKey)
		if evErr != nil {
			if fetchErr == nil {
				fetchErr = evErr
			}
		} else {
			evs = fetchedEvs
		}
		if fetchErr == nil && fetchCtx.Err() != nil {
			fetchErr = fetchCtx.Err()
		}
		cancel()
	}
	if hasSess {
		summary.unscoredReason = sess.UnscoredReason
	}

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
		signals, keptCount, ignoredCount := hunt.ExtractThreatSignals(evs, nil, ign)
		summary.threatSignals = signals
		summary.keptCount = keptCount
		summary.ignoredCount = ignoredCount
		summary.trustedIntent = triage.SanitizeText(signals.TrustedIntent, 0)
		if signals.LethalTrifecta {
			summary.badges = append(summary.badges, "Lethal Trifecta")
		}
		if signals.HiddenUnicodeCount > 0 {
			summary.badges = append(summary.badges, fmt.Sprintf("Hidden Unicode (%d)", signals.HiddenUnicodeCount))
		}
		if signals.CrossSessionTree {
			summary.badges = append(summary.badges, "Cross-Session Tree")
		}
		if signals.TouchedMCP || signals.TouchedRulesOrPersist {
			summary.badges = append(summary.badges, "MCP / Rules Surface")
		}
		if signals.TouchedSupplyChain {
			summary.badges = append(summary.badges, "Supply Chain")
		}
		if signals.TouchedCredentialCloud {
			summary.badges = append(summary.badges, "Credential Access")
		}
		// Cheap token estimate from kept event bytes (no 28k formatting).
		{
			scrubber := redact.NewScrubber(ign)
			total := 0
			for _, ev := range evs {
				if scrubber.ShouldIgnoreEvent(ev) {
					continue
				}
				total += len(ev.Text) + len(ev.ToolInput) + len(ev.ToolResult) + len(ev.Target)
				if total >= hunt.DefaultMaxSliceChars {
					total = hunt.DefaultMaxSliceChars
					break
				}
			}
			if total > 0 {
				summary.estimatedTokens = (total + 3) / 4
			}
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
		summary.allPrompts = inputs.allPrompts
		summary.writtenPaths = inputs.writtenPaths
		summary.triggerKind = inputs.triggerKind
		summary.triggerMCPServer = inputs.triggerMCPServer
		summary.triggerMCPTool = inputs.triggerMCPTool
		summary.hasReadOnlyOnly = inputs.hasReadOnlyOnly
		summary.hasHookDisableCmd = inputs.hasHookDisableCmd
		summary.hasExternalUpload = inputs.hasExternalUpload
		summary.hasCredFileRead = inputs.hasCredFileRead
		summary.triggerCandidates = inputs.triggerCandidates
	}

	s.mu.Lock()
	// Store only a clean, still-current computation: never cache a
	// DB-errored result, and never overwrite an entry made stale by an
	// ignore-path change or an explicit invalidation during the fetch.
	if fetchErr == nil && s.ignoreGen == curGen && s.surfaceGen == startSurfaceGen {
		if len(s.surfaceCache) >= maxSurfaceCacheEntries {
			// Evict expired entries first; only clear wholesale when
			// every cached entry is still live at the cap.
			now2 := s.now()
			for k, v := range s.surfaceCache {
				if !v.expiresAt.After(now2) || v.ignoreGen != curGen {
					delete(s.surfaceCache, k)
				}
			}
			if len(s.surfaceCache) >= maxSurfaceCacheEntries {
				clear(s.surfaceCache)
			}
		}
		s.surfaceCache[cacheKey] = summary
	}
	if cur, ok := s.surfaceInflight[inflightKey]; ok && cur == call {
		delete(s.surfaceInflight, inflightKey)
	}
	call.err = fetchErr
	call.result = summary
	close(call.done)
	call.wg.Done()
	s.mu.Unlock()
	return summary
}

func (s *Server) enrichAlert(ctx context.Context, a store.AlertRecord, fbs []store.AlertFeedback) EnrichedAlert {
	return s.enrichAlertWithData(ctx, a, fbs, nil, nil, nil)
}

// enrichAlertWithData is enrichAlert with pre-fetched batch enrichment,
// triage stages, and session surface. A nil preEnr/preStages/preSurf
// means "not pre-fetched: fetch the single value"; the batch path passes
// a non-nil empty sentinel (empty enrichment / empty stage slice) for
// alerts with no batched row so no per-alert queries are issued.
func (s *Server) enrichAlertWithData(ctx context.Context, a store.AlertRecord, fbs []store.AlertFeedback, preEnr *store.AlertEnrichment, preStages []store.TriageStage, preSurf *sessionSurfaceSummary) EnrichedAlert {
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
	hasSurf := false
	if preSurf != nil {
		surf = *preSurf
		hasSurf = true
	} else if a.SessionKey != "" && !strings.HasPrefix(a.SessionKey, "tamper:") {
		surf = s.sessionSurface(ctx, a.SessionKey, a.SessionTreeID)
		hasSurf = true
	}
	if hasSurf {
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
				// Intent Drift only on live, non-benign alerts: never badge
				// auto-resolved rows, and require malicious prob or a
				// non-benign tactic so benign low-aligned sessions stay clean.
				if !ea.AutoResolved && ea.ResolutionStatus != store.AlertResolutionAutoResolved && (ea.MaliciousProb >= 0.50 || (ea.PrimaryTactic != "" && !strings.EqualFold(ea.PrimaryTactic, "benign"))) {
					ea.ThreatBadges = append(ea.ThreatBadges, "Intent Drift")
				}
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
	enr := preEnr
	if enr == nil {
		if fetched, ferr := s.cfg.Store.LatestAlertEnrichment(ctx, a.AlertID); ferr == nil {
			enr = fetched
		}
	}
	if enr != nil && enr.ResponseJSON != "" && enr.ResponseJSON != "{}" {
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
	{
		stages := preStages
		if stages == nil && a.SessionKey != "" {
			if fetched, ferr := s.cfg.Store.GetTriageStages(ctx, a.SessionKey); ferr == nil {
				stages = fetched
			}
		}
		if stages != nil {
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
	case "confirmed_tp", "false_positive", "ignore_path", "escalate_l3", "reopen":
	default:
		writeJSONError(w, http.StatusBadRequest, "disposition must be confirmed_tp, false_positive, ignore_path, escalate_l3, or reopen")
		return
	}
	// UI-04: an overly broad ignore path (home dir, single-segment path,
	// or anything shallower than two levels below $HOME) would blind
	// detection for a whole tree; reject it before storing.
	var cleanIgnorePath string
	if body.Disposition == "ignore_path" {
		clean, ok := validateIgnorePath(body.IgnorePath, s.cfg.HomeDir)
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "ignore_path must be a specific path at least two levels below the home directory (for example ~/Documents/project/foo)")
			return
		}
		cleanIgnorePath = clean
	}
	rec, ok, err := s.cfg.Store.GetAlertByID(r.Context(), alertID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	} else if !ok {
		writeJSONError(w, http.StatusNotFound, "alert not found")
		return
	}

	// Lifecycle transitions for auto-resolved alerts: reopening returns
	// the alert to open human review, and confirming a true positive on
	// an auto-resolved alert likewise moves it back to open (as a
	// confirmed TP) so it leaves the auto-resolved count.
	switch {
	case body.Disposition == "reopen":
		if err := s.cfg.Store.UpdateAlertResolution(r.Context(), alertID, store.AlertResolutionOpen, "human_reopened", "Reopened by reviewer", 0); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	case body.Disposition == "confirmed_tp" && rec.ResolutionStatus == store.AlertResolutionAutoResolved:
		if err := s.cfg.Store.UpdateAlertResolution(r.Context(), alertID, store.AlertResolutionOpen, "human_confirmed_tp", "Confirmed TP by reviewer", 1.0); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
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
	s.invalidateOverviewCache()
	s.invalidateSessionSurface(rec.SessionKey, rec.SessionTreeID)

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
			s.surfaceGen++
			clear(s.surfaceCache)
			clear(s.surfaceInflight)
		}
		s.mu.Unlock()
	}

	s.hub.Broadcast("feedback", fb)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"feedback": fb,
	})
}

var ignorePathDeniedSegment = map[string]bool{
	".numbat": true, ".nightjar": true, ".claude": true, ".codex": true,
	".cursor": true, ".omp": true, ".pi": true, ".ssh": true, ".aws": true,
	".gnupg": true, "launchagents": true, "launchdaemons": true,
	".zshrc": true, ".bashrc": true, ".bash_profile": true, ".profile": true,
}

func isWindowsAbsolutePath(p string) bool {
	if len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(('Z' >= p[0] && p[0] >= 'A') || ('z' >= p[0] && p[0] >= 'a')) {
		return true
	}
	return strings.HasPrefix(p, "\\\\")
}

// validateIgnorePath cleans an ignore_path candidate and reports whether
// it is specific enough to honour: it must be absolute (/vault/project/
// secret or C:\...\) or home-prefixed (~/Documents/project/foo), name at
// least two components below $HOME (or two segments for non-home absolute
// paths), contain no ".." segment, and not name a security-critical
// directory or file. Relative fragments, home itself, "~", "/", "$HOME"
// and single-segment paths are rejected.
func validateIgnorePath(raw, home string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	switch trimmed {
	case "", ".", "./", "/", "~", "~/", "$HOME", "${HOME}", "$HOME/", "${HOME}/":
		return "", false
	}
	for _, seg := range strings.FieldsFunc(trimmed, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return "", false
		}
	}
	expanded := trimmed
	homePrefixed := false
	homeClean := ""
	if strings.TrimSpace(home) != "" {
		homeClean = filepath.Clean(strings.TrimSpace(home))
	}
	switch {
	case expanded == "~":
		return "", false
	case strings.HasPrefix(expanded, "~/"):
		if homeClean == "" {
			return "", false
		}
		homePrefixed = true
		expanded = filepath.Join(homeClean, expanded[2:])
	case strings.HasPrefix(expanded, "$HOME/"):
		if homeClean == "" {
			return "", false
		}
		homePrefixed = true
		expanded = filepath.Join(homeClean, expanded[len("$HOME/"):])
	case strings.HasPrefix(expanded, "${HOME}/"):
		if homeClean == "" {
			return "", false
		}
		homePrefixed = true
		expanded = filepath.Join(homeClean, expanded[len("${HOME}/"):])
	case expanded == "$HOME" || expanded == "${HOME}":
		return "", false
	}
	isRooted := strings.HasPrefix(expanded, "/") || (strings.HasPrefix(expanded, "\\") && !strings.HasPrefix(expanded, "\\\\"))
	if !homePrefixed && !filepath.IsAbs(expanded) && !isWindowsAbsolutePath(expanded) && !isRooted {
		return "", false
	}
	clean := filepath.Clean(expanded)
	if clean == "." || clean == "/" || clean == "\\" || clean == "" {
		return "", false
	}
	norm := strings.ReplaceAll(clean, "\\", "/")
	lowerNorm := strings.ToLower(norm)
	for _, seg := range strings.Split(norm, "/") {
		if seg == ".." || ignorePathDeniedSegment[strings.ToLower(seg)] {
			return "", false
		}
	}
	for _, denied := range []string{"/etc", "/tmp", "/private/tmp", "/users/shared"} {
		if lowerNorm == denied || strings.HasPrefix(lowerNorm, denied+"/") {
			return "", false
		}
	}
	sep := string(filepath.Separator)
	segments := 0
	for _, seg := range strings.Split(norm, "/") {
		if seg != "" && seg != "." {
			segments++
		}
	}
	if homeClean != "" {
		if clean == homeClean {
			return "", false
		}
		if strings.HasPrefix(clean, homeClean+sep) {
			below := strings.TrimPrefix(clean, homeClean+sep)
			belowSegs := 0
			for _, seg := range strings.Split(below, sep) {
				if seg != "" && seg != "." {
					belowSegs++
				}
			}
			if 2 > belowSegs {
				return "", false
			}
			return clean, true
		}
	}
	if 2 > segments {
		return "", false
	}
	return clean, true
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
	s.invalidateOverviewCache()
	s.invalidateSessionSurfaceForAlert(r.Context(), alertID)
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
	if !dryRun {
		s.invalidateOverviewCache()
		for _, res := range results {
			s.invalidateSessionSurfaceForAlert(r.Context(), res.AlertID)
		}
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
	// One surface computation from the already-fetched events/session
	// (populates the surface cache): threat signals, trusted intent and
	// the story inputs (user_asked_full) all come from this single pass.
	surf := s.sessionSurfaceFromEvents(ctx, sessionKey, treeID, evs, sess, hasSess)
	signalsOut := surf.threatSignals
	signalsOut.TrustedIntent = triage.SanitizeText(signalsOut.TrustedIntent, 0)
	// Stage history fetched ONCE: reused for both the triage_stages
	// response field and enrichAlertWithData below.
	triageStages := []store.TriageStage{}
	if stages, err := s.cfg.Store.GetTriageStages(ctx, sessionKey); err == nil && stages != nil {
		triageStages = stages
	}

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
	totalEvents := 0
	filteredEvents := 0
	timeline := make([]RedactedTimelineEvent, 0)
	hasMore := false
	redactedSecrets := 0
	buildTimelineEvent := func(ev normalize.AgentEvent, ordinal int) RedactedTimelineEvent {
		ev.Target = triage.SanitizeText(ev.Target, 0)
		ev.ToolInput = triage.SanitizeText(ev.ToolInput, 0)
		ev.ToolResult = triage.SanitizeText(ev.ToolResult, 0)
		ev.Text = triage.SanitizeText(ev.Text, 0)
		return RedactedTimelineEvent{
			EventID:      ev.EventID,
			RecordKey:    fmt.Sprintf("%s#%d", ev.EventID, ordinal),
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
		}
	}
	if searchQ == "" {
		// Fast path (no search): scrub every non-ignored event once in
		// pass 1 (preserving exact redaction aliases/counts and bucket
		// classification), then SanitizeText x4 + timeline construction
		// run ONLY for the requested page in pass 2.
		type matchedEvent struct {
			ev      normalize.AgentEvent
			ordinal int
		}
		matched := make([]matchedEvent, 0, len(evs))
		for _, rawEv := range evs {
			if sc.ShouldIgnoreEvent(rawEv) {
				continue
			}
			totalEvents++
			ev := sc.Event(rawEv)
			bucket := classifyEventBucket(ev)
			countsByKind[bucket]++
			if kindFilter != "" && kindFilter != "all" && bucket != kindFilter {
				continue
			}
			matched = append(matched, matchedEvent{ev: ev, ordinal: totalEvents})
		}
		redactedSecrets = sc.RedactionCount()
		filteredEvents = len(matched)
		start := offset
		if start > filteredEvents {
			start = filteredEvents
		}
		end := start + limit
		if end > filteredEvents {
			end = filteredEvents
		}
		for _, m := range matched[start:end] {
			timeline = append(timeline, buildTimelineEvent(m.ev, m.ordinal))
		}
		hasMore = filteredEvents > end
	} else {
		// Search path: original semantics (scrub + sanitize + haystack
		// per event), then paginate the matched set.
		filtered := make([]RedactedTimelineEvent, 0, len(evs))
		for _, rawEv := range evs {
			if sc.ShouldIgnoreEvent(rawEv) {
				continue
			}
			totalEvents++
			ev := sc.Event(rawEv)
			bucket := classifyEventBucket(ev)
			countsByKind[bucket]++
			if kindFilter != "" && kindFilter != "all" && bucket != kindFilter {
				continue
			}
			candidate := buildTimelineEvent(ev, totalEvents)
			haystack := strings.ToLower(strings.Join([]string{candidate.Target, candidate.ToolInput, candidate.ToolResult, candidate.Text, candidate.Kind, candidate.MCPTool, candidate.MCPServer}, "\n"))
			if !strings.Contains(haystack, searchQ) {
				continue
			}
			filtered = append(filtered, candidate)
		}
		redactedSecrets = sc.RedactionCount()
		filteredEvents = len(filtered)
		start := offset
		if start > filteredEvents {
			start = filteredEvents
		}
		end := start + limit
		if end > filteredEvents {
			end = filteredEvents
		}
		timeline = filtered[start:end]
		hasMore = filteredEvents > end
	}

	var enrichedAlert *EnrichedAlert
	if hasAlert {
		fbs, _ := s.cfg.Store.ListAlertFeedback(ctx, alert.AlertID, 50)
		// Reuse the surface computed above (no second events fetch) and
		// the stage history fetched once at the top of this handler.
		ea := s.enrichAlertWithData(ctx, alert, fbs, nil, triageStages, &surf)
		enrichedAlert = &ea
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
	userAskedFull := surf.userAskedFull
	eventsCapped := len(evs) == 5000 || len(evs) > 5000

	writeJSON(w, http.StatusOK, map[string]any{
		"session":          sessOut,
		"alert":            enrichedAlert,
		"triage_stages":    triageStages,
		"signals":          sigs,
		"trusted_intent":   signalsOut.TrustedIntent,
		"threat_signals":   signalsOut,
		"redacted_secrets": redactedSecrets,
		"skipped_ignored":  surf.ignoredCount,
		"estimated_tokens": surf.estimatedTokens,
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
	discovered, discPaths := s.discoveredInstalled()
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
	alerts, _ := s.cfg.Store.ListAlerts(ctx, 500)
	feedback, _ := s.cfg.Store.ListAlertFeedback(ctx, "", 500)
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

	// Count custom Numbat YAML rules present in policy/rules/ (cached 30s).
	customRules := s.customRuleNames()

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
	s.invalidateOverviewCache()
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
	s.invalidateOverviewCache()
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

type iocCheckMode bool

const (
	cacheOnlyForIOCs iocCheckMode = true
	liveForIOCs      iocCheckMode = false
)

func (s *Server) handleThreatIntelStatus(w http.ResponseWriter, r *http.Request) {
	svc := s.threatIntelService()
	if svc == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "threat-intel service not configured")
		return
	}
	writeJSON(w, http.StatusOK, svc.Status(r.Context()))
}

// handleAlertIOCs serves both IOC enrichment reads: cacheOnlyForIOCs is
// the instant, zero-network GET (SQLite ti_cache only, fired on alert
// selection); liveForIOCs is the CSRF-protected POST (Handler middleware)
// that runs live provider lookups and populates ti_cache.
func (s *Server) handleAlertIOCs(mode iocCheckMode) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svc := s.threatIntelService()
		if svc == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "threat-intel service not configured")
			return
		}
		alertID := strings.TrimSpace(r.PathValue("id"))
		if alertID == "" {
			writeJSONError(w, http.StatusBadRequest, "missing alert id")
			return
		}
		if s.cfg.Store == nil {
			writeJSONError(w, http.StatusServiceUnavailable, "store not configured")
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
		events, err := s.cfg.Store.GetSessionTreeEvents(r.Context(), rec.SessionTreeID, rec.SessionKey)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		ign := s.liveIgnorePaths(r.Context())
		if mode == cacheOnlyForIOCs {
			summary := svc.CheckEvents(r.Context(), events, ign, true)
			writeJSON(w, http.StatusOK, summary)
			return
		}
		// Live path: 20s deadline, per-alert single-flight, and a global
		// cap of 2 concurrent live checks (429 when the cap is reached) so slow
		// providers cannot stack up unbounded goroutines.
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		s.mu.Lock()
		if s.iocInflight == nil {
			s.iocInflight = make(map[string]*iocCall)
		}
		if call, ok := s.iocInflight[alertID]; ok {
			s.mu.Unlock()
			for {
				if ctx.Err() != nil {
					writeJSONError(w, http.StatusGatewayTimeout, "live IOC check timed out")
					return
				}
				s.mu.Lock()
				finished := call.finished
				summary := call.summary
				s.mu.Unlock()
				if finished {
					writeJSON(w, http.StatusOK, summary)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		s.mu.Unlock()
		acquired := false
		for {
			cur := atomic.LoadInt32(&s.iocLive)
			if cur >= 2 {
				break
			}
			if atomic.CompareAndSwapInt32(&s.iocLive, cur, cur+1) {
				acquired = true
				break
			}
		}
		if !acquired {
			writeJSONError(w, http.StatusTooManyRequests, "too many live IOC checks in progress")
			return
		}
		call := &iocCall{}
		s.mu.Lock()
		if existing, ok := s.iocInflight[alertID]; ok {
			// Lost the race: another request became leader first.
			s.mu.Unlock()
			atomic.AddInt32(&s.iocLive, -1)
			for {
				if ctx.Err() != nil {
					writeJSONError(w, http.StatusGatewayTimeout, "live IOC check timed out")
					return
				}
				s.mu.Lock()
				finished := existing.finished
				summary := existing.summary
				s.mu.Unlock()
				if finished {
					writeJSON(w, http.StatusOK, summary)
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		s.iocInflight[alertID] = call
		s.mu.Unlock()
		defer func() {
			s.mu.Lock()
			call.finished = true
			if s.iocInflight[alertID] == call {
				delete(s.iocInflight, alertID)
			}
			s.mu.Unlock()
			atomic.AddInt32(&s.iocLive, -1)
		}()
		summary := svc.CheckEvents(ctx, events, ign, false)
		s.mu.Lock()
		call.summary = summary
		call.finished = true
		s.mu.Unlock()
		writeJSON(w, http.StatusOK, summary)
	}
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
		s.invalidateOverviewCache()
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
	s.invalidateOverviewCache()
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
	s.invalidateOverviewCache()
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
	s.invalidateOverviewCache()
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
