// Package store defines the persistence seam (Prong 1: embedded SQLite WAL;
// Prong 2: Postgres/ClickHouse) for Nightjar.
package store

import (
	"context"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// SessionRecord tracks lifecycle and scoring state for one agent session.
type SessionRecord struct {
	SessionKey      string    `json:"session_key"`
	SessionID       string    `json:"session_id"`
	SessionTreeID   string    `json:"session_tree_id"`
	ParentSessionID string    `json:"parent_session_id"`
	DeviceID        string    `json:"device_id"`
	Agent           string    `json:"agent"`
	ProjectPath     string    `json:"project_path"`
	FirstTS         time.Time `json:"first_ts"`
	LastTS          time.Time `json:"last_ts"`
	EventCount      int       `json:"event_count"`
	LastScoredHash  string    `json:"last_scored_hash"`
	LastVerdict     string    `json:"last_verdict"`
	LastSeverity    string    `json:"last_severity"`
	UnscoredReason  string    `json:"unscored_reason"`
}

// SessionQuery filters and paginates the sessions explorer listing.
type SessionQuery struct {
	Status string // "" | "all" | "alerted" | "scored" | "unscored" | "ignored"
	Agent  string // optional exact/case-insensitive canonical or raw agent filter
	Query  string // optional substring match on session_key, agent, project_path, last_verdict
	Limit  int    // default 50, max 200
	Offset int    // >= 0
}

// SessionListEntry is one session row joined with its alert (if any) and
// classified status for the sessions explorer.
type SessionListEntry struct {
	SessionRecord
	AlertID       string `json:"alert_id,omitempty"`
	AlertSeverity string `json:"alert_severity,omitempty"`
	AlertVerdict  string `json:"alert_verdict,omitempty"`
	Status        string `json:"status"` // "alerted" | "scored" | "ignored" | "unscored"
}

// SessionListCounts reports global session counts by status.
type SessionListCounts struct {
	Total    int `json:"total"`
	Alerted  int `json:"alerted"`
	Scored   int `json:"scored"`
	Unscored int `json:"unscored"`
	Ignored  int `json:"ignored"`
}

// SessionPage is one filtered, paginated page of sessions plus global
// counts and the distinct agent list for filter dropdowns.
type SessionPage struct {
	Sessions []SessionListEntry `json:"sessions"`
	Total    int                `json:"total"`  // matching current filters
	Counts   SessionListCounts  `json:"counts"` // global counts across all sessions
	Agents   []string           `json:"agents"` // distinct non-empty agent names sorted
	Limit    int                `json:"limit"`
	Offset   int                `json:"offset"`
	HasMore  bool               `json:"has_more"`
}

// Alert resolution lifecycle statuses (schema v3): an alert is "open"
// until a human resolves/reopens it or the fail-closed auto-resolver
// marks it "auto_resolved" (still emitted to the audit ledger).
const (
	AlertResolutionOpen         = "open"
	AlertResolutionAutoResolved = "auto_resolved"
	AlertResolutionResolved     = "resolved"
)

// AlertRecord is one durable security alert written by the pipeline.
type AlertRecord struct {
	AlertID               string    `json:"alert_id"`
	SessionKey            string    `json:"session_key"`
	SessionTreeID         string    `json:"session_tree_id,omitempty"`
	Agent                 string    `json:"agent"`
	Verdict               string    `json:"verdict"`
	Severity              string    `json:"severity"`
	SeverityFloor         string    `json:"severity_floor"`
	Reason                string    `json:"reason"`
	HuntIDsJSON           string    `json:"hunt_ids_json"`
	DeciderJSON           string    `json:"decider_json,omitempty"`
	TriageL2JSON          string    `json:"triage_l2_json,omitempty"`
	TriageL3JSON          string    `json:"triage_l3_json,omitempty"`
	TriageDisagreement    bool      `json:"triage_disagreement"`
	DisagreementReason    string    `json:"disagreement_reason,omitempty"`
	ResolutionStatus      string    `json:"resolution_status"` // "open" | "auto_resolved" | "resolved"
	AutoResolved          bool      `json:"auto_resolved"`
	AutoResolveRule       string    `json:"auto_resolve_rule,omitempty"`
	AutoResolveReason     string    `json:"auto_resolve_reason,omitempty"`
	AutoResolveConfidence float64   `json:"auto_resolve_confidence,omitempty"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

// DeciderCacheEntry caches one Guardian /v1/decisions response by content hash.
type DeciderCacheEntry struct {
	ContentHash   string    `json:"content_hash"`
	Model         string    `json:"model"`
	RubricVersion string    `json:"rubric_version"`
	ResponseJSON  string    `json:"response_json"`
	InputTokens   int64     `json:"input_tokens"`
	CreatedAt     time.Time `json:"created_at"`
}

// TICacheEntry caches one provider verdict for one IOC (schema v4).
type TICacheEntry struct {
	Provider    string    `json:"provider"`
	IOCType     string    `json:"ioc_type"`  // "ip" | "domain" | "url" | "sha256" | "sha1" | "md5"
	IOCValue    string    `json:"ioc_value"` // normalized lowercase / canonical IP / stripped URL
	Verdict     string    `json:"verdict"`   // "malicious" | "suspicious" | "clean" | "riot_benign" | "unknown" | "error"
	Score       float64   `json:"score"`
	ProviderRef string    `json:"provider_ref,omitempty"`
	DetailJSON  string    `json:"detail_json,omitempty"`
	FetchedAt   time.Time `json:"fetched_at"`
	ExpiresAt   time.Time `json:"expires_at"`
}

// UsageRecord logs API calls and estimated cost for budget circuit breakers.
type UsageRecord struct {
	Provider     string    `json:"provider"`
	Model        string    `json:"model"`
	InputTokens  int64     `json:"input_tokens"`
	OutputTokens int64     `json:"output_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	CreatedAt    time.Time `json:"created_at"`
}

// UsageSummary aggregates call counts and spend over a time window.
type UsageSummary struct {
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

// Checkpoint persists file tail progress across restarts and rotations.
type Checkpoint struct {
	SourcePath string    `json:"source_path"`
	Inode      uint64    `json:"inode"`
	ByteOffset int64     `json:"byte_offset"`
	FileSize   int64     `json:"file_size"`
	TailHash   string    `json:"tail_hash"`
	TailWindow int64     `json:"tail_window"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// TamperEvent records hook config drift, log truncation, or capture drops.
type TamperEvent struct {
	ID        int64     `json:"id"`
	Kind      string    `json:"kind"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// AlertFeedback records human disposition decisions (confirm TP, dismiss FP,
// add IgnorePath, or request L3 Wonder escalation) for Mode 4 tuning.
type AlertFeedback struct {
	ID          int64     `json:"id"`
	AlertID     string    `json:"alert_id"`
	Disposition string    `json:"disposition"` // confirmed_tp | false_positive | ignore_path | escalate_l3
	Note        string    `json:"note"`
	Actor       string    `json:"actor"`
	CreatedAt   time.Time `json:"created_at"`
}

// InvestigationRecord persists one web-grounded investigation result for an
// alert so it survives Cockpit refreshes and restarts.
type InvestigationRecord struct {
	ID            int64     `json:"id"`
	AlertID       string    `json:"alert_id"`
	SessionKey    string    `json:"session_key"`
	Query         string    `json:"query"`
	Answer        string    `json:"answer"`
	CitationsJSON string    `json:"citations_json"`
	CreatedAt     time.Time `json:"created_at"`
}

// AlertEnrichment is a supplemental Guardian backfill scoring for an alert.
// The original alert row is never mutated; the latest enrichment wins for
// display as a separately labeled supplemental result.
type AlertEnrichment struct {
	ID           int64     `json:"id"`
	AlertID      string    `json:"alert_id"`
	SessionKey   string    `json:"session_key"`
	Kind         string    `json:"kind"` // guardian_backfill
	Provider     string    `json:"provider"`
	Model        string    `json:"model"`
	ResponseJSON string    `json:"response_json"`
	DecisionJSON string    `json:"decision_json"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	CreatedAt    time.Time `json:"created_at"`
}

// GateEvent records one Guardian Mode 1 synchronous pre-read / pre-action check.
type GateEvent struct {
	ID            int64     `json:"id"`
	Agent         string    `json:"agent"`
	ActionSummary string    `json:"action_summary"`
	Target        string    `json:"target"`
	Decision      string    `json:"decision"` // allow | ask | block
	MaliciousProb float64   `json:"malicious_prob"`
	WebGrounded   bool      `json:"web_grounded"`
	Reason        string    `json:"reason"`
	CreatedAt     time.Time `json:"created_at"`
}

// ToolUpdateRecord persists one verified auto-update check or install event for
// Numbat or Gleaner in the local audit ledger.
type ToolUpdateRecord struct {
	ID          int64     `json:"id"`
	Tool        string    `json:"tool"`         // numbat | gleaner
	FromVersion string    `json:"from_version"` // installed version/commit before update
	ToVersion   string    `json:"to_version"`   // upstream target version/commit
	SHA256      string    `json:"sha256"`       // verified archive/binary SHA-256 or pinned git commit
	Channel     string    `json:"channel"`      // github_release | cargo_locked_commit
	Status      string    `json:"status"`       // updated | up_to_date | available | failed | dry_run
	InstallPath string    `json:"install_path"`
	Message     string    `json:"message"`
	CreatedAt   time.Time `json:"created_at"`
}

// IndicatorRecord exposes observed domains, MCP servers, and file targets from
// the local novelty baseline table.
type IndicatorRecord struct {
	Type          string    `json:"type"`
	Value         string    `json:"value"`
	Count         int       `json:"count"`
	FirstSeen     time.Time `json:"first_seen"`
	LastSeen      time.Time `json:"last_seen"`
	SampleEventID string    `json:"sample_event_id"`
}

// CacheSummary reports how many redacted slices are cached locally.
type CacheSummary struct {
	Entries          int   `json:"entries"`
	TotalInputTokens int64 `json:"total_input_tokens"`
}

// CoverageStats reports independent capture and scoring denominator health.
type CoverageStats struct {
	TotalEvents       int            `json:"total_events"`
	TotalSessions     int            `json:"total_sessions"`
	ScoredSessions    int            `json:"scored_sessions"`
	TotalAlerts       int            `json:"total_alerts"`
	Disagreements     int            `json:"disagreements"`
	TamperEvents      int            `json:"tamper_events"`
	UnscoredByReason  map[string]int `json:"unscored_by_reason"`
	HourlyDeciderCost UsageSummary   `json:"hourly_decider_cost"`
	DailyDeciderCost  UsageSummary   `json:"daily_decider_cost"`
}

// Triage stage statuses recorded for each L2/L3 attempt.
const (
	TriageStageStatusCompleted       = "completed"
	TriageStageStatusFailed          = "failed"
	TriageStageStatusSkippedCooldown = "skipped_cooldown"
	TriageStageStatusNotConfigured   = "not_configured"
	TriageStageStatusNotRequired     = "not_required"
	TriageStageStatusRunning         = "running"
)

// TriageStage is one durable record of an L2 or L3 triage attempt.
type TriageStage struct {
	ID            int64     `json:"id"`
	SessionKey    string    `json:"session_key"`
	Tier          string    `json:"tier"` // L2|L3
	Provider      string    `json:"provider"`
	Model         string    `json:"model"`
	Status        string    `json:"status"` // completed|failed|skipped_cooldown|not_configured|not_required
	Disposition   string    `json:"disposition,omitempty"`
	Severity      string    `json:"severity,omitempty"`
	Confidence    *float64  `json:"confidence,omitempty"`
	Headline      string    `json:"headline,omitempty"`
	Summary       string    `json:"summary,omitempty"`
	CitationsJSON string    `json:"citations_json,omitempty"`
	ErrorClass    string    `json:"error_class,omitempty"` // unavailable|timeout|error
	StartedAt     time.Time `json:"started_at"`
	CompletedAt   time.Time `json:"completed_at"`
}

// AppendResult reports how many rows were newly inserted vs deduplicated.
type AppendResult struct {
	InsertedEvents     int
	DeduplicatedEvents int
	InsertedSignals    int
	TouchedSessions    []string
}

// Store is the Prong-1 / Prong-2 persistence seam.
type Store interface {
	Close() error

	// AppendBatch atomically inserts normalized events, signals, indicators,
	// and updates session metadata in a single transaction (no dedupe-before-write).
	AppendBatch(ctx context.Context, batch normalize.Batch) (AppendResult, error)

	GetSession(ctx context.Context, sessionKey string) (SessionRecord, bool, error)
	ListSessions(ctx context.Context, limit int) ([]SessionRecord, error)
	QuerySessions(ctx context.Context, q SessionQuery) (SessionPage, error)
	GetSessionPromptPreviews(ctx context.Context, sessionKeys []string) (map[string]string, error)
	UpdateSessionScoring(ctx context.Context, sessionKey, scoredHash, verdict, severity, unscoredReason string) error

	// PruneOldEvents deletes events older than maxAge and orphaned
	// signals/sessions left with no events. Alerts and their
	// enrichments are retained.
	PruneOldEvents(ctx context.Context, maxAge time.Duration) (int64, error)

	GetSessionEvents(ctx context.Context, sessionKey string) ([]normalize.AgentEvent, error)
	GetSessionTreeEvents(ctx context.Context, sessionTreeID, fallbackSessionKey string) ([]normalize.AgentEvent, error)
	GetSessionSignals(ctx context.Context, sessionKey string) ([]normalize.Signal, error)

	HasIndicator(ctx context.Context, kind, value string) (bool, error)
	RecordIndicator(ctx context.Context, ind normalize.Indicator) error

	GetDeciderCache(ctx context.Context, contentHash string) (DeciderCacheEntry, bool, error)
	PutDeciderCache(ctx context.Context, entry DeciderCacheEntry) error

	GetTICache(ctx context.Context, provider, iocType, iocValue string, now time.Time) (*TICacheEntry, bool, error)
	PutTICache(ctx context.Context, entry TICacheEntry) error
	TICacheStats(ctx context.Context, now time.Time) (active int, malicious int, err error)

	UpsertAlert(ctx context.Context, alert AlertRecord) error
	UpdateAlertResolution(ctx context.Context, alertID, status, rule, reason string, confidence float64) error
	ListAlerts(ctx context.Context, limit int) ([]AlertRecord, error)
	GetAlertBySession(ctx context.Context, sessionKey string) (AlertRecord, bool, error)
	GetAlertByID(ctx context.Context, alertID string) (AlertRecord, bool, error)

	RecordAlertFeedback(ctx context.Context, fb AlertFeedback) error
	ListAlertFeedback(ctx context.Context, alertID string, limit int) ([]AlertFeedback, error)
	// ListIgnorePathFeedback returns every ignore_path feedback path (the
	// note column, where the path is stored), deduped in first-seen order
	// with no limit.
	ListIgnorePathFeedback(ctx context.Context) ([]string, error)

	RecordInvestigation(ctx context.Context, rec InvestigationRecord) (int64, error)
	ListInvestigations(ctx context.Context, alertID string, limit int) ([]InvestigationRecord, error)

	RecordAlertEnrichment(ctx context.Context, e AlertEnrichment) (int64, error)
	// ClaimAlertEnrichment atomically claims alertID for supplemental
	// backfill by inserting a placeholder enrichment (response_json='{}').
	// It returns (0, false, nil) when a completed guardian_backfill
	// enrichment at or after the alert's updated_at already exists, or a
	// fresh placeholder (within 600s) exists. Stale placeholders are
	// reclaimable. An error is returned when the alert does not exist.
	ClaimAlertEnrichment(ctx context.Context, alertID, sessionKey string) (int64, bool, error)
	// CompleteAlertEnrichment overwrites the placeholder row id with the
	// completed enrichment fields from e. Empty identity fields and a zero
	// CreatedAt preserve the placeholder's values.
	CompleteAlertEnrichment(ctx context.Context, id int64, e AlertEnrichment) error
	// ReleaseAlertEnrichment deletes the placeholder row id so the alert
	// can be claimed again. Completed rows are never deleted.
	ReleaseAlertEnrichment(ctx context.Context, id int64) error
	// LatestAlertEnrichment returns the newest completed guardian_backfill
	// enrichment for alertID (placeholders ignored), or (nil, nil) when
	// none exists.
	LatestAlertEnrichment(ctx context.Context, alertID string) (*AlertEnrichment, error)
	// LatestAlertEnrichments returns the latest completed guardian_backfill
	// enrichment per alert_id for the given alertIDs in a single batched query.
	// Missing IDs are simply absent from the returned map.
	LatestAlertEnrichments(ctx context.Context, alertIDs []string) (map[string]*AlertEnrichment, error)
	ListAlertEnrichments(ctx context.Context, alertID string, limit int) ([]AlertEnrichment, error)
	// BackfillCandidates lists alerts whose session was left unscored with
	// unscored_reason 'budget_exceeded' or 'decider_error' (never
	// ignored_path, unconfigured, or tamper-flagged sessions) and that have
	// no completed guardian_backfill enrichment at or after the alert's
	// updated_at, oldest updated first.
	BackfillCandidates(ctx context.Context, limit int) ([]AlertRecord, error)

	RecordGateEvent(ctx context.Context, ev GateEvent) error
	ListGateEvents(ctx context.Context, limit int) ([]GateEvent, error)

	RecordToolUpdate(ctx context.Context, rec ToolUpdateRecord) error
	ListToolUpdates(ctx context.Context, tool string, limit int) ([]ToolUpdateRecord, error)

	ListIndicators(ctx context.Context, limit int) ([]IndicatorRecord, error)
	CacheStats(ctx context.Context) (CacheSummary, error)

	RecordUsage(ctx context.Context, rec UsageRecord) error
	UsageSince(ctx context.Context, provider string, since time.Time) (UsageSummary, error)

	GetCheckpoint(ctx context.Context, sourcePath string) (Checkpoint, bool, error)
	SaveCheckpoint(ctx context.Context, cp Checkpoint) error

	RecordTamper(ctx context.Context, ev TamperEvent) error
	ListTamperEvents(ctx context.Context, limit int) ([]TamperEvent, error)

	// IncrTriageExecs atomically increments and returns the persisted
	// muse triage exec count for day (YYYY-MM-DD, local). GetTriageExecs
	// returns the current count for day (0 when none recorded).
	IncrTriageExecs(day string) (int, error)
	GetTriageExecs(day string) (int, error)

	Coverage(ctx context.Context, now time.Time) (CoverageStats, error)

	RecordTriageStage(ctx context.Context, stage TriageStage) (int64, error)
	UpdateTriageStage(ctx context.Context, id int64, st TriageStage) error
	GetTriageStages(ctx context.Context, sessionKey string) ([]TriageStage, error)
	// GetTriageStagesBatch returns all triage stages keyed by session_key
	// (ordered by id ASC within each key) for the given sessionKeys in one
	// batched query.
	GetTriageStagesBatch(ctx context.Context, sessionKeys []string) (map[string][]TriageStage, error)
}
