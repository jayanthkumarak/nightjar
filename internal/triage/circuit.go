package triage

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/redact"
)

// Provider quota / rate-limit / auth sentinels. When a runner observes
// such a failure it trips its ProviderCircuit and returns an error
// wrapping the matching sentinel so callers can errors.Is cleanly.
var (
	ErrQuotaExhausted = errors.New("triage provider quota exhausted")
	ErrRateLimited    = errors.New("triage provider rate limited")
	ErrAuthFailed     = errors.New("triage provider auth failed")
)

// Health states reported by ProviderCircuit.Status.
const (
	HealthStateHealthy     = "healthy"
	HealthStateDegraded    = "degraded"
	HealthStateQuotaPaused = "quota_paused"
	HealthStateAuthError   = "auth_error"
	HealthStateOff         = "off"
)

// ProviderHealthStatus is the sanitized, JSON-safe health snapshot of one
// triage provider circuit. Reason is always secret-scrubbed.
type ProviderHealthStatus struct {
	Provider            string     `json:"provider"`
	Tier                string     `json:"tier,omitempty"`
	State               string     `json:"state"`
	ErrorClass          string     `json:"error_class,omitempty"`
	Reason              string     `json:"reason,omitempty"`
	PausedUntil         *time.Time `json:"paused_until,omitempty"`
	ConsecutiveFailures int        `json:"consecutive_failures,omitempty"`
	LastFailureAt       *time.Time `json:"last_failure_at,omitempty"`
	LastSuccessAt       *time.Time `json:"last_success_at,omitempty"`
}

// HealthReporter is implemented by every triage runner so the cockpit can
// surface provider health and operators can clear a tripped circuit.
type HealthReporter interface {
	ProviderHealth(now time.Time) []ProviderHealthStatus
	ResetHealth()
}

var (
	quotaCodeRe  = regexp.MustCompile(`(?i)\b402\b`)
	rateCodeRe   = regexp.MustCompile(`(?i)\b429\b`)
	authCodeRe   = regexp.MustCompile(`(?i)\b401\b|\b403\b`)
	windowLimRe  = regexp.MustCompile(`(?i)window[^\n]{0,40}exhaust`)
	limitReachRe = regexp.MustCompile(`(?i)limit[^\n]{0,40}reached`)
	invalidKeyRe = regexp.MustCompile(`(?i)invalid[^\n]{0,20}(api[_ -]?key|x-api-key)`)
	whitespaceRe = regexp.MustCompile(`\s+`)
)

// ClassifyProviderError maps a provider error to its class, pause duration
// and a sanitized one-line summary (secret-scrubbed, newlines stripped,
// capped at 180 runes). Unrecognized errors return class "".
func ClassifyProviderError(err error) (class string, pause time.Duration, summary string) {
	if err == nil {
		return "", 0, ""
	}
	summary = sanitizeProviderSummary(err.Error())
	switch {
	case errors.Is(err, ErrQuotaExhausted):
		return "quota_exhausted", 30 * time.Minute, summary
	case errors.Is(err, ErrRateLimited):
		return "rate_limited", 5 * time.Minute, summary
	case errors.Is(err, ErrAuthFailed):
		return "auth_failed", 15 * time.Minute, summary
	}
	text := err.Error()
	lower := strings.ToLower(text)
	// Explicit quota indicators win over an accompanying 429 (for
	// example "HTTP 429: insufficient_quota" is a 30m quota pause),
	// while an explicit rate-limit message ("rate limit reached")
	// wins over the generic limit-reached quota pattern below.
	if quotaCodeRe.MatchString(text) ||
		strings.Contains(lower, "5-hour") || strings.Contains(lower, "5 hour") ||
		strings.Contains(lower, "five-hour") || strings.Contains(lower, "five hour") ||
		strings.Contains(lower, "usage limit") || strings.Contains(lower, "usage_limit") ||
		strings.Contains(lower, "usage-limit") ||
		strings.Contains(lower, "quota") ||
		strings.Contains(lower, "insufficient_quota") ||
		strings.Contains(lower, "billing") ||
		strings.Contains(lower, "credits") {
		return "quota_exhausted", 30 * time.Minute, summary
	}
	if rateCodeRe.MatchString(text) ||
		strings.Contains(lower, "rate limit") || strings.Contains(lower, "rate_limit") ||
		strings.Contains(lower, "rate-limit") || strings.Contains(lower, "ratelimit") ||
		strings.Contains(lower, "too many requests") || strings.Contains(lower, "too-many-requests") {
		return "rate_limited", 5 * time.Minute, summary
	}
	if windowLimRe.MatchString(text) || limitReachRe.MatchString(text) {
		return "quota_exhausted", 30 * time.Minute, summary
	}
	if authCodeRe.MatchString(text) ||
		strings.Contains(lower, "unauthorized") ||
		strings.Contains(lower, "unauthenticated") ||
		strings.Contains(lower, "authentication failed") ||
		strings.Contains(lower, "authentication_error") ||
		strings.Contains(lower, "not logged in") ||
		strings.Contains(lower, "invalid api key") ||
		strings.Contains(lower, "invalid-api-key") ||
		strings.Contains(lower, "invalid_api_key") ||
		invalidKeyRe.MatchString(text) {
		return "auth_failed", 15 * time.Minute, summary
	}
	return "", 0, summary
}

func sanitizeProviderSummary(s string) string {
	cleaned, _ := redact.NewScrubber(nil).Text(s)
	cleaned = whitespaceRe.ReplaceAllString(cleaned, " ")
	cleaned = strings.TrimSpace(cleaned)
	if runes := []rune(cleaned); len(runes) > 180 {
		cleaned = strings.TrimSpace(string(runes[:180]))
	}
	return cleaned
}

// ProviderCircuit is a per-provider pause gate. Quota / rate-limit / auth
// failures trip it immediately; 3 consecutive generic failures trip a
// short degraded pause. When now reaches pausedUntil the circuit expires
// back to healthy (LastFailureAt is preserved for visibility).
type ProviderCircuit struct {
	mu       sync.Mutex
	provider string
	tier     string
	// now is an optional clock used when a caller passes a zero time;
	// tests may set it to a fake clock. Nil means time.Now.
	now func() time.Time

	consecutiveFailures int
	pausedUntil         *time.Time
	lastFailureAt       *time.Time
	lastSuccessAt       *time.Time
	errorClass          string
	reason              string
	// gen increments whenever a pause is set or extended and on
	// Reset. An attempt captures gen via Begin before executing;
	// RecordSuccess only applies when the generation is unchanged,
	// so a stale success from a concurrent request that started
	// before a quota trip can never clear the new pause.
	gen uint64
}

// NewProviderCircuit builds a circuit for provider (e.g. "muse") serving
// tier ("L2", "L3", "L2/L3" or "").
func NewProviderCircuit(provider, tier string) *ProviderCircuit {
	return &ProviderCircuit{
		provider: provider,
		tier:     tier,
		now:      func() time.Time { return time.Now().UTC() },
	}
}

func (c *ProviderCircuit) clockNow() time.Time {
	if c != nil && c.now != nil {
		return c.now()
	}
	return time.Now().UTC()
}

// resolveNow prefers the explicit argument, falling back to the circuit
// clock when the argument is the zero time.
func (c *ProviderCircuit) resolveNow(now time.Time) time.Time {
	if !now.IsZero() {
		return now
	}
	return c.clockNow()
}

// expireLocked clears an elapsed pause. Caller must hold c.mu.
func (c *ProviderCircuit) expireLocked(now time.Time) {
	if c.pausedUntil != nil && !now.Before(*c.pausedUntil) {
		c.pausedUntil = nil
		c.errorClass = ""
		c.reason = ""
	}
}

func copyTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// statusLocked builds the status snapshot. Caller must hold c.mu and must
// have called expireLocked(now) first.
func (c *ProviderCircuit) statusLocked() ProviderHealthStatus {
	state := HealthStateHealthy
	if c.pausedUntil != nil {
		switch c.errorClass {
		case "quota_exhausted", "rate_limited":
			state = HealthStateQuotaPaused
		case "auth_failed":
			state = HealthStateAuthError
		default:
			state = HealthStateDegraded
		}
	}
	return ProviderHealthStatus{
		Provider:            c.provider,
		Tier:                c.tier,
		State:               state,
		ErrorClass:          c.errorClass,
		Reason:              c.reason,
		PausedUntil:         copyTimePtr(c.pausedUntil),
		ConsecutiveFailures: c.consecutiveFailures,
		LastFailureAt:       copyTimePtr(c.lastFailureAt),
		LastSuccessAt:       copyTimePtr(c.lastSuccessAt),
	}
}

// Begin captures the current circuit generation and pause state at now.
// Callers capture gen before executing an attempt and pass it back to
// RecordSuccess; when now has reached pausedUntil the pause expires.
func (c *ProviderCircuit) Begin(now time.Time) (gen uint64, paused bool, st ProviderHealthStatus) {
	if c == nil {
		return 0, false, ProviderHealthStatus{State: HealthStateOff}
	}
	now = c.resolveNow(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	return c.gen, c.pausedUntil != nil, c.statusLocked()
}

// IsPaused reports whether the circuit is currently paused at now. When
// now has reached pausedUntil the pause expires and false is returned.
func (c *ProviderCircuit) IsPaused(now time.Time) (bool, ProviderHealthStatus) {
	if c == nil {
		return false, ProviderHealthStatus{State: HealthStateOff}
	}
	now = c.resolveNow(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	st := c.statusLocked()
	return c.pausedUntil != nil, st
}

// Status returns the health snapshot at now (expiring an elapsed pause).
func (c *ProviderCircuit) Status(now time.Time) ProviderHealthStatus {
	if c == nil {
		return ProviderHealthStatus{State: HealthStateOff}
	}
	now = c.resolveNow(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	return c.statusLocked()
}

// RecordSuccess clears consecutive failures and any active pause, but
// only when gen still matches the generation captured by Begin before
// the attempt executed. A stale success (gen mismatch, meaning another
// request tripped or extended a pause in the meantime) is rejected so
// it can never wipe a newly opened quota pause.
func (c *ProviderCircuit) RecordSuccess(now time.Time, gen uint64) {
	if c == nil {
		return
	}
	now = c.resolveNow(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	if c.gen != gen {
		return
	}
	c.consecutiveFailures = 0
	c.pausedUntil = nil
	c.errorClass = ""
	c.reason = ""
	t := now
	c.lastSuccessAt = &t
}

// RecordFailure records a failed attempt and returns its error class
// ("quota_exhausted" | "rate_limited" | "auth_failed" | "error"). Quota,
// rate-limit and auth classes trip the pause immediately (30m / 5m / 15m);
// generic errors trip a 2m degraded pause after 3 consecutive failures.
func (c *ProviderCircuit) RecordFailure(now time.Time, err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrTriageUnavailable) {
		// Local admission/budget refusal, not a provider failure:
		// never count it toward a pause.
		return "unavailable"
	}
	class, pause, summary := ClassifyProviderError(err)
	effective := class
	if effective == "" {
		effective = "error"
	}
	if c == nil {
		return effective
	}
	now = c.resolveNow(now)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.expireLocked(now)
	c.consecutiveFailures++
	t := now
	c.lastFailureAt = &t
	alreadyPaused := c.pausedUntil != nil && now.Before(*c.pausedUntil)
	if alreadyPaused && class == "" {
		// A generic failure while quota/auth-paused must not clear or
		// downgrade the active pause classification.
		return effective
	}
	if pause > 0 {
		until := now.Add(pause)
		if c.pausedUntil != nil && c.pausedUntil.After(until) {
			// Preserve the stronger active pause: a shorter
			// rate-limit pause must never overwrite a longer
			// quota pause already in effect.
			return effective
		}
		c.errorClass = effective
		c.reason = summary
		c.pausedUntil = &until
		c.gen++
		return effective
	}
	c.errorClass = effective
	c.reason = summary
	if c.consecutiveFailures >= 3 {
		until := now.Add(2 * time.Minute)
		c.pausedUntil = &until
		c.gen++
	}
	return effective
}

// Reset clears the pause, failure counters and timestamps.
func (c *ProviderCircuit) Reset() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.consecutiveFailures = 0
	c.pausedUntil = nil
	c.lastFailureAt = nil
	c.lastSuccessAt = nil
	c.errorClass = ""
	c.reason = ""
	c.gen++
}

// sentinelForClass maps an error class to its sentinel (nil if none).
func sentinelForClass(class string) error {
	switch class {
	case "quota_exhausted":
		return ErrQuotaExhausted
	case "rate_limited":
		return ErrRateLimited
	case "auth_failed":
		return ErrAuthFailed
	}
	return nil
}

// wrapProviderError wraps err with the matching quota/rate/auth sentinel
// (using the sanitized summary, never the raw error text) while leaving
// generic errors untouched so existing errors.Is checks keep working.
func wrapProviderError(err error) error {
	if err == nil {
		return nil
	}
	class, _, summary := ClassifyProviderError(err)
	sentinel := sentinelForClass(class)
	if sentinel == nil || errors.Is(err, sentinel) {
		return err
	}
	if summary == "" {
		return fmt.Errorf("%w", sentinel)
	}
	return fmt.Errorf("%w: %s", sentinel, summary)
}

// pausedErrorFromStatus builds the fail-fast error returned while a
// circuit is paused. It wraps the sentinel matching the pause class
// (ErrTriageUnavailable for a generic degraded pause).
func pausedErrorFromStatus(st ProviderHealthStatus) error {
	sentinel := sentinelForClass(st.ErrorClass)
	if sentinel == nil {
		sentinel = ErrTriageUnavailable
	}
	provider := st.Provider
	if provider == "" {
		provider = "unknown"
	}
	var b strings.Builder
	fmt.Fprintf(&b, ": provider %s paused", provider)
	if st.PausedUntil != nil {
		fmt.Fprintf(&b, " until %s", st.PausedUntil.Format(time.RFC3339))
	}
	if st.Reason != "" {
		fmt.Fprintf(&b, ": %s", st.Reason)
	}
	return fmt.Errorf("%w%s", sentinel, b.String())
}

// checkPaused returns a fail-fast error when the circuit is paused at now.
func (c *ProviderCircuit) checkPaused(now time.Time) error {
	if c == nil {
		return nil
	}
	paused, st := c.IsPaused(now)
	if !paused {
		return nil
	}
	return pausedErrorFromStatus(st)
}
