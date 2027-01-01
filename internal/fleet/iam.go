package fleet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	RoleAdmin   = "admin"
	RoleAnalyst = "analyst"

	AuthMethodBearer = "bearer"
	AuthMethodSAML   = "saml"

	DefaultSessionIdleTTL     = 30 * time.Minute
	DefaultSessionAbsoluteTTL = 8 * time.Hour
	DefaultMaxActiveSessions  = 512

	TelemetrySchemaVersion = "nightjar.telemetry.v1"
)

var (
	ErrSessionInvalid = errors.New("invalid or expired session")
	ErrCSRFInvalid    = errors.New("invalid or missing csrf token")
	ErrForbiddenRole  = errors.New("insufficient role")
)

// Principal describes the authenticated human or automation caller on admin routes.
type Principal struct {
	Subject     string   `json:"subject"`
	Email       string   `json:"email,omitempty"`
	Role        string   `json:"role"`        // admin | analyst
	AuthMethod  string   `json:"auth_method"` // saml | bearer
	SessionID   string   `json:"session_id,omitempty"`
	AssertionID string   `json:"assertion_id,omitempty"`
	Groups      []string `json:"groups,omitempty"`
}

// HasRole reports whether the principal satisfies requiredRole (admin satisfies analyst).
func (p Principal) HasRole(requiredRole string) bool {
	if p.Role == RoleAdmin {
		return true
	}
	return p.Role == requiredRole && requiredRole != ""
}

// AdminSession is the server-side record for one browser SSO session.
// Plaintext session tokens are NEVER persisted — only their SHA-256 hex digest.
type AdminSession struct {
	SessionID     string    `json:"session_id"`
	TokenHash     string    `json:"-"`
	CSRFToken     string    `json:"-"`
	Principal     Principal `json:"principal"`
	CreatedAt     time.Time `json:"created_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	IdleExpiresAt time.Time `json:"idle_expires_at"`
	AbsExpiresAt  time.Time `json:"abs_expires_at"`
	Revoked       bool      `json:"revoked"`
}

// SessionManagerConfig tunes idle/absolute session lifetimes and cookie security.
type SessionManagerConfig struct {
	IdleTTL             time.Duration
	AbsoluteTTL         time.Duration
	MaxSessions         int
	RequireSecureCookie bool
	Now                 func() time.Time
}

// SessionManager manages opaque server-side SSO sessions with idle + absolute
// timeouts, per-session CSRF binding, and instant revocation.
type SessionManager struct {
	mu          sync.Mutex
	sessions    map[string]*AdminSession // tokenHash -> session
	idleTTL     time.Duration
	absTTL      time.Duration
	maxSessions int
	secure      bool
	now         func() time.Time
}

// NewSessionManager constructs a hardened server-side session manager.
func NewSessionManager(cfg SessionManagerConfig) *SessionManager {
	idle := cfg.IdleTTL
	if idle <= 0 {
		idle = DefaultSessionIdleTTL
	}
	abs := cfg.AbsoluteTTL
	if abs <= 0 {
		abs = DefaultSessionAbsoluteTTL
	}
	if idle > abs {
		idle = abs
	}
	maxSess := cfg.MaxSessions
	if maxSess <= 0 {
		maxSess = DefaultMaxActiveSessions
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &SessionManager{
		sessions:    make(map[string]*AdminSession),
		idleTTL:     idle,
		absTTL:      abs,
		maxSessions: maxSess,
		secure:      cfg.RequireSecureCookie,
		now:         nowFn,
	}
}

// CookieName returns the hardened cookie name (__Host- prefix when Secure is true).
func (m *SessionManager) CookieName() string {
	if m.secure {
		return "__Host-nightjar_session"
	}
	return "nightjar_session"
}

// Create mints a new 256-bit opaque session token + CSRF token for principal.
// Returns the plaintext session token (to place ONLY in an HttpOnly cookie),
// the CSRF token (for the browser header), and the session metadata.
func (m *SessionManager) Create(p Principal) (plainToken string, csrfToken string, sess AdminSession, err error) {
	if strings.TrimSpace(p.Subject) == "" {
		return "", "", AdminSession{}, errors.New("principal subject is required")
	}
	if p.Role != RoleAdmin && p.Role != RoleAnalyst {
		return "", "", AdminSession{}, fmt.Errorf("%w: %q", ErrForbiddenRole, p.Role)
	}
	plainToken, tokenHash, err := GenerateOpaqueToken("njf_sess_")
	if err != nil {
		return "", "", AdminSession{}, err
	}
	csrfToken, _, err = GenerateOpaqueToken("njf_csrf_")
	if err != nil {
		return "", "", AdminSession{}, err
	}
	sidRaw, _, err := GenerateOpaqueToken("sid_")
	if err != nil {
		return "", "", AdminSession{}, err
	}
	now := m.now().UTC()
	p.SessionID = sidRaw
	rec := &AdminSession{
		SessionID:     sidRaw,
		TokenHash:     tokenHash,
		CSRFToken:     csrfToken,
		Principal:     p,
		CreatedAt:     now,
		LastSeenAt:    now,
		IdleExpiresAt: now.Add(m.idleTTL),
		AbsExpiresAt:  now.Add(m.absTTL),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	if len(m.sessions) >= m.maxSessions {
		m.evictOldestLocked()
	}
	m.sessions[tokenHash] = rec
	return plainToken, csrfToken, *rec, nil
}

// Authenticate validates a plaintext session token, checks idle + absolute
// expiry, slides the idle window, and returns a copy of the session.
func (m *SessionManager) Authenticate(plainToken string) (AdminSession, error) {
	if strings.TrimSpace(plainToken) == "" {
		return AdminSession{}, ErrSessionInvalid
	}
	hash := HashToken(plainToken)
	now := m.now().UTC()

	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.sessions[hash]
	if !ok || rec.Revoked {
		return AdminSession{}, ErrSessionInvalid
	}
	if !now.Before(rec.AbsExpiresAt) || !now.Before(rec.IdleExpiresAt) {
		delete(m.sessions, hash)
		return AdminSession{}, ErrSessionInvalid
	}
	rec.LastSeenAt = now
	nextIdle := now.Add(m.idleTTL)
	if nextIdle.After(rec.AbsExpiresAt) {
		nextIdle = rec.AbsExpiresAt
	}
	rec.IdleExpiresAt = nextIdle
	return *rec, nil
}

// VerifyCSRF compares the presented X-Nightjar-CSRF token against the session's
// bound CSRF token in constant time.
func (m *SessionManager) VerifyCSRF(sess AdminSession, presented string) error {
	if sess.CSRFToken == "" || presented == "" {
		return ErrCSRFInvalid
	}
	if subtle.ConstantTimeCompare([]byte(sess.CSRFToken), []byte(presented)) != 1 {
		return ErrCSRFInvalid
	}
	return nil
}

// Revoke immediately invalidates one session token.
func (m *SessionManager) Revoke(plainToken string) bool {
	if strings.TrimSpace(plainToken) == "" {
		return false
	}
	hash := HashToken(plainToken)
	m.mu.Lock()
	defer m.mu.Unlock()
	if rec, ok := m.sessions[hash]; ok {
		rec.Revoked = true
		delete(m.sessions, hash)
		return true
	}
	return false
}

// RevokeAllForSubject terminates all active sessions belonging to subject.
func (m *SessionManager) RevokeAllForSubject(subject string) int {
	subject = strings.TrimSpace(subject)
	if subject == "" {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for k, rec := range m.sessions {
		if rec.Principal.Subject == subject || rec.Principal.Email == subject {
			rec.Revoked = true
			delete(m.sessions, k)
			n++
		}
	}
	return n
}

// SessionCookie builds an HttpOnly, SameSite=Lax session cookie.
func (m *SessionManager) SessionCookie(plainToken string) *http.Cookie {
	return &http.Cookie{
		Name:     m.CookieName(),
		Value:    plainToken,
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(m.absTTL.Seconds()),
	}
}

// ClearCookie builds an expired cookie that removes the session cookie from browsers.
func (m *SessionManager) ClearCookie() *http.Cookie {
	return &http.Cookie{
		Name:     m.CookieName(),
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   m.secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
	}
}

func (m *SessionManager) pruneLocked(now time.Time) {
	for k, rec := range m.sessions {
		if rec.Revoked || !now.Before(rec.AbsExpiresAt) || !now.Before(rec.IdleExpiresAt) {
			delete(m.sessions, k)
		}
	}
}

func (m *SessionManager) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	for k, rec := range m.sessions {
		if oldestKey == "" || rec.LastSeenAt.Before(oldestTime) {
			oldestKey = k
			oldestTime = rec.LastSeenAt
		}
	}
	if oldestKey != "" {
		delete(m.sessions, oldestKey)
	}
}

// TelemetryEvent is a structured, SIEM-shippable IAM/control-plane security event.
type TelemetryEvent struct {
	Schema     string    `json:"schema"`
	Timestamp  time.Time `json:"ts"`
	Category   string    `json:"category"` // iam | policy | device | alert | tamper | broker
	Action     string    `json:"action"`
	Outcome    string    `json:"outcome"` // allow | deny | error
	Actor      string    `json:"actor"`
	Role       string    `json:"role,omitempty"`
	AuthMethod string    `json:"auth_method,omitempty"`
	Target     string    `json:"target,omitempty"`
	DeviceID   string    `json:"device_id,omitempty"`
	Detail     string    `json:"detail,omitempty"`
	SourceIP   string    `json:"source_ip_hash,omitempty"`
}

// TelemetryEventFromAudit converts a durable fleet_audit_log entry into a
// ship-ready structured telemetry event.
func TelemetryEventFromAudit(a AuditEntry) TelemetryEvent {
	cat := "control_plane"
	outcome := "allow"
	switch {
	case strings.HasPrefix(a.Action, "saml_"), strings.HasPrefix(a.Action, "session_"), strings.HasPrefix(a.Action, "iam_"), strings.HasPrefix(a.Action, "iam."):
		cat = "iam"
	case strings.Contains(a.Action, "policy"):
		cat = "policy"
	case strings.Contains(a.Action, "device"), strings.Contains(a.Action, "enroll"), strings.Contains(a.Action, "maintenance"):
		cat = "device"
	case strings.Contains(a.Action, "alert"):
		cat = "alert"
	case strings.Contains(a.Action, "tamper"):
		cat = "tamper"
	case strings.Contains(a.Action, "broker"):
		cat = "broker"
	}
	if strings.Contains(a.Action, "fail") || strings.Contains(a.Action, "denied") || strings.Contains(a.Action, "rejected") || strings.Contains(a.Action, "replay") {
		outcome = "deny"
	}
	return TelemetryEvent{
		Schema:    TelemetrySchemaVersion,
		Timestamp: a.CreatedAt.UTC(),
		Category:  cat,
		Action:    a.Action,
		Outcome:   outcome,
		Actor:     a.Actor,
		Target:    a.Target,
		Detail:    a.Detail,
	}
}

// FormatTelemetryNDJSON marshals telemetry events as newline-delimited JSON
// suitable for Sentinel, Splunk HEC, Datadog, or Chronicle ingestion.
func FormatTelemetryNDJSON(events []TelemetryEvent) ([]byte, error) {
	var buf bytes.Buffer
	for _, ev := range events {
		if ev.Schema == "" {
			ev.Schema = TelemetrySchemaVersion
		}
		if ev.Timestamp.IsZero() {
			ev.Timestamp = time.Now().UTC()
		}
		line, err := json.Marshal(ev)
		if err != nil {
			return nil, fmt.Errorf("marshal telemetry event: %w", err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
	}
	return buf.Bytes(), nil
}

// TelemetryShipper pushes NDJSON telemetry batches to an external SIEM webhook
// over TLS 1.2+ with optional HMAC-SHA256 signing.
type TelemetryShipper struct {
	endpoint   string
	hmacSecret []byte
	authHeader string
	httpClient *http.Client
}

// TelemetryShipperConfig configures a SIEM webhook telemetry shipper.
type TelemetryShipperConfig struct {
	Endpoint   string
	HMACSecret string
	AuthHeader string // optional e.g. "Bearer <hec-token>"
	HTTPClient *http.Client
}

// NewTelemetryShipper validates the endpoint (HTTPS required unless loopback)
// and creates a bounded-timeout shipper.
func NewTelemetryShipper(cfg TelemetryShipperConfig) (*TelemetryShipper, error) {
	u, err := url.Parse(strings.TrimSpace(cfg.Endpoint))
	if err != nil || u.Host == "" {
		return nil, errors.New("valid telemetry webhook endpoint URL is required")
	}
	host := strings.ToLower(u.Hostname())
	isLoopback := host == "127.0.0.1" || host == "::1" || host == "localhost"
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback) {
		return nil, errors.New("telemetry webhook endpoint must use https (http allowed only on loopback)")
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	} else if hc.CheckRedirect == nil {
		cloned := *hc
		cloned.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
		hc = &cloned
	}
	return &TelemetryShipper{
		endpoint:   u.String(),
		hmacSecret: []byte(cfg.HMACSecret),
		authHeader: strings.TrimSpace(cfg.AuthHeader),
		httpClient: hc,
	}, nil
}

// Ship sends one NDJSON batch to the configured SIEM endpoint.
func (s *TelemetryShipper) Ship(ctx context.Context, events []TelemetryEvent) error {
	if len(events) == 0 {
		return nil
	}
	body, err := FormatTelemetryNDJSON(events)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if s.authHeader != "" {
		req.Header.Set("Authorization", s.authHeader)
	}
	if len(s.hmacSecret) > 0 {
		mac := hmac.New(sha256.New, s.hmacSecret)
		mac.Write(body)
		req.Header.Set("X-Nightjar-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("telemetry webhook returned status %d", resp.StatusCode)
	}
	return nil
}
