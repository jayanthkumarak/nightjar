package fleet

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

const (
	defaultFleetStaleAfter  = 5 * time.Minute
	maxFleetJSONBodyBytes   = 1 << 20 // 1 MiB cap for endpoint/admin JSON requests
	csrfHeaderName          = "X-Nightjar-CSRF"
	defaultExportLimit      = 200
	maxExportLimit          = 2000
	estimatedGuardianCost   = 0.0005
	estimatedL2Cost         = 0.003
	estimatedL3Cost         = 0.015
	telemetryShipTimeoutSec = 5
	telemetryQueueCapacity  = 256
	maxEnrollHostnameBytes  = 253
	maxEnrollFieldBytes     = 128
	maxEnrollSensors        = 32
	maxAuditFieldBytes      = 256
	maxAuditDetailBytes     = 512
	publicRateWindow        = time.Minute
	publicRateMaxPerIP      = 30
	publicRateMaxTrackedIPs = 4096
	samlReqCookieMaxAgeSec  = 300
	secureSAMLReqCookieName = "__Host-nightjar_saml_req"
	plainSAMLReqCookieName  = "nightjar_saml_req"
)

// BrokerDecider scores redacted evidence slices centrally so managed endpoints
// never hold vendor API keys. *decider.HTTPClient implements this interface.
type BrokerDecider interface {
	Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (decider.Response, error)
}

// BrokerTriager runs central L2/L3 triage on redacted packets.
// *triage.OpenAICompatRunner and *triage.AgentAPIRunner implement this interface.
type BrokerTriager interface {
	RunL2(ctx context.Context, pkt triage.Packet) (triage.Report, error)
	RunL3(ctx context.Context, pkt triage.Packet, l2 *triage.Report, disagreementReason string) (triage.Report, error)
}

// ServerConfig configures the central Nightjar Fleet HTTP server.
type ServerConfig struct {
	Store            *FleetStore
	AdminToken       string
	SAML             *SAMLProvider
	Sessions         *SessionManager
	TelemetryShipper *TelemetryShipper
	PolicyPubKey     ed25519.PublicKey
	PolicyPrivKey    ed25519.PrivateKey
	StaleAfter       time.Duration
	Budget           BrokerBudget
	Decider          BrokerDecider
	Triager          BrokerTriager
	Now              func() time.Time
}

type ipRateWindow struct {
	windowStart time.Time
	count       int
}

// Server serves the Nightjar Fleet control plane API, SAML 2.0 SSO endpoints,
// keyless inference broker, SIEM telemetry export, and embedded Fleet Console UI.
type Server struct {
	store          *FleetStore
	adminTokenHash string
	saml           *SAMLProvider
	sessions       *SessionManager
	shipper        *TelemetryShipper
	policyPubKey   ed25519.PublicKey
	policyPrivKey  ed25519.PrivateKey
	staleAfter     time.Duration
	budget         BrokerBudget
	decider        BrokerDecider
	triager        BrokerTriager
	now            func() time.Time
	mux            *http.ServeMux

	brokerMu sync.Mutex

	rateMu  sync.Mutex
	rateIPs map[string]ipRateWindow

	telemetryCh   chan TelemetryEvent
	telemetryDone chan struct{}
	closeOnce     sync.Once
}

// NewServer constructs a Fleet HTTP server. At least one administrative auth
// path (AdminToken or SAML) must be configured so the control plane never
// starts open.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Store == nil {
		return nil, errors.New("fleet server: store is required")
	}
	adminTok := strings.TrimSpace(cfg.AdminToken)
	if adminTok == "" && cfg.SAML == nil {
		return nil, errors.New("fleet server: at least one of admin token or SAML SSO must be configured")
	}
	staleAfter := cfg.StaleAfter
	if staleAfter <= 0 {
		staleAfter = defaultFleetStaleAfter
	}
	budget := cfg.Budget
	if budget.MaxDeviceCallsPerHour <= 0 && budget.MaxFleetCallsPerDay <= 0 && budget.MaxFleetUSDPerDay <= 0 {
		budget = DefaultBrokerBudget()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	sessions := cfg.Sessions
	if sessions == nil {
		sessions = NewSessionManager(SessionManagerConfig{RequireSecureCookie: true, Now: nowFn})
	}
	pub := cfg.PolicyPubKey
	if len(pub) == 0 && len(cfg.PolicyPrivKey) == ed25519.PrivateKeySize {
		pub = cfg.PolicyPrivKey.Public().(ed25519.PublicKey)
	}
	if len(pub) != 0 && len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("fleet server: invalid policy public key length")
	}
	if len(cfg.PolicyPrivKey) != 0 && len(cfg.PolicyPrivKey) != ed25519.PrivateKeySize {
		return nil, errors.New("fleet server: invalid policy private key length")
	}

	s := &Server{
		store:         cfg.Store,
		saml:          cfg.SAML,
		sessions:      sessions,
		shipper:       cfg.TelemetryShipper,
		policyPubKey:  pub,
		policyPrivKey: cfg.PolicyPrivKey,
		staleAfter:    staleAfter,
		budget:        budget,
		decider:       cfg.Decider,
		triager:       cfg.Triager,
		now:           nowFn,
		mux:           http.NewServeMux(),
		rateIPs:       make(map[string]ipRateWindow),
	}
	if adminTok != "" {
		s.adminTokenHash = HashToken(adminTok)
	}
	if s.shipper != nil {
		s.telemetryCh = make(chan TelemetryEvent, telemetryQueueCapacity)
		s.telemetryDone = make(chan struct{})
		go s.runTelemetryWorker()
	}
	s.registerRoutes()
	return s, nil
}

// Close flushes queued async SIEM telemetry events and stops the background
// shipper goroutine cleanly.
func (s *Server) Close() {
	s.closeOnce.Do(func() {
		if s.telemetryCh != nil {
			close(s.telemetryCh)
			<-s.telemetryDone
		}
	})
}

func (s *Server) runTelemetryWorker() {
	defer close(s.telemetryDone)
	for ev := range s.telemetryCh {
		shipCtx, cancel := context.WithTimeout(context.Background(), telemetryShipTimeoutSec*time.Second)
		_ = s.shipper.Ship(shipCtx, []TelemetryEvent{ev})
		cancel()
	}
}

// NewHTTPServer builds an *http.Server with hardened timeouts for serving s.
func (s *Server) NewHTTPServer(addr string) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
}

// ServeHTTP applies baseline security headers and dispatches to the router.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
	s.mux.ServeHTTP(w, r)
}

func (s *Server) registerRoutes() {
	// Liveness & Console UI
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /", s.handleConsoleUI)
	s.mux.HandleFunc("GET /console", s.handleConsoleUI)

	// SAML 2.0 SSO & Session lifecycle
	s.mux.HandleFunc("GET /auth/saml/metadata", s.handleSAMLMetadata)
	s.mux.HandleFunc("GET /auth/saml/login", s.handleSAMLLogin)
	s.mux.HandleFunc("POST /auth/saml/acs", s.handleSAMLACS)
	s.mux.HandleFunc("POST /auth/logout", s.handleLogout)

	// Managed endpoint API
	s.mux.HandleFunc("POST /api/v1/fleet/enroll", s.handleEnroll)
	s.mux.HandleFunc("POST /api/v1/fleet/heartbeat", s.withDeviceAuth(s.handleHeartbeat))
	s.mux.HandleFunc("POST /api/v1/fleet/alerts", s.withDeviceAuth(s.handleAlertIngest))
	s.mux.HandleFunc("POST /api/v1/fleet/tamper", s.withDeviceAuth(s.handleTamperIngest))
	s.mux.HandleFunc("POST /api/v1/fleet/broker/decide", s.withDeviceAuth(s.handleBrokerDecide))
	s.mux.HandleFunc("POST /api/v1/fleet/broker/triage", s.withDeviceAuth(s.handleBrokerTriage))

	// Analyst + Admin read/triage routes
	s.mux.HandleFunc("GET /api/v1/admin/me", s.withIAM(RoleAnalyst, s.handleMe))
	s.mux.HandleFunc("GET /api/v1/admin/overview", s.withIAM(RoleAnalyst, s.handleOverview))
	s.mux.HandleFunc("GET /api/v1/admin/devices", s.withIAM(RoleAnalyst, s.handleListDevices))
	s.mux.HandleFunc("GET /api/v1/admin/alerts", s.withIAM(RoleAnalyst, s.handleListAlerts))
	s.mux.HandleFunc("POST /api/v1/admin/alerts/{id}/resolve", s.withIAM(RoleAnalyst, s.handleResolveAlert))
	s.mux.HandleFunc("GET /api/v1/admin/tamper", s.withIAM(RoleAnalyst, s.handleListTamper))
	s.mux.HandleFunc("GET /api/v1/admin/policies/latest", s.withIAM(RoleAnalyst, s.handleLatestPolicy))
	s.mux.HandleFunc("GET /api/v1/admin/audit", s.withIAM(RoleAnalyst, s.handleListAudit))
	s.mux.HandleFunc("GET /api/v1/admin/telemetry/export", s.withIAM(RoleAnalyst, s.handleTelemetryExport))

	// Admin-only control-plane mutations
	s.mux.HandleFunc("POST /api/v1/admin/enrollment-tokens", s.withIAM(RoleAdmin, s.handleCreateEnrollmentToken))
	s.mux.HandleFunc("GET /api/v1/admin/enrollment-tokens", s.withIAM(RoleAdmin, s.handleListEnrollmentTokens))
	s.mux.HandleFunc("DELETE /api/v1/admin/enrollment-tokens/{id}", s.withIAM(RoleAdmin, s.handleRevokeEnrollmentToken))
	s.mux.HandleFunc("POST /api/v1/admin/devices/{id}/revoke", s.withIAM(RoleAdmin, s.handleRevokeDevice))
	s.mux.HandleFunc("POST /api/v1/admin/policies", s.withIAM(RoleAdmin, s.handlePublishPolicy))
	s.mux.HandleFunc("POST /api/v1/admin/maintenance-tokens", s.withIAM(RoleAdmin, s.handleMintMaintenanceToken))
	s.mux.HandleFunc("POST /api/v1/admin/sessions/revoke-subject", s.withIAM(RoleAdmin, s.handleRevokeSubjectSessions))
}

// --- Public Endpoint Rate Limiter ---

func (s *Server) allowPublicIP(r *http.Request) bool {
	ip := clientIPFromRemoteAddr(r.RemoteAddr)
	now := s.now()

	s.rateMu.Lock()
	defer s.rateMu.Unlock()

	if len(s.rateIPs) >= publicRateMaxTrackedIPs {
		for k, v := range s.rateIPs {
			if now.Sub(v.windowStart) >= publicRateWindow {
				delete(s.rateIPs, k)
			}
		}
		if len(s.rateIPs) >= publicRateMaxTrackedIPs {
			return false
		}
	}
	entry := s.rateIPs[ip]
	if entry.windowStart.IsZero() || now.Sub(entry.windowStart) >= publicRateWindow {
		s.rateIPs[ip] = ipRateWindow{windowStart: now, count: 1}
		return true
	}
	if entry.count >= publicRateMaxPerIP {
		return false
	}
	entry.count++
	s.rateIPs[ip] = entry
	return true
}

func clientIPFromRemoteAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(remoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(remoteAddr)
}

// --- Auth & IAM middleware ---

type iamContext struct {
	Principal Principal
	Session   *AdminSession
}

func (s *Server) withIAM(requiredRole string, next func(http.ResponseWriter, *http.Request, iamContext)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		ic, ok := s.authenticateIAM(w, r)
		if !ok {
			return
		}
		if !ic.Principal.HasRole(requiredRole) {
			s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "iam.rbac.denied", r.URL.Path,
				fmt.Sprintf("role=%s required=%s method=%s", ic.Principal.Role, requiredRole, r.Method))
			writeJSONError(w, http.StatusForbidden, "forbidden: insufficient role")
			return
		}
		next(w, r, ic)
	}
}

func (s *Server) authenticateIAM(w http.ResponseWriter, r *http.Request) (iamContext, bool) {
	// 1. Check Bearer admin token (CLI / break-glass automation; exempt from CSRF).
	if tok := extractBearerToken(r); tok != "" {
		if s.adminTokenHash != "" && VerifyTokenHash(tok, s.adminTokenHash) {
			return iamContext{
				Principal: Principal{
					Subject:    "token:admin",
					Role:       RoleAdmin,
					AuthMethod: "bearer_token",
				},
			}, true
		}
		writeJSONError(w, http.StatusUnauthorized, "unauthorized")
		return iamContext{}, false
	}

	// 2. Check hardened SAML session cookie.
	c, err := r.Cookie(s.sessions.CookieName())
	if err != nil || strings.TrimSpace(c.Value) == "" {
		writeJSONError(w, http.StatusUnauthorized, "authentication required")
		return iamContext{}, false
	}
	sess, err := s.sessions.Authenticate(c.Value)
	if err != nil {
		http.SetCookie(w, s.sessions.ClearCookie())
		writeJSONError(w, http.StatusUnauthorized, "session expired or invalid")
		return iamContext{}, false
	}

	// State-changing browser requests must present a valid per-session CSRF token.
	if isMutatingMethod(r.Method) {
		if err := s.sessions.VerifyCSRF(sess, r.Header.Get(csrfHeaderName)); err != nil {
			s.recordAuditAndShip(r.Context(), sess.Principal.Subject, "iam.csrf.rejected", r.URL.Path, r.Method)
			writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
			return iamContext{}, false
		}
	}
	return iamContext{
		Principal: sess.Principal,
		Session:   &sess,
	}, true
}

func (s *Server) withDeviceAuth(next func(http.ResponseWriter, *http.Request, Device)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		tok := extractBearerToken(r)
		if tok == "" {
			writeJSONError(w, http.StatusUnauthorized, "missing device bearer token")
			return
		}
		dev, err := s.store.AuthenticateDevice(r.Context(), tok)
		if errors.Is(err, ErrDeviceRevoked) {
			writeJSONError(w, http.StatusForbidden, "device revoked")
			return
		}
		if err != nil {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized device")
			return
		}
		next(w, r, dev)
	}
}

func extractBearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if len(h) < 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return ""
	}
	return strings.TrimSpace(h[7:])
}

func isMutatingMethod(m string) bool {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return false
	default:
		return true
	}
}

func (s *Server) samlReqCookieName() string {
	if strings.HasPrefix(s.sessions.CookieName(), "__Host-") {
		return secureSAMLReqCookieName
	}
	return plainSAMLReqCookieName
}

func (s *Server) samlReqCookie(reqID string) *http.Cookie {
	secure := strings.HasPrefix(s.sessions.CookieName(), "__Host-")
	sameSite := http.SameSiteLaxMode
	if secure {
		// Cross-site POST from corporate IdP to /auth/saml/acs requires SameSite=None + Secure.
		sameSite = http.SameSiteNoneMode
	}
	return &http.Cookie{
		Name:     s.samlReqCookieName(),
		Value:    reqID,
		Path:     "/",
		HttpOnly: true,
		Secure:   secure,
		SameSite: sameSite,
		MaxAge:   samlReqCookieMaxAgeSec,
	}
}

func (s *Server) clearSAMLReqCookie() *http.Cookie {
	c := s.samlReqCookie("")
	c.MaxAge = -1
	c.Expires = time.Unix(0, 0).UTC()
	return c
}

// --- Liveness & Console UI ---

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "ok",
		"saml_enabled": s.saml != nil,
		"token_auth":   s.adminTokenHash != "",
	})
}

func (s *Server) handleConsoleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/console" {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy",
		"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(fleetConsoleHTML)
}

// --- SAML 2.0 SSO & Session handlers ---

func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	if s.saml == nil {
		writeJSONError(w, http.StatusNotFound, "SAML SSO is not enabled")
		return
	}
	xmlBytes, err := s.saml.MetadataXML()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to render SAML metadata")
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(xmlBytes)
}

func (s *Server) handleSAMLLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.saml == nil {
		writeJSONError(w, http.StatusNotFound, "SAML SSO is not enabled")
		return
	}
	if !s.allowPublicIP(r) {
		writeJSONError(w, http.StatusTooManyRequests, "too many login attempts")
		return
	}
	relay := r.URL.Query().Get("next")
	if relay == "" {
		relay = r.URL.Query().Get("RelayState")
	}
	redirectURL, reqID, err := s.saml.StartLogin(relay)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to start SAML login")
		return
	}
	// Bind the AuthnRequest ID to this browser via an HttpOnly cookie to prevent SAML Login CSRF.
	http.SetCookie(w, s.samlReqCookie(reqID))
	http.Redirect(w, r, redirectURL, http.StatusFound)
}

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.saml == nil {
		writeJSONError(w, http.StatusNotFound, "SAML SSO is not enabled")
		return
	}
	if !s.allowPublicIP(r) {
		writeJSONError(w, http.StatusTooManyRequests, "too many authentication attempts")
		return
	}
	expectedReqID := ""
	if c, err := r.Cookie(s.samlReqCookieName()); err == nil {
		expectedReqID = strings.TrimSpace(c.Value)
	}
	http.SetCookie(w, s.clearSAMLReqCookie())

	principal, relayState, err := s.saml.ConsumeACSWithRequestID(w, r, expectedReqID)
	if err != nil {
		s.recordAuditAndShip(r.Context(), "anonymous", "iam.saml.login.failed", "/auth/saml/acs", truncateString(err.Error(), maxAuditDetailBytes))
		writeJSONError(w, http.StatusUnauthorized, "SAML authentication failed")
		return
	}
	plainToken, _, sess, err := s.sessions.Create(principal)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	http.SetCookie(w, s.sessions.SessionCookie(plainToken))
	s.recordAuditAndShip(r.Context(), principal.Subject, "iam.saml.login.success", sess.SessionID,
		fmt.Sprintf("role=%s assertion_id=%s", principal.Role, principal.AssertionID))
	http.Redirect(w, r, ValidateRelayState(relayState), http.StatusSeeOther)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	// Require a present session cookie so a cross-site POST (whose SameSite=Lax
	// cookie is omitted) cannot force-clear an authenticated user's session.
	c, err := r.Cookie(s.sessions.CookieName())
	if err != nil || strings.TrimSpace(c.Value) == "" {
		writeJSONError(w, http.StatusUnauthorized, "no active session cookie")
		return
	}
	sess, authErr := s.sessions.Authenticate(c.Value)
	if authErr == nil {
		if err := s.sessions.VerifyCSRF(sess, r.Header.Get(csrfHeaderName)); err != nil {
			writeJSONError(w, http.StatusForbidden, "invalid or missing CSRF token")
			return
		}
		s.sessions.Revoke(c.Value)
		s.recordAuditAndShip(r.Context(), sess.Principal.Subject, "iam.logout", sess.SessionID, "session revoked")
	}
	http.SetCookie(w, s.sessions.ClearCookie())
	writeJSON(w, http.StatusOK, map[string]any{"logged_out": true})
}

// --- Managed Endpoint API ---

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !s.allowPublicIP(r) {
		writeJSONError(w, http.StatusTooManyRequests, "too many enrollment attempts")
		return
	}
	var req EnrollRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.EnrollmentToken) == "" {
		writeJSONError(w, http.StatusBadRequest, "enrollment_token is required")
		return
	}
	hostname := strings.TrimSpace(req.Hostname)
	if hostname == "" || len(hostname) > maxEnrollHostnameBytes {
		writeJSONError(w, http.StatusBadRequest, "hostname is required and must be <= 253 bytes")
		return
	}
	osName := strings.TrimSpace(req.OS)
	arch := strings.TrimSpace(req.Arch)
	agentVer := strings.TrimSpace(req.AgentVersion)
	userRef := strings.TrimSpace(req.UserRef)
	if len(osName) > maxEnrollFieldBytes || len(arch) > maxEnrollFieldBytes ||
		len(agentVer) > maxEnrollFieldBytes || len(userRef) > maxEnrollFieldBytes {
		writeJSONError(w, http.StatusBadRequest, "enroll metadata field exceeds maximum length")
		return
	}
	if len(req.Sensors) > maxEnrollSensors {
		writeJSONError(w, http.StatusBadRequest, "too many sensors reported")
		return
	}

	plainDevToken, hashDevToken, err := GenerateOpaqueToken("njf_dev_")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to mint device token")
		return
	}
	now := s.now()
	// Always assign DeviceID server-side (empty DeviceID -> random dev-...) so
	// no enrollment token holder can overwrite or un-revoke an existing device.
	dev := Device{
		DeviceID:     "",
		Hostname:     hostname,
		OS:           osName,
		Arch:         arch,
		AgentVersion: agentVer,
		UserRef:      userRef,
		Status:       DeviceStatusActive,
		Sensors:      req.Sensors,
		TokenHash:    hashDevToken,
	}
	enrolled, err := s.store.ConsumeEnrollmentTokenAndEnroll(r.Context(), HashToken(req.EnrollmentToken), dev, now)
	if errors.Is(err, ErrInvalidEnrollmentToken) {
		s.recordAuditAndShip(r.Context(), hostname, "device.enroll.rejected", hostname, "invalid or exhausted enrollment token")
		writeJSONError(w, http.StatusUnauthorized, "invalid or exhausted enrollment token")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "enrollment failed")
		return
	}

	latest, err := s.store.LatestSignedPolicy(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load latest policy")
		return
	}
	pubB64 := ""
	if len(s.policyPubKey) == ed25519.PublicKeySize {
		pubB64 = EncodePublicKey(s.policyPubKey)
	}
	s.recordAuditAndShip(r.Context(), enrolled.DeviceID, "device.enroll", enrolled.DeviceID,
		fmt.Sprintf("hostname=%s os=%s/%s version=%s", enrolled.Hostname, enrolled.OS, enrolled.Arch, enrolled.AgentVersion))
	writeJSON(w, http.StatusCreated, EnrollResponse{
		DeviceID:        enrolled.DeviceID,
		DeviceToken:     plainDevToken,
		PolicyPublicKey: pubB64,
		LatestPolicy:    latest,
	})
}

func (s *Server) handleHeartbeat(w http.ResponseWriter, r *http.Request, dev Device) {
	var req HeartbeatRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now()
	updated, err := s.store.RecordHeartbeat(r.Context(), dev.DeviceID, req, now)
	if errors.Is(err, ErrDeviceRevoked) {
		writeJSONError(w, http.StatusForbidden, "device revoked")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "heartbeat failed")
		return
	}
	latest, err := s.store.LatestSignedPolicy(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load policy")
		return
	}
	if latest != nil && latest.Version <= req.PolicyVersion {
		latest = nil
	}
	writeJSON(w, http.StatusOK, HeartbeatResponse{
		Status:       updated.Status,
		ServerTime:   now,
		LatestPolicy: latest,
	})
}

func (s *Server) handleAlertIngest(w http.ResponseWriter, r *http.Request, dev Device) {
	var req AlertIngestRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, err := s.store.UpsertFleetAlerts(r.Context(), dev.DeviceID, req.SensorKind, req.Alerts, s.now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to store alerts")
		return
	}
	if n > 0 {
		s.emitTelemetry(TelemetryEvent{
			Schema:    TelemetrySchemaVersion,
			Timestamp: s.now(),
			Category:  "alert",
			Action:    "fleet.alerts.ingested",
			Outcome:   "allow",
			Actor:     dev.DeviceID,
			DeviceID:  dev.DeviceID,
			Target:    dev.Hostname,
			Detail:    fmt.Sprintf("ingested=%d sensor=%s", n, req.SensorKind),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"ingested": n})
}

func (s *Server) handleTamperIngest(w http.ResponseWriter, r *http.Request, dev Device) {
	var req TamperIngestRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	n, err := s.store.RecordFleetTamper(r.Context(), dev.DeviceID, req.SensorKind, req.Events, s.now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to store tamper events")
		return
	}
	if n > 0 {
		s.emitTelemetry(TelemetryEvent{
			Schema:    TelemetrySchemaVersion,
			Timestamp: s.now(),
			Category:  "tamper",
			Action:    "fleet.tamper.detected",
			Outcome:   "deny",
			Actor:     dev.DeviceID,
			DeviceID:  dev.DeviceID,
			Target:    dev.Hostname,
			Detail:    fmt.Sprintf("events=%d sensor=%s", n, req.SensorKind),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"recorded": n})
}

// reserveBrokerCall atomically checks per-device and fleet-wide quotas and
// persists the usage reservation BEFORE dispatching the upstream inference
// call, preventing concurrent TOCTOU bursts and client-disconnect accounting drops.
func (s *Server) reserveBrokerCall(ctx context.Context, deviceID, tier, model string, cost float64, now time.Time) error {
	s.brokerMu.Lock()
	defer s.brokerMu.Unlock()

	dbCtx := context.WithoutCancel(ctx)
	if s.budget.MaxDeviceCallsPerHour > 0 {
		n, err := s.store.DeviceBrokerCallsSince(dbCtx, deviceID, now.Add(-1*time.Hour))
		if err != nil {
			return err
		}
		if n >= s.budget.MaxDeviceCallsPerHour {
			return errors.New("device hourly broker quota exceeded")
		}
	}
	if s.budget.MaxFleetCallsPerDay > 0 || s.budget.MaxFleetUSDPerDay > 0 {
		sum, err := s.store.FleetBrokerUsageSince(dbCtx, now.Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if s.budget.MaxFleetCallsPerDay > 0 && sum.Calls >= s.budget.MaxFleetCallsPerDay {
			return errors.New("fleet daily broker call quota exceeded")
		}
		if s.budget.MaxFleetUSDPerDay > 0 && sum.CostUSD+cost > s.budget.MaxFleetUSDPerDay {
			return errors.New("fleet daily broker spend cap exceeded")
		}
	}
	return s.store.RecordBrokerUsage(dbCtx, BrokerUsageRecord{
		DeviceID:  deviceID,
		Tier:      tier,
		Model:     model,
		CostUSD:   cost,
		CreatedAt: now,
	})
}

func (s *Server) handleBrokerDecide(w http.ResponseWriter, r *http.Request, dev Device) {
	if s.decider == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "guardian broker not configured")
		return
	}
	var req BrokerDecideRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := s.now()
	if err := s.reserveBrokerCall(r.Context(), dev.DeviceID, "guardian", "guardian-decider", estimatedGuardianCost, now); err != nil {
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	resp, err := s.decider.Score(r.Context(), req.Slice, req.Hits)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "guardian scoring failed")
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleBrokerTriage(w http.ResponseWriter, r *http.Request, dev Device) {
	if s.triager == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "triage broker not configured")
		return
	}
	var req BrokerTriageRequest
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	tier := strings.ToLower(strings.TrimSpace(req.Tier))
	if tier != "l2" && tier != "l3" {
		writeJSONError(w, http.StatusBadRequest, "tier must be l2 or l3")
		return
	}
	cost := estimatedL2Cost
	if tier == "l3" {
		cost = estimatedL3Cost
	}
	now := s.now()
	if err := s.reserveBrokerCall(r.Context(), dev.DeviceID, tier, "triage-"+tier, cost, now); err != nil {
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
		return
	}
	var (
		rep triage.Report
		err error
	)
	if tier == "l2" {
		rep, err = s.triager.RunL2(r.Context(), req.Packet)
	} else {
		rep, err = s.triager.RunL3(r.Context(), req.Packet, req.L2Report, req.DisagreementReason)
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "triage broker failed")
		return
	}
	writeJSON(w, http.StatusOK, rep)
}

// --- Analyst & Admin handlers ---

func (s *Server) handleMe(w http.ResponseWriter, r *http.Request, ic iamContext) {
	resp := map[string]any{
		"principal":    ic.Principal,
		"saml_enabled": s.saml != nil,
	}
	if ic.Session != nil {
		resp["csrf_token"] = ic.Session.CSRFToken
		resp["expires_at"] = ic.Session.AbsExpiresAt
		resp["idle_deadline"] = ic.Session.IdleExpiresAt
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleOverview(w http.ResponseWriter, r *http.Request, ic iamContext) {
	ov, err := s.store.Overview(r.Context(), s.staleAfter, s.now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to load overview")
		return
	}
	if len(s.policyPubKey) == ed25519.PublicKeySize {
		ov.PolicyPublicKeyB64 = EncodePublicKey(s.policyPubKey)
	}
	ov.BrokerGuardianReady = s.decider != nil
	ov.BrokerTriageReady = s.triager != nil
	writeJSON(w, http.StatusOK, ov)
}

func (s *Server) handleListDevices(w http.ResponseWriter, r *http.Request, ic iamContext) {
	devices, err := s.store.ListDevices(r.Context(), s.staleAfter, s.now())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list devices")
		return
	}
	if devices == nil {
		devices = []Device{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

func (s *Server) handleListAlerts(w http.ResponseWriter, r *http.Request, ic iamContext) {
	status := strings.TrimSpace(r.URL.Query().Get("status"))
	severity := strings.TrimSpace(r.URL.Query().Get("severity"))
	limit := parseLimitQuery(r, 100, 500)
	alerts, err := s.store.ListFleetAlerts(r.Context(), status, severity, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list alerts")
		return
	}
	if alerts == nil {
		alerts = []FleetAlert{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"alerts": alerts})
}

func (s *Server) handleResolveAlert(w http.ResponseWriter, r *http.Request, ic iamContext) {
	alertID := strings.TrimSpace(r.PathValue("id"))
	if alertID == "" {
		writeJSONError(w, http.StatusBadRequest, "alert id is required")
		return
	}
	var body struct {
		DeviceID string `json:"device_id"`
		Status   string `json:"status"`
	}
	if err := decodeJSONBody(w, r, &body, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	deviceID := strings.TrimSpace(body.DeviceID)
	if deviceID == "" {
		writeJSONError(w, http.StatusBadRequest, "device_id is required")
		return
	}
	status := strings.TrimSpace(body.Status)
	if status == "" {
		status = "resolved"
	}
	err := s.store.ResolveFleetAlert(r.Context(), deviceID, alertID, status, ic.Principal.Subject, s.now())
	if errors.Is(err, ErrInvalidResolutionStatus) {
		writeJSONError(w, http.StatusBadRequest, "invalid resolution status")
		return
	}
	if errors.Is(err, ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "alert not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to resolve alert")
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "alert.resolve", deviceID+"/"+alertID, "status="+status)
	writeJSON(w, http.StatusOK, map[string]any{
		"device_id":   deviceID,
		"alert_id":    alertID,
		"status":      status,
		"resolved_by": ic.Principal.Subject,
	})
}

func (s *Server) handleListTamper(w http.ResponseWriter, r *http.Request, ic iamContext) {
	deviceID := strings.TrimSpace(r.URL.Query().Get("device_id"))
	limit := parseLimitQuery(r, 100, 500)
	events, err := s.store.ListFleetTamper(r.Context(), deviceID, limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list tamper events")
		return
	}
	if events == nil {
		events = []FleetTamperEvent{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"events": events})
}

func (s *Server) handleLatestPolicy(w http.ResponseWriter, r *http.Request, ic iamContext) {
	latest, err := s.store.LatestSignedPolicy(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to fetch policy")
		return
	}
	if latest == nil {
		writeJSON(w, http.StatusOK, map[string]any{"policy": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"policy": latest})
}

func (s *Server) handleListAudit(w http.ResponseWriter, r *http.Request, ic iamContext) {
	limit := parseLimitQuery(r, 100, 1000)
	entries, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list audit log")
		return
	}
	if entries == nil {
		entries = []AuditEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) handleTelemetryExport(w http.ResponseWriter, r *http.Request, ic iamContext) {
	limit := parseLimitQuery(r, defaultExportLimit, maxExportLimit)
	entries, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to export telemetry")
		return
	}
	events := make([]TelemetryEvent, 0, len(entries))
	for _, a := range entries {
		events = append(events, TelemetryEventFromAudit(a))
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "json" {
		writeJSON(w, http.StatusOK, map[string]any{
			"schema_version": TelemetrySchemaVersion,
			"count":          len(events),
			"events":         events,
		})
		return
	}
	ndjson, err := FormatTelemetryNDJSON(events)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to encode telemetry NDJSON")
		return
	}
	w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="nightjar-fleet-telemetry.ndjson"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(ndjson)
}

// --- Admin-only control-plane handlers ---

func (s *Server) handleCreateEnrollmentToken(w http.ResponseWriter, r *http.Request, ic iamContext) {
	var req struct {
		Label    string `json:"label"`
		MaxUses  int    `json:"max_uses"`
		TTLHours int    `json:"ttl_hours"`
	}
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.MaxUses <= 0 {
		req.MaxUses = 1
	}
	if req.MaxUses > 500 {
		req.MaxUses = 500
	}
	if req.TTLHours <= 0 {
		req.TTLHours = 24
	}
	if req.TTLHours > 24*30 {
		req.TTLHours = 24 * 30
	}
	plain, hash, err := GenerateOpaqueToken("njf_enr_")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to mint enrollment token")
		return
	}
	now := s.now()
	tok := EnrollmentToken{
		ID:        "tok-" + hash[:12],
		Label:     truncateString(strings.TrimSpace(req.Label), maxEnrollFieldBytes),
		TokenHash: hash,
		MaxUses:   req.MaxUses,
		ExpiresAt: now.Add(time.Duration(req.TTLHours) * time.Hour),
		CreatedAt: now,
	}
	if err := s.store.CreateEnrollmentToken(r.Context(), tok); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to save enrollment token")
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "enrollment_token.create", tok.ID,
		fmt.Sprintf("label=%q max_uses=%d ttl_hours=%d", tok.Label, tok.MaxUses, req.TTLHours))
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":       tok,
		"plain_token": plain,
	})
}

func (s *Server) handleListEnrollmentTokens(w http.ResponseWriter, r *http.Request, ic iamContext) {
	tokens, err := s.store.ListEnrollmentTokens(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to list enrollment tokens")
		return
	}
	if tokens == nil {
		tokens = []EnrollmentToken{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": tokens})
}

func (s *Server) handleRevokeEnrollmentToken(w http.ResponseWriter, r *http.Request, ic iamContext) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "token id is required")
		return
	}
	err := s.store.RevokeEnrollmentToken(r.Context(), id)
	if errors.Is(err, ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "enrollment token not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke enrollment token")
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "enrollment_token.revoke", id, "revoked")
	writeJSON(w, http.StatusOK, map[string]any{"revoked": id})
}

func (s *Server) handleRevokeDevice(w http.ResponseWriter, r *http.Request, ic iamContext) {
	deviceID := strings.TrimSpace(r.PathValue("id"))
	if deviceID == "" {
		writeJSONError(w, http.StatusBadRequest, "device id is required")
		return
	}
	err := s.store.RevokeDevice(r.Context(), deviceID, s.now())
	if errors.Is(err, ErrNotFound) {
		writeJSONError(w, http.StatusNotFound, "device not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to revoke device")
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "device.revoke", deviceID, "revoked by admin")
	writeJSON(w, http.StatusOK, map[string]any{"device_id": deviceID, "status": DeviceStatusRevoked})
}

func (s *Server) handlePublishPolicy(w http.ResponseWriter, r *http.Request, ic iamContext) {
	var req struct {
		Signed *SignedPolicyBundle `json:"signed,omitempty"`
		Bundle *PolicyBundle       `json:"bundle,omitempty"`
	}
	if err := decodeJSONBody(w, r, &req, maxFleetJSONBodyBytes); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	var signed SignedPolicyBundle
	switch {
	case req.Signed != nil:
		if len(s.policyPubKey) != ed25519.PublicKeySize {
			writeJSONError(w, http.StatusBadRequest, "server has no pinned policy public key configured")
			return
		}
		signed = *req.Signed
	case req.Bundle != nil:
		if len(s.policyPrivKey) != ed25519.PrivateKeySize {
			writeJSONError(w, http.StatusBadRequest, "server has no policy signing private key configured; upload a pre-signed bundle")
			return
		}
		b := *req.Bundle
		if b.SchemaVersion == 0 {
			b.SchemaVersion = PolicySchemaVersion
		}
		if b.Version <= 0 {
			nextVer, err := s.store.NextPolicyVersion(r.Context())
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "failed to allocate policy version")
				return
			}
			b.Version = nextVer
		}
		b.PublishedAt = s.now()
		b.PublishedBy = ic.Principal.Subject
		var err error
		signed, err = SignPolicyBundle(b, s.policyPrivKey)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	default:
		writeJSONError(w, http.StatusBadRequest, "either signed or bundle payload is required")
		return
	}

	nextMinVer, err := s.store.NextPolicyVersion(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to check policy version")
		return
	}
	if _, err := VerifyPolicyBundle(signed, s.policyPubKey, nextMinVer); err != nil {
		writeJSONError(w, http.StatusBadRequest, "policy verification failed: "+err.Error())
		return
	}
	if err := s.store.SaveSignedPolicy(r.Context(), signed, ic.Principal.Subject, s.now()); err != nil {
		writeJSONError(w, http.StatusConflict, err.Error())
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "policy.publish",
		fmt.Sprintf("v%d", signed.Version), "Ed25519-signed policy bundle published")
	writeJSON(w, http.StatusCreated, map[string]any{"policy": signed})
}

func (s *Server) handleMintMaintenanceToken(w http.ResponseWriter, r *http.Request, ic iamContext) {
	if len(s.policyPrivKey) != ed25519.PrivateKeySize {
		writeJSONError(w, http.StatusBadRequest, "policy signing private key is required to mint maintenance tokens")
		return
	}
	var req struct {
		DeviceID   string `json:"device_id"`
		Reason     string `json:"reason"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	if err := decodeJSONBody(w, r, &req, 64<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ttl := time.Duration(req.TTLMinutes) * time.Minute
	if ttl <= 0 {
		ttl = 30 * time.Minute
	}
	tok, err := MintMaintenanceToken(req.DeviceID, ic.Principal.Subject, req.Reason, ttl, s.policyPrivKey, s.now())
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "maintenance_token.mint", req.DeviceID,
		fmt.Sprintf("ttl=%s reason=%q", ttl, req.Reason))
	writeJSON(w, http.StatusCreated, map[string]any{"maintenance_token": tok})
}

func (s *Server) handleRevokeSubjectSessions(w http.ResponseWriter, r *http.Request, ic iamContext) {
	var req struct {
		Subject string `json:"subject"`
	}
	if err := decodeJSONBody(w, r, &req, 16<<10); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	subj := strings.TrimSpace(req.Subject)
	if subj == "" {
		writeJSONError(w, http.StatusBadRequest, "subject is required")
		return
	}
	n := s.sessions.RevokeAllForSubject(subj)
	s.recordAuditAndShip(r.Context(), ic.Principal.Subject, "iam.session.revoke_subject", subj,
		fmt.Sprintf("revoked_sessions=%d", n))
	writeJSON(w, http.StatusOK, map[string]any{"subject": subj, "revoked_sessions": n})
}

// --- Audit & Telemetry helpers ---

func (s *Server) recordAuditAndShip(ctx context.Context, actor, action, target, detail string) {
	now := s.now()
	actor = truncateString(actor, maxAuditFieldBytes)
	action = truncateString(action, maxAuditFieldBytes)
	target = truncateString(target, maxAuditFieldBytes)
	detail = truncateString(detail, maxAuditDetailBytes)
	_ = s.store.AppendAudit(ctx, actor, action, target, detail, now)
	if s.shipper != nil {
		ev := TelemetryEventFromAudit(AuditEntry{
			ID:        now.UnixNano(),
			Actor:     actor,
			Action:    action,
			Target:    target,
			Detail:    detail,
			CreatedAt: now,
		})
		s.emitTelemetry(ev)
	}
}

func (s *Server) emitTelemetry(ev TelemetryEvent) {
	if s.telemetryCh == nil {
		return
	}
	select {
	case s.telemetryCh <- ev:
	default:
		// Drop rather than stalling HTTP handlers if SIEM webhook is slow/down.
	}
}

func truncateString(v string, maxLen int) string {
	if maxLen <= 0 || len(v) <= maxLen {
		return v
	}
	return v[:maxLen]
}

// --- JSON helpers ---

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return errors.New("empty request body")
		}
		return errors.New("invalid JSON request body")
	}
	return nil
}

func parseLimitQuery(r *http.Request, defVal, maxVal int) int {
	raw := strings.TrimSpace(r.URL.Query().Get("limit"))
	if raw == "" {
		return defVal
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return defVal
	}
	if n > maxVal {
		return maxVal
	}
	return n
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
