package fleet

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
)

const (
	maxSAMLACSBodyBytes  = 256 << 10 // 256 KiB cap on SAMLResponse POST body
	pendingRequestTTL    = 5 * time.Minute
	maxPendingRequests   = 1024
	maxSeenAssertions    = 8192
	defaultSAMLClockSkew = 2 * time.Minute
)

var (
	ErrSAMLNotConfigured = errors.New("saml sso not configured")
	ErrInvalidRequestID  = errors.New("unknown or expired saml request id")
	ErrAssertionReplayed = errors.New("saml assertion replay detected")
	ErrNoMappedRole      = errors.New("saml user has no mapped fleet role")
	ErrInvalidAssertion  = errors.New("invalid saml assertion")
)

// SAMLConfig configures SP-initiated SAML 2.0 SSO for the Nightjar Fleet
// cockpit and admin API.
type SAMLConfig struct {
	EntityID            string   // e.g. https://fleet.company.com/auth/saml/metadata
	ACSURL              string   // e.g. https://fleet.company.com/auth/saml/acs
	IDPMetadataXML      []byte   // pinned IdP metadata XML (Okta, Entra ID, Google Workspace, etc.)
	SPCertPEM           []byte   // optional PEM-encoded SP certificate
	SPKeyPEM            []byte   // optional PEM-encoded SP private key
	AdminGroups         []string // IdP group names granted RoleAdmin
	AnalystGroups       []string // IdP group names granted RoleAnalyst
	GroupAttributeNames []string // optional override for SAML group attribute names
	EmailAttributeNames []string // optional override for SAML email attribute names
	AllowIDPInitiated   bool     // default false (fail-closed SP-initiated InResponseTo enforcement)
	ClockSkew           time.Duration
	Now                 func() time.Time
}

// SAMLProvider handles SAML 2.0 metadata generation, SP-initiated AuthnRequest
// tracking, XML-DSig assertion validation (via patched crewjam/saml v0.6.5),
// replay protection, and fail-closed RBAC role mapping.
type SAMLProvider struct {
	sp                *saml.ServiceProvider
	adminGroups       map[string]struct{}
	analystGroups     map[string]struct{}
	groupAttrs        []string
	emailAttrs        []string
	allowIDPInitiated bool
	clockSkew         time.Duration
	now               func() time.Time

	mu              sync.Mutex
	pendingRequests map[string]time.Time // requestID -> expiresAt
	seenAssertions  map[string]time.Time // assertionID -> expiresAt
}

// NewSAMLProvider parses pinned IdP metadata and initializes a hardened SAML 2.0
// Service Provider.
func NewSAMLProvider(cfg SAMLConfig) (*SAMLProvider, error) {
	if strings.TrimSpace(cfg.EntityID) == "" {
		return nil, errors.New("saml entity_id is required")
	}
	acsURL, err := url.Parse(strings.TrimSpace(cfg.ACSURL))
	if err != nil || acsURL.Host == "" {
		return nil, errors.New("valid saml acs_url is required")
	}
	host := strings.ToLower(acsURL.Hostname())
	isLoopback := host == "127.0.0.1" || host == "::1" || host == "localhost"
	if acsURL.Scheme != "https" && !(acsURL.Scheme == "http" && isLoopback) {
		return nil, errors.New("saml acs_url must use https (http allowed only on loopback)")
	}
	if len(cfg.IDPMetadataXML) == 0 {
		return nil, errors.New("pinned idp_metadata_xml is required")
	}
	if len(cfg.AdminGroups) == 0 && len(cfg.AnalystGroups) == 0 {
		return nil, errors.New("at least one admin_groups or analyst_groups RBAC mapping is required")
	}

	idpMeta, err := samlsp.ParseMetadata(cfg.IDPMetadataXML)
	if err != nil {
		return nil, fmt.Errorf("parse idp metadata xml: %w", err)
	}

	cert, key, err := loadOrGenerateSPKeypair(cfg.SPCertPEM, cfg.SPKeyPEM, cfg.EntityID)
	if err != nil {
		return nil, err
	}

	metaURL, err := url.Parse(strings.TrimSpace(cfg.EntityID))
	if err != nil || metaURL.Host == "" {
		metaURL = &url.URL{Scheme: acsURL.Scheme, Host: acsURL.Host, Path: "/auth/saml/metadata"}
	}

	sp := &saml.ServiceProvider{
		EntityID:          strings.TrimSpace(cfg.EntityID),
		Key:               key,
		Certificate:       cert,
		MetadataURL:       *metaURL,
		AcsURL:            *acsURL,
		IDPMetadata:       idpMeta,
		AllowIDPInitiated: cfg.AllowIDPInitiated,
	}

	adminSet := make(map[string]struct{}, len(cfg.AdminGroups))
	for _, g := range cfg.AdminGroups {
		if t := strings.TrimSpace(g); t != "" {
			adminSet[t] = struct{}{}
		}
	}
	analystSet := make(map[string]struct{}, len(cfg.AnalystGroups))
	for _, g := range cfg.AnalystGroups {
		if t := strings.TrimSpace(g); t != "" {
			analystSet[t] = struct{}{}
		}
	}

	groupAttrs := cfg.GroupAttributeNames
	if len(groupAttrs) == 0 {
		groupAttrs = []string{
			"groups",
			"Groups",
			"memberOf",
			"http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
			"http://schemas.xmlsoap.org/claims/Group",
		}
	}
	emailAttrs := cfg.EmailAttributeNames
	if len(emailAttrs) == 0 {
		emailAttrs = []string{
			"email",
			"mail",
			"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		}
	}
	skew := cfg.ClockSkew
	if skew <= 0 {
		skew = defaultSAMLClockSkew
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}

	return &SAMLProvider{
		sp:                sp,
		adminGroups:       adminSet,
		analystGroups:     analystSet,
		groupAttrs:        groupAttrs,
		emailAttrs:        emailAttrs,
		allowIDPInitiated: cfg.AllowIDPInitiated,
		clockSkew:         skew,
		now:               nowFn,
		pendingRequests:   make(map[string]time.Time),
		seenAssertions:    make(map[string]time.Time),
	}, nil
}

// MetadataXML returns the Service Provider's SAML 2.0 XML metadata with
// WantAssertionsSigned explicitly enabled.
func (p *SAMLProvider) MetadataXML() ([]byte, error) {
	md := p.sp.Metadata()
	for i := range md.SPSSODescriptors {
		wantSigned := true
		md.SPSSODescriptors[i].WantAssertionsSigned = &wantSigned
	}
	out, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal sp metadata: %w", err)
	}
	return append([]byte(xml.Header), out...), nil
}

// ValidateRelayState prevents open redirects by restricting RelayState strictly
// to relative same-origin paths starting with "/".
func ValidateRelayState(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.HasPrefix(s, `/\`) {
		return "/"
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return "/"
		}
	}
	parsed, err := url.Parse(s)
	if err != nil || parsed.Scheme != "" || parsed.Host != "" {
		return "/"
	}
	return parsed.RequestURI()
}

// StartLogin creates an SP-initiated SAML AuthnRequest (HTTP-Redirect binding),
// registers its single-use request ID, and returns the IdP redirect URL.
func (p *SAMLProvider) StartLogin(relayState string) (redirectURL string, requestID string, err error) {
	ssoURL := p.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding)
	if ssoURL == "" {
		return "", "", errors.New("idp metadata missing HTTP-Redirect SSO binding location")
	}
	req, err := p.sp.MakeAuthenticationRequest(ssoURL, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return "", "", fmt.Errorf("create saml authn request: %w", err)
	}
	var rnd [16]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return "", "", fmt.Errorf("generate saml request id: %w", err)
	}
	req.ID = "_nj_" + hex.EncodeToString(rnd[:])

	now := p.now().UTC()
	p.mu.Lock()
	p.prunePendingLocked(now)
	if len(p.pendingRequests) >= maxPendingRequests {
		p.evictOldestPendingLocked()
	}
	p.pendingRequests[req.ID] = now.Add(pendingRequestTTL)
	p.mu.Unlock()

	safeRelay := ValidateRelayState(relayState)
	u, err := req.Redirect(safeRelay, p.sp)
	if err != nil {
		return "", "", fmt.Errorf("build saml redirect url: %w", err)
	}
	return u.String(), req.ID, nil
}

// RegisterPendingRequest records an external or test-generated AuthnRequest ID
// so ConsumeACS accepts its matching InResponseTo once.
func (p *SAMLProvider) RegisterPendingRequest(requestID string) {
	if strings.TrimSpace(requestID) == "" {
		return
	}
	now := p.now().UTC()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prunePendingLocked(now)
	p.pendingRequests[requestID] = now.Add(pendingRequestTTL)
}

// ConsumeACS validates a SAML HTTP-POST callback from the IdP without an
// external browser request-binding cookie. HTTP servers serving browsers should
// prefer ConsumeACSWithRequestID to prevent SAML Login CSRF.
func (p *SAMLProvider) ConsumeACS(w http.ResponseWriter, r *http.Request) (Principal, string, error) {
	return p.consumeACS(w, r, "")
}

// ConsumeACSWithRequestID validates a SAML HTTP-POST callback from the IdP and
// binds InResponseTo strictly to expectedRequestID (stored in an HttpOnly
// browser cookie issued during GET /auth/saml/login), preventing SAML Login CSRF.
func (p *SAMLProvider) ConsumeACSWithRequestID(w http.ResponseWriter, r *http.Request, expectedRequestID string) (Principal, string, error) {
	expectedRequestID = strings.TrimSpace(expectedRequestID)
	if !p.allowIDPInitiated && expectedRequestID == "" {
		return Principal{}, "/", ErrInvalidRequestID
	}
	return p.consumeACS(w, r, expectedRequestID)
}

func (p *SAMLProvider) consumeACS(w http.ResponseWriter, r *http.Request, expectedRequestID string) (Principal, string, error) {
	if r.Method != http.MethodPost {
		return Principal{}, "/", errors.New("saml acs requires POST")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSAMLACSBodyBytes)
	if err := r.ParseForm(); err != nil {
		return Principal{}, "/", fmt.Errorf("parse saml acs form: %w", err)
	}
	relayState := ValidateRelayState(r.PostForm.Get("RelayState"))

	now := p.now().UTC()
	var possibleIDs []string
	if expectedRequestID != "" {
		if p.hasPendingID(expectedRequestID, now) {
			possibleIDs = []string{expectedRequestID}
		}
	} else {
		possibleIDs = p.snapshotPendingIDs(now)
	}
	if !p.allowIDPInitiated && len(possibleIDs) == 0 {
		return Principal{}, relayState, ErrInvalidRequestID
	}

	assertion, err := p.sp.ParseResponse(r, possibleIDs)
	if err != nil {
		return Principal{}, relayState, fmt.Errorf("%w: %v", ErrInvalidAssertion, err)
	}
	if assertion == nil || strings.TrimSpace(assertion.ID) == "" {
		return Principal{}, relayState, fmt.Errorf("%w: missing assertion id", ErrInvalidAssertion)
	}

	// Consume the matching pending request ID so it cannot be reused.
	if !p.allowIDPInitiated {
		inRespTo := extractInResponseTo(assertion)
		if expectedRequestID != "" && inRespTo != expectedRequestID {
			return Principal{}, relayState, ErrInvalidRequestID
		}
		if !p.consumePendingID(inRespTo, now) {
			return Principal{}, relayState, ErrInvalidRequestID
		}
	}

	// Determine replay-cache expiry from Assertion Conditions.NotOnOrAfter.
	replayUntil := now.Add(15 * time.Minute)
	if assertion.Conditions != nil && !assertion.Conditions.NotOnOrAfter.IsZero() {
		replayUntil = assertion.Conditions.NotOnOrAfter.UTC().Add(p.clockSkew)
	}
	if !p.markAssertionSeen(assertion.ID, replayUntil, now) {
		return Principal{}, relayState, ErrAssertionReplayed
	}

	// Extract subject, email, and RBAC groups from verified assertion.
	subject := ""
	if assertion.Subject != nil && assertion.Subject.NameID != nil {
		subject = strings.TrimSpace(assertion.Subject.NameID.Value)
	}
	email := firstAttributeValue(assertion, p.emailAttrs)
	if email == "" && strings.Contains(subject, "@") {
		email = subject
	}
	if subject == "" {
		subject = email
	}
	if subject == "" {
		return Principal{}, relayState, fmt.Errorf("%w: missing subject", ErrInvalidAssertion)
	}

	groups := collectAttributeValues(assertion, p.groupAttrs)
	role := p.mapRole(groups)
	if role == "" {
		return Principal{}, relayState, ErrNoMappedRole
	}

	return Principal{
		Subject:     subject,
		Email:       email,
		Role:        role,
		AuthMethod:  AuthMethodSAML,
		AssertionID: assertion.ID,
		Groups:      groups,
	}, relayState, nil
}

func (p *SAMLProvider) mapRole(groups []string) string {
	hasAnalyst := false
	for _, g := range groups {
		if _, ok := p.adminGroups[g]; ok {
			return RoleAdmin
		}
		if _, ok := p.analystGroups[g]; ok {
			hasAnalyst = true
		}
	}
	if hasAnalyst {
		return RoleAnalyst
	}
	return ""
}

func (p *SAMLProvider) hasPendingID(id string, now time.Time) bool {
	if id == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prunePendingLocked(now)
	exp, ok := p.pendingRequests[id]
	return ok && !now.After(exp)
}

func (p *SAMLProvider) snapshotPendingIDs(now time.Time) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prunePendingLocked(now)
	ids := make([]string, 0, len(p.pendingRequests))
	for id := range p.pendingRequests {
		ids = append(ids, id)
	}
	return ids
}

func (p *SAMLProvider) consumePendingID(id string, now time.Time) bool {
	if strings.TrimSpace(id) == "" {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	exp, ok := p.pendingRequests[id]
	if !ok || !now.Before(exp) {
		delete(p.pendingRequests, id)
		return false
	}
	delete(p.pendingRequests, id)
	return true
}

func (p *SAMLProvider) markAssertionSeen(id string, until, now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, exp := range p.seenAssertions {
		if !now.Before(exp) {
			delete(p.seenAssertions, k)
		}
	}
	if _, exists := p.seenAssertions[id]; exists {
		return false
	}
	if len(p.seenAssertions) >= maxSeenAssertions {
		// Evict oldest expiry to keep memory strictly bounded.
		var oldK string
		var oldExp time.Time
		for k, exp := range p.seenAssertions {
			if oldK == "" || exp.Before(oldExp) {
				oldK = k
				oldExp = exp
			}
		}
		if oldK != "" {
			delete(p.seenAssertions, oldK)
		}
	}
	p.seenAssertions[id] = until
	return true
}

func (p *SAMLProvider) prunePendingLocked(now time.Time) {
	for id, exp := range p.pendingRequests {
		if !now.Before(exp) {
			delete(p.pendingRequests, id)
		}
	}
}

func (p *SAMLProvider) evictOldestPendingLocked() {
	var oldID string
	var oldExp time.Time
	for id, exp := range p.pendingRequests {
		if oldID == "" || exp.Before(oldExp) {
			oldID = id
			oldExp = exp
		}
	}
	if oldID != "" {
		delete(p.pendingRequests, oldID)
	}
}

func extractInResponseTo(a *saml.Assertion) string {
	if a == nil || a.Subject == nil {
		return ""
	}
	for _, sc := range a.Subject.SubjectConfirmations {
		if sc.SubjectConfirmationData != nil && strings.TrimSpace(sc.SubjectConfirmationData.InResponseTo) != "" {
			return strings.TrimSpace(sc.SubjectConfirmationData.InResponseTo)
		}
	}
	return ""
}

func firstAttributeValue(a *saml.Assertion, names []string) string {
	vals := collectAttributeValues(a, names)
	if len(vals) > 0 {
		return vals[0]
	}
	return ""
}

func collectAttributeValues(a *saml.Assertion, names []string) []string {
	want := make(map[string]struct{}, len(names))
	for _, n := range names {
		want[n] = struct{}{}
	}
	seen := make(map[string]struct{})
	var out []string
	for _, stmt := range a.AttributeStatements {
		for _, attr := range stmt.Attributes {
			_, matchName := want[attr.Name]
			_, matchFriendly := want[attr.FriendlyName]
			if !matchName && !matchFriendly {
				continue
			}
			for _, v := range attr.Values {
				val := strings.TrimSpace(v.Value)
				if val == "" {
					continue
				}
				if _, dup := seen[val]; !dup {
					seen[val] = struct{}{}
					out = append(out, val)
				}
			}
		}
	}
	return out
}

func loadOrGenerateSPKeypair(certPEM, keyPEM []byte, entityID string) (*x509.Certificate, *rsa.PrivateKey, error) {
	if len(certPEM) > 0 && len(keyPEM) > 0 {
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("parse sp x509 keypair: %w", err)
		}
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, nil, fmt.Errorf("parse sp certificate: %w", err)
		}
		rsaKey, ok := pair.PrivateKey.(*rsa.PrivateKey)
		if !ok {
			return nil, nil, errors.New("sp private key must be RSA")
		}
		return leaf, rsaKey, nil
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, nil, fmt.Errorf("generate sp rsa key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, fmt.Errorf("generate sp cert serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: entityID},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, fmt.Errorf("create sp certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse generated sp cert: %w", err)
	}
	return leaf, key, nil
}
