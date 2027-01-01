package fleet

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

type stubBrokerDecider struct {
	resp decider.Response
	err  error
}

func (s *stubBrokerDecider) Score(_ context.Context, _ hunt.EvidenceSlice, _ []hunt.Hit) (decider.Response, error) {
	return s.resp, s.err
}

type stubBrokerTriager struct {
	l2 triage.Report
	l3 triage.Report
}

func (s *stubBrokerTriager) RunL2(_ context.Context, _ triage.Packet) (triage.Report, error) {
	return s.l2, nil
}

func (s *stubBrokerTriager) RunL3(_ context.Context, _ triage.Packet, _ *triage.Report, _ string) (triage.Report, error) {
	return s.l3, nil
}

func TestFleetServerFullLifecycleAndBroker(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fleet.db")
	st, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("OpenFleetStore: %v", err)
	}
	defer st.Close()

	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	now := time.Date(2027, 1, 1, 18, 0, 0, 0, time.UTC)

	srv, err := NewServer(ServerConfig{
		Store:         st,
		AdminToken:    "njf_adm_test_secret_token_123456",
		PolicyPubKey:  pub,
		PolicyPrivKey: priv,
		Budget: BrokerBudget{
			MaxDeviceCallsPerHour: 2,
			MaxFleetCallsPerDay:   10,
			MaxFleetUSDPerDay:     5.0,
		},
		Decider: &stubBrokerDecider{
			resp: decider.Response{Model: "guardian-test"},
		},
		Triager: &stubBrokerTriager{
			l2: triage.Report{Model: "openrouter/zdr-l2", TriageDisposition: "likely_benign"},
			l3: triage.Report{Model: "openrouter/zdr-l3", TriageDisposition: "true_positive"},
		},
		Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	adminHeader := "Bearer njf_adm_test_secret_token_123456"

	// 1. Unauthenticated admin access must fail with 401.
	resp, err := ts.Client().Get(ts.URL + "/api/v1/admin/overview")
	if err != nil {
		t.Fatalf("GET overview: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated overview status = %d, want 401", resp.StatusCode)
	}

	// 2. Mint an enrollment token via Admin API.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/enrollment-tokens",
		strings.NewReader(`{"label":"eng-laptops","max_uses":2,"ttl_hours":12}`))
	req.Header.Set("Authorization", adminHeader)
	req.Header.Set("Content-Type", "application/json")
	resp, err = ts.Client().Do(req)
	if err != nil {
		t.Fatalf("create token: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("create token status = %d, want 201", resp.StatusCode)
	}
	var tokOut struct {
		Token      EnrollmentToken `json:"token"`
		PlainToken string          `json:"plain_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokOut); err != nil {
		t.Fatalf("decode token: %v", err)
	}
	resp.Body.Close()
	if !strings.HasPrefix(tokOut.PlainToken, "njf_enr_") {
		t.Fatalf("unexpected enrollment token prefix: %q", tokOut.PlainToken)
	}

	// 3. Publish signed v1 policy via Admin API.
	polReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/policies",
		strings.NewReader(`{"bundle":{"heartbeat_sec":60,"sensors":{"numbat":{"enabled":true,"mode":"monitor"}}}}`))
	polReq.Header.Set("Authorization", adminHeader)
	polReq.Header.Set("Content-Type", "application/json")
	resp, err = ts.Client().Do(polReq)
	if err != nil {
		t.Fatalf("publish policy: %v", err)
	}
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("publish policy status = %d, want 201", resp.StatusCode)
	}
	resp.Body.Close()

	// 4. Enroll endpoint using FleetClient (end-to-end client <-> server compatibility).
	fc, err := NewFleetClient(ClientConfig{
		BaseURL:    ts.URL,
		HTTPClient: ts.Client(),
	})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	enrollResp, err := fc.Enroll(context.Background(), EnrollRequest{
		EnrollmentToken: tokOut.PlainToken,
		Hostname:        "macbook-alice",
		OS:              "darwin",
		Arch:            "arm64",
		AgentVersion:    "1.3.8",
		Sensors: []SensorStatus{
			{Kind: "numbat", Installed: true, Active: true, Mode: "monitor"},
		},
	})
	if err != nil {
		t.Fatalf("FleetClient.Enroll: %v", err)
	}
	if enrollResp.DeviceID == "" || enrollResp.LatestPolicy == nil || enrollResp.LatestPolicy.Version != 1 {
		t.Fatalf("unexpected enroll response: %+v", enrollResp)
	}

	// 5. Heartbeat + Alert ingest + Tamper ingest.
	hbResp, verifiedPol, err := fc.Heartbeat(context.Background(), HeartbeatRequest{
		AgentVersion:  "1.3.8",
		PolicyVersion: 0,
		Sensors:       []SensorStatus{{Kind: "numbat", Installed: true, Active: true}},
	})
	if err != nil {
		t.Fatalf("FleetClient.Heartbeat: %v", err)
	}
	if hbResp.Status != DeviceStatusActive || verifiedPol == nil || verifiedPol.Version != 1 {
		t.Fatalf("unexpected heartbeat result: %+v pol=%+v", hbResp, verifiedPol)
	}

	if n, err := fc.ShipAlerts(context.Background(), "numbat", []store.AlertRecord{
		{AlertID: "alert-100", Reason: "Reverse shell attempt", Severity: "critical"},
	}); err != nil || n != 1 {
		t.Fatalf("ShipAlerts: n=%d err=%v", n, err)
	}
	if n, err := fc.ShipTamper(context.Background(), "nightjar", []store.TamperEvent{
		{Kind: "binary_drift", Target: "/usr/local/bin/nightjar"},
	}); err != nil || n != 1 {
		t.Fatalf("G2: ShipTamper returned n=%d err=%v, want n=1", n, err)
	}

	// H3: Resolving an alert requires device_id; missing device_id returns 400, valid returns 200.
	badResReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/alerts/alert-100/resolve",
		strings.NewReader(`{"status":"resolved"}`))
	badResReq.Header.Set("Authorization", adminHeader)
	badResResp, err := ts.Client().Do(badResReq)
	if err != nil {
		t.Fatalf("bad resolve: %v", err)
	}
	badResResp.Body.Close()
	if badResResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("H3: resolve without device_id status = %d, want 400", badResResp.StatusCode)
	}
	goodResReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/alerts/alert-100/resolve",
		strings.NewReader(`{"device_id":"`+enrollResp.DeviceID+`","status":"resolved"}`))
	goodResReq.Header.Set("Authorization", adminHeader)
	goodResResp, err := ts.Client().Do(goodResReq)
	if err != nil {
		t.Fatalf("good resolve: %v", err)
	}
	goodResResp.Body.Close()
	if goodResResp.StatusCode != http.StatusOK {
		t.Fatalf("H3: resolve with device_id status = %d, want 200", goodResResp.StatusCode)
	}

	// H4: Oversized enroll hostname is rejected with 400.
	bigHostReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/fleet/enroll",
		strings.NewReader(`{"enrollment_token":"`+tokOut.PlainToken+`","hostname":"`+strings.Repeat("a", 300)+`"}`))
	bigHostResp, err := ts.Client().Do(bigHostReq)
	if err != nil {
		t.Fatalf("oversized enroll: %v", err)
	}
	bigHostResp.Body.Close()
	if bigHostResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("H4: oversized hostname status = %d, want 400", bigHostResp.StatusCode)
	}

	// 6. Broker Decide + Triage + per-device hourly quota enforcement (cap = 2).
	brokerDec := &BrokerDeciderClient{Client: fc}
	brokerTri := &BrokerTriageRunner{Client: fc}
	if _, err := brokerDec.Score(context.Background(), hunt.EvidenceSlice{SessionKey: "s1"}, nil); err != nil {
		t.Fatalf("BrokerDeciderClient.Score 1: %v", err)
	}
	rep, err := brokerTri.RunL3(context.Background(), triage.Packet{SessionKey: "s1"}, nil, "disagreed")
	if err != nil {
		t.Fatalf("BrokerTriageRunner.RunL3 2: %v", err)
	}
	if rep.Model != "openrouter/zdr-l3" {
		t.Fatalf("triage model = %q, want openrouter/zdr-l3", rep.Model)
	}
	// 3rd call within 1 hour must hit HTTP 429 -> decider.ErrBudgetExceeded.
	if _, err := brokerDec.Score(context.Background(), hunt.EvidenceSlice{SessionKey: "s2"}, nil); err == nil {
		t.Fatal("expected 3rd broker call to be rate-limited")
	}

	// 7. Admin revokes device -> subsequent heartbeat must return ErrDeviceRevoked (HTTP 403).
	revReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/devices/"+enrollResp.DeviceID+"/revoke", nil)
	revReq.Header.Set("Authorization", adminHeader)
	resp, err = ts.Client().Do(revReq)
	if err != nil {
		t.Fatalf("revoke device: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("revoke status = %d, want 200", resp.StatusCode)
	}

	_, _, err = fc.Heartbeat(context.Background(), HeartbeatRequest{AgentVersion: "1.3.8", PolicyVersion: 1})
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("expected revoked error after device revoke, got: %v", err)
	}

	// 8. Console HTML serves with strict CSP and X-Frame-Options: DENY.
	resp, err = ts.Client().Get(ts.URL + "/console")
	if err != nil {
		t.Fatalf("GET /console: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("/console status = %d, want 200", resp.StatusCode)
	}
	if resp.Header.Get("X-Frame-Options") != "DENY" || !strings.Contains(resp.Header.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
		t.Fatalf("missing security headers on /console: %v", resp.Header)
	}
}

func TestFleetServerSAMLSSORBACCSRFAndTelemetryShipping(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "fleet-saml.db")
	st, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("OpenFleetStore: %v", err)
	}
	defer st.Close()

	now := time.Now().UTC()

	// Local webhook receiver verifying HMAC-SHA256 SIEM telemetry signatures.
	var (
		mu       sync.Mutex
		shipped  []string
		hmacGood int
	)
	const hmacSecret = "siem-hmac-test-secret-0123456789"
	siemSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(r.Body)
		mac := hmac.New(sha256.New, []byte(hmacSecret))
		mac.Write(buf.Bytes())
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		mu.Lock()
		shipped = append(shipped, buf.String())
		if hmac.Equal([]byte(r.Header.Get("X-Nightjar-Signature-256")), []byte(wantSig)) {
			hmacGood++
		}
		mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
	}))
	defer siemSrv.Close()

	shipper, err := NewTelemetryShipper(TelemetryShipperConfig{
		Endpoint:   siemSrv.URL,
		HMACSecret: hmacSecret,
		HTTPClient: siemSrv.Client(),
	})
	if err != nil {
		t.Fatalf("NewTelemetryShipper: %v", err)
	}

	idpKey, idpCert, idpMeta := generateTestIDP(t, "https://idp.corp.local/meta", "https://idp.corp.local/sso")

	const spEntity = "https://fleet.corp.local/saml"
	const acsURL = "https://fleet.corp.local/auth/saml/acs"
	samlProv, err := NewSAMLProvider(SAMLConfig{
		EntityID:       spEntity,
		ACSURL:         acsURL,
		IDPMetadataXML: idpMeta,
		AdminGroups:    []string{"sec-admins"},
		AnalystGroups:  []string{"sec-analysts"},
		Now:            func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewSAMLProvider: %v", err)
	}

	sessions := NewSessionManager(SessionManagerConfig{
		RequireSecureCookie: false, // httptest server runs on loopback HTTP
		Now:                 func() time.Time { return now },
	})

	srv, err := NewServer(ServerConfig{
		Store:            st,
		SAML:             samlProv,
		Sessions:         sessions,
		TelemetryShipper: shipper,
		Now:              func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer with SAML: %v", err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()

	noRedirectClient := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	// 1. SP Metadata XML endpoint returns valid XML with WantAssertionsSigned.
	metaResp, err := noRedirectClient.Get(ts.URL + "/auth/saml/metadata")
	if err != nil {
		t.Fatalf("GET metadata: %v", err)
	}
	var metaBuf bytes.Buffer
	_, _ = metaBuf.ReadFrom(metaResp.Body)
	metaResp.Body.Close()
	if metaResp.StatusCode != http.StatusOK || !strings.Contains(metaBuf.String(), `WantAssertionsSigned="true"`) {
		t.Fatalf("unexpected metadata response: status=%d body=%s", metaResp.StatusCode, metaBuf.String())
	}

	// 2. Helper to perform full SP-initiated SAML login via GET /auth/saml/login
	// so the browser-bound SAML request cookie (M1 Login CSRF mitigation) is verified.
	loginViaSAML := func(email string, groups []string) (sessionCookie *http.Cookie, csrfToken string) {
		t.Helper()
		loginResp, err := noRedirectClient.Get(ts.URL + "/auth/saml/login?next=/console")
		if err != nil {
			t.Fatalf("GET /auth/saml/login: %v", err)
		}
		loginResp.Body.Close()
		if loginResp.StatusCode != http.StatusFound {
			t.Fatalf("login redirect status = %d, want 302", loginResp.StatusCode)
		}
		var reqCookie *http.Cookie
		for _, c := range loginResp.Cookies() {
			if c.Name == srv.samlReqCookieName() {
				reqCookie = c
			}
		}
		if reqCookie == nil || !reqCookie.HttpOnly || reqCookie.Value == "" {
			t.Fatalf("missing HttpOnly SAML request binding cookie: %+v", loginResp.Cookies())
		}
		reqID := reqCookie.Value

		b64Resp := makeSignedSAMLResponse(t, idpKey, idpCert, "https://idp.corp.local/meta",
			spEntity, acsURL, reqID, "assert-"+email+"-"+reqID, email, groups, now)

		// M1: Submitting the valid signed SAMLResponse WITHOUT the browser-bound request cookie
		// (SAML Login CSRF) must fail with 401 and leave the pending request unconsumed.
		csrfForm := url.Values{}
		csrfForm.Set("SAMLResponse", b64Resp)
		csrfACSReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/auth/saml/acs", strings.NewReader(csrfForm.Encode()))
		csrfACSReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		csrfACSResp, err := noRedirectClient.Do(csrfACSReq)
		if err != nil {
			t.Fatalf("POST ACS without req cookie: %v", err)
		}
		csrfACSResp.Body.Close()
		if csrfACSResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("M1 violated: ACS without browser request cookie status = %d, want 401", csrfACSResp.StatusCode)
		}

		// Now submit with the matching browser-bound request cookie -> succeeds.
		form := url.Values{}
		form.Set("SAMLResponse", b64Resp)
		form.Set("RelayState", "https://evil.example/phish") // must be sanitized to "/"
		acsReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/auth/saml/acs", strings.NewReader(form.Encode()))
		acsReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		acsReq.AddCookie(reqCookie)
		acsResp, err := noRedirectClient.Do(acsReq)
		if err != nil {
			t.Fatalf("POST ACS: %v", err)
		}
		acsResp.Body.Close()
		if acsResp.StatusCode != http.StatusSeeOther {
			t.Fatalf("ACS status = %d, want 303", acsResp.StatusCode)
		}
		if loc := acsResp.Header.Get("Location"); loc != "/" {
			t.Fatalf("open redirect not sanitized: Location=%q", loc)
		}
		var sc *http.Cookie
		for _, c := range acsResp.Cookies() {
			if c.Name == sessions.CookieName() {
				sc = c
			}
		}
		if sc == nil || !sc.HttpOnly {
			t.Fatalf("missing HttpOnly session cookie: %+v", acsResp.Cookies())
		}

		// Fetch /api/v1/admin/me to get per-session CSRF token.
		meReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/admin/me", nil)
		meReq.AddCookie(sc)
		meResp, err := noRedirectClient.Do(meReq)
		if err != nil {
			t.Fatalf("GET /me: %v", err)
		}
		var meBody struct {
			Principal Principal `json:"principal"`
			CSRFToken string    `json:"csrf_token"`
		}
		if err := json.NewDecoder(meResp.Body).Decode(&meBody); err != nil {
			t.Fatalf("decode /me: %v", err)
		}
		meResp.Body.Close()
		if meBody.CSRFToken == "" {
			t.Fatal("expected non-empty CSRF token from /me")
		}
		return sc, meBody.CSRFToken
	}

	// 3. Analyst logs in via SAML -> can read overview, CANNOT mint enrollment tokens (RBAC 403).
	analystCookie, analystCSRF := loginViaSAML("analyst@corp.local", []string{"sec-analysts"})

	ovReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/admin/overview", nil)
	ovReq.AddCookie(analystCookie)
	ovResp, err := noRedirectClient.Do(ovReq)
	if err != nil {
		t.Fatalf("analyst overview: %v", err)
	}
	ovResp.Body.Close()
	if ovResp.StatusCode != http.StatusOK {
		t.Fatalf("analyst overview status = %d, want 200", ovResp.StatusCode)
	}

	// Missing CSRF token on POST must be rejected with 403 BEFORE RBAC/mutation.
	noCSRFReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/enrollment-tokens", strings.NewReader(`{"label":"bad"}`))
	noCSRFReq.AddCookie(analystCookie)
	noCSRFResp, err := noRedirectClient.Do(noCSRFReq)
	if err != nil {
		t.Fatalf("no CSRF post: %v", err)
	}
	noCSRFResp.Body.Close()
	if noCSRFResp.StatusCode != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d, want 403", noCSRFResp.StatusCode)
	}

	// Analyst with valid CSRF still gets 403 on admin-only endpoint.
	rbReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/enrollment-tokens", strings.NewReader(`{"label":"nope"}`))
	rbReq.AddCookie(analystCookie)
	rbReq.Header.Set(csrfHeaderName, analystCSRF)
	rbResp, err := noRedirectClient.Do(rbReq)
	if err != nil {
		t.Fatalf("analyst create token: %v", err)
	}
	rbResp.Body.Close()
	if rbResp.StatusCode != http.StatusForbidden {
		t.Fatalf("analyst RBAC status = %d, want 403", rbResp.StatusCode)
	}

	// 4. Admin logs in via SAML -> can mint enrollment token and revoke analyst's sessions.
	adminCookie, adminCSRF := loginViaSAML("admin@corp.local", []string{"sec-admins"})
	adTokReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/enrollment-tokens", strings.NewReader(`{"label":"sso-minted","max_uses":1}`))
	adTokReq.AddCookie(adminCookie)
	adTokReq.Header.Set(csrfHeaderName, adminCSRF)
	adTokResp, err := noRedirectClient.Do(adTokReq)
	if err != nil {
		t.Fatalf("admin create token: %v", err)
	}
	adTokResp.Body.Close()
	if adTokResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin create token status = %d, want 201", adTokResp.StatusCode)
	}

	// Emergency subject session revocation kicks out analyst immediately.
	killReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/admin/sessions/revoke-subject",
		strings.NewReader(`{"subject":"analyst@corp.local"}`))
	killReq.AddCookie(adminCookie)
	killReq.Header.Set(csrfHeaderName, adminCSRF)
	killResp, err := noRedirectClient.Do(killReq)
	if err != nil {
		t.Fatalf("revoke subject: %v", err)
	}
	killResp.Body.Close()
	if killResp.StatusCode != http.StatusOK {
		t.Fatalf("revoke subject status = %d, want 200", killResp.StatusCode)
	}

	// Analyst cookie is now rejected with 401.
	ovReq2, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/admin/overview", nil)
	ovReq2.AddCookie(analystCookie)
	ovResp2, err := noRedirectClient.Do(ovReq2)
	if err != nil {
		t.Fatalf("revoked analyst overview: %v", err)
	}
	ovResp2.Body.Close()
	if ovResp2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked analyst status = %d, want 401", ovResp2.StatusCode)
	}

	// 5. SIEM NDJSON telemetry export returns valid NDJSON lines and webhook received signed events.
	expReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/admin/telemetry/export?format=ndjson", nil)
	expReq.AddCookie(adminCookie)
	expResp, err := noRedirectClient.Do(expReq)
	if err != nil {
		t.Fatalf("telemetry export: %v", err)
	}
	var expBuf bytes.Buffer
	_, _ = expBuf.ReadFrom(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK || !strings.Contains(expBuf.String(), `"iam.saml.login.success"`) {
		t.Fatalf("unexpected telemetry export: status=%d body=%s", expResp.StatusCode, expBuf.String())
	}

	// M3: POST /auth/logout without a session cookie must return 401 and emit NO Set-Cookie header.
	noCookieLogoutReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/auth/logout", nil)
	noCookieLogoutResp, err := noRedirectClient.Do(noCookieLogoutReq)
	if err != nil {
		t.Fatalf("cookieless logout: %v", err)
	}
	noCookieLogoutResp.Body.Close()
	if noCookieLogoutResp.StatusCode != http.StatusUnauthorized || len(noCookieLogoutResp.Cookies()) != 0 {
		t.Fatalf("M3 violated: cookieless logout status=%d cookies=%+v", noCookieLogoutResp.StatusCode, noCookieLogoutResp.Cookies())
	}

	// 6. Admin logout with CSRF revokes session.
	loReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/auth/logout", nil)
	loReq.AddCookie(adminCookie)
	loReq.Header.Set(csrfHeaderName, adminCSRF)
	loResp, err := noRedirectClient.Do(loReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	loResp.Body.Close()
	if loResp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", loResp.StatusCode)
	}

	// Flush async SIEM telemetry queue before asserting webhook delivery.
	srv.Close()
	mu.Lock()
	gotShipped, gotHMAC := len(shipped), hmacGood
	mu.Unlock()
	if gotShipped == 0 || gotHMAC != gotShipped {
		t.Fatalf("SIEM webhook shipping mismatch: shipped=%d hmacGood=%d", gotShipped, gotHMAC)
	}
}

func TestBrokerQuotaConcurrentEnforcement(t *testing.T) {
	// H5: Concurrent broker calls from the same device must not bypass the hourly cap.
	dbPath := filepath.Join(t.TempDir(), "fleet-race.db")
	st, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("OpenFleetStore: %v", err)
	}
	defer st.Close()

	pub, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	now := time.Date(2027, 1, 1, 20, 0, 0, 0, time.UTC)
	srv, err := NewServer(ServerConfig{
		Store:        st,
		AdminToken:   "njf_adm_race_token",
		PolicyPubKey: pub,
		Budget: BrokerBudget{
			MaxDeviceCallsPerHour: 3,
			MaxFleetCallsPerDay:   100,
			MaxFleetUSDPerDay:     50.0,
		},
		Decider: &stubBrokerDecider{resp: decider.Response{Model: "guardian-race"}},
		Now:     func() time.Time { return now },
	})
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	defer srv.Close()
	ts := httptest.NewServer(srv)
	defer ts.Close()

	plainEnr, hashEnr, _ := GenerateOpaqueToken("njf_enr_")
	if err := st.CreateEnrollmentToken(context.Background(), EnrollmentToken{
		ID: "tok-race", Label: "race", TokenHash: hashEnr, MaxUses: 1,
		ExpiresAt: now.Add(time.Hour), CreatedAt: now,
	}); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	fc, err := NewFleetClient(ClientConfig{BaseURL: ts.URL, HTTPClient: ts.Client()})
	if err != nil {
		t.Fatalf("NewFleetClient: %v", err)
	}
	if _, err := fc.Enroll(context.Background(), EnrollRequest{
		EnrollmentToken: plainEnr, Hostname: "race-host",
	}); err != nil {
		t.Fatalf("Enroll: %v", err)
	}

	brokerDec := &BrokerDeciderClient{Client: fc}
	const workers = 12
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		allowed int
	)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := brokerDec.Score(context.Background(), hunt.EvidenceSlice{SessionKey: "s"}, nil); err == nil {
				mu.Lock()
				allowed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if allowed != 3 {
		t.Fatalf("H5 violated: concurrent broker allowed=%d, want exactly 3", allowed)
	}
}
