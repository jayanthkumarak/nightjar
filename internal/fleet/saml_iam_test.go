package fleet

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

func generateTestIDP(t *testing.T, entityID, ssoURL string) (*rsa.PrivateKey, *x509.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("rsa.GenerateKey: %v", err)
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: entityID},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	certB64 := base64.StdEncoding.EncodeToString(der)
	meta := saml.EntityDescriptor{
		EntityID: entityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{
			{
				SSODescriptor: saml.SSODescriptor{
					RoleDescriptor: saml.RoleDescriptor{
						ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
						KeyDescriptors: []saml.KeyDescriptor{
							{
								Use: "signing",
								KeyInfo: saml.KeyInfo{
									X509Data: saml.X509Data{
										X509Certificates: []saml.X509Certificate{{Data: certB64}},
									},
								},
							},
						},
					},
				},
				SingleSignOnServices: []saml.Endpoint{
					{
						Binding:  saml.HTTPRedirectBinding,
						Location: ssoURL,
					},
				},
			},
		},
	}
	xmlBytes, err := xml.Marshal(meta)
	if err != nil {
		t.Fatalf("xml.Marshal idp meta: %v", err)
	}
	return key, cert, xmlBytes
}

func makeSignedSAMLResponse(t *testing.T, idpKey *rsa.PrivateKey, idpCert *x509.Certificate, idpEntityID, spEntityID, acsURL, reqID, assertionID, email string, groups []string, now time.Time) string {
	t.Helper()
	var groupVals []saml.AttributeValue
	for _, g := range groups {
		groupVals = append(groupVals, saml.AttributeValue{Type: "xs:string", Value: g})
	}
	resp := saml.Response{
		ID:           "_resp_" + assertionID,
		InResponseTo: reqID,
		Version:      "2.0",
		IssueInstant: now,
		Destination:  acsURL,
		Issuer:       &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: idpEntityID},
		Status: saml.Status{
			StatusCode: saml.StatusCode{Value: saml.StatusSuccess},
		},
		Assertion: &saml.Assertion{
			ID:           assertionID,
			IssueInstant: now,
			Version:      "2.0",
			Issuer:       saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: idpEntityID},
			Subject: &saml.Subject{
				NameID: &saml.NameID{
					Format: "urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress",
					Value:  email,
				},
				SubjectConfirmations: []saml.SubjectConfirmation{
					{
						Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
						SubjectConfirmationData: &saml.SubjectConfirmationData{
							NotOnOrAfter: now.Add(5 * time.Minute),
							Recipient:    acsURL,
							InResponseTo: reqID,
						},
					},
				},
			},
			Conditions: &saml.Conditions{
				NotBefore:    now.Add(-1 * time.Minute),
				NotOnOrAfter: now.Add(5 * time.Minute),
				AudienceRestrictions: []saml.AudienceRestriction{
					{Audience: saml.Audience{Value: spEntityID}},
				},
			},
			AuthnStatements: []saml.AuthnStatement{
				{
					AuthnInstant: now,
					SessionIndex: "sess-1",
					AuthnContext: saml.AuthnContext{
						AuthnContextClassRef: &saml.AuthnContextClassRef{
							Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport",
						},
					},
				},
			},
			AttributeStatements: []saml.AttributeStatement{
				{
					Attributes: []saml.Attribute{
						{Name: "email", Values: []saml.AttributeValue{{Type: "xs:string", Value: email}}},
						{Name: "groups", Values: groupVals},
					},
				},
			},
		},
	}

	rawXML, err := xml.Marshal(resp)
	if err != nil {
		t.Fatalf("xml.Marshal response: %v", err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(rawXML); err != nil {
		t.Fatalf("etree ReadFromBytes: %v", err)
	}
	ks := dsig.TLSCertKeyStore(tls.Certificate{
		Certificate: [][]byte{idpCert.Raw},
		PrivateKey:  idpKey,
	})
	signingCtx := dsig.NewDefaultSigningContext(ks)
	signingCtx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	signedEl, err := signingCtx.SignEnveloped(doc.Root())
	if err != nil {
		t.Fatalf("SignEnveloped: %v", err)
	}
	outDoc := etree.NewDocument()
	outDoc.SetRoot(signedEl)
	signedBytes, err := outDoc.WriteToBytes()
	if err != nil {
		t.Fatalf("WriteToBytes: %v", err)
	}
	return base64.StdEncoding.EncodeToString(signedBytes)
}

func TestSAMLProviderFullFlowReplayAndRBAC(t *testing.T) {
	idpEntity := "https://idp.example.com/app/nightjar"
	idpSSO := "https://idp.example.com/sso/redirect"
	spEntity := "https://fleet.example.com/auth/saml/metadata"
	acsURL := "https://fleet.example.com/auth/saml/acs"

	idpKey, idpCert, idpMeta := generateTestIDP(t, idpEntity, idpSSO)
	otherKey, otherCert, _ := generateTestIDP(t, idpEntity, idpSSO)

	provider, err := NewSAMLProvider(SAMLConfig{
		EntityID:       spEntity,
		ACSURL:         acsURL,
		IDPMetadataXML: idpMeta,
		AdminGroups:    []string{"nightjar-admins"},
		AnalystGroups:  []string{"nightjar-analysts"},
	})
	if err != nil {
		t.Fatalf("NewSAMLProvider: %v", err)
	}

	// Metadata must require signed assertions.
	mdXML, err := provider.MetadataXML()
	if err != nil {
		t.Fatalf("MetadataXML: %v", err)
	}
	if !strings.Contains(string(mdXML), `WantAssertionsSigned="true"`) {
		t.Fatalf("expected WantAssertionsSigned=true in metadata: %s", string(mdXML))
	}

	// RelayState open-redirect protection.
	if got := ValidateRelayState("https://evil.example/steal"); got != "/" {
		t.Fatalf("open redirect not sanitized: %q", got)
	}
	if got := ValidateRelayState("//evil.example"); got != "/" {
		t.Fatalf("protocol-relative redirect not sanitized: %q", got)
	}
	if got := ValidateRelayState("/devices?tab=tamper"); got != "/devices?tab=tamper" {
		t.Fatalf("valid relative relayState altered: %q", got)
	}

	// Start SP-initiated login.
	redir, reqID, err := provider.StartLogin("/alerts")
	if err != nil {
		t.Fatalf("StartLogin: %v", err)
	}
	if !strings.HasPrefix(redir, idpSSO) || !strings.HasPrefix(reqID, "_nj_") {
		t.Fatalf("unexpected login redirect=%q reqID=%q", redir, reqID)
	}

	now := time.Now().UTC()
	postACS := func(samlB64, relay string) (Principal, string, error) {
		form := url.Values{"SAMLResponse": {samlB64}, "RelayState": {relay}}
		req := httptest.NewRequest(http.MethodPost, acsURL, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		return provider.ConsumeACS(rec, req)
	}

	// 1. Valid signed admin assertion succeeds.
	validB64 := makeSignedSAMLResponse(t, idpKey, idpCert, idpEntity, spEntity, acsURL, reqID, "_assert_1", "alice@company.com", []string{"nightjar-admins"}, now)
	p, relay, err := postACS(validB64, "/alerts")
	if err != nil {
		t.Fatalf("ConsumeACS valid: %v", err)
	}
	if p.Email != "alice@company.com" || p.Role != RoleAdmin || p.AuthMethod != AuthMethodSAML || relay != "/alerts" {
		t.Fatalf("unexpected principal=%+v relay=%q", p, relay)
	}

	// 2. Replaying the exact same signed assertion must fail (either request ID consumed or assertion replay).
	provider.RegisterPendingRequest(reqID)
	if _, _, err := postACS(validB64, "/alerts"); !errors.Is(err, ErrAssertionReplayed) {
		t.Fatalf("expected ErrAssertionReplayed on replay, got %v", err)
	}

	// 3. Assertion signed by a rogue IdP cert must fail XML-DSig verification.
	_, reqID2, _ := provider.StartLogin("/")
	forgedB64 := makeSignedSAMLResponse(t, otherKey, otherCert, idpEntity, spEntity, acsURL, reqID2, "_assert_forged", "mallory@company.com", []string{"nightjar-admins"}, now)
	if _, _, err := postACS(forgedB64, "/"); !errors.Is(err, ErrInvalidAssertion) {
		t.Fatalf("expected ErrInvalidAssertion on forged signature, got %v", err)
	}

	// 4. Valid signature but user has no mapped fleet RBAC group -> fail closed!
	_, reqID3, _ := provider.StartLogin("/")
	noRoleB64 := makeSignedSAMLResponse(t, idpKey, idpCert, idpEntity, spEntity, acsURL, reqID3, "_assert_norole", "bob@company.com", []string{"engineering-general"}, now)
	if _, _, err := postACS(noRoleB64, "/"); !errors.Is(err, ErrNoMappedRole) {
		t.Fatalf("expected ErrNoMappedRole, got %v", err)
	}

	// 5. Analyst group maps to RoleAnalyst.
	_, reqID4, _ := provider.StartLogin("/")
	analystB64 := makeSignedSAMLResponse(t, idpKey, idpCert, idpEntity, spEntity, acsURL, reqID4, "_assert_analyst", "carol@company.com", []string{"nightjar-analysts"}, now)
	p4, _, err := postACS(analystB64, "/")
	if err != nil {
		t.Fatalf("ConsumeACS analyst: %v", err)
	}
	if p4.Role != RoleAnalyst || p4.HasRole(RoleAdmin) || !p4.HasRole(RoleAnalyst) {
		t.Fatalf("unexpected analyst role checks: %+v", p4)
	}
}

func TestSessionManagerLifecycleCSRFAndTelemetryShipper(t *testing.T) {
	now := time.Date(2027, 1, 1, 15, 0, 0, 0, time.UTC)
	mgr := NewSessionManager(SessionManagerConfig{
		IdleTTL:             15 * time.Minute,
		AbsoluteTTL:         1 * time.Hour,
		RequireSecureCookie: true,
		Now:                 func() time.Time { return now },
	})
	if mgr.CookieName() != "__Host-nightjar_session" {
		t.Fatalf("expected __Host- cookie prefix, got %q", mgr.CookieName())
	}

	tok, csrf, sess, err := mgr.Create(Principal{Subject: "alice@company.com", Email: "alice@company.com", Role: RoleAdmin, AuthMethod: AuthMethodSAML})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if err := mgr.VerifyCSRF(sess, csrf); err != nil {
		t.Fatalf("VerifyCSRF valid: %v", err)
	}
	if err := mgr.VerifyCSRF(sess, "wrong"); !errors.Is(err, ErrCSRFInvalid) {
		t.Fatalf("expected ErrCSRFInvalid, got %v", err)
	}

	// Advance 10m -> still valid, slides idle window.
	now = now.Add(10 * time.Minute)
	if _, err := mgr.Authenticate(tok); err != nil {
		t.Fatalf("Authenticate within idle: %v", err)
	}

	// Advance 20m -> exceeds 15m idle timeout.
	now = now.Add(20 * time.Minute)
	if _, err := mgr.Authenticate(tok); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected ErrSessionInvalid after idle timeout, got %v", err)
	}

	// RevokeAllForSubject kills active sessions immediately.
	tok2, _, _, _ := mgr.Create(Principal{Subject: "alice@company.com", Email: "alice@company.com", Role: RoleAdmin, AuthMethod: AuthMethodSAML})
	if n := mgr.RevokeAllForSubject("alice@company.com"); n != 1 {
		t.Fatalf("expected 1 revoked session, got %d", n)
	}
	if _, err := mgr.Authenticate(tok2); !errors.Is(err, ErrSessionInvalid) {
		t.Fatalf("expected revoked session to fail")
	}

	// Telemetry NDJSON + HMAC-SHA256 webhook shipper.
	secret := "siem-shared-secret"
	var gotSig string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSig = r.Header.Get("X-Nightjar-Signature-256")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusAccepted)
	}))
	defer srv.Close()

	shipper, err := NewTelemetryShipper(TelemetryShipperConfig{
		Endpoint:   srv.URL,
		HMACSecret: secret,
	})
	if err != nil {
		t.Fatalf("NewTelemetryShipper: %v", err)
	}
	ev := TelemetryEventFromAudit(AuditEntry{
		Actor:     "alice@company.com",
		Action:    "saml_login_succeeded",
		Target:    "fleet-console",
		Detail:    "role=admin",
		CreatedAt: now,
	})
	if err := shipper.Ship(context.Background(), []TelemetryEvent{ev}); err != nil {
		t.Fatalf("Ship: %v", err)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(gotBody)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if gotSig != wantSig {
		t.Fatalf("HMAC signature mismatch: got %q want %q", gotSig, wantSig)
	}
}
