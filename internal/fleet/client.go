package fleet

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/sink"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

const (
	fleetClientDefaultTimeout = 20 * time.Second

	fleetAPIEnrollPath       = "/api/v1/fleet/enroll"
	fleetAPIHeartbeatPath    = "/api/v1/fleet/heartbeat"
	fleetAPIAlertsPath       = "/api/v1/fleet/alerts"
	fleetAPITamperPath       = "/api/v1/fleet/tamper"
	fleetAPIBrokerDecidePath = "/api/v1/fleet/broker/decide"
	fleetAPIBrokerTriagePath = "/api/v1/fleet/broker/triage"

	fleetBrokerTierL2 = "l2"
	fleetBrokerTierL3 = "l3"
)

// ErrDeviceRevoked is declared in store.go and returned by Heartbeat when the
// Fleet server rejects the device credential with HTTP 403 or reports the
// device status as revoked.

// ClientConfig configures a managed-mode endpoint FleetClient.
type ClientConfig struct {
	// BaseURL is the Fleet server base URL. It must use https://, except for
	// loopback development servers (127.0.0.1, ::1, or localhost) which may
	// use http://.
	BaseURL string
	// DeviceID is the enrolled device identifier. It is populated by Enroll.
	DeviceID string
	// DeviceToken is the device Bearer credential. It is populated by Enroll.
	DeviceToken string
	// PinnedPolicyPubKey is the pinned Ed25519 policy signing key. It is
	// optional until Enroll populates it, and required before Heartbeat can
	// verify a delivered policy bundle.
	PinnedPolicyPubKey ed25519.PublicKey
	// HTTPClient optionally overrides the HTTP client. If nil, a client with
	// an explicit Timeout and a TLS 1.2+ transport is constructed.
	HTTPClient *http.Client
}

// FleetClient is the outbound-only managed endpoint client for the Nightjar
// Fleet control plane. All state that Enroll populates is mutex protected so
// broker adapters and heartbeat loops can share one client safely.
type FleetClient struct {
	mu          sync.RWMutex
	baseURL     string
	deviceID    string
	deviceToken string
	pinnedPub   ed25519.PublicKey
	httpClient  *http.Client
}

// NewFleetClient validates cfg and constructs a FleetClient. Non-HTTPS base
// URLs are rejected unless the host is loopback (127.0.0.1, ::1, localhost).
func NewFleetClient(cfg ClientConfig) (*FleetClient, error) {
	baseURL, err := normalizeFleetBaseURL(cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	client := cfg.HTTPClient
	if client == nil {
		client = newFleetHTTPClient()
	} else if client.Timeout <= 0 {
		// Never allow a caller-supplied client with no timeout to hang the
		// managed endpoint indefinitely.
		cloned := *client
		cloned.Timeout = fleetClientDefaultTimeout
		client = &cloned
	}

	var pinned ed25519.PublicKey
	if len(cfg.PinnedPolicyPubKey) == ed25519.PublicKeySize {
		pinned = append(ed25519.PublicKey(nil), cfg.PinnedPolicyPubKey...)
	}

	return &FleetClient{
		baseURL:     baseURL,
		deviceID:    strings.TrimSpace(cfg.DeviceID),
		deviceToken: strings.TrimSpace(cfg.DeviceToken),
		pinnedPub:   pinned,
		httpClient:  client,
	}, nil
}

// newFleetHTTPClient builds a bounded-timeout HTTP client whose transport
// enforces TLS 1.2 or newer and verifies certificates normally.
func newFleetHTTPClient() *http.Client {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          32,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Timeout:   fleetClientDefaultTimeout,
		Transport: transport,
	}
}

// normalizeFleetBaseURL validates scheme/host policy and strips a trailing
// slash plus any query/fragment so endpoint paths concatenate cleanly.
func normalizeFleetBaseURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("fleet base URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse fleet base URL: %w", err)
	}
	if u.User != nil {
		return "", errors.New("fleet base URL must not contain userinfo")
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", fmt.Errorf("fleet base URL %q is missing a host", raw)
	}
	scheme := strings.ToLower(u.Scheme)
	switch scheme {
	case "https":
		// Always allowed; the transport enforces TLS 1.2+.
	case "http":
		if !fleetIsLoopbackHost(u.Hostname()) {
			return "", fmt.Errorf("fleet base URL %q must use https (http is allowed only for loopback hosts)", raw)
		}
	default:
		return "", fmt.Errorf("fleet base URL %q has unsupported scheme %q", raw, u.Scheme)
	}
	u.Scheme = scheme
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// fleetIsLoopbackHost reports whether host is an explicitly allowed loopback
// development hostname. No other host may use plaintext http.
func fleetIsLoopbackHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "127.0.0.1", "::1", "localhost":
		return true
	default:
		return false
	}
}

// fleetAPIError captures a non-2xx response from the Fleet server.
type fleetAPIError struct {
	Op         string
	StatusCode int
	Detail     string
}

func (e *fleetAPIError) Error() string {
	if e.Detail == "" {
		return fmt.Sprintf("fleet %s failed with HTTP %d", e.Op, e.StatusCode)
	}
	return fmt.Sprintf("fleet %s failed with HTTP %d: %s", e.Op, e.StatusCode, e.Detail)
}

// fleetBodySnippet collapses whitespace and bounds an error body for logs.
func fleetBodySnippet(raw []byte) string {
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return ""
	}
	s := strings.Join(fields, " ")
	runes := []rune(s)
	const maxRunes = 256
	if len(runes) > maxRunes {
		return string(runes[:maxRunes]) + "..."
	}
	return s
}

// Enroll exchanges an enrollment token for a device credential and pins the
// Fleet policy signing key. If the server returns a latest policy bundle it is
// verified against the just-pinned key before any client state is updated.
func (c *FleetClient) Enroll(ctx context.Context, req EnrollRequest) (EnrollResponse, error) {
	if c == nil {
		return EnrollResponse{}, errors.New("fleet client is nil")
	}
	var resp EnrollResponse
	if _, err := c.doJSON(ctx, "enroll", http.MethodPost, fleetAPIEnrollPath, req, "", &resp); err != nil {
		return EnrollResponse{}, err
	}
	if strings.TrimSpace(resp.DeviceID) == "" {
		return EnrollResponse{}, errors.New("fleet enroll response missing device_id")
	}
	if strings.TrimSpace(resp.DeviceToken) == "" {
		return EnrollResponse{}, errors.New("fleet enroll response missing device_token")
	}
	pub, err := DecodePublicKey(resp.PolicyPublicKey)
	if err != nil {
		return EnrollResponse{}, fmt.Errorf("decode fleet policy public key: %w", err)
	}
	if resp.LatestPolicy != nil {
		if _, err := VerifyPolicyBundle(*resp.LatestPolicy, pub, 0); err != nil {
			return EnrollResponse{}, fmt.Errorf("verify enroll policy bundle: %w", err)
		}
	}

	c.mu.Lock()
	c.deviceID = strings.TrimSpace(resp.DeviceID)
	c.deviceToken = strings.TrimSpace(resp.DeviceToken)
	c.pinnedPub = append(ed25519.PublicKey(nil), pub...)
	c.mu.Unlock()

	return resp, nil
}

// Heartbeat reports endpoint liveness/version to the Fleet server. When the
// server returns a newer signed policy bundle, Heartbeat verifies its Ed25519
// signature against the pinned key and enforces strict anti-rollback with
// minVersion = req.PolicyVersion + 1. HTTP 403 or a revoked status maps to
// ErrDeviceRevoked.
func (c *FleetClient) Heartbeat(ctx context.Context, req HeartbeatRequest) (HeartbeatResponse, *PolicyBundle, error) {
	if c == nil {
		return HeartbeatResponse{}, nil, errors.New("fleet client is nil")
	}
	if req.PolicyVersion < 0 || req.PolicyVersion+1 <= 0 {
		return HeartbeatResponse{}, nil, fmt.Errorf("heartbeat policy_version %d out of range", req.PolicyVersion)
	}
	_, token, pub := c.snapshotAuth()
	if token == "" {
		return HeartbeatResponse{}, nil, errors.New("fleet heartbeat requires an enrolled device token")
	}

	var resp HeartbeatResponse
	status, err := c.doJSON(ctx, "heartbeat", http.MethodPost, fleetAPIHeartbeatPath, req, token, &resp)
	if err != nil {
		if status == http.StatusForbidden {
			return HeartbeatResponse{}, nil, ErrDeviceRevoked
		}
		return HeartbeatResponse{}, nil, err
	}
	if resp.Status == DeviceStatusRevoked {
		return resp, nil, ErrDeviceRevoked
	}
	if resp.LatestPolicy == nil {
		return resp, nil, nil
	}

	if len(pub) != ed25519.PublicKeySize {
		return resp, nil, errors.New("fleet heartbeat cannot verify policy bundle: no pinned policy public key")
	}
	bundle, err := VerifyPolicyBundle(*resp.LatestPolicy, pub, req.PolicyVersion+1)
	if err != nil {
		return resp, nil, fmt.Errorf("verify heartbeat policy bundle: %w", err)
	}
	return resp, &bundle, nil
}

// ShipAlerts ships a batch of redacted alerts to POST /api/v1/fleet/alerts and
// returns the number of alerts the server acknowledged.
func (c *FleetClient) ShipAlerts(ctx context.Context, sensorKind string, alerts []store.AlertRecord) (int, error) {
	if c == nil {
		return 0, errors.New("fleet client is nil")
	}
	if alerts == nil {
		alerts = []store.AlertRecord{}
	}
	payload := AlertIngestRequest{
		SensorKind: sensorKind,
		Alerts:     alerts,
	}
	return c.shipBatch(ctx, "alert ship", fleetAPIAlertsPath, payload, len(alerts))
}

// ShipTamper ships a batch of tamper/drift events to POST /api/v1/fleet/tamper
// and returns the number of events the server acknowledged.
func (c *FleetClient) ShipTamper(ctx context.Context, sensorKind string, events []store.TamperEvent) (int, error) {
	if c == nil {
		return 0, errors.New("fleet client is nil")
	}
	if events == nil {
		events = []store.TamperEvent{}
	}
	payload := TamperIngestRequest{
		SensorKind: sensorKind,
		Events:     events,
	}
	return c.shipBatch(ctx, "tamper ship", fleetAPITamperPath, payload, len(events))
}

// shipBatch POSTs an ingest batch with the enrolled device Bearer token and
// extracts the acknowledged count from the response when present.
func (c *FleetClient) shipBatch(ctx context.Context, op, path string, payload any, fallback int) (int, error) {
	token := c.deviceBearer()
	if token == "" {
		return 0, fmt.Errorf("fleet %s requires an enrolled device token", op)
	}
	_, raw, err := c.doRequest(ctx, op, http.MethodPost, path, payload, token)
	if err != nil {
		return 0, err
	}
	return fleetParseIngestCount(raw, fallback), nil
}

// fleetParseIngestCount accepts either a JSON object carrying a recognized
// count field or a bare JSON integer. Any other 2xx acknowledgement shape is
// treated as having accepted the whole submitted batch.
func fleetParseIngestCount(raw []byte, fallback int) int {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fallback
	}
	type ingestAck struct {
		Accepted *int `json:"accepted"`
		Stored   *int `json:"stored"`
		Ingested *int `json:"ingested"`
		Recorded *int `json:"recorded"`
		Count    *int `json:"count"`
	}
	var ack ingestAck
	if err := json.Unmarshal(trimmed, &ack); err == nil {
		switch {
		case ack.Accepted != nil:
			return *ack.Accepted
		case ack.Stored != nil:
			return *ack.Stored
		case ack.Ingested != nil:
			return *ack.Ingested
		case ack.Recorded != nil:
			return *ack.Recorded
		case ack.Count != nil:
			return *ack.Count
		}
	}
	var n int
	if err := json.Unmarshal(trimmed, &n); err == nil {
		return n
	}
	return fallback
}

// snapshotAuth returns a consistent snapshot of Enroll-managed credentials.
func (c *FleetClient) snapshotAuth() (deviceID, token string, pub ed25519.PublicKey) {
	if c == nil {
		return "", "", nil
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.deviceID, c.deviceToken, c.pinnedPub
}

// deviceBearer returns the enrolled device Bearer token (or "" if unenrolled).
func (c *FleetClient) deviceBearer() string {
	if c == nil {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.deviceToken
}

// doJSON performs a bounded request and decodes an optional JSON response.
func (c *FleetClient) doJSON(ctx context.Context, op, method, path string, body any, bearer string, out any) (int, error) {
	status, raw, err := c.doRequest(ctx, op, method, path, body, bearer)
	if err != nil {
		return status, err
	}
	if out != nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, out); err != nil {
			return status, fmt.Errorf("decode fleet %s response: %w", op, err)
		}
	}
	return status, nil
}

// doRequest performs one HTTP request against the Fleet server, bounding the
// response body to 4 MiB and returning the status code on non-2xx responses.
func (c *FleetClient) doRequest(ctx context.Context, op, method, path string, body any, bearer string) (int, []byte, error) {
	if c == nil || c.httpClient == nil {
		return 0, nil, errors.New("fleet client is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	var requestBody io.Reader
	if body != nil {
		encoded, err := json.Marshal(body)
		if err != nil {
			return 0, nil, fmt.Errorf("marshal fleet %s request: %w", op, err)
		}
		requestBody = bytes.NewReader(encoded)
	}

	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, requestBody)
	if err != nil {
		return 0, nil, fmt.Errorf("build fleet %s request: %w", op, err)
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("fleet %s request: %w", op, err)
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("read fleet %s response: %w", op, err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return resp.StatusCode, raw, &fleetAPIError{
			Op:         op,
			StatusCode: resp.StatusCode,
			Detail:     fleetBodySnippet(raw),
		}
	}
	return resp.StatusCode, raw, nil
}

// BrokerDeciderClient adapts FleetClient to the decider.Client seam so managed
// endpoints hold zero vendor API keys and route Guardian scoring through the
// central Fleet broker.
type BrokerDeciderClient struct {
	Client *FleetClient
}

// Score routes a Guardian decider call through POST /api/v1/fleet/broker/decide.
// HTTP 429 maps to decider.ErrBudgetExceeded so local callers can back off.
func (b *BrokerDeciderClient) Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (decider.Response, error) {
	if b == nil || b.Client == nil {
		return decider.Response{}, errors.New("broker decider: fleet client is nil")
	}
	token := b.Client.deviceBearer()
	if token == "" {
		return decider.Response{}, errors.New("broker decider: fleet client is not enrolled: missing device token")
	}
	payload := BrokerDecideRequest{
		Slice: slice,
		Hits:  hits,
	}
	var resp decider.Response
	status, err := b.Client.doJSON(ctx, "broker decide", http.MethodPost, fleetAPIBrokerDecidePath, payload, token, &resp)
	if err != nil {
		if status == http.StatusTooManyRequests {
			return decider.Response{}, decider.ErrBudgetExceeded
		}
		return decider.Response{}, err
	}
	return resp, nil
}

// BrokerTriageRunner adapts FleetClient to the triage.Runner seam so managed
// endpoints route L2/L3 triage through the central Fleet broker.
type BrokerTriageRunner struct {
	Client *FleetClient
}

// RunL2 routes an L2 triage packet through POST /api/v1/fleet/broker/triage
// with tier "l2".
func (b *BrokerTriageRunner) RunL2(ctx context.Context, pkt triage.Packet) (triage.Report, error) {
	return b.run(ctx, BrokerTriageRequest{
		Tier:   fleetBrokerTierL2,
		Packet: pkt,
	})
}

// RunL3 routes an L3 escalation packet through POST /api/v1/fleet/broker/triage
// with tier "l3", including the L2 report and disagreement reason.
func (b *BrokerTriageRunner) RunL3(ctx context.Context, pkt triage.Packet, l2 *triage.Report, disagreementReason string) (triage.Report, error) {
	return b.run(ctx, BrokerTriageRequest{
		Tier:               fleetBrokerTierL3,
		Packet:             pkt,
		L2Report:           l2,
		DisagreementReason: disagreementReason,
	})
}

func (b *BrokerTriageRunner) run(ctx context.Context, req BrokerTriageRequest) (triage.Report, error) {
	if b == nil || b.Client == nil {
		return triage.Report{}, errors.New("broker triage: fleet client is nil")
	}
	token := b.Client.deviceBearer()
	if token == "" {
		return triage.Report{}, errors.New("broker triage: fleet client is not enrolled: missing device token")
	}
	var report triage.Report
	if _, err := b.Client.doJSON(ctx, "broker triage", http.MethodPost, fleetAPIBrokerTriagePath, req, token, &report); err != nil {
		return triage.Report{}, err
	}
	return report, nil
}

// FleetAlertSink ships each emitted alert to the Fleet control plane through
// ShipAlerts, implementing the sink.AlertSink seam.
type FleetAlertSink struct {
	Client     *FleetClient
	SensorKind string
}

// Emit ships one alert to the Fleet server.
func (s *FleetAlertSink) Emit(ctx context.Context, alert store.AlertRecord) error {
	if s == nil || s.Client == nil {
		return errors.New("fleet alert sink: fleet client is nil")
	}
	_, err := s.Client.ShipAlerts(ctx, s.SensorKind, []store.AlertRecord{alert})
	return err
}

var (
	_ decider.Client = (*BrokerDeciderClient)(nil)
	_ triage.Runner  = (*BrokerTriageRunner)(nil)
	_ sink.AlertSink = (*FleetAlertSink)(nil)
)
