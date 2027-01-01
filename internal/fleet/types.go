// Package fleet implements the Nightjar Fleet control plane, cryptographic
// policy/token primitives, SQLite WAL fleet store, keyless inference broker,
// and managed-mode endpoint client for small-to-midsize company fleets.
package fleet

import (
	"time"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

const (
	DeviceStatusActive  = "active"
	DeviceStatusStale   = "stale"
	DeviceStatusRevoked = "revoked"

	PolicySchemaVersion = 1
)

// SensorStatus describes one endpoint security or telemetry engine detected on
// a managed host (e.g. numbat, defenseclaw, maki, santa, osquery, srt, pipelock).
type SensorStatus struct {
	Kind      string `json:"kind"`              // numbat | defenseclaw | maki | santa | osquery | srt | pipelock
	Installed bool   `json:"installed"`
	Active    bool   `json:"active"`
	Version   string `json:"version,omitempty"`
	Mode      string `json:"mode,omitempty"`   // monitor | enforce | audit | n.a.
	Detail    string `json:"detail,omitempty"`
}

// Device represents one enrolled endpoint in the Nightjar fleet.
type Device struct {
	DeviceID      string         `json:"device_id"`
	Hostname      string         `json:"hostname"`
	OS            string         `json:"os"`
	Arch          string         `json:"arch"`
	AgentVersion  string         `json:"agent_version"`
	UserRef       string         `json:"user_ref,omitempty"`
	Status        string         `json:"status"` // active | stale | revoked
	PolicyVersion int64          `json:"policy_version"`
	Sensors       []SensorStatus `json:"sensors,omitempty"`
	TokenHash     string         `json:"-"` // SHA-256 hex of device Bearer token; never serialized
	EnrolledAt    time.Time      `json:"enrolled_at"`
	LastSeenAt    time.Time      `json:"last_seen_at"`
	RevokedAt     *time.Time     `json:"revoked_at,omitempty"`
}

// EnrollmentToken is an admin-minted bootstrap secret used by new laptops to
// enroll into the fleet. Only the SHA-256 hash is persisted in SQLite.
type EnrollmentToken struct {
	ID        string    `json:"id"`
	Label     string    `json:"label"`
	TokenHash string    `json:"-"`
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
	Revoked   bool      `json:"revoked"`
	ExpiresAt time.Time `json:"expires_at"`
	CreatedAt time.Time `json:"created_at"`
}

// SensorPolicy configures one pluggable sensor or containment layer in a fleet
// policy bundle.
type SensorPolicy struct {
	Enabled   bool     `json:"enabled"`
	Mode      string   `json:"mode"` // monitor | enforce | audit
	FailMode  string   `json:"fail_mode,omitempty"` // open | closed | ask
	ExtraArgs []string `json:"extra_args,omitempty"`
}

// PolicyBundle is the unsigned fleet policy payload. Version must increase
// strictly monotonically so endpoints reject downgrade/replay attacks.
type PolicyBundle struct {
	SchemaVersion      int                     `json:"schema_version"`
	Version            int64                   `json:"version"`
	PublishedAt        time.Time               `json:"published_at"`
	PublishedBy        string                  `json:"published_by"`
	MinAgentVersion    string                  `json:"min_agent_version,omitempty"`
	HeartbeatSec       int                     `json:"heartbeat_sec"`
	Sensors            map[string]SensorPolicy `json:"sensors"`
	IgnorePaths        []string                `json:"ignore_paths,omitempty"`
	ApprovedFileHashes map[string]string       `json:"approved_file_hashes,omitempty"` // path -> expected sha256 hex
	ContainmentProfile string                  `json:"containment_profile,omitempty"`  // none | srt | pipelock | openshell
	Notes              string                  `json:"notes,omitempty"`
}

// SignedPolicyBundle wraps canonical JSON bytes of PolicyBundle with an
// Ed25519 signature and the signing public key (base64 standard encoding).
type SignedPolicyBundle struct {
	Version      int64  `json:"version"`
	PayloadJSON  []byte `json:"payload_json"`
	SignatureB64 string `json:"signature_b64"`
	PublicKeyB64 string `json:"public_key_b64"`
}

// MaintenanceToken is an Ed25519-signed, time-bounded, device-scoped break-glass
// token that authorizes controlled re-baselining or daemon maintenance.
type MaintenanceToken struct {
	DeviceID     string    `json:"device_id"`
	IssuedBy     string    `json:"issued_by"`
	Reason       string    `json:"reason"`
	Nonce        string    `json:"nonce"`
	IssuedAt     time.Time `json:"issued_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	SignatureB64 string    `json:"signature_b64"`
}

// EnrollRequest is sent by an endpoint to POST /api/v1/fleet/enroll.
type EnrollRequest struct {
	EnrollmentToken string         `json:"enrollment_token"`
	DeviceID        string         `json:"device_id,omitempty"`
	Hostname        string         `json:"hostname"`
	OS              string         `json:"os"`
	Arch            string         `json:"arch"`
	AgentVersion    string         `json:"agent_version"`
	UserRef         string         `json:"user_ref,omitempty"`
	Sensors         []SensorStatus `json:"sensors,omitempty"`
}

// EnrollResponse returns the device credential and pinned policy signing key.
type EnrollResponse struct {
	DeviceID        string              `json:"device_id"`
	DeviceToken     string              `json:"device_token"`
	PolicyPublicKey string              `json:"policy_public_key_b64"`
	LatestPolicy    *SignedPolicyBundle `json:"latest_policy,omitempty"`
}

// HeartbeatRequest is sent periodically by an enrolled endpoint.
type HeartbeatRequest struct {
	AgentVersion  string         `json:"agent_version"`
	Hostname      string         `json:"hostname,omitempty"`
	OS            string         `json:"os,omitempty"`
	Arch          string         `json:"arch,omitempty"`
	PolicyVersion int64          `json:"policy_version"`
	Sensors       []SensorStatus `json:"sensors,omitempty"`
}

// HeartbeatResponse tells the endpoint whether a newer signed policy exists
// and whether it should stay active.
type HeartbeatResponse struct {
	Status       string              `json:"status"` // active | revoked
	ServerTime   time.Time           `json:"server_time"`
	LatestPolicy *SignedPolicyBundle `json:"latest_policy,omitempty"`
}

// FleetAlert stores one alert shipped from a managed device.
type FleetAlert struct {
	AlertID          string            `json:"alert_id"`
	DeviceID         string            `json:"device_id"`
	Hostname         string            `json:"hostname,omitempty"`
	SensorKind       string            `json:"sensor_kind,omitempty"`
	Record           store.AlertRecord `json:"record"`
	ResolutionStatus string            `json:"resolution_status"`
	ResolvedBy       string            `json:"resolved_by,omitempty"`
	ReceivedAt       time.Time         `json:"received_at"`
}

// AlertIngestRequest ships a batch of redacted alerts from an endpoint.
type AlertIngestRequest struct {
	SensorKind string              `json:"sensor_kind,omitempty"`
	Alerts     []store.AlertRecord `json:"alerts"`
}

// FleetTamperEvent stores one tamper or sensor-drift event from a managed device.
type FleetTamperEvent struct {
	ID         int64             `json:"id"`
	DeviceID   string            `json:"device_id"`
	Hostname   string            `json:"hostname,omitempty"`
	SensorKind string            `json:"sensor_kind,omitempty"`
	Event      store.TamperEvent `json:"event"`
	ReceivedAt time.Time         `json:"received_at"`
}

// TamperIngestRequest ships a batch of tamper/drift events from an endpoint.
type TamperIngestRequest struct {
	SensorKind string              `json:"sensor_kind,omitempty"`
	Events     []store.TamperEvent `json:"events"`
}

// BrokerDecideRequest routes a redacted Guardian scoring call through the
// central Fleet server so endpoints hold zero vendor API keys.
type BrokerDecideRequest struct {
	Slice hunt.EvidenceSlice `json:"slice"`
	Hits  []hunt.Hit         `json:"hits"`
}

// BrokerTriageRequest routes a redacted L2 or L3 triage call through the
// central Fleet server.
type BrokerTriageRequest struct {
	Tier               string         `json:"tier"` // l2 | l3
	Packet             triage.Packet  `json:"packet"`
	L2Report           *triage.Report `json:"l2_report,omitempty"`
	DisagreementReason string         `json:"disagreement_reason,omitempty"`
}

// BrokerBudget bounds central inference calls and spend across the fleet and
// per enrolled laptop so a runaway or compromised host cannot exhaust API quota.
type BrokerBudget struct {
	MaxDeviceCallsPerHour int     `json:"max_device_calls_per_hour"`
	MaxFleetCallsPerDay   int     `json:"max_fleet_calls_per_day"`
	MaxFleetUSDPerDay     float64 `json:"max_fleet_usd_per_day"`
}

// DefaultBrokerBudget returns conservative defaults sized for a 50-device company.
func DefaultBrokerBudget() BrokerBudget {
	return BrokerBudget{
		MaxDeviceCallsPerHour: 120,
		MaxFleetCallsPerDay:   15000,
		MaxFleetUSDPerDay:     25.00,
	}
}

// BrokerUsageRecord logs one central inference call billed to a device.
type BrokerUsageRecord struct {
	DeviceID     string    `json:"device_id"`
	Tier         string    `json:"tier"` // guardian | l2 | l3
	Model        string    `json:"model"`
	InputTokens  int64     `json:"input_tokens"`
	OutputTokens int64     `json:"output_tokens"`
	CostUSD      float64   `json:"cost_usd"`
	CreatedAt    time.Time `json:"created_at"`
}

// BrokerUsageSummary aggregates calls and spend for a time window.
type BrokerUsageSummary struct {
	Calls        int     `json:"calls"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

// AuditEntry is an append-only control-plane audit log record.
type AuditEntry struct {
	ID        int64     `json:"id"`
	Actor     string    `json:"actor"`
	Action    string    `json:"action"`
	Target    string    `json:"target"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// FleetOverview summarizes real-time fleet health for the central console.
type FleetOverview struct {
	DevicesTotal         int                `json:"devices_total"`
	DevicesActive        int                `json:"devices_active"`
	DevicesStale         int                `json:"devices_stale"`
	DevicesRevoked       int                `json:"devices_revoked"`
	OpenAlerts           int                `json:"open_alerts"`
	CriticalAlerts       int                `json:"critical_alerts"`
	HighAlerts           int                `json:"high_alerts"`
	TamperEvents24h      int                `json:"tamper_events_24h"`
	LatestPolicyVersion  int64              `json:"latest_policy_version"`
	BrokerUsage24h       BrokerUsageSummary `json:"broker_usage_24h"`
	SensorCoverage       map[string]int     `json:"sensor_coverage"`
	PolicyPublicKeyB64   string             `json:"policy_public_key_b64,omitempty"`
	BrokerGuardianReady  bool               `json:"broker_guardian_ready"`
	BrokerTriageReady    bool               `json:"broker_triage_ready"`
}

// Compile-time check that decider.Response is referenced by this package.
var _ decider.Response
