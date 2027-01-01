package fleet

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

// Sentinel errors returned by FleetStore methods.
var (
	ErrUnauthorized            = errors.New("unauthorized")
	ErrDeviceRevoked           = errors.New("device revoked")
	ErrInvalidEnrollmentToken  = errors.New("invalid or exhausted enrollment token")
	ErrNotFound                = errors.New("not found")
	ErrInvalidResolutionStatus = errors.New("invalid resolution status")
)

// fleetStoreSchema is the SQLite schema backing the fleet control plane.
// Timestamps are stored as UTC RFC3339Nano strings plus UnixNano epoch
// columns wherever time-window filtering or ordering is required, because
// RFC3339Nano trims trailing fractional zeros and is not lexicographically
// sortable across differing precisions.
const fleetStoreSchema = `
CREATE TABLE IF NOT EXISTS fleet_enrollment_tokens (
	id         TEXT PRIMARY KEY,
	label      TEXT NOT NULL DEFAULT '',
	token_hash TEXT NOT NULL UNIQUE,
	max_uses   INTEGER NOT NULL DEFAULT 1,
	uses       INTEGER NOT NULL DEFAULT 0,
	revoked    INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_fleet_tokens_created ON fleet_enrollment_tokens(created_at);

CREATE TABLE IF NOT EXISTS fleet_devices (
	device_id      TEXT PRIMARY KEY,
	hostname       TEXT NOT NULL DEFAULT '',
	os             TEXT NOT NULL DEFAULT '',
	arch           TEXT NOT NULL DEFAULT '',
	agent_version  TEXT NOT NULL DEFAULT '',
	user_ref       TEXT NOT NULL DEFAULT '',
	status         TEXT NOT NULL DEFAULT 'active',
	policy_version INTEGER NOT NULL DEFAULT 0,
	sensors_json   TEXT NOT NULL DEFAULT '[]',
	token_hash     TEXT NOT NULL DEFAULT '',
	enrolled_at    TEXT NOT NULL DEFAULT '',
	last_seen_at   TEXT NOT NULL DEFAULT '',
	revoked_at     TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fleet_devices_token
	ON fleet_devices(token_hash) WHERE token_hash != '';

CREATE TABLE IF NOT EXISTS fleet_policies (
	version        INTEGER PRIMARY KEY,
	payload_json   BLOB NOT NULL,
	signature_b64  TEXT NOT NULL,
	public_key_b64 TEXT NOT NULL,
	created_by     TEXT NOT NULL DEFAULT '',
	created_at     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS fleet_alerts (
	device_id         TEXT NOT NULL,
	alert_id          TEXT NOT NULL,
	sensor_kind       TEXT NOT NULL DEFAULT '',
	record_json       TEXT NOT NULL DEFAULT '{}',
	severity          TEXT NOT NULL DEFAULT '',
	resolution_status TEXT NOT NULL DEFAULT 'open',
	resolved_by       TEXT NOT NULL DEFAULT '',
	received_at       TEXT NOT NULL DEFAULT '',
	received_at_epoch INTEGER NOT NULL DEFAULT 0,
	updated_at        TEXT NOT NULL DEFAULT '',
	PRIMARY KEY (device_id, alert_id)
);
CREATE INDEX IF NOT EXISTS idx_fleet_alerts_status ON fleet_alerts(resolution_status, severity);
CREATE INDEX IF NOT EXISTS idx_fleet_alerts_received ON fleet_alerts(received_at_epoch);

CREATE TABLE IF NOT EXISTS fleet_tamper_events (
	id                INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id         TEXT NOT NULL DEFAULT '',
	sensor_kind       TEXT NOT NULL DEFAULT '',
	event_kind        TEXT NOT NULL DEFAULT '',
	event_target      TEXT NOT NULL DEFAULT '',
	event_json        TEXT NOT NULL DEFAULT '{}',
	received_at       TEXT NOT NULL DEFAULT '',
	received_at_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fleet_tamper_device ON fleet_tamper_events(device_id, id);

CREATE TABLE IF NOT EXISTS fleet_broker_usage (
	id               INTEGER PRIMARY KEY AUTOINCREMENT,
	device_id        TEXT NOT NULL DEFAULT '',
	tier             TEXT NOT NULL DEFAULT '',
	model            TEXT NOT NULL DEFAULT '',
	input_tokens     INTEGER NOT NULL DEFAULT 0,
	output_tokens    INTEGER NOT NULL DEFAULT 0,
	cost_usd         REAL NOT NULL DEFAULT 0,
	created_at       TEXT NOT NULL DEFAULT '',
	created_at_epoch INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_fleet_usage_device ON fleet_broker_usage(device_id, created_at_epoch);

CREATE TABLE IF NOT EXISTS fleet_audit (
	id         INTEGER PRIMARY KEY AUTOINCREMENT,
	actor      TEXT NOT NULL DEFAULT '',
	action     TEXT NOT NULL DEFAULT '',
	target     TEXT NOT NULL DEFAULT '',
	detail     TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL DEFAULT ''
);
`

// FleetStore is the SQLite-backed persistence layer for the Nightjar fleet
// control plane. All SQL uses bound parameters; the handle is limited to a
// single connection so concurrent goroutines serialize cleanly under -race
// without SQLITE_BUSY.
type FleetStore struct {
	db *sql.DB
}

// fleetRowScanner abstracts *sql.Row and *sql.Rows for shared scan helpers.
type fleetRowScanner interface {
	Scan(dest ...any) error
}

// fleetFmtTS renders a timestamp as UTC RFC3339Nano (empty for zero times).
func fleetFmtTS(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

// fleetParseTS parses an RFC3339Nano timestamp, returning zero time on failure.
func fleetParseTS(v string) time.Time {
	if v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return time.Time{}
	}
	return t.UTC()
}

// fleetSeverityRank orders alert severities for the reopen-on-escalation rule.
func fleetSeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// fleetGenerateDeviceID mints a random device identifier.
func fleetGenerateDeviceID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return fmt.Sprintf("dev-%d", time.Now().UnixNano())
	}
	return "dev-" + hex.EncodeToString(buf[:])
}

// fleetScanDevice scans one fleet_devices row into a Device value.
func fleetScanDevice(sc fleetRowScanner) (Device, error) {
	var (
		d           Device
		sensorsJSON string
		enrolledAt  string
		lastSeenAt  string
		revokedAt   string
	)
	err := sc.Scan(
		&d.DeviceID,
		&d.Hostname,
		&d.OS,
		&d.Arch,
		&d.AgentVersion,
		&d.UserRef,
		&d.Status,
		&d.PolicyVersion,
		&sensorsJSON,
		&d.TokenHash,
		&enrolledAt,
		&lastSeenAt,
		&revokedAt,
	)
	if err != nil {
		return Device{}, err
	}
	d.EnrolledAt = fleetParseTS(enrolledAt)
	d.LastSeenAt = fleetParseTS(lastSeenAt)
	if revokedAt != "" {
		if t := fleetParseTS(revokedAt); !t.IsZero() {
			utc := t
			d.RevokedAt = &utc
		}
	}
	if sensorsJSON != "" {
		_ = json.Unmarshal([]byte(sensorsJSON), &d.Sensors)
	}
	return d, nil
}

const fleetDeviceCols = `device_id, hostname, os, arch, agent_version, user_ref, status,
	policy_version, sensors_json, token_hash, enrolled_at, last_seen_at, revoked_at`

// OpenFleetStore opens (or creates) a WAL-mode SQLite fleet database at dbPath.
// Pass ":memory:" for ephemeral tests. The parent directory is created with
// 0o700 and the database file is tightened to 0o600.
func OpenFleetStore(dbPath string) (*FleetStore, error) {
	if dbPath != ":memory:" {
		if dir := filepath.Dir(dbPath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err != nil {
				return nil, fmt.Errorf("mkdir fleet db dir: %w", err)
			}
		}
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("open fleet sqlite: %w", err)
	}
	// A single connection serializes writes and eliminates SQLITE_BUSY under
	// concurrent access (including -race tests and parallel goroutines).
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
		"PRAGMA foreign_keys = ON;",
		"PRAGMA temp_store = MEMORY;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("fleet sqlite pragma %q: %w", p, err)
		}
	}
	if _, err := db.Exec(fleetStoreSchema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("fleet sqlite migrate: %w", err)
	}
	if dbPath != ":memory:" {
		if err := os.Chmod(dbPath, 0o600); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("chmod fleet db file: %w", err)
		}
		// WAL sidecars may not exist yet; tighten them opportunistically.
		for _, suffix := range []string{"-wal", "-shm"} {
			_ = os.Chmod(dbPath+suffix, 0o600)
		}
	}
	return &FleetStore{db: db}, nil
}

// Close closes the underlying database handle.
func (s *FleetStore) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}

// CreateEnrollmentToken persists a new admin-minted enrollment token.
func (s *FleetStore) CreateEnrollmentToken(ctx context.Context, tok EnrollmentToken) error {
	if tok.MaxUses <= 0 {
		tok.MaxUses = 1
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO fleet_enrollment_tokens (id, label, token_hash, max_uses, uses, revoked, expires_at, created_at)
VALUES (?, ?, ?, ?, 0, 0, ?, ?)`,
		tok.ID, tok.Label, tok.TokenHash, tok.MaxUses,
		fleetFmtTS(tok.ExpiresAt), fleetFmtTS(tok.CreatedAt),
	)
	if err != nil {
		return fmt.Errorf("insert enrollment token: %w", err)
	}
	return nil
}

func fleetScanToken(sc fleetRowScanner) (EnrollmentToken, error) {
	var (
		tok       EnrollmentToken
		revoked   int
		expiresAt string
		createdAt string
	)
	err := sc.Scan(&tok.ID, &tok.Label, &tok.TokenHash, &tok.MaxUses, &tok.Uses, &revoked, &expiresAt, &createdAt)
	if err != nil {
		return EnrollmentToken{}, err
	}
	tok.Revoked = revoked != 0
	tok.ExpiresAt = fleetParseTS(expiresAt)
	tok.CreatedAt = fleetParseTS(createdAt)
	return tok, nil
}

// ListEnrollmentTokens returns all enrollment tokens ordered by creation time.
func (s *FleetStore) ListEnrollmentTokens(ctx context.Context) ([]EnrollmentToken, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, label, token_hash, max_uses, uses, revoked, expires_at, created_at
FROM fleet_enrollment_tokens ORDER BY created_at, id`)
	if err != nil {
		return nil, fmt.Errorf("list enrollment tokens: %w", err)
	}
	defer rows.Close()
	var out []EnrollmentToken
	for rows.Next() {
		tok, err := fleetScanToken(rows)
		if err != nil {
			return nil, fmt.Errorf("scan enrollment token: %w", err)
		}
		out = append(out, tok)
	}
	return out, rows.Err()
}

// RevokeEnrollmentToken marks an enrollment token unusable for future
// enrollments. Returns ErrNotFound when the token id does not exist.
func (s *FleetStore) RevokeEnrollmentToken(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE fleet_enrollment_tokens SET revoked = 1 WHERE id = ?`, id)
	if err != nil {
		return fmt.Errorf("revoke enrollment token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke enrollment token rows: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ConsumeEnrollmentTokenAndEnroll atomically consumes one use of an
// enrollment token and enrolls (or re-enrolls) a device. The token lookup,
// use increment, and device insert all run inside a single transaction so
// concurrent enrollments can never exceed max_uses or consume expired,
// revoked, or exhausted tokens. A valid token always yields a device whose
// bearer-token hash is dev.TokenHash (callers mint the plaintext token and
// pass its SHA-256 so they can return the plaintext to the endpoint).
func (s *FleetStore) ConsumeEnrollmentTokenAndEnroll(ctx context.Context, tokenHash string, dev Device, now time.Time) (Device, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if strings.TrimSpace(dev.DeviceID) == "" {
		dev.DeviceID = fleetGenerateDeviceID()
	}
	if dev.TokenHash == "" {
		// Degenerate path: caller did not pre-mint a device token. Store a
		// random hash so the row never carries an authenticatable empty
		// credential; the caller is expected to pass a real hash.
		_, hash, err := GenerateOpaqueToken("njf_dev_")
		if err != nil {
			return Device{}, fmt.Errorf("mint device token: %w", err)
		}
		dev.TokenHash = hash
	}
	sensorsJSON, err := json.Marshal(dev.Sensors)
	if err != nil {
		return Device{}, fmt.Errorf("marshal sensors: %w", err)
	}

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Device{}, fmt.Errorf("begin enroll tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var (
		tokenID   string
		maxUses   int
		uses      int
		revoked   int
		expiresTS string
	)
	err = tx.QueryRowContext(ctx, `
SELECT id, max_uses, uses, revoked, expires_at
FROM fleet_enrollment_tokens WHERE token_hash = ?`, tokenHash).
		Scan(&tokenID, &maxUses, &uses, &revoked, &expiresTS)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrInvalidEnrollmentToken
	}
	if err != nil {
		return Device{}, fmt.Errorf("lookup enrollment token: %w", err)
	}
	if revoked != 0 {
		return Device{}, ErrInvalidEnrollmentToken
	}
	if uses >= maxUses {
		return Device{}, ErrInvalidEnrollmentToken
	}
	if exp := fleetParseTS(expiresTS); !exp.IsZero() && !now.Before(exp) {
		return Device{}, ErrInvalidEnrollmentToken
	}
	// Guarded increment: even under full concurrency the WHERE clause keeps
	// uses within max_uses, and the surrounding transaction makes the
	// consume-plus-enroll pair atomic.
	res, err := tx.ExecContext(ctx, `
UPDATE fleet_enrollment_tokens SET uses = uses + 1
WHERE id = ? AND uses < max_uses`, tokenID)
	if err != nil {
		return Device{}, fmt.Errorf("consume enrollment token: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Device{}, fmt.Errorf("consume enrollment token rows: %w", err)
	}
	if n != 1 {
		return Device{}, ErrInvalidEnrollmentToken
	}

	if dev.PolicyVersion == 0 {
		if err := tx.QueryRowContext(ctx,
			`SELECT COALESCE(MAX(version), 0) FROM fleet_policies`).Scan(&dev.PolicyVersion); err != nil {
			return Device{}, fmt.Errorf("latest policy version: %w", err)
		}
	}

	dev.Status = DeviceStatusActive
	dev.EnrolledAt = now
	dev.LastSeenAt = now
	dev.RevokedAt = nil
	_, err = tx.ExecContext(ctx, `
INSERT INTO fleet_devices
	(device_id, hostname, os, arch, agent_version, user_ref, status,
	 policy_version, sensors_json, token_hash, enrolled_at, last_seen_at, revoked_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '')`,
		dev.DeviceID, dev.Hostname, dev.OS, dev.Arch, dev.AgentVersion, dev.UserRef,
		dev.Status, dev.PolicyVersion, string(sensorsJSON), dev.TokenHash,
		fleetFmtTS(dev.EnrolledAt), fleetFmtTS(dev.LastSeenAt))
	if err != nil {
		return Device{}, fmt.Errorf("insert device: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return Device{}, fmt.Errorf("commit enroll tx: %w", err)
	}
	return dev, nil
}

// GetDevice returns a device by id. The bool is false when no device exists.
func (s *FleetStore) GetDevice(ctx context.Context, deviceID string) (Device, bool, error) {
	row := s.db.QueryRowContext(ctx,
		`SELECT `+fleetDeviceCols+` FROM fleet_devices WHERE device_id = ?`, deviceID)
	dev, err := fleetScanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, false, nil
	}
	if err != nil {
		return Device{}, false, fmt.Errorf("get device: %w", err)
	}
	return dev, true, nil
}

// AuthenticateDevice verifies a plaintext device bearer token. It returns
// ErrDeviceRevoked for revoked devices and ErrUnauthorized when the token is
// empty, unknown, or does not hash to a stored credential.
func (s *FleetStore) AuthenticateDevice(ctx context.Context, plainToken string) (Device, error) {
	if strings.TrimSpace(plainToken) == "" {
		return Device{}, ErrUnauthorized
	}
	hash := HashToken(plainToken)
	row := s.db.QueryRowContext(ctx,
		`SELECT `+fleetDeviceCols+` FROM fleet_devices WHERE token_hash = ?`, hash)
	dev, err := fleetScanDevice(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrUnauthorized
	}
	if err != nil {
		return Device{}, fmt.Errorf("authenticate device: %w", err)
	}
	if !VerifyTokenHash(plainToken, dev.TokenHash) {
		return Device{}, ErrUnauthorized
	}
	if dev.Status == DeviceStatusRevoked {
		return Device{}, ErrDeviceRevoked
	}
	return dev, nil
}

// ListDevices returns all devices ordered by enrollment time. A device whose
// stored status is active but whose last heartbeat is older than staleAfter
// is reported with effective status stale; revoked devices are never
// relabeled by staleness.
func (s *FleetStore) ListDevices(ctx context.Context, staleAfter time.Duration, now time.Time) ([]Device, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT `+fleetDeviceCols+` FROM fleet_devices ORDER BY enrolled_at, device_id`)
	if err != nil {
		return nil, fmt.Errorf("list devices: %w", err)
	}
	defer rows.Close()
	var out []Device
	for rows.Next() {
		dev, err := fleetScanDevice(rows)
		if err != nil {
			return nil, fmt.Errorf("scan device: %w", err)
		}
		if dev.Status == DeviceStatusActive && staleAfter > 0 &&
			!dev.LastSeenAt.IsZero() && now.Sub(dev.LastSeenAt) > staleAfter {
			dev.Status = DeviceStatusStale
		}
		out = append(out, dev)
	}
	return out, rows.Err()
}

// RecordHeartbeat applies one endpoint heartbeat, refreshing last_seen_at,
// agent version, host facts (only when non-empty), policy version, and the
// sensor inventory. Revoked devices are rejected with ErrDeviceRevoked.
func (s *FleetStore) RecordHeartbeat(ctx context.Context, deviceID string, req HeartbeatRequest, now time.Time) (Device, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var status string
	err := s.db.QueryRowContext(ctx,
		`SELECT status FROM fleet_devices WHERE device_id = ?`, deviceID).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return Device{}, ErrNotFound
	}
	if err != nil {
		return Device{}, fmt.Errorf("heartbeat lookup: %w", err)
	}
	if status == DeviceStatusRevoked {
		return Device{}, ErrDeviceRevoked
	}
	sensorsJSON, err := json.Marshal(req.Sensors)
	if err != nil {
		return Device{}, fmt.Errorf("marshal sensors: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
UPDATE fleet_devices SET
	last_seen_at  = ?,
	agent_version = COALESCE(NULLIF(?, ''), agent_version),
	hostname      = COALESCE(NULLIF(?, ''), hostname),
	os            = COALESCE(NULLIF(?, ''), os),
	arch          = COALESCE(NULLIF(?, ''), arch),
	policy_version = ?,
	sensors_json  = ?
WHERE device_id = ?`,
		fleetFmtTS(now), req.AgentVersion, req.Hostname, req.OS, req.Arch,
		req.PolicyVersion, string(sensorsJSON), deviceID)
	if err != nil {
		return Device{}, fmt.Errorf("heartbeat update: %w", err)
	}
	dev, found, err := s.GetDevice(ctx, deviceID)
	if err != nil {
		return Device{}, err
	}
	if !found {
		return Device{}, ErrNotFound
	}
	return dev, nil
}

// RevokeDevice marks a device revoked so AuthenticateDevice returns
// ErrDeviceRevoked (HTTP 403) and blocks further heartbeats/uploads.
// Returns ErrNotFound for unknown devices.
func (s *FleetStore) RevokeDevice(ctx context.Context, deviceID string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE fleet_devices SET status = ?, revoked_at = ?
WHERE device_id = ?`, DeviceStatusRevoked, fleetFmtTS(now), deviceID)
	if err != nil {
		return fmt.Errorf("revoke device: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("revoke device rows: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// SaveSignedPolicy persists a signed policy bundle, rejecting any version
// that is not strictly greater than every stored version (anti-rollback).
func (s *FleetStore) SaveSignedPolicy(ctx context.Context, signed SignedPolicyBundle, createdBy string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var maxVersion int64
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM fleet_policies`).Scan(&maxVersion); err != nil {
		return fmt.Errorf("max policy version: %w", err)
	}
	if signed.Version <= maxVersion {
		return fmt.Errorf("%w: got v%d, need > v%d", ErrPolicyRollback, signed.Version, maxVersion)
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO fleet_policies (version, payload_json, signature_b64, public_key_b64, created_by, created_at)
VALUES (?, ?, ?, ?, ?, ?)`,
		signed.Version, signed.PayloadJSON, signed.SignatureB64, signed.PublicKeyB64,
		createdBy, fleetFmtTS(now))
	if err != nil {
		return fmt.Errorf("insert policy: %w", err)
	}
	return nil
}

// LatestSignedPolicy returns the highest-version signed policy, or nil when
// no policies exist.
func (s *FleetStore) LatestSignedPolicy(ctx context.Context) (*SignedPolicyBundle, error) {
	row := s.db.QueryRowContext(ctx, `
SELECT version, payload_json, signature_b64, public_key_b64
FROM fleet_policies ORDER BY version DESC LIMIT 1`)
	var signed SignedPolicyBundle
	err := row.Scan(&signed.Version, &signed.PayloadJSON, &signed.SignatureB64, &signed.PublicKeyB64)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("latest policy: %w", err)
	}
	return &signed, nil
}

// NextPolicyVersion returns max(version)+1, starting at 1 for an empty store.
func (s *FleetStore) NextPolicyVersion(ctx context.Context) (int64, error) {
	var next int64
	err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) + 1 FROM fleet_policies`).Scan(&next)
	if err != nil {
		return 0, fmt.Errorf("next policy version: %w", err)
	}
	return next, nil
}

// UpsertFleetAlerts ingests a batch of device alerts, idempotent on
// (device_id, alert_id). A record already resolved by a human keeps its
// resolution unless the new payload is higher severity, in which case the
// alert reopens; payload and updated_at always refresh. It returns the
// number of alerts processed.
func (s *FleetStore) UpsertFleetAlerts(ctx context.Context, deviceID, sensorKind string, alerts []store.AlertRecord, now time.Time) (int, error) {
	if len(alerts) == 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin alerts tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	for i := range alerts {
		rec := alerts[i]
		// Endpoints are untrusted for alert resolution: new alerts always open
		// as "open" so a compromised host cannot suppress its own detections.
		rec.ResolutionStatus = "open"
		payload, err := json.Marshal(rec)
		if err != nil {
			return 0, fmt.Errorf("marshal alert %s: %w", rec.AlertID, err)
		}

		var (
			existingJSON   string
			existingSev    string
			existingStatus string
			existingBy     string
		)
		err = tx.QueryRowContext(ctx, `
SELECT record_json, severity, resolution_status, resolved_by
FROM fleet_alerts WHERE device_id = ? AND alert_id = ?`, deviceID, rec.AlertID).
			Scan(&existingJSON, &existingSev, &existingStatus, &existingBy)
		if errors.Is(err, sql.ErrNoRows) {
			_, err = tx.ExecContext(ctx, `
INSERT INTO fleet_alerts
	(device_id, alert_id, sensor_kind, record_json, severity, resolution_status,
	 resolved_by, received_at, received_at_epoch, updated_at)
VALUES (?, ?, ?, ?, ?, 'open', '', ?, ?, ?)`,
				deviceID, rec.AlertID, sensorKind, string(payload), rec.Severity,
				fleetFmtTS(now), now.UnixNano(), fleetFmtTS(now))
			if err != nil {
				return 0, fmt.Errorf("insert alert %s: %w", rec.AlertID, err)
			}
			continue
		}
		if err != nil {
			return 0, fmt.Errorf("lookup alert %s: %w", rec.AlertID, err)
		}

		// Never allow an endpoint to downgrade severity or self-resolve an alert.
		// Keep the higher severity and existing resolution, reopening only when
		// severity strictly escalates.
		finalSev := existingSev
		finalStatus, finalBy := existingStatus, existingBy
		if fleetSeverityRank(rec.Severity) > fleetSeverityRank(existingSev) {
			finalSev = rec.Severity
			finalStatus = "open"
			finalBy = ""
		}
		rec.Severity = finalSev
		rec.ResolutionStatus = finalStatus
		updatedPayload, mErr := json.Marshal(rec)
		if mErr != nil {
			return 0, fmt.Errorf("marshal alert %s: %w", rec.AlertID, mErr)
		}
		_, err = tx.ExecContext(ctx, `
UPDATE fleet_alerts SET
	sensor_kind       = COALESCE(NULLIF(?, ''), sensor_kind),
	record_json       = ?,
	severity          = ?,
	resolution_status = ?,
	resolved_by       = ?,
	updated_at        = ?
WHERE device_id = ? AND alert_id = ?`,
			sensorKind, string(updatedPayload), finalSev, finalStatus, finalBy,
			fleetFmtTS(now), deviceID, rec.AlertID)
		if err != nil {
			return 0, fmt.Errorf("update alert %s: %w", rec.AlertID, err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit alerts tx: %w", err)
	}
	return len(alerts), nil
}

// ListFleetAlerts returns alerts newest-first with the reporting device's
// hostname joined in. Empty status/severity strings disable that filter;
// limit <= 0 defaults to 200.
func (s *FleetStore) ListFleetAlerts(ctx context.Context, status, severity string, limit int) ([]FleetAlert, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `
SELECT a.alert_id, a.device_id, COALESCE(d.hostname, ''), a.sensor_kind,
       a.record_json, a.resolution_status, a.resolved_by, a.received_at
FROM fleet_alerts a
LEFT JOIN fleet_devices d ON d.device_id = a.device_id`
	var conds []string
	var args []any
	if status != "" {
		conds = append(conds, "a.resolution_status = ?")
		args = append(args, status)
	}
	if severity != "" {
		conds = append(conds, "a.severity = ?")
		args = append(args, severity)
	}
	if len(conds) > 0 {
		q += " WHERE " + strings.Join(conds, " AND ")
	}
	q += ` ORDER BY a.received_at_epoch DESC, a.alert_id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list fleet alerts: %w", err)
	}
	defer rows.Close()
	var out []FleetAlert
	for rows.Next() {
		var (
			fa         FleetAlert
			recordJSON string
			receivedAt string
		)
		if err := rows.Scan(&fa.AlertID, &fa.DeviceID, &fa.Hostname, &fa.SensorKind,
			&recordJSON, &fa.ResolutionStatus, &fa.ResolvedBy, &receivedAt); err != nil {
			return nil, fmt.Errorf("scan fleet alert: %w", err)
		}
		if recordJSON != "" {
			_ = json.Unmarshal([]byte(recordJSON), &fa.Record)
		}
		fa.ReceivedAt = fleetParseTS(receivedAt)
		out = append(out, fa)
	}
	return out, rows.Err()
}

// ResolveFleetAlert sets an alert's resolution status scoped strictly to
// (deviceID, alertID). Valid statuses are open, resolved, and auto_resolved.
// Returns ErrNotFound when no matching row exists.
func (s *FleetStore) ResolveFleetAlert(ctx context.Context, deviceID, alertID, status, actor string, now time.Time) error {
	switch status {
	case "open", "resolved", "auto_resolved":
	default:
		return fmt.Errorf("%w: %q", ErrInvalidResolutionStatus, status)
	}
	if strings.TrimSpace(deviceID) == "" || strings.TrimSpace(alertID) == "" {
		return ErrNotFound
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	res, err := s.db.ExecContext(ctx, `
UPDATE fleet_alerts SET resolution_status = ?, resolved_by = ?, updated_at = ?
WHERE device_id = ? AND alert_id = ?`, status, actor, fleetFmtTS(now), deviceID, alertID)
	if err != nil {
		return fmt.Errorf("resolve fleet alert: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("resolve fleet alert rows: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// RecordFleetTamper ingests a batch of tamper or sensor-drift events and
// returns the number of rows written.
func (s *FleetStore) RecordFleetTamper(ctx context.Context, deviceID, sensorKind string, events []store.TamperEvent, now time.Time) (int, error) {
	if len(events) == 0 {
		return 0, nil
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("begin tamper tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for i := range events {
		ev := events[i]
		payload, err := json.Marshal(ev)
		if err != nil {
			return 0, fmt.Errorf("marshal tamper event: %w", err)
		}
		_, err = tx.ExecContext(ctx, `
INSERT INTO fleet_tamper_events
	(device_id, sensor_kind, event_kind, event_target, event_json, received_at, received_at_epoch)
VALUES (?, ?, ?, ?, ?, ?, ?)`,
			deviceID, sensorKind, ev.Kind, ev.Target, string(payload),
			fleetFmtTS(now), now.UnixNano())
		if err != nil {
			return 0, fmt.Errorf("insert tamper event: %w", err)
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, fmt.Errorf("commit tamper tx: %w", err)
	}
	return len(events), nil
}

// ListFleetTamper returns tamper events newest-first, joined with device
// hostnames. An empty deviceID lists events across the whole fleet;
// limit <= 0 defaults to 200.
func (s *FleetStore) ListFleetTamper(ctx context.Context, deviceID string, limit int) ([]FleetTamperEvent, error) {
	if limit <= 0 {
		limit = 200
	}
	q := `
SELECT t.id, t.device_id, COALESCE(d.hostname, ''), t.sensor_kind, t.event_json, t.received_at
FROM fleet_tamper_events t
LEFT JOIN fleet_devices d ON d.device_id = t.device_id`
	var args []any
	if deviceID != "" {
		q += " WHERE t.device_id = ?"
		args = append(args, deviceID)
	}
	q += ` ORDER BY t.id DESC LIMIT ?`
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, fmt.Errorf("list fleet tamper: %w", err)
	}
	defer rows.Close()
	var out []FleetTamperEvent
	for rows.Next() {
		var (
			ev         FleetTamperEvent
			eventJSON  string
			receivedAt string
		)
		if err := rows.Scan(&ev.ID, &ev.DeviceID, &ev.Hostname, &ev.SensorKind,
			&eventJSON, &receivedAt); err != nil {
			return nil, fmt.Errorf("scan fleet tamper: %w", err)
		}
		if eventJSON != "" {
			_ = json.Unmarshal([]byte(eventJSON), &ev.Event)
		}
		ev.ReceivedAt = fleetParseTS(receivedAt)
		out = append(out, ev)
	}
	return out, rows.Err()
}

// RecordBrokerUsage logs one central inference call billed to a device.
func (s *FleetStore) RecordBrokerUsage(ctx context.Context, rec BrokerUsageRecord) error {
	if rec.CreatedAt.IsZero() {
		rec.CreatedAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO fleet_broker_usage
	(device_id, tier, model, input_tokens, output_tokens, cost_usd, created_at, created_at_epoch)
VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.DeviceID, rec.Tier, rec.Model, rec.InputTokens, rec.OutputTokens,
		rec.CostUSD, fleetFmtTS(rec.CreatedAt), rec.CreatedAt.UnixNano())
	if err != nil {
		return fmt.Errorf("insert broker usage: %w", err)
	}
	return nil
}

// DeviceBrokerCallsSince counts a device's central inference calls since the
// given instant.
func (s *FleetStore) DeviceBrokerCallsSince(ctx context.Context, deviceID string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM fleet_broker_usage
WHERE device_id = ? AND created_at_epoch >= ?`, deviceID, since.UnixNano()).Scan(&n)
	if err != nil {
		return 0, fmt.Errorf("count device broker calls: %w", err)
	}
	return n, nil
}

// FleetBrokerUsageSince aggregates call counts, tokens, and spend across the
// whole fleet since the given instant.
func (s *FleetStore) FleetBrokerUsageSince(ctx context.Context, since time.Time) (BrokerUsageSummary, error) {
	var sum BrokerUsageSummary
	err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*), COALESCE(SUM(input_tokens), 0), COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cost_usd), 0)
FROM fleet_broker_usage WHERE created_at_epoch >= ?`, since.UnixNano()).
		Scan(&sum.Calls, &sum.InputTokens, &sum.OutputTokens, &sum.CostUSD)
	if err != nil {
		return BrokerUsageSummary{}, fmt.Errorf("aggregate broker usage: %w", err)
	}
	return sum, nil
}

// AppendAudit appends one control-plane audit record.
func (s *FleetStore) AppendAudit(ctx context.Context, actor, action, target, detail string, now time.Time) error {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO fleet_audit (actor, action, target, detail, created_at)
VALUES (?, ?, ?, ?, ?)`, actor, action, target, detail, fleetFmtTS(now))
	if err != nil {
		return fmt.Errorf("insert audit: %w", err)
	}
	return nil
}

// ListAudit returns audit entries newest-first; limit <= 0 defaults to 200.
func (s *FleetStore) ListAudit(ctx context.Context, limit int) ([]AuditEntry, error) {
	if limit <= 0 {
		limit = 200
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, actor, action, target, detail, created_at
FROM fleet_audit ORDER BY id DESC LIMIT ?`, limit)
	if err != nil {
		return nil, fmt.Errorf("list audit: %w", err)
	}
	defer rows.Close()
	var out []AuditEntry
	for rows.Next() {
		var (
			e         AuditEntry
			createdAt string
		)
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Target, &e.Detail, &createdAt); err != nil {
			return nil, fmt.Errorf("scan audit: %w", err)
		}
		e.CreatedAt = fleetParseTS(createdAt)
		out = append(out, e)
	}
	return out, rows.Err()
}

// Overview computes real-time fleet health: device status buckets (with
// effective staleness), open alert counts by severity, 24h tamper volume,
// latest policy version, 24h broker spend, and per-sensor coverage across
// enrolled devices.
func (s *FleetStore) Overview(ctx context.Context, staleAfter time.Duration, now time.Time) (FleetOverview, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var ov FleetOverview

	devices, err := s.ListDevices(ctx, staleAfter, now)
	if err != nil {
		return FleetOverview{}, err
	}
	ov.SensorCoverage = make(map[string]int)
	for _, dev := range devices {
		ov.DevicesTotal++
		switch dev.Status {
		case DeviceStatusActive:
			ov.DevicesActive++
		case DeviceStatusStale:
			ov.DevicesStale++
		case DeviceStatusRevoked:
			ov.DevicesRevoked++
		}
		for _, sensor := range dev.Sensors {
			if sensor.Installed {
				ov.SensorCoverage[sensor.Kind]++
			}
		}
	}

	if err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*),
       COALESCE(SUM(CASE WHEN severity = 'critical' THEN 1 ELSE 0 END), 0),
       COALESCE(SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END), 0)
FROM fleet_alerts WHERE resolution_status = ?`, "open").
		Scan(&ov.OpenAlerts, &ov.CriticalAlerts, &ov.HighAlerts); err != nil {
		return FleetOverview{}, fmt.Errorf("overview alert count: %w", err)
	}

	since24h := now.Add(-24 * time.Hour)
	if err := s.db.QueryRowContext(ctx, `
SELECT COUNT(*) FROM fleet_tamper_events WHERE received_at_epoch >= ?`,
		since24h.UnixNano()).Scan(&ov.TamperEvents24h); err != nil {
		return FleetOverview{}, fmt.Errorf("overview tamper count: %w", err)
	}
	if err := s.db.QueryRowContext(ctx,
		`SELECT COALESCE(MAX(version), 0) FROM fleet_policies`).Scan(&ov.LatestPolicyVersion); err != nil {
		return FleetOverview{}, fmt.Errorf("overview policy version: %w", err)
	}
	usage, err := s.FleetBrokerUsageSince(ctx, since24h)
	if err != nil {
		return FleetOverview{}, err
	}
	ov.BrokerUsage24h = usage

	if latest, err := s.LatestSignedPolicy(ctx); err != nil {
		return FleetOverview{}, err
	} else if latest != nil {
		ov.PolicyPublicKeyB64 = latest.PublicKeyB64
	}
	return ov, nil
}
