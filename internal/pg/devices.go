package pg

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

const (
	constraintActiveMachineRef = "devices_active_machine_ref_idx"
	constraintDevicesPKey      = "devices_pkey"
)

func scanDevice(row pgx.Row) (Device, error) {
	var d Device
	err := row.Scan(
		&d.ID, &d.GroupID, &d.Hostname, &d.OS, &d.Arch, &d.MachineRef,
		&d.Mode, &d.SecretHash, &d.SecretRotatedAt, &d.AgentVersion,
		&d.NumbatVersion, &d.LastSeenAt, &d.Health, &d.RevokedAt,
		&d.RotateSecretPending,
	)
	return d, err
}

// RequestDeviceSecretRotation sets devices.rotate_secret_pending = true for an
// active device. Returns ErrNotFound if unknown, ErrDeviceRevoked if revoked,
// and returns the device unchanged if already pending (idempotent).
func (s *Store) RequestDeviceSecretRotation(ctx context.Context, deviceID string, audit AuditMeta) (Device, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return Device{}, fmt.Errorf("begin rotate-secret request tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	dev, err := scanDevice(tx.QueryRow(ctx, `
		SELECT id, group_id, hostname, os, arch, machine_ref, mode, secret_hash,
		       secret_rotated_at, agent_version, numbat_version, last_seen_at,
		       health, revoked_at, rotate_secret_pending
		FROM devices
		WHERE id = $1
		FOR UPDATE
	`, deviceID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return Device{}, ErrNotFound
		}
		return Device{}, fmt.Errorf("select device %s: %w", deviceID, err)
	}

	if dev.RevokedAt != nil {
		return Device{}, ErrDeviceRevoked
	}
	if dev.RotateSecretPending {
		if err := tx.Commit(ctx); err != nil {
			return Device{}, fmt.Errorf("commit idempotent rotate-secret request tx: %w", err)
		}
		return dev, nil
	}

	before := DeviceAuditPayload(dev, "")
	if _, err := tx.Exec(ctx, `
		UPDATE devices SET rotate_secret_pending = true WHERE id = $1
	`, deviceID); err != nil {
		return Device{}, fmt.Errorf("set rotate_secret_pending on device %s: %w", deviceID, err)
	}
	dev.RotateSecretPending = true

	if err := insertAuditTx(ctx, tx, AuditEntry{
		ActorType:  audit.ActorType,
		ActorID:    audit.ActorID,
		Action:     "device.rotate_secret_request",
		Target:     "device:" + dev.ID,
		BeforeJSON: before,
		AfterJSON:  DeviceAuditPayload(dev, ""),
		IP:         audit.IP,
		UserAgent:  audit.UserAgent,
	}); err != nil {
		return Device{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return Device{}, fmt.Errorf("commit rotate-secret request tx: %w", err)
	}
	return dev, nil
}

// EnrollDevice validates an enrolment token, enforces active machine_ref
// uniqueness (or revokes on force_reenroll), atomically increments token usage,
// inserts the new device, and writes audit_log entries in one transaction.
func (s *Store) EnrollDevice(ctx context.Context, params EnrollDeviceParams, audit AuditMeta) (EnrollDeviceResult, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return EnrollDeviceResult{}, fmt.Errorf("begin enroll tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	// Step 1: look up token by SHA-256 digest.
	var (
		tokID      string
		tokGroupID *string
		maxUses    *int
		uses       int
		revokedAt  *time.Time
		isExpired  bool
	)
	err = tx.QueryRow(ctx, `
		SELECT id, group_id, max_uses, uses, revoked_at,
		       (expires_at IS NOT NULL AND expires_at <= now()) AS is_expired
		FROM enrollment_tokens
		WHERE hash = $1
	`, params.TokenHash).Scan(&tokID, &tokGroupID, &maxUses, &uses, &revokedAt, &isExpired)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return EnrollDeviceResult{}, ErrTokenInvalid
		}
		return EnrollDeviceResult{}, fmt.Errorf("lookup enrollment token: %w", err)
	}
	if revokedAt != nil || isExpired {
		return EnrollDeviceResult{}, ErrTokenInvalid
	}
	if maxUses != nil && uses >= *maxUses {
		return EnrollDeviceResult{}, ErrTokenExhausted
	}

	// Step 2: check for an active device with the same machine_ref.
	existing, err := scanDevice(tx.QueryRow(ctx, `
		SELECT id, group_id, hostname, os, arch, machine_ref, mode, secret_hash,
		       secret_rotated_at, agent_version, numbat_version, last_seen_at,
		       health, revoked_at, rotate_secret_pending
		FROM devices
		WHERE machine_ref = $1 AND revoked_at IS NULL
		FOR UPDATE
	`, params.MachineRef))
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return EnrollDeviceResult{}, fmt.Errorf("lookup active machine_ref: %w", err)
	}
	if err == nil {
		if !params.ForceReenroll {
			return EnrollDeviceResult{}, ErrAlreadyEnrolled
		}
		before := DeviceAuditPayload(existing, "")
		if err := tx.QueryRow(ctx, `
			UPDATE devices SET revoked_at = now() WHERE id = $1 RETURNING revoked_at
		`, existing.ID).Scan(&existing.RevokedAt); err != nil {
			return EnrollDeviceResult{}, fmt.Errorf("revoke existing device %s: %w", existing.ID, err)
		}
		if err := insertAuditTx(ctx, tx, AuditEntry{
			ActorType:  "system",
			ActorID:    existing.ID,
			Action:     "device.revoke",
			Target:     "device:" + existing.ID,
			BeforeJSON: before,
			AfterJSON:  DeviceAuditPayload(existing, ""),
			IP:         audit.IP,
			UserAgent:  audit.UserAgent,
		}); err != nil {
			return EnrollDeviceResult{}, err
		}
	}

	// Step 3: atomically increment token usage under READ COMMITTED.
	var updatedID string
	err = tx.QueryRow(ctx, `
		UPDATE enrollment_tokens
		SET uses = uses + 1
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > now())
		  AND (max_uses IS NULL OR uses < max_uses)
		RETURNING id
	`, tokID).Scan(&updatedID)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) {
			return EnrollDeviceResult{}, fmt.Errorf("consume enrollment token %s: %w", tokID, err)
		}
		// Re-read in the same transaction to distinguish exhaustion from concurrent revoke/expiry.
		var reMaxUses *int
		var reUses int
		var reRevokedAt *time.Time
		var reExpired bool
		if reErr := tx.QueryRow(ctx, `
			SELECT max_uses, uses, revoked_at,
			       (expires_at IS NOT NULL AND expires_at <= now()) AS is_expired
			FROM enrollment_tokens
			WHERE id = $1
		`, tokID).Scan(&reMaxUses, &reUses, &reRevokedAt, &reExpired); reErr != nil {
			return EnrollDeviceResult{}, ErrTokenInvalid
		}
		if reRevokedAt == nil && !reExpired && reMaxUses != nil && reUses >= *reMaxUses {
			return EnrollDeviceResult{}, ErrTokenExhausted
		}
		return EnrollDeviceResult{}, ErrTokenInvalid
	}

	// Step 4: insert new device row (with one retry on primary-key collision).
	var (
		dev             Device
		plaintextSecret string
	)
	for attempt := range 2 {
		devID, secret, ciphertext, credErr := params.NewDeviceCredentials()
		if credErr != nil {
			return EnrollDeviceResult{}, fmt.Errorf("generate device credentials: %w", credErr)
		}
		if _, spErr := tx.Exec(ctx, "SAVEPOINT insert_device_sp"); spErr != nil {
			return EnrollDeviceResult{}, fmt.Errorf("create savepoint: %w", spErr)
		}
		dev, err = scanDevice(tx.QueryRow(ctx, `
			INSERT INTO devices (
				id, group_id, hostname, os, arch, machine_ref, mode,
				secret_hash, agent_version, last_seen_at, health, rotate_secret_pending
			)
			VALUES ($1, $2, $3, $4, $5, $6, 'full', $7, $8, now(), 'ok', false)
			RETURNING id, group_id, hostname, os, arch, machine_ref, mode, secret_hash,
			          secret_rotated_at, agent_version, numbat_version, last_seen_at,
			          health, revoked_at, rotate_secret_pending
		`, devID, tokGroupID, params.Hostname, params.OS, params.Arch, params.MachineRef, ciphertext, params.AgentVersion))
		if err == nil {
			_, _ = tx.Exec(ctx, "RELEASE SAVEPOINT insert_device_sp")
			plaintextSecret = secret
			break
		}
		_, _ = tx.Exec(ctx, "ROLLBACK TO SAVEPOINT insert_device_sp")
		if code, constraint, ok := pgConstraintName(err); ok && code == pgCodeUniqueViolation {
			if constraint == constraintActiveMachineRef {
				return EnrollDeviceResult{}, ErrAlreadyEnrolled
			}
			if constraint == constraintDevicesPKey && attempt == 0 {
				continue
			}
		}
		return EnrollDeviceResult{}, fmt.Errorf("insert device: %w", err)
	}

	if err := insertAuditTx(ctx, tx, AuditEntry{
		ActorType: "system",
		ActorID:   dev.ID,
		Action:    "device.enroll",
		Target:    "device:" + dev.ID,
		AfterJSON: DeviceAuditPayload(dev, tokID),
		IP:        audit.IP,
		UserAgent: audit.UserAgent,
	}); err != nil {
		return EnrollDeviceResult{}, err
	}

	policy, err := loadPolicyForGroupTx(ctx, tx, dev.GroupID)
	if err != nil {
		return EnrollDeviceResult{}, err
	}

	if err := tx.Commit(ctx); err != nil {
		return EnrollDeviceResult{}, fmt.Errorf("commit enroll tx: %w", err)
	}
	return EnrollDeviceResult{
		Device:          dev,
		PlaintextSecret: plaintextSecret,
		Policy:          policy,
	}, nil
}

// LookupDeviceSecret implements hmac.DeviceKeyLookup for HMAC request authentication.
func (s *Store) LookupDeviceSecret(ctx context.Context, deviceID string) (ciphertext string, revoked bool, found bool, err error) {
	var secretHash string
	var revokedAt *time.Time
	err = s.pool.QueryRow(ctx, `
		SELECT secret_hash, revoked_at FROM devices WHERE id = $1
	`, deviceID).Scan(&secretHash, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", false, false, nil
		}
		return "", false, false, fmt.Errorf("lookup device secret %s: %w", deviceID, err)
	}
	return secretHash, revokedAt != nil, true, nil
}

type queryRower interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

func loadPolicyForGroupTx(ctx context.Context, q queryRower, groupID *string) (*Policy, error) {
	if groupID != nil {
		var p Policy
		err := q.QueryRow(ctx, `
			SELECT p.id, p.version, p."json"
			FROM device_groups g
			JOIN policies p ON p.id = g.policy_id
			WHERE g.id = $1
		`, *groupID).Scan(&p.ID, &p.Version, &p.JSON)
		if err == nil {
			return &p, nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return nil, fmt.Errorf("load group policy for group %s: %w", *groupID, err)
		}
	}

	var p Policy
	err := q.QueryRow(ctx, `
		SELECT id, version, "json"
		FROM policies
		ORDER BY version DESC
		LIMIT 1
	`).Scan(&p.ID, &p.Version, &p.JSON)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("load latest policy: %w", err)
	}
	return &p, nil
}

// GetDeviceConfig loads the device and its resolved policy without updating last_seen_at.
func (s *Store) GetDeviceConfig(ctx context.Context, deviceID string) (DeviceConfigResult, error) {
	dev, err := scanDevice(s.pool.QueryRow(ctx, `
		SELECT id, group_id, hostname, os, arch, machine_ref, mode, secret_hash,
		       secret_rotated_at, agent_version, numbat_version, last_seen_at,
		       health, revoked_at, rotate_secret_pending
		FROM devices
		WHERE id = $1
	`, deviceID))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DeviceConfigResult{}, ErrNotFound
		}
		return DeviceConfigResult{}, fmt.Errorf("load device %s for config: %w", deviceID, err)
	}
	policy, err := loadPolicyForGroupTx(ctx, s.pool, dev.GroupID)
	if err != nil {
		return DeviceConfigResult{}, err
	}
	return DeviceConfigResult{Device: dev, Policy: policy}, nil
}

// RotateDeviceSecret conditionally replaces devices.secret_hash when
// rotate_secret_pending = true and revoked_at IS NULL, clearing the pending flag
// and appending an audit_log entry in one transaction.
func (s *Store) RotateDeviceSecret(ctx context.Context, deviceID, newCiphertext string, audit AuditMeta) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin rotate secret tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	var prevRotatedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT secret_rotated_at FROM devices WHERE id = $1
	`, deviceID).Scan(&prevRotatedAt)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("read device %s rotation state: %w", deviceID, err)
	}

	var newRotatedAt time.Time
	err = tx.QueryRow(ctx, `
		UPDATE devices
		SET secret_hash = $2,
		    secret_rotated_at = now(),
		    rotate_secret_pending = false
		WHERE id = $1
		  AND rotate_secret_pending = true
		  AND revoked_at IS NULL
		RETURNING secret_rotated_at
	`, deviceID, newCiphertext).Scan(&newRotatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrRotateNotPending
		}
		return fmt.Errorf("rotate secret for device %s: %w", deviceID, err)
	}

	if err := insertAuditTx(ctx, tx, AuditEntry{
		ActorType:  "system",
		ActorID:    deviceID,
		Action:     "device.rotate_secret",
		Target:     "device:" + deviceID,
		BeforeJSON: map[string]any{"secret_rotated_at": prevRotatedAt},
		AfterJSON:  map[string]any{"secret_rotated_at": newRotatedAt},
		IP:         audit.IP,
		UserAgent:  audit.UserAgent,
	}); err != nil {
		return err
	}

	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit rotate secret tx: %w", err)
	}
	return nil
}

// RecordHeartbeat updates last_seen_at, sets health = 'ok', and updates
// agent_version/numbat_version when non-nil.
func (s *Store) RecordHeartbeat(ctx context.Context, deviceID string, agentVersion, numbatVersion *string) (time.Time, error) {
	var serverTime time.Time
	err := s.pool.QueryRow(ctx, `
		UPDATE devices
		SET last_seen_at = now(),
		    health = 'ok',
		    agent_version = COALESCE($2, agent_version),
		    numbat_version = COALESCE($3, numbat_version)
		WHERE id = $1 AND revoked_at IS NULL
		RETURNING last_seen_at
	`, deviceID, agentVersion, numbatVersion).Scan(&serverTime)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return time.Time{}, ErrNotFound
		}
		return time.Time{}, fmt.Errorf("record heartbeat for device %s: %w", deviceID, err)
	}
	return serverTime, nil
}

// ReplaceInventory deletes existing device_users rows for deviceID and inserts
// the posted users inside one transaction.
func (s *Store) ReplaceInventory(ctx context.Context, deviceID string, users []DeviceUser) (time.Time, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("begin replace inventory tx: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }()

	if _, err := tx.Exec(ctx, `DELETE FROM device_users WHERE device_id = $1`, deviceID); err != nil {
		return time.Time{}, fmt.Errorf("delete device_users for %s: %w", deviceID, err)
	}

	for _, u := range users {
		agents := u.Agents
		if agents == nil {
			agents = []string{}
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO device_users (device_id, user_ref, display_name, agents)
			VALUES ($1, $2, $3, $4)
		`, deviceID, u.UserRef, u.DisplayName, agents); err != nil {
			return time.Time{}, fmt.Errorf("insert device_user %s/%s: %w", deviceID, u.UserRef, err)
		}
	}

	var receivedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT now()`).Scan(&receivedAt); err != nil {
		return time.Time{}, fmt.Errorf("select now for inventory: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return time.Time{}, fmt.Errorf("commit replace inventory tx: %w", err)
	}
	return receivedAt, nil
}

// DeviceAuth is the lite/full-mode authentication state for one device.
// SecretHash holds either the T1.1 encrypted device secret (full mode) or
// "sha256:<lowercase-hex>" of the bearer token (lite mode, devices.mode =
// 'lite'). Callers compare the presented bearer token's SHA-256 digest
// against SecretHash in constant time and never log either value.
type DeviceAuth struct {
	SecretHash string
	Mode       string
	Revoked    bool
	Found      bool
}

// LookupDeviceAuth reads secret_hash, mode, and revoked_at for the ingest
// gateway's HMAC and lite-mode bearer branches.
func (s *Store) LookupDeviceAuth(ctx context.Context, deviceID string) (DeviceAuth, error) {
	var auth DeviceAuth
	var revokedAt *time.Time
	err := s.pool.QueryRow(ctx, `
		SELECT secret_hash, mode, revoked_at FROM devices WHERE id = $1
	`, deviceID).Scan(&auth.SecretHash, &auth.Mode, &revokedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return DeviceAuth{}, nil
		}
		return DeviceAuth{}, fmt.Errorf("lookup device auth %s: %w", deviceID, err)
	}
	auth.Revoked = revokedAt != nil
	auth.Found = true
	return auth, nil
}

// TouchDeviceLastSeen updates last_seen_at to now() for ingest traffic.
func (s *Store) TouchDeviceLastSeen(ctx context.Context, deviceID string) error {
	tag, err := s.pool.Exec(ctx, `
		UPDATE devices SET last_seen_at = now() WHERE id = $1
	`, deviceID)
	if err != nil {
		return fmt.Errorf("touch last_seen_at for device %s: %w", deviceID, err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}
