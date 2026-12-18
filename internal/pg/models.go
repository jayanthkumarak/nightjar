package pg

import (
	"errors"
	"time"
)

// Sentinel errors returned by PostgreSQL repositories.
var (
	ErrNotFound         = errors.New("not found")
	ErrTokenInvalid     = errors.New("enrolment token invalid, revoked, or expired")
	ErrTokenExhausted   = errors.New("enrolment token exhausted")
	ErrAlreadyEnrolled  = errors.New("device machine_ref already enrolled")
	ErrDeviceRevoked    = errors.New("device is revoked")
	ErrRotateNotPending = errors.New("device secret rotation is not pending")
	ErrInvalidGroup     = errors.New("device group does not exist")
	ErrInvalidCursor    = errors.New("invalid pagination cursor")
)

// EnrolmentToken represents a row in enrollment_tokens (never carrying plaintext).
type EnrolmentToken struct {
	ID        string
	GroupID   *string
	Uses      int
	MaxUses   *int
	ExpiresAt *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

// CreateEnrolmentTokenParams holds the inputs for creating an enrolment token.
type CreateEnrolmentTokenParams struct {
	ID        string
	GroupID   *string
	Hash      string
	MaxUses   *int
	ExpiresAt *time.Time
}

// Device represents a row in devices.
type Device struct {
	ID                  string
	GroupID             *string
	Hostname            string
	OS                  string
	Arch                string
	MachineRef          string
	Mode                string
	SecretHash          string
	SecretRotatedAt     *time.Time
	AgentVersion        *string
	NumbatVersion       *string
	LastSeenAt          *time.Time
	Health              string
	RevokedAt           *time.Time
	RotateSecretPending bool
}

// DeviceUser represents a row in device_users.
type DeviceUser struct {
	UserRef     string
	DisplayName *string
	Agents      []string
}

// Policy represents a row in policies.
type Policy struct {
	ID      string
	Version int
	JSON    []byte
}

// EnrollDeviceParams holds the inputs for POST /v1/agent/enroll.
type EnrollDeviceParams struct {
	TokenHash     string
	Hostname      string
	OS            string
	Arch          string
	MachineRef    string
	AgentVersion  string
	ForceReenroll bool
	// NewDeviceCredentials generates a fresh device ID and its encrypted secret
	// (bound to that device ID as AAD). Called once per attempt (with one retry
	// if a device_id primary-key collision occurs).
	NewDeviceCredentials func() (deviceID string, plaintextSecret string, ciphertext string, err error)
}

// EnrollDeviceResult is returned on a successful device enrolment.
type EnrollDeviceResult struct {
	Device          Device
	PlaintextSecret string
	Policy          *Policy
}

// DeviceConfigResult holds the device state and resolved policy for GET /v1/agent/config.
type DeviceConfigResult struct {
	Device Device
	Policy *Policy
}

// AuditMeta carries request-level actor and network metadata for audit_log rows.
type AuditMeta struct {
	ActorType string
	ActorID   string
	IP        string
	UserAgent string
}
