package fleet

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	policySignDomain      = "nightjar-fleet-policy-v1\n"
	maintenanceSignDomain = "nightjar-fleet-maint-v1\n"
	maxMaintenanceTTL     = 24 * time.Hour
)

var (
	ErrInvalidSignature    = errors.New("invalid ed25519 signature")
	ErrPolicyRollback      = errors.New("policy version rollback rejected")
	ErrInvalidPolicy       = errors.New("invalid policy bundle")
	ErrTokenExpired        = errors.New("maintenance token expired")
	ErrTokenDeviceMismatch = errors.New("maintenance token device_id mismatch")
)

// GenerateEd25519Keypair creates a fresh Ed25519 signing keypair.
func GenerateEd25519Keypair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate ed25519 keypair: %w", err)
	}
	return pub, priv, nil
}

// EncodePublicKey encodes an Ed25519 public key as standard base64.
func EncodePublicKey(pub ed25519.PublicKey) string {
	return base64.StdEncoding.EncodeToString(pub)
}

// DecodePublicKey decodes a base64-encoded Ed25519 public key.
func DecodePublicKey(b64 string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode public key: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("invalid ed25519 public key length %d", len(raw))
	}
	return ed25519.PublicKey(raw), nil
}

// EncodePrivateKey encodes an Ed25519 private key as standard base64.
func EncodePrivateKey(priv ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv)
}

// DecodePrivateKey decodes a base64-encoded Ed25519 private key.
func DecodePrivateKey(b64 string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("decode private key: %w", err)
	}
	if len(raw) != ed25519.PrivateKeySize {
		return nil, fmt.Errorf("invalid ed25519 private key length %d", len(raw))
	}
	return ed25519.PrivateKey(raw), nil
}

// ValidatePolicyBundle checks structural invariants before signing or applying.
func ValidatePolicyBundle(b PolicyBundle) error {
	if b.Version <= 0 {
		return fmt.Errorf("%w: version must be > 0", ErrInvalidPolicy)
	}
	if b.SchemaVersion == 0 {
		return fmt.Errorf("%w: schema_version must be set", ErrInvalidPolicy)
	}
	if b.HeartbeatSec < 0 || b.HeartbeatSec > 86400 {
		return fmt.Errorf("%w: heartbeat_sec out of range [0, 86400]", ErrInvalidPolicy)
	}
	for kind, sp := range b.Sensors {
		if strings.TrimSpace(kind) == "" {
			return fmt.Errorf("%w: empty sensor key", ErrInvalidPolicy)
		}
		switch sp.Mode {
		case "", "monitor", "enforce", "audit":
		default:
			return fmt.Errorf("%w: unsupported sensor mode %q for %q", ErrInvalidPolicy, sp.Mode, kind)
		}
		switch sp.FailMode {
		case "", "open", "closed", "ask":
		default:
			return fmt.Errorf("%w: unsupported fail_mode %q for %q", ErrInvalidPolicy, sp.FailMode, kind)
		}
	}
	for p, h := range b.ApprovedFileHashes {
		if strings.TrimSpace(p) == "" {
			return fmt.Errorf("%w: empty approved_file_hashes path", ErrInvalidPolicy)
		}
		if len(h) != 64 {
			return fmt.Errorf("%w: invalid sha256 length for %q", ErrInvalidPolicy, p)
		}
		if _, err := hex.DecodeString(h); err != nil {
			return fmt.Errorf("%w: invalid sha256 hex for %q", ErrInvalidPolicy, p)
		}
	}
	return nil
}

// SignPolicyBundle validates and Ed25519-signs a PolicyBundle using a
// domain-separated message prefix.
func SignPolicyBundle(bundle PolicyBundle, priv ed25519.PrivateKey) (SignedPolicyBundle, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return SignedPolicyBundle{}, errors.New("invalid ed25519 private key")
	}
	if bundle.SchemaVersion == 0 {
		bundle.SchemaVersion = PolicySchemaVersion
	}
	if bundle.PublishedAt.IsZero() {
		bundle.PublishedAt = time.Now().UTC()
	} else {
		bundle.PublishedAt = bundle.PublishedAt.UTC()
	}
	if bundle.HeartbeatSec == 0 {
		bundle.HeartbeatSec = 60
	}
	if err := ValidatePolicyBundle(bundle); err != nil {
		return SignedPolicyBundle{}, err
	}
	payload, err := json.Marshal(bundle)
	if err != nil {
		return SignedPolicyBundle{}, fmt.Errorf("marshal policy bundle: %w", err)
	}
	msg := make([]byte, 0, len(policySignDomain)+len(payload))
	msg = append(msg, policySignDomain...)
	msg = append(msg, payload...)
	sig := ed25519.Sign(priv, msg)
	pub := priv.Public().(ed25519.PublicKey)
	return SignedPolicyBundle{
		Version:      bundle.Version,
		PayloadJSON:  payload,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
		PublicKeyB64: EncodePublicKey(pub),
	}, nil
}

// VerifyPolicyBundle verifies the Ed25519 signature against the caller's pinned
// public key (never trusting PublicKeyB64 inside the untrusted envelope) and
// enforces monotonic anti-rollback (bundle.Version >= minVersion).
func VerifyPolicyBundle(signed SignedPolicyBundle, pinnedPub ed25519.PublicKey, minVersion int64) (PolicyBundle, error) {
	if len(pinnedPub) != ed25519.PublicKeySize {
		return PolicyBundle{}, errors.New("pinned ed25519 public key required")
	}
	if len(signed.PayloadJSON) == 0 {
		return PolicyBundle{}, fmt.Errorf("%w: empty payload", ErrInvalidPolicy)
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(signed.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return PolicyBundle{}, ErrInvalidSignature
	}
	msg := make([]byte, 0, len(policySignDomain)+len(signed.PayloadJSON))
	msg = append(msg, policySignDomain...)
	msg = append(msg, signed.PayloadJSON...)
	if !ed25519.Verify(pinnedPub, msg, sig) {
		return PolicyBundle{}, ErrInvalidSignature
	}
	var bundle PolicyBundle
	if err := json.Unmarshal(signed.PayloadJSON, &bundle); err != nil {
		return PolicyBundle{}, fmt.Errorf("%w: unmarshal payload: %v", ErrInvalidPolicy, err)
	}
	if err := ValidatePolicyBundle(bundle); err != nil {
		return PolicyBundle{}, err
	}
	if signed.Version != 0 && signed.Version != bundle.Version {
		return PolicyBundle{}, fmt.Errorf("%w: envelope version %d mismatches payload version %d", ErrInvalidPolicy, signed.Version, bundle.Version)
	}
	if minVersion > 0 && bundle.Version < minVersion {
		return PolicyBundle{}, fmt.Errorf("%w: got v%d, need >= v%d", ErrPolicyRollback, bundle.Version, minVersion)
	}
	return bundle, nil
}

// GenerateOpaqueToken generates a cryptographically random 256-bit Bearer or
// enrollment token with an identifying prefix (e.g. "njf_dev_", "njf_enr_",
// "njf_adm_") and returns both the plaintext token and its SHA-256 hex digest.
func GenerateOpaqueToken(prefix string) (plain string, hash string, err error) {
	var buf [32]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", "", fmt.Errorf("read random bytes: %w", err)
	}
	plain = prefix + base64.RawURLEncoding.EncodeToString(buf[:])
	return plain, HashToken(plain), nil
}

// HashToken returns the lowercase SHA-256 hex digest of a plaintext token.
func HashToken(plain string) string {
	sum := sha256.Sum256([]byte(plain))
	return hex.EncodeToString(sum[:])
}

// VerifyTokenHash compares a plaintext token against a persisted SHA-256 hex
// hash in constant time.
func VerifyTokenHash(plain, expectedHash string) bool {
	if plain == "" || len(expectedHash) != 64 {
		return false
	}
	got := HashToken(plain)
	return subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(expectedHash))) == 1
}

type maintenanceSignPayload struct {
	DeviceID  string    `json:"device_id"`
	IssuedBy  string    `json:"issued_by"`
	Reason    string    `json:"reason"`
	Nonce     string    `json:"nonce"`
	IssuedAt  time.Time `json:"issued_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// MintMaintenanceToken issues an Ed25519-signed, time-bounded, device-scoped
// break-glass maintenance token.
func MintMaintenanceToken(deviceID, issuedBy, reason string, ttl time.Duration, priv ed25519.PrivateKey, now time.Time) (MaintenanceToken, error) {
	deviceID = strings.TrimSpace(deviceID)
	issuedBy = strings.TrimSpace(issuedBy)
	reason = strings.TrimSpace(reason)
	if deviceID == "" {
		return MaintenanceToken{}, errors.New("device_id is required")
	}
	if issuedBy == "" {
		issuedBy = "fleet-admin"
	}
	if ttl <= 0 || ttl > maxMaintenanceTTL {
		return MaintenanceToken{}, fmt.Errorf("ttl must be in (0, %s]", maxMaintenanceTTL)
	}
	if len(priv) != ed25519.PrivateKeySize {
		return MaintenanceToken{}, errors.New("invalid ed25519 private key")
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	var nonceBuf [16]byte
	if _, err := rand.Read(nonceBuf[:]); err != nil {
		return MaintenanceToken{}, fmt.Errorf("generate nonce: %w", err)
	}
	p := maintenanceSignPayload{
		DeviceID:  deviceID,
		IssuedBy:  issuedBy,
		Reason:    reason,
		Nonce:     hex.EncodeToString(nonceBuf[:]),
		IssuedAt:  now.Truncate(time.Second),
		ExpiresAt: now.Truncate(time.Second).Add(ttl),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return MaintenanceToken{}, fmt.Errorf("marshal maintenance payload: %w", err)
	}
	msg := make([]byte, 0, len(maintenanceSignDomain)+len(raw))
	msg = append(msg, maintenanceSignDomain...)
	msg = append(msg, raw...)
	sig := ed25519.Sign(priv, msg)
	return MaintenanceToken{
		DeviceID:     p.DeviceID,
		IssuedBy:     p.IssuedBy,
		Reason:       p.Reason,
		Nonce:        p.Nonce,
		IssuedAt:     p.IssuedAt,
		ExpiresAt:    p.ExpiresAt,
		SignatureB64: base64.StdEncoding.EncodeToString(sig),
	}, nil
}

// VerifyMaintenanceToken checks signature, device scope, and expiration against
// the pinned fleet public key.
func VerifyMaintenanceToken(tok MaintenanceToken, expectedDeviceID string, pinnedPub ed25519.PublicKey, now time.Time) error {
	if len(pinnedPub) != ed25519.PublicKeySize {
		return errors.New("pinned ed25519 public key required")
	}
	if strings.TrimSpace(expectedDeviceID) == "" || tok.DeviceID != expectedDeviceID {
		return ErrTokenDeviceMismatch
	}
	if tok.Nonce == "" {
		return ErrInvalidSignature
	}
	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if !now.Before(tok.ExpiresAt) || now.Add(2*time.Minute).Before(tok.IssuedAt) {
		return ErrTokenExpired
	}
	sig, err := base64.StdEncoding.DecodeString(strings.TrimSpace(tok.SignatureB64))
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	p := maintenanceSignPayload{
		DeviceID:  tok.DeviceID,
		IssuedBy:  tok.IssuedBy,
		Reason:    tok.Reason,
		Nonce:     tok.Nonce,
		IssuedAt:  tok.IssuedAt.UTC(),
		ExpiresAt: tok.ExpiresAt.UTC(),
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("marshal maintenance payload: %w", err)
	}
	msg := make([]byte, 0, len(maintenanceSignDomain)+len(raw))
	msg = append(msg, maintenanceSignDomain...)
	msg = append(msg, raw...)
	if !ed25519.Verify(pinnedPub, msg, sig) {
		return ErrInvalidSignature
	}
	return nil
}
