package hmac

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// MasterKeyBytes is the required raw byte length for AES-256-GCM keys.
	MasterKeyBytes = 32
	// SecretPrefix tags encrypted device secrets stored in devices.secret_hash.
	SecretPrefix = "enc:v1:"
	// TokenPrefix identifies plaintext enrolment tokens.
	TokenPrefix = "enr_"
)

// ParseMasterKey decodes a base64-encoded 32-byte AES-256 master key.
func ParseMasterKey(encoded string) ([]byte, error) {
	trimmed := strings.TrimSpace(encoded)
	if trimmed == "" {
		return nil, errors.New("master key is empty")
	}
	raw, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode master key base64: %w", err)
	}
	if len(raw) != MasterKeyBytes {
		return nil, fmt.Errorf("master key length is %d bytes, want %d", len(raw), MasterKeyBytes)
	}
	return raw, nil
}

// SecretCipher encrypts and decrypts device secrets with AES-256-GCM,
// binding device_id as Additional Authenticated Data (AAD).
type SecretCipher struct {
	aead cipher.AEAD
}

// NewSecretCipher constructs a SecretCipher from a raw 32-byte AES-256 key.
func NewSecretCipher(key []byte) (*SecretCipher, error) {
	if len(key) != MasterKeyBytes {
		return nil, fmt.Errorf("secret cipher key length is %d bytes, want %d", len(key), MasterKeyBytes)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("init aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init gcm aead: %w", err)
	}
	return &SecretCipher{aead: aead}, nil
}

// Encrypt encrypts plaintext for deviceID, returning "enc:v1:<base64(nonce||ciphertext||tag)>".
func (c *SecretCipher) Encrypt(deviceID, plaintext string) (string, error) {
	if deviceID == "" {
		return "", errors.New("device_id is required for AAD")
	}
	if plaintext == "" {
		return "", errors.New("plaintext secret must not be empty")
	}
	nonce := make([]byte, c.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate gcm nonce: %w", err)
	}
	sealed := c.aead.Seal(nonce, nonce, []byte(plaintext), []byte(deviceID))
	return SecretPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Decrypt decrypts a stored "enc:v1:..." value bound to deviceID as AAD.
func (c *SecretCipher) Decrypt(deviceID, stored string) (string, error) {
	if deviceID == "" {
		return "", errors.New("device_id is required for AAD")
	}
	if !strings.HasPrefix(stored, SecretPrefix) {
		return "", errors.New("stored secret missing enc:v1: prefix")
	}
	payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(stored, SecretPrefix))
	if err != nil {
		return "", fmt.Errorf("decode stored secret base64: %w", err)
	}
	nonceSize := c.aead.NonceSize()
	if len(payload) <= nonceSize {
		return "", errors.New("stored secret ciphertext too short")
	}
	nonce := payload[:nonceSize]
	ciphertext := payload[nonceSize:]
	plain, err := c.aead.Open(nil, nonce, ciphertext, []byte(deviceID))
	if err != nil {
		return "", fmt.Errorf("decrypt device secret: %w", err)
	}
	return string(plain), nil
}

// HashToken returns the lowercase SHA-256 hex digest of a plaintext enrolment token.
func HashToken(plaintext string) string {
	sum := sha256.Sum256([]byte(plaintext))
	return hex.EncodeToString(sum[:])
}

// GenerateEnrolmentToken returns a new 256-bit enrolment token ("enr_<base64url>")
// and its SHA-256 hex digest for database storage.
func GenerateEnrolmentToken() (plaintext string, digest string, err error) {
	var buf [32]byte
	if _, err = io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", "", fmt.Errorf("generate enrolment token: %w", err)
	}
	plaintext = TokenPrefix + base64.RawURLEncoding.EncodeToString(buf[:])
	return plaintext, HashToken(plaintext), nil
}

// GenerateDeviceSecret returns a new 256-bit random device secret encoded as unpadded base64url.
func GenerateDeviceSecret() (string, error) {
	var buf [32]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return "", fmt.Errorf("generate device secret: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf[:]), nil
}

// GenerateDeviceID returns "d_" followed by 16 lowercase hex characters (64 random bits).
func GenerateDeviceID() (string, error) {
	return GenerateID("d_", 8)
}

// GenerateID returns prefix followed by 2*byteLen lowercase hex characters.
func GenerateID(prefix string, byteLen int) (string, error) {
	buf := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("generate id %s: %w", prefix, err)
	}
	return prefix + hex.EncodeToString(buf), nil
}
