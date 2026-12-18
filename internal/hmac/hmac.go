package hmac

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

const (
	// HeaderDeviceID identifies the calling device on agent control endpoints.
	HeaderDeviceID = "X-Device-Id"
	// HeaderTimestamp carries the Unix timestamp in seconds when the request was signed.
	HeaderTimestamp = "X-Numbat-Timestamp"
	// HeaderSignature carries the HMAC-SHA256 signature as "sha256=<hex>".
	HeaderSignature = "X-Numbat-Signature"
	// SignaturePrefix precedes the lowercase hex HMAC-SHA256 digest.
	SignaturePrefix = "sha256="
)

// ComputeSignature computes "sha256=<hex>" over "<timestamp>.<rawBody>"
// using secret as the HMAC-SHA256 key.
func ComputeSignature(secret, timestamp string, rawBody []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	return SignaturePrefix + hex.EncodeToString(mac.Sum(nil))
}

// VerifySignature compares provided against the expected HMAC-SHA256 signature
// in constant time.
func VerifySignature(secret, timestamp string, rawBody []byte, provided string) bool {
	if !strings.HasPrefix(provided, SignaturePrefix) {
		return false
	}
	gotHex := strings.TrimPrefix(provided, SignaturePrefix)
	gotBytes, err := hex.DecodeString(gotHex)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(timestamp))
	_, _ = mac.Write([]byte{'.'})
	_, _ = mac.Write(rawBody)
	expected := mac.Sum(nil)
	return hmac.Equal(gotBytes, expected)
}
