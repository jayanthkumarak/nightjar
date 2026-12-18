package hmac

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/telemetry"
)

const (
	// DefaultMaxBodyBytes caps unauthenticated agent control request bodies at 1 MiB.
	DefaultMaxBodyBytes int64 = 1 << 20
	// DefaultSkewWindow is the maximum allowed timestamp drift in either direction.
	DefaultSkewWindow = 300 * time.Second
)

// DeviceKeyLookup fetches the encrypted device secret and revocation state for a device.
type DeviceKeyLookup interface {
	LookupDeviceSecret(ctx context.Context, deviceID string) (ciphertext string, revoked bool, found bool, err error)
}

type deviceIDKey struct{}

// WithDeviceID stores the authenticated device ID on ctx.
func WithDeviceID(ctx context.Context, deviceID string) context.Context {
	return context.WithValue(ctx, deviceIDKey{}, deviceID)
}

// DeviceIDFromContext returns the authenticated device ID from ctx.
func DeviceIDFromContext(ctx context.Context) (string, bool) {
	id, ok := ctx.Value(deviceIDKey{}).(string)
	return id, ok && id != ""
}

// MiddlewareConfig configures the agent HMAC authentication middleware.
type MiddlewareConfig struct {
	Lookup       DeviceKeyLookup
	Cipher       *SecretCipher
	Metrics      *telemetry.Metrics
	Logger       *slog.Logger
	MaxBodyBytes int64
	SkewWindow   time.Duration
	Now          func() time.Time
}

type problemDoc struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Code   string `json:"code,omitempty"`
}

func writeProblem(w http.ResponseWriter, status int, title, detail, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(problemDoc{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
		Code:   code,
	})
}

func writeGenericUnauthorized(w http.ResponseWriter) {
	writeProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid device authentication", "")
}

// Middleware returns an http.Handler middleware that enforces HMAC-SHA256
// authentication before JSON decoding, limits body size with http.MaxBytesReader,
// and restores r.Body for downstream handlers.
func Middleware(cfg MiddlewareConfig) func(http.Handler) http.Handler {
	maxBytes := cfg.MaxBodyBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBodyBytes
	}
	skew := cfg.SkewWindow
	if skew <= 0 {
		skew = DefaultSkewWindow
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			traceID := telemetry.TraceIDFromContext(r.Context())

			deviceID := r.Header.Get(HeaderDeviceID)
			tsHeader := r.Header.Get(HeaderTimestamp)
			sigHeader := r.Header.Get(HeaderSignature)
			if deviceID == "" || tsHeader == "" || sigHeader == "" {
				cfg.Metrics.IncAgentAuthFailure("missing_header")
				logger.Warn("agent auth failed: missing header", "trace_id", traceID, "device_id", deviceID)
				writeGenericUnauthorized(w)
				return
			}

			tsUnix, err := strconv.ParseInt(tsHeader, 10, 64)
			if err != nil {
				cfg.Metrics.IncAgentAuthFailure("stale_timestamp")
				logger.Warn("agent auth failed: invalid timestamp", "trace_id", traceID, "device_id", deviceID)
				writeGenericUnauthorized(w)
				return
			}
			now := nowFn().UTC()
			diff := now.Sub(time.Unix(tsUnix, 0).UTC())
			if diff < 0 {
				diff = -diff
			}
			if diff > skew {
				cfg.Metrics.IncAgentAuthFailure("stale_timestamp")
				logger.Warn("agent auth failed: stale timestamp", "trace_id", traceID, "device_id", deviceID)
				writeGenericUnauthorized(w)
				return
			}

			r.Body = http.MaxBytesReader(w, r.Body, maxBytes)
			rawBody, err := io.ReadAll(r.Body)
			if err != nil {
				var maxErr *http.MaxBytesError
				if errors.As(err, &maxErr) {
					writeProblem(w, http.StatusRequestEntityTooLarge, "Request entity too large", "request body exceeds size limit", "body_too_large")
					return
				}
				writeProblem(w, http.StatusBadRequest, "Bad Request", "failed to read request body", "")
				return
			}
			r.Body = io.NopCloser(bytes.NewReader(rawBody))

			ciphertext, revoked, found, err := cfg.Lookup.LookupDeviceSecret(r.Context(), deviceID)
			if err != nil {
				logger.Error("agent auth lookup error", "trace_id", traceID, "device_id", deviceID, "err", err)
				writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication lookup failed", "")
				return
			}
			if !found {
				cfg.Metrics.IncAgentAuthFailure("unknown_device")
				logger.Warn("agent auth failed: unknown device", "trace_id", traceID, "device_id", deviceID)
				writeGenericUnauthorized(w)
				return
			}
			if revoked {
				cfg.Metrics.IncAgentAuthFailure("revoked_device")
				logger.Warn("agent auth failed: revoked device", "trace_id", traceID, "device_id", deviceID)
				writeProblem(w, http.StatusForbidden, "Forbidden", "device has been revoked", "device_revoked")
				return
			}

			secret, err := cfg.Cipher.Decrypt(deviceID, ciphertext)
			if err != nil {
				logger.Error("agent auth secret decrypt error", "trace_id", traceID, "device_id", deviceID, "err", err)
				writeProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication secret unavailable", "")
				return
			}

			if !VerifySignature(secret, tsHeader, rawBody, sigHeader) {
				cfg.Metrics.IncAgentAuthFailure("bad_signature")
				logger.Warn("agent auth failed: bad signature", "trace_id", traceID, "device_id", deviceID)
				writeGenericUnauthorized(w)
				return
			}

			next.ServeHTTP(w, r.WithContext(WithDeviceID(r.Context(), deviceID)))
		})
	}
}
