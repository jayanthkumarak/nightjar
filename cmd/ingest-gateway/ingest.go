package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
)

const (
	ingestContentType = "application/x-ndjson"

	// dlqLineLimit bounds the raw line kept in a DLQ record.
	dlqLineLimit = 64 << 10
	// dlqErrorLimit bounds the validator message kept in a DLQ record.
	dlqErrorLimit = 1024
)

// IngestAuthStore is the device authentication state needed by the ingest
// handler. *pg.Store implements it; tests supply fakes.
type IngestAuthStore interface {
	LookupDeviceAuth(ctx context.Context, deviceID string) (pg.DeviceAuth, error)
	TouchDeviceLastSeen(ctx context.Context, deviceID string) error
}

// IngestOption customizes the ingest handler wiring. newHandler applies
// production defaults for anything left unset so existing callers keep
// working; main.go and tests pass explicit dependencies.
type IngestOption func(*server)

// WithIngestProducer sets the Kafka producer (required for 200s; a nil
// producer answers 503 so oversized/unauthenticated paths stay testable
// without a broker).
func WithIngestProducer(p kafka.Producer) IngestOption {
	return func(s *server) { s.ingestProducer = p }
}

// WithIngestReplayCache sets the Redis replay cache (nil disables it).
func WithIngestReplayCache(c ReplayCache) IngestOption {
	return func(s *server) { s.ingestReplay = c }
}

// WithIngestValidator sets the schema validator.
func WithIngestValidator(v *schema.Validator) IngestOption {
	return func(s *server) { s.ingestValidator = v }
}

// WithIngestRateLimiter sets the rate limiter (nil disables limiting).
func WithIngestRateLimiter(l *RateLimiter) IngestOption {
	return func(s *server) { s.ingestLimiter = l }
}

// WithIngestLimits overrides the compressed/decompressed body caps.
func WithIngestLimits(maxCompressed, maxDecompressed int64) IngestOption {
	return func(s *server) {
		if maxCompressed > 0 {
			s.ingestMaxCompressed = maxCompressed
		}
		if maxDecompressed > 0 {
			s.ingestMaxDecompressed = maxDecompressed
		}
	}
}

// WithIngestAuthStore overrides the device auth lookup (defaults to the
// AgentStore when it also implements IngestAuthStore).
func WithIngestAuthStore(a IngestAuthStore) IngestOption {
	return func(s *server) { s.ingestAuth = a }
}

// WithIngestNow overrides the clock (tests use it for timestamp freshness).
func WithIngestNow(fn func() time.Time) IngestOption {
	return func(s *server) {
		if fn != nil {
			s.ingestNow = fn
		}
	}
}

// ingestProblem is the RFC 7807 document returned by the ingest endpoint.
type ingestProblem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Code   string `json:"code,omitempty"`
}

func writeIngestProblem(w http.ResponseWriter, status int, title, detail, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ingestProblem{
		Type:   "about:blank",
		Title:  title,
		Status: status,
		Detail: detail,
		Code:   code,
	})
}

// writeGenericIngestUnauthorized answers every 401 with one identical
// document so the failure cause (unknown device, bad signature, stale
// timestamp, missing credentials, wrong mode) is never disclosed.
func writeGenericIngestUnauthorized(w http.ResponseWriter) {
	writeIngestProblem(w, http.StatusUnauthorized, "Unauthorized", "invalid device authentication", "")
}

type ingestSuccess struct {
	Accepted int    `json:"accepted"`
	Rejected int    `json:"rejected"`
	IngestID string `json:"ingest_id"`
}

// authOutcome classifies how handleIngest authenticated the request.
type authOutcome int

const (
	authFailed authOutcome = iota
	authHMAC
	authBearer
)

// authenticateIngest verifies HMAC-SHA256 or bearer credentials for the
// path device against rawBody (the exact wire bytes). On success it
// returns the branch taken plus the timestamp/signature-hex needed for
// the replay cache (HMAC only). On failure it has already written the
// 401/403/500 response.
func (s *server) authenticateIngest(w http.ResponseWriter, r *http.Request, deviceID string, rawBody []byte) (authOutcome, string, string) {
	traceID := telemetry.TraceIDFromContext(r.Context())
	sigHeader := r.Header.Get(hmac.HeaderSignature)
	tsHeader := r.Header.Get(hmac.HeaderTimestamp)
	authz := r.Header.Get("Authorization")

	fail := func(reason string) authOutcome {
		s.metrics.IncAgentAuthFailure(reason)
		s.metrics.IncIngestBatch("rejected_4xx")
		s.logger.Warn("ingest auth failed", "trace_id", traceID, "device_id", deviceID)
		writeGenericIngestUnauthorized(w)
		return authFailed
	}

	if s.ingestAuth == nil {
		s.logger.Error("ingest auth store unavailable", "trace_id", traceID, "device_id", deviceID)
		writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication unavailable", "")
		return authFailed, "", ""
	}

	if sigHeader != "" || tsHeader != "" {
		if sigHeader == "" || tsHeader == "" {
			return fail("missing_header"), "", ""
		}
		tsUnix, err := strconv.ParseInt(tsHeader, 10, 64)
		if err != nil {
			return fail("stale_timestamp"), "", ""
		}
		now := s.ingestNow().UTC()
		diff := now.Sub(time.Unix(tsUnix, 0).UTC())
		if diff < 0 {
			diff = -diff
		}
		if diff > hmac.DefaultSkewWindow {
			return fail("stale_timestamp"), "", ""
		}
		auth, err := s.ingestAuth.LookupDeviceAuth(r.Context(), deviceID)
		if err != nil {
			s.logger.Error("ingest device lookup error", "trace_id", traceID, "device_id", deviceID, "err", err)
			writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication lookup failed", "")
			return authFailed, "", ""
		}
		if !auth.Found {
			return fail("unknown_device"), "", ""
		}
		if auth.Revoked {
			s.metrics.IncIngestBatch("rejected_4xx")
			s.logger.Warn("ingest auth failed: revoked device", "trace_id", traceID, "device_id", deviceID)
			writeIngestProblem(w, http.StatusForbidden, "Forbidden", "device has been revoked", "device_revoked")
			return authFailed, "", ""
		}
		if auth.Mode != "full" {
			return fail("unknown_device"), "", ""
		}
		secret, err := s.cipher.Decrypt(deviceID, auth.SecretHash)
		if err != nil {
			s.logger.Error("ingest secret decrypt error", "trace_id", traceID, "device_id", deviceID, "err", err)
			writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication secret unavailable", "")
			return authFailed, "", ""
		}
		if !hmac.VerifySignature(secret, tsHeader, rawBody, sigHeader) {
			return fail("bad_signature"), "", ""
		}
		return authHMAC, tsHeader, strings.TrimPrefix(sigHeader, hmac.SignaturePrefix)
	}

	if authz != "" {
		parts := strings.SplitN(authz, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "bearer") || strings.TrimSpace(parts[1]) == "" {
			return fail("missing_header"), "", ""
		}
		token := strings.TrimSpace(parts[1])
		auth, err := s.ingestAuth.LookupDeviceAuth(r.Context(), deviceID)
		if err != nil {
			s.logger.Error("ingest device lookup error", "trace_id", traceID, "device_id", deviceID, "err", err)
			writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "authentication lookup failed", "")
			return authFailed, "", ""
		}
		if !auth.Found {
			return fail("unknown_device"), "", ""
		}
		if auth.Revoked {
			s.metrics.IncIngestBatch("rejected_4xx")
			s.logger.Warn("ingest auth failed: revoked device", "trace_id", traceID, "device_id", deviceID)
			writeIngestProblem(w, http.StatusForbidden, "Forbidden", "device has been revoked", "device_revoked")
			return authFailed, "", ""
		}
		if auth.Mode != "lite" {
			return fail("unknown_device"), "", ""
		}
		sum := sha256.Sum256([]byte(token))
		presented := "sha256:" + hex.EncodeToString(sum[:])
		if subtle.ConstantTimeCompare([]byte(presented), []byte(auth.SecretHash)) != 1 {
			return fail("bad_signature"), "", ""
		}
		return authBearer, "", ""
	}

	return fail("missing_header"), "", ""
}

// handleIngest serves POST /v1/ingest/numbat/{device_id}/{user_ref}.
func (s *server) handleIngest(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	traceID := telemetry.TraceIDFromContext(r.Context())
	deviceID := r.PathValue("device_id")
	userRef := r.PathValue("user_ref")

	finish := func(outcome string) {
		s.metrics.ObserveIngestRequestDuration(outcome, time.Since(start).Seconds())
	}

	if deviceID == "" || userRef == "" || len(userRef) > 256 {
		s.metrics.IncIngestBatch("rejected_4xx")
		finish("rejected_4xx")
		writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "device_id and user_ref are required and user_ref must be at most 256 characters", "")
		return
	}

	if ct := r.Header.Get("Content-Type"); ingestMediaType(ct) != ingestContentType {
		s.metrics.IncIngestBatch("rejected_4xx")
		finish("rejected_4xx")
		writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "Content-Type must be application/x-ndjson", "")
		return
	}

	// Compressed cap on the wire bytes, before authentication.
	r.Body = http.MaxBytesReader(w, r.Body, s.ingestMaxCompressed+maxBodyOverhead)
	rawBody, err := io.ReadAll(r.Body)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			s.metrics.IncIngestSizeRejection("compressed")
			s.metrics.IncIngestBatch("rejected_4xx")
			finish("rejected_4xx")
			writeIngestProblem(w, http.StatusRequestEntityTooLarge, "Request entity too large", "request body exceeds the compressed size limit", "body_too_large")
			return
		}
		s.metrics.IncIngestBatch("rejected_4xx")
		finish("rejected_4xx")
		writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "failed to read request body", "")
		return
	}
	if int64(len(rawBody)) > s.ingestMaxCompressed {
		s.metrics.IncIngestSizeRejection("compressed")
		s.metrics.IncIngestBatch("rejected_4xx")
		finish("rejected_4xx")
		writeIngestProblem(w, http.StatusRequestEntityTooLarge, "Request entity too large", "request body exceeds the compressed size limit", "body_too_large")
		return
	}

	branch, tsHeader, sigHex := s.authenticateIngest(w, r, deviceID, rawBody)
	if branch == authFailed {
		finish("rejected_4xx")
		return
	}
	authTime := s.ingestNow().UTC().Truncate(time.Millisecond)

	// Redis replay suppression for HMAC requests, before any Kafka work.
	var replayKey string
	if branch == authHMAC && s.ingestReplay != nil {
		replayKey = ReplayKey(deviceID, tsHeader, sigHex)
		if cached, hit, err := s.ingestReplay.Get(r.Context(), replayKey); err != nil {
			s.metrics.IncIngestRedisError("get")
			s.logger.Warn("ingest replay cache get failed; proceeding without dedupe", "trace_id", traceID, "device_id", deviceID, "err", err)
		} else if hit {
			s.metrics.IncIngestBatch("success")
			finish("success")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(cached)
			return
		}
	}

	// Decompression with the zip-bomb guard.
	var ndjson []byte
	if isGzipEncoded(r.Header.Get("Content-Encoding")) {
		gz, err := gzip.NewReader(bytes.NewReader(rawBody))
		if err != nil {
			s.metrics.IncIngestBatch("rejected_4xx")
			finish("rejected_4xx")
			writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "invalid gzip body", "")
			return
		}
		decompressed, err := io.ReadAll(io.LimitReader(gz, s.ingestMaxDecompressed+1))
		_ = gz.Close()
		if err != nil {
			s.metrics.IncIngestBatch("rejected_4xx")
			finish("rejected_4xx")
			writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "failed to decompress request body", "")
			return
		}
		if int64(len(decompressed)) > s.ingestMaxDecompressed {
			s.metrics.IncIngestSizeRejection("decompressed")
			s.metrics.IncIngestBatch("rejected_4xx")
			finish("rejected_4xx")
			writeIngestProblem(w, http.StatusRequestEntityTooLarge, "Request entity too large", "decompressed body exceeds the decompressed size limit", "body_too_large")
			return
		}
		ndjson = decompressed
	} else if r.Header.Get("Content-Encoding") != "" {
		s.metrics.IncIngestBatch("rejected_4xx")
		finish("rejected_4xx")
		writeIngestProblem(w, http.StatusBadRequest, "Bad Request", "unsupported content encoding", "")
		return
	} else {
		if int64(len(rawBody)) > s.ingestMaxDecompressed {
			s.metrics.IncIngestSizeRejection("decompressed")
			s.metrics.IncIngestBatch("rejected_4xx")
			finish("rejected_4xx")
			writeIngestProblem(w, http.StatusRequestEntityTooLarge, "Request entity too large", "decompressed body exceeds the decompressed size limit", "body_too_large")
			return
		}
		ndjson = rawBody
	}

	lines := splitNDJSON(ndjson)

	// Rate limit by admitted line count before any validation or produce.
	if s.ingestLimiter != nil {
		if allowed, retryAfter := s.ingestLimiter.Allow(deviceID, len(lines)); !allowed {
			s.metrics.IncIngestBatch("rate_limited")
			finish("rate_limited")
			w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
			writeIngestProblem(w, http.StatusTooManyRequests, "Too Many Requests", "ingest rate limit exceeded", "rate_limited")
			return
		}
	}

	ingestID := kafka.NewIngestID()
	validator := s.ingestValidator
	if validator == nil {
		validator = schema.NewValidator()
	}
	var (
		rawMsgs     []kafka.Message
		dlqMsgs     []kafka.Message
		accepted    int
		rejected    int
		dlqOutcomes = map[string]int{}
	)
	recordDLQ := func(line []byte, res schema.Result) {
		rejected++
		var outcome, reason string
		switch res.Outcome {
		case schema.OutcomeUnknownVersion:
			outcome, reason = "dlq_unknown_version", "unknown_schema_version"
		case schema.OutcomeSchemaInvalid:
			outcome, reason = "dlq_schema_invalid", "schema_invalid"
		default:
			outcome, reason = "dlq_malformed", "malformed"
		}
		dlqOutcomes[outcome]++
		sum := sha256.Sum256(line)
		dlqMsgs = append(dlqMsgs, kafka.Message{Topic: kafka.TopicDLQIngest, Key: deviceID, Value: mustMarshalDLQ(kafka.DLQMessage{
			IngestID:      ingestID,
			DeviceID:      deviceID,
			UserRef:       userRef,
			ReceivedAt:    authTime,
			Reason:        reason,
			SchemaVersion: res.SchemaVersion,
			RecordType:    res.RecordType,
			Error:         truncateString(res.Reason, dlqErrorLimit),
			LineSHA256:    hex.EncodeToString(sum[:]),
			RawLine:       truncateString(string(line), dlqLineLimit),
		})})
	}

	for _, line := range lines {
		res := validator.ValidateLine(line)
		if res.Outcome != schema.OutcomeValid {
			recordDLQ(line, res)
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(line, &obj); err != nil {
			recordDLQ(line, schema.Result{Outcome: schema.OutcomeMalformed, Reason: "invalid json"})
			continue
		}
		lineCopy := append([]byte(nil), line...)
		dedupeKey, err := schema.DeriveDedupeKey(deviceID, res.RecordType, obj, lineCopy)
		if err != nil {
			recordDLQ(line, schema.Result{Outcome: schema.OutcomeSchemaInvalid, SchemaVersion: res.SchemaVersion, RecordType: res.RecordType, Reason: "missing dedupe key field"})
			continue
		}
		env := kafka.Envelope{
			EnvelopeVersion: kafka.EnvelopeVersion,
			IngestID:        ingestID,
			DeviceID:        deviceID,
			UserRef:         userRef,
			ReceivedAt:      authTime,
			Source:          kafka.SourceNumbat,
			SchemaVersion:   res.SchemaVersion,
			RecordType:      res.RecordType,
			DedupeKey:       dedupeKey,
			Record:          append(json.RawMessage(nil), lineCopy...),
		}
		data, err := kafka.MarshalEnvelope(env)
		if err != nil {
			s.logger.Error("ingest envelope marshal failed", "trace_id", traceID, "device_id", deviceID, "err", err)
			s.metrics.IncIngestBatch("kafka_error")
			finish("kafka_error")
			writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to encode ingest batch", "")
			return
		}
		rawMsgs = append(rawMsgs, kafka.Message{Topic: kafka.TopicRawNumbat, Key: deviceID, Value: data})
		accepted++
	}
	// Produce DLQ + raw batches with acks=all; any failure replays the
	// whole batch via 503 so ship retries.
	if len(rawMsgs) > 0 {
		if err := produceBatch(r.Context(), s.ingestProducer, rawMsgs); err != nil {
			s.metrics.IncIngestKafkaError(kafka.TopicRawNumbat)
			s.metrics.IncIngestBatch("kafka_error")
			s.logger.Error("ingest kafka produce failed", "trace_id", traceID, "device_id", deviceID, "err", err)
			finish("kafka_error")
			writeIngestProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "ingest backend temporarily unavailable", "kafka_unavailable")
			return
		}
	}
	if len(dlqMsgs) > 0 {
		if err := produceBatch(r.Context(), s.ingestProducer, dlqMsgs); err != nil {
			s.metrics.IncIngestKafkaError(kafka.TopicDLQIngest)
			s.metrics.IncIngestBatch("kafka_error")
			s.logger.Error("ingest kafka produce failed", "trace_id", traceID, "device_id", deviceID, "err", err)
			finish("kafka_error")
			writeIngestProblem(w, http.StatusServiceUnavailable, "Service Unavailable", "ingest backend temporarily unavailable", "kafka_unavailable")
			return
		}
	}

	respBody, err := json.Marshal(ingestSuccess{Accepted: accepted, Rejected: rejected, IngestID: ingestID})
	if err != nil {
		s.logger.Error("ingest response marshal failed", "trace_id", traceID, "device_id", deviceID, "err", err)
		s.metrics.IncIngestBatch("kafka_error")
		finish("kafka_error")
		writeIngestProblem(w, http.StatusInternalServerError, "Internal Server Error", "failed to encode ingest response", "")
		return
	}

	if replayKey != "" && s.ingestReplay != nil {
		if err := s.ingestReplay.Set(r.Context(), replayKey, respBody, replayTTL); err != nil {
			s.metrics.IncIngestRedisError("set")
			s.logger.Warn("ingest replay cache set failed", "trace_id", traceID, "device_id", deviceID, "err", err)
		}
	}

	for i := 0; i < accepted; i++ {
		s.metrics.IncIngestRecord("accepted")
	}
	for outcome, n := range dlqOutcomes {
		for i := 0; i < n; i++ {
			s.metrics.IncIngestRecord(outcome)
		}
	}
	s.metrics.IncIngestBatch("success")
	finish("success")

	if s.ingestAuth != nil {
		if err := s.ingestAuth.TouchDeviceLastSeen(r.Context(), deviceID); err != nil {
			s.logger.Warn("ingest touch last_seen failed", "trace_id", traceID, "device_id", deviceID, "err", err)
		}
	}

	s.logger.Debug("ingest batch accepted", "trace_id", traceID, "device_id", deviceID,
		"accepted", accepted, "rejected", rejected, "ingest_id", ingestID)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(respBody)
}

func mustMarshalDLQ(m kafka.DLQMessage) []byte {
	data, err := json.Marshal(m)
	if err != nil {
		return []byte(`{}`)
	}
	return data
}

func produceBatch(ctx context.Context, p kafka.Producer, msgs []kafka.Message) error {
	if p == nil {
		return errors.New("kafka producer is not initialized")
	}
	return p.ProduceBatch(ctx, msgs)
}

// splitNDJSON splits decompressed NDJSON on \n, dropping the single
// trailing empty line produced by the final newline. Every other line,
// including interior empty lines, is returned for validation so it can
// be routed to dlq.ingest as malformed.
func splitNDJSON(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	parts := bytes.Split(data, []byte{'\n'})
	if len(parts) > 0 && len(bytes.TrimSpace(parts[len(parts)-1])) == 0 {
		parts = parts[:len(parts)-1]
	}
	var out [][]byte
	for _, p := range parts {
		p = bytes.TrimSuffix(p, []byte{'\r'})
		out = append(out, p)
	}
	return out
}

func truncateString(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return s[:limit]
}

func isGzipEncoded(header string) bool {
	for _, part := range strings.Split(header, ",") {
		if strings.EqualFold(strings.TrimSpace(part), "gzip") {
			return true
		}
	}
	return false
}

func ingestMediaType(header string) string {
	if header == "" {
		return ""
	}
	media := header
	if i := strings.IndexByte(header, ';'); i >= 0 {
		media = header[:i]
	}
	return strings.ToLower(strings.TrimSpace(media))
}
