package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

// --- fakes ---

type fakeProducer struct {
	mu   sync.Mutex
	msgs []kafka.Message
	err  error
}

func (f *fakeProducer) ProduceBatch(_ context.Context, msgs []kafka.Message) error {
	if f.err != nil {
		return f.err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.msgs = append(f.msgs, msgs...)
	return nil
}

func (f *fakeProducer) Close() {}

func (f *fakeProducer) forTopic(topic string) []kafka.Message {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []kafka.Message
	for _, m := range f.msgs {
		if m.Topic == topic {
			out = append(out, m)
		}
	}
	return out
}

func (f *fakeProducer) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.msgs)
}

type fakeReplay struct {
	mu     sync.Mutex
	data   map[string][]byte
	getErr error
	setErr error
	sets   int
}

func newFakeReplay() *fakeReplay {
	return &fakeReplay{data: make(map[string][]byte)}
}

func (f *fakeReplay) Get(_ context.Context, key string) ([]byte, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.getErr != nil {
		return nil, false, f.getErr
	}
	v, ok := f.data[key]
	return v, ok, nil
}

func (f *fakeReplay) Set(_ context.Context, key string, body []byte, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.setErr != nil {
		return f.setErr
	}
	f.data[key] = append([]byte(nil), body...)
	f.sets++
	return nil
}

// --- memAgentStore ingest auth (production *pg.Store implements both) ---

func (m *memAgentStore) LookupDeviceAuth(_ context.Context, deviceID string) (pg.DeviceAuth, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return pg.DeviceAuth{}, nil
	}
	return pg.DeviceAuth{
		SecretHash: d.SecretHash,
		Mode:       d.Mode,
		Revoked:    d.RevokedAt != nil,
		Found:      true,
	}, nil
}

func (m *memAgentStore) TouchDeviceLastSeen(_ context.Context, deviceID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[deviceID]
	if !ok {
		return pg.ErrNotFound
	}
	now := time.Now().UTC()
	d.LastSeenAt = &now
	return nil
}

func (m *memAgentStore) addFullDevice(t *testing.T, cipher *hmac.SecretCipher, deviceID, secret string) {
	t.Helper()
	ct, err := cipher.Encrypt(deviceID, secret)
	if err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices[deviceID] = &pg.Device{ID: deviceID, Mode: "full", SecretHash: ct, Health: "ok"}
}

func (m *memAgentStore) addLiteDevice(t *testing.T, deviceID, token string) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	m.mu.Lock()
	defer m.mu.Unlock()
	m.devices[deviceID] = &pg.Device{
		ID:         deviceID,
		Mode:       "lite",
		SecretHash: "sha256:" + hex.EncodeToString(sum[:]),
		Health:     "ok",
	}
}

func (m *memAgentStore) revokeDevice(deviceID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[deviceID]; ok {
		now := time.Now().UTC()
		d.RevokedAt = &now
	}
}

// --- harness ---

var ingestFixedNow = time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)

type ingestFixture struct {
	t        *testing.T
	store    *memAgentStore
	cipher   *hmac.SecretCipher
	producer *fakeProducer
	replay   *fakeReplay
	metrics  *telemetry.Metrics
	handler  http.Handler
}

func newIngestFixture(t *testing.T, opts ...IngestOption) *ingestFixture {
	t.Helper()
	store := newMemAgentStore()
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 11)
	}
	cipher, err := hmac.NewSecretCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	producer := &fakeProducer{}
	replay := newFakeReplay()
	reg := prometheus.NewRegistry()
	metrics := telemetry.NewMetrics(reg)
	base := []IngestOption{
		WithIngestProducer(producer),
		WithIngestReplayCache(replay),
		WithIngestValidator(schema.NewValidator()),
		WithIngestRateLimiter(NewRateLimiter(defaultRatePerSecond, defaultRateBurst, 0, 0)),
		WithIngestLimits(defaultMaxCompressedBytes, defaultMaxDecompressedBytes),
		WithIngestAuthStore(store),
		WithIngestNow(func() time.Time { return ingestFixedNow }),
	}
	fx := &ingestFixture{
		t: t, store: store, cipher: cipher,
		producer: producer, replay: replay, metrics: metrics,
	}
	fx.handler = newHandler(store, cipher, "https://ingest.example", metrics, nil, append(base, opts...)...)
	return fx
}

// rebuildHandler reconstructs the fixture handler with the standard test
// dependencies, swapping the store and appending extra options.
func (fx *ingestFixture) rebuildHandler(store AgentStore, opts ...IngestOption) {
	fx.t.Helper()
	base := []IngestOption{
		WithIngestProducer(fx.producer),
		WithIngestReplayCache(fx.replay),
		WithIngestValidator(schema.NewValidator()),
		WithIngestRateLimiter(NewRateLimiter(defaultRatePerSecond, defaultRateBurst, 0, 0)),
		WithIngestLimits(defaultMaxCompressedBytes, defaultMaxDecompressedBytes),
		WithIngestNow(func() time.Time { return ingestFixedNow }),
	}
	fx.handler = newHandler(store, fx.cipher, "https://ingest.example", fx.metrics, nil, append(base, opts...)...)
}

func validEventLine(eventID string) string {
	return `{"schema_version":"0.5.0","record_type":"event","run_id":"run1",` +
		`"endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"},` +
		`"event_id":"` + eventID + `","source_agent":"claude-code","source_type":"hook",` +
		`"event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`
}

func gzipBytes(t *testing.T, raw []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

type ingestCall struct {
	status  int
	headers http.Header
	body    []byte
}

func (fx *ingestFixture) post(deviceID, userRef string, body []byte, headers map[string]string) ingestCall {
	fx.t.Helper()
	url := "/v1/ingest/numbat/" + deviceID + "/" + userRef
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(http.MethodPost, url, r)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	fx.handler.ServeHTTP(rec, req)
	resp := rec.Result()
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		fx.t.Fatal(err)
	}
	return ingestCall{status: resp.StatusCode, headers: resp.Header, body: out}
}

func hmacHeaders(secret string, ts time.Time, wireBody []byte) map[string]string {
	tss := strconv.FormatInt(ts.Unix(), 10)
	return map[string]string{
		"Content-Type":       "application/x-ndjson",
		hmac.HeaderTimestamp: tss,
		hmac.HeaderSignature: hmac.ComputeSignature(secret, tss, wireBody),
	}
}

func bearerHeaders(token string) map[string]string {
	return map[string]string{
		"Content-Type":  "application/x-ndjson",
		"Authorization": "Bearer " + token,
	}
}

func decodeIngestSuccess(t *testing.T, body []byte) ingestSuccess {
	t.Helper()
	var out ingestSuccess
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("success body not valid JSON: %v: %s", err, body)
	}
	return out
}

type problemBody struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail"`
	Code   string `json:"code"`
}

func decodeProblem(t *testing.T, body []byte) problemBody {
	t.Helper()
	var out problemBody
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("problem body not valid JSON: %v: %s", err, body)
	}
	return out
}

// --- HMAC happy paths ---

func TestIngestHMACValidPlain(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_aaaaaaaaaaaaaaaa", "test-device-secret-001"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_01") + "\n" + validEventLine("evt_02") + "\n")
	call := fx.post(devID, "u_alice", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 2 || got.Rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 2/0", got.Accepted, got.Rejected)
	}
	if len(got.IngestID) != 26 {
		t.Fatalf("ingest_id = %q, want 26-char ULID", got.IngestID)
	}

	raw := fx.producer.forTopic(kafka.TopicRawNumbat)
	if len(raw) != 2 {
		t.Fatalf("raw.numbat produces = %d, want 2", len(raw))
	}
	for i, m := range raw {
		if m.Key != devID {
			t.Fatalf("msg %d key = %q, want device id", i, m.Key)
		}
		var env kafka.Envelope
		if err := json.Unmarshal(m.Value, &env); err != nil {
			t.Fatal(err)
		}
		if env.IngestID != got.IngestID || env.DeviceID != devID || env.UserRef != "u_alice" {
			t.Fatalf("msg %d envelope identity = %+v", i, env)
		}
		if env.Source != "numbat" || env.EnvelopeVersion != 1 {
			t.Fatalf("msg %d envelope head = %+v", i, env)
		}
	}
	// Record bytes are byte-identical to the submitted lines.
	var env0 kafka.Envelope
	if err := json.Unmarshal(raw[0].Value, &env0); err != nil {
		t.Fatal(err)
	}
	if string(env0.Record) != validEventLine("evt_01") {
		t.Fatalf("record not byte-identical: %s", env0.Record)
	}
	if env0.DedupeKey != devID+":event:evt_01" {
		t.Fatalf("dedupe_key = %q", env0.DedupeKey)
	}
	if len(fx.producer.forTopic(kafka.TopicDLQIngest)) != 0 {
		t.Fatal("expected zero dlq produces")
	}
	// Success response is cached for replay suppression.
	if fx.replay.sets != 1 {
		t.Fatalf("replay sets = %d, want 1", fx.replay.sets)
	}
	if got := testutil.ToFloat64(fx.metrics.IngestRecords.WithLabelValues("accepted")); got != 2 {
		t.Fatalf("accepted records metric = %v, want 2", got)
	}
	if got := testutil.ToFloat64(fx.metrics.IngestBatches.WithLabelValues("success")); got != 1 {
		t.Fatalf("success batches metric = %v, want 1", got)
	}
}

func TestIngestPreservesSpacedRecordVerbatim(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_9999999999999999", "test-device-secret-spaced"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	// Spaced, key-order-variant, unicode line that still carries every
	// field the event schema requires.
	spaced := `{ "evidence": {"artifact_type": "a"},  "confidence": "high", "event_type": "command.exec", "source_type": "hook", "source_agent": "claude-code", "event_id": "evt_spaced", "endpoint": {"uid": "1",  "username": "u", "arch": "amd64", "os": "linux", "hostname": "h"}, "run_id": "run1", "record_type": "event", "schema_version": "0.5.0", "content_preview": "héllo → 世界" }`
	body := []byte(spaced + "\n")
	call := fx.post(devID, "u_alice", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 1 || got.Rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/0 (body %s)", got.Accepted, got.Rejected, call.body)
	}
	raw := fx.producer.forTopic(kafka.TopicRawNumbat)
	if len(raw) != 1 {
		t.Fatalf("raw.numbat produces = %d, want 1", len(raw))
	}
	// The Kafka wire itself must carry the record verbatim.
	if !bytes.Contains(raw[0].Value, []byte(spaced)) {
		t.Fatalf("produced wire does not contain record verbatim:\n wire %s\n want substring %q", raw[0].Value, spaced)
	}
	var env kafka.Envelope
	if err := json.Unmarshal(raw[0].Value, &env); err != nil {
		t.Fatal(err)
	}
	if string(env.Record) != spaced {
		t.Fatalf("record not byte-identical:\n got %q\nwant %q", env.Record, spaced)
	}
	if env.DedupeKey != devID+":event:evt_spaced" {
		t.Fatalf("dedupe_key = %q", env.DedupeKey)
	}
}

func TestIngestHMACValidGzipped(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_bbbbbbbbbbbbbbbb", "test-device-secret-002"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	plain := []byte(validEventLine("evt_10") + "\n")
	wire := gzipBytes(t, plain)
	h := hmacHeaders(secret, ingestFixedNow, wire)
	h["Content-Encoding"] = "gzip"
	call := fx.post(devID, "u_bob", wire, h)
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 1 || got.Rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/0", got.Accepted, got.Rejected)
	}
	raw := fx.producer.forTopic(kafka.TopicRawNumbat)
	if len(raw) != 1 {
		t.Fatalf("raw produces = %d, want 1", len(raw))
	}
	var env kafka.Envelope
	if err := json.Unmarshal(raw[0].Value, &env); err != nil {
		t.Fatal(err)
	}
	if string(env.Record) != validEventLine("evt_10") {
		t.Fatalf("decompressed record mismatch: %s", env.Record)
	}
}

// Signing the decompressed bytes instead of the wire bytes must fail:
// the HMAC covers the exact on-the-wire (compressed) body.
func TestIngestHMACSignedOverDecompressedFails(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_cccccccccccccccc", "test-device-secret-003"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	plain := []byte(validEventLine("evt_11") + "\n")
	wire := gzipBytes(t, plain)
	h := hmacHeaders(secret, ingestFixedNow, plain) // wrong: signed decompressed
	h["Content-Encoding"] = "gzip"
	call := fx.post(devID, "u_bob", wire, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("status = %d, body = %s, want 401", call.status, call.body)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces on 401")
	}
}

// --- HMAC failure taxonomy (one generic 401) ---

func TestIngestAuthFailuresGeneric401(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_dddddddddddddddd", "test-device-secret-004"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.store.addFullDevice(t, fx.cipher, "d_eeeeeeeeeeeeeeee", "other-secret")
	fx.store.revokeDevice("d_eeeeeeeeeeeeeeee")

	body := []byte(validEventLine("evt_20") + "\n")
	var bodies []string

	// Tampered signature.
	h := hmacHeaders(secret, ingestFixedNow, body)
	h[hmac.HeaderSignature] = "sha256:" + strings.Repeat("0", 64)
	call := fx.post(devID, "u_x", body, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("tampered status = %d", call.status)
	}
	bodies = append(bodies, string(call.body))

	// Stale timestamp (10 minutes old).
	h = hmacHeaders(secret, ingestFixedNow.Add(-10*time.Minute), body)
	call = fx.post(devID, "u_x", body, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("stale status = %d, body = %s", call.status, call.body)
	}
	bodies = append(bodies, string(call.body))

	// Future timestamp (10 minutes ahead).
	h = hmacHeaders(secret, ingestFixedNow.Add(10*time.Minute), body)
	call = fx.post(devID, "u_x", body, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("future status = %d", call.status)
	}
	bodies = append(bodies, string(call.body))

	// Unknown device.
	h = hmacHeaders("some-secret", ingestFixedNow, body)
	call = fx.post("d_ffffffffffffffff", "u_x", body, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("unknown device status = %d", call.status)
	}
	bodies = append(bodies, string(call.body))

	// Missing signature header.
	h = map[string]string{
		"Content-Type":       "application/x-ndjson",
		hmac.HeaderTimestamp: strconv.FormatInt(ingestFixedNow.Unix(), 10),
	}
	call = fx.post(devID, "u_x", body, h)
	if call.status != http.StatusUnauthorized {
		t.Fatalf("missing sig status = %d", call.status)
	}
	bodies = append(bodies, string(call.body))

	// No credentials at all.
	call = fx.post(devID, "u_x", body, map[string]string{"Content-Type": "application/x-ndjson"})
	if call.status != http.StatusUnauthorized {
		t.Fatalf("missing creds status = %d", call.status)
	}
	bodies = append(bodies, string(call.body))

	// Full-mode device presenting a bearer token.
	call = fx.post(devID, "u_x", body, bearerHeaders("whatever"))
	if call.status != http.StatusUnauthorized {
		t.Fatalf("full-mode bearer status = %d, body = %s", call.status, call.body)
	}
	bodies = append(bodies, string(call.body))

	for i := 1; i < len(bodies); i++ {
		if bodies[i] != bodies[0] {
			t.Fatalf("401 bodies must not disclose the cause:\n%q\n%q", bodies[0], bodies[i])
		}
	}
	prob := decodeProblem(t, []byte(bodies[0]))
	if prob.Status != 401 || prob.Type != "about:blank" {
		t.Fatalf("401 problem = %+v", prob)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces across auth failures")
	}

	// Revoked device is the one disclosed case: 403 device_revoked.
	h = hmacHeaders("other-secret", ingestFixedNow, body)
	call = fx.post("d_eeeeeeeeeeeeeeee", "u_x", body, h)
	if call.status != http.StatusForbidden {
		t.Fatalf("revoked status = %d, body = %s, want 403", call.status, call.body)
	}
	if decodeProblem(t, call.body).Code != "device_revoked" {
		t.Fatalf("revoked problem = %s", call.body)
	}
}

// --- bearer (lite mode) ---

func TestIngestBearerLiteValid(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, token = "d_1111111111111111", "lite-token-abcdef-0123456789"
	fx.store.addLiteDevice(t, devID, token)

	body := []byte(validEventLine("evt_30") + "\n")
	call := fx.post(devID, "u_lite", body, bearerHeaders(token))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 1 || got.Rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d", got.Accepted, got.Rejected)
	}
	// Bearer responses are never replay-cached.
	if fx.replay.sets != 0 {
		t.Fatalf("replay sets = %d, want 0 for bearer", fx.replay.sets)
	}
}

func TestIngestBearerFailures(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, token = "d_2222222222222222", "lite-token-correct"
	fx.store.addLiteDevice(t, devID, token)
	fx.store.addLiteDevice(t, "d_3333333333333333", "other-lite-token")
	fx.store.revokeDevice("d_3333333333333333")

	body := []byte(validEventLine("evt_31") + "\n")

	// Wrong token.
	call := fx.post(devID, "u_lite", body, bearerHeaders("lite-token-wrong"))
	if call.status != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d, body = %s", call.status, call.body)
	}
	// Unknown device.
	call = fx.post("d_4444444444444444", "u_lite", body, bearerHeaders(token))
	if call.status != http.StatusUnauthorized {
		t.Fatalf("unknown device status = %d", call.status)
	}
	// Revoked device.
	call = fx.post("d_3333333333333333", "u_lite", body, bearerHeaders("other-lite-token"))
	if call.status != http.StatusForbidden {
		t.Fatalf("revoked status = %d, body = %s, want 403", call.status, call.body)
	}
	if decodeProblem(t, call.body).Code != "device_revoked" {
		t.Fatalf("revoked problem = %s", call.body)
	}
	// Malformed Authorization header.
	call = fx.post(devID, "u_lite", body, map[string]string{
		"Content-Type":  "application/x-ndjson",
		"Authorization": "Token " + token,
	})
	if call.status != http.StatusUnauthorized {
		t.Fatalf("bad scheme status = %d", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces across bearer failures")
	}
}

// When both credential types are present the HMAC branch wins: a valid
// HMAC signature with a bogus bearer token still succeeds.
func TestIngestHMACPrecedenceOverBearer(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_5555555555555555", "hmac-secret-precedence"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_32") + "\n")
	h := hmacHeaders(secret, ingestFixedNow, body)
	h["Authorization"] = "Bearer bogus"
	call := fx.post(devID, "u_x", body, h)
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want HMAC precedence 200", call.status, call.body)
	}
}

// --- header / path validation ---

func TestIngestHeaderAndPathValidation(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_6666666666666666", "secret-headers"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	body := []byte(validEventLine("evt_40") + "\n")

	// Wrong content type.
	h := hmacHeaders(secret, ingestFixedNow, body)
	h["Content-Type"] = "application/json"
	call := fx.post(devID, "u_x", body, h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("content-type status = %d, want 400", call.status)
	}

	// Missing content type.
	h = hmacHeaders(secret, ingestFixedNow, body)
	delete(h, "Content-Type")
	call = fx.post(devID, "u_x", body, h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("missing content-type status = %d, want 400", call.status)
	}

	// user_ref over 256 characters.
	h = hmacHeaders(secret, ingestFixedNow, body)
	call = fx.post(devID, strings.Repeat("u", 257), body, h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("long user_ref status = %d, want 400", call.status)
	}

	// Invalid gzip body.
	h = hmacHeaders(secret, ingestFixedNow, []byte("not-gzip"))
	h["Content-Encoding"] = "gzip"
	call = fx.post(devID, "u_x", []byte("not-gzip"), h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("bad gzip status = %d, body = %s, want 400", call.status, call.body)
	}

	// Unsupported content encoding.
	h = hmacHeaders(secret, ingestFixedNow, body)
	h["Content-Encoding"] = "deflate"
	call = fx.post(devID, "u_x", body, h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("deflate status = %d, want 400", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces on validation failures")
	}
}

// --- replay cache ---

func TestIngestReplayCacheHit(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_7777777777777777", "secret-replay"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_50") + "\n")
	h := hmacHeaders(secret, ingestFixedNow, body)
	first := fx.post(devID, "u_r", body, h)
	if first.status != http.StatusOK {
		t.Fatalf("first status = %d", first.status)
	}
	if fx.producer.total() != 1 {
		t.Fatalf("produces after first = %d, want 1", fx.producer.total())
	}
	// Identical replay (same timestamp + signature) returns the stored body
	// with zero new produces.
	second := fx.post(devID, "u_r", body, hmacHeaders(secret, ingestFixedNow, body))
	if second.status != http.StatusOK {
		t.Fatalf("replay status = %d", second.status)
	}
	if string(second.body) != string(first.body) {
		t.Fatalf("replay body mismatch:\n%s\n%s", first.body, second.body)
	}
	if fx.producer.total() != 1 {
		t.Fatalf("produces after replay = %d, want no new produces", fx.producer.total())
	}
}

// Redis outage fails open: ingest proceeds and records the error metric.
func TestIngestReplayRedisErrorFailsOpen(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_8888888888888888", "secret-redis-fail"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.replay.getErr = context.DeadlineExceeded
	fx.replay.setErr = context.DeadlineExceeded

	body := []byte(validEventLine("evt_51") + "\n")
	call := fx.post(devID, "u_r", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want fail-open 200", call.status, call.body)
	}
	if fx.producer.total() != 1 {
		t.Fatalf("produces = %d, want 1", fx.producer.total())
	}
	if got := testutil.ToFloat64(fx.metrics.IngestRedisErrors.WithLabelValues("get")); got != 1 {
		t.Fatalf("redis get errors = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fx.metrics.IngestRedisErrors.WithLabelValues("set")); got != 1 {
		t.Fatalf("redis set errors = %v, want 1", got)
	}
}

// --- size caps ---

func TestIngestCompressedCap(t *testing.T) {
	fx := newIngestFixture(t)
	const devID = "d_9999999999999999"

	// Exactly 4 MiB passes the cap (and then fails closed on missing auth).
	exact := bytes.Repeat([]byte("x"), int(defaultMaxCompressedBytes))
	call := fx.post(devID, "u_x", exact, map[string]string{"Content-Type": "application/x-ndjson"})
	if call.status != http.StatusUnauthorized {
		t.Fatalf("exact-cap status = %d, body = %s, want 401 (cap passed)", call.status, call.body)
	}

	// 4 MiB + 1 byte is rejected with 413 and zero produces.
	over := bytes.Repeat([]byte("x"), int(defaultMaxCompressedBytes)+1)
	call = fx.post(devID, "u_x", over, map[string]string{"Content-Type": "application/x-ndjson"})
	if call.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("over-cap status = %d, want 413", call.status)
	}
	prob := decodeProblem(t, call.body)
	if prob.Code != "body_too_large" {
		t.Fatalf("413 problem = %+v", prob)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces on 413")
	}
	if got := testutil.ToFloat64(fx.metrics.IngestSizeRejections.WithLabelValues("compressed")); got != 1 {
		t.Fatalf("compressed rejections = %v, want 1", got)
	}
}

// Exactly 8 MiB decompressed passes; 8 MiB + 1 byte (zip-bomb) gets 413
// with zero produces either way.
func TestIngestDecompressedCapBoundary(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_aaaaaaaaaaaaaaaa", "secret-zipbomb"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	fits := bytes.Repeat([]byte("x"), int(defaultMaxDecompressedBytes))
	wire := gzipBytes(t, fits)
	h := hmacHeaders(secret, ingestFixedNow, wire)
	h["Content-Encoding"] = "gzip"
	call := fx.post(devID, "u_x", wire, h)
	if call.status != http.StatusOK {
		t.Fatalf("8 MiB status = %d, body = %s, want 200", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 0 || got.Rejected != 1 {
		t.Fatalf("8 MiB accepted/rejected = %d/%d, want 0/1 (one malformed line)", got.Accepted, got.Rejected)
	}

	bomb := bytes.Repeat([]byte("x"), int(defaultMaxDecompressedBytes)+1)
	wire = gzipBytes(t, bomb)
	h = hmacHeaders(secret, ingestFixedNow, wire)
	h["Content-Encoding"] = "gzip"
	before := fx.producer.total()
	call = fx.post(devID, "u_x", wire, h)
	if call.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("8 MiB+1 status = %d, want 413", call.status)
	}
	if decodeProblem(t, call.body).Code != "body_too_large" {
		t.Fatalf("413 problem = %s", call.body)
	}
	if fx.producer.total() != before {
		t.Fatal("expected zero new produces on decompressed 413")
	}
	if got := testutil.ToFloat64(fx.metrics.IngestSizeRejections.WithLabelValues("decompressed")); got != 1 {
		t.Fatalf("decompressed rejections = %v, want 1", got)
	}
}

// 9 MiB decompressed (the acceptance shape) gets 413 with zero produces.
func TestIngestNineMiBDecompressed413(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_bbbbbbbbbbbbbbbb", "secret-9mib"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	big := bytes.Repeat([]byte("x"), 9<<20)
	wire := gzipBytes(t, big)
	h := hmacHeaders(secret, ingestFixedNow, wire)
	h["Content-Encoding"] = "gzip"
	call := fx.post(devID, "u_x", wire, h)
	if call.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("9 MiB status = %d, want 413", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces on 9 MiB 413")
	}
}

// Uncompressed bodies are also bounded by the decompressed cap when the
// deployment raises the compressed cap above it.
func TestIngestUncompressedDecompressedCap(t *testing.T) {
	fx := newIngestFixture(t, WithIngestLimits(16<<20, defaultMaxDecompressedBytes))
	const devID, secret = "d_cccccccccccccccc", "secret-uncompressed"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	big := bytes.Repeat([]byte("x"), int(defaultMaxDecompressedBytes)+1)
	h := hmacHeaders(secret, ingestFixedNow, big)
	call := fx.post(devID, "u_x", big, h)
	if call.status != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, body = %s, want 413", call.status, call.body)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces")
	}
}

// --- rate limiting ---

func TestIngestRateLimit429(t *testing.T) {
	fx := newIngestFixture(t, WithIngestRateLimiter(NewRateLimiter(1, 1, 0, 0)))
	const devID, secret = "d_dddddddddddddddd", "secret-ratelimit"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_60") + "\n")
	// First request consumes the single token.
	first := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if first.status != http.StatusOK {
		t.Fatalf("first status = %d, body = %s, want 200", first.status, first.body)
	}
	// A second request with a fresh timestamp/signature (so it is not a
	// replay hit) finds the bucket empty and gets 429.
	secondTS := ingestFixedNow.Add(time.Second)
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, secondTS, body))
	if call.status != http.StatusTooManyRequests {
		t.Fatalf("status = %d, body = %s, want 429", call.status, call.body)
	}
	if call.headers.Get("Retry-After") != "1" {
		t.Fatalf("Retry-After = %q, want 1", call.headers.Get("Retry-After"))
	}
	if decodeProblem(t, call.body).Code != "rate_limited" {
		t.Fatalf("429 problem = %s", call.body)
	}
	if fx.producer.total() != 1 {
		t.Fatalf("produces = %d, want only the first request's envelope", fx.producer.total())
	}
	if got := testutil.ToFloat64(fx.metrics.IngestBatches.WithLabelValues("rate_limited")); got != 1 {
		t.Fatalf("rate_limited batches = %v, want 1", got)
	}
}

func TestRateLimiterUnit(t *testing.T) {
	l := NewRateLimiter(10, 5, 0, 0)
	if ok, _ := l.Allow("d_1", 5); !ok {
		t.Fatal("burst should fit")
	}
	if ok, retry := l.Allow("d_1", 5); ok || retry < 1 {
		t.Fatalf("over-limit allow=%v retry=%d, want false/>=1", ok, retry)
	}
	// n larger than the burst can never fit.
	if ok, retry := l.Allow("d_1", 100); ok || retry < 1 {
		t.Fatalf("over-burst allow=%v retry=%d", ok, retry)
	}
	// Nil limiter allows everything.
	var nilLimiter *RateLimiter
	if ok, _ := nilLimiter.Allow("d_1", 1000); !ok {
		t.Fatal("nil limiter must allow")
	}
	// Zero count allows.
	if ok, _ := l.Allow("d_1", 0); !ok {
		t.Fatal("zero count must allow")
	}
}

func TestRateLimiterPerDeviceBounded(t *testing.T) {
	l := NewRateLimiter(1e9, 1e9, 10, 10)
	for i := 0; i < maxDeviceLimiters+50; i++ {
		if ok, _ := l.Allow("d_"+strconv.Itoa(i), 1); !ok {
			t.Fatalf("device %d should fit its own bucket", i)
		}
	}
	if n := l.DeviceBuckets(); n > maxDeviceLimiters {
		t.Fatalf("device buckets = %d, want bounded by %d", n, maxDeviceLimiters)
	}
	// Per-device bucket actually gates a hot device while others pass.
	hot := NewRateLimiter(1e9, 1e9, 1, 1)
	if ok, _ := hot.Allow("d_hot", 1); !ok {
		t.Fatal("first use should fit")
	}
	if ok, retry := hot.Allow("d_hot", 1); ok || retry < 1 {
		t.Fatalf("hot device allow=%v retry=%d", ok, retry)
	}
	if ok, _ := hot.Allow("d_cold", 1); !ok {
		t.Fatal("cold device should pass")
	}
	// Disabled per-device limiter never gates.
	off := NewRateLimiter(1e9, 1e9, 0, 0)
	for i := 0; i < 10; i++ {
		if ok, _ := off.Allow("d_same", 100); !ok {
			t.Fatal("disabled device limiter must allow")
		}
	}
	if n := off.DeviceBuckets(); n != 0 {
		t.Fatalf("disabled device buckets = %d, want 0", n)
	}
}

// --- DLQ routing ---

func TestIngestDLQRouting(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_eeeeeeeeeeeeeeee", "secret-dlq"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	good := validEventLine("evt_70")
	badJSON := `{"schema_version": "0.5.0", "oops"`
	// Valid JSON + shape but missing required event_id.
	schemaInvalid := `{"schema_version":"0.5.0","record_type":"event","run_id":"run1",` +
		`"endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"},` +
		`"source_agent":"claude-code","source_type":"hook","event_type":"command.exec",` +
		`"confidence":"high","evidence":{"artifact_type":"a"}}`
	unknownVersion := `{"schema_version":"0.3.0","record_type":"event","event_id":"evt_xx"}`
	body := []byte(good + "\n" + badJSON + "\n" + schemaInvalid + "\n" + unknownVersion + "\n")

	call := fx.post(devID, "u_dlq", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want 200 (never fail the batch)", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 1 || got.Rejected != 3 {
		t.Fatalf("accepted/rejected = %d/%d, want 1/3", got.Accepted, got.Rejected)
	}

	raw := fx.producer.forTopic(kafka.TopicRawNumbat)
	if len(raw) != 1 {
		t.Fatalf("raw produces = %d, want 1", len(raw))
	}
	dlq := fx.producer.forTopic(kafka.TopicDLQIngest)
	if len(dlq) != 3 {
		t.Fatalf("dlq produces = %d, want 3", len(dlq))
	}
	wantReasons := map[string]bool{"malformed": false, "schema_invalid": false, "unknown_schema_version": false}
	for i, m := range dlq {
		if m.Key != devID {
			t.Fatalf("dlq %d key = %q", i, m.Key)
		}
		var dm kafka.DLQMessage
		if err := json.Unmarshal(m.Value, &dm); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(m.Value), `"raw_line"`) {
			t.Fatalf("dlq %d missing raw_line", i)
		}
		if dm.IngestID != got.IngestID || dm.DeviceID != devID || dm.UserRef != "u_dlq" {
			t.Fatalf("dlq %d identity = %+v", i, dm)
		}
		if dm.Reason == "" || dm.Error == "" || dm.LineSHA256 == "" || dm.RawLine == "" {
			t.Fatalf("dlq %d must carry reason/error/line_sha256/raw_line: %+v", i, dm)
		}
		if len(dm.Error) > dlqErrorLimit {
			t.Fatalf("dlq %d error not truncated: %d bytes", i, len(dm.Error))
		}
		if len(dm.RawLine) > dlqLineLimit {
			t.Fatalf("dlq %d raw_line not truncated: %d bytes", i, len(dm.RawLine))
		}
		if _, ok := wantReasons[dm.Reason]; !ok {
			t.Fatalf("dlq %d unexpected reason %q", i, dm.Reason)
		}
		wantReasons[dm.Reason] = true
	}
	for reason, seen := range wantReasons {
		if !seen {
			t.Fatalf("missing dlq reason %q", reason)
		}
	}
}

// An all-bad batch still answers 200 with accepted=0.
func TestIngestAllBadBatchStill200(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_ffffffffffffffff", "secret-allbad"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte("not json at all\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, want 200", call.status)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != 0 || got.Rejected != 1 {
		t.Fatalf("accepted/rejected = %d/%d, want 0/1", got.Accepted, got.Rejected)
	}
}

// --- kafka errors ---

func TestIngestKafkaError503(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_0000000000000000", "secret-kafka-err"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.producer.err = context.DeadlineExceeded

	body := []byte(validEventLine("evt_80") + "\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s, want 503", call.status, call.body)
	}
	prob := decodeProblem(t, call.body)
	if prob.Code != "kafka_unavailable" {
		t.Fatalf("503 problem = %+v", prob)
	}
	if fx.replay.sets != 0 {
		t.Fatal("failed batches must not populate the replay cache")
	}
	if got := testutil.ToFloat64(fx.metrics.IngestKafkaErrors.WithLabelValues(kafka.TopicRawNumbat)); got != 1 {
		t.Fatalf("kafka errors = %v, want 1", got)
	}
	if got := testutil.ToFloat64(fx.metrics.IngestBatches.WithLabelValues("kafka_error")); got != 1 {
		t.Fatalf("kafka_error batches = %v, want 1", got)
	}
}

// --- envelope shape ---

func TestIngestEnvelopeDedupeKeysAllTypes(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_1212121212121212", "secret-dedupe"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	ep := `"endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"}`
	lines := []string{
		`{"schema_version":"0.5.0","record_type":"event","run_id":"run1",` + ep + `,"event_id":"evt_01","source_agent":"claude-code","source_type":"hook","event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`,
		`{"schema_version":"0.5.0","record_type":"finding","run_id":"run1",` + ep + `,"finding_id":"fnd_01","detected_at":"2026-12-17T18:04:11.231Z","rule_id":"r1","rule_version":"1","severity":"high","source_agent":"claude-code","source_type":"hook","title":"t","evidence_refs":[{"artifact_type":"a"}],"cited_event_ids":["evt_01"],"redacted":false,"confidence":"high"}`,
		`{"schema_version":"0.5.0","record_type":"enforcement","run_id":"run1",` + ep + `,"decision_id":"enf-0123456789abcdef01234567","timestamp":"2026-12-17T18:04:11.231Z","decision":"deny","mode":"enforce","reason":"enforce_rule_match","source_agent":"claude-code","source_type":"hook","action_event_ids":["evt_01"],"rule_ids":["r1"],"deny_rule_id":"r1","deny_rule_version":"1"}`,
		`{"schema_version":"0.5.0","record_type":"indicator","run_id":"run1",` + ep + `,"type":"domain","value":"example.com","count":2}`,
		`{"schema_version":"0.5.0","record_type":"diagnostic","run_id":"run1",` + ep + `,"timestamp":"2026-12-17T18:04:11.231Z","level":"info","message":"ok"}`,
		`{"schema_version":"0.5.0","record_type":"scan_summary","run_id":"run1",` + ep + `,"status":"complete","artifacts_scanned":1,"events_emitted":2,"findings_emitted":0,"indicators_emitted":0,"diagnostics":0}`,
		`{"schema_version":"0.4.0","record_type":"event","run_id":"run1",` + ep + `,"event_id":"evt_04","source_agent":"codex","source_type":"hook","event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`,
	}
	body := []byte(strings.Join(lines, "\n") + "\n")
	call := fx.post(devID, "u_multi", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s", call.status, call.body)
	}
	got := decodeIngestSuccess(t, call.body)
	if got.Accepted != len(lines) || got.Rejected != 0 {
		t.Fatalf("accepted/rejected = %d/%d, want %d/0", got.Accepted, got.Rejected, len(lines))
	}
	raw := fx.producer.forTopic(kafka.TopicRawNumbat)
	if len(raw) != len(lines) {
		t.Fatalf("raw produces = %d, want %d", len(raw), len(lines))
	}
	seen := map[string]bool{}
	for i, m := range raw {
		var env kafka.Envelope
		if err := json.Unmarshal(m.Value, &env); err != nil {
			t.Fatal(err)
		}
		if env.IngestID != got.IngestID {
			t.Fatalf("msg %d ingest_id mismatch", i)
		}
		if i < 6 && env.SchemaVersion != "0.5.0" {
			t.Fatalf("msg %d version = %s", i, env.SchemaVersion)
		}
		if string(env.Record) != lines[i] {
			t.Fatalf("msg %d record not byte-identical", i)
		}
		if seen[env.DedupeKey] {
			t.Fatalf("duplicate dedupe_key %q", env.DedupeKey)
		}
		seen[env.DedupeKey] = true
	}
	wantKeys := []string{
		devID + ":event:evt_01",
		devID + ":finding:fnd_01",
		devID + ":enforcement:enf-0123456789abcdef01234567",
		devID + ":indicator:run1:domain:example.com",
	}
	for _, k := range wantKeys {
		if !seen[k] {
			t.Fatalf("missing dedupe_key %q (seen %v)", k, seen)
		}
	}
	var diagKey, summaryKey string
	for k := range seen {
		if strings.HasPrefix(k, devID+":diagnostic:sha256:") {
			diagKey = k
		}
		if strings.HasPrefix(k, devID+":scan_summary:sha256:") {
			summaryKey = k
		}
	}
	if diagKey == "" || summaryKey == "" {
		t.Fatalf("missing hashed dedupe keys (seen %v)", seen)
	}
}

// --- error-path and fallback coverage ---

// Signature present but timestamp missing (and vice versa), plus a
// non-numeric timestamp, all answer the generic 401.
func TestIngestMalformedAuthHeaders(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e1e1e1e1e1e1e1e1", "secret-malformed-hdr"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	body := []byte(validEventLine("evt_90") + "\n")

	sigOnly := map[string]string{
		"Content-Type":       "application/x-ndjson",
		hmac.HeaderSignature: "sha256:" + strings.Repeat("1", 64),
	}
	if call := fx.post(devID, "u_x", body, sigOnly); call.status != http.StatusUnauthorized {
		t.Fatalf("sig-only status = %d, want 401", call.status)
	}
	badTS := hmacHeaders(secret, ingestFixedNow, body)
	badTS[hmac.HeaderTimestamp] = "not-a-number"
	// Re-signing is beside the point: the timestamp parse fails first.
	if call := fx.post(devID, "u_x", body, badTS); call.status != http.StatusUnauthorized {
		t.Fatalf("bad-ts status = %d, want 401", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces")
	}
}

// A truncated gzip stream passes NewReader but fails mid-decompression.
func TestIngestTruncatedGzip400(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e2e2e2e2e2e2e2e2", "secret-trunc-gzip"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	plain := bytes.Repeat([]byte(validEventLine("evt_91")+"\n"), 100)
	full := gzipBytes(t, plain)
	truncated := full[:len(full)/2]
	h := hmacHeaders(secret, ingestFixedNow, truncated)
	h["Content-Encoding"] = "gzip"
	call := fx.post(devID, "u_x", truncated, h)
	if call.status != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s, want 400", call.status, call.body)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces")
	}
}

// No producer wired: every ingest attempt is 503, nothing cached.
func TestIngestNilProducer503(t *testing.T) {
	fx := newIngestFixture(t, WithIngestProducer(nil))
	const devID, secret = "d_e3e3e3e3e3e3e3e3", "secret-nil-producer"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_92") + "\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s, want 503", call.status, call.body)
	}
	if decodeProblem(t, call.body).Code != "kafka_unavailable" {
		t.Fatalf("problem = %s", call.body)
	}
	if fx.replay.sets != 0 {
		t.Fatal("failed batches must not populate the replay cache")
	}
}

// A DLQ-only batch that fails its produce also surfaces 503.
func TestIngestDLQProduceError503(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e4e4e4e4e4e4e4e4", "secret-dlq-err"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.producer.err = context.DeadlineExceeded

	body := []byte("not json\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, body = %s, want 503", call.status, call.body)
	}
	if got := testutil.ToFloat64(fx.metrics.IngestKafkaErrors.WithLabelValues(kafka.TopicDLQIngest)); got != 1 {
		t.Fatalf("dlq kafka errors = %v, want 1", got)
	}
}

// Nil validator falls back to the shared compiled validator.
func TestIngestNilValidatorFallback(t *testing.T) {
	fx := newIngestFixture(t, WithIngestValidator(nil))
	const devID, secret = "d_e5e5e5e5e5e5e5e5", "secret-nil-validator"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)

	body := []byte(validEventLine("evt_93") + "\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want 200 via fallback", call.status, call.body)
	}
}

// A store without device-auth support answers 500, never 401/200.
func TestIngestNoAuthStore500(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e6e6e6e6e6e6e6e6", "secret-no-auth"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.rebuildHandler(noAuthStore{fx.store})
	body := []byte(validEventLine("evt_94") + "\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces")
	}
}

// noAuthStore hides device-auth support from the type assertion in
// newHandler while delegating every AgentStore method.
type noAuthStore struct{ AgentStore }

// Lookup failures and undecryptable secrets answer 500, never 401.
func TestIngestAuthInfraErrors500(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e7e7e7e7e7e7e7e7", "secret-infra-err"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.store.addFullDevice(t, fx.cipher, "d_e8e8e8e8e8e8e8e8", "other")
	fx.store.devices["d_e8e8e8e8e8e8e8e8"].SecretHash = "bogus-not-encrypted"

	body := []byte(validEventLine("evt_95") + "\n")
	// Undecryptable stored secret.
	call := fx.post("d_e8e8e8e8e8e8e8e8", "u_x", body, hmacHeaders("other", ingestFixedNow, body))
	if call.status != http.StatusInternalServerError {
		t.Fatalf("decrypt-error status = %d, want 500", call.status)
	}
	// Lookup error from the store.
	brokenAuth := errAuthStore{AgentStore: fx.store, err: context.DeadlineExceeded}
	fx.rebuildHandler(brokenAuth)
	call = fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusInternalServerError {
		t.Fatalf("lookup-error status = %d, want 500", call.status)
	}
	if fx.producer.total() != 0 {
		t.Fatal("expected zero produces")
	}
}

// errAuthStore fails device-auth lookups while delegating the rest.
type errAuthStore struct {
	AgentStore
	err error
}

func (e errAuthStore) LookupDeviceAuth(_ context.Context, _ string) (pg.DeviceAuth, error) {
	return pg.DeviceAuth{}, e.err
}

func (e errAuthStore) TouchDeviceLastSeen(_ context.Context, _ string) error { return nil }

// A failing last_seen touch is best-effort: the batch still answers 200.
func TestIngestTouchLastSeenBestEffort(t *testing.T) {
	fx := newIngestFixture(t)
	const devID, secret = "d_e9e9e9e9e9e9e9e9", "secret-touch"
	fx.store.addFullDevice(t, fx.cipher, devID, secret)
	fx.rebuildHandler(fx.store, WithIngestAuthStore(failTouchStore{AgentStore: fx.store}))

	body := []byte(validEventLine("evt_96") + "\n")
	call := fx.post(devID, "u_x", body, hmacHeaders(secret, ingestFixedNow, body))
	if call.status != http.StatusOK {
		t.Fatalf("status = %d, body = %s, want 200 despite touch failure", call.status, call.body)
	}
}

type failTouchStore struct{ AgentStore }

func (s failTouchStore) LookupDeviceAuth(ctx context.Context, deviceID string) (pg.DeviceAuth, error) {
	return s.AgentStore.(interface {
		LookupDeviceAuth(context.Context, string) (pg.DeviceAuth, error)
	}).LookupDeviceAuth(ctx, deviceID)
}

func (failTouchStore) TouchDeviceLastSeen(_ context.Context, _ string) error {
	return context.DeadlineExceeded
}

func TestRateLimiterDisabledBuckets(t *testing.T) {
	l := NewRateLimiter(0, 0, 0, 0)
	if ok, _ := l.Allow("d_1", 1<<30); !ok {
		t.Fatal("fully disabled limiter must allow")
	}
	if n := l.DeviceBuckets(); n != 0 {
		t.Fatalf("device buckets = %d, want 0", n)
	}
}

func TestReplayKeyFormat(t *testing.T) {
	if got := ReplayKey("d_1", "123", "abcd"); got != "numbat:replay:d_1:123:abcd" {
		t.Fatalf("replay key = %q", got)
	}
}
