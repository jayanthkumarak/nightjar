package telemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestMetricsCounters(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.IncEnrolment("success")
	m.IncEnrolment("token_exhausted")
	m.IncAgentAuthFailure("bad_signature")
	m.IncSecretRotation("success")

	if got := testutil.ToFloat64(m.EnrolmentRequests.WithLabelValues("success")); got != 1 {
		t.Fatalf("enrolment success = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.EnrolmentRequests.WithLabelValues("token_exhausted")); got != 1 {
		t.Fatalf("enrolment token_exhausted = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.AgentAuthFailures.WithLabelValues("bad_signature")); got != 1 {
		t.Fatalf("auth failure bad_signature = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.SecretRotations.WithLabelValues("success")); got != 1 {
		t.Fatalf("secret rotation success = %v, want 1", got)
	}

	// Nil receiver must be a safe no-op.
	var nilMetrics *Metrics
	nilMetrics.IncEnrolment("success")
	nilMetrics.IncAgentAuthFailure("missing_header")
	nilMetrics.IncSecretRotation("error")
	nilMetrics.IncIngestRecord("accepted")
	nilMetrics.IncIngestBatch("success")
	nilMetrics.IncIngestSizeRejection("compressed")
	nilMetrics.IncIngestRedisError("get")
	nilMetrics.IncIngestKafkaError("raw.numbat")
	nilMetrics.ObserveIngestRequestDuration("success", 0.01)
}

func TestIngestMetrics(t *testing.T) {
	reg := prometheus.NewRegistry()
	m := NewMetrics(reg)

	m.IncIngestRecord("accepted")
	m.IncIngestRecord("dlq_malformed")
	m.IncIngestBatch("success")
	m.IncIngestBatch("rate_limited")
	m.IncIngestSizeRejection("compressed")
	m.IncIngestSizeRejection("decompressed")
	m.IncIngestRedisError("get")
	m.IncIngestRedisError("set")
	m.IncIngestKafkaError("raw.numbat")
	m.IncIngestKafkaError("dlq.ingest")
	m.ObserveIngestRequestDuration("success", 0.05)
	m.ObserveIngestRequestDuration("success", 0.2)

	if got := testutil.ToFloat64(m.IngestRecords.WithLabelValues("accepted")); got != 1 {
		t.Fatalf("ingest records accepted = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.IngestRecords.WithLabelValues("dlq_malformed")); got != 1 {
		t.Fatalf("ingest records dlq_malformed = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.IngestBatches.WithLabelValues("success")); got != 1 {
		t.Fatalf("ingest batches success = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.IngestSizeRejections.WithLabelValues("compressed")); got != 1 {
		t.Fatalf("size rejections compressed = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.IngestRedisErrors.WithLabelValues("get")); got != 1 {
		t.Fatalf("redis errors get = %v, want 1", got)
	}
	if got := testutil.ToFloat64(m.IngestKafkaErrors.WithLabelValues("raw.numbat")); got != 1 {
		t.Fatalf("kafka errors raw.numbat = %v, want 1", got)
	}
	if got := testutil.CollectAndCount(m.IngestRequestSeconds); got != 1 {
		t.Fatalf("ingest duration collectors = %v, want 1", got)
	}
}

func TestTraceMiddlewareAndLogger(t *testing.T) {
	if got := TraceIDFromContext(context.Background()); got != "" {
		t.Fatalf("empty context trace_id = %q, want empty", got)
	}

	var generated string
	h := TraceMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		generated = TraceIDFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
	}))

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/test", nil))
	if len(generated) != 32 {
		t.Fatalf("generated trace_id len = %d, want 32", len(generated))
	}
	if got := rec.Header().Get("X-Trace-Id"); got != generated {
		t.Fatalf("X-Trace-Id header = %q, want %q", got, generated)
	}

	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/test", nil)
	req2.Header.Set("X-Trace-Id", "incoming-trace-1")
	h.ServeHTTP(rec2, req2)
	if generated != "incoming-trace-1" {
		t.Fatalf("propagated trace_id = %q, want incoming-trace-1", generated)
	}

	var buf bytes.Buffer
	logger := NewJSONLogger(&buf)
	logger.Info("hello", "trace_id", generated)
	var line map[string]any
	if err := json.Unmarshal(buf.Bytes(), &line); err != nil {
		t.Fatalf("logger output not valid JSON: %v", err)
	}
	if line["trace_id"] != "incoming-trace-1" {
		t.Fatalf("logged trace_id = %v, want incoming-trace-1", line["trace_id"])
	}
}
