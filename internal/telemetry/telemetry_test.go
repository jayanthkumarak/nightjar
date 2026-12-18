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
