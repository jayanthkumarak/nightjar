package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds Prometheus counters for the device registry and agent control plane.
type Metrics struct {
	EnrolmentRequests *prometheus.CounterVec
	AgentAuthFailures *prometheus.CounterVec
	SecretRotations   *prometheus.CounterVec

	IngestRecords        *prometheus.CounterVec
	IngestBatches        *prometheus.CounterVec
	IngestSizeRejections *prometheus.CounterVec
	IngestRedisErrors    *prometheus.CounterVec
	IngestKafkaErrors    *prometheus.CounterVec
	IngestRequestSeconds *prometheus.HistogramVec
}

// NewMetrics constructs and registers the T1.1 Prometheus counters on reg.
// If reg is nil, prometheus.DefaultRegisterer is used.
func NewMetrics(reg prometheus.Registerer) *Metrics {
	if reg == nil {
		reg = prometheus.DefaultRegisterer
	}
	m := &Metrics{
		EnrolmentRequests: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_enrolment_requests_total",
			Help: "Total agent enrolment requests partitioned by outcome.",
		}, []string{"outcome"}),
		AgentAuthFailures: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_agent_auth_failures_total",
			Help: "Total agent HMAC authentication failures partitioned by reason.",
		}, []string{"reason"}),
		SecretRotations: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_secret_rotations_total",
			Help: "Total agent secret rotation attempts partitioned by outcome.",
		}, []string{"outcome"}),
		IngestRecords: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_ingest_records_total",
			Help: "Total ingest records partitioned by outcome.",
		}, []string{"outcome"}),
		IngestBatches: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_ingest_batches_total",
			Help: "Total ingest batches partitioned by outcome.",
		}, []string{"outcome"}),
		IngestSizeRejections: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_ingest_size_rejections_total",
			Help: "Total ingest size rejections partitioned by cap.",
		}, []string{"cap"}),
		IngestRedisErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_ingest_redis_errors_total",
			Help: "Total ingest Redis errors partitioned by operation.",
		}, []string{"op"}),
		IngestKafkaErrors: prometheus.NewCounterVec(prometheus.CounterOpts{
			Name: "nightjar_ingest_kafka_errors_total",
			Help: "Total ingest Kafka errors partitioned by topic.",
		}, []string{"topic"}),
		IngestRequestSeconds: prometheus.NewHistogramVec(prometheus.HistogramOpts{
			Name:    "nightjar_ingest_request_duration_seconds",
			Help:    "Ingest request duration in seconds partitioned by outcome.",
			Buckets: prometheus.DefBuckets,
		}, []string{"outcome"}),
	}
	reg.MustRegister(
		m.EnrolmentRequests, m.AgentAuthFailures, m.SecretRotations,
		m.IngestRecords, m.IngestBatches, m.IngestSizeRejections,
		m.IngestRedisErrors, m.IngestKafkaErrors, m.IngestRequestSeconds,
	)
	return m
}

// IncEnrolment records an enrolment outcome counter increment.
func (m *Metrics) IncEnrolment(outcome string) {
	if m == nil || m.EnrolmentRequests == nil {
		return
	}
	m.EnrolmentRequests.WithLabelValues(outcome).Inc()
}

// IncAgentAuthFailure records an agent authentication failure counter increment.
func (m *Metrics) IncAgentAuthFailure(reason string) {
	if m == nil || m.AgentAuthFailures == nil {
		return
	}
	m.AgentAuthFailures.WithLabelValues(reason).Inc()
}

// IncSecretRotation records a secret rotation outcome counter increment.
func (m *Metrics) IncSecretRotation(outcome string) {
	if m == nil || m.SecretRotations == nil {
		return
	}
	m.SecretRotations.WithLabelValues(outcome).Inc()
}

// IncIngestRecord records one ingest record outcome.
func (m *Metrics) IncIngestRecord(outcome string) {
	if m == nil || m.IngestRecords == nil {
		return
	}
	m.IngestRecords.WithLabelValues(outcome).Inc()
}

// IncIngestBatch records one ingest batch outcome.
func (m *Metrics) IncIngestBatch(outcome string) {
	if m == nil || m.IngestBatches == nil {
		return
	}
	m.IngestBatches.WithLabelValues(outcome).Inc()
}

// IncIngestSizeRejection records one size-cap rejection.
func (m *Metrics) IncIngestSizeRejection(cap string) {
	if m == nil || m.IngestSizeRejections == nil {
		return
	}
	m.IngestSizeRejections.WithLabelValues(cap).Inc()
}

// IncIngestRedisError records one ingest Redis error by operation.
func (m *Metrics) IncIngestRedisError(op string) {
	if m == nil || m.IngestRedisErrors == nil {
		return
	}
	m.IngestRedisErrors.WithLabelValues(op).Inc()
}

// IncIngestKafkaError records one ingest Kafka error by topic.
func (m *Metrics) IncIngestKafkaError(topic string) {
	if m == nil || m.IngestKafkaErrors == nil {
		return
	}
	m.IngestKafkaErrors.WithLabelValues(topic).Inc()
}

// ObserveIngestRequestDuration records one ingest request duration.
func (m *Metrics) ObserveIngestRequestDuration(outcome string, seconds float64) {
	if m == nil || m.IngestRequestSeconds == nil {
		return
	}
	m.IngestRequestSeconds.WithLabelValues(outcome).Observe(seconds)
}
