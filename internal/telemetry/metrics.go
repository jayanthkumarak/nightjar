package telemetry

import (
	"github.com/prometheus/client_golang/prometheus"
)

// Metrics holds Prometheus counters for the device registry and agent control plane.
type Metrics struct {
	EnrolmentRequests *prometheus.CounterVec
	AgentAuthFailures *prometheus.CounterVec
	SecretRotations   *prometheus.CounterVec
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
	}
	reg.MustRegister(m.EnrolmentRequests, m.AgentAuthFailures, m.SecretRotations)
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
