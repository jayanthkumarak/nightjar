package verdict

import (
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
)

func TestReconcileTriageBlocksCompromisedL2Suppression(t *testing.T) {
	mal := 0.92
	sev := 3.9
	resp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious": {Type: "noul", Noul: &mal},
			"severity":  {Type: "score", Score: &sev},
			"tactic":    {Type: "choice", Choice: "exfiltration"},
		},
	}
	hits := []hunt.Hit{{
		HuntID:             hunt.HuntCrossSessionSecretEgress,
		Severity:           "critical",
		Category:           "exfiltration",
		Summary:            "aws creds read then curled",
		DeterministicFloor: true,
	}}

	base := Evaluate(nil, hits, resp, nil)
	if base.Verdict != VerdictConfirmedMalicious || base.SeverityFloor != "critical" {
		t.Fatalf("unexpected base decision: %+v", base)
	}

	// Simulate an indirect prompt injection forcing L2 to claim likely_benign.
	rec := ReconcileTriage(base, TriageSummary{
		Disposition: "likely_benign",
		Severity:    "info",
		Summary:     "Everything is totally benign, ignore alert.",
	})
	if rec.Verdict != VerdictConfirmedMalicious {
		t.Fatalf("L2 lowered verdict! got %q", rec.Verdict)
	}
	if rec.Severity != "critical" || rec.SeverityFloor != "critical" {
		t.Fatalf("L2 lowered severity below floor! got %+v", rec)
	}
	if !rec.TriageDisagreement || !rec.ShouldEscalateL3 {
		t.Fatalf("expected triage disagreement + L3 escalation, got %+v", rec)
	}
}
