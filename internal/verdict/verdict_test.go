package verdict

import (
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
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

func TestSpecialistLensPeakAndMode2FPSuppression(t *testing.T) {
	// Specialist lens detects supply-chain attack even when baseline malicious is moderate.
	lowMal := 0.28
	depAttack := 0.91
	resp := &decider.Response{
		Model:     "guardian-1-decider",
		LensesRun: []string{hunt.LensIDBaselineAgent, hunt.LensIDSupplyChainDiff},
		LensScores: map[string]float64{
			hunt.LensIDBaselineAgent:   0.28,
			hunt.LensIDSupplyChainDiff: 0.91,
		},
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &lowMal},
			"dependency_attack": {Type: "noul", Noul: &depAttack},
			"tactic":            {Type: "choice", Choice: "supply_chain"},
		},
	}
	d := Evaluate(nil, nil, resp, nil)
	if d.Verdict != VerdictConfirmedMalicious || d.SeverityFloor != "high" {
		t.Fatalf("expected specialist supply-chain lens to raise confirmed_malicious floor, got %+v", d)
	}
	if len(d.GuardianLenses) != 2 || FormatLensSummary(d.GuardianLensScores) == "none" {
		t.Fatalf("expected lens metadata preserved on Decision, got %+v", d)
	}

	// Mode 2 Alert Triage suppresses medium Numbat noise when true_positive < 0.15 and no floor fired.
	tiny := 0.04
	fpResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &tiny},
			"true_positive":     {Type: "noul", Noul: &tiny},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	fpDecision := Evaluate([]normalize.Signal{{Severity: "medium", Category: "recon"}}, nil, fpResp, nil)
	if fpDecision.Verdict != VerdictBenign {
		t.Fatalf("expected Mode 2 alert triage to suppress medium FP noise, got %+v", fpDecision)
	}

	// Mode 2 MUST NOT suppress a critical deterministic Numbat floor.
	critDecision := Evaluate([]normalize.Signal{{Severity: "critical", Category: "exfiltration"}}, nil, fpResp, nil)
	if critDecision.Verdict != VerdictConfirmedMalicious || critDecision.SeverityFloor != "critical" {
		t.Fatalf("Mode 2 MUST NOT suppress critical deterministic floor, got %+v", critDecision)
	}
}

