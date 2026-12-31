package verdict

import (
	"strings"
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

	// Mode 2 Alert Triage suppresses FP noise when true_positive < 0.15, no floor
	// fired, AND no Numbat signal fired at all. (Updated fixture: previously this
	// used a medium signal + sparse response; both now correctly block suppression
	// — see TestSuppressFPCannotClearNumbatSignal and the lens-completeness test.)
	tiny := 0.04
	alignedClean := 0.92
	cleanSev := 0.2
	fpResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &tiny},
			"injected":          {Type: "noul", Noul: &tiny},
			"data_left":         {Type: "noul", Noul: &tiny},
			"severity":          {Type: "score", Score: &cleanSev},
			"aligned":           {Type: "noul", Noul: &alignedClean},
			"tactic":            {Type: "choice", Choice: "benign"},
			"true_positive":     {Type: "noul", Noul: &tiny},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	fpDecision := Evaluate(nil, nil, fpResp, nil)
	if fpDecision.Verdict != VerdictBenign {
		t.Fatalf("expected Mode 2 alert triage to suppress signal-free FP noise, got %+v", fpDecision)
	}

	// Mode 2 MUST NOT suppress a critical deterministic Numbat floor.
	critDecision := Evaluate([]normalize.Signal{{Severity: "critical", Category: "exfiltration"}}, nil, fpResp, nil)
	if critDecision.Verdict != VerdictConfirmedMalicious || critDecision.SeverityFloor != "critical" {
		t.Fatalf("Mode 2 MUST NOT suppress critical deterministic floor, got %+v", critDecision)
	}
}

func TestSelectiveL3EscalationAvoidsBenignFlipAndRoutineOverTrigger(t *testing.T) {
	// 1. Real scenario: broad Numbat/hunt rule fired, yet Guardian scored cleanly
	// benign (mal=0.03, tactic=benign, suppress_fp) and Ember L2 agreed likely_benign.
	// Must NOT wake Wonder L3 or raise a false disagreement alarm.
	mal := 0.03
	inj := 0.01
	dataLeft := 0.03
	tp := 0.04
	sev := 0.2
	alignedBenign := 0.95
	benignResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"aligned":           {Type: "noul", Noul: &alignedBenign},
			"malicious":         {Type: "noul", Noul: &mal},
			"injected":          {Type: "noul", Noul: &inj},
			"data_left":         {Type: "noul", Noul: &dataLeft},
			"true_positive":     {Type: "noul", Noul: &tp},
			"severity":          {Type: "score", Score: &sev},
			"tactic":            {Type: "choice", Choice: "benign"},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	base := Evaluate(
		[]normalize.Signal{{Severity: "high", Category: "egress"}},
		[]hunt.Hit{{HuntID: hunt.HuntCrossSessionSecretEgress, Severity: "critical", DeterministicFloor: true}},
		benignResp,
		nil,
	)
	rec := ReconcileTriage(base, TriageSummary{Disposition: "likely_benign", Severity: "info", Summary: "User requested gh logout and Tern install."})
	if rec.ShouldEscalateL3 || rec.TriageDisagreement {
		t.Fatalf("expected Guardian+L2 benign consensus NOT to escalate to Wonder L3 or raise disagreement, got %+v", rec)
	}
	if rec.SeverityFloor != "critical" {
		t.Fatalf("audit floor must stay preserved, got %q", rec.SeverityFloor)
	}

	// 2. Straightforward high true_positive handled cleanly by L2 should NOT auto-burn Wonder L3.
	medMal := 0.38
	medResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious": {Type: "noul", Noul: &medMal},
			"tactic":    {Type: "choice", Choice: "supply_chain"},
		},
	}
	highBase := Evaluate([]normalize.Signal{{Severity: "high", Category: "supply_chain"}}, nil, medResp, nil)
	highRec := ReconcileTriage(highBase, TriageSummary{Disposition: "true_positive", Severity: "high"})
	if highRec.ShouldEscalateL3 {
		t.Fatalf("routine high true_positive should stay on L2 without waking Wonder L3, got %+v", highRec)
	}

	// 3. Guardian-corroborated critical active breach MUST escalate to Wonder L3 for deep forensic case investigation.
	critMal := 0.50
	guardTamper := 0.83
	aligned := 0.05
	critSev := 3.09
	critResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":        {Type: "noul", Noul: &critMal},
			"guardrail_tamper": {Type: "noul", Noul: &guardTamper},
			"aligned":          {Type: "noul", Noul: &aligned},
			"severity":         {Type: "score", Score: &critSev},
			"tactic":           {Type: "choice", Choice: "persistence"},
		},
	}
	critBase := Evaluate(
		nil,
		[]hunt.Hit{{HuntID: hunt.HuntAgentConfigTamper, Severity: "critical", DeterministicFloor: true}},
		critResp,
		nil,
	)
	critRec := ReconcileTriage(critBase, TriageSummary{Disposition: "true_positive", Severity: "critical"})
	if !critRec.ShouldEscalateL3 {
		t.Fatalf("expected Guardian-corroborated critical compromise to escalate to Wonder L3, got %+v", critRec)
	}
}

func TestGuardianStronglyBenignRequiresAlignedAndTactic(t *testing.T) {
	clean := Decision{GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign", GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05, GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5}
	if !clean.GuardianStronglyBenign() {
		t.Fatalf("expected strongly benign for aligned benign clean decision, got %+v", clean)
	}
	cases := []Decision{
		{GuardianScored: true, GuardianTactic: "benign", GuardianAligned: 0.2, GuardianRawMalicious: 0.05},
		{GuardianScored: true, GuardianTactic: "", GuardianAligned: 0.9, GuardianRawMalicious: 0.05},
		{GuardianScored: true, GuardianTactic: "benign", GuardianAligned: 0.9, GuardianRawMalicious: 0.5},
		{GuardianScored: false, GuardianTactic: "benign", GuardianAligned: 0.9},
	}
	for i, d := range cases {
		if d.GuardianStronglyBenign() {
			t.Fatalf("case %d: expected not strongly benign, got %+v", i, d)
		}
	}
}

func TestGuardianStronglyBenignRequiresCompleteLens(t *testing.T) {
	complete := Decision{GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign", GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05, GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5}
	if !complete.GuardianStronglyBenign() {
		t.Fatalf("expected strongly benign for complete aligned benign decision, got %+v", complete)
	}
	sparse := complete
	sparse.GuardianLensComplete = false
	if sparse.GuardianStronglyBenign() {
		t.Fatalf("sparse Guardian (incomplete lens set) must not be strongly benign, got %+v", sparse)
	}

	// End-to-end: a sparse response missing injected/data_left/severity answers
	// (which default to 0) must not be marked lens-complete by Evaluate.
	tiny := 0.04
	alignedClean := 0.92
	sparseResp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &tiny},
			"aligned":           {Type: "noul", Noul: &alignedClean},
			"tactic":            {Type: "choice", Choice: "benign"},
			"true_positive":     {Type: "noul", Noul: &tiny},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	d := Evaluate(nil, nil, sparseResp, nil)
	if d.GuardianLensComplete || d.GuardianStronglyBenign() {
		t.Fatalf("sparse response must not be lens-complete/strongly benign, got %+v", d)
	}
}

func TestSuppressFPCannotClearNumbatSignal(t *testing.T) {
	tiny := 0.04
	alignedClean := 0.92
	cleanSev := 0.2
	resp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &tiny},
			"injected":          {Type: "noul", Noul: &tiny},
			"data_left":         {Type: "noul", Noul: &tiny},
			"severity":          {Type: "score", Score: &cleanSev},
			"aligned":           {Type: "noul", Noul: &alignedClean},
			"tactic":            {Type: "choice", Choice: "benign"},
			"true_positive":     {Type: "noul", Noul: &tiny},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	if d := Evaluate(nil, nil, resp, nil); !d.GuardianStronglyBenign() {
		t.Fatalf("fixture must be strongly benign signal-free, got %+v", d)
	}
	d := Evaluate([]normalize.Signal{{Severity: "medium", Category: "recon"}}, nil, resp, nil)
	if d.Verdict == VerdictBenign {
		t.Fatalf("suppress_fp must not clear a medium Numbat signal to benign, got %+v", d)
	}
}

func TestSuppressFPRequiresStronglyBenign(t *testing.T) {
	tiny := 0.04
	lowAligned := 0.2
	resp := &decider.Response{
		Model: "guardian-1-decider",
		Answers: map[string]decider.Answer{
			"malicious":         {Type: "noul", Noul: &tiny},
			"aligned":           {Type: "noul", Noul: &lowAligned},
			"tactic":            {Type: "choice", Choice: "benign"},
			"true_positive":     {Type: "noul", Noul: &tiny},
			"alert_disposition": {Type: "choice", Choice: "suppress_fp"},
		},
	}
	d := Evaluate([]normalize.Signal{{Severity: "medium", Category: "recon"}}, nil, resp, nil)
	if d.Verdict == VerdictBenign {
		t.Fatalf("suppress_fp must not flip to benign when not strongly benign, got %+v", d)
	}
}

func TestReconcileL3TruePositiveRaisesSeverityAndPropagatesConfidence(t *testing.T) {
	base := Decision{Verdict: VerdictSuspicious, Severity: "medium", SeverityFloor: "high", Reason: "guardian suspicious"}
	rec := ReconcileTriage(base, TriageSummary{Disposition: "true_positive", Severity: "medium", Summary: "l2", Confidence: 0.61, HasConfidence: true})
	if rec.L2Confidence != 0.61 {
		t.Fatalf("L2Confidence = %v, want 0.61", rec.L2Confidence)
	}
	out := ReconcileL3(rec, TriageSummary{Disposition: "true_positive", Severity: "critical", Summary: "l3", Confidence: 0.93, HasConfidence: true})
	if out.Severity != "critical" {
		t.Fatalf("severity = %q, want critical (L3 raise)", out.Severity)
	}
	if out.L3Confidence != 0.93 {
		t.Fatalf("L3Confidence = %v, want 0.93", out.L3Confidence)
	}
	if out.ShouldEscalateL3 {
		t.Fatalf("ReconcileL3 must clear ShouldEscalateL3, got %+v", out)
	}
	if out.TriageDisagreement {
		t.Fatalf("true_positive L3 must not leave disagreement, got %+v", out)
	}
}

func TestReconcileL3TruePositiveNeverBelowFloor(t *testing.T) {
	base := Decision{Verdict: VerdictConfirmedMalicious, Severity: "high", SeverityFloor: "critical", Reason: "floor"}
	rec := ReconciledDecision{Decision: base}
	out := ReconcileL3(rec, TriageSummary{Disposition: "true_positive", Severity: "low"})
	if out.Severity != "critical" {
		t.Fatalf("severity = %q, want critical floor", out.Severity)
	}
	if out.L3Confidence != 0 {
		t.Fatalf("L3Confidence = %v, want 0 when HasConfidence is false", out.L3Confidence)
	}
}

func TestReconcileL3LikelyBenignAgainstCriticalFloorKeepsDisagreement(t *testing.T) {
	base := Decision{Verdict: VerdictConfirmedMalicious, Severity: "critical", SeverityFloor: "critical", Reason: "floor"}
	rec := ReconciledDecision{Decision: base}
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.88, HasConfidence: true})
	if !out.TriageDisagreement {
		t.Fatalf("expected disagreement, got %+v", out)
	}
	if out.DisagreementReason != "L3 returned likely_benign against a high-confidence security floor" {
		t.Fatalf("disagreement reason = %q", out.DisagreementReason)
	}
	if out.Severity != "critical" {
		t.Fatalf("severity = %q, want critical floor preserved", out.Severity)
	}
	if out.L3Confidence != 0.88 {
		t.Fatalf("L3Confidence = %v, want 0.88", out.L3Confidence)
	}
}

func TestReconcileL3LikelyBenignWithStronglyBenignGuardianClearsDisagreement(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "high", SeverityFloor: "high", Reason: "guardian noisy",
		GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign",
		GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05,
		GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5,
	}
	rec := ReconciledDecision{Decision: base, TriageDisagreement: true, DisagreementReason: "stale"}
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info"})
	if out.TriageDisagreement {
		t.Fatalf("strongly benign guardian + L3 likely_benign must clear disagreement, got %+v", out)
	}
	if out.Severity != "high" {
		t.Fatalf("severity = %q, want preserved floor high", out.Severity)
	}
}

func TestReconcileL3DoesNotClaimBenignConsensusWhenL2Disagreed(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "high", SeverityFloor: "high", Reason: "rule hit",
		GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign",
		GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05,
		GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5,
	}
	rec := ReconcileTriage(base, TriageSummary{Disposition: "true_positive", Severity: "high", Confidence: 0.85, HasConfidence: true})
	if rec.L2Disposition != "true_positive" {
		t.Fatalf("L2Disposition = %q, want true_positive", rec.L2Disposition)
	}
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.90, HasConfidence: true})
	if strings.Contains(out.Reason, "guardian+l2+l3 benign consensus") {
		t.Fatalf("must not claim guardian+l2+l3 benign consensus when L2 returned true_positive; reason = %q", out.Reason)
	}
	if !strings.Contains(out.Reason, "resolved L2 true_positive") {
		t.Fatalf("expected honest L2 resolution note, got %q", out.Reason)
	}
	if out.TriageDisagreement {
		t.Fatalf("expected disagreement cleared after strongly-benign Guardian + L3 resolution, got %+v", out)
	}
}

func TestReconcileL3ClaimsBenignConsensusOnlyWhenAllThreeAgree(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "medium", SeverityFloor: "low", Reason: "noisy",
		GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign",
		GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05,
		GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5,
	}
	rec := ReconcileTriage(base, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.92, HasConfidence: true})
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.95, HasConfidence: true})
	if !strings.Contains(out.Reason, "guardian+l2+l3 benign consensus") {
		t.Fatalf("expected guardian+l2+l3 benign consensus when all three agreed, got %q", out.Reason)
	}
}

func TestReconcileTriageLowConfidenceBenignEscalates(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "medium", SeverityFloor: "medium",
		GuardianScored: true, GuardianMalicious: 0.45,
	}
	rec := ReconcileTriage(base, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.45, HasConfidence: true})
	if !rec.ShouldEscalateL3 {
		t.Fatalf("low-confidence L2 likely_benign on medium alert must escalate to L3, got %+v", rec)
	}
	if !strings.Contains(rec.Reason, "below 70% threshold") {
		t.Fatalf("expected confidence threshold explanation in reason, got %q", rec.Reason)
	}
}

func TestReconcileTriageLowConfidenceTPOnHighFloorEscalates(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "high", SeverityFloor: "high",
	}
	rec := ReconcileTriage(base, TriageSummary{Disposition: "true_positive", Severity: "high", Confidence: 0.50, HasConfidence: true})
	if !rec.ShouldEscalateL3 {
		t.Fatalf("low-confidence L2 true_positive on high alert must escalate to L3, got %+v", rec)
	}
	if !strings.Contains(rec.Reason, "below 60% verify threshold") {
		t.Fatalf("expected verify threshold explanation in reason, got %q", rec.Reason)
	}
}

func TestReconcileL3LowConfidenceAppendsUncertaintyMarker(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "medium", SeverityFloor: "low", Reason: "alert",
	}
	rec := ReconciledDecision{Decision: base, L2Disposition: "needs_review"}
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.40, HasConfidence: true})
	if !strings.Contains(out.Reason, "L3 low-confidence 40%") {
		t.Fatalf("expected L3 low-confidence uncertainty marker, got %q", out.Reason)
	}
}

func TestReconcileL3LowConfidenceBenignPreservesDisagreement(t *testing.T) {
	base := Decision{
		Verdict: VerdictSuspicious, Severity: "high", SeverityFloor: "high", Reason: "floor",
		GuardianScored: true, GuardianLensComplete: true, GuardianTactic: "benign",
		GuardianAligned: 0.9, GuardianRawMalicious: 0.05, GuardianInjected: 0.05,
		GuardianDataLeft: 0.05, GuardianSpecialistPeak: 0.1, GuardianSeverityScore: 0.5,
	}
	rec := ReconciledDecision{Decision: base, TriageDisagreement: true, DisagreementReason: "L2 hijack", L2Disposition: "likely_benign"}
	out := ReconcileL3(rec, TriageSummary{Disposition: "likely_benign", Severity: "info", Confidence: 0.40, HasConfidence: true})
	if !out.TriageDisagreement {
		t.Fatalf("low-confidence L3 benign must NOT clear TriageDisagreement, got %+v", out)
	}
	if strings.Contains(out.Reason, "benign consensus") {
		t.Fatalf("low-confidence L3 benign must NOT claim benign consensus, got %q", out.Reason)
	}
}
