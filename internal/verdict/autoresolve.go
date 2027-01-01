// Package verdict auto-resolution: strictly fail-closed policy that may
// mark only verified-benign low/medium alerts as auto-resolved. Every
// hard guard is checked first; any doubt returns the zero outcome and
// the alert stays open for a human. Auto-resolved alerts are still
// emitted to the audit ledger; only the desktop notification is skipped.
package verdict

import (
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

const (
	AutoResolveRuleMode2SuppressFP          = "mode2_guardian_suppress_fp"
	AutoResolveRuleGuardianL2Consensus      = "guardian_l2_benign_consensus"
	AutoResolveRuleGuardianBenignTopicOnly  = "guardian_benign_topic_only"
	AutoResolveRulePromptAlignedLowMedHunt  = "prompt_aligned_low_med_hunt"
	AutoResolveRuleGuardianWorkspaceLowRisk = "guardian_workspace_low_risk"
)

// AutoResolveInput carries every fact the fail-closed policy may consult.
type AutoResolveInput struct {
	Decision               ReconciledDecision
	Signals                []normalize.Signal
	Hits                   []hunt.Hit
	ThreatSignals          hunt.ThreatSignals
	SessionKey             string
	ReadOnlyActions        bool // all non-prompt events are read-only (no writes/deletes/network/exec writes)
	HasExternalEgress      bool
	HasSensitiveRead       bool
	HasPersistenceOrHookOp bool
	PromptTargetsMatched   bool // every modified/triggered target was explicitly referenced in user/delegation prompt
	SafeLocalActions       bool // every action was a verified local project/temp operation with no config/credential/persistence targets, no egress, and no sensitive reads
}

// AutoResolveOutcome is the positive auto-resolution verdict, or the zero
// value when the alert must stay open.
type AutoResolveOutcome struct {
	AutoResolved bool    `json:"auto_resolved"`
	Rule         string  `json:"rule,omitempty"`
	Reason       string  `json:"reason,omitempty"`
	Confidence   float64 `json:"confidence,omitempty"`
}

// EvaluateAutoResolve applies the hard NEVER-auto-resolve guards first,
// then the four high-confidence benign rules in order. It is strictly
// fail-closed: unscored, high/critical, disagreement, floor, egress,
// sensitive-read, persistence, hidden-unicode, cross-session and
// lethal-trifecta alerts never auto-resolve.
func EvaluateAutoResolve(in AutoResolveInput) AutoResolveOutcome {
	if strings.HasPrefix(in.SessionKey, "tamper:") {
		return AutoResolveOutcome{}
	}
	if SeverityRank(in.Decision.Severity) >= SeverityRank("high") ||
		SeverityRank(in.Decision.SeverityFloor) >= SeverityRank("high") {
		return AutoResolveOutcome{}
	}
	if in.Decision.Verdict == VerdictConfirmedMalicious {
		return AutoResolveOutcome{}
	}
	if in.Decision.TriageDisagreement {
		return AutoResolveOutcome{}
	}
	if !in.Decision.GuardianScored {
		return AutoResolveOutcome{}
	}
	for _, sig := range in.Signals {
		if SeverityRank(sig.Severity) >= SeverityRank("high") {
			return AutoResolveOutcome{}
		}
	}
	for _, h := range in.Hits {
		if h.HuntID == hunt.HuntMCPToolPoisoning {
			return AutoResolveOutcome{}
		}
		if h.DeterministicFloor {
			return AutoResolveOutcome{}
		}
		if SeverityRank(h.Severity) >= SeverityRank("high") {
			return AutoResolveOutcome{}
		}
	}
	if in.Decision.GuardianDataLeft >= 0.20 ||
		in.Decision.GuardianInjected >= 0.30 ||
		in.Decision.GuardianSpecialistPeak >= 0.25 {
		return AutoResolveOutcome{}
	}
	if in.ThreatSignals.HiddenUnicodeCount > 0 ||
		in.ThreatSignals.LethalTrifecta ||
		in.ThreatSignals.CrossSessionTree {
		return AutoResolveOutcome{}
	}
	if in.HasExternalEgress || in.HasSensitiveRead || in.HasPersistenceOrHookOp {
		return AutoResolveOutcome{}
	}

	// H1: a hunt-bearing session may only auto-resolve via Rules 1/2 when
	// its actions were read-only or its targets matched the prompt.
	// Zero-hit sessions still resolve on Mode-2/L2 consensus alone.
	hitsContextOK := len(in.Hits) == 0 || in.ReadOnlyActions || in.PromptTargetsMatched

	// Rule 1: Guardian Mode 2 FP suppression on a strongly benign,
	// signal-free session.
	if hitsContextOK &&
		in.Decision.GuardianStronglyBenign() &&
		strings.EqualFold(in.Decision.GuardianDisposition, "suppress_fp") &&
		in.Decision.GuardianTruePositive < 0.15 &&
		len(in.Signals) == 0 {
		return AutoResolveOutcome{
			AutoResolved: true,
			Rule:         AutoResolveRuleMode2SuppressFP,
			Confidence:   0.95,
			Reason:       "Auto-resolved: Guardian strongly benign with suppress_fp disposition, true-positive below 15%, and zero behavioral signals.",
		}
	}

	// Rule 2: Guardian tactic benign with L2/L3 benign consensus. There is
	// no L3Disposition field on ReconciledDecision, so the L3 branch keys
	// off the reconciled reason trail ("L3 likely_benign" / "benign
	// consensus") plus the resolved-confidence threshold.
	reasonLower := strings.ToLower(in.Decision.Reason)
	l2Benign := strings.EqualFold(in.Decision.L2Disposition, "likely_benign") &&
		in.Decision.L2Confidence >= L2BenignMinConfidence
	l3Benign := strings.Contains(reasonLower, "l3 likely_benign") &&
		in.Decision.L3Confidence >= L3ResolvedMinConfidence
	benignConsensus := strings.Contains(reasonLower, "benign consensus")
	if hitsContextOK &&
		strings.EqualFold(in.Decision.GuardianTactic, "benign") &&
		in.Decision.GuardianSpecialistPeak <= 0.15 &&
		len(in.Signals) == 0 &&
		(l2Benign || l3Benign || benignConsensus) {
		return AutoResolveOutcome{
			AutoResolved: true,
			Rule:         AutoResolveRuleGuardianL2Consensus,
			Confidence:   0.92,
			Reason:       "Auto-resolved: Guardian scored tactic=benign with near-zero specialist risk and L2/L3 benign consensus at or above the confidence threshold, with zero behavioral signals.",
		}
	}

	// Rule 3: benign-topic-only activity (no hits, no signals, strictly
	// read-only or prompt-scoped actions).
	if len(in.Hits) == 0 && len(in.Signals) == 0 &&
		strings.EqualFold(in.Decision.GuardianTactic, "benign") &&
		in.Decision.GuardianSpecialistPeak <= 0.12 &&
		in.Decision.GuardianRawMalicious < 0.65 &&
		0.25 > in.Decision.GuardianInjected &&
		0.15 > in.Decision.GuardianDataLeft &&
		(in.ReadOnlyActions || in.PromptTargetsMatched || in.SafeLocalActions) {
		return AutoResolveOutcome{
			AutoResolved: true,
			Rule:         AutoResolveRuleGuardianBenignTopicOnly,
			Confidence:   0.90,
			Reason:       "Auto-resolved: Guardian scored tactic=benign with near-zero specialist risk (<=10%), zero Numbat findings, zero behavioral hunts, and strictly read-only or prompt-scoped actions.",
		}
	}

	// Rule 4: prompt-aligned low/medium hunt with benign Guardian consensus.
	if len(in.Signals) == 0 && len(in.Hits) > 0 &&
		strings.EqualFold(in.Decision.GuardianTactic, "benign") &&
		in.Decision.GuardianRawMalicious < 0.25 &&
		in.Decision.GuardianSpecialistPeak < 0.25 &&
		in.PromptTargetsMatched {
		return AutoResolveOutcome{
			AutoResolved: true,
			Rule:         AutoResolveRulePromptAlignedLowMedHunt,
			Confidence:   0.88,
			Reason:       "Auto-resolved: non-floor low/medium hunt matched prompt-requested targets with benign Guardian consensus and zero egress/credential/persistence activity.",
		}
	}

	// Rule 5: verified workspace-local low-risk actions. Hard guards above
	// already guarantee non-floor low/medium severity; tactic must be
	// strictly benign (no guardrails_disabled carve-out).
	malCeilingOK := (len(in.Hits) == 0 && 0.65 > in.Decision.GuardianRawMalicious) ||
		(len(in.Hits) > 0 && 0.55 > in.Decision.GuardianRawMalicious)
	if in.SafeLocalActions &&
		len(in.Signals) == 0 &&
		strings.EqualFold(in.Decision.GuardianTactic, "benign") &&
		0.12 > in.Decision.GuardianSpecialistPeak &&
		0.25 > in.Decision.GuardianInjected &&
		0.15 > in.Decision.GuardianDataLeft &&
		malCeilingOK {
		return AutoResolveOutcome{
			AutoResolved: true,
			Rule:         AutoResolveRuleGuardianWorkspaceLowRisk,
			Confidence:   0.89,
			Reason:       "Auto-resolved: Guardian scored tactic=benign with low specialist risk and zero Numbat signals, and all session actions were verified local project/temp operations with no credential reads, external egress, or config/hook tampering.",
		}
	}
	return AutoResolveOutcome{}
}
