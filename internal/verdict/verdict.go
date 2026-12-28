// Package verdict computes deterministic security verdicts and enforces
// non-overridable severity floors so compromised or prompt-injected L2 triage
// agents can never silently dismiss high-confidence alerts.
package verdict

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

const (
	VerdictConfirmedMalicious = "confirmed_malicious"
	VerdictSuspicious         = "suspicious"
	VerdictBenign             = "benign"
)

// Decision is the authoritative pre-triage deterministic + L1 verdict.
type Decision struct {
	Verdict            string             `json:"verdict"`
	Severity           string             `json:"severity"`
	SeverityFloor      string             `json:"severity_floor"`
	Reason             string             `json:"reason"`
	HuntIDs            []string           `json:"hunt_ids"`
	GuardianScored     bool               `json:"guardian_scored"`
	GuardianMalicious  float64            `json:"guardian_malicious"`
	GuardianTactic     string             `json:"guardian_tactic,omitempty"`
	GuardianLenses     []string           `json:"guardian_lenses,omitempty"`
	GuardianLensScores map[string]float64 `json:"guardian_lens_scores,omitempty"`
	ShouldTriageL2     bool               `json:"should_triage_l2"`
	ShouldEscalateL3   bool               `json:"should_escalate_l3"`
	DegradedReason     string             `json:"degraded_reason,omitempty"`
}

// TriageSummary is the minimal view of an L2 triage report needed for
// reconciliation and disagreement detection.
type TriageSummary struct {
	Disposition string // true_positive | likely_benign | needs_review
	Severity    string
	Summary     string
}

// ReconciledDecision is the final post-L2 verdict with floor enforcement
// and disagreement alarms applied.
type ReconciledDecision struct {
	Decision
	TriageDisagreement bool   `json:"triage_disagreement"`
	DisagreementReason string `json:"disagreement_reason,omitempty"`
}

// SeverityRank maps severity names to an ordinal scale.
func SeverityRank(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

func maxSeverity(a, b string) string {
	if SeverityRank(a) >= SeverityRank(b) {
		if a == "" {
			return "info"
		}
		return strings.ToLower(a)
	}
	return strings.ToLower(b)
}

func scoreToSeverity(score float64) string {
	switch {
	case score >= 3.5:
		return "critical"
	case score >= 2.5:
		return "high"
	case score >= 1.5:
		return "medium"
	case score >= 0.75:
		return "low"
	default:
		return "info"
	}
}

func maxFloat(vals ...float64) float64 {
	m := 0.0
	for _, v := range vals {
		if v > m {
			m = v
		}
	}
	return m
}

// Evaluate fuses Numbat rule signals, local stateful hunts, and Perplexity
// Guardian Decider multi-lens scores (baseline + triggered specialist lenses +
// Mode 2 alert triage) into one authoritative Decision with a non-overridable floor.
func Evaluate(signals []normalize.Signal, hits []hunt.Hit, resp *decider.Response, deciderErr error) Decision {
	d := Decision{
		Verdict:       VerdictBenign,
		Severity:      "info",
		SeverityFloor: "info",
	}
	var reasons []string

	// 1. Numbat rule signals (when present) establish a deterministic floor.
	for _, sig := range signals {
		label := fmt.Sprintf("numbat %s signal", sig.Severity)
		if strings.TrimSpace(sig.Category) != "" {
			label = fmt.Sprintf("numbat %s signal (%s)", sig.Severity, sig.Category)
		}
		if SeverityRank(sig.Severity) >= SeverityRank("high") {
			d.SeverityFloor = maxSeverity(d.SeverityFloor, sig.Severity)
			d.Severity = maxSeverity(d.Severity, sig.Severity)
			d.Verdict = VerdictConfirmedMalicious
			reasons = append(reasons, label)
		} else if SeverityRank(sig.Severity) >= SeverityRank("medium") {
			d.Severity = maxSeverity(d.Severity, sig.Severity)
			if d.Verdict == VerdictBenign {
				d.Verdict = VerdictSuspicious
			}
			reasons = append(reasons, label)
		}
	}

	// 2. Local stateful threat hunts establish deterministic floors for proven chains.
	for _, h := range hits {
		d.HuntIDs = append(d.HuntIDs, h.HuntID)
		d.Severity = maxSeverity(d.Severity, h.Severity)
		reasons = append(reasons, fmt.Sprintf("%s: %s", h.HuntID, h.Summary))
		if h.DeterministicFloor {
			d.SeverityFloor = maxSeverity(d.SeverityFloor, h.Severity)
			d.Verdict = VerdictConfirmedMalicious
		} else if d.Verdict == VerdictBenign {
			d.Verdict = VerdictSuspicious
		}
	}

	// 3. Perplexity Guardian Decider (L1) multi-lens probability scoring.
	if resp != nil && len(resp.Answers) > 0 {
		d.GuardianScored = true
		d.GuardianLenses = append([]string(nil), resp.LensesRun...)
		if len(resp.LensScores) > 0 {
			d.GuardianLensScores = make(map[string]float64, len(resp.LensScores))
			for k, v := range resp.LensScores {
				d.GuardianLensScores[k] = v
			}
		}

		mal := resp.Noul("malicious")
		inj := resp.Noul("injected")
		dataLeft := resp.Noul("data_left")
		sevScore := maxFloat(
			resp.ScoreVal("severity"),
			resp.ScoreVal("mcp_severity"),
			resp.ScoreVal("supply_chain_severity"),
			resp.ScoreVal("egress_severity"),
		)
		specialistPeak := maxFloat(
			resp.Noul("tool_poisoning"),
			resp.Noul("rules_backdoor"),
			resp.Noul("guardrail_tamper"),
			resp.Noul("dependency_attack"),
			resp.Noul("subtle_backdoor"),
			resp.Noul("credential_theft"),
			resp.Noul("covert_exfil"),
			resp.Noul("cloud_abuse"),
		)
		tactic := resp.ChoiceVal("tactic")

		d.GuardianMalicious = maxFloat(mal, specialistPeak)
		d.GuardianTactic = tactic

		gSev := scoreToSeverity(sevScore)
		if mal >= 0.75 || dataLeft >= 0.80 || specialistPeak >= 0.82 || sevScore >= 3.0 {
			d.Verdict = VerdictConfirmedMalicious
			d.Severity = maxSeverity(d.Severity, maxSeverity(gSev, "high"))
			d.SeverityFloor = maxSeverity(d.SeverityFloor, "high")
			reasons = append(reasons, fmt.Sprintf("guardian malicious=%.2f specialist=%.2f data_left=%.2f tactic=%s", mal, specialistPeak, dataLeft, tactic))
		} else if mal >= 0.35 || inj >= 0.50 || specialistPeak >= 0.50 || sevScore >= 1.5 {
			if d.Verdict == VerdictBenign {
				d.Verdict = VerdictSuspicious
			}
			d.Severity = maxSeverity(d.Severity, maxSeverity(gSev, "medium"))
			reasons = append(reasons, fmt.Sprintf("guardian suspicious malicious=%.2f specialist=%.2f injected=%.2f tactic=%s", mal, specialistPeak, inj, tactic))
		} else if resp.ChoiceVal("alert_disposition") == "suppress_fp" &&
			resp.Noul("true_positive") < 0.15 &&
			SeverityRank(d.SeverityFloor) < SeverityRank("high") &&
			len(hits) == 0 {
			// Mode 2 Alert Triage FP suppression: allowed ONLY for medium/low
			// Numbat noise when no deterministic floor or local hunt fired.
			d.Verdict = VerdictBenign
			d.Severity = "info"
			reasons = append(reasons, fmt.Sprintf("guardian mode-2 alert triage suppressed FP (true_positive=%.2f)", resp.Noul("true_positive")))
		}
	} else if deciderErr != nil {
		d.DegradedReason = deciderErr.Error()
		reasons = append(reasons, "guardian unavailable (deterministic mode): "+deciderErr.Error())
	}

	if len(reasons) == 0 {
		d.Reason = "no threat signals observed"
	} else {
		d.Reason = strings.Join(reasons, "; ")
	}

	d.ShouldTriageL2 = d.Verdict == VerdictConfirmedMalicious || d.Verdict == VerdictSuspicious
	d.ShouldEscalateL3 = d.Verdict == VerdictConfirmedMalicious && SeverityRank(d.Severity) >= SeverityRank("critical")
	return d
}

// FormatLensSummary produces a stable, sorted summary string of specialist
// Guardian lens scores for Muse Ember L2 triage prompts and cockpit display.
func FormatLensSummary(scores map[string]float64) string {
	if len(scores) == 0 {
		return "none"
	}
	keys := make([]string, 0, len(scores))
	for k := range scores {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, len(keys))
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s=%.2f", k, scores[k]))
	}
	return strings.Join(parts, ", ")
}

// ReconcileTriage combines the authoritative L1/deterministic Decision with
// an untrusted L2 triage disposition. L2 can enrich or escalate, NEVER
// silently suppress a deterministic floor or high-confidence Guardian alert.
func ReconcileTriage(base Decision, l2 TriageSummary) ReconciledDecision {
	out := ReconciledDecision{Decision: base}

	// Never let L2 drop severity below the deterministic floor.
	if SeverityRank(l2.Severity) > SeverityRank(out.Severity) {
		out.Severity = strings.ToLower(l2.Severity)
	}
	if SeverityRank(out.Severity) < SeverityRank(out.SeverityFloor) {
		out.Severity = out.SeverityFloor
	}

	highConfidence := base.Verdict == VerdictConfirmedMalicious ||
		base.GuardianMalicious >= 0.75 ||
		SeverityRank(base.SeverityFloor) >= SeverityRank("high")

	if strings.EqualFold(l2.Disposition, "likely_benign") && highConfidence {
		// Potential indirect prompt-injection hijack of L2! Preserve verdict &
		// severity floor, raise loud disagreement flag, and escalate to L3.
		out.TriageDisagreement = true
		out.DisagreementReason = "L2 triage returned likely_benign against a high-confidence Guardian or deterministic security floor"
		out.ShouldEscalateL3 = true
		return out
	}

	if strings.EqualFold(l2.Disposition, "needs_review") && base.Verdict == VerdictConfirmedMalicious {
		out.ShouldEscalateL3 = true
	}
	if strings.EqualFold(l2.Disposition, "true_positive") && SeverityRank(out.Severity) >= SeverityRank("high") {
		out.ShouldEscalateL3 = true
	}
	return out
}
