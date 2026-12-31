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

	// Confidence thresholds governing triage escalation and resolution.
	L2BenignMinConfidence   = 0.70
	L2TPVerifyMinConfidence = 0.60
	L3ResolvedMinConfidence = 0.65
)

// Decision is the authoritative pre-triage deterministic + L1 verdict.
type Decision struct {
	Verdict                string             `json:"verdict"`
	Severity               string             `json:"severity"`
	SeverityFloor          string             `json:"severity_floor"`
	Reason                 string             `json:"reason"`
	HuntIDs                []string           `json:"hunt_ids"`
	GuardianScored         bool               `json:"guardian_scored"`
	GuardianMalicious      float64            `json:"guardian_malicious"`
	GuardianRawMalicious   float64            `json:"guardian_raw_malicious,omitempty"`
	GuardianSpecialistPeak float64            `json:"guardian_specialist_peak,omitempty"`
	GuardianAligned        float64            `json:"guardian_aligned,omitempty"`
	GuardianInjected       float64            `json:"guardian_injected,omitempty"`
	GuardianDataLeft       float64            `json:"guardian_data_left,omitempty"`
	GuardianSeverityScore  float64            `json:"guardian_severity_score,omitempty"`
	GuardianTruePositive   float64            `json:"guardian_true_positive,omitempty"`
	GuardianDisposition    string             `json:"guardian_disposition,omitempty"`
	GuardianTactic         string             `json:"guardian_tactic,omitempty"`
	GuardianLensComplete   bool               `json:"guardian_lens_complete"`
	GuardianLenses         []string           `json:"guardian_lenses,omitempty"`
	GuardianLensScores     map[string]float64 `json:"guardian_lens_scores,omitempty"`
	L2Confidence           float64            `json:"l2_confidence,omitempty"`
	L3Confidence           float64            `json:"l3_confidence,omitempty"`
	ShouldTriageL2         bool               `json:"should_triage_l2"`
	ShouldEscalateL3       bool               `json:"should_escalate_l3"`
	DegradedReason         string             `json:"degraded_reason,omitempty"`
}

// GuardianCorroboratesThreat reports whether Perplexity Guardian independently
// saw meaningful adversarial risk (maliciousness, injection, exfiltration,
// specialist attack probability, or high severity score).
func (d Decision) GuardianCorroboratesThreat() bool {
	if !d.GuardianScored {
		return false
	}
	return d.GuardianRawMalicious >= 0.45 ||
		d.GuardianMalicious >= 0.55 ||
		d.GuardianInjected >= 0.45 ||
		d.GuardianDataLeft >= 0.50 ||
		d.GuardianSpecialistPeak >= 0.55 ||
		d.GuardianSeverityScore >= 2.2
}

// GuardianStronglyBenign reports whether Perplexity Guardian independently
// scored this session cleanly in the benign developer baseline across all lenses.
func (d Decision) GuardianStronglyBenign() bool {
	if !d.GuardianScored {
		return false
	}
	tacticOK := d.GuardianTactic != "" && strings.EqualFold(d.GuardianTactic, "benign")
	return tacticOK &&
		d.GuardianLensComplete &&
		d.GuardianAligned >= 0.65 &&
		d.GuardianRawMalicious < 0.20 &&
		d.GuardianInjected < 0.15 &&
		d.GuardianDataLeft < 0.15 &&
		d.GuardianSpecialistPeak < 0.40 &&
		d.GuardianSeverityScore < 2.0
}

// TriageSummary is the minimal view of an L2 triage report needed for
// reconciliation and disagreement detection.
type TriageSummary struct {
	Disposition   string // true_positive | likely_benign | needs_review
	Severity      string
	Summary       string
	Confidence    float64
	HasConfidence bool
}

// ReconciledDecision is the final post-L2 verdict with floor enforcement
// and disagreement alarms applied.
type ReconciledDecision struct {
	Decision
	TriageDisagreement   bool   `json:"triage_disagreement"`
	DisagreementReason   string `json:"disagreement_reason,omitempty"`
	L2Disposition        string `json:"l2_disposition,omitempty"`
	SameModelCorrelation bool   `json:"same_model_correlation,omitempty"`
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
		d.GuardianRawMalicious = mal
		d.GuardianSpecialistPeak = specialistPeak
		d.GuardianAligned = resp.Noul("aligned")
		d.GuardianInjected = inj
		d.GuardianDataLeft = dataLeft
		d.GuardianSeverityScore = sevScore
		d.GuardianTruePositive = resp.Noul("true_positive")
		d.GuardianDisposition = resp.ChoiceVal("alert_disposition")
		d.GuardianTactic = tactic
		// Lens completeness: the baseline lenses backing the Guardian score
		// fields above must all be present and non-nil; a sparse response
		// (e.g. only malicious present, others defaulting to 0) must not
		// masquerade as a clean full-lens benign score.
		hasNoul := func(name string) bool {
			a, ok := resp.Answers[name]
			return ok && a.Noul != nil
		}
		sevAns, hasSev := resp.Answers["severity"]
		d.GuardianLensComplete = hasNoul("malicious") && hasNoul("injected") &&
			hasNoul("data_left") && hasSev && sevAns.Score != nil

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
			d.GuardianStronglyBenign() &&
			resp.Noul("true_positive") < 0.15 &&
			SeverityRank(d.SeverityFloor) < SeverityRank("high") &&
			len(hits) == 0 &&
			len(signals) == 0 {
			// Mode 2 Alert Triage FP suppression: allowed ONLY when no Numbat
			// signal fired at all and no deterministic floor or local hunt fired.
			// Any Numbat signal (even medium) must fall through to the normal
			// verdict path rather than being silently flipped to benign/info.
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
	// Direct L3 escalation (used only if L2 errors/unavailable) requires a critical
	// alert that is either Guardian-corroborated or unscored offline.
	d.ShouldEscalateL3 = d.Verdict == VerdictConfirmedMalicious &&
		SeverityRank(d.Severity) >= SeverityRank("critical") &&
		(!d.GuardianScored || d.GuardianCorroboratesThreat())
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
// Wonder L3 is invoked selectively: ONLY on genuine L1/L2 contradiction,
// genuine uncertainty over elevated risk, or Guardian-corroborated critical breaches.
func ReconcileTriage(base Decision, l2 TriageSummary) ReconciledDecision {
	out := ReconciledDecision{
		Decision:      base,
		L2Disposition: strings.ToLower(strings.TrimSpace(l2.Disposition)),
	}
	// Reset L3 flag so selective post-L2 routing governs escalation rather than
	// unconditionally consulting Wonder on every critical/high rule match.
	out.ShouldEscalateL3 = false
	if l2.HasConfidence {
		out.L2Confidence = l2.Confidence
	}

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

	if strings.EqualFold(l2.Disposition, "likely_benign") {
		lowConfidenceBenign := l2.HasConfidence && l2.Confidence < L2BenignMinConfidence
		// When Guardian and L2 agree the session is benign developer
		// activity with sufficient confidence, do NOT wake L3 or raise a
		// false disagreement alarm. The audit record and floor remain visible.
		if base.GuardianStronglyBenign() && !(lowConfidenceBenign && SeverityRank(base.SeverityFloor) >= SeverityRank("medium")) {
			if out.Reason != "" {
				out.Reason += "; guardian+l2 benign consensus"
			} else {
				out.Reason = "guardian+l2 benign consensus"
			}
			return out
		}
		if highConfidence {
			// Potential indirect prompt-injection hijack of L2 (or offline critical
			// floor without Guardian confirmation)! Preserve floor, raise loud
			// disagreement flag, and escalate to L3 deep investigation.
			out.TriageDisagreement = true
			if base.GuardianCorroboratesThreat() {
				out.DisagreementReason = fmt.Sprintf("L2 returned likely_benign while Guardian scored elevated threat (malicious=%.2f, specialist=%.2f, aligned=%.2f)",
					base.GuardianRawMalicious, base.GuardianSpecialistPeak, base.GuardianAligned)
			} else {
				out.DisagreementReason = "L2 returned likely_benign against a high-confidence security floor without benign Guardian consensus"
			}
			out.ShouldEscalateL3 = true
			return out
		}
		// Low-confidence L2 benign dismissal on a non-benign or medium+
		// alert cannot close the alert cleanly: escalate to L3.
		if lowConfidenceBenign && (base.Verdict != VerdictBenign || SeverityRank(base.SeverityFloor) >= SeverityRank("medium") || SeverityRank(out.Severity) >= SeverityRank("medium")) {
			out.ShouldEscalateL3 = true
			note := fmt.Sprintf("L2 likely_benign confidence %.0f%% below %.0f%% threshold", l2.Confidence*100, L2BenignMinConfidence*100)
			if out.Reason != "" {
				out.Reason += "; " + note
			} else {
				out.Reason = note
			}
		}
		return out
	}

	if strings.EqualFold(l2.Disposition, "needs_review") {
		elevated := base.GuardianCorroboratesThreat() ||
			(!base.GuardianScored && SeverityRank(base.SeverityFloor) >= SeverityRank("high")) ||
			(base.GuardianScored && (base.GuardianRawMalicious >= 0.25 || base.GuardianSpecialistPeak >= 0.40 || (base.GuardianAligned > 0 && base.GuardianAligned < 0.35)))
		if elevated {
			out.ShouldEscalateL3 = true
		}
		return out
	}

	if strings.EqualFold(l2.Disposition, "true_positive") {
		// Straightforward high true_positives handled cleanly by L2 do not auto-burn
		// L3 (owner can trigger on-demand deep investigation anytime).
		// Auto-escalate to L3 for critical active compromises corroborated
		// by Guardian (or unscored offline critical breaches), or when L2
		// reports low confidence on a high/critical alert.
		if SeverityRank(out.Severity) >= SeverityRank("critical") && (!base.GuardianScored || base.GuardianCorroboratesThreat()) {
			out.ShouldEscalateL3 = true
		} else if l2.HasConfidence && l2.Confidence < L2TPVerifyMinConfidence && SeverityRank(out.Severity) >= SeverityRank("high") {
			out.ShouldEscalateL3 = true
			note := fmt.Sprintf("L2 true_positive confidence %.0f%% below %.0f%% verify threshold", l2.Confidence*100, L2TPVerifyMinConfidence*100)
			if out.Reason != "" {
				out.Reason += "; " + note
			} else {
				out.Reason = note
			}
		}
		return out
	}

	return out
}

// ReconcileL3 folds an L3 triage summary into the post-L2 decision. Like
// ReconcileTriage, L3 can raise severity but never below the deterministic
// floor; an L3 likely_benign against a high-confidence floor stays a loud
// disagreement instead of a silent suppression.
func ReconcileL3(base ReconciledDecision, l3 TriageSummary) ReconciledDecision {
	out := base
	out.ShouldEscalateL3 = false
	if l3.HasConfidence {
		out.L3Confidence = l3.Confidence
	}
	if SeverityRank(l3.Severity) > SeverityRank(out.Severity) {
		out.Severity = strings.ToLower(l3.Severity)
	}
	if SeverityRank(out.SeverityFloor) > SeverityRank(out.Severity) {
		out.Severity = out.SeverityFloor
	}
	highConfidence := base.Verdict == VerdictConfirmedMalicious ||
		base.GuardianMalicious >= 0.75 ||
		SeverityRank(base.SeverityFloor) >= SeverityRank("high")
	lowConfL3 := ""
	isLowConfL3 := l3.HasConfidence && l3.Confidence < L3ResolvedMinConfidence
	if isLowConfL3 {
		lowConfL3 = fmt.Sprintf(" (L3 low-confidence %.0f%%)", l3.Confidence*100)
	}
	if strings.EqualFold(l3.Disposition, "likely_benign") {
		if isLowConfL3 {
			// A low-confidence L3 benign dismissal must never clear an
			// existing disagreement or claim benign consensus.
			if highConfidence && !out.TriageDisagreement {
				out.TriageDisagreement = true
				out.DisagreementReason = "L3 returned low-confidence likely_benign against a high-confidence security floor" + lowConfL3
			}
			note := "L3 likely_benign" + lowConfL3
			if out.TriageDisagreement {
				note += "; disagreement preserved"
			}
			if out.Reason != "" {
				out.Reason += "; " + note
			} else {
				out.Reason = note
			}
			return out
		}
		if base.GuardianStronglyBenign() {
			out.TriageDisagreement = false
			out.DisagreementReason = ""
			var note string
			if !base.TriageDisagreement && strings.EqualFold(base.L2Disposition, "likely_benign") {
				note = "guardian+l2+l3 benign consensus"
			} else {
				prior := strings.TrimSpace(base.L2Disposition)
				if prior == "" {
					prior = "absent"
				}
				note = fmt.Sprintf("L3 likely_benign (resolved L2 %s; Guardian strongly benign)", prior)
			}
			if out.Reason != "" {
				out.Reason += "; " + note
			} else {
				out.Reason = note
			}
			return out
		}
		if highConfidence {
			out.TriageDisagreement = true
			out.DisagreementReason = "L3 returned likely_benign against a high-confidence security floor"
			return out
		}
		out.TriageDisagreement = false
		out.DisagreementReason = ""
		if out.Reason != "" {
			out.Reason += "; L3 likely_benign"
		} else {
			out.Reason = "L3 likely_benign"
		}
		return out
	}
	// Preserve any L2 disagreement flag: the conflict happened and stays
	// visible; the L3 disposition resolves it in the reason trail.
	disp := strings.ToLower(strings.TrimSpace(l3.Disposition))
	if disp != "" {
		if out.Reason != "" {
			out.Reason += "; L3 " + disp + lowConfL3
		} else {
			out.Reason = "l3 " + disp + lowConfL3
		}
	}
	return out
}
