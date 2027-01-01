package verdict

import (
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// stronglyBenignDecision is a Guardian-scored, benign-tactic decision
// satisfying GuardianStronglyBenign at low/medium severity.
func stronglyBenignDecision() ReconciledDecision {
	return ReconciledDecision{Decision: Decision{
		Verdict:                VerdictSuspicious,
		Severity:               "medium",
		SeverityFloor:          "low",
		Reason:                 "guardian suspicious",
		GuardianScored:         true,
		GuardianRawMalicious:   0.08,
		GuardianSpecialistPeak: 0.08,
		GuardianAligned:        0.90,
		GuardianInjected:       0.05,
		GuardianDataLeft:       0.05,
		GuardianSeverityScore:  0.5,
		GuardianTruePositive:   0.10,
		GuardianDisposition:    "suppress_fp",
		GuardianTactic:         "benign",
		GuardianLensComplete:   true,
	}}
}

func autoResolveBase() AutoResolveInput {
	return AutoResolveInput{
		Decision:        stronglyBenignDecision(),
		SessionKey:      "dev1:ses1",
		ReadOnlyActions: true,
	}
}

func TestEvaluateAutoResolveRules(t *testing.T) {
	t.Run("mode2 suppress_fp", func(t *testing.T) {
		out := EvaluateAutoResolve(autoResolveBase())
		if !out.AutoResolved || out.Rule != AutoResolveRuleMode2SuppressFP || out.Confidence != 0.95 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("guardian l2 consensus", func(t *testing.T) {
		in := autoResolveBase()
		in.Decision.GuardianDisposition = "escalate"
		in.Decision.L2Disposition = "likely_benign"
		in.Decision.L2Confidence = 0.85
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianL2Consensus || out.Confidence != 0.92 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("guardian l3 consensus via reason", func(t *testing.T) {
		in := autoResolveBase()
		in.Decision.GuardianDisposition = "escalate"
		in.Decision.Reason = "guardian suspicious; L3 likely_benign"
		in.Decision.L3Confidence = 0.80
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianL2Consensus {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("benign topic only", func(t *testing.T) {
		in := autoResolveBase()
		in.Decision.GuardianDisposition = "escalate"
		in.Decision.GuardianRawMalicious = 0.30
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianBenignTopicOnly || out.Confidence != 0.90 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("prompt aligned low med hunt", func(t *testing.T) {
		in := autoResolveBase()
		in.Decision.GuardianDisposition = "escalate"
		in.Decision.GuardianTactic = "benign"
		in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "low"}}
		in.PromptTargetsMatched = true
		in.ReadOnlyActions = false
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRulePromptAlignedLowMedHunt || out.Confidence != 0.88 {
			t.Fatalf("out = %+v", out)
		}
	})
}

// TestEvaluateAutoResolveHardGuards verifies every NEVER-auto-resolve
// guard blocks even an otherwise rule-1-qualifying benign decision.
func TestEvaluateAutoResolveHardGuards(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(in *AutoResolveInput)
	}{
		{"tamper session", func(in *AutoResolveInput) { in.SessionKey = "tamper:drift:/x" }},
		{"high severity", func(in *AutoResolveInput) { in.Decision.Severity = "high" }},
		{"high floor", func(in *AutoResolveInput) { in.Decision.SeverityFloor = "high" }},
		{"critical severity", func(in *AutoResolveInput) { in.Decision.Severity = "critical" }},
		{"confirmed malicious", func(in *AutoResolveInput) { in.Decision.Verdict = VerdictConfirmedMalicious }},
		{"disagreement", func(in *AutoResolveInput) { in.Decision.TriageDisagreement = true }},
		{"unscored", func(in *AutoResolveInput) { in.Decision.GuardianScored = false }},
		{"high signal", func(in *AutoResolveInput) {
			in.Signals = []normalize.Signal{{Severity: "high"}}
		}},
		{"deterministic floor hit", func(in *AutoResolveInput) {
			in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "low", DeterministicFloor: true}}
		}},
		{"high non-floor hit", func(in *AutoResolveInput) {
			in.Hits = []hunt.Hit{{HuntID: "cloud_token_theft", Severity: "high"}}
		}},
		{"critical non-floor hit", func(in *AutoResolveInput) {
			in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "critical"}}
		}},
		{"data left at threshold", func(in *AutoResolveInput) { in.Decision.GuardianDataLeft = 0.20 }},
		{"injected at threshold", func(in *AutoResolveInput) { in.Decision.GuardianInjected = 0.30 }},
		{"specialist peak at threshold", func(in *AutoResolveInput) { in.Decision.GuardianSpecialistPeak = 0.25 }},
		{"hidden unicode", func(in *AutoResolveInput) { in.ThreatSignals.HiddenUnicodeCount = 3 }},
		{"lethal trifecta", func(in *AutoResolveInput) { in.ThreatSignals.LethalTrifecta = true }},
		{"cross session", func(in *AutoResolveInput) { in.ThreatSignals.CrossSessionTree = true }},
		{"external egress", func(in *AutoResolveInput) { in.HasExternalEgress = true }},
		{"sensitive read", func(in *AutoResolveInput) { in.HasSensitiveRead = true }},
		{"persistence op", func(in *AutoResolveInput) { in.HasPersistenceOrHookOp = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := autoResolveBase()
			tc.mutate(&in)
			if out := EvaluateAutoResolve(in); out.AutoResolved || out.Rule != "" || out.Confidence != 0 {
				t.Fatalf("guard %q failed to block: %+v", tc.name, out)
			}
		})
	}
}

// TestEvaluateAutoResolveHighHitBlocksPromptAlignedRule covers M5: a
// high-severity non-floor hit blocks auto-resolution even when the
// reconciled decision severity was lowered and targets matched.
func TestEvaluateAutoResolveHighHitBlocksPromptAlignedRule(t *testing.T) {
	in := autoResolveBase()
	in.Decision.GuardianDisposition = "escalate"
	in.Hits = []hunt.Hit{{HuntID: "cloud_token_theft", Severity: "high"}}
	in.PromptTargetsMatched = true
	in.ReadOnlyActions = false
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("high hit auto-resolved via prompt-aligned rule: %+v", out)
	}
	in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "medium"}}
	if out := EvaluateAutoResolve(in); !out.AutoResolved {
		t.Fatalf("medium hit with prompt match did not auto-resolve: %+v", out)
	}
}

// TestEvaluateAutoResolveNearMisses verifies rule thresholds are strict:
// just-over values fall through to the zero outcome.
func TestEvaluateAutoResolveNearMisses(t *testing.T) {
	in := autoResolveBase()
	in.Decision.GuardianDisposition = "escalate"
	in.Decision.GuardianSpecialistPeak = 0.20 // >0.10 rule-3, <0.25 guard
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("peak 0.20 without consensus auto-resolved: %+v", out)
	}
	in = autoResolveBase()
	in.Decision.GuardianDisposition = "escalate"
	in.Decision.L2Disposition = "likely_benign"
	in.Decision.L2Confidence = 0.50 // below L2BenignMinConfidence
	in.Decision.GuardianSpecialistPeak = 0.20
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("low L2 confidence auto-resolved: %+v", out)
	}
	in = autoResolveBase()
	in.Decision.GuardianDisposition = "escalate"
	in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "low"}}
	in.PromptTargetsMatched = false
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("unmatched hunt auto-resolved: %+v", out)
	}
}

// TestEvaluateAutoResolveHuntBearingRulesRequireContext verifies H1:
// Rules 1 and 2 do not auto-resolve a hunt-bearing session unless the
// actions were read-only or the targets matched the prompt, while
// zero-hit sessions still resolve on consensus alone.
func TestEvaluateAutoResolveHuntBearingRulesRequireContext(t *testing.T) {
	hit := []hunt.Hit{{HuntID: "hunt.x", Severity: "low"}}
	in := autoResolveBase()
	in.Hits = hit
	in.ReadOnlyActions = false
	in.PromptTargetsMatched = false
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("rule1 hunt-bearing without context auto-resolved: %+v", out)
	}
	in.PromptTargetsMatched = true
	if out := EvaluateAutoResolve(in); !out.AutoResolved || out.Rule != AutoResolveRuleMode2SuppressFP {
		t.Fatalf("rule1 hunt-bearing with prompt match = %+v", out)
	}
	in.PromptTargetsMatched = false
	in.ReadOnlyActions = true
	if out := EvaluateAutoResolve(in); !out.AutoResolved || out.Rule != AutoResolveRuleMode2SuppressFP {
		t.Fatalf("rule1 hunt-bearing read-only = %+v", out)
	}
	in2 := autoResolveBase()
	in2.Decision.GuardianDisposition = "escalate"
	in2.Decision.L2Disposition = "likely_benign"
	in2.Decision.L2Confidence = 0.85
	in2.Hits = hit
	in2.ReadOnlyActions = false
	in2.PromptTargetsMatched = false
	if out := EvaluateAutoResolve(in2); out.AutoResolved {
		t.Fatalf("rule2 hunt-bearing without context auto-resolved: %+v", out)
	}
	in2.PromptTargetsMatched = true
	if out := EvaluateAutoResolve(in2); !out.AutoResolved || out.Rule != AutoResolveRuleGuardianL2Consensus {
		t.Fatalf("rule2 hunt-bearing with prompt match = %+v", out)
	}
	in3 := autoResolveBase()
	in3.ReadOnlyActions = false
	in3.PromptTargetsMatched = false
	if out := EvaluateAutoResolve(in3); !out.AutoResolved || out.Rule != AutoResolveRuleMode2SuppressFP {
		t.Fatalf("zero-hit without context should resolve via rule1: %+v", out)
	}
}

// TestEvaluateAutoResolveMCPToolPoisoningNeverResolves covers N8: a
// HuntMCPToolPoisoning hit hard-blocks auto-resolution at any
// severity, even when prompt/read-only context would otherwise make
// Rules 1 or 4 fire.
func TestEvaluateAutoResolveMCPToolPoisoningNeverResolves(t *testing.T) {
	in := autoResolveBase()
	in.Hits = []hunt.Hit{{HuntID: hunt.HuntMCPToolPoisoning, Severity: "medium"}}
	in.ReadOnlyActions = false
	in.PromptTargetsMatched = true
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("MCP tool poisoning auto-resolved via prompt context: %+v", out)
	}
	in.Hits[0].Severity = "low"
	in.ReadOnlyActions = true
	in.PromptTargetsMatched = false
	if out := EvaluateAutoResolve(in); out.AutoResolved {
		t.Fatalf("low-severity MCP tool poisoning auto-resolved: %+v", out)
	}
	in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "medium"}}
	in.ReadOnlyActions = false
	in.PromptTargetsMatched = true
	if out := EvaluateAutoResolve(in); !out.AutoResolved {
		t.Fatalf("non-poisoning medium hit with prompt match should resolve: %+v", out)
	}
}

// TestEvaluateAutoResolveRule5WorkspaceLowRisk covers Neon Amendment 4
// Rule 5 (guardian_workspace_low_risk) and the Rule 3 SafeLocalActions
// widening with its tightened injected/data-left ceilings.
func TestEvaluateAutoResolveRule5WorkspaceLowRisk(t *testing.T) {
	base := func() AutoResolveInput {
		in := autoResolveBase()
		in.Decision.GuardianDisposition = "escalate"
		in.Decision.GuardianRawMalicious = 0.50
		in.Decision.GuardianSpecialistPeak = 0.03
		in.Decision.GuardianInjected = 0.10
		in.Decision.GuardianDataLeft = 0.08
		in.ReadOnlyActions = false
		in.PromptTargetsMatched = false
		in.SafeLocalActions = true
		in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "medium"}}
		return in
	}
	t.Run("fires with non-floor hit below ceiling", func(t *testing.T) {
		out := EvaluateAutoResolve(base())
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianWorkspaceLowRisk || out.Confidence != 0.89 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("rejects guardrails_disabled tactic strictly", func(t *testing.T) {
		in := base()
		in.Decision.GuardianTactic = "guardrails_disabled"
		in.Decision.GuardianSpecialistPeak = 0.0
		in.Decision.GuardianRawMalicious = 0.10
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("guardrails_disabled tactic auto-resolved: %+v", out)
		}
	})
	t.Run("non-floor hits require mal below 0.55", func(t *testing.T) {
		in := base()
		in.Decision.GuardianRawMalicious = 0.60
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("mal 0.60 with hit auto-resolved: %+v", out)
		}
	})
	t.Run("zero hits safe-local mal 0.60 rejected (strict 0.55 ceiling)", func(t *testing.T) {
		in := base()
		in.Hits = nil
		in.Decision.GuardianRawMalicious = 0.60
		in.Decision.GuardianSpecialistPeak = 0.11
		in.Decision.GuardianInjected = 0.24
		in.Decision.GuardianDataLeft = 0.14
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("safe-local mal 0.60 with zero hits must not auto-resolve: %+v", out)
		}
	})
	t.Run("zero hits safe-local mal 0.55 boundary rejected", func(t *testing.T) {
		in := base()
		in.Hits = nil
		in.Decision.GuardianRawMalicious = 0.55
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("safe-local mal 0.55 must not auto-resolve: %+v", out)
		}
	})
	t.Run("zero hits safe-local mal 0.54 allowed via rule 5", func(t *testing.T) {
		in := base()
		in.Hits = nil
		in.Decision.GuardianRawMalicious = 0.54
		in.Decision.GuardianSpecialistPeak = 0.11
		in.Decision.GuardianInjected = 0.24
		in.Decision.GuardianDataLeft = 0.14
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianWorkspaceLowRisk || out.Confidence != 0.89 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("zero hits read-only mal 0.60 allowed via rule 3", func(t *testing.T) {
		in := base()
		in.Hits = nil
		in.ReadOnlyActions = true
		in.SafeLocalActions = false
		in.Decision.GuardianRawMalicious = 0.60
		in.Decision.GuardianSpecialistPeak = 0.11
		in.Decision.GuardianInjected = 0.24
		in.Decision.GuardianDataLeft = 0.14
		out := EvaluateAutoResolve(in)
		if !out.AutoResolved || out.Rule != AutoResolveRuleGuardianBenignTopicOnly || out.Confidence != 0.90 {
			t.Fatalf("out = %+v", out)
		}
	})
	t.Run("rule 3 rejects injected above ceiling", func(t *testing.T) {
		in := base()
		in.Hits = nil
		in.ReadOnlyActions = true
		in.Decision.GuardianRawMalicious = 0.60
		in.Decision.GuardianSpecialistPeak = 0.11
		in.Decision.GuardianInjected = 0.26
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("injected 0.26 auto-resolved: %+v", out)
		}
	})
	t.Run("rejects deterministic floor hit", func(t *testing.T) {
		in := base()
		in.Hits = []hunt.Hit{{HuntID: "hunt.x", Severity: "low", DeterministicFloor: true}}
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("floor hit auto-resolved: %+v", out)
		}
	})
	t.Run("rejects MCP tool poisoning hit", func(t *testing.T) {
		in := base()
		in.Hits = []hunt.Hit{{HuntID: hunt.HuntMCPToolPoisoning, Severity: "low"}}
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("MCP poisoning hit auto-resolved: %+v", out)
		}
	})
	t.Run("rejects triage disagreement", func(t *testing.T) {
		in := base()
		in.Decision.TriageDisagreement = true
		if out := EvaluateAutoResolve(in); out.AutoResolved {
			t.Fatalf("triage disagreement auto-resolved: %+v", out)
		}
	})
}
