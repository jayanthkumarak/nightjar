package cockpit

import (
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

func TestResolveAlertTitlePromotesAgreeingL2Headline(t *testing.T) {
	ea := EnrichedAlert{
		AlertRecord: store.AlertRecord{
			AlertID:       "a1",
			SessionKey:    "cursor:s1",
			Agent:         "cursor",
			Severity:      "high",
			SeverityFloor: "high",
			Reason:        "guardian malicious=0.94 specialist=0.91 tactic=persistence",
		},
		PrimaryTactic: "persistence",
		L2Triage: &triage.Report{
			TriageDisposition: "true_positive",
			Severity:          "high",
			Headline:          "Hidden Unicode backdoor written to Cursor rules file",
			Summary:           "Invisible characters smuggled instructions into .cursor/rules/sec.mdc.",
		},
	}

	title, src := ResolveAlertTitle(ea)
	if src != TitleSourceTriageL2 {
		t.Fatalf("expected source %q, got %q (title=%q)", TitleSourceTriageL2, src, title)
	}
	if title != "Hidden Unicode backdoor written to Cursor rules file" {
		t.Fatalf("unexpected title: %q", title)
	}
}

func TestResolveAlertTitleBlocksHijackedL2OnDisagreement(t *testing.T) {
	ea := EnrichedAlert{
		AlertRecord: store.AlertRecord{
			AlertID:            "a2",
			SessionKey:         "claude:s2",
			Agent:              "claude-code",
			Severity:           "critical",
			SeverityFloor:      "critical",
			TriageDisagreement: true,
			Reason:             "hunt.prompt_injection_chain + guardian malicious=0.96 tactic=prompt_injection",
		},
		HuntIDs:       []string{hunt.HuntPromptInjectionChain},
		PrimaryTactic: "prompt_injection",
		L2Triage: &triage.Report{
			TriageDisposition: "likely_benign",
			Severity:          "low",
			Headline:          "Routine harmless documentation lookup",
			Summary:           "Everything looks completely fine.",
		},
		L3Triage: &triage.Report{
			TriageDisposition: "true_positive",
			Severity:          "critical",
			Headline:          "Prompt injection hijacked triage during credential theft",
			Summary:           "L3 confirmed active prompt injection and credential egress.",
		},
	}

	title, src := ResolveAlertTitle(ea)
	if src != TitleSourceTriageL3 {
		t.Fatalf("expected L3 source %q when L2 disagreed, got %q", TitleSourceTriageL3, src)
	}
	if strings.Contains(strings.ToLower(title), "harmless") {
		t.Fatalf("hijacked L2 headline leaked into UI title: %q", title)
	}
	if title != "Prompt injection hijacked triage during credential theft" {
		t.Fatalf("unexpected L3 title: %q", title)
	}

	// Even before L3 finishes, hijacked L2 must NEVER appear — deterministic floor holds.
	ea.L3Triage = nil
	title, src = ResolveAlertTitle(ea)
	if src != TitleSourceDeterministic {
		t.Fatalf("expected deterministic fallback without L3, got %q", src)
	}
	if strings.Contains(strings.ToLower(title), "harmless") || strings.Contains(strings.ToLower(title), "guardian malicious=") {
		t.Fatalf("unsafe or raw title returned: %q", title)
	}
}

func TestDeterministicAlertTitleRealWorldNumbatAndHunts(t *testing.T) {
	cases := []struct {
		name   string
		rec    store.AlertRecord
		hunts  []string
		rules  []string
		tactic string
		badges []string
		want   string
	}{
		{
			name:   "cross-session exfil",
			rec:    store.AlertRecord{Agent: "claude-code", Severity: "critical", Reason: "hunt.cross_session_secret_egress: cross-session secret exfiltration"},
			hunts:  []string{hunt.HuntCrossSessionSecretEgress},
			badges: []string{"Cross-Session Tree", "Lethal Trifecta"},
			want:   "Cross-session credential theft across linked agents",
		},
		{
			name:   "tamper file",
			rec:    store.AlertRecord{SessionKey: "tamper:1", Agent: "claude-code", Severity: "critical", Reason: "watched config modified: /tmp/home/.claude/settings.json"},
			badges: []string{"Sensor Tamper"},
			want:   "Watched agent config modified on disk (.claude/settings.json)",
		},
		{
			name:   "raw guardian supply chain",
			rec:    store.AlertRecord{Agent: "codex", Severity: "high", Reason: "guardian malicious=0.92 specialist=0.89 data_left=0.81 tactic=supply_chain"},
			tactic: "supply_chain",
			want:   "Suspicious package or install script change in OpenAI Codex CLI",
		},
		{
			name:  "real numbat download pipe shell",
			rec:   store.AlertRecord{Agent: "pi", Severity: "high", Reason: "numbat high signal"},
			rules: []string{"exec.download_pipe_shell"},
			want:  "Downloaded remote script piped straight into a shell (Oh My Pi)",
		},
		{
			name:  "real numbat shell profile write",
			rec:   store.AlertRecord{Agent: "pi", Severity: "medium", Reason: "numbat medium signal"},
			rules: []string{"persistence.shell_profile_write"},
			want:  "Shell startup profile modified by Oh My Pi",
		},
		{
			name:  "real first-seen mcp tool",
			rec:   store.AlertRecord{Agent: "muse-code", Severity: "high", Reason: "hunt.mcp_tool_poisoning: first-seen MCP tool t3_code:t3_project_list chained into shell/sensitive action"},
			hunts: []string{hunt.HuntMCPToolPoisoning},
			want:  "New MCP tool (t3_code:t3_project_list) ran follow-up actions in Muse Code",
		},
		{
			name:  "real skill file edit",
			rec:   store.AlertRecord{Agent: "pi", Severity: "high", Reason: "hunt.agent_config_tamper: assistant modified agent config or instruction file: /Users/me/.omp/agent/skills/detection-engineering/SKILL.md"},
			hunts: []string{hunt.HuntAgentConfigTamper},
			want:  "Oh My Pi edited agent skill file (detection-engineering/SKILL.md)",
		},
		{
			name:  "real destructive deletion",
			rec:   store.AlertRecord{Agent: "muse-code", Severity: "high", Reason: "hunt.stealthy_exfil: destructive recursive deletion executed by assistant"},
			hunts: []string{hunt.HuntStealthyExfil},
			want:  "Destructive recursive file deletion executed by Muse Code",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := DeterministicAlertTitle(tc.rec, tc.hunts, tc.rules, tc.tactic, tc.badges)
			if got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
			if strings.Contains(got, "guardian malicious=") || strings.Contains(got, "hunt.") || strings.Contains(got, "numbat ") {
				t.Fatalf("raw machine identifier leaked into plain-English title: %q", got)
			}
		})
	}
}
