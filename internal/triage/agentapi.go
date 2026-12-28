package triage

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
)

// AgentAPIRunner implements triage.Runner on top of the Perplexity Agent API
// (POST /v1/agent). It provides web-grounded L2/L3 security triage (checking
// live CVEs, npm/PyPI packages, MCP server reputations, and suspicious domains
// via web_search) as a clean Prong 1/Prong 2 swappable backend alongside local
// Muse Ember/Wonder using the same PERPLEXITY_API_KEY.
type AgentAPIRunner struct {
	Client   *agentapi.Client
	L2Effort string // defaults to "low"
	L3Effort string // defaults to "medium"
	Model    string // optional model override (empty uses effort default)
	Now      func() time.Time
}

// NewAgentAPIRunner constructs a Perplexity Agent API triage runner.
func NewAgentAPIRunner(cli *agentapi.Client) *AgentAPIRunner {
	return &AgentAPIRunner{
		Client:   cli,
		L2Effort: "low",
		L3Effort: "medium",
		Now:      func() time.Time { return time.Now().UTC() },
	}
}

func (r *AgentAPIRunner) RunL2(ctx context.Context, pkt Packet) (Report, error) {
	effort := r.L2Effort
	if effort == "" {
		effort = "low"
	}
	return r.runTier(ctx, pkt, "L2", effort, nil, "")
}

func (r *AgentAPIRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, disagreementReason string) (Report, error) {
	effort := r.L3Effort
	if effort == "" {
		effort = "medium"
	}
	return r.runTier(ctx, pkt, "L3", effort, l2, disagreementReason)
}

func (r *AgentAPIRunner) runTier(ctx context.Context, pkt Packet, tier, effort string, l2 *Report, disagreementReason string) (Report, error) {
	if r.Client == nil {
		return Report{}, fmt.Errorf("perplexity agent api client is nil")
	}
	prompt, _, err := BuildPrompt(pkt, tier, l2, disagreementReason)
	if err != nil {
		return Report{}, err
	}

	var schemaObj map[string]any
	if err := json.Unmarshal([]byte(OutputJSONSchema), &schemaObj); err != nil {
		return Report{}, fmt.Errorf("parse triage output schema: %w", err)
	}

	tools := []agentapi.Tool{{Type: "web_search"}}
	if tier == "L3" {
		tools = append(tools, agentapi.Tool{Type: "fetch_url"})
	}

	ans, err := r.Client.AskWebGrounded(ctx, agentapi.AskOptions{
		Question: prompt,
		Instructions: "You are Nightjar's web-grounded security triage analyst. Use web_search to verify unfamiliar packages, domains, CVEs, or MCP servers referenced in the pre-redacted dossier. Return ONLY a JSON object matching the schema with keys triage_disposition, severity, headline, summary, attack_narrative, affected_targets, recommended_actions, confidence. Write `headline` as a crisp 6-to-12-word plain-English title with no raw rule IDs or probability scores. Never include raw URLs or HTML in JSON string values; citations are captured automatically from search_results.",
		Effort: effort,
		Model:  r.Model,
		Tools:  tools,
		ResponseFormat: &agentapi.ResponseFormat{
			Type: "json_schema",
			JSONSchema: &agentapi.JSONSchema{
				Name:   "nightjar_triage_report",
				Schema: schemaObj,
			},
		},
	})
	if err != nil {
		return Report{}, err
	}

	rep, err := ParseStrictReport(ans.Answer)
	if err != nil {
		return Report{}, fmt.Errorf("parse agent api %s report: %w", tier, err)
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	rep.Tier = tier
	rep.Model = strings.TrimSpace(ans.Model)
	if rep.Model == "" {
		rep.Model = "perplexity-agent/" + effort
	}
	rep.CreatedAt = nowFn()
	for _, c := range ans.Citations {
		rep.Citations = append(rep.Citations, Citation{Title: c.Title, URL: c.URL})
	}
	return rep, nil
}
