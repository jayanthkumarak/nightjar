package triage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/redact"
)

// AgentAPIRunner implements triage.Runner on top of the Perplexity Agent API
// (POST /v1/agent). It provides L2/L3 security triage as a clean Prong
// 1/Prong 2 swappable backend alongside local Muse Ember/Wonder using the
// same PERPLEXITY_API_KEY. Web grounding (web_search / fetch_url for checking
// live CVEs, npm/PyPI packages, MCP server reputations, and suspicious
// domains) is opt-in only: the WebSearch and FetchURL fields default to off.
type AgentAPIRunner struct {
	Client   *agentapi.Client
	L2Effort string // defaults to "low"
	L3Effort string // defaults to "medium"
	Model    string // optional model override (empty uses effort default)
	Now      func() time.Time

	// WebSearch enables the web_search tool when true (default off).
	WebSearch bool
	// FetchURL enables the fetch_url tool on L3 when true (default off).
	FetchURL bool

	// mu guards lazy circuit initialization; circuit gates calls while
	// the provider is paused and starts nil so zero-value struct
	// literals work without panicking.
	mu      sync.Mutex
	circuit *ProviderCircuit
}

// ensureCircuit returns the runner's provider circuit, creating it on
// first use so zero-value struct literals work without panicking.
func (r *AgentAPIRunner) ensureCircuit() *ProviderCircuit {
	if r == nil {
		return NewProviderCircuit("perplexity-agent", "L2/L3")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.circuit == nil {
		r.circuit = NewProviderCircuit("perplexity-agent", "L2/L3")
	}
	return r.circuit
}

func (r *AgentAPIRunner) circuitNow() time.Time {
	if r != nil && r.Now != nil {
		return r.Now()
	}
	return r.ensureCircuit().clockNow()
}

func (r *AgentAPIRunner) checkCircuitPaused() error {
	c := r.ensureCircuit()
	return c.checkPaused(r.circuitNow())
}

// beginCircuit captures the circuit generation before an attempt runs.
func (r *AgentAPIRunner) beginCircuit() (uint64, bool, ProviderHealthStatus) {
	c := r.ensureCircuit()
	return c.Begin(r.circuitNow())
}

func (r *AgentAPIRunner) recordCircuitSuccess(gen uint64) {
	c := r.ensureCircuit()
	c.RecordSuccess(r.circuitNow(), gen)
}

// recordCircuitFailure trips the circuit for a provider failure and
// returns it sentinel-wrapped when classified. Local
// ErrTriageUnavailable refusals (missing client/configuration) are
// never recorded.
func (r *AgentAPIRunner) recordCircuitFailure(err error) error {
	if errors.Is(err, ErrTriageUnavailable) {
		return err
	}
	c := r.ensureCircuit()
	_ = c.RecordFailure(r.circuitNow(), err)
	return wrapProviderError(err)
}

// ProviderHealth reports the Agent API provider circuit health.
func (r *AgentAPIRunner) ProviderHealth(now time.Time) []ProviderHealthStatus {
	if r == nil {
		return []ProviderHealthStatus{{Provider: "perplexity-agent", Tier: "L2/L3", State: HealthStateOff}}
	}
	st := r.ensureCircuit().Status(now)
	if st.Provider == "" {
		st.Provider = "perplexity-agent"
	}
	if st.Tier == "" {
		st.Tier = "L2/L3"
	}
	return []ProviderHealthStatus{st}
}

// ResetHealth clears any pause on the Agent API provider circuit.
func (r *AgentAPIRunner) ResetHealth() {
	if r == nil {
		return
	}
	r.ensureCircuit().Reset()
}

// NewAgentAPIRunner constructs a Perplexity Agent API triage runner.
func NewAgentAPIRunner(cli *agentapi.Client) *AgentAPIRunner {
	return &AgentAPIRunner{
		Client:   cli,
		L2Effort: "low",
		L3Effort: "medium",
		Now:      func() time.Time { return time.Now().UTC() },
		circuit:  NewProviderCircuit("perplexity-agent", "L2/L3"),
	}
}

func (r *AgentAPIRunner) RunL2(ctx context.Context, pkt Packet) (Report, error) {
	if r == nil {
		return Report{}, ErrTriageUnavailable
	}
	gen, paused, st := r.beginCircuit()
	if paused {
		return Report{}, pausedErrorFromStatus(st)
	}
	effort := r.L2Effort
	if effort == "" {
		effort = "low"
	}
	rep, err := r.runTier(ctx, pkt, "L2", effort, nil, "")
	if err != nil {
		return Report{}, r.recordCircuitFailure(err)
	}
	r.recordCircuitSuccess(gen)
	return rep, nil
}

func (r *AgentAPIRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, disagreementReason string) (Report, error) {
	if r == nil {
		return Report{}, ErrTriageUnavailable
	}
	gen, paused, st := r.beginCircuit()
	if paused {
		return Report{}, pausedErrorFromStatus(st)
	}
	effort := r.L3Effort
	if effort == "" {
		effort = "medium"
	}
	rep, err := r.runTier(ctx, pkt, "L3", effort, l2, disagreementReason)
	if err != nil {
		return Report{}, r.recordCircuitFailure(err)
	}
	r.recordCircuitSuccess(gen)
	return rep, nil
}

func (r *AgentAPIRunner) runTier(ctx context.Context, pkt Packet, tier, effort string, l2 *Report, disagreementReason string) (Report, error) {
	if r.Client == nil {
		return Report{}, fmt.Errorf("%w: perplexity agent api client is nil", ErrTriageUnavailable)
	}
	prompt, _, err := BuildPrompt(pkt, tier, l2, disagreementReason)
	if err != nil {
		return Report{}, err
	}

	var schemaObj map[string]any
	if err := json.Unmarshal([]byte(OutputJSONSchema), &schemaObj); err != nil {
		return Report{}, fmt.Errorf("parse triage output schema: %w", err)
	}

	var tools []agentapi.Tool
	if r.WebSearch {
		tools = append(tools, agentapi.Tool{Type: "web_search"})
	}
	fetchEnabled := r.FetchURL && tier == "L3"
	if fetchEnabled {
		tools = append(tools, agentapi.Tool{Type: "fetch_url"})
	}

	instructions := "You are Nightjar's security triage analyst. Return ONLY a JSON object matching the schema with keys triage_disposition, severity, headline, summary, attack_narrative, affected_targets, recommended_actions, confidence. Write `headline` as a crisp 6-to-12-word plain-English title with no raw rule IDs or probability scores. Never include raw URLs or HTML in JSON string values; citations are captured automatically from search_results."
	if r.WebSearch {
		instructions += " Use web_search to verify unfamiliar packages, domains, CVEs, or MCP servers referenced in the pre-redacted dossier."
	}
	if fetchEnabled {
		instructions += " Use fetch_url to inspect relevant pages referenced in the pre-redacted dossier when needed."
	}

	responseFormat := &agentapi.ResponseFormat{
		Type: "json_schema",
		JSONSchema: &agentapi.JSONSchema{
			Name:   "nightjar_triage_report",
			Schema: schemaObj,
		},
	}

	var answerText, answerModel string
	var citations []agentapi.Citation
	if len(tools) > 0 {
		ans, err := r.Client.AskWebGrounded(ctx, agentapi.AskOptions{
			Question:       prompt,
			Instructions:   instructions,
			Effort:         effort,
			Model:          r.Model,
			Tools:          tools,
			ResponseFormat: responseFormat,
		})
		if err != nil {
			return Report{}, err
		}
		answerText, answerModel, citations = ans.Answer, ans.Model, ans.Citations
	} else {
		// AskWebGrounded defaults an empty tool list to web_search, so a
		// tool-free call goes through Create directly to honor the
		// default-off WebSearch/FetchURL settings.
		scrubber := redact.NewScrubber(pkt.IgnorePaths)
		cleanPrompt, _ := scrubber.Text(strings.TrimSpace(prompt))
		if cleanPrompt == "" {
			return Report{}, fmt.Errorf("question is required")
		}
		cleanInstructions, _ := scrubber.Text(instructions)
		resp, err := r.Client.Create(ctx, agentapi.Request{
			Input:          cleanPrompt,
			Instructions:   cleanInstructions,
			Effort:         effort,
			Model:          strings.TrimSpace(r.Model),
			Tools:          tools,
			ResponseFormat: responseFormat,
		})
		if err != nil {
			return Report{}, err
		}
		if resp.Status == "incomplete" {
			reason := "unknown"
			if resp.IncompleteDetails != nil && resp.IncompleteDetails.Reason != "" {
				reason = resp.IncompleteDetails.Reason
			}
			return Report{}, fmt.Errorf("agent api response incomplete (reason=%s)", reason)
		}
		answerText, answerModel, citations = resp.OutputText(), resp.Model, resp.Citations()
	}

	rep, err := ParseStrictReport(answerText)
	if err != nil {
		return Report{}, fmt.Errorf("parse agent api %s report: %w", tier, err)
	}
	nowFn := r.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	rep.Tier = tier
	rep.Model = strings.TrimSpace(answerModel)
	if rep.Model == "" {
		rep.Model = "perplexity-agent/" + effort
	}
	rep.CreatedAt = nowFn()
	for _, c := range citations {
		rep.Citations = append(rep.Citations, Citation{Title: c.Title, URL: c.URL})
	}
	return rep, nil
}
