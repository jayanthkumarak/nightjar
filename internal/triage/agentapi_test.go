package triage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

func TestAgentAPIRunnerL2AndL3WithCitationsAndSanitization(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req map[string]any
		_ = json.NewDecoder(r.Body).Decode(&req)
		raw, _ := json.Marshal(req)
		if strings.Contains(string(raw), "AKIADEMO1234567890AB") {
			t.Errorf("raw secret leaked to Agent API triage request")
		}
		reportJSON := `{"triage_disposition":"true_positive","severity":"critical","summary":"Confirmed malicious postinstall exfil https://phish.evil.example","attack_narrative":"Agent installed rogue package.","affected_targets":["package.json"],"recommended_actions":["Rotate keys"],"confidence":0.94}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "resp_triage_1",
			"object": "response",
			"model":  "openai/gpt-6-luna",
			"status": "completed",
			"output": []map[string]any{
				{
					"type": "search_results",
					"results": []map[string]any{
						{"id": 1, "title": "npm Advisory", "url": "https://github.com/advisories/GHSA-demo"},
					},
				},
				{
					"type":   "message",
					"role":   "assistant",
					"status": "completed",
					"content": []map[string]any{
						{"type": "output_text", "text": reportJSON},
					},
				},
			},
		})
	}))
	defer srv.Close()

	runner := NewAgentAPIRunner(agentapi.NewClient(agentapi.Config{BaseURL: srv.URL, APIKey: "test-key"}))
	pkt := Packet{
		SessionKey: "ses_1",
		Agent:      "muse-code",
		Decision:   verdict.Decision{Verdict: verdict.VerdictConfirmedMalicious, SeverityFloor: "critical", GuardianMalicious: 0.94},
		EvidenceSlice: hunt.EvidenceSlice{
			Content: "AWS_ACCESS_KEY_ID=AKIADEMO1234567890AB npm install rogue-pkg",
		},
	}

	rep, err := runner.RunL2(context.Background(), pkt)
	if err != nil {
		t.Fatalf("RunL2 failed: %v", err)
	}
	if rep.TriageDisposition != "true_positive" || rep.Tier != "L2" {
		t.Fatalf("unexpected L2 report: %+v", rep)
	}
	if strings.Contains(rep.Summary, "https://phish.evil.example") {
		t.Fatalf("expected ParseStrictReport sanitizer to strip raw URLs from LLM text")
	}
	if len(rep.Citations) != 1 || rep.Citations[0].URL != "https://github.com/advisories/GHSA-demo" {
		t.Fatalf("expected verified search_results citation preserved, got %+v", rep.Citations)
	}
}
