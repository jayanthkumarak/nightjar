package triage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

// capturedAgentRequest records the tool selection and instructions a test
// server observed on one Agent API request.
type capturedAgentRequest struct {
	toolTypes    []string
	instructions string
}

// decodeCapturedAgentRequest extracts tool types and instructions from a raw
// Agent API request body captured by a test server.
func decodeCapturedAgentRequest(rawBody []byte) capturedAgentRequest {
	var req struct {
		Tools []struct {
			Type string `json:"type"`
		} `json:"tools"`
		Instructions string `json:"instructions"`
	}
	_ = json.Unmarshal(rawBody, &req)
	captured := capturedAgentRequest{instructions: req.Instructions}
	for _, tool := range req.Tools {
		captured.toolTypes = append(captured.toolTypes, tool.Type)
	}
	return captured
}

func TestAgentAPIRunnerL2AndL3WithCitationsAndSanitization(t *testing.T) {
	var mu sync.Mutex
	var captured capturedAgentRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		if strings.Contains(string(rawBody), "AKIADEMO1234567890AB") {
			t.Errorf("raw secret leaked to Agent API triage request")
		}
		mu.Lock()
		captured = decodeCapturedAgentRequest(rawBody)
		mu.Unlock()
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
	mu.Lock()
	defer mu.Unlock()
	if len(captured.toolTypes) != 0 {
		t.Fatalf("expected no tools by default (WebSearch/FetchURL unset), got %v", captured.toolTypes)
	}
	if strings.Contains(captured.instructions, "web_search") || strings.Contains(captured.instructions, "fetch_url") {
		t.Fatalf("expected no web-tool instructions by default, got: %s", captured.instructions)
	}
}

func TestAgentAPIRunnerWebToolsOptIn(t *testing.T) {
	var mu sync.Mutex
	var captured []capturedAgentRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawBody, _ := io.ReadAll(r.Body)
		mu.Lock()
		captured = append(captured, decodeCapturedAgentRequest(rawBody))
		mu.Unlock()
		reportJSON := `{"triage_disposition":"likely_benign","severity":"info","summary":"Benign install.","attack_narrative":"None observed.","affected_targets":[],"recommended_actions":[],"confidence":0.9}`
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":     "resp_triage_optin",
			"object": "response",
			"model":  "openai/gpt-6-luna",
			"status": "completed",
			"output": []map[string]any{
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

	pkt := Packet{
		SessionKey: "ses_optin",
		Agent:      "muse-code",
		Decision:   verdict.Decision{Verdict: verdict.VerdictConfirmedMalicious, SeverityFloor: "critical"},
		EvidenceSlice: hunt.EvidenceSlice{
			Content: "npm install rogue-pkg",
		},
	}
	newRunner := func(mut func(*AgentAPIRunner)) *AgentAPIRunner {
		runner := NewAgentAPIRunner(agentapi.NewClient(agentapi.Config{BaseURL: srv.URL, APIKey: "test-key"}))
		if mut != nil {
			mut(runner)
		}
		return runner
	}
	lastCaptured := func() capturedAgentRequest {
		mu.Lock()
		defer mu.Unlock()
		if len(captured) == 0 {
			t.Fatal("expected at least one captured Agent API request")
		}
		return captured[len(captured)-1]
	}

	t.Run("default off L2", func(t *testing.T) {
		if _, err := newRunner(nil).RunL2(context.Background(), pkt); err != nil {
			t.Fatalf("RunL2 failed: %v", err)
		}
		req := lastCaptured()
		if len(req.toolTypes) != 0 {
			t.Fatalf("expected no tools by default, got %v", req.toolTypes)
		}
		if strings.Contains(req.instructions, "web_search") || strings.Contains(req.instructions, "fetch_url") {
			t.Fatalf("expected no web-tool instructions by default, got: %s", req.instructions)
		}
	})

	t.Run("default off L3", func(t *testing.T) {
		if _, err := newRunner(nil).RunL3(context.Background(), pkt, nil, ""); err != nil {
			t.Fatalf("RunL3 failed: %v", err)
		}
		req := lastCaptured()
		if len(req.toolTypes) != 0 {
			t.Fatalf("expected no tools by default on L3, got %v", req.toolTypes)
		}
	})

	t.Run("WebSearch enables web_search only", func(t *testing.T) {
		runner := newRunner(func(r *AgentAPIRunner) { r.WebSearch = true })
		if _, err := runner.RunL2(context.Background(), pkt); err != nil {
			t.Fatalf("RunL2 failed: %v", err)
		}
		req := lastCaptured()
		if !slices.Contains(req.toolTypes, "web_search") {
			t.Fatalf("expected web_search tool, got %v", req.toolTypes)
		}
		if slices.Contains(req.toolTypes, "fetch_url") {
			t.Fatalf("expected no fetch_url tool, got %v", req.toolTypes)
		}
		if !strings.Contains(req.instructions, "web_search") {
			t.Fatalf("expected web_search instruction when enabled, got: %s", req.instructions)
		}
		if strings.Contains(req.instructions, "fetch_url") {
			t.Fatalf("expected no fetch_url instruction when disabled, got: %s", req.instructions)
		}
	})

	t.Run("FetchURL enables fetch_url on L3", func(t *testing.T) {
		runner := newRunner(func(r *AgentAPIRunner) { r.FetchURL = true })
		if _, err := runner.RunL3(context.Background(), pkt, nil, ""); err != nil {
			t.Fatalf("RunL3 failed: %v", err)
		}
		req := lastCaptured()
		if !slices.Contains(req.toolTypes, "fetch_url") {
			t.Fatalf("expected fetch_url tool on L3, got %v", req.toolTypes)
		}
		if slices.Contains(req.toolTypes, "web_search") {
			t.Fatalf("expected no web_search tool, got %v", req.toolTypes)
		}
		if !strings.Contains(req.instructions, "fetch_url") {
			t.Fatalf("expected fetch_url instruction when enabled, got: %s", req.instructions)
		}
		if strings.Contains(req.instructions, "web_search") {
			t.Fatalf("expected no web_search instruction when disabled, got: %s", req.instructions)
		}
	})

	t.Run("WebSearch and FetchURL on L3", func(t *testing.T) {
		runner := newRunner(func(r *AgentAPIRunner) { r.WebSearch = true; r.FetchURL = true })
		if _, err := runner.RunL3(context.Background(), pkt, nil, ""); err != nil {
			t.Fatalf("RunL3 failed: %v", err)
		}
		req := lastCaptured()
		if !slices.Contains(req.toolTypes, "web_search") || !slices.Contains(req.toolTypes, "fetch_url") {
			t.Fatalf("expected web_search and fetch_url tools on L3, got %v", req.toolTypes)
		}
	})
}
