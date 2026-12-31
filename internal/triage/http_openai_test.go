package triage

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/verdict"
)

func openAITestReportContent() string {
	return `{"triage_disposition":"likely_benign","severity":"info","headline":"Benign local development workflow observed","summary":"Observed activity matches owner-directed development work.","attack_narrative":"No adversarial evidence in the observed timeline.","affected_targets":[],"recommended_actions":["No action required"],"confidence":0.9}`
}

type openAITestCapture struct {
	mu    sync.Mutex
	body  []byte
	path  string
	auth  string
	model string
}

func (c *openAITestCapture) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(body, &decoded)
		c.mu.Lock()
		c.body = append([]byte(nil), body...)
		c.path = r.URL.Path
		c.auth = r.Header.Get("Authorization")
		c.model = decoded.Model
		c.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": openAITestReportContent()}},
			},
		})
	}
}

func (c *openAITestCapture) snapshot() (body string, path, auth, model string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return string(c.body), c.path, c.auth, c.model
}

func openAITestPacket() Packet {
	return Packet{
		SessionKey: "ses_openai_compat_test",
		Agent:      "claude-code",
		Decision: verdict.Decision{
			Severity:      "low",
			SeverityFloor: "low",
			Reason:        "openai-compat test trigger",
		},
	}
}

func TestOpenAICompatRunnerRunL2Loopback(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL: srv.URL + "/v1",
		APIKey:  "test-openai-compat-key",
		ModelL2: "compat-l2",
		ModelL3: "compat-l3",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}

	rep, err := runner.RunL2(context.Background(), openAITestPacket())
	if err != nil {
		t.Fatalf("RunL2: %v", err)
	}
	if rep.TriageDisposition != "likely_benign" || rep.Severity != "info" {
		t.Fatalf("RunL2 report = disposition %q severity %q, want likely_benign/info (%+v)", rep.TriageDisposition, rep.Severity, rep)
	}
	if rep.Tier != "L2" || rep.Model != "compat-l2" {
		t.Fatalf("RunL2 metadata = tier %q model %q, want L2/compat-l2", rep.Tier, rep.Model)
	}

	_, path, auth, model := capture.snapshot()
	if path != "/v1/chat/completions" {
		t.Fatalf("request path = %q, want /v1/chat/completions", path)
	}
	if auth != "Bearer test-openai-compat-key" {
		t.Fatalf("request Authorization header = %q, want Bearer for configured key", auth)
	}
	if model != "compat-l2" {
		t.Fatalf("request model = %q, want compat-l2", model)
	}
}

func TestOpenAICompatRunnerModelFallbackToL3(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL: srv.URL,
		ModelL3: "only-l3-model",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}
	if _, err := runner.RunL2(context.Background(), openAITestPacket()); err != nil {
		t.Fatalf("RunL2: %v", err)
	}
	if _, _, _, model := capture.snapshot(); model != "only-l3-model" {
		t.Fatalf("RunL2 request model = %q, want fallback only-l3-model", model)
	}
}

func TestOpenAICompatRunnerRedirectNotFollowed(t *testing.T) {
	capture := &openAITestCapture{}
	mux := http.NewServeMux()
	mux.HandleFunc("/x", capture.handler())
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/x", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL: srv.URL,
		ModelL2: "compat-l2",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}
	_, err = runner.RunL2(context.Background(), openAITestPacket())
	if err == nil {
		t.Fatal("RunL2 with redirecting server: expected error, got nil (redirect was followed)")
	}
	if !strings.Contains(err.Error(), "status 302") {
		t.Fatalf("RunL2 redirect error = %q, want it to mention status 302", err.Error())
	}
}

func TestOpenAICompatConstructorRejects(t *testing.T) {
	cases := []struct {
		name string
		cfg  OpenAICompatConfig
	}{
		{
			name: "http non-loopback",
			cfg:  OpenAICompatConfig{BaseURL: "http://example.com", ModelL2: "m"},
		},
		{
			name: "https without models",
			cfg:  OpenAICompatConfig{BaseURL: "https://example.com"},
		},
		{
			name: "http localhost lookalike",
			cfg:  OpenAICompatConfig{BaseURL: "http://localhost.evil.com", ModelL2: "m"},
		},
		{
			name: "offline non-loopback",
			cfg:  OpenAICompatConfig{BaseURL: "https://example.com", ModelL2: "m", Offline: true},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			runner, err := NewOpenAICompatRunner(tc.cfg)
			if err == nil {
				t.Fatalf("NewOpenAICompatRunner(%+v): expected error, got runner %+v", tc.cfg, runner)
			}
			if runner != nil {
				t.Fatalf("runner = %v, want nil on construction error", runner)
			}
		})
	}
}

func TestOpenAICompatRunnerRunL3StagesTimeline(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL: srv.URL,
		ModelL2: "compat-l2",
		ModelL3: "compat-l3",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}

	const marker = "nightjar timeline marker 12345"
	pkt := openAITestPacket()
	pkt.FullEvents = []normalize.AgentEvent{
		{
			TS:         time.Now().UTC(),
			SessionKey: pkt.SessionKey,
			Agent:      "claude-code",
			Actor:      "user",
			Kind:       "prompt",
			Text:       marker + " please run ls",
		},
	}
	l2 := &Report{
		TriageDisposition: "needs_review",
		Severity:          "low",
		Summary:           "prior hypothesis",
		Confidence:        0.5,
	}

	rep, err := runner.RunL3(context.Background(), pkt, l2, "test escalation")
	if err != nil {
		t.Fatalf("RunL3: %v", err)
	}
	if rep.Tier != "L3" || rep.Model != "compat-l3" {
		t.Fatalf("RunL3 metadata = tier %q model %q, want L3/compat-l3", rep.Tier, rep.Model)
	}
	body, _, _, model := capture.snapshot()
	if !strings.Contains(body, marker) {
		t.Fatalf("RunL3 request body missing staged timeline marker %q; body starts: %.500s", marker, body)
	}
	if model != "compat-l3" {
		t.Fatalf("RunL3 request model = %q, want compat-l3", model)
	}
}
