// Command mock-decider is a fake Decisions API server for tests (T0.5).
//
// It implements POST /v1/decisions in the exact wire format Gleaner
// speaks (see crates/gleaner/src/decider.rs in perplexityai/gleaner):
// the response echoes the request model, carries one answer per
// question, choice/score probabilities that sum to 1, a score equal
// to the probability-weighted mean level, and a usage object.
// Answers come from a YAML rule file (regex over the judged content
// to fixed probabilities) with a low-risk default. Latency and error
// injection are available for worker tests. Request content is never
// logged.
//
// Gleaner's HTTP client is HTTPS-only, so for end-to-end runs serve
// TLS with --tls-cert/--tls-key and point Gleaner at the HTTPS URL
// with SSL_CERT_FILE set to the CA (see e2e.sh).
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"gopkg.in/yaml.v3"
)

// --- rules file ---

type rulesFile struct {
	Version int        `yaml:"version"`
	Rules   []ruleYAML `yaml:"rules"`
}

type ruleYAML struct {
	Name    string                    `yaml:"name"`
	Pattern string                    `yaml:"pattern"`
	Answers map[string]answerOverride `yaml:"answers"`
}

type answerOverride struct {
	Noul               *float64           `yaml:"noul"`
	Choice             *string            `yaml:"choice"`
	Score              *int               `yaml:"score"`
	Confidence         *float64           `yaml:"confidence"`
	Probabilities      map[string]float64 `yaml:"probabilities"`
	ScoreProbabilities []float64          `yaml:"score_probabilities"`
}

type compiledRule struct {
	name    string
	re      *regexp.Regexp
	answers map[string]answerOverride
}

// --- server ---

type mockConfig struct {
	Addr        string
	RulesPath   string
	TLSCert     string
	TLSKey      string
	Latency     time.Duration
	ErrorEvery  int64
	ErrorStatus int
}

type mockServer struct {
	rules       []compiledRule
	latency     time.Duration
	errorEvery  int64
	errorStatus int
	counter     atomic.Int64
}

func newMockServer(cfg mockConfig) (*mockServer, error) {
	if cfg.Latency < 0 {
		return nil, fmt.Errorf("latency must not be negative: %v", cfg.Latency)
	}
	if cfg.ErrorEvery < 0 {
		return nil, fmt.Errorf("error-every must not be negative: %d", cfg.ErrorEvery)
	}
	status := cfg.ErrorStatus
	if status == 0 {
		status = http.StatusInternalServerError
	}
	raw, err := os.ReadFile(cfg.RulesPath)
	if err != nil {
		return nil, fmt.Errorf("read rules: %w", err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var rf rulesFile
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("parse rules YAML: %w", err)
	}
	if rf.Version != 0 && rf.Version != 1 {
		return nil, fmt.Errorf("unsupported rules version %d", rf.Version)
	}
	srv := &mockServer{latency: cfg.Latency, errorEvery: cfg.ErrorEvery, errorStatus: status}
	for _, r := range rf.Rules {
		if r.Pattern == "" {
			return nil, fmt.Errorf("rule %q: pattern is required", r.Name)
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return nil, fmt.Errorf("rule %q: compile pattern: %w", r.Name, err)
		}
		for q, o := range r.Answers {
			if o.Noul != nil && (*o.Noul < 0 || *o.Noul > 1) {
				return nil, fmt.Errorf("rule %q question %q: noul %v out of range 0..1", r.Name, q, *o.Noul)
			}
			if o.Confidence != nil && (*o.Confidence < 0 || *o.Confidence > 1) {
				return nil, fmt.Errorf("rule %q question %q: confidence %v out of range 0..1", r.Name, q, *o.Confidence)
			}
			if o.Score != nil && *o.Score < 0 {
				return nil, fmt.Errorf("rule %q question %q: score %d must not be negative", r.Name, q, *o.Score)
			}
		}
		srv.rules = append(srv.rules, compiledRule{name: r.Name, re: re, answers: r.Answers})
	}
	return srv, nil
}

func (s *mockServer) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
	})
	mux.HandleFunc("/v1/decisions", s.decide)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
	})
	return mux
}

type deciderRequest struct {
	Model string `json:"model"`
	State struct {
		Content json.RawMessage `json:"content"`
	} `json:"state"`
	Questions map[string]deciderQuestion `json:"questions"`
}

type deciderQuestion struct {
	Type     string          `json:"type"`
	Criteria json.RawMessage `json:"criteria"`
}

func (s *mockServer) decide(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]any{"error": "method not allowed"})
		return
	}
	n := s.counter.Add(1)
	if s.latency > 0 {
		time.Sleep(s.latency)
	}
	if s.errorEvery > 0 && n%s.errorEvery == 0 {
		slog.Warn("injected error", "request", n, "status", s.errorStatus)
		writeJSON(w, s.errorStatus, map[string]any{"error": "injected failure"})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "read body"})
		return
	}
	var req deciderRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid JSON request"})
		return
	}
	if req.Model == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "model is required"})
		return
	}
	if len(req.Questions) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "questions are required"})
		return
	}
	for _, q := range req.Questions {
		switch q.Type {
		case "noul", "choice", "score":
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unknown question type: " + q.Type})
			return
		}
	}

	content := flattenContent(req.State.Content)
	var matched *compiledRule
	for i := range s.rules {
		if s.rules[i].re.MatchString(content) {
			matched = &s.rules[i]
			break
		}
	}

	answers := make(map[string]any, len(req.Questions))
	for name, q := range req.Questions {
		var override *answerOverride
		if matched != nil {
			if o, ok := matched.answers[name]; ok {
				override = &o
			}
		}
		ans, err := answerFor(q, override)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		answers[name] = ans
	}

	inputTokens := int64(len(content)) / 4
	if inputTokens < 1 {
		inputTokens = 1
	}
	ruleName := ""
	if matched != nil {
		ruleName = matched.name
	}
	slog.Info("decision", "model", req.Model, "questions", len(req.Questions), "rule", ruleName, "status", http.StatusOK)
	writeJSON(w, http.StatusOK, map[string]any{
		"model":   req.Model,
		"answers": answers,
		"usage": map[string]any{
			"input_tokens":  inputTokens,
			"output_tokens": 0,
		},
	})
}

func answerFor(q deciderQuestion, override *answerOverride) (map[string]any, error) {
	switch q.Type {
	case "noul":
		v := 0.05
		if override != nil && override.Noul != nil {
			v = *override.Noul
		}
		return map[string]any{"type": "noul", "noul": v}, nil
	case "choice":
		var criteria map[string]json.RawMessage
		if err := json.Unmarshal(q.Criteria, &criteria); err != nil || len(criteria) == 0 {
			return nil, fmt.Errorf("choice question has no criteria object")
		}
		keys := make([]string, 0, len(criteria))
		for k := range criteria {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		chosen := defaultChoice(keys)
		conf := 0.9
		if override != nil && override.Choice != nil {
			if _, ok := criteria[*override.Choice]; ok {
				chosen = *override.Choice
			}
		}
		if override != nil && override.Confidence != nil {
			conf = *override.Confidence
		}
		probs := map[string]any{}
		if override != nil && len(override.Probabilities) == len(keys) {
			ok := true
			for _, k := range keys {
				v, present := override.Probabilities[k]
				if !present {
					ok = false
					break
				}
				probs[k] = v
			}
			if !ok {
				probs = map[string]any{}
			}
		}
		if len(probs) == 0 {
			rest := 0.0
			if len(keys) > 1 {
				rest = (1 - conf) / float64(len(keys)-1)
			}
			for _, k := range keys {
				if k == chosen {
					probs[k] = conf
				} else {
					probs[k] = rest
				}
			}
			if len(keys) == 1 {
				probs[chosen] = 1.0
				conf = 1.0
			}
		}
		return map[string]any{
			"type":          "choice",
			"choice":        chosen,
			"confidence":    conf,
			"probabilities": probs,
		}, nil
	case "score":
		var levels []string
		if err := json.Unmarshal(q.Criteria, &levels); err != nil || len(levels) == 0 {
			return nil, fmt.Errorf("score question has no criteria list")
		}
		n := len(levels)
		var probs []float64
		if override != nil && len(override.ScoreProbabilities) == n {
			probs = override.ScoreProbabilities
		} else {
			winner := 0
			conf := 0.9
			if override != nil && override.Score != nil && *override.Score < n {
				winner = *override.Score
			}
			if override != nil && override.Confidence != nil {
				conf = *override.Confidence
			}
			probs = distribute(n, winner, conf)
		}
		conf := 0.0
		mean := 0.0
		probMap := map[string]any{}
		legend := map[string]any{}
		for i, p := range probs {
			key := fmt.Sprintf("%d", i)
			probMap[key] = p
			legend[key] = levels[i]
			mean += float64(i) * p
			if p > conf {
				conf = p
			}
		}
		if override != nil && override.Confidence != nil {
			conf = *override.Confidence
		}
		return map[string]any{
			"type":          "score",
			"score":         mean,
			"confidence":    conf,
			"probabilities": probMap,
			"legend":        legend,
		}, nil
	}
	return nil, fmt.Errorf("unknown question type: %s", q.Type)
}

func defaultChoice(keys []string) string {
	for _, k := range keys {
		if k == "benign" {
			return k
		}
	}
	return keys[0]
}

func distribute(n, winner int, conf float64) []float64 {
	probs := make([]float64, n)
	if n == 1 {
		probs[0] = 1
		return probs
	}
	rest := (1 - conf) / float64(n-1)
	for i := range probs {
		probs[i] = rest
	}
	probs[winner] = conf
	return probs
}

// flattenContent reduces state.content (string, non-compact JSON-lines
// string, or compact array of {content, role} records) to searchable
// text for rule matching. Content is never logged.
func flattenContent(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return string(raw)
	}
	return flattenValue(v)
}

func flattenValue(v any) string {
	switch t := v.(type) {
	case string:
		if extracted, ok := extractJSONLines(t); ok {
			return extracted
		}
		return t
	case []any:
		parts := make([]string, 0, len(t))
		for _, el := range t {
			parts = append(parts, flattenValue(el))
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		if c, ok := t["content"]; ok {
			return flattenValue(c)
		}
		b, _ := json.Marshal(t)
		return string(b)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

func extractJSONLines(s string) (string, bool) {
	var parts []string
	for _, line := range strings.Split(strings.TrimSpace(s), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			return "", false
		}
		c, ok := m["content"]
		if !ok {
			return "", false
		}
		parts = append(parts, flattenValue(c))
	}
	if len(parts) == 0 {
		return "", false
	}
	return strings.Join(parts, "\n"), true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func main() {
	var cfg mockConfig
	var latencyMS int
	fs := flag.NewFlagSet("mock-decider", flag.ExitOnError)
	fs.StringVar(&cfg.Addr, "addr", envOr("NJ_MOCK_DECIDER_ADDR", "127.0.0.1:8080"), "listen address")
	fs.StringVar(&cfg.RulesPath, "rules", os.Getenv("NJ_MOCK_DECIDER_RULES"), "YAML rules file (required)")
	fs.StringVar(&cfg.TLSCert, "tls-cert", "", "TLS certificate file (serve HTTPS when both cert and key are set)")
	fs.StringVar(&cfg.TLSKey, "tls-key", "", "TLS key file")
	fs.IntVar(&latencyMS, "latency-ms", 0, "artificial latency per decision request")
	fs.Int64Var(&cfg.ErrorEvery, "error-every", 0, "return --error-status on every Nth decision request (0 = off)")
	fs.IntVar(&cfg.ErrorStatus, "error-status", http.StatusInternalServerError, "status for injected errors")
	if err := fs.Parse(os.Args[1:]); err != nil {
		os.Exit(2)
	}
	cfg.Latency = time.Duration(latencyMS) * time.Millisecond
	if cfg.RulesPath == "" {
		fmt.Fprintln(os.Stderr, "mock-decider: --rules is required (or NJ_MOCK_DECIDER_RULES)")
		os.Exit(2)
	}
	if (cfg.TLSCert == "") != (cfg.TLSKey == "") {
		fmt.Fprintln(os.Stderr, "mock-decider: --tls-cert and --tls-key must be set together")
		os.Exit(2)
	}
	srv, err := newMockServer(cfg)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mock-decider:", err)
		os.Exit(1)
	}
	listener, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "mock-decider: listen:", err)
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	httpServer := &http.Server{Handler: srv.handler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	slog.Info("listening", "addr", listener.Addr().String(), "tls", cfg.TLSCert != "")
	var serveErr error
	if cfg.TLSCert != "" {
		serveErr = httpServer.ServeTLS(listener, cfg.TLSCert, cfg.TLSKey)
	} else {
		serveErr = httpServer.Serve(listener)
	}
	if serveErr != nil && serveErr != http.ErrServerClosed {
		fmt.Fprintln(os.Stderr, "mock-decider: serve:", serveErr)
		os.Exit(1)
	}
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
