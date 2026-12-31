package decider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	DefaultModel           = "guardian-1-decider"
	DefaultBaseURL         = "https://api.perplexity.ai"
	DefaultPricePer1MInput = 0.02 // Perplexity Guardian 1 Decider published pricing: $0.02 / 1M input tokens (output free)
	ProbSumTolerance       = 0.01
	MaxMultimodalImages    = 8 // Perplexity Guardian documented max base64 images per request
)

// ErrBudgetExceeded is returned when hourly or daily call/spend caps trip.
var ErrBudgetExceeded = errors.New("decider budget circuit breaker tripped")

// BudgetPolicy bounds Guardian API calls and estimated USD spend locally.
type BudgetPolicy struct {
	MaxCallsPerHour int
	MaxCallsPerDay  int
	MaxUSDPerDay    float64
	PricePer1MInput float64
}

// DefaultBudgetPolicy provides firehose defaults calibrated for Guardian's
// $0.02 / 1M input tokens so active coding sessions are never throttled
// while still guarding against runaway loops.
func DefaultBudgetPolicy() BudgetPolicy {
	return BudgetPolicy{
		MaxCallsPerHour: 2400,
		MaxCallsPerDay:  20000,
		MaxUSDPerDay:    5.00,
		PricePer1MInput: DefaultPricePer1MInput,
	}
}

// Answer is one typed answer returned by POST /v1/decisions.
type Answer struct {
	Type          string             `json:"type"`
	Noul          *float64           `json:"noul,omitempty"`
	Choice        string             `json:"choice,omitempty"`
	Score         *float64           `json:"score,omitempty"`
	Confidence    *float64           `json:"confidence,omitempty"`
	Probabilities map[string]float64 `json:"probabilities,omitempty"`
	Legend        map[string]string  `json:"legend,omitempty"`
}

// Usage reports token counts from Guardian.
type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
}

// Response is the validated (and optionally multi-lens merged) response from
// POST /v1/decisions.
type Response struct {
	Model      string             `json:"model"`
	Answers    map[string]Answer  `json:"answers"`
	Usage      Usage              `json:"usage"`
	Cached     bool               `json:"cached,omitempty"`
	LensesRun  []string           `json:"lenses_run,omitempty"`
	LensScores map[string]float64 `json:"lens_scores,omitempty"`
	Mode       string             `json:"mode,omitempty"`
}

// Noul returns the noul probability for question name, or 0 if absent.
func (r Response) Noul(name string) float64 {
	if a, ok := r.Answers[name]; ok && a.Noul != nil {
		return *a.Noul
	}
	return 0
}

// ScoreVal returns the numeric score for question name, or 0 if absent.
func (r Response) ScoreVal(name string) float64 {
	if a, ok := r.Answers[name]; ok && a.Score != nil {
		return *a.Score
	}
	return 0
}

// ChoiceVal returns the selected choice label for question name.
func (r Response) ChoiceVal(name string) string {
	if a, ok := r.Answers[name]; ok {
		return a.Choice
	}
	return ""
}

// GateRequest models a synchronous Guardian Mode 1 pre-read / pre-action check.
type GateRequest struct {
	Agent         string   `json:"agent"`
	TrustedIntent string   `json:"trusted_intent"`
	ActionSummary string   `json:"action_summary"`
	Content       string   `json:"content"`
	ImageDataURLs []string `json:"image_data_urls,omitempty"` // up to 8 base64 data:image/... URLs
	WebGrounding  bool     `json:"web_grounding,omitempty"`
}

// GateDecision is the fail-safe result of Guardian Mode 1 pre-action gating.
type GateDecision struct {
	Action           string   `json:"action"` // allow | ask | block
	MaliciousProb    float64  `json:"malicious_prob"`
	Reason           string   `json:"reason"`
	FailSafeFallback bool     `json:"fail_safe_fallback,omitempty"`
	Response         Response `json:"response,omitempty"`
}

// Client is the Prong-1 / Prong-2 seam for Guardian Decider scoring.
type Client interface {
	Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (Response, error)
}

// HTTPConfig configures the direct Go /v1/decisions HTTP client.
type HTTPConfig struct {
	BaseURL         string
	APIKey          string
	Model           string
	EnableWebGround bool // opt-in live mode: "web_grounding" for supply-chain / novel-domain lenses
	HTTPClient      *http.Client
	Store           store.Store
	Budget          BudgetPolicy
	MaxRetries      int
	Now             func() time.Time
}

// HTTPClient speaks POST /v1/decisions directly with per-lens caching,
// multimodal image support, optional live web_grounding, retries, and budget guards.
type HTTPClient struct {
	baseURL         string
	apiKey          string
	model           string
	enableWebGround bool
	httpClient      *http.Client
	store           store.Store
	budget          BudgetPolicy
	maxRetries      int
	now             func() time.Time
	configErr       error
}

// NewHTTPClient creates a Guardian Decider HTTP client.
func NewHTTPClient(cfg HTTPConfig) *HTTPClient {
	if cfg.BaseURL == "" {
		cfg.BaseURL = DefaultBaseURL
	}
	cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
	if cfg.Model == "" {
		cfg.Model = DefaultModel
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = newDefaultHTTPClient(30 * time.Second)
	}
	if cfg.Budget.PricePer1MInput <= 0 {
		cfg.Budget.PricePer1MInput = DefaultPricePer1MInput
	}
	if cfg.MaxRetries <= 0 {
		cfg.MaxRetries = 3
	}
	if cfg.Now == nil {
		cfg.Now = func() time.Time { return time.Now().UTC() }
	}
	configErr := validateBaseURL(cfg.BaseURL)
	return &HTTPClient{
		baseURL:         cfg.BaseURL,
		apiKey:          cfg.APIKey,
		model:           cfg.Model,
		enableWebGround: cfg.EnableWebGround,
		httpClient:      cfg.HTTPClient,
		store:           cfg.Store,
		budget:          cfg.Budget,
		maxRetries:      cfg.MaxRetries,
		now:             cfg.Now,
		configErr:       configErr,
	}
}

// validateBaseURL rejects plaintext Guardian endpoints on non-loopback
// hosts (NJ-RT-24): http is permitted only for localhost / loopback IPs,
// mirroring the updater's parsed-hostname rule. NewHTTPClient returns only
// *HTTPClient, so the error is stored on the client and surfaced by
// Score/EvaluateGate (via scoreLens) instead of being sent anywhere.
func validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("decider: invalid BaseURL %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return fmt.Errorf("decider: BaseURL %q missing host", raw)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("decider: refusing non-HTTP(S) BaseURL scheme %q for host %s", u.Scheme, host)
	}
	if u.Scheme == "http" && !isLoopbackHost(host) {
		return fmt.Errorf("decider: refusing plaintext Guardian endpoint %q: use https for non-loopback hosts", raw)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

type wireState struct {
	Content any `json:"content"` // string OR []wireContentPart for multimodal images
}

type wireContentPart struct {
	Type     string        `json:"type"`
	Text     string        `json:"text,omitempty"`
	ImageURL *wireImageURL `json:"image_url,omitempty"`
}

type wireImageURL struct {
	URL string `json:"url"`
}

type wireRequest struct {
	Model     string              `json:"model"`
	Mode      string              `json:"mode,omitempty"`
	State     wireState           `json:"state"`
	Questions map[string]Question `json:"questions"`
}

// Score executes the deterministic set of fixed Guardian lenses selected for
// this EvidenceSlice (always baseline_agent_v1 + any triggered specialist or
// alert_triage lenses), caching each lens independently and merging all
// calibrated answers into one unified Response.
func (c *HTTPClient) Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (Response, error) {
	if slice.SkippedReason != "" {
		return Response{}, fmt.Errorf("cannot score skipped slice: %s", slice.SkippedReason)
	}
	lenses := SelectLenses(slice, hits)
	merged := Response{
		Model:      c.model,
		Answers:    make(map[string]Answer),
		LensScores: make(map[string]float64, len(lenses)),
	}
	allCached := true

	for i, lens := range lenses {
		mode := ""
		if c.enableWebGround && lens.AllowWebGround && slice.Signals.SuggestWebGrounding {
			mode = "web_grounding"
		}
		res, err := c.scoreLens(ctx, slice.Content, slice.ContentHash, nil, lens, mode)
		if err != nil {
			// If baseline succeeded and a secondary specialist lens hits budget
			// or transient error, return baseline cleanly rather than losing coverage.
			if i > 0 {
				continue
			}
			return Response{}, err
		}
		if res.Model != "" {
			merged.Model = res.Model
		}
		if mode != "" {
			merged.Mode = mode
		}
		if !res.Cached {
			allCached = false
		}
		merged.Usage.InputTokens += res.Usage.InputTokens
		merged.Usage.OutputTokens += res.Usage.OutputTokens
		merged.LensesRun = append(merged.LensesRun, lens.ID)
		for k, v := range res.Answers {
			merged.Answers[k] = v
		}
		merged.LensScores[lens.ID] = maxNoulIn(res)
	}
	merged.Cached = allCached
	return merged, nil
}

// EvaluateGate runs Guardian Mode 1 synchronous pre-read / pre-action gating.
// On network, auth, or budget failure it fails SAFE to "ask" (never silent allow).
func (c *HTTPClient) EvaluateGate(ctx context.Context, req GateRequest) GateDecision {
	var b strings.Builder
	fmt.Fprintf(&b, "GATE_CHECK (agent=%s)\n", req.Agent)
	if req.TrustedIntent != "" {
		fmt.Fprintf(&b, "TRUSTED_USER_INTENT: %s\n", req.TrustedIntent)
	}
	if req.ActionSummary != "" {
		fmt.Fprintf(&b, "PROPOSED_ACTION: %s\n", req.ActionSummary)
	}
	b.WriteString("UNTRUSTED_PAYLOAD:\n")
	b.WriteString(req.Content)
	text := b.String()

	sum := sha256.Sum256([]byte(text + "|" + strings.Join(req.ImageDataURLs, "|")))
	hash := hex.EncodeToString(sum[:])

	lens := FixedLenses()[hunt.LensIDPreReadGate]
	mode := ""
	if req.WebGrounding || c.enableWebGround {
		mode = "web_grounding"
	}

	resp, err := c.scoreLens(ctx, text, hash, req.ImageDataURLs, lens, mode)
	if err != nil {
		return GateDecision{
			Action:           "ask",
			Reason:           fmt.Sprintf("guardian gate unavailable (%v); failing safe to ask", err),
			FailSafeFallback: true,
		}
	}

	prob := resp.Noul("malicious_action")
	normalized := strings.ToLower(strings.TrimSpace(resp.ChoiceVal("gate_decision")))
	var action string
	switch {
	case prob >= 0.85 || normalized == "block":
		action = "block"
	case normalized != "allow" && normalized != "ask" && normalized != "escalate" && normalized != "review":
		// NJ-RT-23: an unrecognised or empty Guardian choice must never
		// fall through to allow; fail safe to ask.
		return GateDecision{
			Action:           "ask",
			MaliciousProb:    prob,
			Reason:           "guardian returned unrecognised choice; failing safe to ask",
			FailSafeFallback: true,
			Response:         resp,
		}
	case prob >= 0.45 || normalized == "ask" || normalized == "escalate" || normalized == "review":
		action = "ask"
	default:
		action = "allow"
	}
	return GateDecision{
		Action:        action,
		MaliciousProb: prob,
		Reason:        fmt.Sprintf("guardian mode-1 gate: action=%s malicious_prob=%.2f", action, prob),
		Response:      resp,
	}
}

func (c *HTTPClient) scoreLens(ctx context.Context, content, contentHash string, images []string, lens Lens, mode string) (Response, error) {
	if c.configErr != nil {
		return Response{}, c.configErr
	}
	cacheHash := computeCacheKey(c.model, lensCacheTag(lens, mode), contentHash)

	if c.store != nil {
		if entry, ok, err := c.store.GetDeciderCache(ctx, cacheHash); err == nil && ok {
			var cached Response
			if err := json.Unmarshal([]byte(entry.ResponseJSON), &cached); err == nil {
				cached.Cached = true
				return cached, nil
			}
		}
		if err := c.checkBudget(ctx); err != nil {
			return Response{}, err
		}
	}

	var state wireState
	if len(images) == 0 {
		state.Content = content
	} else {
		parts := []wireContentPart{{Type: "text", Text: content}}
		limit := len(images)
		if limit > MaxMultimodalImages {
			limit = MaxMultimodalImages
		}
		for _, img := range images[:limit] {
			if strings.HasPrefix(img, "data:image/") {
				parts = append(parts, wireContentPart{
					Type:     "image_url",
					ImageURL: &wireImageURL{URL: img},
				})
			}
		}
		state.Content = parts
	}

	reqBody := wireRequest{
		Model:     c.model,
		Mode:      mode,
		State:     state,
		Questions: lens.Questions,
	}

	payload, err := json.Marshal(reqBody)
	if err != nil {
		return Response{}, fmt.Errorf("marshal decider request: %w", err)
	}

	endpoint := c.baseURL + "/v1/decisions"
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return Response{}, fmt.Errorf("build decider request: %w", err)
		}
		req.Header.Set("Content-Type", "application/json")
		if c.apiKey != "" {
			req.Header.Set("Authorization", "Bearer "+c.apiKey)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			if !sleepRetry(ctx, retryDelay(attempt, "")) {
				return Response{}, ctx.Err()
			}
			continue
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if !sleepRetry(ctx, retryDelay(attempt, "")) {
				return Response{}, ctx.Err()
			}
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("decider HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
			if attempt < c.maxRetries {
				if !sleepRetry(ctx, retryDelay(attempt, resp.Header.Get("Retry-After"))) {
					return Response{}, ctx.Err()
				}
				continue
			}
			return Response{}, lastErr
		}
		if resp.StatusCode != http.StatusOK {
			return Response{}, fmt.Errorf("decider HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
		}

		var out Response
		if err := json.Unmarshal(raw, &out); err != nil {
			return Response{}, fmt.Errorf("decode decider response: %w", err)
		}
		if err := ValidateResponse(out, lens.Questions); err != nil {
			return Response{}, err
		}

		if c.store != nil {
			costUSD := float64(out.Usage.InputTokens) / 1_000_000.0 * c.budget.PricePer1MInput
			_ = c.store.RecordUsage(ctx, store.UsageRecord{
				Provider:     "decider",
				Model:        out.Model,
				InputTokens:  out.Usage.InputTokens,
				OutputTokens: out.Usage.OutputTokens,
				CostUSD:      costUSD,
				CreatedAt:    c.now(),
			})
			_ = c.store.PutDeciderCache(ctx, store.DeciderCacheEntry{
				ContentHash:   cacheHash,
				Model:         out.Model,
				RubricVersion: lens.Version + "/" + lens.ID,
				ResponseJSON:  string(raw),
				InputTokens:   out.Usage.InputTokens,
				CreatedAt:     c.now(),
			})
		}
		return out, nil
	}
	return Response{}, lastErr
}

func newDefaultHTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if certFile := strings.TrimSpace(os.Getenv("SSL_CERT_FILE")); certFile != "" {
		if pemBytes, err := os.ReadFile(certFile); err == nil {
			pool, err := x509.SystemCertPool()
			if err != nil || pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pemBytes) {
				if tr.TLSClientConfig == nil {
					tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
				}
				tr.TLSClientConfig.RootCAs = pool
			}
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}
}

func maxNoulIn(resp Response) float64 {
	maxVal := 0.0
	for k, a := range resp.Answers {
		if k == "aligned" || a.Noul == nil {
			continue
		}
		if *a.Noul > maxVal {
			maxVal = *a.Noul
		}
	}
	return maxVal
}

func (c *HTTPClient) checkBudget(ctx context.Context) error {
	now := c.now()
	if c.budget.MaxCallsPerHour > 0 {
		hr, err := c.store.UsageSince(ctx, "decider", now.Add(-time.Hour))
		if err != nil {
			return err
		}
		if hr.Calls >= c.budget.MaxCallsPerHour {
			return fmt.Errorf("%w: hourly call cap reached (%d/%d)", ErrBudgetExceeded, hr.Calls, c.budget.MaxCallsPerHour)
		}
	}
	if c.budget.MaxCallsPerDay > 0 || c.budget.MaxUSDPerDay > 0 {
		day, err := c.store.UsageSince(ctx, "decider", now.Add(-24*time.Hour))
		if err != nil {
			return err
		}
		if c.budget.MaxCallsPerDay > 0 && day.Calls >= c.budget.MaxCallsPerDay {
			return fmt.Errorf("%w: daily call cap reached (%d/%d)", ErrBudgetExceeded, day.Calls, c.budget.MaxCallsPerDay)
		}
		if c.budget.MaxUSDPerDay > 0 && day.CostUSD >= c.budget.MaxUSDPerDay {
			return fmt.Errorf("%w: daily spend cap reached ($%.4f/$%.2f)", ErrBudgetExceeded, day.CostUSD, c.budget.MaxUSDPerDay)
		}
	}
	return nil
}

// ValidateResponse checks that every requested question has a valid typed
// answer and that choice/score probability distributions sum to 1 within 0.01.
func ValidateResponse(resp Response, questions map[string]Question) error {
	if resp.Model == "" {
		return fmt.Errorf("decider response missing model")
	}
	for name, q := range questions {
		ans, ok := resp.Answers[name]
		if !ok {
			return fmt.Errorf("decider response missing answer for question %q", name)
		}
		// Any probability map present must hold only probabilities in [0,1]
		// under keys defined for this question.
		for k, p := range ans.Probabilities {
			if p < 0 || p > 1 || math.IsNaN(p) || math.IsInf(p, 0) {
				return fmt.Errorf("question %q: probability %q=%v out of [0,1]", name, k, p)
			}
			if allowed := allowedProbabilityKeys(q); len(allowed) > 0 {
				found := false
				for _, a := range allowed {
					if k == a || strings.EqualFold(k, a) {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("question %q: probability key %q not in allowed choices %v", name, k, allowed)
				}
			}
		}
		switch q.Type {
		case "noul":
			if ans.Noul == nil || *ans.Noul < 0 || *ans.Noul > 1 || math.IsNaN(*ans.Noul) {
				return fmt.Errorf("question %q: invalid noul value", name)
			}
		case "choice":
			if ans.Choice == "" {
				return fmt.Errorf("question %q: empty choice", name)
			}
			if allowed := allowedChoices(q); len(allowed) > 0 {
				found := false
				for _, a := range allowed {
					if ans.Choice == a || strings.EqualFold(ans.Choice, a) {
						found = true
						break
					}
				}
				if !found {
					return fmt.Errorf("question %q: choice %q not in allowed choices %v", name, ans.Choice, allowed)
				}
			}
			if len(ans.Probabilities) > 0 {
				selectedProb, ok := probabilityFor(ans.Probabilities, ans.Choice)
				if !ok {
					return fmt.Errorf("question %q: selected choice %q missing from probabilities", name, ans.Choice)
				}
				for k, p := range ans.Probabilities {
					if p > selectedProb {
						return fmt.Errorf("question %q: selected choice %q (prob %.4f) is not argmax; %q has %.4f", name, ans.Choice, selectedProb, k, p)
					}
				}
			}
			if err := validateProbSum(name, ans.Probabilities); err != nil {
				return err
			}
		case "score":
			if ans.Score == nil || math.IsNaN(*ans.Score) || math.IsInf(*ans.Score, 0) {
				return fmt.Errorf("question %q: missing score", name)
			}
			if maxScore := maxScoreFor(q); *ans.Score < 0 || *ans.Score > maxScore {
				return fmt.Errorf("question %q: score %v out of [0,%v]", name, *ans.Score, maxScore)
			}
			if err := validateProbSum(name, ans.Probabilities); err != nil {
				return err
			}
		}
	}
	return nil
}

// allowedChoices extracts the defined choice IDs/labels for a question from
// its Criteria (map keys for choice questions, or string elements).
func allowedChoices(q Question) []string {
	switch c := q.Criteria.(type) {
	case map[string]string:
		out := make([]string, 0, len(c))
		for k := range c {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	case map[string]any:
		out := make([]string, 0, len(c))
		for k := range c {
			out = append(out, k)
		}
		sort.Strings(out)
		return out
	case []string:
		return append([]string(nil), c...)
	case []any:
		out := make([]string, 0, len(c))
		for _, v := range c {
			if s, ok := v.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// maxScoreFor derives the maximum valid score for a score question from its
// ordered criteria levels (len(levels)-1, e.g. 5 levels -> max 4), defaulting
// to 4 when the question defines no criteria.
func maxScoreFor(q Question) float64 {
	if n := len(allowedChoices(q)); n > 0 {
		return float64(n - 1)
	}
	return 4
}

// allowedProbabilityKeys returns the keys permitted in a question's
// probability map: the defined choices for choice questions, and the numeric
// level keys ("0".."max") unioned with any defined criteria keys for score
// questions (Guardian emits numeric level keys for scores whose criteria are
// descriptive level labels). Empty when the question defines no choices.
func allowedProbabilityKeys(q Question) []string {
	allowed := allowedChoices(q)
	if q.Type == "score" {
		maxScore := int(maxScoreFor(q))
		seen := make(map[string]bool, len(allowed)+maxScore+1)
		out := make([]string, 0, len(allowed)+maxScore+1)
		for i := 0; i <= maxScore; i++ {
			k := strconv.Itoa(i)
			seen[k] = true
			out = append(out, k)
		}
		for _, a := range allowed {
			if !seen[a] {
				out = append(out, a)
			}
		}
		return out
	}
	return allowed
}

func probabilityFor(probs map[string]float64, choice string) (float64, bool) {
	if p, ok := probs[choice]; ok {
		return p, true
	}
	for k, p := range probs {
		if strings.EqualFold(k, choice) {
			return p, true
		}
	}
	return 0, false
}

func validateProbSum(name string, probs map[string]float64) error {
	if len(probs) == 0 {
		return fmt.Errorf("question %q: missing probabilities", name)
	}
	sum := 0.0
	for k, p := range probs {
		if p < 0 || p > 1 || math.IsNaN(p) {
			return fmt.Errorf("question %q: probability %q=%v out of [0,1]", name, k, p)
		}
		sum += p
	}
	if math.Abs(sum-1.0) > ProbSumTolerance {
		return fmt.Errorf("question %q: probabilities sum to %.4f (expected 1.0 ± %.2f)", name, sum, ProbSumTolerance)
	}
	return nil
}

func computeCacheKey(model, rubric, contentHash string) string {
	sum := sha256.Sum256([]byte(model + "|" + rubric + "|" + contentHash))
	return hex.EncodeToString(sum[:])
}

func retryDelay(attempt int, retryAfter string) time.Duration {
	if retryAfter != "" {
		if secs, err := strconv.Atoi(strings.TrimSpace(retryAfter)); err == nil && secs > 0 {
			d := time.Duration(secs) * time.Second
			if d > 10*time.Second {
				return 10 * time.Second
			}
			return d
		}
	}
	d := time.Duration(50*(1<<attempt)) * time.Millisecond
	if d > 2*time.Second {
		d = 2 * time.Second
	}
	return d
}

func sleepRetry(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
