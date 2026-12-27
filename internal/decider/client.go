package decider

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	DefaultModel            = "guardian-1-decider"
	DefaultBaseURL          = "https://api.perplexity.ai"
	DefaultPricePer1MInput  = 0.50 // conservative estimate for local circuit-breaker accounting
	ProbSumTolerance        = 0.01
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

// DefaultBudgetPolicy provides safe local defaults for personal protection.
func DefaultBudgetPolicy() BudgetPolicy {
	return BudgetPolicy{
		MaxCallsPerHour: 120,
		MaxCallsPerDay:  1000,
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

// Response is the validated response from POST /v1/decisions.
type Response struct {
	Model   string            `json:"model"`
	Answers map[string]Answer `json:"answers"`
	Usage   Usage             `json:"usage"`
	Cached  bool              `json:"cached,omitempty"`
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

// Client is the Prong-1 / Prong-2 seam for Guardian Decider scoring.
type Client interface {
	Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (Response, error)
}

// HTTPConfig configures the direct Go /v1/decisions HTTP client.
type HTTPConfig struct {
	BaseURL    string
	APIKey     string
	Model      string
	HTTPClient *http.Client
	Store      store.Store
	Budget     BudgetPolicy
	MaxRetries int
	Now        func() time.Time
}

// HTTPClient speaks POST /v1/decisions directly with caching, retries, and budget guards.
type HTTPClient struct {
	baseURL    string
	apiKey     string
	model      string
	httpClient *http.Client
	store      store.Store
	budget     BudgetPolicy
	maxRetries int
	now        func() time.Time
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
		cfg.HTTPClient = &http.Client{Timeout: 30 * time.Second}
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
	return &HTTPClient{
		baseURL:    cfg.BaseURL,
		apiKey:     cfg.APIKey,
		model:      cfg.Model,
		httpClient: cfg.HTTPClient,
		store:      cfg.Store,
		budget:     cfg.Budget,
		maxRetries: cfg.MaxRetries,
		now:        cfg.Now,
	}
}

type wireRequest struct {
	Model string `json:"model"`
	State struct {
		Content string `json:"content"`
	} `json:"state"`
	Questions map[string]Question `json:"questions"`
}

func (c *HTTPClient) Score(ctx context.Context, slice hunt.EvidenceSlice, hits []hunt.Hit) (Response, error) {
	if slice.SkippedReason != "" {
		return Response{}, fmt.Errorf("cannot score skipped slice: %s", slice.SkippedReason)
	}
	questions := BuildRubric(hits)
	cacheHash := computeCacheKey(c.model, rubricKey(questions), slice.ContentHash)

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

	var reqBody wireRequest
	reqBody.Model = c.model
	reqBody.State.Content = slice.Content
	reqBody.Questions = questions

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
		if err := ValidateResponse(out, questions); err != nil {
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
				RubricVersion: RubricVersion,
				ResponseJSON:  string(raw),
				InputTokens:   out.Usage.InputTokens,
				CreatedAt:     c.now(),
			})
		}
		return out, nil
	}
	return Response{}, lastErr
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
		switch q.Type {
		case "noul":
			if ans.Noul == nil || *ans.Noul < 0 || *ans.Noul > 1 || math.IsNaN(*ans.Noul) {
				return fmt.Errorf("question %q: invalid noul value", name)
			}
		case "choice":
			if ans.Choice == "" {
				return fmt.Errorf("question %q: empty choice", name)
			}
			if err := validateProbSum(name, ans.Probabilities); err != nil {
				return err
			}
		case "score":
			if ans.Score == nil || math.IsNaN(*ans.Score) {
				return fmt.Errorf("question %q: missing score", name)
			}
			if err := validateProbSum(name, ans.Probabilities); err != nil {
				return err
			}
		}
	}
	return nil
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
