// Package agentapi implements a zero-dependency Go client for the Perplexity
// Agent API (POST https://api.perplexity.ai/v1/agent), providing web-grounded
// security threat investigation, IOC/package lookup, multi-turn follow-ups,
// structured JSON outputs, and verified search_results citation extraction.
//
// Nightjar keeps fast L1 probability detection on the Decisions API
// (POST /v1/decisions with guardian-1-decider) and uses the Agent API here for
// web-grounded threat investigation and swappable L2/L3 triage using the same
// PERPLEXITY_API_KEY environment variable.
package agentapi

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
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

const (
	DefaultBaseURL  = "https://api.perplexity.ai"
	DefaultEffort   = "low"
	KeychainService = "nightjar.perplexity.api_key"
)

// ErrMissingAPIKey indicates neither PERPLEXITY_API_KEY, PPLX_API_KEY, nor macOS Keychain has a key.
var ErrMissingAPIKey = errors.New("Perplexity API key is not configured; save it to macOS Keychain (`security add-generic-password -U -a \"$USER\" -s \"nightjar.perplexity.api_key\" -w`) or export PERPLEXITY_API_KEY")

// ErrBudgetExceeded indicates the in-process Agent API spend/rate budget
// (per-minute requests, per-day requests, or per-day USD estimate) is spent.
var ErrBudgetExceeded = errors.New("agent api budget exceeded")

// keychainNegativeTTL bounds how long an empty/miss keychain result is
// cached. A locked keychain or not-yet-created item must not disable key
// resolution for the life of the process (e.g. in the long-running watcher,
// where the user may unlock/create the item without restarting).
const keychainNegativeTTL = 45 * time.Second

var (
	keychainMu      sync.Mutex
	keychainChecked bool
	keychainCached  string
	// keychainEmptyAt is when the last empty/miss result was recorded;
	// it is only meaningful when keychainChecked && keychainCached == "".
	keychainEmptyAt time.Time
)

// Test seams (unexported; production defaults unchanged).
var (
	keychainNow  = time.Now
	keychainExec = func(ctx context.Context, binary string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, binary, args...).Output()
	}
)

// ResetKeychainCache clears the in-process macOS Keychain lookup cache (primarily for tests).
func ResetKeychainCache() {
	keychainMu.Lock()
	keychainChecked = false
	keychainCached = ""
	keychainEmptyAt = time.Time{}
	keychainMu.Unlock()
}

// securityBinary returns the absolute system path when present so a
// trojaned/missing PATH entry cannot redirect the credential lookup.
func securityBinary() string {
	if _, err := os.Stat("/usr/bin/security"); err == nil {
		return "/usr/bin/security"
	}
	return "security"
}

// APIError wraps a non-200 HTTP response from POST /v1/agent without ever
// exposing the Bearer API key.
type APIError struct {
	StatusCode int
	Type       string
	Code       string
	Message    string
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.StatusCode == http.StatusUnauthorized {
		return fmt.Sprintf("perplexity agent api authentication failed (HTTP 401): %s — verify PERPLEXITY_API_KEY in https://console.perplexity.ai", e.Message)
	}
	if e.Type != "" {
		return fmt.Sprintf("perplexity agent api HTTP %d (%s): %s", e.StatusCode, e.Type, e.Message)
	}
	return fmt.Sprintf("perplexity agent api HTTP %d: %s", e.StatusCode, e.Message)
}

// ResolveAPIKey reads PERPLEXITY_API_KEY first (official standard), falling back
// to legacy PPLX_API_KEY and then Apple macOS Keychain (service
// "nightjar.perplexity.api_key") on darwin hosts. Never logs or prints the secret.
func ResolveAPIKey() string {
	key, _ := ResolveAPIKeyWithSource()
	return key
}

// ResolveAPIKeyWithSource returns the resolved Perplexity API key together with
// a non-sensitive label describing where it came from:
// "env:PERPLEXITY_API_KEY", "env:PPLX_API_KEY", "macos_keychain", or "".
func ResolveAPIKeyWithSource() (string, string) {
	if v := strings.TrimSpace(os.Getenv("PERPLEXITY_API_KEY")); v != "" {
		return v, "env:PERPLEXITY_API_KEY"
	}
	if v := strings.TrimSpace(os.Getenv("PPLX_API_KEY")); v != "" {
		return v, "env:PPLX_API_KEY"
	}
	if v := readMacOSKeychainKey(); v != "" {
		return v, "macos_keychain"
	}
	return "", ""
}

func readMacOSKeychainKey() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("NIGHTJAR_DISABLE_KEYCHAIN"))); v == "1" || v == "true" || v == "yes" {
		return ""
	}
	keychainMu.Lock()
	defer keychainMu.Unlock()
	if keychainChecked {
		if keychainCached != "" {
			// Successful key: cached for process life.
			return keychainCached
		}
		if keychainNow().Sub(keychainEmptyAt) < keychainNegativeTTL {
			// Empty/miss: cached only briefly, then re-attempted.
			return ""
		}
	}

	account := ""
	if u, err := user.Current(); err == nil && u != nil {
		account = strings.TrimSpace(u.Username)
	}
	if account == "" {
		account = strings.TrimSpace(os.Getenv("USER"))
	}
	args := []string{"find-generic-password", "-s", KeychainService, "-w"}
	if account != "" {
		args = []string{"find-generic-password", "-a", account, "-s", KeychainService, "-w"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := keychainExec(ctx, securityBinary(), args...)
	keychainChecked = true
	if err != nil {
		keychainCached = ""
		keychainEmptyAt = keychainNow()
		return ""
	}
	keychainCached = strings.TrimSpace(string(out))
	if keychainCached == "" {
		keychainEmptyAt = keychainNow()
	} else {
		keychainEmptyAt = time.Time{}
	}
	return keychainCached
}

// InputMessage is one turn in an input array for explicit multi-turn replay.
type InputMessage struct {
	Type    string `json:"type"` // "message"
	Role    string `json:"role"` // "user" | "assistant"
	Content string `json:"content"`
}

// Tool enables a built-in Perplexity Agent API tool such as web_search or fetch_url.
type Tool struct {
	Type       string         `json:"type"`
	SearchType string         `json:"search_type,omitempty"`
	MaxResults int            `json:"max_results,omitempty"`
	Filters    map[string]any `json:"filters,omitempty"`
}

// ResponseFormat configures JSON Schema structured output on POST /v1/agent.
type ResponseFormat struct {
	Type       string      `json:"type"` // "json_schema"
	JSONSchema *JSONSchema `json:"json_schema,omitempty"`
}

// JSONSchema defines the named schema object for structured outputs.
type JSONSchema struct {
	Name   string         `json:"name,omitempty"`
	Schema map[string]any `json:"schema"`
}

// Request matches the published POST /v1/agent request schema.
type Request struct {
	Input              any             `json:"input"` // string or []InputMessage
	Instructions       string          `json:"instructions,omitempty"`
	Effort             string          `json:"effort,omitempty"` // low | medium | high
	Model              string          `json:"model,omitempty"`
	Models             []string        `json:"models,omitempty"`
	Tools              []Tool          `json:"tools,omitempty"`
	MaxSteps           int             `json:"max_steps,omitempty"`
	MaxOutputTokens    int             `json:"max_output_tokens,omitempty"`
	PreviousResponseID string          `json:"previous_response_id,omitempty"`
	ResponseFormat     *ResponseFormat `json:"response_format,omitempty"`
	Store              *bool           `json:"store,omitempty"`
}

// Annotation represents a URL citation attached to an output_text block.
type Annotation struct {
	Type       string `json:"type,omitempty"`
	Title      string `json:"title,omitempty"`
	URL        string `json:"url,omitempty"`
	StartIndex int    `json:"start_index,omitempty"`
	EndIndex   int    `json:"end_index,omitempty"`
}

// ContentPart is one element inside a message OutputItem's content array.
type ContentPart struct {
	Type        string       `json:"type"`
	Text        string       `json:"text,omitempty"`
	Annotations []Annotation `json:"annotations,omitempty"`
}

// SearchResult is one verified web search citation returned in output[type="search_results"].
type SearchResult struct {
	ID          int    `json:"id,omitempty"`
	Title       string `json:"title,omitempty"`
	URL         string `json:"url,omitempty"`
	Snippet     string `json:"snippet,omitempty"`
	Date        string `json:"date,omitempty"`
	LastUpdated string `json:"last_updated,omitempty"`
	Source      string `json:"source,omitempty"`
}

// OutputItem is one heterogeneous item in Response.Output.
type OutputItem struct {
	Type    string         `json:"type"` // "message" | "search_results" | ...
	ID      string         `json:"id,omitempty"`
	Role    string         `json:"role,omitempty"`
	Status  string         `json:"status,omitempty"`
	Content []ContentPart  `json:"content,omitempty"`
	Queries []string       `json:"queries,omitempty"`
	Results []SearchResult `json:"results,omitempty"`
}

// Cost reports USD cost breakdown returned by POST /v1/agent.
type Cost struct {
	Currency      string  `json:"currency,omitempty"`
	InputCost     float64 `json:"input_cost,omitempty"`
	OutputCost    float64 `json:"output_cost,omitempty"`
	ToolCallsCost float64 `json:"tool_calls_cost,omitempty"`
	TotalCost     float64 `json:"total_cost,omitempty"`
}

// Usage reports token counts and cost from POST /v1/agent.
type Usage struct {
	InputTokens  int64 `json:"input_tokens"`
	OutputTokens int64 `json:"output_tokens"`
	TotalTokens  int64 `json:"total_tokens"`
	Cost         *Cost `json:"cost,omitempty"`
}

// ErrorInfo captures API-level error payloads.
type ErrorInfo struct {
	Message string `json:"message"`
	Code    any    `json:"code"`
	Type    string `json:"type"`
}

// IncompleteDetails explains why status == "incomplete".
type IncompleteDetails struct {
	Reason string `json:"reason"`
}

// Response matches the published POST /v1/agent JSON response.
type Response struct {
	ID                string             `json:"id"`
	Object            string             `json:"object"`
	CreatedAt         int64              `json:"created_at"`
	Model             string             `json:"model"`
	Effort            string             `json:"effort,omitempty"`
	Status            string             `json:"status"`
	Output            []OutputItem       `json:"output"`
	Usage             *Usage             `json:"usage,omitempty"`
	Error             *ErrorInfo         `json:"error,omitempty"`
	IncompleteDetails *IncompleteDetails `json:"incomplete_details,omitempty"`
}

// OutputText aggregates all assistant output_text blocks (mirroring SDK output_text).
func (r *Response) OutputText() string {
	var b strings.Builder
	for _, item := range r.Output {
		if item.Type != "message" {
			continue
		}
		for _, part := range item.Content {
			if part.Type == "output_text" && part.Text != "" {
				b.WriteString(part.Text)
			}
		}
	}
	return b.String()
}

// SearchResults extracts all verified search_results entries across output items,
// deduplicated by URL (authoritative citation list per Perplexity docs).
func (r *Response) SearchResults() []SearchResult {
	var out []SearchResult
	seen := make(map[string]struct{})
	for _, item := range r.Output {
		if item.Type != "search_results" {
			continue
		}
		for _, sr := range item.Results {
			if sr.URL == "" {
				continue
			}
			if _, ok := seen[sr.URL]; ok {
				continue
			}
			seen[sr.URL] = struct{}{}
			out = append(out, sr)
		}
	}
	return out
}

// Annotations collects all URL annotations present on output_text content parts.
func (r *Response) Annotations() []Annotation {
	var out []Annotation
	seen := make(map[string]struct{})
	for _, item := range r.Output {
		if item.Type != "message" {
			continue
		}
		for _, part := range item.Content {
			if part.Type != "output_text" {
				continue
			}
			for _, ann := range part.Annotations {
				if ann.URL == "" {
					continue
				}
				if _, ok := seen[ann.URL]; ok {
					continue
				}
				seen[ann.URL] = struct{}{}
				out = append(out, ann)
			}
		}
	}
	return out
}

// Citations merges verified SearchResults and Annotations into a clean deduplicated list.
func (r *Response) Citations() []Citation {
	var out []Citation
	seen := make(map[string]struct{})
	for _, sr := range r.SearchResults() {
		if sr.URL == "" {
			continue
		}
		seen[sr.URL] = struct{}{}
		out = append(out, Citation{
			Title:   sr.Title,
			URL:     sr.URL,
			Snippet: sr.Snippet,
			Date:    sr.Date,
		})
	}
	for _, ann := range r.Annotations() {
		if ann.URL == "" {
			continue
		}
		if _, ok := seen[ann.URL]; ok {
			continue
		}
		seen[ann.URL] = struct{}{}
		out = append(out, Citation{
			Title: ann.Title,
			URL:   ann.URL,
		})
	}
	return out
}

// Citation is a verified web source returned alongside an Agent API answer.
type Citation struct {
	Title   string `json:"title"`
	URL     string `json:"url"`
	Snippet string `json:"snippet,omitempty"`
	Date    string `json:"date,omitempty"`
}

// Config configures a Perplexity Agent API Client.
type Config struct {
	BaseURL     string
	APIKey      string
	HTTPClient  *http.Client
	Store       store.Store
	IgnorePaths []string
	ZDRMode     bool // When true, omits store:true and previous_response_id per ZDR docs
	MaxRetries  int
	Now         func() time.Time
	// AllowInsecureLocalhost is a test-only escape hatch permitting
	// plaintext HTTP to non-loopback hosts. Production callers must leave
	// it false: NewClient records a base-URL error and requests fail.
	AllowInsecureLocalhost bool
	// Spend budget ceilings. Values <= 0 fall back to NewClient defaults
	// (12/min, 300/day, 2.00 USD/day, 0.01 USD/request estimate). The USD
	// figure is an estimate only: the breaker is a spend ceiling, not
	// billing truth (actual cost is reported by the API in Usage).
	MaxRequestsPerMinute       int
	MaxRequestsPerDay          int
	MaxUSDPerDay               float64
	EstimatedCostPerRequestUSD float64
}

// Client calls POST /v1/agent with redaction, Retry-After backoff, and cost logging.
type Client struct {
	baseURL     string
	apiKey      string
	httpClient  *http.Client
	store       store.Store
	ignorePaths []string
	scrubber    *redact.Scrubber
	zdrMode     bool
	maxRetries  int
	now         func() time.Time
	demoMode    bool
	baseErr     error

	maxRequestsPerMinute       int
	maxRequestsPerDay          int
	maxUSDPerDay               float64
	estimatedCostPerRequestUSD float64

	mu           sync.Mutex
	minuteWindow []time.Time
	dayKey       string
	dayCount     int
	dayUSD       float64

	flightMu sync.Mutex
	flights  map[string]*flightCall
}

// flightCall is one in-flight AskWebGrounded execution shared by identical
// concurrent callers (singleflight, in-flight duration only).
type flightCall struct {
	done   chan struct{}
	answer *WebAnswer
	err    error
}

// IsConfigured reports whether an API key is present on this client.
func (c *Client) IsConfigured() bool {
	return c != nil && strings.TrimSpace(c.apiKey) != ""
}

// NewClient constructs a Perplexity Agent API client.
func NewClient(cfg Config) *Client {
	base := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if base == "" {
		base = DefaultBaseURL
	}
	hc := cfg.HTTPClient
	if hc == nil {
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
		hc = &http.Client{Timeout: 90 * time.Second, Transport: tr}
	}
	retries := cfg.MaxRetries
	if retries <= 0 {
		retries = 3
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	key := strings.TrimSpace(cfg.APIKey)
	if key == "" {
		key = ResolveAPIKey()
	}
	perMinute := cfg.MaxRequestsPerMinute
	if perMinute <= 0 {
		perMinute = 12
	}
	perDay := cfg.MaxRequestsPerDay
	if perDay <= 0 {
		perDay = 300
	}
	maxUSDPerDay := cfg.MaxUSDPerDay
	if maxUSDPerDay <= 0 {
		maxUSDPerDay = 2.00
	}
	estimatedCost := cfg.EstimatedCostPerRequestUSD
	if estimatedCost <= 0 {
		// Estimate only: the budget breaker is a spend ceiling, not billing truth.
		estimatedCost = 0.01
	}
	demoMode, baseErr := validateBaseURL(base, cfg.AllowInsecureLocalhost)
	return &Client{
		baseURL:                    base,
		apiKey:                     key,
		httpClient:                 hc,
		store:                      cfg.Store,
		ignorePaths:                append([]string(nil), cfg.IgnorePaths...),
		scrubber:                   redact.NewScrubber(cfg.IgnorePaths),
		zdrMode:                    cfg.ZDRMode,
		maxRetries:                 retries,
		now:                        nowFn,
		demoMode:                   demoMode,
		baseErr:                    baseErr,
		maxRequestsPerMinute:       perMinute,
		maxRequestsPerDay:          perDay,
		maxUSDPerDay:               maxUSDPerDay,
		estimatedCostPerRequestUSD: estimatedCost,
		flights:                    make(map[string]*flightCall),
	}
}

// isLoopbackHost reports whether host is exactly "localhost" or a loopback
// IP literal. Substring/prefix lookalikes (e.g. localhost.evil.com,
// 127.0.0.1.evil.com) are NOT loopback.
func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// validateBaseURL parses base and rejects plaintext HTTP to non-loopback
// hosts (unless the test-only allowInsecureLocalhost escape hatch is set).
// It reports demoMode for plaintext loopback (local emulator) targets.
func validateBaseURL(base string, allowInsecureLocalhost bool) (bool, error) {
	u, err := url.Parse(base)
	if err != nil {
		return false, fmt.Errorf("agent api: invalid base URL: %w", err)
	}
	if u.Hostname() == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return false, fmt.Errorf("agent api: invalid base URL: must be http(s) with a host")
	}
	loopback := isLoopbackHost(u.Hostname())
	if u.Scheme == "http" && !loopback && !allowInsecureLocalhost {
		return false, fmt.Errorf("agent api: refusing plaintext HTTP to non-loopback host %q; use HTTPS or a loopback URL", u.Hostname())
	}
	return u.Scheme == "http" && loopback, nil
}

// validateModelEffort enforces the effort allowlist and rejects model
// strings that look like URLs or contain whitespace. Empty effort is allowed.
func validateModelEffort(effort, model string) error {
	switch strings.ToLower(strings.TrimSpace(effort)) {
	case "", "low", "medium", "high":
	default:
		return fmt.Errorf("agent api: invalid effort %q: must be low, medium, or high", effort)
	}
	m := strings.TrimSpace(model)
	if strings.Contains(m, "://") || strings.ContainsAny(m, " \t\r\n\v\f") {
		return fmt.Errorf("agent api: invalid model %q", model)
	}
	return nil
}

func (c *Client) budgetNow() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

// budgetLimits returns effective ceilings, applying NewClient defaults for
// zero-value clients whose fields were never set.
func (c *Client) budgetLimits() (perMinute int, perDay int, maxUSDPerDay float64, estimatedCostPerRequestUSD float64) {
	perMinute, perDay, maxUSDPerDay, estimatedCostPerRequestUSD = 12, 300, 2.00, 0.01
	if c == nil {
		return perMinute, perDay, maxUSDPerDay, estimatedCostPerRequestUSD
	}
	if c.maxRequestsPerMinute > 0 {
		perMinute = c.maxRequestsPerMinute
	}
	if c.maxRequestsPerDay > 0 {
		perDay = c.maxRequestsPerDay
	}
	if c.maxUSDPerDay > 0 {
		maxUSDPerDay = c.maxUSDPerDay
	}
	if c.estimatedCostPerRequestUSD > 0 {
		estimatedCostPerRequestUSD = c.estimatedCostPerRequestUSD
	}
	return perMinute, perDay, maxUSDPerDay, estimatedCostPerRequestUSD
}

func (c *Client) rollDayLocked(now time.Time) {
	today := now.Format("2006-01-02")
	if c.dayKey != today {
		c.dayKey = today
		c.dayCount = 0
		c.dayUSD = 0
	}
}

func (c *Client) pruneMinuteWindowLocked(now time.Time) {
	cutoff := now.Add(-time.Minute)
	kept := c.minuteWindow[:0]
	for _, t := range c.minuteWindow {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	c.minuteWindow = kept
}

// checkBudget prunes the per-minute window, rolls the UTC day, and fails
// (wrapping ErrBudgetExceeded) when any ceiling is already spent.
func (c *Client) checkBudget() error {
	if c == nil {
		return nil
	}
	perMinute, perDay, maxUSDPerDay, estimatedCost := c.budgetLimits()
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.budgetNow()
	c.pruneMinuteWindowLocked(now)
	c.rollDayLocked(now)
	if perMinute > 0 && len(c.minuteWindow) >= perMinute {
		return fmt.Errorf("%w: agent api rate budget exceeded (per-minute)", ErrBudgetExceeded)
	}
	if perDay > 0 && c.dayCount >= perDay {
		return fmt.Errorf("%w: agent api daily budget exceeded (requests)", ErrBudgetExceeded)
	}
	if maxUSDPerDay > 0 && c.dayUSD+estimatedCost > maxUSDPerDay {
		return fmt.Errorf("%w: agent api daily budget exceeded (usd)", ErrBudgetExceeded)
	}
	return nil
}

// chargeBudget records one successful (HTTP 2xx) paid request against the
// per-minute window and the estimated per-day USD spend.
func (c *Client) chargeBudget() {
	if c == nil {
		return
	}
	_, _, _, estimatedCost := c.budgetLimits()
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.budgetNow()
	c.pruneMinuteWindowLocked(now)
	c.rollDayLocked(now)
	c.minuteWindow = append(c.minuteWindow, now)
	c.dayCount++
	c.dayUSD += estimatedCost
}

func flightKey(model, effort, question, prevID string) string {
	sum := sha256.Sum256([]byte(model + "\x00" + effort + "\x00" + question + "\x00" + prevID))
	return hex.EncodeToString(sum[:])
}

// HasAPIKey reports whether an API key is configured (or talking to local demo emulator).
func (c *Client) HasAPIKey() bool {
	return c.apiKey != "" || c.demoMode
}

// IsDemo reports whether this client targets a local loopback emulator.
func (c *Client) IsDemo() bool {
	return c.demoMode
}

// Create sends a raw POST /v1/agent request, honoring ZDR rules and Retry-After.
func (c *Client) Create(ctx context.Context, req Request) (*Response, error) {
	if c.baseErr != nil {
		return nil, c.baseErr
	}
	if err := validateModelEffort(req.Effort, req.Model); err != nil {
		return nil, err
	}
	for _, m := range req.Models {
		if err := validateModelEffort("", m); err != nil {
			return nil, err
		}
	}
	req.Effort = strings.ToLower(strings.TrimSpace(req.Effort))
	req.Model = strings.TrimSpace(req.Model)
	if err := c.checkBudget(); err != nil {
		return nil, err
	}
	if c.apiKey == "" && !c.demoMode {
		return nil, ErrMissingAPIKey
	}

	// Per Perplexity Conversation State docs: ZDR orgs return HTTP 400 if
	// store: true or previous_response_id is supplied.
	if c.zdrMode {
		f := false
		req.Store = &f
		req.PreviousResponseID = ""
	}

	payload, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal agent api request: %w", err)
	}

	endpoint := c.baseURL + "/v1/agent"
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(payload))
		if err != nil {
			return nil, fmt.Errorf("build agent api request: %w", err)
		}
		httpReq.Header.Set("Content-Type", "application/json")
		if c.apiKey != "" {
			httpReq.Header.Set("Authorization", "Bearer "+c.apiKey)
		}

		resp, err := c.httpClient.Do(httpReq)
		if err != nil {
			lastErr = err
			if attempt < c.maxRetries && sleepContext(ctx, backoffDelay(attempt, 0)) {
				continue
			}
			return nil, fmt.Errorf("agent api network error: %w", err)
		}
		raw, readErr := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		_ = resp.Body.Close()
		if readErr != nil {
			lastErr = readErr
			if attempt < c.maxRetries && sleepContext(ctx, backoffDelay(attempt, 0)) {
				continue
			}
			return nil, fmt.Errorf("read agent api body: %w", readErr)
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			apiErr := parseAPIError(resp.StatusCode, raw, resp.Header.Get("Retry-After"))
			lastErr = apiErr
			if attempt < c.maxRetries {
				delay := backoffDelay(attempt, apiErr.RetryAfter)
				if !sleepContext(ctx, delay) {
					return nil, ctx.Err()
				}
				continue
			}
			return nil, apiErr
		}
		if resp.StatusCode != http.StatusOK {
			return nil, parseAPIError(resp.StatusCode, raw, "")
		}

		c.chargeBudget()

		var out Response
		if err := json.Unmarshal(raw, &out); err != nil {
			return nil, fmt.Errorf("decode agent api response: %w", err)
		}
		if out.Status == "failed" {
			msg := "agent api response failed"
			if out.Error != nil && out.Error.Message != "" {
				msg = out.Error.Message
			}
			return nil, fmt.Errorf("%s", msg)
		}

		c.recordUsage(ctx, &out)
		return &out, nil
	}
	return nil, lastErr
}

// AskOptions configures a web-grounded question via POST /v1/agent.
type AskOptions struct {
	Question           string
	Instructions       string
	Effort             string // defaults to "low" when Model is empty
	Model              string // optional explicit model override (e.g. "openai/gpt-6-luna")
	PreviousResponseID string // optional multi-turn continuation ID
	PriorTurns         []InputMessage
	Tools              []Tool // defaults to [{"type":"web_search"}] when Model set without Effort
	MaxSteps           int
	MaxOutputTokens    int
	ResponseFormat     *ResponseFormat
}

// WebAnswer is the clean, verified answer returned by AskWebGrounded.
type WebAnswer struct {
	ResponseID      string     `json:"response_id"`
	Model           string     `json:"model"`
	Effort          string     `json:"effort,omitempty"`
	Status          string     `json:"status"`
	Answer          string     `json:"answer"`
	Citations       []Citation `json:"citations"`
	InputTokens     int64      `json:"input_tokens"`
	OutputTokens    int64      `json:"output_tokens"`
	TotalCostUSD    float64    `json:"total_cost_usd"`
	RedactedSecrets int        `json:"redacted_secrets"`
	DemoMode        bool       `json:"demo_mode,omitempty"`
}

// scrubberOrDefault returns the client's stored scrubber (built from
// Config.IgnorePaths in NewClient), falling back for zero-value clients.
func (c *Client) scrubberOrDefault() *redact.Scrubber {
	if c != nil && c.scrubber != nil {
		return c.scrubber
	}
	var paths []string
	if c != nil {
		paths = c.ignorePaths
	}
	return redact.NewScrubber(paths)
}

// FilterIgnoredEvents drops events whose project path, target, tool input, or
// tool result falls inside an operator-configured ignore path. With no ignore
// paths configured this is a no-op (ShouldIgnore always false).
func (c *Client) FilterIgnoredEvents(events []normalize.AgentEvent) []normalize.AgentEvent {
	sc := c.scrubberOrDefault()
	out := make([]normalize.AgentEvent, 0, len(events))
	for _, ev := range events {
		if sc.ShouldIgnore(ev.ProjectPath, ev.Target, ev.ToolInput, ev.ToolResult) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

var agentAPIExternalURLPattern = regexp.MustCompile(`https?://([a-zA-Z0-9._-]+(?::\d+)?(?:/[^\s"'` + "`" + `<>)\]]*)?)`)

// stripWebhookTokenPath reduces an http(s) URL to scheme://host when any path
// segment looks like a token (>=16 chars of [A-Za-z0-9_-]); short paths kept.
func stripWebhookTokenPath(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if len(seg) >= 16 && webhookTokenSegmentRe.MatchString(seg) {
			return u.Scheme + "://" + u.Host
		}
	}
	return raw
}

var webhookTokenSegmentRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// ExtractExternalIndicators returns up to 8 unique non-loopback external URLs
// observed in non-ignored events/slice text, with webhook-token paths stripped.
func (c *Client) ExtractExternalIndicators(events []normalize.AgentEvent, sliceContent string) []string {
	seen := make(map[string]struct{})
	addFrom := func(s string) {
		for _, m := range agentAPIExternalURLPattern.FindAllString(s, 20) {
			lower := strings.ToLower(m)
			if strings.Contains(lower, "://127.0.0.1") || strings.Contains(lower, "://localhost") || strings.Contains(lower, "://0.0.0.0") {
				continue
			}
			if idx := strings.IndexAny(m, "?#"); idx > 0 {
				m = m[:idx]
			}
			m = strings.TrimRight(m, ".,;:")
			m = stripWebhookTokenPath(m)
			if len(m) > 120 {
				m = m[:120]
			}
			seen[m] = struct{}{}
		}
	}
	for _, ev := range c.FilterIgnoredEvents(events) {
		addFrom(ev.Target)
		addFrom(ev.ToolInput)
		addFrom(ev.Text)
	}
	addFrom(sliceContent)
	out := make([]string, 0, len(seen))
	for u := range seen {
		out = append(out, u)
	}
	sort.Strings(out)
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// AskWebGrounded scrubs secrets from the prompt in memory, calls POST /v1/agent
// with web search enabled, and extracts the answer plus verified search_results URLs.
// Identical concurrent calls (same model+effort+question+previous response
// ID) are singleflighted: followers wait for and share the leader's result,
// and the leader's HTTP call charges the budget exactly once. Sequential
// calls are unaffected.
func (c *Client) AskWebGrounded(ctx context.Context, opts AskOptions) (*WebAnswer, error) {
	if err := validateModelEffort(opts.Effort, opts.Model); err != nil {
		return nil, err
	}
	effort := strings.ToLower(strings.TrimSpace(opts.Effort))
	model := strings.TrimSpace(opts.Model)
	if effort == "" && model == "" {
		effort = DefaultEffort
	}
	key := flightKey(model, effort, strings.TrimSpace(opts.Question), strings.TrimSpace(opts.PreviousResponseID))

	c.flightMu.Lock()
	if c.flights == nil {
		c.flights = make(map[string]*flightCall)
	}
	if call, ok := c.flights[key]; ok {
		c.flightMu.Unlock()
		select {
		case <-call.done:
			return call.answer, call.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	call := &flightCall{done: make(chan struct{})}
	c.flights[key] = call
	c.flightMu.Unlock()

	answer, err := c.askWebGrounded(ctx, opts)

	c.flightMu.Lock()
	call.answer = answer
	call.err = err
	delete(c.flights, key)
	close(call.done)
	c.flightMu.Unlock()
	return answer, err
}

func (c *Client) askWebGrounded(ctx context.Context, opts AskOptions) (*WebAnswer, error) {
	if err := validateModelEffort(opts.Effort, opts.Model); err != nil {
		return nil, err
	}
	if err := c.checkBudget(); err != nil {
		return nil, err
	}
	sc := c.scrubberOrDefault()
	cleanQ, _ := sc.Text(strings.TrimSpace(opts.Question))
	if cleanQ == "" {
		return nil, fmt.Errorf("question is required")
	}
	cleanInstr, _ := sc.Text(opts.Instructions)

	effort := strings.ToLower(strings.TrimSpace(opts.Effort))
	model := strings.TrimSpace(opts.Model)
	if effort == "" && model == "" {
		effort = DefaultEffort
	}

	tools := opts.Tools
	if len(tools) == 0 {
		// Always ensure web_search is enabled for web-grounded answers.
		tools = []Tool{{Type: "web_search"}}
	}

	var input any = cleanQ
	if len(opts.PriorTurns) > 0 {
		turns := make([]InputMessage, 0, len(opts.PriorTurns)+1)
		for _, t := range opts.PriorTurns {
			txt, _ := sc.Text(t.Content)
			turns = append(turns, InputMessage{
				Type:    "message",
				Role:    t.Role,
				Content: txt,
			})
		}
		turns = append(turns, InputMessage{
			Type:    "message",
			Role:    "user",
			Content: cleanQ,
		})
		input = turns
	}

	req := Request{
		Input:              input,
		Instructions:       cleanInstr,
		Effort:             effort,
		Model:              model,
		Tools:              tools,
		MaxSteps:           opts.MaxSteps,
		MaxOutputTokens:    opts.MaxOutputTokens,
		PreviousResponseID: strings.TrimSpace(opts.PreviousResponseID),
		ResponseFormat:     opts.ResponseFormat,
	}
	if model != "" && effort == "" && req.MaxSteps == 0 {
		req.MaxSteps = 3
	}

	resp, err := c.Create(ctx, req)
	if err != nil {
		return nil, err
	}
	if resp.Status == "incomplete" {
		reason := "unknown"
		if resp.IncompleteDetails != nil && resp.IncompleteDetails.Reason != "" {
			reason = resp.IncompleteDetails.Reason
		}
		return nil, fmt.Errorf("agent api response incomplete (reason=%s)", reason)
	}

	var inTok, outTok int64
	var totalCost float64
	if resp.Usage != nil {
		inTok = resp.Usage.InputTokens
		outTok = resp.Usage.OutputTokens
		if resp.Usage.Cost != nil {
			totalCost = resp.Usage.Cost.TotalCost
		}
	}

	return &WebAnswer{
		ResponseID:      resp.ID,
		Model:           resp.Model,
		Effort:          resp.Effort,
		Status:          resp.Status,
		Answer:          resp.OutputText(),
		Citations:       resp.Citations(),
		InputTokens:     inTok,
		OutputTokens:    outTok,
		TotalCostUSD:    totalCost,
		RedactedSecrets: sc.RedactionCount(),
		DemoMode:        c.demoMode,
	}, nil
}

// StructuredInvestigation is the schema-enforced JSON output returned when
// Nightjar investigates a security alert using Perplexity Agent API.
// Per Perplexity Output Control docs, citations are NOT placed inside JSON;
// they are read exclusively from output[type="search_results"].results[].
type StructuredInvestigation struct {
	Verdict            string   `json:"verdict"`
	Confidence         float64  `json:"confidence"`
	ExecutiveSummary   string   `json:"executive_summary"`
	ThreatIntelligence string   `json:"threat_intelligence"`
	RecommendedActions []string `json:"recommended_actions"`
}

// InvestigationSchema returns the strict JSON Schema for alert investigations.
func InvestigationSchema() *ResponseFormat {
	return &ResponseFormat{
		Type: "json_schema",
		JSONSchema: &JSONSchema{
			Name: "nightjar_web_investigation",
			Schema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"verdict": map[string]any{
						"type": "string",
						"enum": []string{"true_positive", "likely_malicious", "needs_review", "likely_benign"},
					},
					"confidence": map[string]any{
						"type": "number",
					},
					"executive_summary": map[string]any{
						"type": "string",
					},
					"threat_intelligence": map[string]any{
						"type": "string",
					},
					"recommended_actions": map[string]any{
						"type":  "array",
						"items": map[string]any{"type": "string"},
					},
				},
				"required":             []string{"verdict", "confidence", "executive_summary", "threat_intelligence", "recommended_actions"},
				"additionalProperties": false,
			},
		},
	}
}

func (c *Client) recordUsage(ctx context.Context, resp *Response) {
	if c.store == nil || resp == nil || resp.Usage == nil {
		return
	}
	costUSD := 0.0
	if resp.Usage.Cost != nil {
		costUSD = resp.Usage.Cost.TotalCost
	}
	_ = c.store.RecordUsage(ctx, store.UsageRecord{
		Provider:     "perplexity_agent",
		Model:        resp.Model,
		InputTokens:  resp.Usage.InputTokens,
		OutputTokens: resp.Usage.OutputTokens,
		CostUSD:      costUSD,
		CreatedAt:    c.now(),
	})
}

func parseAPIError(status int, raw []byte, retryAfterHdr string) *APIError {
	apiErr := &APIError{
		StatusCode: status,
		RetryAfter: parseRetryAfter(retryAfterHdr),
	}
	var env struct {
		Error struct {
			Message string `json:"message"`
			Type    string `json:"type"`
			Code    any    `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &env) == nil && env.Error.Message != "" {
		apiErr.Message = env.Error.Message
		apiErr.Type = env.Error.Type
		if env.Error.Code != nil {
			apiErr.Code = fmt.Sprint(env.Error.Code)
		}
		return apiErr
	}
	msg := strings.TrimSpace(string(raw))
	if len(msg) > 240 {
		msg = msg[:240]
	}
	if msg == "" {
		msg = http.StatusText(status)
	}
	apiErr.Message = msg
	return apiErr
}

func parseRetryAfter(hdr string) time.Duration {
	hdr = strings.TrimSpace(hdr)
	if hdr == "" {
		return 0
	}
	if secs, err := strconv.Atoi(hdr); err == nil && secs > 0 {
		if secs > 60 {
			secs = 60
		}
		return time.Duration(secs) * time.Second
	}
	if ts, err := http.ParseTime(hdr); err == nil {
		if d := time.Until(ts); d > 0 {
			if d > 60*time.Second {
				return 60 * time.Second
			}
			return d
		}
	}
	return 0
}

func backoffDelay(attempt int, retryAfter time.Duration) time.Duration {
	base := time.Duration(1<<uint(attempt)) * 250 * time.Millisecond
	if retryAfter > base {
		return retryAfter
	}
	return base
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return true
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
