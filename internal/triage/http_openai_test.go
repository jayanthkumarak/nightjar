package triage

import (
	"context"
	"encoding/json"
	"errors"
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
	hits  int
}

func (c *openAITestCapture) handler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var decoded struct {
			Model string `json:"model"`
		}
		_ = json.Unmarshal(body, &decoded)
		c.mu.Lock()
		c.hits++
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

func (c *openAITestCapture) hitCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// fakeOpenAIExecStore is an in-memory ExecCounterStore (with getter, like
// the persistent store) for daily-cap tests.
type fakeOpenAIExecStore struct {
	mu     sync.Mutex
	counts map[string]int
}

func newFakeOpenAIExecStore() *fakeOpenAIExecStore {
	return &fakeOpenAIExecStore{counts: map[string]int{}}
}

func (s *fakeOpenAIExecStore) IncrTriageExecs(day string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[day]++
	return s.counts[day], nil
}

func (s *fakeOpenAIExecStore) GetTriageExecs(day string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[day], nil
}

func (s *fakeOpenAIExecStore) seed(day string, n int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counts[day] = n
}

func (s *fakeOpenAIExecStore) count(day string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[day]
}

func openAITestToday() string { return time.Now().Format("2006-01-02") }

func openAITestRunnerWithStore(t *testing.T, baseURL string, store ExecCounterStore) *OpenAICompatRunner {
	t.Helper()
	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL: baseURL,
		ModelL2: "compat-l2",
		ModelL3: "compat-l3",
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}
	runner.SetExecStore(store)
	return runner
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
		{
			name: "negative MaxConcurrentExecs",
			cfg:  OpenAICompatConfig{BaseURL: "https://example.com", ModelL2: "m", MaxConcurrentExecs: -1},
		},
		{
			name: "negative MaxExecsPerDay",
			cfg:  OpenAICompatConfig{BaseURL: "https://example.com", ModelL2: "m", MaxExecsPerDay: -1},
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

func TestOpenAICompatRunnerExecCapReachedBlocksBeforeServer(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	store := newFakeOpenAIExecStore()
	store.seed(openAITestToday(), DefaultMaxExecsPerDay)
	runner := openAITestRunnerWithStore(t, srv.URL, store)

	_, err := runner.RunL2(context.Background(), openAITestPacket())
	if !errors.Is(err, ErrTriageUnavailable) {
		t.Fatalf("RunL2 at cap error = %v, want ErrTriageUnavailable", err)
	}
	if hits := capture.hitCount(); hits != 0 {
		t.Fatalf("server hits = %d, want 0 (cap must block before HTTP)", hits)
	}
	if got := store.count(openAITestToday()); got != DefaultMaxExecsPerDay {
		t.Fatalf("exec count = %d, want unchanged %d", got, DefaultMaxExecsPerDay)
	}
}

func TestOpenAICompatRunnerExecCapCriticalReserveBoundary(t *testing.T) {
	softLimit := dailyCapLimit(DefaultMaxExecsPerDay, false)
	if softLimit != DefaultMaxExecsPerDay-DailyExecSoftCapReserve {
		t.Fatalf("soft limit = %d, want cap minus reserve %d", softLimit, DefaultMaxExecsPerDay-DailyExecSoftCapReserve)
	}
	cases := []struct {
		name        string
		severityFlr string
		seed        int
		wantErr     bool
		wantHits    int
		wantCount   int
	}{
		{name: "non-critical blocked at soft limit", severityFlr: "low", seed: softLimit, wantErr: true, wantHits: 0, wantCount: softLimit},
		{name: "critical allowed at soft limit", severityFlr: "critical", seed: softLimit, wantErr: false, wantHits: 1, wantCount: softLimit + 1},
		{name: "critical blocked at full cap", severityFlr: "critical", seed: DefaultMaxExecsPerDay, wantErr: true, wantHits: 0, wantCount: DefaultMaxExecsPerDay},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			capture := &openAITestCapture{}
			srv := httptest.NewServer(capture.handler())
			defer srv.Close()

			store := newFakeOpenAIExecStore()
			store.seed(openAITestToday(), tc.seed)
			runner := openAITestRunnerWithStore(t, srv.URL, store)

			pkt := openAITestPacket()
			pkt.Decision.SeverityFloor = tc.severityFlr
			_, err := runner.RunL2(context.Background(), pkt)
			if tc.wantErr {
				if !errors.Is(err, ErrTriageUnavailable) {
					t.Fatalf("RunL2 error = %v, want ErrTriageUnavailable", err)
				}
			} else if err != nil {
				t.Fatalf("RunL2: %v", err)
			}
			if hits := capture.hitCount(); hits != tc.wantHits {
				t.Fatalf("server hits = %d, want %d", hits, tc.wantHits)
			}
			if got := store.count(openAITestToday()); got != tc.wantCount {
				t.Fatalf("exec count = %d, want %d", got, tc.wantCount)
			}
		})
	}
}

func TestOpenAICompatRunnerExecChargeOnSuccessNotOnFailure(t *testing.T) {
	t.Run("success increments by one", func(t *testing.T) {
		capture := &openAITestCapture{}
		srv := httptest.NewServer(capture.handler())
		defer srv.Close()

		store := newFakeOpenAIExecStore()
		runner := openAITestRunnerWithStore(t, srv.URL, store)
		if _, err := runner.RunL2(context.Background(), openAITestPacket()); err != nil {
			t.Fatalf("RunL2: %v", err)
		}
		if got := store.count(openAITestToday()); got != 1 {
			t.Fatalf("exec count after success = %d, want 1", got)
		}
	})

	t.Run("failed 500 does not charge", func(t *testing.T) {
		var mu sync.Mutex
		hits := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			hits++
			mu.Unlock()
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		store := newFakeOpenAIExecStore()
		runner := openAITestRunnerWithStore(t, srv.URL, store)
		if _, err := runner.RunL2(context.Background(), openAITestPacket()); err == nil {
			t.Fatal("RunL2 with 500 server: expected error, got nil")
		}
		mu.Lock()
		gotHits := hits
		mu.Unlock()
		if gotHits != 1 {
			t.Fatalf("server hits = %d, want 1", gotHits)
		}
		if got := store.count(openAITestToday()); got != 0 {
			t.Fatalf("exec count after failure = %d, want 0", got)
		}
	})
}

func TestOpenAICompatRunnerExecCapReachedBlocksRunL3(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	store := newFakeOpenAIExecStore()
	store.seed(openAITestToday(), DefaultMaxExecsPerDay)
	runner := openAITestRunnerWithStore(t, srv.URL, store)

	_, err := runner.RunL3(context.Background(), openAITestPacket(), &Report{}, "test escalation")
	if !errors.Is(err, ErrTriageUnavailable) {
		t.Fatalf("RunL3 at cap error = %v, want ErrTriageUnavailable", err)
	}
	if hits := capture.hitCount(); hits != 0 {
		t.Fatalf("server hits = %d, want 0 (cap must block before HTTP)", hits)
	}
}

func TestOpenAICompatConcurrencyAndInFlightCap(t *testing.T) {
	var mu sync.Mutex
	hits := 0
	concurrent := 0
	maxConcurrentSeen := 0
	released := false
	results := make([]error, 0, 4)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		concurrent++
		if concurrent > maxConcurrentSeen {
			maxConcurrentSeen = concurrent
		}
		mu.Unlock()
		for {
			mu.Lock()
			done := released
			mu.Unlock()
			if done {
				break
			}
			time.Sleep(time.Millisecond)
		}
		mu.Lock()
		concurrent--
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]any{"role": "assistant", "content": openAITestReportContent()}},
			},
		})
	}))
	defer srv.Close()

	store := newFakeOpenAIExecStore()
	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL:            srv.URL,
		ModelL2:            "compat-l2",
		ModelL3:            "compat-l3",
		MaxConcurrentExecs: 2,
		MaxExecsPerDay:     2,
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}
	runner.SetExecStore(store)

	for i := 0; i != 4; i++ {
		go func() {
			_, runErr := runner.RunL2(context.Background(), openAITestPacket())
			mu.Lock()
			results = append(results, runErr)
			mu.Unlock()
		}()
	}

	waitFor := func(what string, cond func() bool) {
		deadline := time.Now().Add(10 * time.Second)
		for {
			mu.Lock()
			ok := cond()
			mu.Unlock()
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitFor("first HTTP exec to reach the server", func() bool { return hits == 1 })
	// With MaxConcurrentExecs=2 the L2 reservation admits only one L2 at a
	// time (pure-L2 traffic: inFlight equals activeL2, so admission needs
	// inFlight below cap-1, i.e. 1), so the other three calls must fail
	// fast with ErrTriageUnavailable while the first exec is blocked.
	waitFor("three concurrent RunL2 calls to fail fast", func() bool { return len(results) == 3 })
	mu.Lock()
	gotHits, gotMax := hits, maxConcurrentSeen
	early := append([]error(nil), results...)
	mu.Unlock()
	if gotHits != 1 {
		t.Fatalf("server hits while first exec blocked = %d, want 1", gotHits)
	}
	if gotMax != 1 {
		t.Fatalf("max concurrent HTTP execs = %d, want 1 (L2 reservation at cap 2)", gotMax)
	}
	for _, rerr := range early {
		if !errors.Is(rerr, ErrTriageUnavailable) {
			t.Fatalf("concurrent RunL2 err = %v, want ErrTriageUnavailable", rerr)
		}
	}

	mu.Lock()
	released = true
	mu.Unlock()
	waitFor("admitted RunL2 to finish", func() bool { return len(results) == 4 })
	mu.Lock()
	finalHits, finalMax := hits, maxConcurrentSeen
	finalResults := append([]error(nil), results...)
	mu.Unlock()
	if finalHits > 2 {
		t.Fatalf("total HTTP hits = %d, want at most 2 (daily cap)", finalHits)
	}
	if finalMax != 1 {
		t.Fatalf("max concurrent HTTP execs = %d, want 1", finalMax)
	}
	succeeded, unavailable := 0, 0
	for _, rerr := range finalResults {
		switch {
		case rerr == nil:
			succeeded++
		case errors.Is(rerr, ErrTriageUnavailable):
			unavailable++
		default:
			t.Fatalf("RunL2 err = %v, want nil or ErrTriageUnavailable", rerr)
		}
	}
	if succeeded != 1 || unavailable != 3 {
		t.Fatalf("RunL2 outcomes = %d succeeded / %d unavailable, want 1 / 3", succeeded, unavailable)
	}
	if got := store.count(openAITestToday()); got != 1 {
		t.Fatalf("exec count = %d, want 1 (only the admitted exec charged)", got)
	}
}

func TestOpenAICompatSharedCapWithMuse(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()

	store := newFakeOpenAIExecStore()
	runner, err := NewOpenAICompatRunner(OpenAICompatConfig{
		BaseURL:            srv.URL,
		ModelL2:            "compat-l2",
		ModelL3:            "compat-l3",
		MaxConcurrentExecs: 2,
		MaxExecsPerDay:     2,
	})
	if err != nil {
		t.Fatalf("NewOpenAICompatRunner: %v", err)
	}
	runner.SetExecStore(store)
	for i := 0; i != 2; i++ {
		if _, err := runner.RunL2(context.Background(), openAITestPacket()); err != nil {
			t.Fatalf("HTTP RunL2 %d: %v", i, err)
		}
	}
	if got := store.count(openAITestToday()); got != 2 {
		t.Fatalf("exec count after HTTP runs = %d, want 2", got)
	}

	museRunner := NewMuseRunner(MuseConfig{MaxConcurrentExecs: 2, MaxExecsPerDay: 2})
	museRunner.SetExecStore(store)
	release, err := museRunner.acquireExec("L2", false)
	if !errors.Is(err, ErrTriageUnavailable) {
		t.Fatalf("Muse acquireExec at shared cap err = %v, want ErrTriageUnavailable", err)
	}
	if release != nil {
		t.Fatal("Muse acquireExec at shared cap returned a release func, want nil")
	}
}
