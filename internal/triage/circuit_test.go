package triage

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestClassifyProviderErrorQuotaWindow(t *testing.T) {
	err := errors.New("You've reached your 5-hour usage limit. Your Muse window resets at 14:00 UTC.")
	class, pause, summary := ClassifyProviderError(err)
	if class != "quota_exhausted" {
		t.Fatalf("class = %q, want quota_exhausted (summary=%q)", class, summary)
	}
	if pause != 30*time.Minute {
		t.Fatalf("pause = %v, want 30m", pause)
	}
	if !strings.Contains(summary, "5-hour") {
		t.Fatalf("summary = %q, want mention of 5-hour window", summary)
	}
}

func TestClassifyProviderErrorRateLimited(t *testing.T) {
	class, pause, _ := ClassifyProviderError(errors.New("HTTP 429 Too Many Requests"))
	if class != "rate_limited" || pause != 5*time.Minute {
		t.Fatalf("class=%q pause=%v, want rate_limited/5m", class, pause)
	}
}

func TestClassifyProviderErrorAuthFailed(t *testing.T) {
	class, pause, _ := ClassifyProviderError(errors.New("HTTP 401 Unauthorized: invalid api key"))
	if class != "auth_failed" || pause != 15*time.Minute {
		t.Fatalf("class=%q pause=%v, want auth_failed/15m", class, pause)
	}
}

func TestClassifyProviderErrorSentinels(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("provider said stop: %w", ErrQuotaExhausted), "quota_exhausted"},
		{fmt.Errorf("slow down: %w", ErrRateLimited), "rate_limited"},
		{fmt.Errorf("who are you: %w", ErrAuthFailed), "auth_failed"},
	}
	for _, tc := range cases {
		class, _, _ := ClassifyProviderError(tc.err)
		if class != tc.want {
			t.Fatalf("ClassifyProviderError(%v) = %q, want %q", tc.err, class, tc.want)
		}
		if got := ErrorClass(tc.err); got != tc.want {
			t.Fatalf("ErrorClass(%v) = %q, want %q", tc.err, got, tc.want)
		}
	}
}

func TestClassifyProviderErrorScrubsSecretsAndCapsSummary(t *testing.T) {
	secret := "sk-proj-AAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	err := fmt.Errorf("quota exhausted\napi_key=%s %s", secret, strings.Repeat("filler ", 60))
	class, _, summary := ClassifyProviderError(err)
	if class != "quota_exhausted" {
		t.Fatalf("class = %q, want quota_exhausted", class)
	}
	if strings.Contains(summary, secret) {
		t.Fatalf("summary leaked secret: %q", summary)
	}
	if strings.ContainsAny(summary, "\n\r") {
		t.Fatalf("summary contains newline: %q", summary)
	}
	if n := len([]rune(summary)); n > 180 {
		t.Fatalf("summary = %d runes, want capped at 180: %q", n, summary)
	}
}

func TestProviderCircuitQuotaPauseExpiryAndReset(t *testing.T) {
	c := NewProviderCircuit("muse", "L2")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	if class := c.RecordFailure(t0, errors.New("5-hour usage limit reached")); class != "quota_exhausted" {
		t.Fatalf("RecordFailure class = %q, want quota_exhausted", class)
	}
	paused, st := c.IsPaused(t0)
	if !paused {
		t.Fatal("circuit not paused after quota failure")
	}
	if st.State != HealthStateQuotaPaused || st.ErrorClass != "quota_exhausted" {
		t.Fatalf("status = %+v, want quota_paused/quota_exhausted", st)
	}
	if st.PausedUntil == nil || !st.PausedUntil.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("PausedUntil = %v, want %v", st.PausedUntil, t0.Add(30*time.Minute))
	}
	if st.LastFailureAt == nil || !st.LastFailureAt.Equal(t0) {
		t.Fatalf("LastFailureAt = %v, want %v", st.LastFailureAt, t0)
	}
	if paused, _ := c.IsPaused(t0.Add(29 * time.Minute)); !paused {
		t.Fatal("circuit expired before pausedUntil")
	}
	// At/after pausedUntil the circuit is healthy again, preserving the
	// last failure timestamp for visibility.
	paused, st = c.IsPaused(t0.Add(30 * time.Minute))
	if paused {
		t.Fatal("circuit still paused at pausedUntil")
	}
	if st.State != HealthStateHealthy || st.PausedUntil != nil {
		t.Fatalf("status after expiry = %+v, want healthy with no pause", st)
	}
	if st.LastFailureAt == nil || !st.LastFailureAt.Equal(t0) {
		t.Fatalf("LastFailureAt after expiry = %v, want preserved %v", st.LastFailureAt, t0)
	}

	// Reset clears an active pause outright.
	c.RecordFailure(t0.Add(31*time.Minute), errors.New("HTTP 402 Payment Required"))
	if paused, _ := c.IsPaused(t0.Add(31 * time.Minute)); !paused {
		t.Fatal("circuit not paused after HTTP 402 failure")
	}
	c.Reset()
	paused, st = c.IsPaused(t0.Add(31 * time.Minute))
	if paused || st.State != HealthStateHealthy || st.ConsecutiveFailures != 0 {
		t.Fatalf("status after Reset = paused:%v %+v, want unpaused healthy/0 failures", paused, st)
	}
}

func TestProviderCircuitDegradedAfterThreeGenericFailures(t *testing.T) {
	c := NewProviderCircuit("omp", "L2/L3")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	for i := 1; i != 4; i++ {
		if class := c.RecordFailure(t0, fmt.Errorf("boom %d", i)); class != "error" {
			t.Fatalf("RecordFailure generic %d class = %q, want error", i, class)
		}
		paused, st := c.IsPaused(t0)
		if i < 3 && paused {
			t.Fatalf("circuit paused after only %d generic failures", i)
		}
		if i == 3 {
			if !paused || st.State != HealthStateDegraded {
				t.Fatalf("after 3 generic failures paused=%v status=%+v, want degraded pause", paused, st)
			}
			if st.PausedUntil == nil || !st.PausedUntil.Equal(t0.Add(2*time.Minute)) {
				t.Fatalf("PausedUntil = %v, want %v", st.PausedUntil, t0.Add(2*time.Minute))
			}
		}
	}
	// Success clears the consecutive count and pause.
	gen, _, _ := c.Begin(t0)
	c.RecordSuccess(t0.Add(time.Minute), gen)
	if paused, st := c.IsPaused(t0.Add(time.Minute)); paused || st.ConsecutiveFailures != 0 || st.LastSuccessAt == nil {
		t.Fatalf("after success paused=%v status=%+v, want cleared", paused, st)
	}
}

func TestMuseRunnerPausedFailsFastWithoutExec(t *testing.T) {
	runner := &MuseRunner{cfg: MuseConfig{Binary: "/nonexistent-nightjar-muse-binary"}}
	// Zero-value runner must lazily init its circuit without panicking.
	runner.ensureCircuit().RecordFailure(time.Now().UTC(), errors.New("5-hour usage limit reached"))
	_, err := runner.RunL2(context.Background(), openAITestPacket())
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("paused RunL2 err = %v, want ErrQuotaExhausted", err)
	}
	if strings.Contains(err.Error(), "exec failed") {
		t.Fatalf("paused RunL2 attempted exec: %v", err)
	}
	health := runner.ProviderHealth(time.Now().UTC())
	if len(health) != 1 || health[0].State != HealthStateQuotaPaused || health[0].Provider != "muse" {
		t.Fatalf("health = %+v, want one muse quota_paused entry", health)
	}
	runner.ResetHealth()
	if paused, _ := runner.ensureCircuit().IsPaused(time.Now().UTC()); paused {
		t.Fatal("circuit still paused after ResetHealth")
	}
}

func TestOMPRunnerPausedFailsFastWithoutExec(t *testing.T) {
	runner := &OMPRunner{Binary: "/nonexistent-nightjar-omp-binary"}
	runner.ensureCircuit().RecordFailure(time.Now().UTC(), errors.New("HTTP 429 Too Many Requests"))
	_, err := runner.RunL2(context.Background(), Packet{SessionKey: "ses_omp_paused"})
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("paused OMP RunL2 err = %v, want ErrRateLimited", err)
	}
	if strings.Contains(err.Error(), "omp L2 failed") {
		t.Fatalf("paused OMP run attempted exec: %v", err)
	}
	runner.ResetHealth()
}

func TestOpenAICompatRunnerPausedSkipsHTTP(t *testing.T) {
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()
	store := newFakeOpenAIExecStore()
	runner := openAITestRunnerWithStore(t, srv.URL, store)

	// One healthy call proves the wiring reaches HTTP when not paused.
	if _, err := runner.RunL2(context.Background(), openAITestPacket()); err != nil {
		t.Fatalf("healthy RunL2: %v", err)
	}
	if capture.hitCount() != 1 {
		t.Fatalf("HTTP hits = %d, want 1", capture.hitCount())
	}

	runner.ensureCircuit().RecordFailure(time.Now().UTC(), errors.New("HTTP 401 Unauthorized: invalid api key"))
	_, err := runner.RunL2(context.Background(), openAITestPacket())
	if !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("paused RunL2 err = %v, want ErrAuthFailed", err)
	}
	if capture.hitCount() != 1 {
		t.Fatalf("paused RunL2 made HTTP call: hits = %d, want 1", capture.hitCount())
	}
	if n := store.count(openAITestToday()); n != 1 {
		t.Fatalf("exec store count = %d, want 1 (no daily-cap charge while paused)", n)
	}
	health := runner.ProviderHealth(time.Now().UTC())
	if len(health) != 1 || health[0].State != HealthStateAuthError || health[0].ErrorClass != "auth_failed" {
		t.Fatalf("health = %+v, want one auth_error entry", health)
	}
	runner.ResetHealth()
	if _, err := runner.RunL2(context.Background(), openAITestPacket()); err != nil {
		t.Fatalf("RunL2 after ResetHealth: %v", err)
	}
	if capture.hitCount() != 2 {
		t.Fatalf("HTTP hits after reset = %d, want 2", capture.hitCount())
	}
}

func TestAgentAPIRunnerPausedFailsFast(t *testing.T) {
	runner := &AgentAPIRunner{}
	runner.ensureCircuit().RecordFailure(time.Now().UTC(), errors.New("quota exhausted"))
	_, err := runner.RunL2(context.Background(), Packet{SessionKey: "ses_agent_paused"})
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("paused AgentAPI RunL2 err = %v, want ErrQuotaExhausted", err)
	}
	runner.ResetHealth()
}

func TestZeroValueRunnersReportHealth(t *testing.T) {
	now := time.Now().UTC()
	runners := []struct {
		runner HealthReporter
		want   string
	}{
		{&MuseRunner{}, "muse"},
		{&OMPRunner{}, "omp"},
		{&OpenAICompatRunner{}, "openai-compat"},
		{&AgentAPIRunner{}, "perplexity-agent"},
	}
	for _, tc := range runners {
		health := tc.runner.ProviderHealth(now)
		if len(health) != 1 || health[0].Provider != tc.want || health[0].State != HealthStateHealthy {
			t.Fatalf("health for %T = %+v, want one healthy %s entry", tc.runner, health, tc.want)
		}
		tc.runner.ResetHealth()
	}
}

func TestTieredRunnerProviderHealthMergesTiers(t *testing.T) {
	now := time.Now().UTC()
	// Distinct tiers: L2 muse healthy, L3 nil off.
	tiered := NewTieredRunner(&MuseRunner{}, nil)
	health := tiered.(HealthReporter).ProviderHealth(now)
	if len(health) != 2 {
		t.Fatalf("distinct-tier health = %+v, want 2 entries", health)
	}
	if health[0].Tier != "L2" || health[0].Provider != "muse" || health[0].State != HealthStateHealthy {
		t.Fatalf("L2 health = %+v, want muse/L2 healthy", health[0])
	}
	if health[1].Tier != "L3" || health[1].Provider != "none" || health[1].State != HealthStateOff {
		t.Fatalf("L3 health = %+v, want none/L3 off", health[1])
	}

	// Shared runner: one L2/L3 entry, no duplication.
	shared := &MuseRunner{}
	tieredShared := NewTieredRunner(shared, shared)
	healthShared := tieredShared.(HealthReporter).ProviderHealth(now)
	// NewTieredRunner returns the shared runner directly.
	if got := tieredShared.(HealthReporter).ProviderHealth(now); len(got) != 1 || got[0].Tier != "L2/L3" {
		t.Fatalf("shared health = %+v, want one L2/L3 entry", got)
	}
	_ = healthShared

	// ResetHealth forwards through the tiered runner without panicking.
	tiered.(HealthReporter).ResetHealth()
}

func TestClassifyProviderErrorRateVsQuotaPrecedence(t *testing.T) {
	class, pause, _ := ClassifyProviderError(errors.New("HTTP 429: insufficient_quota"))
	if class != "quota_exhausted" || pause != 30*time.Minute {
		t.Fatalf("429+insufficient_quota class=%q pause=%v, want quota_exhausted/30m", class, pause)
	}
	class, pause, _ = ClassifyProviderError(errors.New("HTTP 429: rate limit reached"))
	if class != "rate_limited" || pause != 5*time.Minute {
		t.Fatalf("429 rate-limit-reached class=%q pause=%v, want rate_limited/5m", class, pause)
	}
	class, pause, _ = ClassifyProviderError(errors.New("too many requests: limit reached"))
	if class != "rate_limited" || pause != 5*time.Minute {
		t.Fatalf("too-many-requests class=%q pause=%v, want rate_limited/5m", class, pause)
	}
}

func TestProviderCircuitStaleSuccessRejectedByGeneration(t *testing.T) {
	c := NewProviderCircuit("muse", "L2")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	genBefore, paused, _ := c.Begin(t0)
	if paused {
		t.Fatal("fresh circuit paused")
	}
	// A generic failure below the trip threshold does not bump gen.
	c.RecordFailure(t0, errors.New("boom"))
	if genNow, _, _ := c.Begin(t0); genNow != genBefore {
		t.Fatalf("gen bumped on non-tripping failure: %d != %d", genNow, genBefore)
	}
	// Another request trips a quota pause, bumping the generation.
	c.RecordFailure(t0, errors.New("5-hour usage limit reached"))
	genAfter, paused, _ := c.Begin(t0)
	if !paused || genAfter == genBefore {
		t.Fatalf("after quota trip paused=%v gen=%d, want paused with bumped gen (was %d)", paused, genAfter, genBefore)
	}
	// Stale success from the earlier concurrent request is rejected.
	c.RecordSuccess(t0.Add(time.Minute), genBefore)
	paused, st := c.IsPaused(t0.Add(time.Minute))
	if !paused || st.State != HealthStateQuotaPaused {
		t.Fatalf("stale success cleared quota pause: paused=%v status=%+v", paused, st)
	}
	// Current-generation success clears.
	c.RecordSuccess(t0.Add(time.Minute), genAfter)
	paused, st = c.IsPaused(t0.Add(time.Minute))
	if paused || st.ConsecutiveFailures != 0 || st.LastSuccessAt == nil {
		t.Fatalf("current-gen success did not clear: paused=%v status=%+v", paused, st)
	}
	// Reset bumps the generation too.
	c.Reset()
	if genReset, _, _ := c.Begin(t0); genReset == genAfter {
		t.Fatalf("Reset did not bump gen (still %d)", genReset)
	}
}

func TestProviderCircuitPreservesStrongerPause(t *testing.T) {
	c := NewProviderCircuit("openai-compat", "L2/L3")
	t0 := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	c.RecordFailure(t0, errors.New("5-hour quota exhausted"))
	genQuota, _, _ := c.Begin(t0)
	if class := c.RecordFailure(t0.Add(time.Minute), errors.New("HTTP 429 Too Many Requests")); class != "rate_limited" {
		t.Fatalf("second failure class = %q, want rate_limited", class)
	}
	st := c.Status(t0.Add(time.Minute))
	if st.State != HealthStateQuotaPaused || st.ErrorClass != "quota_exhausted" {
		t.Fatalf("status after shorter rate-limit = %+v, want quota pause preserved", st)
	}
	if st.PausedUntil == nil || !st.PausedUntil.Equal(t0.Add(30*time.Minute)) {
		t.Fatalf("PausedUntil = %v, want preserved %v", st.PausedUntil, t0.Add(30*time.Minute))
	}
	if genNow, _, _ := c.Begin(t0); genNow != genQuota {
		t.Fatalf("gen bumped by preserved shorter pause: %d != %d", genNow, genQuota)
	}
	// A later-expiring quota failure does extend the pause.
	c.RecordFailure(t0.Add(2*time.Minute), errors.New("quota exhausted again"))
	st = c.Status(t0.Add(2 * time.Minute))
	if st.PausedUntil == nil || !st.PausedUntil.Equal(t0.Add(32*time.Minute)) {
		t.Fatalf("PausedUntil after extension = %v, want %v", st.PausedUntil, t0.Add(32*time.Minute))
	}
}

func assertCircuitHealthy(t *testing.T, hr HealthReporter, label string) {
	t.Helper()
	health := hr.ProviderHealth(time.Now().UTC())
	if len(health) != 1 || health[0].State != HealthStateHealthy || health[0].ConsecutiveFailures != 0 {
		t.Fatalf("%s health = %+v, want one healthy entry with 0 consecutive failures", label, health)
	}
}

func TestLocalUnavailableRefusalsDoNotTripCircuit(t *testing.T) {
	ctx := context.Background()

	// The circuit itself also refuses to account local refusals.
	direct := NewProviderCircuit("muse", "L2")
	for i := 0; i != 3; i++ {
		if class := direct.RecordFailure(time.Now().UTC(), fmt.Errorf("%w: daily cap reached", ErrTriageUnavailable)); class != "unavailable" {
			t.Fatalf("direct RecordFailure(unavailable) class = %q, want unavailable", class)
		}
	}
	if paused, st := direct.IsPaused(time.Now().UTC()); paused || st.ConsecutiveFailures != 0 {
		t.Fatalf("direct unavailable failures tripped circuit: paused=%v status=%+v", paused, st)
	}

	// Muse daily cap (180/200-style local budget refusal).
	museStore := newFakeOpenAIExecStore()
	museStore.seed(openAITestToday(), 1)
	museRunner := NewMuseRunner(MuseConfig{Binary: "/nonexistent-nightjar-muse-binary", MaxExecsPerDay: 1, MaxConcurrentExecs: 2})
	museRunner.SetExecStore(museStore)
	for i := 0; i != 3; i++ {
		if _, err := museRunner.RunL2(ctx, openAITestPacket()); !errors.Is(err, ErrTriageUnavailable) {
			t.Fatalf("muse capped RunL2 err = %v, want ErrTriageUnavailable", err)
		}
	}
	assertCircuitHealthy(t, museRunner, "muse cap")

	// OpenAI-compat daily cap: no HTTP call, no circuit accounting.
	capture := &openAITestCapture{}
	srv := httptest.NewServer(capture.handler())
	defer srv.Close()
	openAIStore := newFakeOpenAIExecStore()
	openAIStore.seed(openAITestToday(), 180)
	openAIRunner := openAITestRunnerWithStore(t, srv.URL, openAIStore)
	for i := 0; i != 3; i++ {
		if _, err := openAIRunner.RunL2(ctx, openAITestPacket()); !errors.Is(err, ErrTriageUnavailable) {
			t.Fatalf("openai capped RunL2 err = %v, want ErrTriageUnavailable", err)
		}
	}
	if capture.hitCount() != 0 {
		t.Fatalf("capped openai RunL2 made %d HTTP calls, want 0", capture.hitCount())
	}
	assertCircuitHealthy(t, openAIRunner, "openai cap")

	// AgentAPI missing client is a local configuration refusal.
	agentRunner := &AgentAPIRunner{}
	for i := 0; i != 3; i++ {
		if _, err := agentRunner.RunL2(ctx, Packet{SessionKey: "ses_agent_local"}); !errors.Is(err, ErrTriageUnavailable) {
			t.Fatalf("agent nil-client RunL2 err = %v, want ErrTriageUnavailable", err)
		}
	}
	assertCircuitHealthy(t, agentRunner, "agentapi nil client")

	// OMP: cap refusals and missing binary never record failures.
	ompRunner := &OMPRunner{Binary: "/nonexistent-nightjar-omp-binary"}
	for i := 0; i != 3; i++ {
		err := ompRunner.recordCircuitFailure(fmt.Errorf("%w: omp daily triage cap reached", ErrTriageUnavailable))
		if !errors.Is(err, ErrTriageUnavailable) {
			t.Fatalf("omp cap refusal err = %v, want ErrTriageUnavailable", err)
		}
	}
	assertCircuitHealthy(t, ompRunner, "omp cap")
	if _, err := ompRunner.RunL2(ctx, openAITestPacket()); err == nil {
		t.Fatal("omp missing-binary RunL2 succeeded, want exec failure")
	}
	assertCircuitHealthy(t, ompRunner, "omp missing binary")
}

func TestOpenAICompatRunner429InsufficientQuotaSnippet(t *testing.T) {
	secret := "sk-proj-" + strings.Repeat("A", 32)
	handler := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(429)
		fmt.Fprintf(w, `{"error":{"code":"insufficient_quota","type":"insufficient_quota","message":"quota exceeded for key %s"}}`, secret)
	}
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()
	store := newFakeOpenAIExecStore()
	runner := openAITestRunnerWithStore(t, srv.URL, store)
	before := time.Now().UTC()
	_, err := runner.RunL2(context.Background(), openAITestPacket())
	if !errors.Is(err, ErrQuotaExhausted) {
		t.Fatalf("429 insufficient_quota err = %v, want ErrQuotaExhausted", err)
	}
	if !strings.Contains(err.Error(), "insufficient_quota") {
		t.Fatalf("err missing structured code: %v", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("err leaked secret: %v", err)
	}
	if n := store.count(openAITestToday()); n != 0 {
		t.Fatalf("store count = %d, want 0 (non-200 never charges)", n)
	}
	health := runner.ProviderHealth(time.Now().UTC())
	if len(health) != 1 || health[0].State != HealthStateQuotaPaused || health[0].ErrorClass != "quota_exhausted" {
		t.Fatalf("health = %+v, want quota_paused/quota_exhausted", health)
	}
	until := health[0].PausedUntil
	if until == nil || !until.After(before.Add(29*time.Minute)) || !until.Before(before.Add(31*time.Minute)) {
		t.Fatalf("PausedUntil = %v, want about 30m after %v", until, before)
	}
}
