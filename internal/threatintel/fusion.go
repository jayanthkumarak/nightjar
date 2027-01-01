package threatintel

import (
	"context"
	"reflect"
	"strings"
	"sync"
	"time"
)

// FuseResults combines provider verdicts for one IOC. Confirmed malicious
// wins. GreyNoise RIOT benign suppresses OTX-only suspicion (OTX alone
// never upgrades to malicious and never outweighs RIOT) but never
// suppresses a confirmed malicious verdict from another provider.
func FuseResults(ioc IOC, results []ProviderResult) IOCReport {
	report := IOCReport{IOC: ioc, Providers: results}
	if ioc.Allowlisted {
		report.Verdict = VerdictAllowlisted
		report.Summary = "allowlisted domain: skipped external reputation checks"
		return report
	}
	var malicious, suspicious, riot, clean, unknown, errs []ProviderResult
	for _, r := range results {
		switch r.Verdict {
		case VerdictMalicious:
			malicious = append(malicious, r)
		case VerdictSuspicious:
			suspicious = append(suspicious, r)
		case VerdictRIOTBenign:
			riot = append(riot, r)
		case VerdictClean:
			clean = append(clean, r)
		case VerdictUnknown:
			unknown = append(unknown, r)
		case VerdictError:
			errs = append(errs, r)
		}
	}
	switch {
	case len(malicious) > 0:
		report.Verdict = VerdictMalicious
		report.Summary = decisiveSummary(malicious)
	case len(riot) > 0 && len(suspicious) > 0 && onlyOTXSuspicious(suspicious):
		report.Verdict = VerdictRIOTBenign
		report.Summary = decisiveSummary(riot) + " (suppresses OTX-only suspicion)"
	case len(suspicious) > 0:
		report.Verdict = VerdictSuspicious
		report.Summary = decisiveSummary(suspicious)
	case len(riot) > 0:
		report.Verdict = VerdictRIOTBenign
		report.Summary = decisiveSummary(riot)
	case len(clean) > 0:
		report.Verdict = VerdictClean
		report.Summary = decisiveSummary(clean)
	case len(unknown) > 0:
		report.Verdict = VerdictUnknown
		report.Summary = decisiveSummary(unknown)
	default:
		report.Verdict = VerdictUnknown
		if len(errs) > 0 {
			report.Summary = "all threat-intel providers errored; treating as unknown"
		} else {
			report.Summary = "no threat-intel providers configured or applicable"
		}
	}
	return report
}

func onlyOTXSuspicious(results []ProviderResult) bool {
	for _, r := range results {
		if r.Provider != ProviderOTX {
			return false
		}
	}
	return true
}

func decisiveSummary(results []ProviderResult) string {
	parts := make([]string, 0, len(results))
	for _, r := range results {
		s := r.Provider
		if r.Summary != "" {
			s += ": " + sanitizeProviderText(r.Summary)
		}
		parts = append(parts, s)
	}
	return truncate(strings.Join(parts, "; "), 400)
}

// --- rate limiter (token bucket) ---

type rateLimiter struct {
	mu           sync.Mutex
	tokens       float64
	capacity     float64
	refillPerSec float64
	last         time.Time
	now          func() time.Time
}

func newRateLimiter(perMinute int, now func() time.Time) *rateLimiter {
	if perMinute == 0 {
		perMinute = 60
	}
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &rateLimiter{
		tokens:       float64(perMinute),
		capacity:     float64(perMinute),
		refillPerSec: float64(perMinute) / 60.0,
		last:         now(),
		now:          now,
	}
}

func (l *rateLimiter) refillLocked() {
	now := l.now()
	elapsed := now.Sub(l.last).Seconds()
	if elapsed > 0 {
		l.tokens += elapsed * l.refillPerSec
		if l.tokens > l.capacity {
			l.tokens = l.capacity
		}
		l.last = now
	}
}

// tryAcquire consumes a token without ever waiting (TI-06). A cancelled
// context never consumes a token (TI-05).
func (l *rateLimiter) tryAcquire(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.refillLocked()
	if l.tokens >= 1 {
		l.tokens--
		return true
	}
	return false
}

// acquire waits for a token or ctx cancellation, in sleeps of at most
// 3 seconds so a deadline/cancel is always honoured promptly (TI-06).
func (l *rateLimiter) acquire(ctx context.Context) bool {
	for {
		if ctx.Err() != nil {
			return false
		}
		l.mu.Lock()
		l.refillLocked()
		if ctx.Err() != nil {
			l.mu.Unlock()
			return false
		}
		if l.tokens >= 1 {
			l.tokens--
			l.mu.Unlock()
			return true
		}
		deficit := 1 - l.tokens
		wait := time.Second
		if l.refillPerSec > 0 {
			wait = time.Duration(deficit / l.refillPerSec * float64(time.Second))
		}
		if wait > 3*time.Second {
			wait = 3 * time.Second
		}
		l.mu.Unlock()
		if wait == 0 {
			wait = time.Millisecond
		}
		timer := time.NewTimer(wait)
		cases := []reflect.SelectCase{
			{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(ctx.Done())},
			{Dir: reflect.SelectRecv, Chan: reflect.ValueOf(timer.C)},
		}
		chosen, _, _ := reflect.Select(cases)
		timer.Stop()
		if chosen == 0 {
			return false
		}
	}
}

// --- circuit breaker ---

const (
	breakerThreshold = 5
	breakerCooldown  = 60 * time.Second
)

type circuitBreaker struct {
	mu        sync.Mutex
	failures  int
	openUntil time.Time
	now       func() time.Time
}

func newCircuitBreaker(now func() time.Time) *circuitBreaker {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &circuitBreaker{now: now}
}

func (b *circuitBreaker) allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.openUntil.IsZero() {
		return true
	}
	if b.now().Before(b.openUntil) {
		return false
	}
	// Cooldown elapsed: half-open (L-09). Allow a single trial call: park
	// the failure count one below the threshold so the very next failure
	// re-opens immediately, while a success resets it to zero.
	b.openUntil = time.Time{}
	b.failures = breakerThreshold - 1
	return true
}

func (b *circuitBreaker) recordSuccess() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures = 0
	b.openUntil = time.Time{}
}

func (b *circuitBreaker) recordFailure() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.failures++
	if b.failures >= breakerThreshold {
		b.openUntil = b.now().Add(breakerCooldown)
		b.failures = 0
	}
}
