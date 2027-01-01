package threatintel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

// providerRateLimits are free-tier-friendly per-minute budgets.
var providerRateLimits = map[string]int{
	ProviderVirusTotal: 4,
	ProviderAbuseIPDB:  60,
	ProviderAbuseCH:    60,
	ProviderGreyNoise:  6,
	ProviderOTX:        30,
	ProviderInternetDB: 120,
}

func providerRateLimitLabel(name string) string {
	return itoa(providerRateLimits[name]) + "/min"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := false
	if 0 > n {
		neg = true
		n = -n
	}
	var buf [20]byte
	pos := len(buf)
	for n > 0 {
		pos--
		buf[pos] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		pos--
		buf[pos] = '-'
	}
	return string(buf[pos:])
}

// providerOrder is cheapest / highest-precision first.
var providerOrder = []string{
	ProviderInternetDB,
	ProviderGreyNoise,
	ProviderAbuseCH,
	ProviderAbuseIPDB,
	ProviderVirusTotal,
	ProviderOTX,
}

func applicable(name string, ioc IOC) bool {
	switch name {
	case ProviderInternetDB, ProviderGreyNoise:
		// TI-05: both providers are IPv4-only; sending IPv6 earns a 400
		// that would poison their circuit breakers for real IPv4 IOCs.
		if ioc.Type != TypeIP {
			return false
		}
		addr, err := netip.ParseAddr(ioc.Value)
		return err == nil && addr.Is4()
	case ProviderAbuseIPDB:
		return ioc.Type == TypeIP
	case ProviderAbuseCH, ProviderVirusTotal, ProviderOTX:
		return true
	}
	return false
}

func iocTypesFor(name string) []string {
	switch name {
	case ProviderInternetDB, ProviderGreyNoise, ProviderAbuseIPDB:
		return []string{"ip"}
	case ProviderAbuseCH, ProviderVirusTotal, ProviderOTX:
		return []string{"ip", "domain", "url", "sha256", "sha1", "md5"}
	}
	return nil
}

func tierFor(name string) string {
	if name == ProviderInternetDB {
		return "tier0_keyless"
	}
	return "tier1_free_key"
}

func roleFor(name string) string {
	switch name {
	case ProviderInternetDB:
		return "Shodan InternetDB: keyless IP ports/tags/vulns"
	case ProviderGreyNoise:
		return "GreyNoise: RIOT benign and internet scanner noise"
	case ProviderAbuseCH:
		return "abuse.ch: MalwareBazaar, URLhaus, ThreatFox"
	case ProviderAbuseIPDB:
		return "AbuseIPDB: IP abuse confidence and reports"
	case ProviderVirusTotal:
		return "VirusTotal: multi-engine verdicts"
	case ProviderOTX:
		return "AlienVault OTX: pulse corroboration (never malicious alone)"
	}
	return ""
}

// Cache TTLs by verdict.
func cacheTTL(v Verdict) time.Duration {
	switch v {
	case VerdictMalicious, VerdictSuspicious:
		return 6 * time.Hour
	case VerdictError:
		return 15 * time.Minute
	case VerdictUnknown:
		return 1 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// maskHashReport masks a hash IOC value in API output unless providers
// confirmed it malicious or suspicious (H-1), and clears any provider
// Reference URL containing the raw hex so an accidental hex secret is
// never rendered raw.
func maskHashReport(r IOCReport) IOCReport {
	if !isHashType(r.IOC.Type) {
		return r
	}
	if r.Verdict == VerdictMalicious || r.Verdict == VerdictSuspicious {
		return r
	}
	v := r.IOC.Value
	if !isHex(v) || 12 > len(v) {
		return r
	}
	r.IOC.Value = v[:8] + "…" + v[len(v)-4:]
	lower := strings.ToLower(v)
	for i := range r.Providers {
		ref := r.Providers[i].Reference
		if strings.Contains(ref, v) || strings.Contains(strings.ToLower(ref), lower) {
			r.Providers[i].Reference = ""
		}
	}
	return r
}

// Service orchestrates cache, providers, limiters and breakers. The
// config is held in an atomic pointer to an immutable snapshot (TI-11):
// Keychain resolution publishes a fresh copy instead of mutating fields,
// so concurrent Status/CheckEvents readers never race.
type Service struct {
	cfgPtr   atomic.Pointer[Config]
	store    store.Store
	client   *http.Client
	limiters map[string]*rateLimiter
	breakers map[string]*circuitBreaker
	now      func() time.Time

	keychainOnce sync.Once
}

func (s *Service) snapshotCfg() Config {
	if p := s.cfgPtr.Load(); p != nil {
		return *p
	}
	return Config{}
}

// NewService builds a Service. A nil store disables caching.
func NewService(cfg Config, st store.Store) *Service {
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	client := cfg.HTTPClient
	if client == nil {
		client = newHTTPClient(cfg.Timeout)
	}
	s := &Service{
		store:    st,
		client:   client,
		limiters: make(map[string]*rateLimiter),
		breakers: make(map[string]*circuitBreaker),
		now:      func() time.Time { return time.Now().UTC() },
	}
	cfgCopy := cfg
	s.cfgPtr.Store(&cfgCopy)
	for name, perMin := range providerRateLimits {
		s.limiters[name] = newRateLimiter(perMin, s.now)
		s.breakers[name] = newCircuitBreaker(s.now)
	}
	return s
}

// ensureKeychain lazily resolves Keychain keys once, only when enabled
// in config. Never called during LoadConfigFromDefault / startup.
func (s *Service) ensureKeychain() {
	if !s.snapshotCfg().UseKeychain {
		return
	}
	s.keychainOnce.Do(func() {
		cur := s.cfgPtr.Load()
		if cur == nil {
			return
		}
		next := *cur
		for _, name := range []string{ProviderAbuseCH, ProviderAbuseIPDB, ProviderGreyNoise, ProviderVirusTotal, ProviderOTX} {
			pc := next.providerConfigPtr(name)
			if pc == nil || pc.Disabled || strings.TrimSpace(pc.APIKey) != "" {
				continue
			}
			svc := keychainServiceFor(name)
			if svc == "" {
				continue
			}
			if key := strings.TrimSpace(keychainLookup(svc)); key != "" {
				pc.APIKey = key
				pc.KeySource = "keychain:" + svc
			}
		}
		s.cfgPtr.Store(&next)
	})
}

// ConfiguredProviders returns provider names that can make live calls.
func (s *Service) ConfiguredProviders() []string {
	cfgSnap := s.snapshotCfg()
	out := make([]string, 0, len(providerOrder))
	for _, name := range providerOrder {
		if cfgSnap.configured(name) {
			out = append(out, name)
		}
	}
	return out
}

// Status reports engine and provider configuration plus cache counts.
func (s *Service) Status(ctx context.Context) StatusReport {
	s.ensureKeychain()
	cfgSnap := s.snapshotCfg()
	report := StatusReport{
		Enabled:   cfgSnap.Enabled,
		Providers: make([]ProviderStatus, 0, len(providerOrder)),
	}
	if s.store != nil {
		active, malicious, err := s.store.TICacheStats(ctx, s.now())
		if err == nil {
			report.CacheActive = active
			report.CacheMalicious = malicious
		}
	}
	for _, name := range providerOrder {
		pc := cfgSnap.providerConfigFor(name)
		st := ProviderStatus{
			Name:       name,
			Tier:       tierFor(name),
			IOCTypes:   iocTypesFor(name),
			Configured: cfgSnap.configured(name),
			KeySource:  keySourceFor(name, pc),
			EnvVar:     envVarFor(name),
			RateLimit:  providerRateLimitLabel(name),
			Role:       roleFor(name),
		}
		report.Providers = append(report.Providers, st)
	}
	return report
}

func (s *Service) cacheGet(ctx context.Context, provider string, ioc IOC) (ProviderResult, bool) {
	if s.store == nil {
		return ProviderResult{}, false
	}
	entry, ok, err := s.store.GetTICache(ctx, provider, string(ioc.Type), ioc.Value, s.now())
	if err != nil || !ok || entry == nil || Verdict(entry.Verdict) == VerdictError {
		return ProviderResult{}, false
	}
	return sanitizeResult(ProviderResult{
		Provider:  entry.Provider,
		Verdict:   Verdict(entry.Verdict),
		Score:     entry.Score,
		Summary:   summaryFromDetail(entry.DetailJSON),
		Reference: entry.ProviderRef,
		Cached:    true,
	}), true
}

func summaryFromDetail(detail string) string {
	if detail == "" {
		return ""
	}
	var r ProviderResult
	if json.Unmarshal([]byte(detail), &r) == nil {
		return r.Summary
	}
	return ""
}

func (s *Service) cachePut(ctx context.Context, provider string, ioc IOC, res ProviderResult) {
	if s.store == nil {
		return
	}
	// TI-05: never cache errors or results from a cancelled context.
	if res.Verdict == VerdictError || ctx.Err() != nil {
		return
	}
	res = sanitizeResult(res)
	detail, _ := json.Marshal(res)
	now := s.now()
	_ = s.store.PutTICache(ctx, store.TICacheEntry{
		Provider:    provider,
		IOCType:     string(ioc.Type),
		IOCValue:    ioc.Value,
		Verdict:     string(res.Verdict),
		Score:       res.Score,
		ProviderRef: res.Reference,
		DetailJSON:  string(detail),
		FetchedAt:   now,
		ExpiresAt:   now.Add(cacheTTL(res.Verdict)),
	})
}

func (s *Service) callProvider(ctx context.Context, name string, ioc IOC) ProviderResult {
	cfgSnap := s.snapshotCfg()
	pc := cfgSnap.providerConfigFor(name)
	var res ProviderResult
	switch name {
	case ProviderInternetDB:
		res = checkInternetDB(ctx, s.client, pc, ioc)
	case ProviderAbuseCH:
		res = checkAbuseCH(ctx, s.client, pc, ioc)
	case ProviderAbuseIPDB:
		res = checkAbuseIPDB(ctx, s.client, pc, ioc)
	case ProviderGreyNoise:
		res = checkGreyNoise(ctx, s.client, pc, ioc)
	case ProviderVirusTotal:
		res = checkVirusTotal(ctx, s.client, pc, ioc)
	case ProviderOTX:
		res = checkOTX(ctx, s.client, pc, ioc)
	default:
		res = ProviderResult{Provider: name, Verdict: VerdictUnknown, Summary: "unknown provider"}
	}
	return sanitizeResult(res)
}

func (s *Service) checkIOC(ctx context.Context, ioc IOC, cacheOnly bool) IOCReport {
	return s.checkIOCB(ctx, ioc, cacheOnly, false)
}

func (s *Service) checkIOCB(ctx context.Context, ioc IOC, cacheOnly bool, nonBlocking bool) IOCReport {
	if ioc.Allowlisted {
		return maskHashReport(FuseResults(ioc, nil))
	}
	if !cacheOnly {
		s.ensureKeychain()
	}
	cfgSnap := s.snapshotCfg()
	var results []ProviderResult
	confirmedMalicious := false
	for _, name := range providerOrder {
		if !applicable(name, ioc) {
			continue
		}
		if cacheOnly {
			if res, ok := s.cacheGet(ctx, name, ioc); ok {
				results = append(results, res)
				if res.Verdict == VerdictMalicious {
					confirmedMalicious = true
				}
			}
			continue
		}
		if !cfgSnap.configured(name) {
			continue
		}
		// L-01: once confirmed malicious, stop live calls. Cached reads
		// remain allowed only for InternetDB/GreyNoise (kept separate and
		// reachable, unlike the old dead inner condition).
		if confirmedMalicious {
			if name == ProviderInternetDB || name == ProviderGreyNoise {
				if res, ok := s.cacheGet(ctx, name, ioc); ok {
					results = append(results, res)
				}
			}
			continue
		}
		if res, ok := s.cacheGet(ctx, name, ioc); ok {
			results = append(results, res)
			if res.Verdict == VerdictMalicious {
				confirmedMalicious = true
			}
			continue
		}
		breaker := s.breakers[name]
		if breaker != nil && !breaker.allow() {
			results = append(results, ProviderResult{Provider: name, Verdict: VerdictError, Error: "circuit breaker open"})
			continue
		}
		limiter := s.limiters[name]
		if limiter != nil {
			if nonBlocking || cfgSnap.NonBlockingLimit {
				// TI-06: bounded contexts never sleep for a token.
				if !limiter.tryAcquire(ctx) {
					if ctx.Err() != nil {
						results = append(results, ProviderResult{Provider: name, Verdict: VerdictError, Error: "rate limiter: context done"})
					} else {
						results = append(results, ProviderResult{Provider: name, Verdict: VerdictUnknown, Summary: "rate limit reached — retry shortly"})
					}
					continue
				}
			} else if !limiter.acquire(ctx) {
				results = append(results, ProviderResult{Provider: name, Verdict: VerdictError, Error: "rate limiter: context done"})
				continue
			}
		}
		if ctx.Err() != nil {
			results = append(results, ProviderResult{Provider: name, Verdict: VerdictError, Error: "context done"})
			continue
		}
		res := s.callProvider(ctx, name, ioc)
		// TI-05: a cancelled/timed-out caller poisons neither the cache
		// nor the breaker; VerdictError is never cached; only 5xx/429/
		// network failures count against the breaker.
		cancelled := ctx.Err() != nil
		if res.Verdict == VerdictError {
			if !cancelled && breaker != nil && isBreakerFailureResult(res) {
				breaker.recordFailure()
			}
		} else {
			if !cancelled && breaker != nil {
				breaker.recordSuccess()
			}
			if !cancelled {
				s.cachePut(ctx, name, ioc, res)
			}
		}
		results = append(results, res)
		if res.Verdict == VerdictMalicious {
			confirmedMalicious = true
		}
	}
	if results == nil {
		results = []ProviderResult{}
	}
	return maskHashReport(FuseResults(ioc, results))
}

// CheckIOC checks one IOC live (cache first, then providers).
func (s *Service) CheckIOC(ctx context.Context, ioc IOC) IOCReport {
	return s.checkIOC(ctx, ioc, false)
}

// CheckEvents extracts IOCs from events and checks each one. When
// cacheOnly is true it never touches the network or the Keychain. When
// ctx carries a deadline, provider rate limits fail fast (TI-06) instead
// of sleeping for minutes inside an HTTP request.
func (s *Service) CheckEvents(ctx context.Context, events []normalize.AgentEvent, ignorePaths []string, cacheOnly bool) EnrichmentSummary {
	_, hasDeadline := ctx.Deadline()
	return s.checkEventsInternal(ctx, events, ignorePaths, cacheOnly, hasDeadline)
}

// CheckEventsBounded is CheckEvents with a strictly non-blocking rate
// limiter: exhausted providers yield a "rate limit reached" unknown
// verdict immediately rather than blocking the caller.
func (s *Service) CheckEventsBounded(ctx context.Context, events []normalize.AgentEvent, ignorePaths []string, cacheOnly bool) EnrichmentSummary {
	return s.checkEventsInternal(ctx, events, ignorePaths, cacheOnly, true)
}

func (s *Service) checkEventsInternal(ctx context.Context, events []normalize.AgentEvent, ignorePaths []string, cacheOnly bool, nonBlocking bool) EnrichmentSummary {
	if !cacheOnly {
		// TI-11: resolve Keychain BEFORE reporting configured providers.
		s.ensureKeychain()
	}
	cfgSnap := s.snapshotCfg()
	if cfgSnap.NonBlockingLimit {
		nonBlocking = true
	}
	iocs := ExtractIOCs(events, cfgSnap.AllowDomains, ignorePaths)
	summary := EnrichmentSummary{
		CheckedAt:           s.now(),
		TotalExtracted:      len(iocs),
		ConfiguredProviders: s.ConfiguredProviders(),
		Reports:             make([]IOCReport, 0, len(iocs)),
	}
	if summary.ConfiguredProviders == nil {
		summary.ConfiguredProviders = []string{}
	}
	for _, ioc := range iocs {
		report := s.checkIOCB(ctx, ioc, cacheOnly, nonBlocking)
		summary.Reports = append(summary.Reports, report)
		switch report.Verdict {
		case VerdictMalicious:
			summary.MaliciousCount++
		case VerdictSuspicious:
			summary.SuspiciousCount++
		case VerdictRIOTBenign:
			summary.BenignRIOTCount++
		case VerdictAllowlisted:
			summary.AllowlistedCount++
		}
	}
	return summary
}
