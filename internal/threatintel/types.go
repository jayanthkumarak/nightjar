// Package threatintel is a privacy-preserving, multi-provider IOC
// reputation engine. It extracts IOCs from agent events, minimizes URLs
// before any external call, consults configured providers behind cache,
// rate limiting and circuit breakers, and fuses verdicts.
package threatintel

import "time"

type IOCType string

const (
	TypeIP     IOCType = "ip"
	TypeDomain IOCType = "domain"
	TypeURL    IOCType = "url"
	TypeSHA256 IOCType = "sha256"
	TypeSHA1   IOCType = "sha1"
	TypeMD5    IOCType = "md5"
)

type Verdict string

const (
	VerdictMalicious   Verdict = "malicious"
	VerdictSuspicious  Verdict = "suspicious"
	VerdictClean       Verdict = "clean"
	VerdictRIOTBenign  Verdict = "riot_benign"
	VerdictAllowlisted Verdict = "allowlisted"
	VerdictUnknown     Verdict = "unknown"
	VerdictError       Verdict = "error"
)

type IOC struct {
	Type        IOCType `json:"type"`
	Value       string  `json:"value"`
	URLRedacted bool    `json:"url_redacted,omitempty"`
	Allowlisted bool    `json:"allowlisted,omitempty"`
	SourceKind  string  `json:"source_kind,omitempty"`
}

type ProviderResult struct {
	Provider  string  `json:"provider"`
	Verdict   Verdict `json:"verdict"`
	Score     float64 `json:"score,omitempty"`
	Summary   string  `json:"summary,omitempty"`
	Reference string  `json:"reference,omitempty"`
	Cached    bool    `json:"cached,omitempty"`
	Error     string  `json:"error,omitempty"`
}

type IOCReport struct {
	IOC       IOC              `json:"ioc"`
	Verdict   Verdict          `json:"verdict"`
	Summary   string           `json:"summary"`
	Providers []ProviderResult `json:"providers,omitempty"`
}

type EnrichmentSummary struct {
	CheckedAt           time.Time   `json:"checked_at"`
	TotalExtracted      int         `json:"total_extracted"`
	MaliciousCount      int         `json:"malicious_count"`
	SuspiciousCount     int         `json:"suspicious_count"`
	BenignRIOTCount     int         `json:"benign_riot_count"`
	AllowlistedCount    int         `json:"allowlisted_count"`
	ConfiguredProviders []string    `json:"configured_providers"`
	Reports             []IOCReport `json:"reports"`
}

type ProviderStatus struct {
	Name       string   `json:"name"`
	Tier       string   `json:"tier"`
	IOCTypes   []string `json:"ioc_types"`
	Configured bool     `json:"configured"`
	KeySource  string   `json:"key_source"`
	EnvVar     string   `json:"env_var,omitempty"`
	RateLimit  string   `json:"rate_limit"`
	Role       string   `json:"role"`
}

type StatusReport struct {
	Enabled        bool             `json:"enabled"`
	CacheActive    int              `json:"cache_active"`
	CacheMalicious int              `json:"cache_malicious"`
	Providers      []ProviderStatus `json:"providers"`
}

// Provider names (stable cache keys and ProviderResult.Provider values).
const (
	ProviderInternetDB = "shodan_internetdb"
	ProviderAbuseCH    = "abusech"
	ProviderAbuseIPDB  = "abuseipdb"
	ProviderGreyNoise  = "greynoise"
	ProviderVirusTotal = "virustotal"
	ProviderOTX        = "otx"
)
