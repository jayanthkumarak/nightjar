package normalize

import (
	"context"
	"encoding/json"
	"sync"
	"time"
)

// Enrichment holds cached Postgres lookup results for one device/user.
// AllowDisplayName and AllowProjectPath default to false: no clear
// policy flag exists in the policy JSON today, so both stay omitted
// until a flag is defined (see docs/normalizer.md).
type Enrichment struct {
	Hostname         string
	DeviceGroupID    string
	DisplayName      string
	PolicyVersion    int
	RetentionDays    int
	AllowDisplayName bool
	AllowProjectPath bool
}

// Enricher looks up enrichment for a device and user.
type Enricher interface {
	Lookup(ctx context.Context, deviceID, userRef string) (Enrichment, error)
}

// ParsePolicyFlags reads the display-name and project-path flags from
// policy JSON. Recognised keys are allow_display_name and
// allow_project_path, at the top level or under a "normalizer" object.
// Anything else leaves both flags false.
func ParsePolicyFlags(policyJSON []byte) (allowDisplayName, allowProjectPath bool) {
	if len(policyJSON) == 0 {
		return false, false
	}
	var doc struct {
		AllowDisplayName *bool `json:"allow_display_name"`
		AllowProjectPath *bool `json:"allow_project_path"`
		Normalizer       *struct {
			AllowDisplayName *bool `json:"allow_display_name"`
			AllowProjectPath *bool `json:"allow_project_path"`
		} `json:"normalizer"`
	}
	if err := json.Unmarshal(policyJSON, &doc); err != nil {
		return false, false
	}
	if doc.AllowDisplayName != nil {
		allowDisplayName = *doc.AllowDisplayName
	}
	if doc.AllowProjectPath != nil {
		allowProjectPath = *doc.AllowProjectPath
	}
	if doc.Normalizer != nil {
		if doc.Normalizer.AllowDisplayName != nil {
			allowDisplayName = *doc.Normalizer.AllowDisplayName
		}
		if doc.Normalizer.AllowProjectPath != nil {
			allowProjectPath = *doc.Normalizer.AllowProjectPath
		}
	}
	return allowDisplayName, allowProjectPath
}

// CachedEnricher caches Lookup results in memory with a TTL. Lookup
// errors are not cached and return an empty Enrichment, so enrichment
// failure never fails the pipeline.
type CachedEnricher struct {
	inner Enricher
	ttl   time.Duration
	now   func() time.Time

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	enr     Enrichment
	expires time.Time
}

func NewCachedEnricher(inner Enricher, ttl time.Duration) *CachedEnricher {
	if ttl <= 0 {
		ttl = 60 * time.Second
	}
	return &CachedEnricher{inner: inner, ttl: ttl, now: time.Now, cache: make(map[string]cacheEntry)}
}

func (c *CachedEnricher) Lookup(ctx context.Context, deviceID, userRef string) (Enrichment, error) {
	if c == nil || c.inner == nil {
		return Enrichment{}, nil
	}
	key := deviceID + "\x00" + userRef
	c.mu.Lock()
	if e, ok := c.cache[key]; ok && c.now().Before(e.expires) {
		c.mu.Unlock()
		return e.enr, nil
	}
	c.mu.Unlock()

	enr, err := c.inner.Lookup(ctx, deviceID, userRef)
	if err != nil {
		return Enrichment{}, err
	}
	c.mu.Lock()
	c.cache[key] = cacheEntry{enr: enr, expires: c.now().Add(c.ttl)}
	c.mu.Unlock()
	return enr, nil
}

// EnrichOrEmpty returns the lookup result, or an empty Enrichment on
// error. The caller logs the error without record content.
func EnrichOrEmpty(ctx context.Context, e Enricher, deviceID, userRef string) Enrichment {
	if e == nil {
		return Enrichment{}
	}
	enr, err := e.Lookup(ctx, deviceID, userRef)
	if err != nil {
		return Enrichment{}
	}
	return enr
}
