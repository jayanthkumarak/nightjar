package threatintel

import (
	"context"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultTimeout bounds one provider HTTP call.
const DefaultTimeout = 5 * time.Second

// ProviderConfig configures one provider. APIKey is never serialized.
// BaseURL is strictly programmatic (yaml:"-"): the agent-writable
// ~/.nightjar/config.yaml can never redirect API keys to an attacker host.
type ProviderConfig struct {
	APIKey    string `json:"-" yaml:"api_key"`
	BaseURL   string `json:"base_url,omitempty" yaml:"-"`
	Disabled  bool   `json:"disabled,omitempty" yaml:"disabled"`
	KeySource string `json:"key_source,omitempty" yaml:"-"`
}

// Config is the threat-intel engine configuration.
type Config struct {
	Enabled      bool          `json:"enabled" yaml:"enabled"`
	Timeout      time.Duration `json:"timeout" yaml:"timeout"`
	AllowDomains []string      `json:"allow_domains,omitempty" yaml:"allow_domains"`
	UseKeychain  bool          `json:"use_keychain,omitempty" yaml:"use_keychain"`
	HTTPClient   *http.Client  `json:"-" yaml:"-"`
	// NonBlockingLimit (programmatic only) makes CheckEvents fail fast
	// with a rate-limit-unknown verdict instead of sleeping for a token.
	NonBlockingLimit bool `json:"-" yaml:"-"`

	InternetDB ProviderConfig `json:"internetdb" yaml:"internetdb"`
	AbuseCH    ProviderConfig `json:"abusech" yaml:"abusech"`
	AbuseIPDB  ProviderConfig `json:"abuseipdb" yaml:"abuseipdb"`
	GreyNoise  ProviderConfig `json:"greynoise" yaml:"greynoise"`
	VirusTotal ProviderConfig `json:"virustotal" yaml:"virustotal"`
	OTX        ProviderConfig `json:"otx" yaml:"otx"`
}

// Provider keychain service names (macOS Keychain generic passwords).
const (
	keychainServiceAbuseCH    = "nightjar.abusech.auth_key"
	keychainServiceAbuseIPDB  = "nightjar.abuseipdb.api_key"
	keychainServiceGreyNoise  = "nightjar.greynoise.api_key"
	keychainServiceVirusTotal = "nightjar.virustotal.api_key"
	keychainServiceOTX        = "nightjar.otx.api_key"
)

// env var names per keyed provider.
const (
	envAbuseCH    = "NIGHTJAR_ABUSECH_AUTH_KEY"
	envAbuseIPDB  = "NIGHTJAR_ABUSEIPDB_KEY"
	envGreyNoise  = "NIGHTJAR_GREYNOISE_KEY"
	envVirusTotal = "NIGHTJAR_VT_API_KEY"
	envOTX        = "NIGHTJAR_OTX_KEY"
)

// keychainLookup resolves one macOS Keychain generic password. It is a
// package var seam for tests; production reads /usr/bin/security.
var keychainLookup = lookupMacOSKeychain

func lookupMacOSKeychain(service string) string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("NIGHTJAR_DISABLE_KEYCHAIN"))); v == "1" || v == "true" || v == "yes" {
		return ""
	}
	account := ""
	if u, err := user.Current(); err == nil && u != nil {
		account = strings.TrimSpace(u.Username)
	}
	if account == "" {
		account = strings.TrimSpace(os.Getenv("USER"))
	}
	args := []string{"find-generic-password", "-s", service, "-w"}
	if account != "" {
		args = []string{"find-generic-password", "-a", account, "-s", service, "-w"}
	}
	binary := "security"
	if _, err := os.Stat("/usr/bin/security"); err == nil {
		binary = "/usr/bin/security"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, args...).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

type fileProvider struct {
	APIKey   string `yaml:"api_key"`
	BaseURL  string `yaml:"base_url"`
	Disabled bool   `yaml:"disabled"`
}

type fileThreatIntel struct {
	Enabled        *bool        `yaml:"enabled"`
	Timeout        string       `yaml:"timeout"`
	TimeoutSeconds int          `yaml:"timeout_seconds"`
	AllowDomains   []string     `yaml:"allow_domains"`
	UseKeychain    bool         `yaml:"use_keychain"`
	InternetDB     fileProvider `yaml:"internetdb"`
	AbuseCH        fileProvider `yaml:"abusech"`
	AbuseIPDB      fileProvider `yaml:"abuseipdb"`
	GreyNoise      fileProvider `yaml:"greynoise"`
	VirusTotal     fileProvider `yaml:"virustotal"`
	OTX            fileProvider `yaml:"otx"`
}

type fileConfig struct {
	ThreatIntel fileThreatIntel `yaml:"threat_intel"`
}

// DefaultConfig returns fast-path defaults: enabled, 5s timeout, keyless
// InternetDB on, keyed providers awaiting env/config/keychain keys.
func DefaultConfig() Config {
	return Config{
		Enabled: true,
		Timeout: DefaultTimeout,
	}
}

// LoadConfigFromDefault reads the optional homeDir/.nightjar/config.yaml
// threat_intel section, then overlays environment keys. It never touches
// the macOS Keychain (startup stays fast); the Service resolves Keychain
// entries lazily on first Status/CheckIOC when UseKeychain is set.
func LoadConfigFromDefault(homeDir string) Config {
	cfg := DefaultConfig()
	if homeDir == "" {
		if h, err := os.UserHomeDir(); err == nil {
			homeDir = h
		}
	}
	if homeDir != "" {
		path := filepath.Join(homeDir, ".nightjar", "config.yaml")
		if raw, err := os.ReadFile(path); err == nil {
			var fc fileConfig
			if yaml.Unmarshal(raw, &fc) == nil {
				applyFile(&cfg, fc.ThreatIntel)
			}
		}
	}
	applyEnv(&cfg)
	cfg.InternetDB.KeySource = "keyless"
	return cfg
}

func applyFile(cfg *Config, ft fileThreatIntel) {
	if ft.Enabled != nil {
		cfg.Enabled = *ft.Enabled
	}
	if ft.Timeout != "" {
		if d, err := time.ParseDuration(ft.Timeout); err == nil && d > 0 {
			if time.Second > d {
				d = time.Second
			}
			cfg.Timeout = d
		}
	} else if ft.TimeoutSeconds > 0 {
		cfg.Timeout = time.Duration(ft.TimeoutSeconds) * time.Second
	}
	if len(ft.AllowDomains) > 0 {
		for _, d := range ft.AllowDomains {
			if nd := normalizeAllowDomain(d); isValidAllowDomain(nd) {
				cfg.AllowDomains = append(cfg.AllowDomains, nd)
			}
		}
	}
	cfg.UseKeychain = ft.UseKeychain
	applyFileProvider(&cfg.InternetDB, ft.InternetDB)
	applyFileProvider(&cfg.AbuseCH, ft.AbuseCH)
	applyFileProvider(&cfg.AbuseIPDB, ft.AbuseIPDB)
	applyFileProvider(&cfg.GreyNoise, ft.GreyNoise)
	applyFileProvider(&cfg.VirusTotal, ft.VirusTotal)
	applyFileProvider(&cfg.OTX, ft.OTX)
}

func applyFileProvider(pc *ProviderConfig, fp fileProvider) {
	if strings.TrimSpace(fp.APIKey) != "" {
		pc.APIKey = strings.TrimSpace(fp.APIKey)
		pc.KeySource = "config.yaml"
	}
	// TI-02: fp.BaseURL from the agent-writable config.yaml is deliberately
	// NEVER honoured. BaseURL stays programmatic-only (httptest servers,
	// future explicitly-trusted wiring) so keys cannot be exfiltrated to
	// http://vt.attacker.tld by editing ~/.nightjar/config.yaml.
	pc.Disabled = fp.Disabled
}

func applyEnv(cfg *Config) {
	applyEnvKey(&cfg.AbuseCH, envAbuseCH)
	applyEnvKey(&cfg.AbuseIPDB, envAbuseIPDB)
	applyEnvKey(&cfg.GreyNoise, envGreyNoise)
	applyEnvKey(&cfg.VirusTotal, envVirusTotal)
	applyEnvKey(&cfg.OTX, envOTX)
}

func applyEnvKey(pc *ProviderConfig, envVar string) {
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		pc.APIKey = v
		pc.KeySource = "env:" + envVar
	}
}

// providerConfigFor returns the ProviderConfig for a provider name.
func (c *Config) providerConfigFor(name string) ProviderConfig {
	switch name {
	case ProviderInternetDB:
		return c.InternetDB
	case ProviderAbuseCH:
		return c.AbuseCH
	case ProviderAbuseIPDB:
		return c.AbuseIPDB
	case ProviderGreyNoise:
		return c.GreyNoise
	case ProviderVirusTotal:
		return c.VirusTotal
	case ProviderOTX:
		return c.OTX
	}
	return ProviderConfig{Disabled: true}
}

func (c *Config) providerConfigPtr(name string) *ProviderConfig {
	switch name {
	case ProviderAbuseCH:
		return &c.AbuseCH
	case ProviderAbuseIPDB:
		return &c.AbuseIPDB
	case ProviderGreyNoise:
		return &c.GreyNoise
	case ProviderVirusTotal:
		return &c.VirusTotal
	case ProviderOTX:
		return &c.OTX
	}
	return nil
}

// configured reports whether a provider can make live calls.
func (c Config) configured(name string) bool {
	if !c.Enabled {
		return false
	}
	pc := c.providerConfigFor(name)
	if pc.Disabled {
		return false
	}
	if name == ProviderInternetDB {
		return true
	}
	return strings.TrimSpace(pc.APIKey) != ""
}

func keySourceFor(name string, pc ProviderConfig) string {
	if name == ProviderInternetDB {
		return "keyless"
	}
	if pc.KeySource != "" && strings.TrimSpace(pc.APIKey) != "" {
		return pc.KeySource
	}
	if strings.TrimSpace(pc.APIKey) != "" {
		return "config.yaml"
	}
	return "not_configured"
}

func envVarFor(name string) string {
	switch name {
	case ProviderAbuseCH:
		return envAbuseCH
	case ProviderAbuseIPDB:
		return envAbuseIPDB
	case ProviderGreyNoise:
		return envGreyNoise
	case ProviderVirusTotal:
		return envVirusTotal
	case ProviderOTX:
		return envOTX
	}
	return ""
}

func keychainServiceFor(name string) string {
	switch name {
	case ProviderAbuseCH:
		return keychainServiceAbuseCH
	case ProviderAbuseIPDB:
		return keychainServiceAbuseIPDB
	case ProviderGreyNoise:
		return keychainServiceGreyNoise
	case ProviderVirusTotal:
		return keychainServiceVirusTotal
	case ProviderOTX:
		return keychainServiceOTX
	}
	return ""
}
