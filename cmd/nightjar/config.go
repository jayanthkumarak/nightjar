package main

// User configuration (~/.nightjar/config.yaml).
//
// config.yaml holds plain, non-secret preferences only: triage provider and
// model choices, endpoints, the NAME of the environment variable holding a
// triage API key (triage_api_key_env), and ignore paths. Raw API keys must
// NEVER be written here — LoadUserConfig rejects any plaintext-secret-shaped
// key, and WriteUserConfig stamps a warning header on every file it writes.
// Keep secrets in the environment or the OS keychain instead.

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

// UserConfig is the on-disk user configuration. Every field is optional;
// zero values mean "use the built-in / environment default".
type UserConfig struct {
	Triage          string   `yaml:"triage"`
	L2Provider      string   `yaml:"l2_provider"`
	L3Provider      string   `yaml:"l3_provider"`
	L2Model         string   `yaml:"l2_model"`
	L3Model         string   `yaml:"l3_model"`
	TriageBaseURL   string   `yaml:"triage_base_url"`
	TriageAPIKeyEnv string   `yaml:"triage_api_key_env"`
	TriageOffline   *bool    `yaml:"triage_offline,omitempty"`
	IgnorePaths     []string `yaml:"ignore_paths"`
	ZDR             *bool    `yaml:"zdr,omitempty"`
	Addr            string   `yaml:"addr"`
	Notify          *bool    `yaml:"notify,omitempty"`
}

// plaintextSecretKeyRe matches config keys that look like they carry a raw
// secret value. triage_api_key_env is exempt: it names an environment
// variable, it does not hold a key.
var plaintextSecretKeyRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password)$`)

const userConfigHeader = `# Nightjar user config (~/.nightjar/config.yaml).
# NEVER put raw API keys, secrets, or tokens in this file — use
# triage_api_key_env (the NAME of an env var) or the OS keychain instead.
# config.yaml is rejected at load time if it contains plaintext-secret keys.
`

// DefaultConfigPath returns ~/.nightjar/config.yaml.
func DefaultConfigPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("config: %w", err)
	}
	if home == "" {
		return "", fmt.Errorf("config: home directory is not set")
	}
	return filepath.Join(home, ".nightjar", "config.yaml"), nil
}

// LoadUserConfig reads path. A missing file is not an error: it returns
// (UserConfig{}, false, nil). A file containing any plaintext-secret-shaped
// key (except triage_api_key_env) is rejected.
func LoadUserConfig(path string) (UserConfig, bool, error) {
	cfg, _, exists, err := loadUserConfigWithPresence(path)
	return cfg, exists, err
}

// loadUserConfigWithPresence additionally reports which keys were present
// (lower-cased), so boolean fields can tell "explicitly set to false" apart
// from "unset" when supplying flag defaults.
func loadUserConfigWithPresence(path string) (UserConfig, map[string]bool, bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return UserConfig{}, nil, false, nil
		}
		return UserConfig{}, nil, false, fmt.Errorf("config: read %s: %w", path, err)
	}
	var raw map[string]any
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return UserConfig{}, nil, false, fmt.Errorf("config: parse %s: %w", path, err)
	}
	present := make(map[string]bool, len(raw))
	for key := range raw {
		present[strings.ToLower(key)] = true
	}
	if badKey, ok := findForbiddenSecretKey(raw); ok {
		return UserConfig{}, nil, false, fmt.Errorf("plaintext secret key %q is forbidden in config.yaml; use triage_api_key_env or OS Keychain instead", badKey)
	}
	var cfg UserConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return UserConfig{}, nil, false, fmt.Errorf("config: parse %s: %w", path, err)
	}
	return cfg, present, true, nil
}

// findForbiddenSecretKey recursively inspects decoded YAML maps and slices
// so nested maps (e.g. `extra: { api_key: ... }`), sequence elements, and
// hyphenated key names (`x-api-key`) cannot bypass the plaintext-secret guard.
func findForbiddenSecretKey(v any) (string, bool) {
	switch node := v.(type) {
	case map[string]any:
		for key, val := range node {
			if !strings.EqualFold(key, "triage_api_key_env") && plaintextSecretKeyRe.MatchString(key) {
				return key, true
			}
			if bad, ok := findForbiddenSecretKey(val); ok {
				return bad, true
			}
		}
	case map[any]any:
		for k, val := range node {
			key := fmt.Sprint(k)
			if !strings.EqualFold(key, "triage_api_key_env") && plaintextSecretKeyRe.MatchString(key) {
				return key, true
			}
			if bad, ok := findForbiddenSecretKey(val); ok {
				return bad, true
			}
		}
	case []any:
		for _, elem := range node {
			if bad, ok := findForbiddenSecretKey(elem); ok {
				return bad, true
			}
		}
	}
	return "", false
}

// loadDefaultUserConfig loads the default user config for flag defaults.
// A missing file returns (UserConfig{}, nil). Any other failure — a home
// directory error, a YAML parse error, or a forbidden plaintext secret
// key — returns the error so callers fail closed instead of silently
// dropping security-relevant settings such as ignore_paths or zdr.
func loadDefaultUserConfig() (UserConfig, error) {
	path, err := DefaultConfigPath()
	if err != nil {
		return UserConfig{}, err
	}
	cfg, _, _, err := loadUserConfigWithPresence(path)
	if err != nil {
		return UserConfig{}, err
	}
	return cfg, nil
}

// WriteUserConfig writes cfg to path with 0600 permissions. It refuses to
// overwrite an existing file unless force is set. The write is atomic
// (temp file in the same directory + rename) and the directory is created
// with 0700 permissions.
func WriteUserConfig(path string, cfg UserConfig, force bool) error {
	if !force {
		if _, err := os.Stat(path); err == nil {
			return fmt.Errorf("%s already exists (pass --force to overwrite)", path)
		} else if !os.IsNotExist(err) {
			return fmt.Errorf("config: stat %s: %w", path, err)
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("config: create directory %s: %w", dir, err)
	}
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("config: encode: %w", err)
	}
	content := userConfigHeader + string(data)
	if !strings.HasSuffix(content, "\n") {
		content += "\n"
	}
	tmp, err := os.CreateTemp(dir, ".config-*.yaml.tmp")
	if err != nil {
		return fmt.Errorf("config: create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath) // no-op after a successful rename
	if _, err := tmp.WriteString(content); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: write %s: %w", tmpPath, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("config: chmod %s: %w", tmpPath, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("config: close %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("config: install %s: %w", path, err)
	}
	// Rename preserves the temp file's 0600 mode; chmod again defensively
	// so a pre-existing destination can never leave looser permissions.
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("config: chmod %s: %w", path, err)
	}
	return nil
}
