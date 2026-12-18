package pg

import (
	"encoding/json"
	"fmt"
)

// AgentConfig is the effective endpoint configuration returned in enroll and config responses.
type AgentConfig struct {
	Agents        []string `json:"agents"`
	EmitMode      string   `json:"emit_mode"`
	ContentMode   string   `json:"content_mode"`
	NumbatVersion *string  `json:"numbat_version"`
	RulesBundle   *string  `json:"rules_bundle"`
	Enforcement   bool     `json:"enforcement"`
}

// DefaultAgentConfig returns the built-in defaults used when no policy exists
// or when a policy omits specific keys (spec lines 183, 704).
func DefaultAgentConfig() AgentConfig {
	return AgentConfig{
		Agents:        []string{},
		EmitMode:      "all",
		ContentMode:   "preview",
		NumbatVersion: nil,
		RulesBundle:   nil,
		Enforcement:   false,
	}
}

type policyOverride struct {
	Agents        *[]string `json:"agents"`
	EmitMode      *string   `json:"emit_mode"`
	ContentMode   *string   `json:"content_mode"`
	NumbatVersion *string   `json:"numbat_version"`
	RulesBundle   *string   `json:"rules_bundle"`
	Enforcement   *bool     `json:"enforcement"`
}

// ResolvePolicyConfig merges a resolved policies row onto DefaultAgentConfig.
// If policy is nil, version 0 and DefaultAgentConfig() are returned.
// config.NumbatVersion is sourced strictly from policy JSON (target version),
// never from devices.numbat_version (last reported version).
func ResolvePolicyConfig(policy *Policy) (int, AgentConfig, error) {
	cfg := DefaultAgentConfig()
	if policy == nil {
		return 0, cfg, nil
	}
	if len(policy.JSON) > 0 {
		var ov policyOverride
		if err := json.Unmarshal(policy.JSON, &ov); err != nil {
			return 0, AgentConfig{}, fmt.Errorf("decode policy %s json: %w", policy.ID, err)
		}
		if ov.Agents != nil {
			if *ov.Agents == nil {
				cfg.Agents = []string{}
			} else {
				cfg.Agents = append([]string(nil), (*ov.Agents)...)
			}
		}
		if ov.EmitMode != nil && *ov.EmitMode != "" {
			cfg.EmitMode = *ov.EmitMode
		}
		if ov.ContentMode != nil && *ov.ContentMode != "" {
			cfg.ContentMode = *ov.ContentMode
		}
		if ov.NumbatVersion != nil {
			v := *ov.NumbatVersion
			cfg.NumbatVersion = &v
		}
		if ov.RulesBundle != nil {
			v := *ov.RulesBundle
			cfg.RulesBundle = &v
		}
		if ov.Enforcement != nil {
			cfg.Enforcement = *ov.Enforcement
		}
	}
	return policy.Version, cfg, nil
}
