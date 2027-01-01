// Package policy embeds the policy files Nightjar ships, so a running binary
// can tell its own defaults from same-named files in another repository.
package policy

import (
	"embed"
	"fmt"
)

// Files holds the bundled Gleaner tasks, keyed by path relative to policy/.
//
//go:embed gleaner/audit/.gleaner/audit/task.json
//go:embed gleaner/tune/.gleaner/tune/task.json
//go:embed gleaner/tune-canary/.gleaner/tune/task.json
var Files embed.FS

// customRulesFS holds the custom Numbat rule files Nightjar ships.
// Test fixtures (*_tests.yaml) are deliberately NOT embedded: they are
// purple-team inputs, not runtime rules.
//
//go:embed rules/nightjar-mcp-config.yaml
//go:embed rules/nightjar-agent-rules.yaml
//go:embed rules/nightjar-agent-settings.yaml
//go:embed rules/nightjar-credential-egress.yaml
//go:embed rules/nightjar-reverse-shell.yaml
//go:embed rules/nightjar-download-exec.yaml
//go:embed rules/nightjar-obfuscated-exec.yaml
//go:embed rules/nightjar-credential-store-dump.yaml
//go:embed rules/nightjar-defense-impairment.yaml
//go:embed rules/nightjar-persistence-backdoor.yaml
var customRulesFS embed.FS

// customRuleNames lists the embedded custom Numbat rule files by basename.
var customRuleNames = []string{
	"nightjar-mcp-config.yaml",
	"nightjar-agent-rules.yaml",
	"nightjar-agent-settings.yaml",
	"nightjar-credential-egress.yaml",
	"nightjar-reverse-shell.yaml",
	"nightjar-download-exec.yaml",
	"nightjar-obfuscated-exec.yaml",
	"nightjar-credential-store-dump.yaml",
	"nightjar-defense-impairment.yaml",
	"nightjar-persistence-backdoor.yaml",
}

// EmbeddedCustomRules returns all bundled custom Numbat rule files keyed by
// basename (e.g. "nightjar-mcp-config.yaml") so a standalone binary can
// report — and eventually materialise — its bundled rules without a
// repository checkout on disk.
func EmbeddedCustomRules() (map[string][]byte, error) {
	out := make(map[string][]byte, len(customRuleNames))
	for _, name := range customRuleNames {
		b, err := customRulesFS.ReadFile("rules/" + name)
		if err != nil {
			return nil, fmt.Errorf("policy: embedded custom rule %s: %w", name, err)
		}
		out[name] = b
	}
	return out, nil
}
