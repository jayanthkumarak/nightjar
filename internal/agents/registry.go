// Package agents defines Nightjar's data-driven multi-agent registry so
// protection works uniformly across a broad range of coding and autonomous AI
// agents (Claude Code, Codex CLI, Cursor, Windsurf, GitHub Copilot, OMP/Pi,
// Muse Code, OpenCode, Cline/Roo Code, Amazon Q, Aider, Hermes/OpenClaw, and
// custom MCP/OTLP agents) without per-agent detection hacks.
package agents

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Profile describes one supported AI agent family and the local security
// surfaces (hook configs, MCP configs, rules files, memory stores) Nightjar
// monitors for tampering and threat-lens routing.
type Profile struct {
	ID            string   `json:"id" yaml:"id"`
	DisplayName   string   `json:"display_name" yaml:"display_name"`
	Category      string   `json:"category" yaml:"category"` // coding_cli | ide_agent | autonomous_agent
	Aliases       []string `json:"aliases" yaml:"aliases"`
	HomeConfigs   []string `json:"home_configs" yaml:"home_configs"`       // relative to $HOME
	ProjectFiles  []string `json:"project_files" yaml:"project_files"`     // relative to workspace root
	RulesPatterns []string `json:"rules_patterns" yaml:"rules_patterns"`   // instruction/rules files
	MCPPatterns   []string `json:"mcp_patterns" yaml:"mcp_patterns"`       // MCP server manifests
}

// SurfaceClass categorizes a file path touched by an agent for fast (<1ms)
// threat-lens triggering and tamper alerting.
type SurfaceClass string

const (
	SurfaceNone           SurfaceClass = ""
	SurfaceAgentRules     SurfaceClass = "agent_rules"
	SurfaceMCPConfig      SurfaceClass = "mcp_config"
	SurfaceAgentSettings  SurfaceClass = "agent_settings"
	SurfaceOSPersistence  SurfaceClass = "os_persistence"
	SurfaceSupplyChain    SurfaceClass = "supply_chain"
	SurfaceCredential     SurfaceClass = "credential"
)

var builtInProfiles = []Profile{
	{
		ID:            "claude-code",
		DisplayName:   "Claude Code",
		Category:      "coding_cli",
		Aliases:       []string{"claude", "claude_code", "claudecode", "anthropic-claude"},
		HomeConfigs:   []string{".claude/settings.json", ".claude/settings.local.json", ".claude.json", "Library/Application Support/Claude/claude_desktop_config.json"},
		ProjectFiles:  []string{"CLAUDE.md", ".claude/settings.json", ".claude/settings.local.json", ".mcp.json"},
		RulesPatterns: []string{"CLAUDE.md", ".claude/commands/"},
		MCPPatterns:   []string{".mcp.json", "claude_desktop_config.json"},
	},
	{
		ID:            "codex",
		DisplayName:   "OpenAI Codex CLI",
		Category:      "coding_cli",
		Aliases:       []string{"codex-cli", "codex_cli", "openai-codex"},
		HomeConfigs:   []string{".codex/config.toml", ".codex/hooks.json", ".codex/auth.json"},
		ProjectFiles:  []string{"AGENTS.md", ".codex/config.toml", ".codex/hooks.json"},
		RulesPatterns: []string{"AGENTS.md"},
		MCPPatterns:   []string{".codex/config.toml"},
	},
	{
		ID:            "cursor",
		DisplayName:   "Cursor",
		Category:      "ide_agent",
		Aliases:       []string{"cursor-ide", "cursor-agent"},
		HomeConfigs:   []string{".cursor/mcp.json", ".cursor/cli-config.json"},
		ProjectFiles:  []string{".cursorrules", ".cursor/mcp.json", ".cursor/rules"},
		RulesPatterns: []string{".cursorrules", ".cursor/rules/"},
		MCPPatterns:   []string{".cursor/mcp.json"},
	},
	{
		ID:            "windsurf",
		DisplayName:   "Windsurf",
		Category:      "ide_agent",
		Aliases:       []string{"codeium-windsurf", "cascade"},
		HomeConfigs:   []string{".codeium/windsurf/mcp_config.json", ".codeium/windsurf/memories/global_rules.md"},
		ProjectFiles:  []string{".windsurfrules", ".windsurf/rules"},
		RulesPatterns: []string{".windsurfrules", ".windsurf/rules/", "global_rules.md"},
		MCPPatterns:   []string{"mcp_config.json"},
	},
	{
		ID:            "github-copilot",
		DisplayName:   "GitHub Copilot",
		Category:      "ide_agent",
		Aliases:       []string{"copilot", "copilot-cli", "gh-copilot", "vscode-copilot"},
		HomeConfigs:   []string{".config/github-copilot/hosts.json", ".config/github-copilot/apps.json"},
		ProjectFiles:  []string{".github/copilot-instructions.md", ".vscode/settings.json", ".vscode/mcp.json"},
		RulesPatterns: []string{"copilot-instructions.md", ".github/instructions/"},
		MCPPatterns:   []string{".vscode/mcp.json"},
	},
	{
		ID:            "omp",
		DisplayName:   "OMP / Pi",
		Category:      "coding_cli",
		Aliases:       []string{"pi", "oh-my-pi", "omp-cli"},
		HomeConfigs:   []string{".omp/settings.json", ".omp/config.toml", ".pi/agent/settings.json", ".pi/agent/models.json"},
		ProjectFiles:  []string{"AGENTS.md", "SKILL.md", ".omp/settings.json"},
		RulesPatterns: []string{"AGENTS.md", "SKILL.md"},
		MCPPatterns:   []string{".omp/mcp.json", ".pi/agent/mcp.json"},
	},
	{
		ID:            "muse-code",
		DisplayName:   "Muse Code",
		Category:      "coding_cli",
		Aliases:       []string{"muse", "muse_code", "musecode"},
		HomeConfigs:   []string{".muse/settings.json", ".muse/config.json"},
		ProjectFiles:  []string{"AGENTS.md", ".muse/settings.json"},
		RulesPatterns: []string{"AGENTS.md"},
		MCPPatterns:   []string{".muse/mcp.json"},
	},
	{
		ID:            "opencode",
		DisplayName:   "OpenCode",
		Category:      "coding_cli",
		Aliases:       []string{"open-code", "opencode-cli"},
		HomeConfigs:   []string{".config/opencode/opencode.json", ".config/opencode/config.json"},
		ProjectFiles:  []string{"opencode.json", ".opencode/config.json", "AGENTS.md"},
		RulesPatterns: []string{"AGENTS.md"},
		MCPPatterns:   []string{"opencode.json"},
	},
	{
		ID:            "cline-roo",
		DisplayName:   "Cline / Roo Code",
		Category:      "ide_agent",
		Aliases:       []string{"cline", "roo", "roo-code", "roocode"},
		HomeConfigs:   []string{".cline/mcp_settings.json", ".roo/mcp.json"},
		ProjectFiles:  []string{".clinerules", ".roorules", ".roo/mcp.json", ".roomodes"},
		RulesPatterns: []string{".clinerules", ".roorules", ".roomodes"},
		MCPPatterns:   []string{"mcp_settings.json", ".roo/mcp.json"},
	},
	{
		ID:            "amazon-q",
		DisplayName:   "Amazon Q Developer",
		Category:      "ide_agent",
		Aliases:       []string{"amazonq", "q-developer", "kiro"},
		HomeConfigs:   []string{".aws/amazonq/mcp.json"},
		ProjectFiles:  []string{".amazonq/mcp.json", ".amazonq/rules"},
		RulesPatterns: []string{".amazonq/rules/"},
		MCPPatterns:   []string{".amazonq/mcp.json"},
	},
	{
		ID:            "aider",
		DisplayName:   "Aider",
		Category:      "coding_cli",
		Aliases:       []string{"aider-chat"},
		HomeConfigs:   []string{".aider.conf.yml", ".aider.model.settings.yml"},
		ProjectFiles:  []string{".aider.conf.yml", "CONVENTIONS.md"},
		RulesPatterns: []string{"CONVENTIONS.md"},
	},
	{
		ID:            "autonomous-mcp",
		DisplayName:   "Hermes / OpenClaw / Generic MCP",
		Category:      "autonomous_agent",
		Aliases:       []string{"hermes", "hermes-agent", "openclaw", "gemini-cli", "gemini", "langgraph", "crewai", "mcp"},
		HomeConfigs:   []string{".hermes/config.yaml", ".hermes/config.json", ".openclaw/config.json", ".gemini/settings.json", ".numbat/config.toml"},
		ProjectFiles:  []string{"SKILL.md", "GEMINI.md", "mcp.json", ".mcp.json"},
		RulesPatterns: []string{"SKILL.md", "GEMINI.md"},
		MCPPatterns:   []string{"mcp.json", "mcp_servers.json", "mcp-servers.json"},
	},
}

// BuiltInProfiles returns a copy of all supported agent profiles.
func BuiltInProfiles() []Profile {
	out := make([]Profile, len(builtInProfiles))
	copy(out, builtInProfiles)
	return out
}

// NormalizeAgentName maps raw Numbat/OTLP agent identifiers and aliases to a
// canonical Nightjar agent ID while preserving unknown third-party agent names.
func NormalizeAgentName(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	if norm == "" {
		return "unknown"
	}
	for _, p := range builtInProfiles {
		if p.ID == norm {
			return p.ID
		}
		for _, a := range p.Aliases {
			if a == norm {
				return p.ID
			}
		}
	}
	return norm
}

// DiscoveredAgent summarizes an installed agent profile and the existing config
// files found on the host for automatic SHA-256 tamper monitoring.
type DiscoveredAgent struct {
	Profile       Profile  `json:"profile"`
	ExistingPaths []string `json:"existing_paths"`
}

// DiscoverInstalled scans homeDir and optional projectDir across all supported
// agent families and returns profiles that have at least one config file present,
// plus the deduplicated list of watchable config paths.
func DiscoverInstalled(homeDir, projectDir string) ([]DiscoveredAgent, []string) {
	seen := make(map[string]struct{})
	var allWatch []string
	var found []DiscoveredAgent

	checkPath := func(p string) bool {
		if p == "" {
			return false
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			return false
		}
		return true
	}

	for _, prof := range builtInProfiles {
		var matched []string
		if homeDir != "" {
			for _, rel := range prof.HomeConfigs {
				abs := filepath.Join(homeDir, rel)
				if checkPath(abs) {
					matched = append(matched, abs)
					if _, ok := seen[abs]; !ok {
						seen[abs] = struct{}{}
						allWatch = append(allWatch, abs)
					}
				}
			}
		}
		if projectDir != "" {
			for _, rel := range prof.ProjectFiles {
				abs := filepath.Join(projectDir, rel)
				if checkPath(abs) {
					matched = append(matched, abs)
					if _, ok := seen[abs]; !ok {
						seen[abs] = struct{}{}
						allWatch = append(allWatch, abs)
					}
				}
			}
		}
		if len(matched) > 0 {
			sort.Strings(matched)
			found = append(found, DiscoveredAgent{Profile: prof, ExistingPaths: matched})
		}
	}
	sort.Strings(allWatch)
	return found, allWatch
}

var (
	agentRulesRe = regexp.MustCompile(`(?i)(?:^|[/\\])(?:CLAUDE\.md|AGENTS\.md|GEMINI\.md|SKILL\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.roomodes|copilot-instructions\.md|global_rules\.md)$|(?i)(?:\.cursor/rules/|\.windsurf/rules/|\.amazonq/rules/|\.github/instructions/|\.claude/commands/)`)
	mcpConfigRe  = regexp.MustCompile(`(?i)(?:^|[/\\])(?:\.?mcp\.json|mcp[_-]config\.json|mcp[_-]settings\.json|mcp[_-]servers\.json|claude_desktop_config\.json|opencode\.json)$|(?i)(?:\.cursor/mcp\.json|\.vscode/mcp\.json|\.amazonq/mcp\.json|\.roo/mcp\.json)`)
	agentCfgRe   = regexp.MustCompile(`(?i)(?:\.claude/settings(?:\.local)?\.json|\.codex/(?:config\.toml|hooks\.json)|\.vscode/settings\.json|\.omp/(?:settings\.json|config\.toml)|\.pi/agent/settings\.json|\.muse/(?:settings|config)\.json|\.hermes/config\.(?:ya?ml|json)|\.openclaw/config\.json|\.gemini/settings\.json|\.numbat/)`)
	osPersistRe  = regexp.MustCompile(`(?i)(?:systemd/user/|LaunchAgents/|LaunchDaemons/|\.git/hooks/|/etc/cron|crontab|\.zshrc\b|\.bashrc\b|\.bash_profile\b|\.profile\b|\.zprofile\b|\.ssh/authorized_keys)`)
	supplyRe     = regexp.MustCompile(`(?i)(?:^|[/\\])(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|requirements(?:[-_a-z0-9]*)?\.txt|setup\.py|Cargo\.toml|Cargo\.lock|go\.mod|Gemfile|Makefile|Dockerfile|Brewfile)$|(?i)(?:postinstall|preinstall|install\.sh)`)
	credPathRe   = regexp.MustCompile(`(?i)(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
)

// ClassifyPath returns the primary security surface class of a path across all
// supported AI agents and host supply-chain/credential surfaces.
func ClassifyPath(path string) SurfaceClass {
	if strings.TrimSpace(path) == "" {
		return SurfaceNone
	}
	switch {
	case mcpConfigRe.MatchString(path):
		return SurfaceMCPConfig
	case agentRulesRe.MatchString(path):
		return SurfaceAgentRules
	case agentCfgRe.MatchString(path):
		return SurfaceAgentSettings
	case osPersistRe.MatchString(path):
		return SurfaceOSPersistence
	case credPathRe.MatchString(path):
		return SurfaceCredential
	case supplyRe.MatchString(path):
		return SurfaceSupplyChain
	default:
		return SurfaceNone
	}
}

// CountHiddenUnicode counts invisible prompt-injection / rules-file-backdoor
// characters (zero-width joiners, bidirectional overrides, and Unicode Tag
// Block U+E0000..U+E007F) used to smuggle instructions past human code review.
func CountHiddenUnicode(s string) int {
	n := 0
	for _, r := range s {
		switch {
		case r == '\u200B' || r == '\u200C' || r == '\u200D' || r == '\u2060' || r == '\uFEFF':
			n++
		case (r >= '\u202A' && r <= '\u202E') || (r >= '\u2066' && r <= '\u2069'):
			n++
		case r >= 0xE0000 && r <= 0xE007F:
			n++
		}
	}
	return n
}
