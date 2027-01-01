// Package agents defines Nightjar's data-driven multi-agent registry so
// protection works uniformly across a broad range of coding and autonomous AI
// agents (Claude Code, Codex CLI, Cursor, Windsurf, GitHub Copilot, OMP/Pi,
// Muse Code, OpenCode, Cline/Roo Code, Amazon Q, Aider, Hermes/OpenClaw, and
// custom MCP/OTLP agents) without per-agent detection hacks.
package agents

import (
	"os"
	"path"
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
	HomeConfigs   []string `json:"home_configs" yaml:"home_configs"`     // relative to $HOME
	ProjectFiles  []string `json:"project_files" yaml:"project_files"`   // relative to workspace root
	RulesPatterns []string `json:"rules_patterns" yaml:"rules_patterns"` // instruction/rules files
	MCPPatterns   []string `json:"mcp_patterns" yaml:"mcp_patterns"`     // MCP server manifests
}

// SurfaceClass categorizes a file path touched by an agent for fast (<1ms)
// threat-lens triggering and tamper alerting.
type SurfaceClass string

const (
	SurfaceNone          SurfaceClass = ""
	SurfaceAgentRules    SurfaceClass = "agent_rules"
	SurfaceMCPConfig     SurfaceClass = "mcp_config"
	SurfaceAgentSettings SurfaceClass = "agent_settings"
	SurfaceOSPersistence SurfaceClass = "os_persistence"
	SurfaceAgentMemory   SurfaceClass = "agent_memory"
	SurfaceSupplyChain   SurfaceClass = "supply_chain"
	SurfaceCredential    SurfaceClass = "credential"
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
		ID:            "maki",
		DisplayName:   "Maki",
		Category:      "coding_cli",
		Aliases:       []string{"maki-cli", "maki_lua"},
		HomeConfigs:   []string{".config/maki/init.lua", ".config/maki/plugin.toml", ".config/maki/permissions.toml", ".config/maki/mcp.toml", ".config/maki/providers.toml", ".config/maki/AGENTS.md"},
		ProjectFiles:  []string{".maki/init.lua", ".maki/permissions.toml", ".maki/plugin.toml", ".maki/mcp.toml", "AGENTS.md"},
		RulesPatterns: []string{"AGENTS.md", "AGENTS.local.md", ".maki/skills/"},
		MCPPatterns:   []string{".maki/mcp.toml", ".config/maki/mcp.toml"},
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
		HomeConfigs:   []string{".hermes/config.yaml", ".hermes/config.json", ".openclaw/config.json", ".gemini/settings.json", ".numbat/config.toml", ".nightjar/config.yaml", ".nightjar/nightjar.db"},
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
	agentRulesRe = regexp.MustCompile(`(?i)(?:^|[/\\])(?:CLAUDE\.md|AGENTS\.md|AGENTS\.local\.md|COPILOT\.md|CODING_AGENT\.md|GEMINI\.md|SKILL\.md|CONVENTIONS\.md|\.cursorrules|\.windsurfrules|\.clinerules|\.roorules|\.roomodes|copilot-instructions\.md|global_rules\.md)$|(?i)(?:\.cursor/rules/|\.windsurf/rules/|\.amazonq/rules/|\.github/instructions/|\.claude/commands/|\.maki/skills/)`)
	mcpConfigRe  = regexp.MustCompile(`(?i)(?:^|[/\\])(?:\.?mcp\.json|mcp[_-]config\.json|mcp[_-]settings\.json|mcp[_-]servers\.json|claude_desktop_config\.json|opencode\.json)$|(?i)(?:\.cursor/mcp\.json|\.vscode/mcp\.json|\.amazonq/mcp\.json|\.roo/mcp\.json|maki/mcp\.toml)`)
	agentCfgRe   = regexp.MustCompile(`(?i)(?:\.claude/settings(?:\.local)?\.json|\.codex/(?:config\.toml|hooks\.json)|\.vscode/settings\.json|\.omp/(?:settings\.json|config\.toml)|\.pi/agent/settings\.json|\.muse/(?:settings|config)\.json|\.hermes/config\.(?:ya?ml|json)|\.openclaw/config\.json|\.gemini/settings\.json|maki/(?:init\.lua|plugin\.toml|permissions\.toml|providers\.toml|lua/)|\.numbat/|\.nightjar(?:/|$))`)
	osPersistRe  = regexp.MustCompile(`(?i)(?:systemd/user/|LaunchAgents/|LaunchDaemons/|\.git/hooks/|/etc/cron|crontab|\.zshrc\b|\.bashrc\b|\.bash_profile\b|\.profile\b|\.zprofile\b|\.ssh/authorized_keys)`)
	supplyRe     = regexp.MustCompile(`(?i)(?:^|[/\\])(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|requirements(?:[-_a-z0-9]*)?\.txt|setup\.py|Cargo\.toml|Cargo\.lock|go\.mod|Gemfile|Makefile|Dockerfile|Brewfile)$|(?i)(?:postinstall|preinstall|install\.sh)`)
	credPathRe   = regexp.MustCompile(`(?i)(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|application_default_credentials\.json|auth\.json|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
	// Case-sensitive equivalent of credPathRe for ASCII-lowered input:
	// [a-z0-9] on the lowered string matches (?i)[a-z0-9] on ASCII input.
	credPathLowerRe = regexp.MustCompile(`(?:^|[/@\\~.\s])(?:\.aws/credentials|\.aws/config|\.config/gh/hosts\.ya?ml|\.ssh/id_[a-z0-9]+|\.env(?:\.[a-z0-9_-]+)?\b|\.netrc\b|\.npmrc\b|\.pypirc\b|\.kube/config|keychain|login data|cookies\.sqlite|secrets?/[^\s"']+|secrets?\.(?:json|yaml|yml|env|txt)|application_default_credentials\.json|auth\.json|credentials?\.(?:json|yaml|yml)|(?:api[_-]?)?tokens?\.(?:txt|json|yaml|yml|env)|\.gnupg/|/etc/shadow)`)
)

// ClassifyPath returns the primary security surface class of a path across all
// supported AI agents and host supply-chain/credential surfaces.
//
// Fast path: every literal in the surface patterns is pure ASCII, so for
// ASCII input an ASCII-lowercased copy admits exact case-sensitive
// strings.Contains / basename checks (SIMD-accelerated) in place of six
// (?i) regexp scans, which Unicode-fold every rune. Basename-anchored
// patterns are answered from the final path segment alone, without
// scanning a long command string. Only the two non-ASCII runes that
// Unicode-fold to ASCII (U+017F ſ → 's', U+212A K → 'k') fall back to
// the original (?i) regexes; every other non-ASCII byte (em-dashes,
// arrows, emoji, ...) cannot match an ASCII literal and stays on the
// fast path, where bytes >= 0x80 are non-word bytes exactly as Go
// regexp's ASCII \b treats non-ASCII runes.
// Priority order: MCP > rules > settings > persistence > credential >
// memory > supply chain. The slash-normalized path is cleaned with
// path.Clean before classification so traversal segments (e.g.
// ~/.codex/memories/../auth.json) resolve to their real target, and
// credential is evaluated before memory so a cleaned credential path
// can never be shadowed by a memory-directory substring.
func ClassifyPath(rawPath string) SurfaceClass {
	if strings.TrimSpace(rawPath) == "" {
		return SurfaceNone
	}
	normalizedPath := strings.ReplaceAll(rawPath, "\\", "/")
	cleanPath := normalizedPath
	if !strings.ContainsAny(normalizedPath, " \t\r\n") {
		cleanPath = path.Clean(normalizedPath)
	}
	path := cleanPath
	lower, foldFallback := asciiLower(path)
	if foldFallback {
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
		case isAgentMemoryPath(lower, baseNameLower(lower)):
			return SurfaceAgentMemory
		case supplyRe.MatchString(path):
			return SurfaceSupplyChain
		default:
			return SurfaceNone
		}
	}
	base := baseNameLower(lower)
	// 1. MCP config: anchored basename, or a known MCP manifest directory.
	if isMCPBasename(base) {
		return SurfaceMCPConfig
	}
	if (strings.Contains(lower, "/mcp.json") || strings.Contains(lower, "maki/mcp.toml")) && containsAny(lower, mcpDirNeedles) {
		return SurfaceMCPConfig
	}
	// 2. Agent rules: anchored basename, or a known rules directory.
	if isRulesBasename(base) {
		return SurfaceAgentRules
	}
	if (strings.Contains(lower, "/rules/") || strings.Contains(lower, "/instructions/") ||
		strings.Contains(lower, "/commands/") || strings.Contains(lower, "/skills/")) && containsAny(lower, rulesDirNeedles) {
		return SurfaceAgentRules
	}
	// 3. Agent settings: pure literal substrings (exact Contains checks).
	if containsAny(lower, agentSettingsPrefixes) {
		for _, full := range agentSettingsNeedles {
			// Prefix matched somewhere; verify the full literal. The
			// prefix for this needle is contained in the needle, so a
			// full miss here simply continues the scan.
			if strings.Contains(lower, full) {
				return SurfaceAgentSettings
			}
		}
	}
	// 4. OS persistence: literals plus \b-bounded shell rc files.
	if containsAny(lower, osPersistLiteralNeedles) {
		return SurfaceOSPersistence
	}
	if strings.Contains(lower, ".bash") || strings.Contains(lower, ".zsh") || strings.Contains(lower, "profile") {
		if hasWordBounded(lower, ".zshrc") || hasWordBounded(lower, ".bashrc") ||
			hasWordBounded(lower, ".bash_profile") || hasWordBounded(lower, ".profile") ||
			hasWordBounded(lower, ".zprofile") {
			return SurfaceOSPersistence
		}
	}
	// 5. Credential paths: keep the original (prefix/boundary-aware) regex,
	// but only run it on the lowered string when a cheap necessary needle
	// is present. Zero false positives, zero false negatives on ASCII.
	// Evaluated before agent memory so a path that cleaned out of a
	// memory directory into a credential file classifies as credential.
	if containsAny(lower, credPathNeedles) && credPathLowerRe.MatchString(lower) {
		return SurfaceCredential
	}
	// 6. Agent memory: genuine agent memory stores only (see
	// isAgentMemoryPath) — never ordinary project docs named memory.md.
	// Placed after settings/persistence/credential so no existing surface changes.
	if isAgentMemoryPath(lower, base) {
		return SurfaceAgentMemory
	}
	// 7. Supply chain: anchored basename, requirements*.txt, or install hooks.
	if isSupplyBasename(base) || isRequirementsBasename(base) {
		return SurfaceSupplyChain
	}
	if strings.Contains(lower, "install") && containsAny(lower, supplyHookNeedles) {
		return SurfaceSupplyChain
	}
	return SurfaceNone
}

// CountHiddenUnicode counts invisible prompt-injection / rules-file-backdoor
// characters (zero-width joiners, bidirectional overrides, and Unicode Tag
// Block U+E0000..U+E007F) used to smuggle instructions past human code review.
func CountHiddenUnicode(s string) int {
	// Every hidden character is non-ASCII (>= 0x80): scan raw bytes first
	// and return 0 without any UTF-8 decoding for pure-ASCII strings,
	// which is 99.99% of inputs. Only decode from the first non-ASCII byte.
	i := 0
	for i != len(s) {
		if s[i] >= 0x80 {
			break
		}
		i++
	}
	if i == len(s) {
		return 0
	}
	n := 0
	for _, r := range s[i:] {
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

// asciiLower returns s with ASCII A-Z lowered (non-ASCII bytes left
// untouched) and reports whether s needs the (?i)-regex fallback. Under
// unicode.SimpleFold the ONLY non-ASCII runes folding to an ASCII byte
// are U+017F (ſ, bytes C5 BF) and U+212A (K, bytes E2 84 AA), so the
// fallback fires only when one of those exact byte sequences occurs;
// ordinary Unicode (em-dashes, arrows, curly quotes, emoji, CJK) can
// never match a pure-ASCII literal and stays on the fast path. Returns
// s unchanged (zero allocation) when s has no uppercase ASCII byte.
func asciiLower(s string) (string, bool) {
	hasUpper, foldFallback := false, false
	for i := 0; i != len(s); i++ {
		c := s[i]
		if c >= 'A' && 'Z' >= c {
			hasUpper = true
		} else if c == 0xC5 && i+1 != len(s) && s[i+1] == 0xBF {
			foldFallback = true
		} else if c == 0xE2 && i+1 != len(s) && s[i+1] == 0x84 && i+2 != len(s) && s[i+2] == 0xAA {
			foldFallback = true
		}
	}
	if !hasUpper {
		return s, foldFallback
	}
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && 'Z' >= c {
			b[i] = c + 32
		}
	}
	return string(b), foldFallback
}

func containsAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

// baseNameLower returns the segment after the last slash or backslash.
func baseNameLower(lower string) string {
	idx := strings.LastIndexByte(lower, '/')
	if j := strings.LastIndexByte(lower, '\\'); j > idx {
		idx = j
	}
	if idx >= 0 {
		return lower[idx+1:]
	}
	return lower
}

func isWordByte(c byte) bool {
	return c == '_' || (c >= 'a' && 'z' >= c) || (c >= '0' && '9' >= c)
}

// hasWordBounded reports whether needle occurs in lower followed by a
// non-word byte or end of string: the semantics of a trailing \b after a
// needle that itself ends in a word byte.
func hasWordBounded(lower, needle string) bool {
	for start := 0; len(lower) >= start+len(needle); {
		idx := strings.Index(lower[start:], needle)
		if idx == -1 {
			return false
		}
		pos := start + idx
		end := pos + len(needle)
		if end == len(lower) || !isWordByte(lower[end]) {
			return true
		}
		start = pos + 1
	}
	return false
}

func isMCPBasename(base string) bool {
	switch base {
	case ".mcp.json", "mcp.json", "mcp_config.json", "mcp-config.json",
		"mcp_settings.json", "mcp-settings.json", "mcp_servers.json",
		"mcp-servers.json", "claude_desktop_config.json", "opencode.json":
		return true
	}
	return false
}

func isRulesBasename(base string) bool {
	switch base {
	case "claude.md", "agents.md", "agents.local.md", "gemini.md", "skill.md", "conventions.md",
		".cursorrules", ".windsurfrules", ".clinerules", ".roorules",
		".roomodes", "copilot-instructions.md", "copilot.md", "coding_agent.md", "global_rules.md":
		return true
	}
	return false
}

func isSupplyBasename(base string) bool {
	switch base {
	case "package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock",
		"bun.lock", "bun.lockb", "pyproject.toml", "setup.py", "cargo.toml",
		"cargo.lock", "go.mod", "gemfile", "makefile", "dockerfile",
		"brewfile":
		return true
	}
	return false
}

var (
	// agentDirNeedles are the agent config directories inside which a
	// MEMORY.md basename is a genuine agent memory store.
	agentDirNeedles = []string{
		".claude/", ".codex/", ".cursor/", ".windsurf/",
		".omp/", ".pi/", ".muse/", ".hermes/",
		".maki/", ".config/maki/",
	}
	// agentMemoryDirNeedles are literal memory-store directory substrings
	// (already ASCII-lowercase) shared by the supported agent families.
	agentMemoryDirNeedles = []string{
		".windsurf/memories/", ".omp/agent/memory/", ".omp/memory/",
		".pi/agent/memory/", ".codex/memory/", ".codex/memories/",
		".cursor/memories/",
	}
	// agentDBDirNeedles extend agentDirNeedles with the remaining agent
	// config dirs for vector-store databases (chroma.sqlite3/memories.db).
	agentDBDirNeedles = []string{
		".claude/", ".codex/", ".cursor/", ".windsurf/", ".codeium/",
		".omp/", ".pi/", ".muse/", ".hermes/", ".gemini/",
		".openclaw/", ".cline/", ".roo/", ".amazonq/", ".maki/",
		".config/maki/",
	}
)

// isAgentMemoryPath reports whether lower (ASCII-lowered path) targets a
// genuine agent memory store: a known memory directory under an agent
// config dir, a Claude projects memory dir, a vector-store DB under an
// agent dir, or MEMORY.md inside an agent config dir. Ordinary project
// docs (e.g. /repo/docs/memory.md) never match.
func isAgentMemoryPath(lower, base string) bool {
	if strings.Contains(lower, "\\") {
		lower = strings.ReplaceAll(lower, "\\", "/")
	}
	if containsAny(lower, agentMemoryDirNeedles) {
		return true
	}
	// MAKI project memories live under maki/projects/NAME/memories/NAME.md; both segments are required so session files under maki/projects/ never match.
	if strings.Contains(lower, "maki/projects/") && (strings.Contains(lower, "/memories/") || strings.HasSuffix(lower, "/memories")) {
		return true
	}
	if idx := strings.Index(lower, ".claude/projects/"); idx >= 0 {
		rest := lower[idx:]
		if strings.Contains(rest, "/memory/") || strings.HasSuffix(rest, "/memory") {
			return true
		}
	}
	switch base {
	case "memory.md":
		return containsAny(lower, agentDirNeedles)
	case "chroma.sqlite3", "memories.db":
		return containsAny(lower, agentDBDirNeedles)
	}
	return false
}

// isRequirementsBasename matches requirements(?:[-_a-z0-9]*)?\.txt on the
// already ASCII-lowered basename.
func isRequirementsBasename(base string) bool {
	const prefix, suffix = "requirements", ".txt"
	if !strings.HasPrefix(base, prefix) || !strings.HasSuffix(base, suffix) {
		return false
	}
	if len(prefix)+len(suffix) > len(base) {
		return false
	}
	mid := base[len(prefix) : len(base)-len(suffix)]
	for i := 0; i != len(mid); i++ {
		c := mid[i]
		if c != '-' && c != '_' && !isWordByte(c) {
			return false
		}
	}
	return true
}

var (
	mcpDirNeedles = []string{
		".cursor/mcp.json", ".vscode/mcp.json",
		".amazonq/mcp.json", ".roo/mcp.json",
		"maki/mcp.toml",
	}
	rulesDirNeedles = []string{
		".cursor/rules/", ".windsurf/rules/", ".amazonq/rules/",
		".github/instructions/", ".claude/commands/", ".maki/skills/",
	}
	agentSettingsPrefixes = []string{
		".claude/settings", ".codex/", ".vscode/settings", ".omp/",
		".pi/agent/settings", ".muse/", ".hermes/config.",
		".openclaw/config", ".gemini/settings", ".numbat/", ".nightjar",
		"maki/",
	}
	agentSettingsNeedles = []string{
		".claude/settings.json", ".claude/settings.local.json",
		".codex/config.toml", ".codex/hooks.json", ".vscode/settings.json",
		".omp/settings.json", ".omp/config.toml", ".pi/agent/settings.json",
		".muse/settings.json", ".muse/config.json", ".hermes/config.yaml",
		".hermes/config.yml", ".hermes/config.json", ".openclaw/config.json",
		".gemini/settings.json", ".numbat/", ".nightjar/config.yaml",
		".nightjar/nightjar.db", ".nightjar/", ".nightjar",
		"maki/init.lua", "maki/plugin.toml", "maki/permissions.toml",
		"maki/providers.toml", "maki/lua/",
	}
	osPersistLiteralNeedles = []string{
		"systemd/user/", "launchagents/", "launchdaemons/", ".git/hooks/",
		"/etc/cron", "crontab", ".ssh/authorized_keys",
	}
	credPathNeedles = []string{
		".aws/", ".config/gh/hosts.", ".ssh/id_", ".env", ".netrc",
		".npmrc", ".pypirc", ".kube/", "keychain", "login data",
		"cookies.sqlite", "secret", "credential", "token", ".gnupg/",
		"/etc/shadow", "application_default_credentials.json", "auth.json",
	}
	supplyHookNeedles = []string{"postinstall", "preinstall", "install.sh"}
)
