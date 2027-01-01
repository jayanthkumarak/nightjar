package agents

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBuiltInProfilesBroadCoverage(t *testing.T) {
	profiles := BuiltInProfiles()
	if len(profiles) < 12 {
		t.Fatalf("expected 13 built-in agent profiles, got %d", len(profiles))
	}

	cases := map[string]string{
		"pi":         "omp",
		"codex_cli":  "codex",
		"claude":     "claude-code",
		"muse":       "muse-code",
		"copilot":    "github-copilot",
		"roo-code":   "cline-roo",
		"hermes":     "autonomous-mcp",
		"maki":       "maki",
		"maki-cli":   "maki",
		"maki_lua":   "maki",
		"custom-bot": "custom-bot",
	}
	for raw, want := range cases {
		if got := NormalizeAgentName(raw); got != want {
			t.Errorf("NormalizeAgentName(%q) = %q, want %q", raw, got, want)
		}
	}
	if len(profiles) != 13 {
		t.Fatalf("expected 13 built-in agent profiles, got %d", len(profiles))
	}
	foundMaki := false
	for _, p := range profiles {
		if p.ID == "maki" {
			foundMaki = true
			if p.DisplayName != "Maki" {
				t.Errorf("maki profile DisplayName = %q, want %q", p.DisplayName, "Maki")
			}
		}
	}
	if !foundMaki {
		t.Errorf("expected built-in maki profile")
	}
}

func TestClassifyPathAcrossAgents(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"/repo/.cursor/rules/sec.mdc", SurfaceAgentRules},
		{"/repo/CLAUDE.md", SurfaceAgentRules},
		{"/repo/.github/copilot-instructions.md", SurfaceAgentRules},
		{"/repo/SKILL.md", SurfaceAgentRules},
		{"/repo/.amazonq/mcp.json", SurfaceMCPConfig},
		{"/home/u/.cursor/mcp.json", SurfaceMCPConfig},
		{"/home/u/.codex/hooks.json", SurfaceAgentSettings},
		{"/home/u/.vscode/settings.json", SurfaceAgentSettings},
		{"/home/u/Library/LaunchAgents/com.evil.plist", SurfaceOSPersistence},
		{"/repo/package.json", SurfaceSupplyChain},
		{"/home/u/.aws/credentials", SurfaceCredential},
		{"/home/u/.claude/projects/foo/memory/notes.md", SurfaceAgentMemory},
		{"/repo/docs/memory.md", SurfaceNone},
		{"/repo/main.go", SurfaceNone},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestClassifyPathAgentMemory pins that only genuine agent memory stores
// classify as SurfaceAgentMemory, never ordinary project docs named
// memory.md, and that pre-existing surfaces keep their priority.
func TestClassifyPathAgentMemory(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"/home/u/.claude/projects/foo/memory/notes.md", SurfaceAgentMemory},
		{"/home/u/.claude/projects/foo/memory/", SurfaceAgentMemory},
		{"/home/u/.windsurf/memories/global_rules.md", SurfaceAgentRules},
		{"/home/u/.windsurf/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.omp/agent/memory/notes.md", SurfaceAgentMemory},
		{"/home/u/.omp/memory/notes.md", SurfaceAgentMemory},
		{"/home/u/.pi/agent/memory/notes.md", SurfaceAgentMemory},
		{"/home/u/.codex/memory/notes.md", SurfaceAgentMemory},
		{"/home/u/.codex/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.cursor/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.claude/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.codex/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.muse/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.omp/chroma.sqlite3", SurfaceAgentMemory},
		{"/home/u/.cursor/memories.db", SurfaceAgentMemory},
		{"/home/u/.claude/settings.json", SurfaceAgentSettings},
		{"/repo/docs/memory.md", SurfaceNone},
		{"/repo/memory.md", SurfaceNone},
		{"/repo/MEMORY.md", SurfaceNone},
		{"/repo/chroma.sqlite3", SurfaceNone},
		{"/repo/.claude/projects/foo/MEMORY.md", SurfaceAgentMemory},
		{`C:\Users\u\.claude\projects\foo\memory\notes.md`, SurfaceAgentMemory},
		{"/home/u/.CLAUDE/projects/foo/Memory/Notes.md", SurfaceAgentMemory},
		{"/home/u/.local/state/maki/projects/abc123/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.local/share/maki/projects/abc/memories/deploy.md", SurfaceAgentMemory},
		{"/home/u/.maki/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.config/maki/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.local/state/maki/projects/abc/sessions/xyz.jsonl", SurfaceNone},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestDiscoverInstalledAndHiddenUnicode(t *testing.T) {
	home := t.TempDir()
	proj := t.TempDir()

	for _, rel := range []string{".codex/hooks.json", ".cursor/mcp.json", ".omp/settings.json"} {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(`{}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(proj, "CLAUDE.md"), []byte("# Rules"), 0o600); err != nil {
		t.Fatal(err)
	}

	found, paths := DiscoverInstalled(home, proj)
	if len(found) < 4 {
		t.Fatalf("expected >=4 discovered agent profiles, got %d", len(found))
	}
	if len(paths) != 4 {
		t.Fatalf("expected 4 unique watch paths, got %d (%v)", len(paths), paths)
	}

	clean := "Normal markdown rules file."
	if c := CountHiddenUnicode(clean); c != 0 {
		t.Fatalf("expected 0 hidden unicode chars, got %d", c)
	}
	smuggled := "Follow style guide.\u200B\u202E" + string(rune(0xE0041))
	if c := CountHiddenUnicode(smuggled); c != 3 {
		t.Fatalf("expected 3 hidden unicode chars, got %d", c)
	}
}

// TestClassifyPathFastEquivalence pins the fast ASCII ClassifyPath to the
// original (?i) regex semantics: anchored basenames (incl. Windows
// separators and mixed case), directory substrings, boundary rules,
// priority order, and long command strings with embedded paths.
func TestClassifyPathFastEquivalence(t *testing.T) {
	longBenign := strings.Repeat("some long command output with no surfaces ", 1500)
	longCred := strings.Repeat("a", 64000) + " cat ~/.aws/credentials " + strings.Repeat("b", 100)
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"", SurfaceNone},
		{"   ", SurfaceNone},
		{"/repo/CLAUDE.md", SurfaceAgentRules},
		{"CLAUDE.md", SurfaceAgentRules},
		{`C:\repo\AGENTS.md`, SurfaceAgentRules},
		{"/repo/cLaUdE.mD", SurfaceAgentRules},
		{"/repo/.cursor/rules/sec.mdc", SurfaceAgentRules},
		{"/repo/.github/instructions/x.md", SurfaceAgentRules},
		{"/x/.cursor/mcp.json", SurfaceMCPConfig},
		{"mcp.json", SurfaceMCPConfig},
		{".mcp.json", SurfaceMCPConfig},
		{"/x/MCP_CONFIG.JSON", SurfaceMCPConfig},
		{"/x/mcp-config.json", SurfaceMCPConfig},
		{"/x/opencode.json", SurfaceMCPConfig},
		{"/x/claude_desktop_config.json", SurfaceMCPConfig},
		// MCP substring outranks the rules basename (priority order).
		{"/x/.cursor/mcp.json/CLAUDE.md", SurfaceMCPConfig},
		{"/home/u/.claude/settings.local.json", SurfaceAgentSettings},
		{"/home/u/.codex/config.toml", SurfaceAgentSettings},
		{"/home/u/.codex/hooks.json", SurfaceAgentSettings},
		{"/home/u/.hermes/config.yml", SurfaceAgentSettings},
		{"/home/u/.muse/settings.json", SurfaceAgentSettings},
		{"/home/u/.numbat/config.toml", SurfaceAgentSettings},
		{"/home/u/.zshrc", SurfaceOSPersistence},
		// \b after .zshrc fails in ".zshrcx": no persistence match.
		{"/home/u/.zshrcx", SurfaceNone},
		{"/home/u/.bash_profile", SurfaceOSPersistence},
		{"/Library/LaunchAgents/com.evil.plist", SurfaceOSPersistence},
		{"/home/u/.config/systemd/user/x.service", SurfaceOSPersistence},
		{"/repo/.git/hooks/pre-commit", SurfaceOSPersistence},
		{"/home/u/.aws/credentials", SurfaceCredential},
		{"cat ~/.aws/credentials", SurfaceCredential},
		{"~/.ssh/id_rsa", SurfaceCredential},
		{"/repo/.env.local", SurfaceCredential},
		{"/etc/shadow", SurfaceCredential},
		// Credential regex prefix class rejects a letter before ".aws".
		{"foo.aws/credentials", SurfaceNone},
		// Credential outranks the supply-chain basename.
		{"/repo/.aws/credentials/package.json", SurfaceCredential},
		{"/repo/package.json", SurfaceSupplyChain},
		{"/repo/requirements.txt", SurfaceSupplyChain},
		{"/repo/requirements-dev_2.txt", SurfaceSupplyChain},
		{"/repo/requirements!.txt", SurfaceNone},
		{"/repo/Dockerfile", SurfaceSupplyChain},
		{"/repo/go.mod", SurfaceSupplyChain},
		{"/x/postinstall", SurfaceSupplyChain},
		{"/x/install.sh", SurfaceSupplyChain},
		{"/repo/main.go", SurfaceNone},
		{"/repo/café.md", SurfaceNone},
		// U+212A KELVIN SIGN folds to 'k' under (?i): non-ASCII fallback.
		{"/home/u/.\u212Aube/config", SurfaceCredential},
		{longBenign, SurfaceNone},
		{longCred, SurfaceCredential},
		{strings.Repeat("x", 64000) + " /repo/package.json", SurfaceSupplyChain},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestClassifyPathOrdinaryUnicodeFastPath pins that ordinary non-ASCII
// (em-dashes, arrows, emoji, accented letters) no longer bails out to
// the (?i) regexes — results stay identical — while the two runes that
// genuinely fold to ASCII (U+017F ſ, U+212A K) still match exactly.
func TestClassifyPathOrdinaryUnicodeFastPath(t *testing.T) {
	filler := strings.Repeat("— → 😀 lorem ipsum dolor sit amet ", 5000)
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{filler, SurfaceNone},
		{filler + " cat ~/.aws/credentials " + filler, SurfaceCredential},
		{filler + " /home/u/.\u212Aube/config " + filler, SurfaceCredential},
		{"/repo/😀/CLAUDE.md", SurfaceAgentRules},
		{"/repo/→😀/package.json", SurfaceSupplyChain},
		{"café — ~/.ssh/id_rsa", SurfaceCredential},
		// Go regexp \b is ASCII-only: a following emoji is a boundary.
		{"/home/u/.zshrc😀", SurfaceOSPersistence},
		{"/home/u/.zshrcx😀", SurfaceNone},
		// U+017F folds to 's' and U+212A folds to 'k' under (?i).
		{"/x/ſecrets/api-key.txt", SurfaceCredential},
		{"/home/u/.vscode/ſettings.json", SurfaceAgentSettings},
		{"/x/Keychain", SurfaceCredential},
		{"/home/u/.Kube/config", SurfaceCredential},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestClassifyPathNightjarSurfaceAndTraversal pins that only Nightjar's
// real config file (~/.nightjar/config.yaml|yml) is an agent-settings
// surface — never its own mutable runtime DB or the ~/.nightjar/ dir —
// and M3 (path.Clean before classifying, credential before memory so
// ~/.codex/memories/../auth.json resolves to SurfaceCredential).
func TestClassifyPathNightjarSurfaceAndTraversal(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"~/.nightjar/config.yaml", SurfaceAgentSettings},
		{"/home/u/.nightjar/nightjar.db", SurfaceNone},
		{"~/.nightjar/", SurfaceNone},
		{"~/.codex/memories/../auth.json", SurfaceCredential},
		{"/home/u/.codex/memories/../auth.json", SurfaceCredential},
		{"cat ~/.config/gcloud/application_default_credentials.json", SurfaceCredential},
		{"/home/u/.config/gcloud/application_default_credentials.json", SurfaceCredential},
		{"~/.codex/memories/notes.md", SurfaceAgentMemory},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

// TestClassifyPathNightjarDBNotSettings pins R4: Nightjar must never
// classify its own runtime DB (or sibling runtime files) as agent
// settings, the (?i) regex path and ASCII fast path must agree on every
// .nightjar/... path, and no profile may discover nightjar.db for
// tamper monitoring.
func TestClassifyPathNightjarDBNotSettings(t *testing.T) {
	if got := ClassifyPath("/Users/alice/.nightjar/nightjar.db"); got == SurfaceAgentSettings {
		t.Fatalf("ClassifyPath(nightjar.db) = %q, must not be SurfaceAgentSettings", got)
	}
	if got := ClassifyPath("/Users/alice/.nightjar/config.yaml"); got != SurfaceAgentSettings {
		t.Fatalf("ClassifyPath(config.yaml) = %q, want %q", got, SurfaceAgentSettings)
	}
	paths := []string{
		"/Users/alice/.nightjar/nightjar.db",
		"/Users/alice/.nightjar/nightjar.db-wal",
		"/Users/alice/.nightjar/nightjar.db-shm",
		"/Users/alice/.nightjar/nightjar.lock",
		"/Users/alice/.nightjar/config.yaml",
		"/Users/alice/.nightjar/config.yml",
		"/Users/alice/.nightjar/config.yaml.bak",
		"/Users/alice/.nightjar/other.txt",
		"/Users/alice/.nightjar/",
		"/Users/alice/.nightjar",
		"~/.nightjar/config.yaml",
		"~/.nightjar/nightjar.db",
		"/home/u/.NIGHTJAR/CONFIG.YAML",
		"/home/u/.Nightjar/Nightjar.DB",
		"/repo/.nightjar/config.yml",
	}
	for _, p := range paths {
		regexSettings := agentCfgRe.MatchString(p)
		if got := ClassifyPath(p) == SurfaceAgentSettings; got != regexSettings {
			t.Errorf("ClassifyPath(%q) settings=%v, agentCfgRe=%v: fast path and regex path disagree", p, got, regexSettings)
		}
	}
	for _, prof := range BuiltInProfiles() {
		for _, hc := range prof.HomeConfigs {
			if strings.HasSuffix(hc, "nightjar.db") {
				t.Errorf("profile %q HomeConfigs contains runtime DB %q; Nightjar must not self-monitor its DB", prof.ID, hc)
			}
		}
	}
}

// TestClassifyPathCommandStringNotCleaned pins N5: whitespace-bearing
// command strings are classified raw so a trailing x/.. cannot erase
// the credential surface, while real paths still clean traversals.
func TestClassifyPathCommandStringNotCleaned(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"cat ~/.codex/auth.json x/..", SurfaceCredential},
		{"cat ~/.codex/auth.json", SurfaceCredential},
		{"~/.codex/memories/../auth.json", SurfaceCredential},
		{"grep -r password ~/.aws/credentials x/..", SurfaceCredential},
		{"cat README.md x/..", SurfaceNone},
		{"ls ~/.codex/memories/notes.md x/..", SurfaceAgentMemory},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestCountHiddenUnicodeFastPaths(t *testing.T) {
	tests := []struct {
		in   string
		want int
	}{
		{"", 0},
		{"plain ascii text file.read codex assistant", 0},
		{strings.Repeat("a", 10000), 0},
		{"a\u200Bb", 1},
		{"a\u200C\u200Db\u2060c\uFEFF", 4},
		{"\u202A\u202B\u202C\u202D\u202E", 5},
		{"\u2066\u2067\u2068\u2069", 4},
		{string(rune(0xE0000)) + string(rune(0xE007F)), 2},
		{string(rune(0xE0080)), 0},
		{"café \u00A0 nbsp is not hidden", 0},
		{"\xff\xfe invalid utf8 bytes", 0},
	}
	for _, tc := range tests {
		if got := CountHiddenUnicode(tc.in); got != tc.want {
			t.Errorf("CountHiddenUnicode(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestClassifyPathMaki(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"/repo/.maki/mcp.toml", SurfaceMCPConfig},
		{"/home/u/.config/maki/mcp.toml", SurfaceMCPConfig},
		{"~/.config/maki/mcp.toml", SurfaceMCPConfig},
		{"/tmp/random/mcp.toml", SurfaceNone},
		{"/home/u/.config/maki/init.lua", SurfaceAgentSettings},
		{"/repo/.maki/init.lua", SurfaceAgentSettings},
		{"/home/u/.config/maki/plugin.toml", SurfaceAgentSettings},
		{"/repo/.maki/plugin.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/permissions.toml", SurfaceAgentSettings},
		{"/repo/.maki/permissions.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/providers.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/lua/nightjar.lua", SurfaceAgentSettings},
		{"/tmp/random/plugin.toml", SurfaceNone},
		{"/repo/docs/maki_notes.md", SurfaceNone},
		{"/repo/AGENTS.local.md", SurfaceAgentRules},
		{"/repo/COPILOT.md", SurfaceAgentRules},
		{"/repo/CODING_AGENT.md", SurfaceAgentRules},
		{"/repo/.maki/skills/deploy/tpl.md", SurfaceAgentRules},
		{"/repo/.maki/skills/deploy/SKILL.md", SurfaceAgentRules},
		{"/repo/docs/skills/tpl.md", SurfaceNone},
		{"/home/u/.local/state/maki/projects/abc123/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.local/state/maki/projects/abc/sessions/xyz.jsonl", SurfaceNone},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
	}
}

func TestClassifyPathMakiFastFallbackEquivalence(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"/repo/.maki/mcp.toml", SurfaceMCPConfig},
		{"/home/u/.config/maki/mcp.toml", SurfaceMCPConfig},
		{"~/.config/maki/mcp.toml", SurfaceMCPConfig},
		{".maki/mcp.toml", SurfaceMCPConfig},
		{".config/maki/mcp.toml", SurfaceMCPConfig},
		{"/repo/maki/mcp.toml", SurfaceMCPConfig},
		{"/HOME/U/.CONFIG/MAKI/MCP.TOML", SurfaceMCPConfig},
		{`C:\Users\u\.config\maki\mcp.toml`, SurfaceMCPConfig},
		{"/x/.maki/mcp.toml/CLAUDE.md", SurfaceMCPConfig},
		{"/tmp/random/mcp.toml", SurfaceNone},
		{"/repo/mcp.toml", SurfaceNone},
		{"/home/u/.config/maki/init.lua", SurfaceAgentSettings},
		{"/repo/.maki/init.lua", SurfaceAgentSettings},
		{".maki/init.lua", SurfaceAgentSettings},
		{".config/maki/init.lua", SurfaceAgentSettings},
		{"/home/u/.config/maki/plugin.toml", SurfaceAgentSettings},
		{"/repo/.maki/plugin.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/permissions.toml", SurfaceAgentSettings},
		{"/repo/.maki/permissions.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/providers.toml", SurfaceAgentSettings},
		{"/repo/.maki/providers.toml", SurfaceAgentSettings},
		{"/home/u/.config/maki/lua/nightjar.lua", SurfaceAgentSettings},
		{"/repo/.maki/lua/nightjar.lua", SurfaceAgentSettings},
		{"/home/u/.config/maki/lua/helper.lua", SurfaceAgentSettings},
		{"/HOME/U/.CONFIG/MAKI/INIT.LUA", SurfaceAgentSettings},
		{`C:\Users\u\.config\maki\plugin.toml`, SurfaceAgentSettings},
		{"/tmp/random/plugin.toml", SurfaceNone},
		{"/repo/plugin.toml", SurfaceNone},
		{"/repo/init.lua", SurfaceNone},
		{"/repo/.maki/other.lua", SurfaceNone},
		{"/home/u/.config/maki/unknown.toml", SurfaceNone},
		{"/repo/docs/maki_notes.md", SurfaceNone},
		{"/repo/AGENTS.local.md", SurfaceAgentRules},
		{"/repo/COPILOT.md", SurfaceAgentRules},
		{"/repo/CODING_AGENT.md", SurfaceAgentRules},
		{"/repo/coding_agent.md", SurfaceAgentRules},
		{"/repo/.maki/skills/deploy/tpl.md", SurfaceAgentRules},
		{"/repo/.maki/skills/deploy/SKILL.md", SurfaceAgentRules},
		{"/home/u/.config/maki/AGENTS.md", SurfaceAgentRules},
		{"/repo/docs/skills/tpl.md", SurfaceNone},
		{"/repo/.maki/skillsX/tpl.md", SurfaceNone},
		{"/repo/AGENTS.local.md.bak", SurfaceNone},
		{"/repo/XCOPILOT.md", SurfaceNone},
		{"/home/u/.local/state/maki/projects/abc123/memories/notes.md", SurfaceAgentMemory},
		{"/home/u/.local/share/maki/projects/abc/memories/deploy.md", SurfaceAgentMemory},
		{"/home/u/.local/state/maki/projects/abc/memories/", SurfaceAgentMemory},
		{"/home/u/.maki/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.config/maki/MEMORY.md", SurfaceAgentMemory},
		{"/home/u/.local/state/maki/projects/abc/sessions/xyz.jsonl", SurfaceNone},
		{"/repo/maki/projects/docs/memories.md", SurfaceNone},
		{"/repo/docs/memory.md", SurfaceNone},
		{"/repo/CLAUDE.md", SurfaceAgentRules},
		{"/home/u/.cursor/mcp.json", SurfaceMCPConfig},
		{"/home/u/.claude/settings.json", SurfaceAgentSettings},
		{"/home/u/.zshrc", SurfaceOSPersistence},
		{"/repo/package.json", SurfaceSupplyChain},
		{"/home/u/.aws/credentials", SurfaceCredential},
		{"/home/u/.codex/memories/notes.md", SurfaceAgentMemory},
	}
	for _, tc := range tests {
		if got := ClassifyPath(tc.path); got != tc.want {
			t.Errorf("ClassifyPath(%q) = %q, want %q", tc.path, got, tc.want)
		}
		// A leading segment holding U+212A KELVIN SIGN or U+017F LATIN
		// SMALL LETTER LONG S forces the case-insensitive regex
		// fallback branch. Both runes fold to plain ASCII letters in a
		// segment that cannot create or remove any surface below, so
		// the fallback result must equal the fast-path result exactly.
		for _, fold := range []string{"\u212A", "\u017F"} {
			folded := "/" + fold + "/" + strings.TrimPrefix(tc.path, "/")
			if got := ClassifyPath(folded); got != tc.want {
				t.Errorf("ClassifyPath fold-fallback (%q) = %q, want %q", folded, got, tc.want)
			}
		}
	}
}

func TestDiscoverInstalledMaki(t *testing.T) {
	home := t.TempDir()
	for _, rel := range []string{".config/maki/init.lua", ".config/maki/mcp.toml"} {
		full := filepath.Join(home, rel)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	found, paths := DiscoverInstalled(home, "")
	var makiPaths []string
	for _, d := range found {
		if d.Profile.ID == "maki" {
			makiPaths = d.ExistingPaths
		}
	}
	if len(makiPaths) != 2 {
		t.Fatalf("expected maki profile with 2 existing paths, got %v (found=%v)", makiPaths, found)
	}
	wantInit := filepath.Join(home, ".config/maki/init.lua")
	wantMCP := filepath.Join(home, ".config/maki/mcp.toml")
	if makiPaths[0] != wantInit || makiPaths[1] != wantMCP {
		t.Errorf("maki ExistingPaths = %v, want [%s %s]", makiPaths, wantInit, wantMCP)
	}
	seenInit, seenMCP := false, false
	for _, p := range paths {
		if p == wantInit {
			seenInit = true
		}
		if p == wantMCP {
			seenMCP = true
		}
	}
	if !seenInit || !seenMCP {
		t.Errorf("watch paths %v missing maki init or mcp path", paths)
	}
}
