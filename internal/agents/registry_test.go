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
		t.Fatalf("expected at least 12 built-in agent profiles, got %d", len(profiles))
	}

	cases := map[string]string{
		"pi":         "omp",
		"codex_cli":  "codex",
		"claude":     "claude-code",
		"muse":       "muse-code",
		"copilot":    "github-copilot",
		"roo-code":   "cline-roo",
		"hermes":     "autonomous-mcp",
		"custom-bot": "custom-bot",
	}
	for raw, want := range cases {
		if got := NormalizeAgentName(raw); got != want {
			t.Errorf("NormalizeAgentName(%q) = %q, want %q", raw, got, want)
		}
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

// TestClassifyPathNightjarSurfaceAndTraversal pins TI-02 (~/.nightjar/
// is an agent-settings surface) and M3 (path.Clean before classifying,
// credential before memory so ~/.codex/memories/../auth.json resolves
// to SurfaceCredential).
func TestClassifyPathNightjarSurfaceAndTraversal(t *testing.T) {
	tests := []struct {
		path string
		want SurfaceClass
	}{
		{"~/.nightjar/config.yaml", SurfaceAgentSettings},
		{"/home/u/.nightjar/nightjar.db", SurfaceAgentSettings},
		{"~/.nightjar/", SurfaceAgentSettings},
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
