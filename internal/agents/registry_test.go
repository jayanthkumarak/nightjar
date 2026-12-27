package agents

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBuiltInProfilesBroadCoverage(t *testing.T) {
	profiles := BuiltInProfiles()
	if len(profiles) < 12 {
		t.Fatalf("expected at least 12 built-in agent profiles, got %d", len(profiles))
	}

	cases := map[string]string{
		"pi":          "omp",
		"codex_cli":   "codex",
		"claude":      "claude-code",
		"muse":        "muse-code",
		"copilot":     "github-copilot",
		"roo-code":    "cline-roo",
		"hermes":      "autonomous-mcp",
		"custom-bot":  "custom-bot",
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
		{"/repo/main.go", SurfaceNone},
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
