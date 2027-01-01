package main

// Isolated CLI tests for `nightjar maki install|status|uninstall|scan`
// plus the MAKI tamper-watch candidates and doctor reporting line.
// Every test pins HOME (via isolateCLIEnv from main_test.go) and passes an
// explicit --home under a fresh t.TempDir(), so no test touches the real
// ~/.config/maki, ~/.nightjar, or ~/.numbat.

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/maki"
	"github.com/jayanthkumarak/nightjar/internal/store"
)

func makiCLILine(t *testing.T, v map[string]any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRunMakiInstallStatusUninstall(t *testing.T) {
	home := isolateCLIEnv(t)
	pluginPath := filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")
	initLuaPath := filepath.Join(home, ".config", "maki", "init.lua")
	pluginTOMLPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	spoolPath := filepath.Join(home, ".nightjar", "maki-events.ndjson")

	// Status before install: clean key/value lines plus the install tip.
	out, err := captureCLIStdout(t, func() error {
		return runMaki([]string{"status", "--home", home})
	})
	if err != nil {
		t.Fatalf("status before install: %v", err)
	}
	for _, want := range []string{
		"plugin_installed: false",
		"init_block_present: false",
		"spool_path: " + spoolPath,
		"spool_exists: false",
		"session_roots:",
		"session_files:",
		"Run 'nightjar maki install'",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("status before install missing %q:\n%s", want, out)
		}
	}

	// Install with --json: decodes into the shared InstallResult contract
	// and creates the real bridge files on disk.
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"install", "--home", home, "--json"})
	})
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	var res maki.InstallResult
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("install --json is not valid JSON: %v\n%s", err, out)
	}
	if res.PluginPath != pluginPath {
		t.Fatalf("install plugin path = %q, want %q", res.PluginPath, pluginPath)
	}
	if res.SpoolPath != spoolPath {
		t.Fatalf("install spool path = %q, want %q", res.SpoolPath, spoolPath)
	}
	if _, err := os.Stat(pluginPath); err != nil {
		t.Fatalf("bridge plugin not created: %v", err)
	}
	initData, err := os.ReadFile(initLuaPath)
	if err != nil {
		t.Fatalf("init.lua not created: %v", err)
	}
	if !strings.Contains(string(initData), "nightjar maki bridge") {
		t.Fatalf("init.lua missing nightjar bridge block:\n%s", initData)
	}
	tomlData, err := os.ReadFile(pluginTOMLPath)
	if err != nil {
		t.Fatalf("plugin.toml not created: %v", err)
	}
	if !strings.Contains(string(tomlData), "[permissions]") {
		t.Fatalf("plugin.toml missing [permissions]:\n%s", tomlData)
	}

	// Re-install is idempotent and reports in human form.
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"install", "--home", home})
	})
	if err != nil {
		t.Fatalf("second install: %v", err)
	}
	for _, want := range []string{"MAKI live bridge installed", pluginPath, spoolPath, "/reload"} {
		if !strings.Contains(out, want) {
			t.Fatalf("second install output missing %q:\n%s", want, out)
		}
	}

	// Status after install (JSON contract + no tip in text form).
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"status", "--home", home, "--json"})
	})
	if err != nil {
		t.Fatalf("status after install: %v", err)
	}
	var st maki.Status
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("status --json is not valid JSON: %v\n%s", err, out)
	}
	if !st.PluginInstalled || !st.InitBlockPresent || !st.PluginTOMLHasPermissions {
		t.Fatalf("status after install = %+v, want plugin/init/permissions true", st)
	}
	if st.HomeDir != home || st.PluginPath != pluginPath {
		t.Fatalf("status paths = %+v, want home %q plugin %q", st, home, pluginPath)
	}
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"status", "--home", home})
	})
	if err != nil {
		t.Fatalf("text status after install: %v", err)
	}
	if !strings.Contains(out, "plugin_installed: true") {
		t.Fatalf("text status missing plugin_installed true:\n%s", out)
	}
	if strings.Contains(out, "Run 'nightjar maki install'") {
		t.Fatalf("text status still shows install tip:\n%s", out)
	}

	// Uninstall removes the plugin + init block, preserves spool
	// history, and restores plugin.toml from its pristine backup
	// (this home had no pre-existing plugin.toml, so it is removed).
	if err := os.MkdirAll(filepath.Dir(spoolPath), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := "{\"sentinel\":true}\n"
	if err := os.WriteFile(spoolPath, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"uninstall", "--home", home})
	})
	if err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !strings.Contains(out, "preserved") {
		t.Fatalf("uninstall output should note spool preservation:\n%s", out)
	}
	if !strings.Contains(out, "pristine backup") {
		t.Fatalf("uninstall output should note plugin.toml pristine-backup restoration:\n%s", out)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Fatalf("plugin still present after uninstall (stat err = %v)", err)
	}
	initData, err = os.ReadFile(initLuaPath)
	if err == nil && strings.Contains(string(initData), "nightjar maki bridge") {
		t.Fatalf("init.lua block still present after uninstall:\n%s", initData)
	} else if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	spoolData, err := os.ReadFile(spoolPath)
	if err != nil {
		t.Fatalf("spool missing after uninstall: %v", err)
	}
	if string(spoolData) != sentinel {
		t.Fatalf("spool altered by uninstall: %q, want %q", spoolData, sentinel)
	}
	if _, err := os.Stat(pluginTOMLPath); !os.IsNotExist(err) {
		t.Fatalf("plugin.toml should be removed by uninstall when install created it (pristine absent state restored, no leftover elevated permissions), stat err = %v", err)
	}

	// Status after uninstall shows the tip again.
	out, err = captureCLIStdout(t, func() error {
		return runMaki([]string{"status", "--home", home})
	})
	if err != nil {
		t.Fatalf("status after uninstall: %v", err)
	}
	if !strings.Contains(out, "plugin_installed: false") || !strings.Contains(out, "Run 'nightjar maki install'") {
		t.Fatalf("status after uninstall missing tip:\n%s", out)
	}
}

func TestRunMakiScanImportsSession(t *testing.T) {
	home := isolateCLIEnv(t)
	sessRoot := filepath.Join(home, ".local", "state", "maki", "sessions")
	if err := os.MkdirAll(sessRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	sessionID := "sess-scan-1"
	project := filepath.Join(home, "project")
	lines := []string{
		makiCLILine(t, map[string]any{
			"t": "header", "v": 3, "id": sessionID,
			"model": "openai/gpt-test", "cwd": project, "created_at": time.Now().Add(-2 * time.Minute).Unix(),
		}),
		makiCLILine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role":    "user",
				"content": []any{map[string]any{"type": "text", "text": "run tests please"}},
				"kind":    map[string]any{},
			},
		}),
		makiCLILine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "assistant",
				"content": []any{map[string]any{
					"type": "tool_use", "id": "t1", "name": "bash",
					"input": map[string]any{"command": "go test ./..."},
				}},
				"kind": map[string]any{},
			},
		}),
		makiCLILine(t, map[string]any{
			"t": "msg",
			"d": map[string]any{
				"role": "user",
				"content": []any{map[string]any{
					"type": "tool_result", "tool_use_id": "t1",
					"content": "ok nightjar tests pass", "is_error": false,
				}},
				"kind": map[string]any{},
			},
		}),
	}
	sessPath := filepath.Join(sessRoot, sessionID+".jsonl")
	if err := os.WriteFile(sessPath, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	dbPath := filepath.Join(home, ".nightjar", "nightjar.db")
	scan := func() (string, error) {
		return captureCLIStdout(t, func() error {
			return runMaki([]string{"scan", "--home", home, "--db", dbPath, "--root", sessRoot})
		})
	}
	out, err := scan()
	if err != nil {
		t.Fatalf("maki scan: %v", err)
	}
	for _, want := range []string{"Inserted events:", "Deduplicated:", "Touched sessions:"} {
		if !strings.Contains(out, want) {
			t.Fatalf("scan output missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Inserted events: 0") {
		t.Fatalf("scan inserted nothing:\n%s", out)
	}

	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	assertImported := func() int {
		sessions, err := st.ListSessions(context.Background(), 20)
		if err != nil {
			t.Fatal(err)
		}
		var found *store.SessionRecord
		for i := range sessions {
			if sessions[i].Agent == maki.AgentID {
				found = &sessions[i]
				break
			}
		}
		if found == nil {
			t.Fatalf("no session with agent %q in %+v (scan output: %s)", maki.AgentID, sessions, out)
		}
		events, err := st.GetSessionEvents(context.Background(), found.SessionKey)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) == 0 {
			t.Fatalf("maki session %q has no events", found.SessionKey)
		}
		sawPrompt, sawTool := false, false
		for _, ev := range events {
			if ev.Agent != maki.AgentID {
				t.Fatalf("event agent = %q, want %q (event %s)", ev.Agent, maki.AgentID, ev.EventID)
			}
			if strings.Contains(ev.Text, "run tests please") {
				sawPrompt = true
			}
			blob := strings.Join([]string{ev.Kind, ev.Target, ev.ToolInput, ev.ToolResult, ev.Text}, " ")
			if strings.Contains(blob, "go test ./...") {
				sawTool = true
			}
		}
		if !sawPrompt {
			t.Fatalf("prompt text not indexed: %+v", events)
		}
		if !sawTool {
			t.Fatalf("bash tool call not ingested: %+v", events)
		}
		return len(events)
	}
	eventCount := assertImported()

	// A second scan must deduplicate (deterministic MAKI event IDs), not
	// insert duplicate rows.
	if _, err := scan(); err != nil {
		t.Fatalf("second maki scan: %v", err)
	}
	if got := assertImported(); got != eventCount {
		t.Fatalf("event count after rescan = %d, want %d (dedupe failed)", got, eventCount)
	}
}

func TestMakiWatchCandidatesAndHookManagedPaths(t *testing.T) {
	home := filepath.Join(string(filepath.Separator), "home", "alice")
	repo := filepath.Join(home, "project")

	got := appendWatchCandidates(nil, home, repo)
	wantPresent := []string{
		filepath.Join(home, ".config", "maki", "init.lua"),
		filepath.Join(home, ".config", "maki", "plugin.toml"),
		filepath.Join(home, ".config", "maki", "permissions.toml"),
		filepath.Join(home, ".config", "maki", "mcp.toml"),
		filepath.Join(repo, ".maki", "init.lua"),
		filepath.Join(repo, ".maki", "permissions.toml"),
		filepath.Join(repo, ".maki", "mcp.toml"),
	}
	set := make(map[string]bool, len(got))
	for _, c := range got {
		set[c] = true
	}
	for _, want := range wantPresent {
		if !set[want] {
			t.Errorf("appendWatchCandidates missing %q (got %v)", want, got)
		}
	}

	// Candidates stay deduplicated when appended a second time.
	again := appendWatchCandidates(got, home, repo)
	count := 0
	for _, c := range again {
		if c == wantPresent[0] {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("maki init.lua candidate count = %d after re-append, want 1", count)
	}

	// MAKI paths are NOT hook-managed for --refresh-hooks rebaseline:
	// Numbat's hook refresh never writes MAKI files. They remain
	// SHA-256 tamper-watched (wantPresent above) but must not be
	// rebaselined by a hook refresh, and a broad "maki" substring must
	// not sweep in unrelated paths such as /Users/makiko/...
	makikoPath := filepath.Join(string(filepath.Separator), "Users", "makiko", "project", "README.md")
	hookPath := filepath.Join(home, ".config", "other", "hook-config.json")
	managedInput := append([]string{
		filepath.Join(home, ".config", "maki", "lua", "nightjar.lua"),
		filepath.Join(home, ".config", "other", "plugin.toml"),
		filepath.Join(home, ".config", "other", "init.lua"),
		filepath.Join(home, ".claude", "settings.json"),
		filepath.Join(repo, "README.md"),
		filepath.Join(repo, "notes.txt"),
		hookPath,
		makikoPath,
	}, wantPresent...)
	managed := hookManagedPaths(managedInput)
	managedSet := make(map[string]bool, len(managed))
	for _, p := range managed {
		managedSet[p] = true
	}
	for _, makiPath := range wantPresent {
		if managedSet[makiPath] {
			t.Errorf("hookManagedPaths wrongly includes maki path %q (got %v)", makiPath, managed)
		}
	}
	if managedSet[filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")] {
		t.Errorf("hookManagedPaths wrongly includes maki bridge plugin path (got %v)", managed)
	}
	if managedSet[makikoPath] {
		t.Errorf("hookManagedPaths wrongly includes %q via broad maki substring (got %v)", makikoPath, managed)
	}
	if !managedSet[filepath.Join(home, ".claude", "settings.json")] {
		t.Errorf("hookManagedPaths lost existing settings.json handling (got %v)", managed)
	}
	if !managedSet[hookPath] {
		t.Errorf("hookManagedPaths lost existing hook handling (got %v)", managed)
	}
	for _, unwanted := range []string{filepath.Join(home, ".config", "other", "init.lua"), filepath.Join(home, ".config", "other", "plugin.toml"), filepath.Join(repo, "README.md"), filepath.Join(repo, "notes.txt")} {
		if managedSet[unwanted] {
			t.Errorf("hookManagedPaths wrongly includes %q (got %v)", unwanted, managed)
		}
	}
}

func TestRunMakiDispatchErrors(t *testing.T) {
	if _, err := captureCLIStdout(t, func() error { return runMaki(nil) }); err == nil {
		t.Fatal("runMaki with no subcommand: expected error, got nil")
	}
	if _, err := captureCLIStdout(t, func() error { return runMaki([]string{"bogus"}) }); err == nil {
		t.Fatal("runMaki bogus: expected error, got nil")
	}
	if _, err := captureCLIStdout(t, func() error { return runMaki([]string{"--help"}) }); err != nil {
		t.Fatalf("runMaki --help: %v", err)
	}
	home := isolateCLIEnv(t)
	if _, err := captureCLIStdout(t, func() error {
		return runMaki([]string{"install", "--home", home, "extra"})
	}); err == nil {
		t.Fatal("install with positional arg: expected error, got nil")
	}
	if _, err := captureCLIStdout(t, func() error {
		return runMaki([]string{"status", "--no-such-flag"})
	}); err == nil {
		t.Fatal("status with unknown flag: expected error, got nil")
	}
}

func TestCmdDoctorReportsMakiSupport(t *testing.T) {
	isolateCLIEnv(t)
	t.Chdir(t.TempDir())
	out, err := captureCLIStdout(t, func() error { return cmdDoctor([]string{}) })
	if err != nil {
		t.Fatalf("cmdDoctor: %v", err)
	}
	for _, want := range []string{"Maki Support", "nightjar maki install", "native Nightjar adapter", "embedded"} {
		if !strings.Contains(out, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, out)
		}
	}
}
