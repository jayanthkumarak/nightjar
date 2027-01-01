package maki

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func bridgeTestWrite(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("mkdir for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func bridgeTestRead(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return string(data)
}

func bridgeTestMode(t *testing.T, path string) os.FileMode {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat %s: %v", path, err)
	}
	return info.Mode().Perm()
}

func TestInstallBridgeFreshInstall(t *testing.T) {
	home := t.TempDir()

	res, err := InstallBridge(home)
	if err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}

	spool := DefaultSpoolPath(home)
	pluginPath := filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	initPath := filepath.Join(home, ".config", "maki", "init.lua")

	if res.PluginPath != pluginPath {
		t.Errorf("PluginPath = %q, want %q", res.PluginPath, pluginPath)
	}
	if res.PluginTOMLPath != tomlPath {
		t.Errorf("PluginTOMLPath = %q, want %q", res.PluginTOMLPath, tomlPath)
	}
	if res.InitLuaPath != initPath {
		t.Errorf("InitLuaPath = %q, want %q", res.InitLuaPath, initPath)
	}
	if res.SpoolPath != spool {
		t.Errorf("SpoolPath = %q, want %q", res.SpoolPath, spool)
	}
	if !res.InitBlockAdded {
		t.Error("InitBlockAdded = false, want true on fresh install")
	}
	if !res.PermissionsUpdated {
		t.Error("PermissionsUpdated = false, want true on fresh install")
	}

	// Windows uses NTFS ACLs rather than POSIX mode bits (os.Stat reports
	// 0666/0777 even after chmod); check POSIX permission bits on Unix only.
	if runtime.GOOS != "windows" {
		for _, p := range []string{spool, pluginPath, tomlPath, initPath} {
			if mode := bridgeTestMode(t, p); mode != 0o600 {
				t.Errorf("%s mode = %o, want 600", p, mode)
			}
		}
		if mode := bridgeTestMode(t, filepath.Join(home, ".nightjar")); mode != 0o700 {
			t.Errorf(".nightjar mode = %o, want 700", mode)
		}
		if mode := bridgeTestMode(t, filepath.Join(home, ".config", "maki", "lua")); mode != 0o700 {
			t.Errorf("lua dir mode = %o, want 700", mode)
		}
	}

	lua := bridgeTestRead(t, pluginPath)
	if !strings.HasPrefix(lua, "-- Managed by Nightjar (maki support)\n") {
		t.Error("nightjar.lua missing managed-by first line")
	}
	if !strings.Contains(lua, filepath.ToSlash(spool)) {
		t.Error("nightjar.lua does not contain the real spool path")
	}
	if strings.Contains(lua, "__NIGHTJAR_SPOOL_PATH__") {
		t.Error("nightjar.lua still contains the spool placeholder")
	}

	initLua := bridgeTestRead(t, initPath)
	if !strings.Contains(initLua, "-- >>> nightjar maki bridge >>>") {
		t.Error("init.lua missing begin marker")
	}
	if !strings.Contains(initLua, "-- <<< nightjar maki bridge <<<") {
		t.Error("init.lua missing end marker")
	}
	if !strings.Contains(initLua, `require("@self/lua/nightjar")`) {
		t.Error("init.lua missing bridge require")
	}

	toml := bridgeTestRead(t, tomlPath)
	if !strings.Contains(toml, "[permissions]") {
		t.Error("plugin.toml missing [permissions]")
	}
	for _, key := range []string{"fs_read", "fs_write", "net", "run", "env", "session_read", "session_write"} {
		if !strings.Contains(toml, key+" = true") {
			t.Errorf("plugin.toml missing %q", key+" = true")
		}
	}

	st := BridgeStatus(home)
	if !st.PluginInstalled {
		t.Error("BridgeStatus PluginInstalled = false, want true")
	}
	if !st.InitBlockPresent {
		t.Error("BridgeStatus InitBlockPresent = false, want true")
	}
	if !st.PluginTOMLHasPermissions {
		t.Error("BridgeStatus PluginTOMLHasPermissions = false, want true")
	}
	if !st.SpoolExists {
		t.Error("BridgeStatus SpoolExists = false, want true")
	}
	if st.SpoolBytes != 0 {
		t.Errorf("BridgeStatus SpoolBytes = %d, want 0", st.SpoolBytes)
	}
	roots := DefaultSessionRoots(home)
	if len(st.SessionRoots) != len(roots) {
		t.Fatalf("BridgeStatus SessionRoots = %v, want %v", st.SessionRoots, roots)
	}
	for i := range roots {
		if st.SessionRoots[i] != roots[i] {
			t.Errorf("SessionRoots[%d] = %q, want %q", i, st.SessionRoots[i], roots[i])
		}
	}
	if st.SessionFiles != 0 {
		t.Errorf("BridgeStatus SessionFiles = %d, want 0", st.SessionFiles)
	}
}

func TestInstallBridgePreservesUserFilesAndIsIdempotent(t *testing.T) {
	home := t.TempDir()
	initPath := filepath.Join(home, ".config", "maki", "init.lua")
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	pluginPath := filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")
	spool := DefaultSpoolPath(home)

	initOriginal := "-- user init\nlocal answer = 42\nmaki.log.info(\"user\")\n"
	tomlOriginal := "# user toml\n" +
		"net_hosts = [\"example.com\"]\n" +
		"\n" +
		"[permissions]\n" +
		"fs_read = false\n" +
		"# keep this comment\n" +
		"\n" +
		"[mcp]\n" +
		"server = \"example\"\n"
	bridgeTestWrite(t, initPath, initOriginal)
	bridgeTestWrite(t, tomlPath, tomlOriginal)

	res1, err := InstallBridge(home)
	if err != nil {
		t.Fatalf("InstallBridge (first): %v", err)
	}
	if !res1.InitBlockAdded {
		t.Error("first install InitBlockAdded = false, want true")
	}
	if !res1.PermissionsUpdated {
		t.Error("first install PermissionsUpdated = false, want true")
	}

	init1 := bridgeTestRead(t, initPath)
	if !strings.HasPrefix(init1, initOriginal) {
		t.Errorf("install altered user init.lua prefix:\n%s", init1)
	}
	if !strings.Contains(init1, "-- >>> nightjar maki bridge >>>") {
		t.Error("init.lua missing begin marker after install")
	}

	toml1 := bridgeTestRead(t, tomlPath)
	for _, want := range []string{
		"# user toml",
		"net_hosts = [\"example.com\"]",
		"# keep this comment",
		"[mcp]",
		"server = \"example\"",
		"fs_read = true",
		"fs_write = true",
		"net = true",
		"run = true",
		"env = true",
		"session_read = true",
		"session_write = true",
	} {
		if !strings.Contains(toml1, want) {
			t.Errorf("plugin.toml missing %q after install:\n%s", want, toml1)
		}
	}
	if strings.Contains(toml1, "fs_read = false") {
		t.Error("plugin.toml still has fs_read = false")
	}
	lua1 := bridgeTestRead(t, pluginPath)

	// Existing spool content must survive a re-install untouched.
	bridgeTestWrite(t, spool, "sentinel\n")

	res2, err := InstallBridge(home)
	if err != nil {
		t.Fatalf("InstallBridge (second): %v", err)
	}
	if res2.InitBlockAdded {
		t.Error("second install InitBlockAdded = true, want false (idempotent)")
	}
	if res2.PermissionsUpdated {
		t.Error("second install PermissionsUpdated = true, want false (idempotent)")
	}
	if got := bridgeTestRead(t, initPath); got != init1 {
		t.Errorf("init.lua changed on second install:\nfirst:\n%s\nsecond:\n%s", init1, got)
	}
	if got := bridgeTestRead(t, tomlPath); got != toml1 {
		t.Errorf("plugin.toml changed on second install:\nfirst:\n%s\nsecond:\n%s", toml1, got)
	}
	if got := bridgeTestRead(t, pluginPath); got != lua1 {
		t.Error("nightjar.lua changed on second install")
	}
	if got := bridgeTestRead(t, spool); got != "sentinel\n" {
		t.Errorf("spool truncated by re-install: %q", got)
	}
	if st := BridgeStatus(home); !st.PluginTOMLHasPermissions {
		t.Error("BridgeStatus PluginTOMLHasPermissions = false after merge, want true")
	}
}

func TestUninstallBridgePreservesUserFiles(t *testing.T) {
	home := t.TempDir()
	initPath := filepath.Join(home, ".config", "maki", "init.lua")
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	pluginPath := filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")
	spool := DefaultSpoolPath(home)

	initOriginal := "-- user init\nlocal answer = 42\n"
	tomlOriginal := "[permissions]\nfs_read = false\n"
	bridgeTestWrite(t, initPath, initOriginal)
	bridgeTestWrite(t, tomlPath, tomlOriginal)

	if _, err := InstallBridge(home); err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}
	tomlAfterInstall := bridgeTestRead(t, tomlPath)
	bridgeTestWrite(t, spool, "sentinel\n")

	if err := UninstallBridge(home); err != nil {
		t.Fatalf("UninstallBridge: %v", err)
	}

	if got := bridgeTestRead(t, initPath); got != initOriginal {
		t.Errorf("init.lua after uninstall = %q, want original %q", got, initOriginal)
	}
	if _, err := os.Stat(pluginPath); !os.IsNotExist(err) {
		t.Errorf("nightjar.lua still exists after uninstall (stat err = %v)", err)
	}
	if got := bridgeTestRead(t, spool); got != "sentinel\n" {
		t.Errorf("spool altered by uninstall: %q", got)
	}
	if got := bridgeTestRead(t, tomlPath); got != tomlOriginal {
		t.Errorf("plugin.toml after uninstall = %q, want pristine pre-install %q (install had %q)", got, tomlOriginal, tomlAfterInstall)
	}

	st := BridgeStatus(home)
	if st.PluginInstalled {
		t.Error("BridgeStatus PluginInstalled = true after uninstall, want false")
	}
	if st.InitBlockPresent {
		t.Error("BridgeStatus InitBlockPresent = true after uninstall, want false")
	}
	if st.PluginTOMLHasPermissions {
		t.Error("BridgeStatus PluginTOMLHasPermissions = true after uninstall, want false (pristine permissions restored)")
	}

	// Uninstall is idempotent.
	if err := UninstallBridge(home); err != nil {
		t.Fatalf("second UninstallBridge: %v", err)
	}
}

func TestUninstallBridgeKeepsUserLuaFile(t *testing.T) {
	home := t.TempDir()
	pluginPath := filepath.Join(home, ".config", "maki", "lua", "nightjar.lua")
	bridgeTestWrite(t, pluginPath, "print('mine')\n")

	if err := UninstallBridge(home); err != nil {
		t.Fatalf("UninstallBridge: %v", err)
	}
	if got := bridgeTestRead(t, pluginPath); got != "print('mine')\n" {
		t.Errorf("user nightjar.lua altered by uninstall: %q", got)
	}
}

func TestInstallBridgeEscalationWarningsAndPristineRestore(t *testing.T) {
	home := t.TempDir()
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	tomlOriginal := "# user toml\n" +
		"[permissions]\n" +
		"net = false # keep network off normally\n" +
		"run = false\n" +
		"# keep this comment\n" +
		"\n[mcp]\nserver = \"example\"\n"
	bridgeTestWrite(t, tomlPath, tomlOriginal)

	res, err := InstallBridge(home)
	if err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}
	if len(res.Warnings) == 0 {
		t.Fatal("InstallBridge warnings empty, want escalation warnings for net/run")
	}
	joined := strings.Join(res.Warnings, "\n")
	for _, want := range []string{"net", "run", "from false to true", "pristine backup"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings missing %q:\n%s", want, joined)
		}
	}
	toml := bridgeTestRead(t, tomlPath)
	if !strings.Contains(toml, "net = true") || strings.Contains(toml, "net = false") {
		t.Errorf("plugin.toml net not elevated:\n%s", toml)
	}
	if !strings.Contains(toml, "run = true") {
		t.Errorf("plugin.toml run not elevated:\n%s", toml)
	}

	if err := UninstallBridge(home); err != nil {
		t.Fatalf("UninstallBridge: %v", err)
	}
	if got := bridgeTestRead(t, tomlPath); got != tomlOriginal {
		t.Errorf("plugin.toml after uninstall = %q, want byte-identical pristine %q", got, tomlOriginal)
	}
}

func TestInstallUninstallFreshInstallRemovesCreatedPluginTOML(t *testing.T) {
	home := t.TempDir()
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	initPath := filepath.Join(home, ".config", "maki", "init.lua")

	if _, err := InstallBridge(home); err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}
	if !strings.Contains(bridgeTestRead(t, tomlPath), "net = true") {
		t.Fatal("fresh install did not create plugin.toml with permissions")
	}
	if err := UninstallBridge(home); err != nil {
		t.Fatalf("UninstallBridge: %v", err)
	}
	if _, err := os.Stat(tomlPath); !os.IsNotExist(err) {
		t.Fatalf("plugin.toml still present after uninstall of fresh install (leftover elevated permissions), stat err = %v", err)
	}
	if _, err := os.Stat(initPath); !os.IsNotExist(err) {
		t.Fatalf("init.lua still present after uninstall of fresh install, stat err = %v", err)
	}
}

func TestInstallBridgeCRLFPluginTOML(t *testing.T) {
	home := t.TempDir()
	tomlPath := filepath.Join(home, ".config", "maki", "plugin.toml")
	crlfOriginal := "[permissions]\r\n" +
		"fs_read = true\r\n" +
		"fs_write = true\r\n" +
		"net = true\r\n" +
		"run = true\r\n" +
		"env = true\r\n" +
		"session_read = true\r\n" +
		"session_write = true\r\n"
	bridgeTestWrite(t, tomlPath, crlfOriginal)

	res, err := InstallBridge(home)
	if err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}
	if res.PermissionsUpdated {
		t.Error("PermissionsUpdated = true for satisfied CRLF plugin.toml, want false (no rewrite on CRLF)")
	}
	if len(res.Warnings) != 0 {
		t.Errorf("warnings = %v, want none for already-true CRLF permissions", res.Warnings)
	}
	if got := bridgeTestRead(t, tomlPath); got != crlfOriginal {
		t.Errorf("CRLF plugin.toml changed by install:\n%q\nwant %q", got, crlfOriginal)
	}

	// A CRLF file that does need escalation keeps CRLF endings (no \r\r\n).
	home2 := t.TempDir()
	tomlPath2 := filepath.Join(home2, ".config", "maki", "plugin.toml")
	bridgeTestWrite(t, tomlPath2, "[permissions]\r\nnet = false\r\n")
	res2, err := InstallBridge(home2)
	if err != nil {
		t.Fatalf("InstallBridge (CRLF needs update): %v", err)
	}
	if !res2.PermissionsUpdated {
		t.Fatal("PermissionsUpdated = false, want true for CRLF net=false")
	}
	updated := bridgeTestRead(t, tomlPath2)
	if !strings.Contains(updated, "net = true\r\n") {
		t.Errorf("updated CRLF plugin.toml missing CRLF net=true line:\n%q", updated)
	}
	if strings.Contains(updated, "\r\r\n") {
		t.Errorf("updated CRLF plugin.toml has doubled CR:\n%q", updated)
	}
}

func TestInstallUninstallSymlinkedInitLua(t *testing.T) {
	home := t.TempDir()
	configDir := filepath.Join(home, ".config", "maki")
	if err := os.MkdirAll(configDir, 0o700); err != nil {
		t.Fatal(err)
	}
	realPath := filepath.Join(home, "real-init.lua")
	realOriginal := "-- user real init\nlocal answer = 42\n"
	if err := os.WriteFile(realPath, []byte(realOriginal), 0o600); err != nil {
		t.Fatal(err)
	}
	initPath := filepath.Join(configDir, "init.lua")
	if err := os.Symlink(realPath, initPath); err != nil {
		t.Skipf("symlink not permitted: %v", err)
	}

	if _, err := InstallBridge(home); err != nil {
		t.Fatalf("InstallBridge: %v", err)
	}
	if info, err := os.Lstat(initPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("init.lua symlink lost after install (info=%v err=%v)", info, err)
	}
	if got := bridgeTestRead(t, realPath); !strings.Contains(got, "-- >>> nightjar maki bridge >>>") {
		t.Fatalf("real-init.lua target not updated through symlink:\n%s", got)
	}

	if err := UninstallBridge(home); err != nil {
		t.Fatalf("UninstallBridge: %v", err)
	}
	if info, err := os.Lstat(initPath); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("init.lua symlink lost after uninstall (info=%v err=%v)", info, err)
	}
	if got := bridgeTestRead(t, realPath); got != realOriginal {
		t.Errorf("real-init.lua after uninstall = %q, want pristine %q", got, realOriginal)
	}
}

func TestInstallUninstallEmptyHome(t *testing.T) {
	if _, err := InstallBridge(""); err == nil {
		t.Error("InstallBridge(\"\") err = nil, want error")
	}
	if err := UninstallBridge(""); err == nil {
		t.Error("UninstallBridge(\"\") err = nil, want error")
	}
}
