package maki

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Marked block delimiters in ~/.config/maki/init.lua. InstallBridge replaces
// the region between them on re-install (idempotent) and UninstallBridge
// removes exactly that region.
const (
	beginMarker = "-- >>> nightjar maki bridge >>>"
	endMarker   = "-- <<< nightjar maki bridge <<<"
)

// bridgeManagedMarker is the first line of BridgeLuaSource. UninstallBridge
// only deletes nightjar.lua when it carries this marker (never a user file).
const bridgeManagedMarker = "-- Managed by Nightjar (maki support)"

// bridgeRequiredPermissions are the [permissions] keys MAKI's wildcard
// tool.* layer gate requires for wrapping tools (bash/run, read/fs_read)
// and no-permission tools (batch, MCP): every permission except agent and
// input. The Nightjar bridge itself only calls maki.fs.append locally and
// never makes network calls; net/env/run are required by MAKI's gate.
var bridgeRequiredPermissions = []string{
	"fs_read",
	"fs_write",
	"net",
	"run",
	"env",
	"session_read",
	"session_write",
}

const bridgePermissionsComment = "# Nightjar MAKI bridge: MAKI's wildcard tool.* permission gate requires all of these\n" +
	"# permissions to run on wrapping/MCP/bash tools. The bridge itself only appends\n" +
	"# locally via maki.fs.append and makes no network calls; agent/input are not granted.\n"

func bridgePermissionsCommentLines() []string {
	return strings.Split(strings.TrimSuffix(bridgePermissionsComment, "\n"), "\n")
}

// InstallResult reports what InstallBridge created or updated.
type InstallResult struct {
	PluginPath         string
	PluginTOMLPath     string
	InitLuaPath        string
	SpoolPath          string
	InitBlockAdded     bool
	PermissionsUpdated bool
	Warnings           []string
}

// Status reports the read-only state of the MAKI bridge installation.
type Status struct {
	HomeDir                  string
	PluginPath               string
	PluginTOMLPath           string
	InitLuaPath              string
	SpoolPath                string
	PluginInstalled          bool
	InitBlockPresent         bool
	PluginTOMLHasPermissions bool
	SpoolExists              bool
	SpoolBytes               int64
	SessionRoots             []string
	SessionFiles             int
}

func bridgeConfigDir(homeDir string) string {
	return filepath.Join(homeDir, ".config", "maki")
}

func bridgePluginPath(homeDir string) string {
	return filepath.Join(bridgeConfigDir(homeDir), "lua", "nightjar.lua")
}

func bridgePluginTOMLPath(homeDir string) string {
	return filepath.Join(bridgeConfigDir(homeDir), "plugin.toml")
}

func bridgeInitLuaPath(homeDir string) string {
	return filepath.Join(bridgeConfigDir(homeDir), "init.lua")
}

func bridgeInitBlock() string {
	return beginMarker + "\n" +
		"do\n" +
		"  local ok, err = pcall(function() require(\"@self/lua/nightjar\") end)\n" +
		"  if not ok and maki and maki.log then\n" +
		"    maki.log.warn(\"nightjar bridge load failed: \" .. tostring(err))\n" +
		"  end\n" +
		"end\n" +
		endMarker + "\n"
}

// bridgeEscapeLuaString escapes s for embedding inside a Lua double-quoted
// string literal.
func bridgeEscapeLuaString(s string) string {
	r := strings.NewReplacer(
		"\\", "\\\\",
		"\"", "\\\"",
		"\n", "\\n",
		"\r", "\\r",
	)
	return r.Replace(s)
}

// bridgeWriteFileAtomic writes content to a temp file in the same directory
// and renames it over path, so readers never see a partial file. If path is
// a symlink, the write follows it to its real target (preserving the symlink
// itself, e.g. for GNU Stow / Chezmoi managed configs) and the temp file is
// created in the target's directory.
func bridgeWriteFileAtomic(path string, content []byte, perm os.FileMode) error {
	if info, err := os.Lstat(path); err == nil && info.Mode()&os.ModeSymlink != 0 {
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			return fmt.Errorf("maki: resolve symlink %s: %w", path, err)
		}
		return bridgeWriteFileAtomic(target, content, perm)
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".nightjar-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if err := tmp.Chmod(perm); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(content); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

// bridgeTOMLSectionName returns the section name for a header line such as
// "[permissions]" (optionally followed by a comment), if line is one.
func bridgeTOMLSectionName(line string) (string, bool) {
	t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if !strings.HasPrefix(t, "[") || strings.HasPrefix(t, "[[") {
		return "", false
	}
	idx := strings.Index(t, "]")
	if idx < 0 {
		return "", false
	}
	return strings.TrimSpace(t[1:idx]), true
}

// bridgeTOMLKeyValue parses a simple `key = value` line. Comment lines and
// lines without '=' report ok=false. A trailing comment is stripped from
// bare (unquoted) values.
func bridgeTOMLKeyValue(line string) (key, value string, ok bool) {
	t := strings.TrimSpace(strings.TrimSuffix(line, "\r"))
	if t == "" || strings.HasPrefix(t, "#") {
		return "", "", false
	}
	eq := strings.Index(t, "=")
	if eq < 0 {
		return "", "", false
	}
	key = strings.Trim(strings.TrimSpace(t[:eq]), "\"'")
	value = strings.TrimSuffix(strings.TrimSpace(t[eq+1:]), "\r")
	if !strings.HasPrefix(value, "\"") {
		if hash := strings.Index(value, "#"); hash >= 0 {
			value = strings.TrimSuffix(strings.TrimSpace(value[:hash]), "\r")
		}
	}
	return key, value, true
}

func bridgeRequiredPermission(key string) bool {
	for _, req := range bridgeRequiredPermissions {
		if key == req {
			return true
		}
	}
	return false
}

// bridgeReplacementPermissionLine rewrites a permission assignment to
// `key = true`, preserving any trailing comment.
func bridgeReplacementPermissionLine(line, key string) string {
	line = strings.TrimSuffix(line, "\r")
	suffix := ""
	if hash := strings.Index(line, "#"); hash >= 0 {
		suffix = " " + strings.TrimSpace(line[hash:])
	}
	return key + " = true" + suffix
}

// bridgeUpdatePermissionsTOML merges the required permissions into the
// [permissions] section of content, preserving every other line verbatim.
// It is idempotent: applying it to its own output returns that output.
func bridgeUpdatePermissionsTOML(content string) string {
	// Preserve CRLF line endings: strip the trailing \r from each line for
	// parsing, then re-join with the detected separator so a CRLF file
	// round-trips byte-identically when no change is needed.
	hasCRLF := strings.Contains(content, "\r\n")
	sep := "\n"
	if hasCRLF {
		sep = "\r\n"
	}
	rawLines := strings.Split(content, "\n")
	lines := make([]string, 0, len(rawLines))
	for _, l := range rawLines {
		lines = append(lines, strings.TrimSuffix(l, "\r"))
	}

	present := map[string]bool{}
	permFound := false
	inPerm := false
	for i, line := range lines {
		if name, isSection := bridgeTOMLSectionName(line); isSection {
			inPerm = name == "permissions"
			if inPerm {
				permFound = true
			}
			continue
		}
		if !inPerm {
			continue
		}
		key, value, ok := bridgeTOMLKeyValue(line)
		if !ok || !bridgeRequiredPermission(key) {
			continue
		}
		present[key] = true
		if value != "true" {
			lines[i] = bridgeReplacementPermissionLine(line, key)
		}
	}

	var missing []string
	for _, req := range bridgeRequiredPermissions {
		if !present[req] {
			missing = append(missing, req)
		}
	}
	if permFound && len(missing) == 0 {
		return strings.Join(lines, sep)
	}

	if !permFound {
		end := len(lines)
		for end > 0 && lines[end-1] == "" {
			end--
		}
		lines = lines[:end]
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, "[permissions]")
		lines = append(lines, bridgePermissionsCommentLines()...)
		for _, key := range missing {
			lines = append(lines, key+" = true")
		}
		return strings.Join(lines, sep) + sep
	}

	// [permissions] exists: insert missing keys before the next section
	// header, or at end of file.
	insertAt := len(lines)
	inPerm = false
	for i, line := range lines {
		if name, isSection := bridgeTOMLSectionName(line); isSection {
			if inPerm {
				insertAt = i
				break
			}
			if name == "permissions" {
				inPerm = true
			}
			continue
		}
	}
	if insertAt == len(lines) && len(lines) > 0 && lines[len(lines)-1] == "" {
		insertAt = len(lines) - 1
	}
	insert := bridgePermissionsCommentLines()
	for _, key := range missing {
		insert = append(insert, key+" = true")
	}
	merged := make([]string, 0, len(lines)+len(insert))
	merged = append(merged, lines[:insertAt]...)
	merged = append(merged, insert...)
	merged = append(merged, lines[insertAt:]...)
	result := strings.Join(merged, sep)
	if !strings.HasSuffix(result, "\n") {
		result += sep
	}
	return result
}

// bridgePermissionsSatisfied reports whether content has a [permissions]
// section in which every required key is actively set to true.
func bridgePermissionsSatisfied(content string) bool {
	satisfied := map[string]bool{}
	inPerm := false
	for _, line := range strings.Split(content, "\n") {
		if name, isSection := bridgeTOMLSectionName(line); isSection {
			inPerm = name == "permissions"
			continue
		}
		if !inPerm {
			continue
		}
		key, value, ok := bridgeTOMLKeyValue(line)
		if ok && value == "true" && bridgeRequiredPermission(key) {
			satisfied[key] = true
		}
	}
	for _, req := range bridgeRequiredPermissions {
		if !satisfied[req] {
			return false
		}
	}
	return true
}

// bridgeUpdateInitLua inserts the marked bridge block into init.lua content,
// or replaces the existing marked region. The second result reports whether
// the block was newly added (absent before).
func bridgeUpdateInitLua(content string) (string, bool) {
	block := bridgeInitBlock()
	core := strings.TrimSuffix(block, "\n")
	if content == "" {
		return block, true
	}
	if idx := strings.Index(content, beginMarker); idx >= 0 {
		rel := strings.Index(content[idx:], endMarker)
		if rel < 0 {
			return content[:idx] + core + "\n", false
		}
		endPos := idx + rel + len(endMarker)
		return content[:idx] + core + content[endPos:], false
	}
	if strings.HasSuffix(content, "\n\n") {
		return content + block, true
	}
	if strings.HasSuffix(content, "\n") {
		return content + "\n" + block, true
	}
	return content + "\n\n" + block, true
}

// bridgeRemoveInitBlock removes the marked block (and at most one blank
// separator line immediately before it) from init.lua content.
func bridgeRemoveInitBlock(content string) (string, bool) {
	if !strings.Contains(content, beginMarker) {
		return content, false
	}
	lines := strings.Split(content, "\n")
	start, end := -1, -1
	for i, line := range lines {
		if start < 0 && strings.Contains(line, beginMarker) {
			start = i
		}
		if start >= 0 && strings.Contains(line, endMarker) {
			end = i
			break
		}
	}
	if start < 0 {
		return content, false
	}
	if end < 0 {
		end = len(lines) - 1
	}
	removeFrom := start
	if start > 0 && strings.TrimSpace(lines[start-1]) == "" {
		removeFrom = start - 1
	}
	out := make([]string, 0, len(lines))
	out = append(out, lines[:removeFrom]...)
	out = append(out, lines[end+1:]...)
	return strings.Join(out, "\n"), true
}

func bridgeExistingMode(path string) os.FileMode {
	if info, err := os.Stat(path); err == nil {
		return info.Mode().Perm()
	}
	return 0o600
}

// bridgeBackupDir is the pristine pre-install backup directory. InstallBridge
// snapshots plugin.toml/init.lua here (or records their absence) exactly
// once, so UninstallBridge can restore the pre-install state byte-for-byte
// with no leftover elevated permissions.
func bridgeBackupDir(homeDir string) string {
	return filepath.Join(homeDir, ".nightjar", "maki-backups")
}

func bridgePathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// bridgeSavePristineBackup records the pre-install state of targetPath under
// base ("plugin.toml" or "init.lua") in the backup dir, unless a snapshot
// or absence marker already exists (re-installs never overwrite the pristine
// copy): existing files are copied byte-for-byte to base+".bak" (0600);
// absent files get an empty base+".absent" marker (0600).
func bridgeSavePristineBackup(homeDir, targetPath, base string) error {
	dir := bridgeBackupDir(homeDir)
	bakPath := filepath.Join(dir, base+".bak")
	absentPath := filepath.Join(dir, base+".absent")
	if _, err := os.Stat(bakPath); err == nil {
		return nil
	}
	if _, err := os.Stat(absentPath); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	data, err := os.ReadFile(targetPath)
	if err == nil {
		return bridgeWriteFileAtomic(bakPath, data, 0o600)
	}
	if !os.IsNotExist(err) {
		return err
	}
	return bridgeWriteFileAtomic(absentPath, nil, 0o600)
}

// bridgeEscalatedPermissionWarnings reports every required permission that
// is already present in [permissions] with a value other than true, so
// InstallBridge can warn explicitly before elevating it.
func bridgeEscalatedPermissionWarnings(content string) []string {
	present := map[string]string{}
	inPerm := false
	for _, line := range strings.Split(content, "\n") {
		if name, isSection := bridgeTOMLSectionName(line); isSection {
			inPerm = name == "permissions"
			continue
		}
		if !inPerm {
			continue
		}
		key, value, ok := bridgeTOMLKeyValue(line)
		if !ok || !bridgeRequiredPermission(key) {
			continue
		}
		if _, seen := present[key]; !seen {
			present[key] = value
		}
	}
	var warnings []string
	for _, key := range bridgeRequiredPermissions {
		if prev, ok := present[key]; ok && prev != "true" {
			warnings = append(warnings, fmt.Sprintf("elevated plugin.toml permission %s from %s to true (shared by Lua plugins under ~/.config/maki; pristine backup saved and restored by 'nightjar maki uninstall')", key, prev))
		}
	}
	return warnings
}

// InstallBridge installs the MAKI Lua bridge under homeDir: it creates the
// spool file (0600, never truncating an existing one), writes
// lua/nightjar.lua with the spool path substituted, merges the required
// permissions into plugin.toml, and ensures the marked loader block is
// present in init.lua. Re-running it is idempotent.
func InstallBridge(homeDir string) (*InstallResult, error) {
	if strings.TrimSpace(homeDir) == "" {
		return nil, errors.New("maki: homeDir is required")
	}
	spoolPath := DefaultSpoolPath(homeDir)
	if err := os.MkdirAll(filepath.Join(homeDir, ".nightjar"), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Stat(spoolPath); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		f, err := os.OpenFile(spoolPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if !os.IsExist(err) {
				return nil, err
			}
		} else if err := f.Close(); err != nil {
			return nil, err
		}
	}

	luaDir := filepath.Join(bridgeConfigDir(homeDir), "lua")
	if err := os.MkdirAll(luaDir, 0o700); err != nil {
		return nil, err
	}
	pluginPath := bridgePluginPath(homeDir)
	// Embed forward-slash paths in Lua (maki.fs accepts '/' on Windows too),
	// avoiding double-escaped backslashes inside Lua string literals.
	luaContent := strings.ReplaceAll(BridgeLuaSource, "__NIGHTJAR_SPOOL_PATH__", bridgeEscapeLuaString(filepath.ToSlash(spoolPath)))
	if err := bridgeWriteFileAtomic(pluginPath, []byte(luaContent), 0o600); err != nil {
		return nil, err
	}

	pluginTOMLPath := bridgePluginTOMLPath(homeDir)
	tomlOriginal := ""
	_, tomlErr := os.Stat(pluginTOMLPath)
	tomlExists := tomlErr == nil
	if tomlErr != nil && !os.IsNotExist(tomlErr) {
		return nil, tomlErr
	}
	if tomlExists {
		data, err := os.ReadFile(pluginTOMLPath)
		if err != nil {
			return nil, err
		}
		tomlOriginal = string(data)
	}
	if err := bridgeSavePristineBackup(homeDir, pluginTOMLPath, "plugin.toml"); err != nil {
		return nil, err
	}
	warnings := bridgeEscalatedPermissionWarnings(tomlOriginal)
	tomlUpdated := bridgeUpdatePermissionsTOML(tomlOriginal)
	permissionsUpdated := tomlUpdated != tomlOriginal
	if permissionsUpdated || !tomlExists {
		if err := bridgeWriteFileAtomic(pluginTOMLPath, []byte(tomlUpdated), bridgeExistingMode(pluginTOMLPath)); err != nil {
			return nil, err
		}
	}

	initLuaPath := bridgeInitLuaPath(homeDir)
	initOriginal := ""
	_, initErr := os.Stat(initLuaPath)
	initExists := initErr == nil
	if initErr != nil && !os.IsNotExist(initErr) {
		return nil, initErr
	}
	if initExists {
		data, err := os.ReadFile(initLuaPath)
		if err != nil {
			return nil, err
		}
		initOriginal = string(data)
	}
	if err := bridgeSavePristineBackup(homeDir, initLuaPath, "init.lua"); err != nil {
		return nil, err
	}
	initUpdated, initAdded := bridgeUpdateInitLua(initOriginal)
	if initUpdated != initOriginal || !initExists {
		if err := bridgeWriteFileAtomic(initLuaPath, []byte(initUpdated), bridgeExistingMode(initLuaPath)); err != nil {
			return nil, err
		}
	}

	return &InstallResult{
		PluginPath:         pluginPath,
		PluginTOMLPath:     pluginTOMLPath,
		InitLuaPath:        initLuaPath,
		SpoolPath:          spoolPath,
		InitBlockAdded:     initAdded,
		PermissionsUpdated: permissionsUpdated,
		Warnings:           warnings,
	}, nil
}

// UninstallBridge removes the bridge and restores the pristine pre-install
// state recorded by InstallBridge: plugin.toml is restored byte-for-byte
// from its backup (or removed when install created it), leaving no elevated
// permissions behind; init.lua loses only the marked block, restoring the
// pristine backup when no post-install edits were made and otherwise
// preserving those edits. lua/nightjar.lua is deleted only when it carries
// the Nightjar managed-by marker. The spool file (audit history) is
// preserved. Users who installed before pristine backups existed keep the
// legacy behaviour (plugin.toml untouched).
func UninstallBridge(homeDir string) error {
	if strings.TrimSpace(homeDir) == "" {
		return errors.New("maki: homeDir is required")
	}
	backupDir := bridgeBackupDir(homeDir)

	// plugin.toml: full restoration from the pristine snapshot.
	pluginTOMLPath := bridgePluginTOMLPath(homeDir)
	tomlBak := filepath.Join(backupDir, "plugin.toml.bak")
	tomlAbsent := filepath.Join(backupDir, "plugin.toml.absent")
	if data, err := os.ReadFile(tomlBak); err == nil {
		if err := bridgeWriteFileAtomic(pluginTOMLPath, data, bridgeExistingMode(pluginTOMLPath)); err != nil {
			return err
		}
		if err := os.Remove(tomlBak); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if bridgePathExists(tomlAbsent) {
		if err := os.Remove(pluginTOMLPath); err != nil && !os.IsNotExist(err) {
			return err
		}
		if err := os.Remove(tomlAbsent); err != nil && !os.IsNotExist(err) {
			return err
		}
	}

	// init.lua: strip our marked block first so post-install user edits
	// survive; restore the pristine backup only when nothing else changed.
	initLuaPath := bridgeInitLuaPath(homeDir)
	current := ""
	initExists := false
	if data, err := os.ReadFile(initLuaPath); err == nil {
		current, initExists = string(data), true
	} else if !os.IsNotExist(err) {
		return err
	}
	cleaned, blockChanged := bridgeRemoveInitBlock(current)
	initBak := filepath.Join(backupDir, "init.lua.bak")
	initAbsent := filepath.Join(backupDir, "init.lua.absent")
	if data, err := os.ReadFile(initBak); err == nil {
		desired := cleaned
		if cleaned == string(data) {
			desired = string(data)
		}
		if !initExists || desired != current {
			if err := bridgeWriteFileAtomic(initLuaPath, []byte(desired), bridgeExistingMode(initLuaPath)); err != nil {
				return err
			}
		}
		if err := os.Remove(initBak); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	} else if bridgePathExists(initAbsent) {
		if strings.TrimSpace(cleaned) == "" {
			if err := os.Remove(initLuaPath); err != nil && !os.IsNotExist(err) {
				return err
			}
		} else if !initExists || cleaned != current {
			if err := bridgeWriteFileAtomic(initLuaPath, []byte(cleaned), bridgeExistingMode(initLuaPath)); err != nil {
				return err
			}
		}
		if err := os.Remove(initAbsent); err != nil && !os.IsNotExist(err) {
			return err
		}
	} else if blockChanged {
		// Legacy installs (no backup): just remove the marked block.
		if err := bridgeWriteFileAtomic(initLuaPath, []byte(cleaned), bridgeExistingMode(initLuaPath)); err != nil {
			return err
		}
	}

	pluginPath := bridgePluginPath(homeDir)
	if data, err := os.ReadFile(pluginPath); err == nil {
		if strings.Contains(string(data), bridgeManagedMarker) {
			if err := os.Remove(pluginPath); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	// Drop the backup dir when empty; a non-empty dir (e.g. user files)
	// is left alone.
	_ = os.Remove(backupDir)
	return nil
}

// BridgeStatus reports the current bridge installation state under homeDir.
// It is read-only.
func BridgeStatus(homeDir string) Status {
	st := Status{
		HomeDir:        homeDir,
		PluginPath:     bridgePluginPath(homeDir),
		PluginTOMLPath: bridgePluginTOMLPath(homeDir),
		InitLuaPath:    bridgeInitLuaPath(homeDir),
		SpoolPath:      DefaultSpoolPath(homeDir),
		SessionRoots:   DefaultSessionRoots(homeDir),
	}
	if data, err := os.ReadFile(st.PluginPath); err == nil && strings.Contains(string(data), bridgeManagedMarker) {
		st.PluginInstalled = true
	}
	if data, err := os.ReadFile(st.InitLuaPath); err == nil && strings.Contains(string(data), beginMarker) {
		st.InitBlockPresent = true
	}
	if data, err := os.ReadFile(st.PluginTOMLPath); err == nil && bridgePermissionsSatisfied(string(data)) {
		st.PluginTOMLHasPermissions = true
	}
	if info, err := os.Stat(st.SpoolPath); err == nil && !info.IsDir() {
		st.SpoolExists = true
		st.SpoolBytes = info.Size()
	}
	count := 0
	for _, root := range st.SessionRoots {
		entries, err := os.ReadDir(root)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".jsonl") {
				continue
			}
			if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
				count++
			}
		}
	}
	st.SessionFiles = count
	return st
}
