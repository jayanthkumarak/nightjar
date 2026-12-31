// Package gleaner provides a thin subprocess adapter to Perplexity's upstream
// Gleaner CLI for Guardian Mode 3 (overnight batch audits over pre-redacted
// sessions) and Mode 4 (detector comparison + canary PR rule-tuning replay).
// Nightjar never duplicates Gleaner's Batch API polling or PR-opening loops.
//
// Upstream Gleaner accepts `gleaner [--batch] [TASK_ROOT]`, discovers tasks
// under TASK_ROOT/.gleaner/<name>/task.json (committed and matching Git HEAD),
// and reads stdin when the task declares input "-". Nightjar therefore never
// passes raw-source paths or invented flags upstream: it validates a committed
// task root, feeds a private pre-redacted export on stdin, and sets cmd.Dir to
// the task checkout's Git root.
package gleaner

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/policy"
)

// BatchOptions controls Mode 3 overnight batch export and Gleaner execution.
type BatchOptions struct {
	GleanerBin   string
	SourceNDJSON string
	OutputDir    string
	ConfigPath   string
	IgnorePaths  []string
	ZeroDataRet  bool // Guardian Batch API returns HTTP 403 for ZDR orgs; fail clearly if set
	DryRun       bool
	// APIKey, when supplied, is passed to the subprocess only as the
	// task's decider env var (default PERPLEXITY_API_KEY), never argv.
	APIKey string
	// StatusOnly runs `gleaner --batch-status <task-root>` with no new
	// input/export; ResumeOnly runs `gleaner --batch <task-root>` with
	// the retained redacted export from the submitting run replayed on
	// stdin. The two are mutually exclusive.
	StatusOnly bool
	ResumeOnly bool
}

// TuneOptions controls Mode 4 detector comparison and canary PR replay.
type TuneOptions struct {
	GleanerBin   string
	SourceNDJSON string
	ConfigPath   string
	RulesDir     string
	IgnorePaths  []string
	ZeroDataRet  bool   // mirror Mode 3: fail clearly for ZDR orgs rather than handing Gleaner any input
	CanaryMode   string // "report" | "open-prs"
	DryRun       bool
	// APIKey, when supplied, is passed to the subprocess only as the
	// task's decider env var (default PERPLEXITY_API_KEY), never argv.
	APIKey string
	// NumbatBin, when supplied, is passed as NIGHTJAR_NUMBAT_BIN and its
	// directory is prepended to the subprocess PATH. Empty resolves
	// "numbat" via PATH at run time when available.
	NumbatBin string
}

// Result reports the redacted export path, exact CLI invocation, and output.
type Result struct {
	RedactedExportPath string `json:"redacted_export_path,omitempty"`
	// ResumeExportPath is the retained snapshot of the exact redacted
	// export submitted by a live audit run, replayed on stdin by a later
	// resume-only run (Mode 3 only; empty for dry-run/status/tune).
	ResumeExportPath  string   `json:"resume_export_path,omitempty"`
	ExportedLines     int      `json:"exported_lines,omitempty"`
	RedactionsApplied int      `json:"redactions_applied,omitempty"`
	SkippedRecords    int      `json:"skipped_records,omitempty"`
	Command           []string `json:"command"`
	Stdout            string   `json:"stdout,omitempty"`
	// OutputPath is set instead of Stdout when stdout exceeded the inline
	// bound: it points at the complete retained spill file (0600).
	OutputPath string `json:"output_path,omitempty"`
	Stderr     string `json:"stderr,omitempty"`
	DryRun     bool   `json:"dry_run,omitempty"`
}

const (
	defaultRulesDir      = "policy/rules"
	rulesDirEnvVar       = "NIGHTJAR_GLEANER_RULES_DIR"
	numbatBinEnvVar      = "NIGHTJAR_NUMBAT_BIN"
	defaultKeyEnvVar     = "PERPLEXITY_API_KEY"
	redactedSecretMarker = "[REDACTED:SECRET]"
)

// ExportRedactedNDJSON scrubs an existing Numbat NDJSON log with Nightjar's
// mandatory session-scoped redaction scrubber before any batch upload so raw
// secrets never leave the machine even during Mode 3/4 Gleaner runs. Mode 4
// (RunDetectorTune) materialises its own filtered export rather than calling
// this directly; the raw source NDJSON never reaches Gleaner in either mode.
// The destination is created with O_EXCL so a pre-existing file or symlink at
// dstPath is rejected rather than truncated or followed.
func ExportRedactedNDJSON(srcPath, dstPath string, ignorePaths []string) (lines int, redactions int, err error) {
	lines, redactions, _, err = exportFilteredNDJSON(srcPath, dstPath, ignorePaths, false)
	return lines, redactions, err
}

// exportFilteredNDJSON is ExportRedactedNDJSON with an optional event-only
// filter for tune runs. Every non-blank line is decoded and sanitized as
// JSON via sanitizeRecordJSON (never raw-line text scrubbing): secrets are
// redacted in decoded values/keys, records touching ignored paths are
// skipped, and — for tune (eventsOnly) — non-event records are counted in
// skipped while event records without a nonempty event_id are rejected.
// Malformed JSON is an error identifying only the line number (never raw
// input). Skipped counts both ignored and non-event records.
func exportFilteredNDJSON(srcPath, dstPath string, ignorePaths []string, eventsOnly bool) (lines int, redactions int, skipped int, err error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("open source ndjson: %w", err)
	}
	defer in.Close()

	exportDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		return 0, 0, 0, fmt.Errorf("mkdir export dir: %w", err)
	}
	// MkdirAll does not tighten a pre-existing dir. Only chmod dirs we
	// manage — under os.TempDir() with our nightjar-gleaner prefix — never
	// a caller-chosen OutputDir.
	if isManagedExportDir(exportDir) {
		if err := os.Chmod(exportDir, 0o700); err != nil {
			return 0, 0, 0, fmt.Errorf("chmod export dir: %w", err)
		}
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("create redacted export: %w", err)
	}
	defer out.Close()

	scrubber := redact.NewScrubber(ignorePaths)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	w := bufio.NewWriter(out)

	lineNo := 0
	for scanner.Scan() {
		lineNo++
		rawLine := bytes.TrimSpace(scanner.Bytes())
		if len(rawLine) == 0 {
			continue
		}
		clean, disposition, err := sanitizeRecordJSON(rawLine, scrubber, eventsOnly)
		if err != nil {
			return lines, scrubber.RedactionCount(), skipped, fmt.Errorf("parse source ndjson line %d: %w", lineNo, err)
		}
		switch disposition {
		case recordKeep:
			if _, err := w.Write(clean); err != nil {
				return lines, scrubber.RedactionCount(), skipped, err
			}
			if err := w.WriteByte('\n'); err != nil {
				return lines, scrubber.RedactionCount(), skipped, err
			}
			lines++
		case recordSkipIgnored, recordSkipNonEvent:
			skipped++
		default:
			return lines, scrubber.RedactionCount(), skipped, fmt.Errorf("parse source ndjson line %d: unknown record disposition", lineNo)
		}
	}
	if err := scanner.Err(); err != nil {
		return lines, scrubber.RedactionCount(), skipped, err
	}
	if err := w.Flush(); err != nil {
		return lines, scrubber.RedactionCount(), skipped, err
	}
	return lines, scrubber.RedactionCount(), skipped, nil
}

// isManagedExportDir reports whether dir is one of our per-run temp export
// dirs: under os.TempDir() with a base name starting nightjar-gleaner.
func isManagedExportDir(dir string) bool {
	if !strings.HasPrefix(filepath.Base(dir), "nightjar-gleaner") {
		return false
	}
	underTemp := func(d, temp string) bool {
		rel, err := filepath.Rel(temp, d)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	tempDir := os.TempDir()
	if underTemp(dir, tempDir) {
		return true
	}
	// TempDir may itself be a symlink (e.g. /tmp -> /private/tmp on macOS);
	// retry with resolved paths so managed dirs still match.
	resolvedDir, err1 := filepath.EvalSymlinks(dir)
	resolvedTemp, err2 := filepath.EvalSymlinks(tempDir)
	return err1 == nil && err2 == nil && underTemp(resolvedDir, resolvedTemp)
}

// --- committed Gleaner task validation ---

type taskRepository struct {
	Canary *string `json:"canary"`
}

// taskComparison carries the canonical plan.comparison.repository field
// plus alias spellings solely so their presence can be rejected: upstream
// recognises only "repository".
type taskComparison struct {
	Command json.RawMessage `json:"command"`

	// Prepare is the real upstream plan.comparison.prepare field, probed
	// only to reject it: Nightjar does not support prepare commands.
	Prepare json.RawMessage `json:"prepare"`

	Repository *int `json:"repository"`

	// Non-canonical aliases (rejected when present).
	RepositoryIndex      *int `json:"repository_index"`
	RepositoryIndexCamel *int `json:"repositoryIndex"`
	RepoIndex            *int `json:"repo_index"`
	RepoIndexCamel       *int `json:"repoIndex"`
	Repo                 *int `json:"repo"`
	Index                *int `json:"index"`
}

func (c *taskComparison) aliasPresent() bool {
	if c == nil {
		return false
	}
	return c.RepositoryIndex != nil || c.RepositoryIndexCamel != nil ||
		c.RepoIndex != nil || c.RepoIndexCamel != nil ||
		c.Repo != nil || c.Index != nil
}

type taskPlan struct {
	Comparison *taskComparison `json:"comparison"`
	// Prepare is probed only to reject it: Nightjar does not support
	// upstream prepare commands by default.
	Prepare json.RawMessage `json:"prepare"`
	// RepositoriesAlias is probed only to reject it: upstream recognises
	// repositories at the top level, not under plan.
	RepositoriesAlias []taskRepository `json:"repositories"`
}

type taskDecider struct {
	EnvVar *string `json:"env_var"`
}

type gleanerTask struct {
	Input        *string          `json:"input"`
	Output       *string          `json:"output"`
	Decider      *taskDecider     `json:"decider"`
	Plan         *taskPlan        `json:"plan"`
	Repositories []taskRepository `json:"repositories"`
	// Prepare is probed only to reject it (see taskPlan.Prepare).
	Prepare json.RawMessage `json:"prepare"`
}

// rawPresent reports whether a probed raw field carries an actual value
// (treating null and an empty array as absent).
func rawPresent(raw json.RawMessage) bool {
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null" && s != "[]"
}

// taskKeyEnvVar returns the env var the task's decider reads its key from:
// the explicit decider.env_var when it is a valid name, otherwise upstream's
// default PERPLEXITY_API_KEY.
func taskKeyEnvVar(task *gleanerTask) string {
	if task != nil && task.Decider != nil && task.Decider.EnvVar != nil {
		if name := strings.TrimSpace(*task.Decider.EnvVar); validEnvVarName(name) {
			return name
		}
	}
	return defaultKeyEnvVar
}

func validEnvVarName(name string) bool {
	if name == "" {
		return false
	}
	for i, r := range name {
		isAlpha := (r >= 'A' && r <= 'Z') || (r >= 'a' && r <= 'z') || r == '_'
		isDigit := r >= '0' && r <= '9'
		if i == 0 {
			if !isAlpha {
				return false
			}
			continue
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

// ensureResolvedInside verifies path, fully resolved through symlinks,
// remains inside root (also resolved). It catches intermediate symlink
// components escaping the selected Git root, not just lexical "..".
func ensureResolvedInside(root, path string) error {
	resolvedRoot, err := filepath.EvalSymlinks(root)
	if err != nil {
		return fmt.Errorf("resolve path %s: %w", root, err)
	}
	resolvedPath, err := filepath.EvalSymlinks(path)
	if err != nil {
		return fmt.Errorf("resolve path %s: %w", path, err)
	}
	rel, err := filepath.Rel(resolvedRoot, resolvedPath)
	if err != nil {
		return fmt.Errorf("resolve path %s relative to %s: %w", path, root, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("path %s resolves outside its git repository %s", path, root)
	}
	return nil
}

type resolvedTask struct {
	rootAbs string // absolute TASK_ROOT passed to Gleaner
	gitRoot string // task checkout's Git top level; used as cmd.Dir
	task    *gleanerTask
}

// gitTopLevel resolves dir's Git top level via `git -C <dir> rev-parse
// --show-toplevel` under ctx. Neither the binary path nor a presumed cwd
// being the repo root is assumed: git walks up from dir itself.
func gitTopLevel(ctx context.Context, dir string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", dir, "rev-parse", "--show-toplevel")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("resolve git root for %s: %w", dir, err)
	}
	root := strings.TrimSpace(stdout.String())
	if root == "" {
		return "", fmt.Errorf("resolve git root for %s: empty git output", dir)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", fmt.Errorf("resolve git root for %s: %w", dir, err)
	}
	return filepath.Clean(abs), nil
}

// resolveTaskRoot determines the absolute Gleaner TASK_ROOT and its Git root.
// An explicit config path may be the TASK_ROOT directory itself or an actual
// .gleaner/<task>/task.json file inside it. An empty config path selects the
// default committed task (defaultTask); candidate anchors are "." first
// (the cwd Nightjar Git root), then the source file's directory, and the
// first Git root containing the default task wins. Resolved task paths
// must remain inside their selected Git root.
func resolveTaskRoot(ctx context.Context, configPath, sourceNDJSON, defaultTask string) (rootAbs, gitRoot string, err error) {
	if configPath != "" {
		abs, err := filepath.Abs(configPath)
		if err != nil {
			return "", "", fmt.Errorf("resolve gleaner task path: %w", err)
		}
		abs = filepath.Clean(abs)
		info, err := os.Lstat(abs)
		if err != nil {
			return "", "", fmt.Errorf("inspect gleaner task path %s: %w", abs, err)
		}
		switch {
		case info.Mode()&os.ModeSymlink != 0:
			return "", "", fmt.Errorf("gleaner task path %s must not be a symlink", abs)
		case info.IsDir():
			rootAbs = abs
		case info.Mode().IsRegular():
			// Accept only an actual .gleaner/<task>/task.json and
			// resolve its TASK_ROOT two directories up.
			if filepath.Base(abs) != "task.json" {
				return "", "", fmt.Errorf("gleaner task file %s is not a .gleaner/<task>/task.json", abs)
			}
			gleanerDir := filepath.Dir(filepath.Dir(abs))
			if filepath.Base(gleanerDir) != ".gleaner" {
				return "", "", fmt.Errorf("gleaner task file %s is not a .gleaner/<task>/task.json", abs)
			}
			rootAbs = filepath.Dir(gleanerDir)
		default:
			return "", "", fmt.Errorf("gleaner task path %s is neither a directory nor a regular file", abs)
		}
		gitRoot, err = gitTopLevel(ctx, rootAbs)
		if err != nil {
			return "", "", err
		}
		// An explicit custom task root may live in its own Git root, but
		// its fully resolved path (through any intermediate symlinks)
		// must stay inside that root.
		if err := ensureResolvedInside(gitRoot, rootAbs); err != nil {
			return "", "", fmt.Errorf("gleaner task path escapes its git repository: %w", err)
		}
		return rootAbs, gitRoot, nil
	}

	// Prefer the Nightjar repository containing the current working
	// directory, then fall back to the source NDJSON's containing repo.
	anchors := make([]string, 0, 2)
	anchors = append(anchors, ".")
	if sourceNDJSON != "" {
		if absSrc, err := filepath.Abs(sourceNDJSON); err == nil {
			anchors = append(anchors, filepath.Dir(absSrc))
		}
	}

	rel := filepath.Join("policy", "gleaner", defaultTask)
	var firstGitRoot string
	var firstErr error
	var escapeErr error
	seenAnchor := make(map[string]bool)
	for _, anchor := range anchors {
		if absAnchor, err := filepath.Abs(anchor); err == nil {
			if seenAnchor[absAnchor] {
				continue
			}
			seenAnchor[absAnchor] = true
		}
		gr, err := gitTopLevel(ctx, anchor)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if firstGitRoot == "" {
			firstGitRoot = gr
		}
		candidate := filepath.Join(gr, rel)
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			if err := ensureResolvedInside(gr, candidate); err != nil {
				if escapeErr == nil {
					escapeErr = fmt.Errorf("default gleaner task %s escapes its git repository: %w", rel, err)
				}
				continue
			}
			return candidate, gr, nil
		}
	}
	if escapeErr != nil {
		return "", "", escapeErr
	}
	if firstGitRoot != "" {
		return "", "", fmt.Errorf("default gleaner task %s not found under git root %s", rel, firstGitRoot)
	}
	if firstErr != nil {
		return "", "", firstErr
	}
	return "", "", fmt.Errorf("default gleaner task %s not found: could not resolve a git root", rel)
}

// loadTask inspects rootAbs/.gleaner: non-directory entries are ignored
// (as upstream tolerates them), but exactly one task directory must exist.
// The resolved task directory and task.json must remain inside gitRoot
// (when known) through any intermediate symlinks. With bundled set, the task
// must also be the one built into this binary. It returns the parsed task
// without ever rewriting the committed file.
func loadTask(rootAbs, gitRoot string, bundled bool) (*gleanerTask, error) {
	gleanerDir := filepath.Join(rootAbs, ".gleaner")
	entries, err := os.ReadDir(gleanerDir)
	if err != nil {
		return nil, fmt.Errorf("inspect gleaner tasks under %s: %w", rootAbs, err)
	}
	var taskDirs []string
	for _, entry := range entries {
		entryPath := filepath.Join(gleanerDir, entry.Name())
		info, err := os.Stat(entryPath) // follows symlinks: a link to a file is not a directory candidate
		if err != nil || !info.IsDir() {
			continue
		}
		if linfo, lerr := os.Lstat(entryPath); lerr == nil && linfo.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("gleaner task dir must not be a symlink")
		}
		taskDirs = append(taskDirs, entry.Name())
	}
	if len(taskDirs) != 1 {
		return nil, fmt.Errorf("gleaner task root %s must contain exactly one task directory under .gleaner, found %d", rootAbs, len(taskDirs))
	}
	taskDirPath := filepath.Join(gleanerDir, taskDirs[0])
	taskPath := filepath.Join(taskDirPath, "task.json")
	if gitRoot != "" {
		if err := ensureResolvedInside(gitRoot, taskDirPath); err != nil {
			return nil, fmt.Errorf("gleaner task directory escapes its git repository: %w", err)
		}
	}
	info, err := os.Lstat(taskPath)
	if err != nil {
		return nil, fmt.Errorf("inspect gleaner task config %s: %w", taskPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, fmt.Errorf("gleaner task config %s must be a regular non-symlink file", taskPath)
	}
	if gitRoot != "" {
		if err := ensureResolvedInside(gitRoot, taskPath); err != nil {
			return nil, fmt.Errorf("gleaner task config escapes its git repository: %w", err)
		}
	}
	data, err := os.ReadFile(taskPath)
	if err != nil {
		return nil, fmt.Errorf("read gleaner task config %s: %w", taskPath, err)
	}
	if bundled {
		if err := requireBundledTask(gitRoot, taskPath, data); err != nil {
			return nil, err
		}
	}
	if err := rejectDuplicateKeys(data); err != nil {
		return nil, fmt.Errorf("parse gleaner task config %s: %w", taskPath, err)
	}
	if err := validateTaskKeyCase(data); err != nil {
		return nil, fmt.Errorf("parse gleaner task config %s: %w", taskPath, err)
	}
	var task gleanerTask
	if err := json.Unmarshal(data, &task); err != nil {
		return nil, fmt.Errorf("parse gleaner task config %s: invalid JSON", taskPath)
	}
	// Canonical upstream fields only. Alias spellings for the comparison
	// repository index or a plan-level repositories list are rejected so a
	// task cannot silently select a different repository than it appears to.
	if task.Plan != nil && task.Plan.Comparison != nil && task.Plan.Comparison.aliasPresent() {
		return nil, fmt.Errorf("gleaner task %s uses a non-canonical comparison repository alias; use plan.comparison.repository", taskPath)
	}
	if task.Plan != nil && len(task.Plan.RepositoriesAlias) > 0 {
		return nil, fmt.Errorf("gleaner task %s declares repositories under plan; use top-level repositories", taskPath)
	}
	if rawPresent(task.Prepare) || (task.Plan != nil && rawPresent(task.Plan.Prepare)) || (task.Plan != nil && task.Plan.Comparison != nil && rawPresent(task.Plan.Comparison.Prepare)) {
		return nil, fmt.Errorf("gleaner task %s uses prepare commands, which are not supported", taskPath)
	}
	// Gleaner must consume Nightjar's sanitized stdin and emit stdout;
	// any other committed input/output could bypass redaction or hide cases.
	// Omitted input/output take upstream's "-" defaults.
	if task.Input != nil && *task.Input != "-" {
		return nil, fmt.Errorf("gleaner task %s must declare input \"-\" (stdin) or omit it", taskPath)
	}
	if task.Output != nil && *task.Output != "-" {
		return nil, fmt.Errorf("gleaner task %s must declare output \"-\" (stdout) or omit it", taskPath)
	}
	return &task, nil
}

// validateTaskKeyCase rejects any non-lowercase key in the task's structural
// blocks (root, decider, plan, plan.comparison, and each repositories[]
// element) so case variants such as "Command", "Prepare", or "Input" fail
// cleanly instead of being silently dropped or shadowed by encoding/json's
// case-insensitive matching. Deeper blocks are intentionally not checked:
// decision.questions names and plan.comparison.output JSON pointers are
// user data, not canonical field names.
func validateTaskKeyCase(data []byte) error {
	var root map[string]any
	if err := json.Unmarshal(data, &root); err != nil {
		return fmt.Errorf("invalid JSON")
	}
	check := func(obj map[string]any, where string) error {
		for key := range obj {
			if key != strings.ToLower(key) {
				return fmt.Errorf("non-canonical key %q in %s: use lowercase %q", key, where, strings.ToLower(key))
			}
		}
		return nil
	}
	if err := check(root, "task root"); err != nil {
		return err
	}
	childObj := func(parent map[string]any, key, where string) (map[string]any, error) {
		raw, ok := parent[key]
		if !ok || raw == nil {
			return nil, nil
		}
		obj, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("%s must be an object", where)
		}
		if err := check(obj, where); err != nil {
			return nil, err
		}
		return obj, nil
	}
	decider, err := childObj(root, "decider", "decider")
	if err != nil {
		return err
	}
	_ = decider
	plan, err := childObj(root, "plan", "plan")
	if err != nil {
		return err
	}
	if plan != nil {
		if _, err := childObj(plan, "comparison", "plan.comparison"); err != nil {
			return err
		}
	}
	if raw, ok := root["repositories"]; ok && raw != nil {
		repos, ok := raw.([]any)
		if !ok {
			return fmt.Errorf("repositories must be an array")
		}
		for i, elem := range repos {
			obj, ok := elem.(map[string]any)
			if !ok {
				return fmt.Errorf("repositories[%d] must be an object", i)
			}
			if err := check(obj, fmt.Sprintf("repositories[%d]", i)); err != nil {
				return err
			}
		}
	}
	return nil
}

// requireBundledTask rejects a default task that differs from the one built
// into this binary. The default root is found through the current directory,
// so any cloned repository can supply a same-named task, and a task chooses
// the endpoint that receives the API key and the exported records.
func requireBundledTask(gitRoot, taskPath string, data []byte) error {
	rel, err := filepath.Rel(filepath.Join(gitRoot, "policy"), taskPath)
	if err != nil {
		return fmt.Errorf("locate gleaner task %s: %w", taskPath, err)
	}
	want, err := policy.Files.ReadFile(filepath.ToSlash(rel))
	// Git may check the file out with CRLF line endings.
	crlf, lf := []byte("\r\n"), []byte("\n")
	if err != nil || !bytes.Equal(bytes.ReplaceAll(data, crlf, lf), bytes.ReplaceAll(want, crlf, lf)) {
		return fmt.Errorf("gleaner task %s is not the one built into nightjar; it chooses where records and your API key are sent, so review it and pass --config %q to use it", taskPath, taskPath)
	}
	return nil
}

// validateRulesDir lexically validates a user-supplied rules directory and
// returns its cleaned form. Absolute paths, Windows drive/UNC forms,
// backslash separators, home expansions, and paths whose cleaned form
// escapes the repository (".." or "../...") are rejected. Clean relative
// paths such as "policy/rules", "./policy/rules" (cleaned to
// "policy/rules") and "." are accepted.
func validateRulesDir(rulesDir string) (string, error) {
	if strings.TrimSpace(rulesDir) == "" {
		return "", fmt.Errorf("rules dir must not be empty")
	}
	if strings.Contains(rulesDir, `\`) {
		return "", fmt.Errorf("rules dir %q must use forward slashes (backslash paths are not supported)", rulesDir)
	}
	if len(rulesDir) >= 2 && rulesDir[1] == ':' && ((rulesDir[0] >= 'A' && rulesDir[0] <= 'Z') || (rulesDir[0] >= 'a' && rulesDir[0] <= 'z')) {
		return "", fmt.Errorf("rules dir %q must be a relative path inside the repository, not a Windows drive path", rulesDir)
	}
	if strings.HasPrefix(rulesDir, "//") || strings.HasPrefix(rulesDir, "/") || filepath.IsAbs(rulesDir) {
		return "", fmt.Errorf("rules dir %q must be a relative path inside the repository, not an absolute path", rulesDir)
	}
	if rulesDir == "~" || strings.HasPrefix(rulesDir, "~/") {
		return "", fmt.Errorf("rules dir %q must be a relative path inside the repository, not a home-relative path", rulesDir)
	}
	cleaned := filepath.Clean(rulesDir)
	if cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("rules dir %q escapes the repository", rulesDir)
	}
	if filepath.IsAbs(cleaned) {
		return "", fmt.Errorf("rules dir %q must be a relative path inside the repository, not an absolute path", rulesDir)
	}
	return cleaned, nil
}

// shellLex splits a shell command string into tokens, honouring single and
// double quotes (quote characters are removed, quoted whitespace kept) and
// #-to-end-of-line comments outside quotes. It is a validator lexer, not a
// shell: operators surface as ordinary token text for the caller to reject.
func shellLex(script string) ([]string, error) {
	var tokens []string
	var cur strings.Builder
	inTok := false
	var quote rune
	runes := []rune(script)
	flush := func() {
		if inTok {
			tokens = append(tokens, cur.String())
			cur.Reset()
			inTok = false
		}
	}
	for i := 0; i < len(runes); {
		r := runes[i]
		if quote != 0 {
			if r == quote {
				quote = 0
				i++
				continue
			}
			if quote == '"' && r == '\\' && i+1 < len(runes) {
				next := runes[i+1]
				if next == '"' || next == '\\' || next == '$' || next == '`' || next == '\n' {
					if next != '\n' {
						cur.WriteRune(next)
						inTok = true
					}
					i += 2
					continue
				}
			}
			cur.WriteRune(r)
			inTok = true
			i++
			continue
		}
		switch {
		case r == ' ' || r == '\t' || r == '\r' || r == '\n':
			flush()
			i++
		case r == '#' && !inTok:
			for i < len(runes) && runes[i] != '\n' {
				i++
			}
		case r == '\\':
			if i+1 < len(runes) && runes[i+1] != '\n' {
				cur.WriteRune(runes[i+1])
				inTok = true
				i += 2
			} else {
				i++
			}
		case r == '\'' || r == '"':
			quote = r
			inTok = true
			i++
		default:
			cur.WriteRune(r)
			inTok = true
			i++
		}
	}
	if quote != 0 {
		return nil, fmt.Errorf("unterminated quote")
	}
	flush()
	return tokens, nil
}

// envExpansion reports whether tok is exactly an expansion of env var name
// whose value cannot be redirected by the task: $NAME, ${NAME},
// ${NAME:?anything} (error text only, never executed), or
// ${NAME:-expectedDefault} with the one expected default. Other operators
// (':+', ':=', a ':-' with any other default) and any extra text around
// the expansion are rejected, as is a longer name sharing the prefix
// (${NAME_EXTRA}).
func envExpansion(tok, name, expectedDefault string) bool {
	tok = strings.Trim(tok, `"'`)
	if tok == "$"+name || tok == "${"+name+"}" {
		return true
	}
	if expectedDefault != "" && tok == "${"+name+":-"+expectedDefault+"}" {
		return true
	}
	prefix := "${" + name + ":?"
	if !strings.HasPrefix(tok, prefix) || !strings.HasSuffix(tok, "}") {
		return false
	}
	// The :? message may contain anything except a closing brace (which
	// would end the expansion early and leave a trailing suffix), a
	// further expansion, or a command substitution.
	msg := tok[len(prefix) : len(tok)-1]
	return !strings.ContainsAny(msg, "}$`")
}

// isRulesDirValue reports whether a --rules-dir value actually uses the
// configured rules path: the literal cleaned rulesDir, or an expansion of
// NIGHTJAR_GLEANER_RULES_DIR.
func isRulesDirValue(value, rulesDir string) bool {
	v := strings.Trim(value, `"'`)
	if v == rulesDir {
		return true
	}
	if !strings.Contains(v, "$") && filepath.Clean(v) == rulesDir {
		return true
	}
	// The only permitted :- default is the configured rules dir itself
	// (policy/rules by default), never an arbitrary fallback path.
	return envExpansion(v, rulesDirEnvVar, filepath.Clean(rulesDir))
}

// isNumbatToken accepts only the bare binary name or an exact expansion
// of NIGHTJAR_NUMBAT_BIN (see envExpansion). Path-shaped tokens such as
// /x/numbat, ~/x/numbat, or $HOME/x/numbat are rejected even though they
// end in numbat: the managed binary Nightjar supplies is the only one a
// comparison command may run.
func isNumbatToken(tok string) bool {
	t := strings.Trim(tok, `"'`)
	if t == "numbat" {
		return true
	}
	return envExpansion(t, numbatBinEnvVar, "numbat")
}

// comparisonCommandTokens normalises comparison.command into tokens for
// strict validation. Upstream requires a JSON array of strings: a JSON
// string command is rejected, and the only recognised shell form is an
// exact [shell, "-c", script, ...] argv (script lexed, isShell=true) so
// the bundled static exec shape is recognised. Shell names used in any
// other form, and env wrappers, are rejected. Any other argv array is
// taken token-for-token.
func comparisonCommandTokens(raw json.RawMessage) (tokens []string, isShell bool, err error) {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return nil, false, fmt.Errorf("missing command")
	}
	if strings.HasPrefix(strings.TrimSpace(string(raw)), `"`) {
		return nil, false, fmt.Errorf("comparison command must be a JSON array of strings (upstream Vec\u003cString\u003e)")
	}
	var argv []string
	if err := json.Unmarshal(raw, &argv); err == nil {
		if len(argv) == 0 {
			return nil, false, fmt.Errorf("missing command")
		}
		base := filepath.Base(strings.Trim(argv[0], `"'`))
		isShellBin := base == "sh" || base == "bash" || base == "dash" || base == "zsh"
		shellForm := len(argv) >= 3 && isShellBin && argv[1] == "-c"
		if (isShellBin || base == "env") && !shellForm {
			return nil, false, fmt.Errorf("unsupported shell wrapper for comparison command")
		}
		if shellForm {
			if strings.ContainsAny(argv[2], "\n\r") {
				return nil, true, fmt.Errorf("comparison shell command must be a single line")
			}
			toks, lexErr := shellLex(argv[2])
			if lexErr != nil {
				return nil, true, lexErr
			}
			return toks, true, nil
		}
		toks := make([]string, len(argv))
		for i, tok := range argv {
			toks[i] = strings.Trim(tok, `"'`)
		}
		return toks, false, nil
	}
	return nil, false, fmt.Errorf("command is neither a string nor a string array")
}

// validateComparisonCommand requires the comparison command to actually run
// `numbat rules test` with a --rules-dir bound to the configured rules path
// (the NIGHTJAR_GLEANER_RULES_DIR expansion Nightjar supplies, or the literal
// cleaned rulesDir). Arbitrary shell text merely mentioning the variable
// (echo, comments, unrelated commands) does not satisfy this, and shell
// forms carrying operators or command substitution are rejected outright.
func validateComparisonCommand(raw json.RawMessage, rulesDir string) error {
	tokens, isShell, err := comparisonCommandTokens(raw)
	if err != nil {
		return fmt.Errorf("tune gleaner task plan.comparison.command %s", err.Error())
	}
	fail := func() error {
		return fmt.Errorf("tune gleaner task plan.comparison.command must run numbat rules test with --rules-dir from $%s or --rules-dir %s", rulesDirEnvVar, rulesDir)
	}
	if isShell {
		for _, tok := range tokens {
			if strings.ContainsAny(tok, ";|>`&") || strings.Contains(tok, "\u003e") || strings.Contains(tok, "\u003c") || strings.Contains(tok, "$(") {
				return fail()
			}
		}
	}
	idx := 0
	if isShell && len(tokens) != 0 && tokens[0] == "exec" {
		idx = 1
	}
	if idx >= len(tokens) || !isNumbatToken(tokens[idx]) {
		return fail()
	}
	if !isShell && strings.Contains(tokens[idx], "$") {
		return fail()
	}
	if idx+2 >= len(tokens) || tokens[idx+1] != "rules" || tokens[idx+2] != "test" {
		return fail()
	}
	rest := tokens[idx+3:]
	sawRulesDir := false
	for i := 0; i != len(rest); i++ {
		tok := strings.Trim(rest[i], `"'`)
		switch tok {
		case "--json":
		case "--fixture":
			if i+1 >= len(rest) {
				return fail()
			}
			v := strings.Trim(rest[i+1], `"'`)
			if v != "$1" && v != "{input}" {
				return fail()
			}
			i++
		case "--rules-dir":
			if i+1 >= len(rest) {
				return fail()
			}
			v := strings.Trim(rest[i+1], `"'`)
			if isShell {
				if !isRulesDirValue(v, rulesDir) {
					return fail()
				}
			} else if strings.Contains(v, "$") || filepath.Clean(v) != filepath.Clean(rulesDir) {
				return fail()
			}
			sawRulesDir = true
			i++
		default:
			return fail()
		}
	}
	if !sawRulesDir {
		return fail()
	}
	return nil
}

// validateTuneTask checks plan.comparison, its canonical selected
// repository, the canary agreement for mode, and that comparison.command
// will actually honour the RulesDir Nightjar supplies.
func validateTuneTask(task *gleanerTask, mode, rulesDir string) error {
	if task.Plan == nil || task.Plan.Comparison == nil {
		return fmt.Errorf("tune gleaner task must contain plan.comparison")
	}
	comp := task.Plan.Comparison
	if comp.aliasPresent() {
		return fmt.Errorf("tune gleaner task plan.comparison uses a non-canonical repository alias; use plan.comparison.repository")
	}

	// Canonical upstream shape only: repositories are top-level, and the
	// comparison selects one via plan.comparison.repository (default 0).
	repos := task.Repositories
	idx := 0
	if comp.Repository != nil {
		idx = *comp.Repository
	}
	if len(repos) == 0 {
		return fmt.Errorf("tune gleaner task comparison selects repository index %d but declares no top-level repositories", idx)
	}
	if idx < 0 || idx >= len(repos) {
		return fmt.Errorf("tune gleaner task comparison repository index %d out of range [0,%d)", idx, len(repos))
	}

	canary := ""
	if repos[idx].Canary != nil {
		canary = strings.TrimSpace(*repos[idx].Canary)
	}
	switch mode {
	case "report":
		if canary != "" {
			return fmt.Errorf("canary mode %q requires the selected comparison repository to declare no canary, found %q", mode, canary)
		}
	case "open-prs":
		if canary != "open-prs" {
			return fmt.Errorf("canary mode %q requires the selected comparison repository canary to be exactly %q", mode, "open-prs")
		}
	}

	return validateComparisonCommand(comp.Command, rulesDir)
}

// makeExportDir creates the private per-run export directory. requestedDir is
// only used by audit: a unique child is created inside it and retained. All
// other cases use a fresh OS temp dir flagged managed (removed after live runs).
func makeExportDir(requestedDir string) (dir string, managed bool, err error) {
	if requestedDir != "" {
		if err := os.MkdirAll(requestedDir, 0o700); err != nil {
			return "", false, fmt.Errorf("mkdir output dir: %w", err)
		}
		child, err := os.MkdirTemp(requestedDir, "nightjar-gleaner-")
		if err != nil {
			return "", false, fmt.Errorf("mkdir redacted export dir: %w", err)
		}
		return child, false, nil
	}
	dir, err = os.MkdirTemp("", "nightjar-gleaner-")
	if err != nil {
		return "", false, fmt.Errorf("mkdir redacted export dir: %w", err)
	}
	return dir, true, nil
}

// gleanerRunConfig carries the run-scoped secrets/paths used to build the
// subprocess environment. The API key travels only inside this struct to
// the child environment — never argv, Result, or errors.
type gleanerRunConfig struct {
	apiKey    string
	numbatBin string // explicit TuneOptions.NumbatBin ("" = resolve default)
	rulesDir  string // cleaned rules dir for tune; "" = do not set the env var
	// mode scopes which inherited secrets may reach the subprocess:
	// "audit", "tune", or "tune-canary". Empty is treated as "audit"
	// (fail closed: no git/GitHub credentials are inherited).
	mode string
}

// resolveNumbatBin returns the explicit bin verbatim, else the numbat found
// on PATH (absolute), else "" (env var left unset; a task using bare
// `numbat` can still resolve it itself, and fake-gleaner runs need none).
func resolveNumbatBin(explicit string) string {
	if explicit != "" {
		return explicit
	}
	p, err := exec.LookPath("numbat")
	if err != nil || p == "" {
		return ""
	}
	if abs, err := filepath.Abs(p); err == nil {
		return abs
	}
	return p
}

// safeGitEnvVars are the only GIT_* variables inherited in tune modes:
// identity/metadata and non-interactive prompts, never command execution
// (GIT_SSH_COMMAND, GIT_ASKPASS) or other credential-bearing settings.
var safeGitEnvVars = map[string]bool{
	"GIT_AUTHOR_NAME":     true,
	"GIT_AUTHOR_EMAIL":    true,
	"GIT_COMMITTER_NAME":  true,
	"GIT_COMMITTER_EMAIL": true,
	"GIT_CONFIG_NOSYSTEM": true,
	"GIT_TERMINAL_PROMPT": true,
}

// canaryGitHubEnvVars are the only GitHub credentials inherited in
// tune-canary ("open-prs") mode, which must open pull requests.
var canaryGitHubEnvVars = map[string]bool{
	"GITHUB_TOKEN":            true,
	"GITHUB_ENTERPRISE_TOKEN": true,
	"GH_TOKEN":                true,
	"GH_HOST":                 true,
	"GH_ENTERPRISE_TOKEN":     true,
}

func isGitHubEnvVar(name string) bool {
	return strings.HasPrefix(name, "GH_") || strings.HasPrefix(name, "GITHUB_")
}

// isAllowedEnvVar reports whether an inherited environment variable is
// essential enough for the analyzer subprocess in the given mode ("audit",
// "tune", or "tune-canary"): identity/OS basics, locale, TLS trust
// configuration, mode-scoped git/gh settings, and the task's own key env
// var. Unrelated cloud/API secret variables are filtered out rather than
// leaking into a third-party tool's environment. Audit never inherits
// GitHub/Git credentials or SSH_AUTH_SOCK; tune inherits only safe git
// metadata; tune-canary additionally inherits the canary GitHub vars.
func isAllowedEnvVar(name, taskKey, mode string) bool {
	if name == taskKey {
		return true
	}
	if strings.EqualFold(name, "PATH") {
		return true
	}
	switch mode {
	case "tune-canary":
		if canaryGitHubEnvVars[name] {
			return true
		}
		if isGitHubEnvVar(name) || name == "SSH_AUTH_SOCK" {
			return false
		}
		if strings.HasPrefix(name, "GIT_") {
			return safeGitEnvVars[name]
		}
	case "tune":
		if isGitHubEnvVar(name) || name == "SSH_AUTH_SOCK" {
			return false
		}
		if strings.HasPrefix(name, "GIT_") {
			return safeGitEnvVars[name]
		}
	default: // "audit" and any unknown mode: fail closed.
		if isGitHubEnvVar(name) || name == "SSH_AUTH_SOCK" || strings.HasPrefix(name, "GIT_") {
			return false
		}
	}
	switch name {
	case "HOME", "TMPDIR", "TEMP", "TMP",
		"LANG", "LANGUAGE", "TZ", "USER", "LOGNAME", "SHELL", "TERM",
		"HOSTNAME", "OS", "SystemRoot", "WINDIR", "COMSPEC", "PATHEXT",
		"APPDATA", "LOCALAPPDATA", "USERPROFILE", "HOMEDRIVE", "HOMEPATH",
		"SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
		"NODE_EXTRA_CA_CERTS",
		"XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_CACHE_HOME", "XDG_STATE_HOME",
		"DISPLAY", "COLORTERM", "CLICOLOR", "FORCE_COLOR", "NO_COLOR":
		return true
	}
	for _, prefix := range []string{"LC_", "SSL_", "XDG_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// buildSubprocessEnv constructs the child environment without touching the
// process-global one. Inherited variables pass only the allowlist above;
// Nightjar-managed variables are then set explicitly: the supplied API key
// as the task's decider env var (PERPLEXITY_API_KEY by default), the
// resolved Numbat binary as NIGHTJAR_NUMBAT_BIN (its directory prepended to
// PATH), and for tune the rules dir as NIGHTJAR_GLEANER_RULES_DIR.
func buildSubprocessEnv(task *gleanerTask, cfg gleanerRunConfig) []string {
	taskKey := taskKeyEnvVar(task)
	overrides := make(map[string]string)
	if cfg.apiKey != "" {
		overrides[taskKey] = cfg.apiKey
	}
	numbatBin := resolveNumbatBin(cfg.numbatBin)
	if numbatBin != "" {
		overrides[numbatBinEnvVar] = numbatBin
	}
	if cfg.rulesDir != "" {
		overrides[rulesDirEnvVar] = cfg.rulesDir
	}
	// Windows environment names are case-insensitive, so a parent entry
	// spelled perplexity_api_key must still be superseded by the managed
	// PERPLEXITY_API_KEY override rather than emitted as a duplicate.
	overrideLower := make(map[string]bool, len(overrides))
	for key := range overrides {
		overrideLower[strings.ToLower(key)] = true
	}

	env := make([]string, 0, len(os.Environ())+len(overrides)+1)
	pathIdx := -1
	pathKey := "PATH"
	for _, kv := range os.Environ() {
		key, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		if overrideLower[strings.ToLower(key)] {
			continue
		}
		if !isAllowedEnvVar(key, taskKey, cfg.mode) {
			continue
		}
		if strings.EqualFold(key, "PATH") {
			pathIdx = len(env)
			pathKey = key
		}
		env = append(env, kv)
	}
	// Prepend the managed Numbat directory so bare `numbat` in a trusted
	// task resolves to the same binary NIGHTJAR_NUMBAT_BIN names.
	if numbatBin != "" {
		if dir := filepath.Dir(numbatBin); dir != "." && dir != "" {
			if pathIdx >= 0 {
				_, oldPath, _ := strings.Cut(env[pathIdx], "=")
				if oldPath == "" {
					env[pathIdx] = pathKey + "=" + dir
				} else if oldPath != dir && !strings.HasPrefix(oldPath, dir+string(filepath.ListSeparator)) {
					env[pathIdx] = pathKey + "=" + dir + string(filepath.ListSeparator) + oldPath
				}
			} else {
				env = append(env, pathKey+"="+dir)
				pathIdx = len(env) - 1
			}
		}
	}
	// Deterministic override order: task key, numbat, rules. Overrides are
	// emitted unconditionally, never re-filtered by the allowlist, so a
	// custom decider env var receives the supplied key exactly like the
	// default PERPLEXITY_API_KEY does.
	emitted := make(map[string]bool, len(overrides))
	for _, key := range []string{taskKey, numbatBinEnvVar, rulesDirEnvVar} {
		if emitted[key] {
			continue
		}
		emitted[key] = true
		if value, ok := overrides[key]; ok {
			env = append(env, key+"="+value)
		}
	}
	return env
}

// sanitizeDiagnostics scrubs bounded diagnostic text: exact supplied secret
// values are replaced first (a key must never echo even when it matches no
// secret pattern), then a fresh redact scrubber applies the standard secret
// patterns. The result is re-bounded to diagnosticCaptureLimit including
// the truncation marker, since alias substitution can expand text.
func sanitizeDiagnostics(s string, secrets ...string) string {
	if s == "" {
		return ""
	}
	for _, secret := range secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, redactedSecretMarker)
		}
	}
	clean, _ := redact.NewScrubber(nil).Text(s)
	if len(clean) > diagnosticCaptureLimit {
		keep := diagnosticCaptureLimit - len(diagnosticsTruncatedMarker)
		if keep < 0 {
			keep = 0
		}
		clean = clean[:keep] + diagnosticsTruncatedMarker
	}
	return clean
}

// runGleaner executes bin with cmd.Dir=gitRoot. Stdin comes from stdinPath
// (the redacted export), or empty stdin when stdinPath is "". Stdout is
// captured via newOutputCapture(captureDir): inline in Result.Stdout up to
// 1 MiB, otherwise the complete spill file is retained as Result.OutputPath
// and a capture failure is returned as an error (never silent loss). Stderr
// is captured bounded and sanitized into Result.Stderr, and included in the
// returned error on subprocess failure. A subprocess failure still returns
// the populated Result.
func runGleaner(ctx context.Context, bin string, args []string, gitRoot, stdinPath, captureDir string, res Result, task *gleanerTask, cfg gleanerRunConfig) (Result, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = gitRoot
	cmd.Env = buildSubprocessEnv(task, cfg)
	if stdinPath != "" {
		stdin, err := os.Open(stdinPath)
		if err != nil {
			return res, fmt.Errorf("open redacted export for gleaner stdin: %w", err)
		}
		defer stdin.Close()
		cmd.Stdin = stdin
	} else {
		cmd.Stdin = bytes.NewReader(nil)
	}

	stdoutCap := newOutputCapture(captureDir)
	diagCap := newDiagnosticCapture()
	cmd.Stdout = stdoutCap
	cmd.Stderr = diagCap
	runErr := cmd.Run()

	inline, outputPath, finishErr := stdoutCap.Finish()
	secrets := []string{cfg.apiKey}
	if processKey := os.Getenv(taskKeyEnvVar(task)); processKey != "" {
		secrets = append(secrets, processKey)
	}
	res.Stderr = sanitizeDiagnostics(diagCap.String(), secrets...)
	if outputPath != "" {
		res.Stdout = ""
		res.OutputPath = outputPath
	} else {
		res.Stdout = inline
		res.OutputPath = ""
	}
	if finishErr != nil {
		if runErr != nil {
			if res.Stderr != "" {
				return res, fmt.Errorf("gleaner execution failed: %w: capture stdout: %v: stderr: %s", runErr, finishErr, res.Stderr)
			}
			return res, fmt.Errorf("gleaner execution failed: %w: capture stdout: %v", runErr, finishErr)
		}
		return res, fmt.Errorf("gleaner output capture failed: %w", finishErr)
	}
	if runErr != nil {
		if res.Stderr != "" {
			return res, fmt.Errorf("gleaner execution failed: %w: stderr: %s", runErr, res.Stderr)
		}
		return res, fmt.Errorf("gleaner execution failed: %w", runErr)
	}
	return res, nil
}

// cleanupManagedAfterRun applies the managed-temp-dir retention rule after
// a live run: when stdout spilled to OutputPath inside the managed dir, the
// input export is removed but the private directory/outputPath retained;
// otherwise the whole managed dir is removed.
func cleanupManagedAfterRun(managed bool, dir, exportPath, outputPath string) {
	if !managed {
		return
	}
	if outputPath != "" {
		if exportPath != "" {
			os.Remove(exportPath)
		}
		return
	}
	os.RemoveAll(dir)
}

// resumeSnapshotPath returns the retained resume snapshot location for the
// task at rootAbs: the sha256 hex of the cleaned, symlink-resolved
// absolute root names a redacted-records.ndjson file under the user's
// .nightjar/gleaner/resume directory, so symlinked spellings of the same
// task root share one snapshot. The snapshot holds the exact redacted
// export a submitting live audit run fed to Gleaner, which a resume-only
// run must replay byte-for-byte on stdin.
func resumeSnapshotPath(rootAbs string) (string, error) {
	abs, err := filepath.Abs(rootAbs)
	if err != nil {
		return "", fmt.Errorf("resolve gleaner task root for resume snapshot: %w", err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home dir for resume snapshot: %w", err)
	}
	return filepath.Join(home, ".nightjar", "gleaner", "resume", hex.EncodeToString(sum[:]), "redacted-records.ndjson"), nil
}

// persistResumeSnapshot copies the redacted export at exportPath over this
// task's retained resume snapshot, overwriting our own previous snapshot
// by design: resume must replay the most recent submitting run's exact
// stdin. The snapshot dir is created 0700 and chmodded 0700 when it lies
// under our managed .nightjar prefix; the snapshot is written to a 0600
// temp file in the same directory and atomically renamed over the
// destination, and a pre-existing symlinked snapshot is refused rather
// than followed.
func persistResumeSnapshot(rootAbs, exportPath string) (string, error) {
	snapshot, err := resumeSnapshotPath(rootAbs)
	if err != nil {
		return "", err
	}
	dir := filepath.Dir(snapshot)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("mkdir resume snapshot dir: %w", err)
	}
	if home, herr := os.UserHomeDir(); herr == nil {
		managedPrefix := filepath.Join(home, ".nightjar")
		if rel, rerr := filepath.Rel(managedPrefix, dir); rerr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			if err := os.Chmod(dir, 0o700); err != nil {
				return "", fmt.Errorf("chmod resume snapshot dir: %w", err)
			}
		}
	}
	if info, err := os.Lstat(snapshot); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to follow symlinked resume snapshot: %s", snapshot)
		}
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("lstat resume snapshot: %w", err)
	}
	in, err := os.Open(exportPath)
	if err != nil {
		return "", fmt.Errorf("open redacted export for resume snapshot: %w", err)
	}
	defer in.Close()
	tmpFile, err := os.CreateTemp(dir, ".resume-*.tmp")
	if err != nil {
		return "", fmt.Errorf("create resume snapshot temp: %w", err)
	}
	tmpPath := tmpFile.Name()
	// Cleaned up on every error path; after a successful rename tmpPath
	// no longer exists and Remove is a harmless no-op.
	defer os.Remove(tmpPath)
	if err := tmpFile.Chmod(0o600); err != nil {
		tmpFile.Close()
		return "", fmt.Errorf("chmod resume snapshot: %w", err)
	}
	if _, err := io.Copy(tmpFile, in); err != nil {
		tmpFile.Close()
		return "", fmt.Errorf("write resume snapshot: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return "", fmt.Errorf("write resume snapshot: %w", err)
	}
	if err := os.Rename(tmpPath, snapshot); err != nil {
		return "", fmt.Errorf("install resume snapshot: %w", err)
	}
	return snapshot, nil
}

// wrapRetainedOutput surfaces a retained spilled-stdout path on failure so
// partial Gleaner output is never silently lost.
func wrapRetainedOutput(runErr error, outputPath string) error {
	if runErr != nil && outputPath != "" {
		return fmt.Errorf("%w (partial gleaner output retained at %s)", runErr, outputPath)
	}
	return runErr
}

// RunBatchAudit prepares a pre-redacted NDJSON slice and invokes Gleaner in
// Mode 3 (`gleaner --batch <task-root>`) unless DryRun is true. With no
// OutputDir, the redacted export lands in a fresh per-run private temp dir
// (never a predictable shared /tmp path); that dir is removed after live runs
// but kept under DryRun so the printed export path/command can be inspected.
// With an explicit OutputDir, a unique private child is created inside it and
// retained in both cases.
func RunBatchAudit(ctx context.Context, opts BatchOptions) (Result, error) {
	if opts.ZeroDataRet {
		return Result{}, fmt.Errorf("Perplexity Batch API returns HTTP 403 for Zero Data Retention (ZDR) orgs; run live /v1/decisions instead of --batch")
	}
	if opts.StatusOnly && opts.ResumeOnly {
		return Result{}, fmt.Errorf("gleaner batch status-only and resume-only modes are mutually exclusive; choose only one")
	}
	statusOrResume := opts.StatusOnly || opts.ResumeOnly
	if !statusOrResume && opts.SourceNDJSON == "" {
		return Result{}, fmt.Errorf("source ndjson is required")
	}
	bin := opts.GleanerBin
	if bin == "" {
		bin = "gleaner"
	}

	rootAbs, gitRoot, err := resolveTaskRoot(ctx, opts.ConfigPath, opts.SourceNDJSON, "audit")
	if err != nil {
		return Result{}, err
	}
	task, err := loadTask(rootAbs, gitRoot, opts.ConfigPath == "")
	if err != nil {
		return Result{}, err
	}
	if task.Plan != nil && task.Plan.Comparison != nil {
		return Result{}, fmt.Errorf("audit gleaner task must not enable plan.comparison")
	}
	cfg := gleanerRunConfig{apiKey: opts.APIKey, mode: "audit"}

	args := []string{"--batch", rootAbs}
	if opts.StatusOnly {
		args = []string{"--batch-status", rootAbs}
	}
	res := Result{
		Command: append([]string{bin}, args...),
		DryRun:  opts.DryRun,
	}
	if opts.DryRun {
		// Status/resume report the exact command and run nothing. The
		// standard audit's dry-run export materialises below instead.
		if statusOrResume {
			return res, nil
		}
	}

	if statusOrResume {
		// Status reads nothing upstream (empty stdin). Resume replays
		// the exact redacted export retained by the submitting run on
		// stdin: upstream rebuilds batch cases by byte-matching that
		// run's stdin, so empty stdin would yield zero cases.
		stdinPath := ""
		if opts.ResumeOnly {
			snapshot, err := resumeSnapshotPath(rootAbs)
			if err != nil {
				return Result{}, fmt.Errorf("no retained redacted export for this gleaner task; run 'nightjar audit' first (resume replays the exact redacted export from the submitting run): %w", err)
			}
			if _, err := os.Stat(snapshot); err != nil {
				return Result{}, fmt.Errorf("no retained redacted export for this gleaner task; run 'nightjar audit' first (resume replays the exact redacted export from the submitting run)")
			}
			stdinPath = snapshot
			res.RedactedExportPath = snapshot
			res.ResumeExportPath = snapshot
		}
		captureDir, err := os.MkdirTemp("", "nightjar-gleaner-")
		if err != nil {
			return Result{}, fmt.Errorf("mkdir gleaner output dir: %w", err)
		}
		ran, runErr := runGleaner(ctx, bin, args, gitRoot, stdinPath, captureDir, res, task, cfg)
		cleanupManagedAfterRun(true, captureDir, "", ran.OutputPath)
		return ran, wrapRetainedOutput(runErr, ran.OutputPath)
	}

	outDir, managedDir, err := makeExportDir(opts.OutputDir)
	if err != nil {
		return Result{}, err
	}
	// Managed temp dirs are removed after live runs (success or failure)
	// and on export errors — except that a spilled stdout retains its
	// private dir (see cleanupManagedAfterRun). DryRun retains them for
	// inspection. Explicit OutputDir children are retained (except
	// partial exports on error).
	exportPath := filepath.Join(outDir, "redacted-records.ndjson")
	lines, redactions, _, err := exportFilteredNDJSON(opts.SourceNDJSON, exportPath, opts.IgnorePaths, false)
	if err != nil {
		os.RemoveAll(outDir)
		return Result{}, err
	}

	res.RedactedExportPath = exportPath
	res.ExportedLines = lines
	res.RedactionsApplied = redactions
	if opts.DryRun {
		return res, nil
	}
	ran, runErr := runGleaner(ctx, bin, args, gitRoot, exportPath, outDir, res, task, cfg)
	// Retain a resume snapshot of the exact submitted export before any
	// managed-dir cleanup removes the per-run export. DryRun returned
	// above and never reaches here. A failed run must not clobber a
	// valid prior snapshot: only persist when this run succeeded or no
	// prior snapshot exists.
	existingPath, _ := resumeSnapshotPath(rootAbs)
	_, statErr := os.Stat(existingPath)
	var snapshot string
	var snapErr error
	persisted := false
	if runErr == nil || statErr != nil {
		snapshot, snapErr = persistResumeSnapshot(rootAbs, exportPath)
		if snapErr == nil {
			persisted = true
			ran.ResumeExportPath = snapshot
		}
	} else {
		ran.ResumeExportPath = existingPath
	}
	if managedDir {
		cleanupManagedAfterRun(true, outDir, exportPath, ran.OutputPath)
	}
	if runErr != nil {
		runErr = wrapRetainedOutput(runErr, ran.OutputPath)
		if persisted {
			runErr = fmt.Errorf("%w (redacted export retained as resume snapshot at %s)", runErr, snapshot)
		}
		return ran, runErr
	}
	if snapErr != nil {
		return ran, fmt.Errorf("persist resume snapshot for gleaner task: %w", snapErr)
	}
	return ran, nil
}

// RunDetectorTune runs Guardian Mode 4 (detector comparison + canary PR
// replay) via upstream Gleaner (`gleaner <task-root>`). It materialises a
// redacted, event-only export of SourceNDJSON in a fresh per-run private temp
// dir and feeds only that export to Gleaner on stdin; the raw source NDJSON
// never reaches Gleaner. The export is created even under DryRun (mirroring
// Mode 3) so the printed RedactedExportPath exists and can be inspected.
func RunDetectorTune(ctx context.Context, opts TuneOptions) (Result, error) {
	if opts.ZeroDataRet {
		return Result{}, fmt.Errorf("refusing gleaner detector comparison under Zero Data Retention (ZDR): gleaner persists local task state and does not enforce ZDR retention; unset NIGHTJAR_ZDR or pass --zdr=false only if your org permits it")
	}
	if opts.SourceNDJSON == "" {
		return Result{}, fmt.Errorf("source ndjson is required")
	}
	mode := opts.CanaryMode
	if mode == "" {
		mode = "report"
	}
	if mode != "report" && mode != "open-prs" {
		return Result{}, fmt.Errorf("unsupported canary mode %q: must be \"report\" or \"open-prs\"", opts.CanaryMode)
	}
	bin := opts.GleanerBin
	if bin == "" {
		bin = "gleaner"
	}
	rulesDir := opts.RulesDir
	if rulesDir == "" {
		rulesDir = defaultRulesDir
	}
	rulesDir, err := validateRulesDir(rulesDir)
	if err != nil {
		return Result{}, err
	}

	defaultTask := "tune"
	if mode == "open-prs" {
		defaultTask = "tune-canary"
	}
	rootAbs, gitRoot, err := resolveTaskRoot(ctx, opts.ConfigPath, opts.SourceNDJSON, defaultTask)
	if err != nil {
		return Result{}, err
	}
	task, err := loadTask(rootAbs, gitRoot, opts.ConfigPath == "")
	if err != nil {
		return Result{}, err
	}
	if err := validateTuneTask(task, mode, rulesDir); err != nil {
		return Result{}, err
	}

	exportDir, err := os.MkdirTemp("", "nightjar-gleaner-tune-")
	if err != nil {
		return Result{}, fmt.Errorf("mkdir redacted export dir: %w", err)
	}
	// Live runs consume the export once Gleaner finishes, so the private
	// temp dir is removed on return — except a spilled stdout retains its
	// private dir/output (see cleanupManagedAfterRun). DryRun keeps it
	// for inspection.
	exportPath := filepath.Join(exportDir, "records.redacted.ndjson")
	lines, redactions, skipped, err := exportFilteredNDJSON(opts.SourceNDJSON, exportPath, opts.IgnorePaths, true)
	if err != nil {
		os.RemoveAll(exportDir)
		return Result{}, fmt.Errorf("export redacted records for gleaner tune: %w", err)
	}

	args := []string{rootAbs}
	res := Result{
		RedactedExportPath: exportPath,
		ExportedLines:      lines,
		RedactionsApplied:  redactions,
		SkippedRecords:     skipped,
		Command:            append([]string{bin}, args...),
		DryRun:             opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}
	envMode := "tune"
	if mode == "open-prs" {
		envMode = "tune-canary"
	}
	cfg := gleanerRunConfig{apiKey: opts.APIKey, numbatBin: opts.NumbatBin, rulesDir: rulesDir, mode: envMode}
	ran, runErr := runGleaner(ctx, bin, args, gitRoot, exportPath, exportDir, res, task, cfg)
	cleanupManagedAfterRun(true, exportDir, exportPath, ran.OutputPath)
	return ran, wrapRetainedOutput(runErr, ran.OutputPath)
}
