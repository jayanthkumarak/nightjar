package main

// Isolated CLI tests for `nightjar audit` and `nightjar tune`.
//
// Every test pins HOME (and TMPDIR) to a fresh t.TempDir(), clears the
// Perplexity API-key environment, and disables the macOS keychain lookup, so
// no test can read the operator's real ~/.nightjar, ~/.numbat, or keychain
// credentials. Inputs are synthetic NDJSON records and, where a task config
// is needed, a disposable committed Git repository under the temp dir. No
// test depends on the installed gleaner binary, the network, or the public
// nightjar repository: ZDR/dry-run/mutual-exclusion paths must all refuse or
// print a plan before any upstream execution.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// isolateCLIEnv forces HOME/TMPDIR into a disposable directory and removes
// every API-key source (env vars and the OS keychain). It returns the temp
// home directory for callers that want to nest fixtures beneath it.
func isolateCLIEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("TMPDIR", home)
	t.Setenv("PERPLEXITY_API_KEY", "")
	t.Setenv("PPLX_API_KEY", "")
	t.Setenv("NIGHTJAR_DISABLE_KEYCHAIN", "1")
	t.Setenv("NIGHTJAR_ZDR", "")
	t.Setenv("NIGHTJAR_IGNORE_PATHS", "")
	// Keep the synthetic Git fixtures hermetic: never read the operator's
	// global/system Git configuration.
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	return home
}

// captureCLIStdout runs fn with os.Stdout redirected to a pipe and returns
// everything fn wrote there, plus fn's error.
func captureCLIStdout(t *testing.T, fn func() error) (string, error) {
	t.Helper()
	orig := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(r)
		done <- string(b)
	}()
	os.Stdout = w
	fnErr := fn()
	_ = w.Close()
	os.Stdout = orig
	out := <-done
	_ = r.Close()
	return out, fnErr
}

func cliGitRun(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v failed: %v: %s", args, err, out)
	}
}

// cliGitRepo materialises dir as a committed Git repository holding files
// (slash-separated relative paths), mirroring Gleaner's requirement that a
// task root be committed and match HEAD.
func cliGitRepo(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skipf("git not available for synthetic task fixture: %v", err)
	}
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
	cliGitRun(t, dir, "init", "-q")
	cliGitRun(t, dir, "add", "-A")
	cliGitRun(t, dir, "-c", "user.name=Nightjar Test", "-c", "user.email=nightjar-test@example.invalid",
		"-c", "commit.gpgsign=false", "commit", "-qm", "fixture")
	return dir
}

func cliTaskQuestions() map[string]any {
	return map[string]any{
		"risk": map[string]any{
			"type":     "score",
			"criteria": []string{"None", "Low", "Medium", "High", "Critical"},
		},
		"injection": map[string]any{"type": "noul"},
		"exfil":     map[string]any{"type": "noul"},
	}
}

func cliMarshalTask(t *testing.T, task map[string]any) string {
	t.Helper()
	data, err := json.MarshalIndent(task, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(data) + "\n"
}

// cliAuditTaskJSON is a minimal valid Mode 3 task: stdin/stdout, no comparison.
func cliAuditTaskJSON(t *testing.T) string {
	t.Helper()
	return cliMarshalTask(t, map[string]any{
		"input":   "-",
		"output":  "-",
		"decider": map[string]any{"model": "pplx-decider-v1.3"},
		"decision": map[string]any{
			"questions": cliTaskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan":    map[string]any{},
	})
}

// cliTuneTaskJSON is a minimal valid Mode 4 task: stdin/stdout plus a
// detector comparison over repository 0 whose command honours the rules dir
// Nightjar supplies via NIGHTJAR_GLEANER_RULES_DIR.
func cliTuneTaskJSON(t *testing.T) string {
	t.Helper()
	repo := map[string]any{
		"path": ".",
		"main": "origin/main",
		"sync": map[string]any{"strategy": "full"},
	}
	return cliMarshalTask(t, map[string]any{
		"input":        "-",
		"output":       "-",
		"repositories": []any{repo},
		"decider":      map[string]any{"model": "pplx-decider-v1.3"},
		"decision": map[string]any{
			"questions": cliTaskQuestions(),
			"policy":    "true",
		},
		"packing": map[string]any{"unit": "line"},
		"plan": map[string]any{
			"comparison": map[string]any{
				"repository": 0,
				"targets":    "all",
				"command": []string{
					"/bin/sh", "-c",
					"exec numbat rules test --json --fixture \"$1\" --rules-dir \"${NIGHTJAR_GLEANER_RULES_DIR:?missing rules dir}\"",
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
			},
		},
	})
}

const cliSyntheticRecord = `{"record_type":"event","event_id":"evt_cli_1","kind":"command.exec","payload":{"command":"echo ok"}}` + "\n"

func cliWriteSource(t *testing.T, dir, name, content string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// requireZDRRefusal asserts err is the early Zero Data Retention refusal, not
// a downstream file-not-found (or flag-parse) failure.
func requireZDRRefusal(t *testing.T, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("expected early ZDR refusal error, got nil")
	}
	msg := err.Error()
	lower := strings.ToLower(msg)
	if !strings.Contains(lower, "zdr") && !strings.Contains(lower, "zero data retention") {
		t.Fatalf("expected a ZDR refusal, got: %v", err)
	}
	for _, notFound := range []string{"no such file", "does not exist", "not exist"} {
		if strings.Contains(lower, notFound) {
			t.Fatalf("ZDR refusal must happen before the input is touched (no file-not-found), got: %v", err)
		}
	}
	if strings.Contains(lower, "flag provided but not defined") {
		t.Fatalf("unexpected flag-parse failure masking the ZDR refusal: %v", err)
	}
}

// NIGHTJAR_ZDR=1 / =true with --zdr omitted must refuse immediately, even
// when the input path does not exist: the Batch API is never handed input
// for a ZDR org.
func TestCmdAuditEnvZDRRefusesBeforeInputCheck(t *testing.T) {
	for _, val := range []string{"1", "true"} {
		t.Run("NIGHTJAR_ZDR="+val, func(t *testing.T) {
			home := isolateCLIEnv(t)
			t.Setenv("NIGHTJAR_ZDR", val)
			missing := filepath.Join(home, "does-not-exist.ndjson")
			err := cmdAudit([]string{"--input", missing})
			requireZDRRefusal(t, err)
		})
	}
}

func TestCmdTuneEnvZDRRefusesBeforeInputCheck(t *testing.T) {
	for _, val := range []string{"1", "true"} {
		t.Run("NIGHTJAR_ZDR="+val, func(t *testing.T) {
			home := isolateCLIEnv(t)
			t.Setenv("NIGHTJAR_ZDR", val)
			missing := filepath.Join(home, "does-not-exist.ndjson")
			err := cmdTune([]string{"--input", missing})
			requireZDRRefusal(t, err)
		})
	}
}

func decodeCLIResult(t *testing.T, out string) struct {
	DryRun  bool     `json:"dry_run"`
	Command []string `json:"command"`
} {
	t.Helper()
	var res struct {
		DryRun  bool     `json:"dry_run"`
		Command []string `json:"command"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("CLI output is not the expected result JSON: %v\noutput:\n%s", err, out)
	}
	return res
}

// A dry run prints the plan without executing anything upstream, so it must
// succeed with no API key configured anywhere (env cleared, keychain
// disabled, HOME an empty temp dir).
func TestCmdAuditDryRunDoesNotRequireAPIKey(t *testing.T) {
	isolateCLIEnv(t)
	tmp := t.TempDir()
	root := cliGitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": cliAuditTaskJSON(t),
	})
	src := cliWriteSource(t, tmp, "records.ndjson", cliSyntheticRecord)

	out, err := captureCLIStdout(t, func() error {
		return cmdAudit([]string{"--input", src, "--config", root, "--dry-run"})
	})
	if err != nil {
		t.Fatalf("audit --dry-run with no API key configured failed: %v", err)
	}
	res := decodeCLIResult(t, out)
	if !res.DryRun {
		t.Fatalf("audit --dry-run must report dry_run=true, got output:\n%s", out)
	}
	if len(res.Command) == 0 {
		t.Fatalf("audit --dry-run must print the exact gleaner command, got output:\n%s", out)
	}
}

func TestCmdTuneDryRunDoesNotRequireAPIKey(t *testing.T) {
	isolateCLIEnv(t)
	tmp := t.TempDir()
	root := cliGitRepo(t, filepath.Join(tmp, "tune-root"), map[string]string{
		".gleaner/tune/task.json": cliTuneTaskJSON(t),
		"policy/rules/.gitkeep":   "",
	})
	src := cliWriteSource(t, tmp, "records.ndjson", cliSyntheticRecord)

	out, err := captureCLIStdout(t, func() error {
		return cmdTune([]string{"--input", src, "--config", root, "--rules-dir", "policy/rules", "--dry-run"})
	})
	if err != nil {
		t.Fatalf("tune --dry-run with no API key configured failed: %v", err)
	}
	res := decodeCLIResult(t, out)
	if !res.DryRun {
		t.Fatalf("tune --dry-run must report dry_run=true, got output:\n%s", out)
	}
	if len(res.Command) == 0 {
		t.Fatalf("tune --dry-run must print the exact gleaner command, got output:\n%s", out)
	}
}

// --status (poll a submitted batch) and --resume (continue one) select
// incompatible modes; requesting both must fail with an error that names
// both flags rather than silently running one of them.
func TestCmdAuditStatusResumeTogetherFailsClearly(t *testing.T) {
	isolateCLIEnv(t)
	tmp := t.TempDir()
	root := cliGitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": cliAuditTaskJSON(t),
	})
	src := cliWriteSource(t, tmp, "records.ndjson", cliSyntheticRecord)

	err := cmdAudit([]string{"--input", src, "--config", root, "--status", "--resume"})
	if err == nil {
		t.Fatal("audit --status --resume together must fail, got nil error")
	}
	lower := strings.ToLower(err.Error())
	if !strings.Contains(lower, "status") || !strings.Contains(lower, "resume") {
		t.Fatalf("audit --status --resume error must name both flags, got: %v", err)
	}
	if strings.Contains(lower, "flag provided but not defined") {
		t.Fatalf("--status/--resume must be real flags with a mutual-exclusion check, got: %v", err)
	}
}

// A live audit whose Gleaner child fails must surface the child's diagnostic
// to the caller — sanitized, so a diagnostic echoing the API key never leaks
// it — rather than collapsing to a bare "exit status 1".
func TestCmdAuditReportsSanitizedGleanerFailure(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("fake gleaner is a POSIX shell script")
	}
	home := isolateCLIEnv(t)
	const syntheticKey = "pplx-synthetic-cli-test-secret-0123456789"
	t.Setenv("PERPLEXITY_API_KEY", syntheticKey)

	binDir := filepath.Join(home, ".nightjar", "bin")
	if err := os.MkdirAll(binDir, 0o755); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\n" +
		"printf 'gleaner: batch submission rejected: invalid api key %s (synthetic diagnostic)\\n' \"$PERPLEXITY_API_KEY\" >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(filepath.Join(binDir, "gleaner"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	root := cliGitRepo(t, filepath.Join(tmp, "audit-root"), map[string]string{
		".gleaner/audit/task.json": cliAuditTaskJSON(t),
	})
	src := cliWriteSource(t, tmp, "records.ndjson", cliSyntheticRecord)

	err := cmdAudit([]string{"--input", src, "--config", root})
	if err == nil {
		t.Fatal("audit with a failing fake gleaner must return an error, got nil")
	}
	msg := err.Error()
	if strings.TrimSpace(msg) == "exit status 1" {
		t.Fatalf("audit error must carry the gleaner diagnostic, not just the exit status, got: %v", err)
	}
	if !strings.Contains(msg, "batch submission rejected") {
		t.Fatalf("audit error must include the gleaner diagnostic text, got: %v", err)
	}
	if strings.Contains(msg, syntheticKey) {
		t.Fatalf("audit error must not leak the API key from the diagnostic, got: %v", err)
	}
}

func TestVersionCommand(t *testing.T) {
	var buf bytes.Buffer
	if code := runVersion(&buf); code != 0 {
		t.Fatalf("runVersion exit code = %d, want 0", code)
	}
	want := fmt.Sprintf("nightjar %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	if got := buf.String(); got != want {
		t.Fatalf("runVersion output = %q, want %q", got, want)
	}
}

// Per-tier provider overrides win over the shared --triage mode: with both
// tiers off (overriding the muse default) the tiered builder yields no
// runner at all, without constructing (or running) any muse binary.
func TestBuildTieredTriageRunnerBothTiersOff(t *testing.T) {
	runner, err := buildTieredTriageRunner("muse", "off", "off", triage.DefaultL2Model, triage.DefaultL3Model, nil, triage.OpenAICompatConfig{}, false)
	if err != nil {
		t.Fatalf("buildTieredTriageRunner: %v", err)
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil when both tiers are off", runner)
	}
}

// A perplexity-agent tier with no configured Agent API client resolves to
// a nil tier; with the other tier off the overall runner is nil.
func TestBuildTieredTriageRunnerPerplexityAgentWithoutClientIsNil(t *testing.T) {
	runner, err := buildTieredTriageRunner("muse", "off", "perplexity-agent", triage.DefaultL2Model, triage.DefaultL3Model, nil, triage.OpenAICompatConfig{}, false)
	if err != nil {
		t.Fatalf("buildTieredTriageRunner: %v", err)
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil when L3 has no Agent API client and L2 is off", runner)
	}
}

// An invalid openai-compat configuration surfaces as a build error rather
// than a silently missing runner.
func TestBuildTieredTriageRunnerOpenAICompatBadConfigErrors(t *testing.T) {
	runner, err := buildTieredTriageRunner("off", "openai-compat", "off", "l2-model", "l3-model", nil, triage.OpenAICompatConfig{
		BaseURL: "http://example.com",
		ModelL2: "compat-model",
	}, false)
	if err == nil {
		t.Fatal("buildTieredTriageRunner with http non-loopback openai-compat BaseURL: expected error, got nil")
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil on openai-compat build error", runner)
	}
}

// With triage=auto, no muse binary on PATH, and no Agent API client, the
// builder yields no runner at all. Construction only: no runner is run.
func TestBuildTieredTriageRunnerAutoWithoutMuseOrAgentAPIIsNil(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	runner, err := buildTieredTriageRunner("auto", "", "", triage.DefaultL2Model, triage.DefaultL3Model, nil, triage.OpenAICompatConfig{}, false)
	if err != nil {
		t.Fatalf("buildTieredTriageRunner(auto): %v", err)
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil when auto resolves to no muse and no Agent API client", runner)
	}
}

// Under offline (ZDR or --triage-offline) the openai-compat builder
// forces Offline, so construction rejects a non-loopback endpoint;
// without offline the same https endpoint constructs.
// resolveTriageHTTPConfig likewise maps offline onto Offline.
func TestBuildTieredTriageRunnerOpenAICompatOfflineForcesOffline(t *testing.T) {
	if got := resolveTriageHTTPConfig("https://example.com", "", "l2-model", "l3-model", true); !got.Offline {
		t.Fatal("resolveTriageHTTPConfig with offline=true: Offline = false, want true")
	}
	if got := resolveTriageHTTPConfig("https://example.com", "", "l2-model", "l3-model", false); got.Offline {
		t.Fatal("resolveTriageHTTPConfig with offline=false: Offline = true, want false")
	}

	cfg := triage.OpenAICompatConfig{
		BaseURL: "https://example.com",
		ModelL2: "compat-model",
		ModelL3: "compat-model",
	}
	runner, err := buildTieredTriageRunner("openai-compat", "", "", "l2-model", "l3-model", nil, cfg, true)
	if err == nil {
		t.Fatal("buildTieredTriageRunner with offline=true and non-loopback https BaseURL: expected construction error, got nil")
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil on openai-compat offline build error", runner)
	}
	if msg := err.Error(); !strings.Contains(msg, "offline") || !strings.Contains(msg, "loopback") {
		t.Fatalf("offline construction error = %q, want offline/loopback substring", msg)
	}

	runner, err = buildTieredTriageRunner("openai-compat", "", "", "l2-model", "l3-model", nil, cfg, false)
	if err != nil {
		t.Fatalf("buildTieredTriageRunner without offline: %v", err)
	}
	if runner == nil {
		t.Fatal("runner = nil, want openai-compat runner without offline")
	}
}

// "auto" (the watch --triage default) must not by itself expect the
// Agent API: only the explicit perplexity-agent / agent-api modes do.
func TestWatchDefaultTriageAutoDoesNotExpectAgentAPI(t *testing.T) {
	if triageModeExpectsAgentAPI("auto") {
		t.Fatal(`triageModeExpectsAgentAPI("auto") = true, want false`)
	}
	if !triageModeExpectsAgentAPI("perplexity-agent") {
		t.Fatal(`triageModeExpectsAgentAPI("perplexity-agent") = false, want true`)
	}
	if !triageModeExpectsAgentAPI("agent-api") {
		t.Fatal(`triageModeExpectsAgentAPI("agent-api") = false, want true`)
	}
	if triageModeExpectsAgentAPI("muse") {
		t.Fatal(`triageModeExpectsAgentAPI("muse") = true, want false`)
	}
}

// Offline/ZDR blocks a remote openai-compat endpoint but allows a
// loopback one. Construction only: no runner is run.
func TestZDRBlocksRemoteOpenAICompatAllowsLoopback(t *testing.T) {
	remote := triage.OpenAICompatConfig{
		BaseURL: "https://api.openai.com/v1",
		ModelL2: "compat-model",
		ModelL3: "compat-model",
	}
	runner, err := buildTieredTriageRunner("openai-compat", "", "", "l2-model", "l3-model", nil, remote, true)
	if err == nil {
		t.Fatal("buildTieredTriageRunner with offline=true and https://api.openai.com/v1 BaseURL: expected construction error, got nil")
	}
	if runner != nil {
		t.Fatalf("runner = %T, want nil on remote openai-compat offline build error", runner)
	}

	loopback := triage.OpenAICompatConfig{
		BaseURL: "http://127.0.0.1:11434/v1",
		ModelL2: "compat-model",
		ModelL3: "compat-model",
	}
	runner, err = buildTieredTriageRunner("openai-compat", "", "", "l2-model", "l3-model", nil, loopback, true)
	if err != nil {
		t.Fatalf("buildTieredTriageRunner with offline=true and loopback BaseURL: %v", err)
	}
	if runner == nil {
		t.Fatal("runner = nil, want openai-compat runner for loopback endpoint")
	}
}

// Watch and Cockpit triage defaults to off unless config.yaml sets triage;
// an explicit config value wins over the built-in default (CLI flags still
// override both, since flag defaults only seed the initial value).
func TestWatchAndCockpitDefaultTriageIsOff(t *testing.T) {
	if got := triageDefaultFromConfig(UserConfig{}); got != "off" {
		t.Fatalf("triageDefaultFromConfig(empty) = %q, want %q", got, "off")
	}
	if got := triageDefaultFromConfig(UserConfig{Triage: "muse"}); got != "muse" {
		t.Fatalf("triageDefaultFromConfig(triage=muse) = %q, want %q", got, "muse")
	}
}

// A plaintext-secret-shaped key in config.yaml must be rejected with a
// clear error that names the offending key and the safe alternative.
func TestLoadUserConfigRejectsPlaintextAPIKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("api_key: sk-123\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, _, err := LoadUserConfig(path)
	if err == nil {
		t.Fatal("LoadUserConfig with api_key: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "plaintext secret key") || !strings.Contains(err.Error(), `"api_key"`) {
		t.Fatalf("error = %q, want plaintext-secret error naming api_key", err.Error())
	}
	// Nested maps, sequence items, and hyphenated secret keys must also be rejected.
	for _, tc := range []struct {
		name string
		yaml string
		want string
	}{
		{"nested_map", "extra:\n  api_key: sk-live-123\n", `"api_key"`},
		{"hyphen_key", "x-api-key: sk-live-123\n", `"x-api-key"`},
		{"sequence_map", "items:\n  - auth_token: tok-123\n", `"auth_token"`},
	} {
		p := filepath.Join(t.TempDir(), tc.name+".yaml")
		if err := os.WriteFile(p, []byte(tc.yaml), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := LoadUserConfig(p); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: err = %v, want error naming %s", tc.name, err, tc.want)
		}
	}
	// Naming the env var that holds the key stays allowed.
	allowed := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(allowed, []byte("triage_api_key_env: PERPLEXITY_API_KEY\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, exists, err := LoadUserConfig(allowed)
	if err != nil {
		t.Fatalf("LoadUserConfig with triage_api_key_env: %v", err)
	}
	if !exists || cfg.TriageAPIKeyEnv != "PERPLEXITY_API_KEY" {
		t.Fatalf("cfg = %+v exists=%v, want TriageAPIKeyEnv=PERPLEXITY_API_KEY exists=true", cfg, exists)
	}
	// A missing file loads as empty defaults, not an error.
	if _, exists, err := LoadUserConfig(filepath.Join(t.TempDir(), "missing.yaml")); err != nil || exists {
		t.Fatalf("missing file: exists=%v err=%v, want false, nil", exists, err)
	}
}

// init writes a private (0600) config, refuses to clobber an existing one
// without --force, and updates it with --force.
func TestCmdInitCreatesPrivateConfigAndIsNonDestructive(t *testing.T) {
	home := isolateCLIEnv(t)
	path := filepath.Join(home, ".nightjar", "config.yaml")
	if err := cmdInit([]string{"--non-interactive", "--config", path, "--triage", "off"}); err != nil {
		t.Fatalf("cmdInit first run: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("config perm = %04o, want 0600", perm)
		}
	}
	if err := cmdInit([]string{"--non-interactive", "--config", path, "--triage", "muse"}); err == nil {
		t.Fatal("cmdInit second run without --force: expected already-exists error, got nil")
	} else if !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second run error = %q, want already-exists error", err.Error())
	}
	if err := cmdInit([]string{"--non-interactive", "--force", "--config", path, "--triage", "muse"}); err != nil {
		t.Fatalf("cmdInit with --force: %v", err)
	}
	cfg, exists, err := LoadUserConfig(path)
	if err != nil || !exists {
		t.Fatalf("LoadUserConfig after force: exists=%v err=%v", exists, err)
	}
	if cfg.Triage != "muse" {
		t.Fatalf("cfg.Triage = %q after --force, want muse", cfg.Triage)
	}
	if err := cmdInit([]string{"--non-interactive", "--config", filepath.Join(home, "other.yaml"), "--triage", "bogus"}); err == nil {
		t.Fatal("cmdInit with invalid --triage: expected error, got nil")
	}
}

// Doctor must work as a standalone binary outside a repository checkout:
// local rules are absent, so it falls back to the embedded custom rules.
func TestCmdDoctorStandaloneOutsideCheckout(t *testing.T) {
	isolateCLIEnv(t)
	t.Chdir(t.TempDir())
	out, err := captureCLIStdout(t, func() error { return cmdDoctor([]string{}) })
	if err != nil {
		t.Fatalf("cmdDoctor outside checkout: %v", err)
	}
	if !strings.Contains(out, "embedded") {
		t.Fatalf("doctor output missing embedded-rules line:\n%s", out)
	}
}

func TestValidateLocalBrowserURL(t *testing.T) {
	allowed := []string{
		"http://127.0.0.1:7744",
		"http://localhost:7744",
		"http://[::1]:7744/cockpit",
	}
	for _, u := range allowed {
		if !validateLocalBrowserURL(u) {
			t.Errorf("validateLocalBrowserURL(%q) = false, want true", u)
		}
	}
	rejected := []string{
		"https://evil.example",
		"file:///etc/passwd",
		"http://127.0.0.1.evil.com",
		"http://127.0.0.1@evil.example/",
		"https://127.0.0.1:7744",
		"not a url",
	}
	for _, u := range rejected {
		if validateLocalBrowserURL(u) {
			t.Errorf("validateLocalBrowserURL(%q) = true, want false", u)
		}
	}
}

// init must omit boolean keys the user did not explicitly set, so a
// written config cannot silently disable notifications (notify) or
// override NIGHTJAR_TRIAGE_OFFLINE / NIGHTJAR_ZDR with false.
func TestInitThenLoadPreservesNotifyAndOfflineEnv(t *testing.T) {
	home := isolateCLIEnv(t)
	path := filepath.Join(home, ".nightjar", "config.yaml")
	if err := cmdInit([]string{"--non-interactive", "--config", path, "--triage", "off"}); err != nil {
		t.Fatalf("cmdInit: %v", err)
	}
	cfg, exists, err := LoadUserConfig(path)
	if err != nil || !exists {
		t.Fatalf("LoadUserConfig: exists=%v err=%v", exists, err)
	}
	if cfg.Notify != nil {
		t.Fatalf("cfg.Notify = %v, want nil (unset)", *cfg.Notify)
	}
	if cfg.TriageOffline != nil {
		t.Fatalf("cfg.TriageOffline = %v, want nil (unset)", *cfg.TriageOffline)
	}
	if cfg.ZDR != nil {
		t.Fatalf("cfg.ZDR = %v, want nil (unset)", *cfg.ZDR)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"notify:", "triage_offline:", "zdr:"} {
		if strings.Contains(string(data), key) {
			t.Fatalf("written config contains %q, want key omitted:\n%s", key, data)
		}
	}
}

// A broken default config (forbidden plaintext secret key or YAML syntax
// error) must fail closed: loadDefaultUserConfig returns the error instead
// of silently dropping security-relevant settings like ignore_paths.
func TestDefaultUserConfigFailsClosedOnSecretKeyOrSyntaxError(t *testing.T) {
	home := isolateCLIEnv(t)
	dir := filepath.Join(home, ".nightjar")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "config.yaml")
	secret := "api_key: sk-123\nignore_paths:\n  - /vault\nzdr: true\n"
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDefaultUserConfig(); err == nil {
		t.Fatal("loadDefaultUserConfig with api_key: expected error, got nil (fail-open)")
	}
	if err := os.WriteFile(path, []byte("triage: [unterminated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadDefaultUserConfig(); err == nil {
		t.Fatal("loadDefaultUserConfig with YAML syntax error: expected error, got nil (fail-open)")
	}
	if err := os.WriteFile(path, []byte("triage: off\nignore_paths:\n  - /vault\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadDefaultUserConfig()
	if err != nil {
		t.Fatalf("loadDefaultUserConfig with valid config: %v", err)
	}
	if len(cfg.IgnorePaths) != 1 || cfg.IgnorePaths[0] != "/vault" {
		t.Fatalf("cfg.IgnorePaths = %v, want [/vault]", cfg.IgnorePaths)
	}
}

// A live cmdBackfill (batch --execute here) with no Guardian decider
// configured (no API key in env or keychain, no decider URL) must fail
// with a clear decider error instead of panicking or silently running;
// flag validation errors fire first. A batch dry run needs no decider
// (see TestCmdBackfillDryRunWithoutDeciderListsCandidate).
func TestCmdBackfillRequiresDecider(t *testing.T) {
	home := isolateCLIEnv(t)
	t.Setenv("NIGHTJAR_DECIDER_URL", "")
	dbPath := filepath.Join(home, "backfill.db")

	err := cmdBackfill([]string{"--db", dbPath, "--execute"})
	if err == nil {
		t.Fatal("cmdBackfill without decider: expected error, got nil")
	}
	if !strings.Contains(err.Error(), "decider") {
		t.Fatalf("cmdBackfill error = %v, want a decider error", err)
	}
	if err := cmdBackfill([]string{"--db", dbPath, "--limit", "51"}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("cmdBackfill --limit 51 err = %v, want limit error", err)
	}
	if err := cmdBackfill([]string{"--db", dbPath, "--limit", "0"}); err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("cmdBackfill --limit 0 err = %v, want limit error", err)
	}
	if err := cmdBackfill([]string{"--db", dbPath, "--dry-run", "--execute"}); err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
		t.Fatalf("cmdBackfill --dry-run --execute err = %v, want mutual-exclusion error", err)
	}
	if err := cmdBackfill([]string{"--db", dbPath, "--force"}); err == nil || !strings.Contains(err.Error(), "--force requires --alert-id") {
		t.Fatalf("cmdBackfill batch --force err = %v, want force-requires-alert-id error", err)
	}
}

// --alert-id selects a live single-alert backfill, so combining it with
// --dry-run is rejected up front — before any decider is constructed.
func TestCmdBackfillAlertDryRunRejected(t *testing.T) {
	home := isolateCLIEnv(t)
	t.Setenv("NIGHTJAR_DECIDER_URL", "")
	dbPath := filepath.Join(home, "backfill.db")

	err := cmdBackfill([]string{"--db", dbPath, "--alert-id", "alt_cli_bf1", "--dry-run"})
	if err == nil {
		t.Fatal("cmdBackfill --alert-id --dry-run: expected error, got nil")
	}
	want := "--dry-run cannot be combined with --alert-id (single-alert backfill is live); omit --dry-run or use batch dry-run"
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("cmdBackfill --alert-id --dry-run err = %v, want %q", err, want)
	}
}

// A batch dry run needs no Guardian decider: with no API key or URL
// configured it must succeed, listing the seeded backfill candidate with
// a dry_run estimate.
func TestCmdBackfillDryRunWithoutDeciderListsCandidate(t *testing.T) {
	home := isolateCLIEnv(t)
	t.Setenv("NIGHTJAR_DECIDER_URL", "")
	dbPath := filepath.Join(home, "backfill.db")

	seed := func() {
		st, err := store.OpenSQLite(dbPath)
		if err != nil {
			t.Fatalf("open sqlite: %v", err)
		}
		defer st.Close()
		ctx := context.Background()
		now := time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)
		batch := normalize.Batch{Events: []normalize.AgentEvent{
			{
				DedupeKey: "dev1:event:b1", DeviceID: "dev1", SessionKey: "dev1:ses1",
				SessionID: "ses1", SessionTreeID: "tree1", TS: now, ReceivedAt: now,
				EventID: "b1", Agent: "codex", Kind: "file.read", Actor: "assistant",
				ProjectPath: "/work/app", Target: "/work/app/hello.txt", Text: "hello world, normal code",
			},
		}}
		if _, err := st.AppendBatch(ctx, batch); err != nil {
			t.Fatalf("AppendBatch: %v", err)
		}
		if err := st.UpdateSessionScoring(ctx, "dev1:ses1", "", "suspicious", "high", "budget_exceeded"); err != nil {
			t.Fatalf("UpdateSessionScoring: %v", err)
		}
		ts := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := st.UpsertAlert(ctx, store.AlertRecord{
			AlertID:       "alt_cli_bf1",
			SessionKey:    "dev1:ses1",
			SessionTreeID: "tree1",
			Agent:         "codex",
			Verdict:       "suspicious",
			Severity:      "high",
			SeverityFloor: "high",
			Reason:        "guardian unavailable at ingest",
			HuntIDsJSON:   `[]`,
			DeciderJSON:   `{}`,
			CreatedAt:     ts,
			UpdatedAt:     ts,
		}); err != nil {
			t.Fatalf("UpsertAlert: %v", err)
		}
	}
	seed()

	out, err := captureCLIStdout(t, func() error {
		return cmdBackfill([]string{"--db", dbPath, "--dry-run"})
	})
	if err != nil {
		t.Fatalf("cmdBackfill batch --dry-run without decider: %v (output %s)", err, out)
	}
	var payload struct {
		Results []struct {
			AlertID         string `json:"alert_id"`
			Status          string `json:"status"`
			EstimatedTokens int    `json:"estimated_tokens"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &payload); err != nil {
		t.Fatalf("decode dry-run output %q: %v", out, err)
	}
	if len(payload.Results) != 1 {
		t.Fatalf("dry-run results = %+v, want exactly the seeded candidate", payload.Results)
	}
	res := payload.Results[0]
	if res.AlertID != "alt_cli_bf1" || res.Status != "dry_run" {
		t.Fatalf("dry-run result = %+v, want alt_cli_bf1/dry_run", res)
	}
	if res.EstimatedTokens == 0 {
		t.Fatalf("dry-run EstimatedTokens = 0, want a positive estimate (%+v)", res)
	}
}
