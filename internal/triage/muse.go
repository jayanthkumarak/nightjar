package triage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// MuseConfig configures the headless Muse Code L2/L3 triage runner.
type MuseConfig struct {
	Binary     string
	L2Model    string
	L3Model    string
	TimeoutL2  time.Duration
	TimeoutL3  time.Duration
	MaxStepsL2 int
	MaxStepsL3 int
}

// MuseRunner runs sandboxed, tool-disabled, no-session-log `muse exec` calls
// for L2 (Muse Ember 1.1) and L3 (Muse Wonder 1.0).
type MuseRunner struct {
	cfg MuseConfig
}

// NewMuseRunner builds a MuseRunner with safe hardened defaults.
func NewMuseRunner(cfg MuseConfig) *MuseRunner {
	if cfg.Binary == "" {
		cfg.Binary = "muse"
	}
	if cfg.L2Model == "" {
		cfg.L2Model = DefaultL2Model
	}
	if cfg.L3Model == "" {
		cfg.L3Model = DefaultL3Model
	}
	if cfg.TimeoutL2 <= 0 {
		cfg.TimeoutL2 = 45 * time.Second
	}
	if cfg.TimeoutL3 <= 0 {
		cfg.TimeoutL3 = 120 * time.Second
	}
	if cfg.MaxStepsL2 <= 0 {
		cfg.MaxStepsL2 = 3
	}
	if cfg.MaxStepsL3 <= 0 {
		cfg.MaxStepsL3 = 10
	}
	return &MuseRunner{cfg: cfg}
}

// BuildMuseArgs constructs the hardened CLI argument vector for L2 `muse exec`.
// Every safety flag is mandatory and verified by the purple-team test suite:
//   - --preset empty (zero default tools/skills)
//   - --disable-shell, --disable-write, --disable-web-tools, --disable-reminders, --disable-request-user-input
//   - --no-foreign-personal-context (blocks personal rules/skills bleed)
//   - --no-session-log (blocks recursive Numbat capture feedback loop)
//   - --output-schema <file> (enforces strict JSON schema)
//   - --prompt-file <file> (keeps telemetry out of argv/ps)
func BuildMuseArgs(model, reasoningEffort, schemaPath, promptPath string, maxSteps int) []string {
	if maxSteps <= 0 {
		maxSteps = 3
	}
	return []string{
		"exec",
		"--json",
		"--preset", "empty",
		"--model", model,
		"--reasoning-effort", reasoningEffort,
		"--output-schema", schemaPath,
		"--prompt-file", promptPath,
		"--disable-shell",
		"--disable-write",
		"--disable-web-tools",
		"--disable-reminders",
		"--disable-request-user-input",
		"--no-foreign-personal-context",
		"--no-session-log",
		"--max-model-steps", strconv.Itoa(maxSteps),
	}
}

// BuildMuseL3CaseArgs constructs the hardened CLI argument vector for L3
// forensic case-workspace investigation (Muse Wonder). It grants strictly
// read-only file inspection tools scoped exclusively to caseDir (containing
// only pre-redacted forensic case files and the Nightjar investigation skill),
// while keeping shell execution, file writes, web tools, personal context, and
// session logging completely disabled.
func BuildMuseL3CaseArgs(model, reasoningEffort, caseDir, schemaPath, promptPath string, maxSteps int) []string {
	if maxSteps <= 0 {
		maxSteps = 10
	}
	return []string{
		"exec",
		"--json",
		"--preset", "native-basic",
		"--workspace", caseDir,
		"--trust-workspace",
		"--model", model,
		"--reasoning-effort", reasoningEffort,
		"--output-schema", schemaPath,
		"--prompt-file", promptPath,
		"--approval-mode", "never",
		"--disable-shell",
		"--disable-write",
		"--disable-web-tools",
		"--disable-reminders",
		"--disable-request-user-input",
		"--no-foreign-personal-context",
		"--no-session-log",
		"--max-model-steps", strconv.Itoa(maxSteps),
	}
}

func (m *MuseRunner) RunL2(ctx context.Context, pkt Packet) (Report, error) {
	return m.runL2(ctx, pkt, m.cfg.L2Model, "low", m.cfg.TimeoutL2, m.cfg.MaxStepsL2)
}

func (m *MuseRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, escalationReason string) (Report, error) {
	return m.runL3Case(ctx, pkt, m.cfg.L3Model, "high", m.cfg.TimeoutL3, m.cfg.MaxStepsL3, l2, escalationReason)
}

func (m *MuseRunner) runL2(ctx context.Context, pkt Packet, model, effort string, timeout time.Duration, maxSteps int) (Report, error) {
	prompt, _, err := BuildPrompt(pkt, "L2", nil, "")
	if err != nil {
		return Report{}, err
	}
	tmpDir, err := os.MkdirTemp("", "nightjar-triage-*")
	if err != nil {
		return Report{}, fmt.Errorf("create triage temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	schemaPath := filepath.Join(tmpDir, "schema.json")
	promptPath := filepath.Join(tmpDir, "prompt.txt")
	if err := os.WriteFile(schemaPath, []byte(OutputJSONSchema), 0o600); err != nil {
		return Report{}, fmt.Errorf("write schema file: %w", err)
	}
	if err := os.WriteFile(promptPath, []byte(prompt), 0o600); err != nil {
		return Report{}, fmt.Errorf("write prompt file: %w", err)
	}

	args := BuildMuseArgs(model, effort, schemaPath, promptPath, maxSteps)
	return m.execMuse(ctx, "L2", model, tmpDir, args, timeout)
}

func (m *MuseRunner) runL3Case(ctx context.Context, pkt Packet, model, effort string, timeout time.Duration, maxSteps int, l2 *Report, escalationReason string) (Report, error) {
	tmpDir, err := os.MkdirTemp("", "nightjar-case-*")
	if err != nil {
		return Report{}, fmt.Errorf("create case temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	caseDir, files, err := StageCaseWorkspace(tmpDir, pkt, l2, escalationReason)
	if err != nil {
		return Report{}, fmt.Errorf("stage forensic case workspace: %w", err)
	}
	prompt, _, err := BuildL3CasePrompt(pkt, l2, escalationReason, files)
	if err != nil {
		return Report{}, err
	}

	schemaPath := filepath.Join(tmpDir, "schema.json")
	promptPath := filepath.Join(tmpDir, "prompt.txt")
	if err := os.WriteFile(schemaPath, []byte(OutputJSONSchema), 0o600); err != nil {
		return Report{}, fmt.Errorf("write schema file: %w", err)
	}
	if err := os.WriteFile(promptPath, []byte(prompt), 0o600); err != nil {
		return Report{}, fmt.Errorf("write prompt file: %w", err)
	}

	args := BuildMuseL3CaseArgs(model, effort, caseDir, schemaPath, promptPath, maxSteps)
	return m.execMuse(ctx, "L3", model, caseDir, args, timeout)
}

func (m *MuseRunner) execMuse(ctx context.Context, tier, model, workDir string, args []string, timeout time.Duration) (Report, error) {
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, m.cfg.Binary, args...)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		return Report{}, fmt.Errorf("muse %s exec failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String()))
	}

	rawAnswer := extractMuseJSONLFinalText(stdout.Bytes())
	rep, err := ParseStrictReport(rawAnswer)
	if err != nil {
		return Report{}, fmt.Errorf("parse muse %s output: %w", tier, err)
	}
	rep.Tier = tier
	rep.Model = model
	rep.CreatedAt = time.Now().UTC()
	return rep, nil
}

// extractMuseJSONLFinalText extracts the final assistant text payload from
// `muse exec --json` JSONL events (or falls back to raw stdout if plain JSON).
func extractMuseJSONLFinalText(out []byte) string {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return ""
	}
	var lastText string
	sc := bufio.NewScanner(bytes.NewReader(trimmed))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var ev map[string]any
		if err := json.Unmarshal(line, &ev); err != nil {
			continue
		}
		// Direct report JSON object.
		if _, ok := ev["triage_disposition"]; ok {
			return string(line)
		}
		// Muse Code 1.5+ emits {"payload_type":"run.terminal.completed","payload":{"text":"..."}}.
		if payload, ok := ev["payload"].(map[string]any); ok {
			for _, key := range []string{"text", "final_text", "content", "output"} {
				if s, ok := payload[key].(string); ok && strings.Contains(s, "triage_disposition") {
					lastText = s
				}
			}
		}
		for _, key := range []string{"final_text", "text", "content", "output", "message"} {
			if s, ok := ev[key].(string); ok && strings.Contains(s, "triage_disposition") {
				lastText = s
			}
		}
		if msg, ok := ev["message"].(map[string]any); ok {
			if s, ok := msg["content"].(string); ok && strings.Contains(s, "triage_disposition") {
				lastText = s
			}
		}
	}
	if lastText != "" {
		return lastText
	}
	return string(trimmed)
}

// OMPRunner is the Prong-2 fallback adapter invoking headless `omp` when Muse
// Code is unavailable in a client environment.
type OMPRunner struct {
	Binary  string
	L2Model string
	L3Model string
	Timeout time.Duration
}

// BuildOMPArgs constructs tool-disabled, no-session `omp` CLI flags.
func BuildOMPArgs(model string) []string {
	args := []string{"--print", "--mode", "json", "--no-tools", "--no-session"}
	if model != "" {
		args = append(args, "--model", model)
	}
	return args
}

func (o *OMPRunner) RunL2(ctx context.Context, pkt Packet) (Report, error) {
	return o.run(ctx, pkt, "L2", o.L2Model, nil, "")
}

func (o *OMPRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, disagreement string) (Report, error) {
	return o.run(ctx, pkt, "L3", o.L3Model, l2, disagreement)
}

func (o *OMPRunner) run(ctx context.Context, pkt Packet, tier, model string, l2 *Report, disagreement string) (Report, error) {
	bin := o.Binary
	if bin == "" {
		bin = "omp"
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	prompt, _, err := BuildPrompt(pkt, tier, l2, disagreement)
	if err != nil {
		return Report{}, err
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	args := append(BuildOMPArgs(model), prompt)
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return Report{}, fmt.Errorf("omp %s failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String()))
	}
	rep, err := ParseStrictReport(extractMuseJSONLFinalText(stdout.Bytes()))
	if err != nil {
		return Report{}, err
	}
	rep.Tier = tier
	rep.Model = model
	rep.CreatedAt = time.Now().UTC()
	return rep, nil
}
