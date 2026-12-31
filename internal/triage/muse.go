package triage

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrTriageUnavailable is returned (wrapped) when triage cannot run because
// the concurrency semaphore or the daily exec cap is exhausted. Existing
// callers already treat any RunL2/RunL3 error as triage-unavailable.
var ErrTriageUnavailable = errors.New("triage unavailable")

// Defaults applied when the corresponding MuseConfig field is zero.
const (
	DefaultMaxConcurrentExecs = 2
	DefaultMaxExecsPerDay     = 200
	// DailyExecSoftCapReserve is held back from non-critical packets so
	// critical-floor escalations always have daily-cap headroom.
	DailyExecSoftCapReserve = 20
)

// isCriticalFloor reports whether pkt's mechanical severity floor is critical.
func isCriticalFloor(pkt Packet) bool {
	return strings.EqualFold(pkt.Decision.SeverityFloor, "critical")
}

// dailyCapLimit returns the effective daily limit for a packet: critical
// packets may use the full cap; others stop DailyExecSoftCapReserve short
// (only when the cap exceeds the reserve, so small test caps are unaffected).
func dailyCapLimit(capPerDay int, critical bool) int {
	if critical || capPerDay <= DailyExecSoftCapReserve {
		return capPerDay
	}
	return capPerDay - DailyExecSoftCapReserve
}

// MuseConfig configures the headless Muse Code L2/L3 triage runner.
type MuseConfig struct {
	Binary     string
	L2Model    string
	L3Model    string
	TimeoutL2  time.Duration
	TimeoutL3  time.Duration
	MaxStepsL2 int
	MaxStepsL3 int
	// MaxConcurrentExecs bounds simultaneous `muse exec` processes from
	// one runner; it is the total slot count shared by L2 and L3.
	// Zero means DefaultMaxConcurrentExecs (2). When the cap is >= 2, L2
	// may hold at most cap-1 slots so at least one slot always remains
	// available for an L3 escalation; when the cap is 1, L2 may use the
	// only slot.
	MaxConcurrentExecs int
	// MaxExecsPerDay bounds `muse exec` processes started per local
	// calendar day (resets at local midnight). The count is charged only
	// after a process successfully starts. When an ExecCounterStore is
	// set via SetExecStore the count is persisted and survives runner
	// recreation; otherwise it is process-local.
	// Zero means DefaultMaxExecsPerDay (200).
	MaxExecsPerDay int
}

func normalizeMuseConfig(cfg MuseConfig) MuseConfig {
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
	if cfg.MaxConcurrentExecs <= 0 {
		cfg.MaxConcurrentExecs = DefaultMaxConcurrentExecs
	}
	if cfg.MaxExecsPerDay <= 0 {
		cfg.MaxExecsPerDay = DefaultMaxExecsPerDay
	}
	return cfg
}

// MuseRunner runs sandboxed, tool-disabled, no-session-log `muse exec` calls
// for L2 (Muse Ember 1.1) and L3 (Muse Wonder 1.0).
//
// The zero value is usable: safe defaults (binary, models, timeouts, steps,
// concurrency and daily caps) are applied lazily on first use.
// ExecCounterStore persists the per-day `muse exec` charge count so the
// daily cap survives runner (and process) recreation. IncrTriageExecs must
// atomically increment the count for day (YYYY-MM-DD, local) and return the
// post-increment count.
type ExecCounterStore interface {
	IncrTriageExecs(day string) (int, error)
}

// execCounterGetter is an optional ExecCounterStore extension used to
// refresh the in-memory count from the store on every acquireExec, so
// charges made by another runner/process sharing the store are seen
// immediately. Stores implementing only IncrTriageExecs are seeded by
// adopting the count returned by their first IncrTriageExecs of the day.
type execCounterGetter interface {
	GetTriageExecs(day string) (int, error)
}

type MuseRunner struct {
	cfg MuseConfig

	mu          sync.Mutex
	activeTotal int // in-flight execs across L2+L3
	activeL2    int // in-flight L2 execs (subset of activeTotal)
	execStore   ExecCounterStore
	// execDay is the local calendar day (YYYY-MM-DD) execsToday counts.
	execDay string
	// execsToday is the last known charged count for execDay: authoritative
	// store count when a store is set, otherwise the in-memory count.
	execsToday int
	// execStoreSeededDay is the day execsToday was last seeded from the
	// store's getter (empty when not yet seeded for execDay).
	execStoreSeededDay string
	lastExhaustedLog   time.Time
	// circuit gates execs while the provider is quota/rate/auth paused
	// or degraded. Lazily initialized so zero-value runners are safe.
	circuit *ProviderCircuit
}

// SetExecStore installs the persistent daily-exec counter (nil clears it).
// It is safe to call on a nil receiver and concurrent with RunL2/RunL3.
func (m *MuseRunner) SetExecStore(s ExecCounterStore) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.execStore = s
	m.execStoreSeededDay = ""
}

// NewMuseRunner builds a MuseRunner with safe hardened defaults.
func NewMuseRunner(cfg MuseConfig) *MuseRunner {
	return &MuseRunner{cfg: normalizeMuseConfig(cfg), circuit: NewProviderCircuit("muse", "L2/L3")}
}

// ensureCircuit returns the runner's provider circuit, creating it on
// first use so zero-value struct literals work without panicking.
func (m *MuseRunner) ensureCircuit() *ProviderCircuit {
	if m == nil {
		return NewProviderCircuit("muse", "L2/L3")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.circuit == nil {
		m.circuit = NewProviderCircuit("muse", "L2/L3")
	}
	return m.circuit
}

func (m *MuseRunner) circuitNow() time.Time {
	return m.ensureCircuit().clockNow()
}

func (m *MuseRunner) checkCircuitPaused() error {
	c := m.ensureCircuit()
	return c.checkPaused(c.clockNow())
}

// beginCircuit captures the circuit generation before an attempt runs.
func (m *MuseRunner) beginCircuit() (uint64, bool, ProviderHealthStatus) {
	c := m.ensureCircuit()
	return c.Begin(c.clockNow())
}

func (m *MuseRunner) recordCircuitSuccess(gen uint64) {
	c := m.ensureCircuit()
	c.RecordSuccess(c.clockNow(), gen)
}

// isLocalExecRefusal reports whether err is a local admission/config
// refusal (daily cap, busy semaphore, missing binary) rather than a
// remote provider failure. Such refusals never trip the circuit:
// counting them would pause the provider for local budget reasons and
// block reserved critical slots.
func isLocalExecRefusal(err error) bool {
	return errors.Is(err, ErrTriageUnavailable) || errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist)
}

// recordCircuitFailure trips the circuit for err and returns the error
// wrapped with the matching quota/rate/auth sentinel when classified.
// Local ErrTriageUnavailable refusals are returned untouched and are
// never recorded.
func (m *MuseRunner) recordCircuitFailure(err error) error {
	if isLocalExecRefusal(err) {
		return err
	}
	c := m.ensureCircuit()
	_ = c.RecordFailure(c.clockNow(), err)
	return wrapProviderError(err)
}

// ProviderHealth reports the Muse provider circuit health.
func (m *MuseRunner) ProviderHealth(now time.Time) []ProviderHealthStatus {
	if m == nil {
		return []ProviderHealthStatus{{Provider: "muse", Tier: "L2/L3", State: HealthStateOff}}
	}
	st := m.ensureCircuit().Status(now)
	if st.Provider == "" {
		st.Provider = "muse"
	}
	if st.Tier == "" {
		st.Tier = "L2/L3"
	}
	return []ProviderHealthStatus{st}
}

// ResetHealth clears any pause on the Muse provider circuit.
func (m *MuseRunner) ResetHealth() {
	if m == nil {
		return
	}
	m.ensureCircuit().Reset()
}

// config returns the effective config with all zero fields defaulted.
func (m *MuseRunner) config() MuseConfig {
	return normalizeMuseConfig(m.cfg)
}

// logExhaustedLocked emits at most one TRIAGE_EXHAUSTED line per 60s.
// Callers must hold m.mu.
func (m *MuseRunner) logExhaustedLocked(reason string) {
	now := time.Now()
	if !m.lastExhaustedLog.IsZero() && now.Sub(m.lastExhaustedLog) < 60*time.Second {
		return
	}
	m.lastExhaustedLog = now
	log.Printf("TRIAGE_EXHAUSTED %s", reason)
}

// acquireExec non-blockingly takes a concurrency slot for tier ("L2" or
// "L3") if the last known daily charged count is below the daily cap.
// The daily cap is NOT charged here; it is charged by chargeExec only
// after the process successfully starts, so a spawn failure or a refusal
// never consumes quota. Excess calls fail fast with ErrTriageUnavailable
// (no queueing). The returned release func must be called when the exec
// finishes; it releases the slot exactly once on every exit path.
//
// Admission matrix (cap = MaxConcurrentExecs):
//   - L3 admits iff activeTotal < cap.
//   - L2 admits iff activeTotal < cap AND activeL2 < l2Limit, where
//     l2Limit = cap-1 when cap >= 2 (reserving >= 1 slot for L3) and
//     l2Limit = 1 when cap == 1 (L2 may use the only slot).
func (m *MuseRunner) acquireExec(tier string, critical bool) (func(), error) {
	cfg := m.config()
	isL3 := strings.EqualFold(tier, "L3")
	m.mu.Lock()
	defer m.mu.Unlock()
	day := time.Now().Format("2006-01-02")
	if m.execDay != day {
		m.execDay = day
		m.execsToday = 0
		m.execStoreSeededDay = ""
	}
	// Refresh the count from the store on every acquire (cheap 1-row PK
	// lookup) so charges made by another runner/process sharing the same
	// store are reflected immediately instead of trusting the count cached
	// on first use for the day. On getter error (or for a store without a
	// getter) keep the cached count, which chargeExec keeps updated.
	if m.execStore != nil {
		if g, ok := m.execStore.(execCounterGetter); ok {
			if n, err := g.GetTriageExecs(day); err == nil {
				m.execsToday = n
				m.execStoreSeededDay = day
			}
		}
	}
	if limit := dailyCapLimit(cfg.MaxExecsPerDay, critical); m.execsToday >= limit {
		reason := fmt.Sprintf("reason=cap tier=%s day=%s execs_today=%d cap=%d limit=%d critical=%v", tier, day, m.execsToday, cfg.MaxExecsPerDay, limit, critical)
		m.logExhaustedLocked(reason)
		return nil, fmt.Errorf("%w: %s", ErrTriageUnavailable, reason)
	}
	l2Limit := cfg.MaxConcurrentExecs - 1
	if l2Limit < 1 {
		l2Limit = 1
	}
	if m.activeTotal >= cfg.MaxConcurrentExecs || (!isL3 && m.activeL2 >= l2Limit) {
		reason := fmt.Sprintf("reason=slot tier=%s active_total=%d active_l2=%d cap=%d", tier, m.activeTotal, m.activeL2, cfg.MaxConcurrentExecs)
		m.logExhaustedLocked(reason)
		return nil, fmt.Errorf("%w: %s", ErrTriageUnavailable, reason)
	}
	m.activeTotal++
	if !isL3 {
		m.activeL2++
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.activeTotal > 0 {
				m.activeTotal--
			}
			if !isL3 && m.activeL2 > 0 {
				m.activeL2--
			}
		})
	}, nil
}

// chargeExec charges one exec against the daily cap. It must be called
// only after the exec process has successfully started. With a store set,
// the store's post-increment count is authoritative and adopted as the
// last known count (on the first charge of a day this also seeds the
// in-memory count from any persisted value); on store error it falls back
// to the in-memory counter so the already-started exec is still counted.
func (m *MuseRunner) chargeExec() {
	m.mu.Lock()
	defer m.mu.Unlock()
	day := time.Now().Format("2006-01-02")
	if m.execDay != day {
		m.execDay = day
		m.execsToday = 0
		m.execStoreSeededDay = ""
	}
	if m.execStore != nil {
		if n, err := m.execStore.IncrTriageExecs(day); err == nil {
			m.execsToday = n
			m.execStoreSeededDay = day
			return
		}
	}
	m.execsToday++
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
	if m == nil {
		return Report{}, ErrTriageUnavailable
	}
	gen, paused, st := m.beginCircuit()
	if paused {
		return Report{}, pausedErrorFromStatus(st)
	}
	cfg := m.config()
	rep, err := m.runL2(ctx, pkt, cfg.L2Model, "low", cfg.TimeoutL2, cfg.MaxStepsL2)
	if err != nil {
		return Report{}, m.recordCircuitFailure(err)
	}
	m.recordCircuitSuccess(gen)
	return rep, nil
}

func (m *MuseRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, escalationReason string) (Report, error) {
	if m == nil {
		return Report{}, ErrTriageUnavailable
	}
	gen, paused, st := m.beginCircuit()
	if paused {
		return Report{}, pausedErrorFromStatus(st)
	}
	cfg := m.config()
	rep, err := m.runL3Case(ctx, pkt, cfg.L3Model, "high", cfg.TimeoutL3, cfg.MaxStepsL3, l2, escalationReason)
	if err != nil {
		return Report{}, m.recordCircuitFailure(err)
	}
	m.recordCircuitSuccess(gen)
	return rep, nil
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
	return m.execMuse(ctx, "L2", model, tmpDir, args, timeout, pkt)
}

func (m *MuseRunner) runL3Case(ctx context.Context, pkt Packet, model, effort string, timeout time.Duration, maxSteps int, l2 *Report, escalationReason string) (Report, error) {
	tmpDir, err := os.MkdirTemp("", "nightjar-case-*")
	if err != nil {
		return Report{}, fmt.Errorf("create case temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	caseNonce, err := newNonce()
	if err != nil {
		return Report{}, err
	}
	caseDir, files, err := StageCaseWorkspaceWithPolicy(tmpDir, pkt, l2, escalationReason, caseNonce, pkt.IgnorePaths)
	if err != nil {
		return Report{}, fmt.Errorf("stage forensic case workspace: %w", err)
	}
	prompt, _, err := BuildL3CasePromptWithNonce(pkt, l2, escalationReason, files, caseNonce)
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
	return m.execMuse(ctx, "L3", model, caseDir, args, timeout, pkt)
}

func (m *MuseRunner) execMuse(ctx context.Context, tier, model, workDir string, args []string, timeout time.Duration, pkt Packet) (Report, error) {
	release, err := m.acquireExec(tier, isCriticalFloor(pkt))
	if err != nil {
		return Report{}, err
	}
	defer release()

	if timeout <= 0 {
		timeout = m.config().TimeoutL2
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, m.config().Binary, args...)
	cmd.Dir = workDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := runCtx.Err(); err != nil {
		// Cancelled before start: slot released above, no daily charge.
		return Report{}, fmt.Errorf("muse %s exec failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String()))
	}
	if err := cmd.Start(); err != nil {
		// Slot is released by the deferred release above; no daily charge.
		return Report{}, fmt.Errorf("muse %s exec failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String()))
	}
	// Charge the daily cap only now that the process has started.
	m.chargeExec()
	if err := cmd.Wait(); err != nil {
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
// `muse exec --json` JSONL events (or falls back to a single plain JSON
// object if stdout is not JSONL).
//
// Terminal-event parsing only: a line is a candidate only if the line
// itself parses as a complete JSON object — lines merely containing JSON
// text in prose are ignored, so embedded objects cannot hijack the
// disposition. Candidates are (a) the LAST line that is itself a report
// object containing triage_disposition, and (b) the text payload of a
// terminal event (e.g. payload_type "run.terminal.completed" / payload
// kind "run_terminal", or type "result") whose text strictly parses as a
// single report object. The last candidate in stream order wins.
func extractMuseJSONLFinalText(out []byte) string {
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) == 0 {
		return ""
	}
	var last string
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
		// (a) Direct report JSON object on this line itself.
		if _, ok := ev["triage_disposition"]; ok {
			last = string(line)
			continue
		}
		// (b) Terminal event carrying the report as a text/object payload.
		//     Non-terminal (streaming/lifecycle) text is ignored.
		if !isTerminalMuseEvent(ev) {
			continue
		}
		if cand, ok := terminalReportCandidate(ev); ok {
			last = cand
		}
	}
	if last != "" {
		return last
	}
	// Fallback: stdout as a whole is a single (possibly pretty-printed)
	// report object. Require a strict whole-object parse containing the
	// disposition — never substring-scan prose for an embedded object.
	var whole map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &whole); err == nil {
		if _, ok := whole["triage_disposition"]; ok {
			return string(trimmed)
		}
	}
	return ""
}

// isTerminalMuseEvent reports whether ev is a final/terminal event:
// payload_type "run.terminal.completed", payload kind "run_terminal" /
// terminal "completed", or type "result".
func isTerminalMuseEvent(ev map[string]any) bool {
	for _, key := range []string{"payload_type", "type"} {
		if s, ok := ev[key].(string); ok {
			if s == "result" || strings.Contains(s, "terminal") {
				return true
			}
		}
	}
	if payload, ok := ev["payload"].(map[string]any); ok {
		if s, ok := payload["kind"].(string); ok && s == "run_terminal" {
			return true
		}
		if s, ok := payload["terminal"].(string); ok && s == "completed" {
			return true
		}
		if s, ok := payload["type"].(string); ok && (s == "result" || strings.Contains(s, "terminal")) {
			return true
		}
	}
	return false
}

// terminalReportCandidate extracts a strict report object from a terminal
// event's text/result/message payloads, in payload-then-top-level order.
func terminalReportCandidate(ev map[string]any) (string, bool) {
	maps := []map[string]any{ev}
	if payload, ok := ev["payload"].(map[string]any); ok {
		maps = []map[string]any{payload, ev}
	}
	for _, m := range maps {
		for _, key := range []string{"text", "final_text", "content", "output", "result"} {
			switch v := m[key].(type) {
			case string:
				if cand, ok := strictReportObject(v); ok {
					return cand, true
				}
			case map[string]any:
				if _, has := v["triage_disposition"]; has {
					if b, err := json.Marshal(v); err == nil {
						return string(b), true
					}
				}
			}
		}
	}
	if msg, ok := ev["message"].(map[string]any); ok {
		if s, ok := msg["content"].(string); ok {
			return strictReportObject(s)
		}
	}
	return "", false
}

// strictReportObject strictly extracts exactly one JSON object from s (via
// extractJSONObject, rejecting trailing content) and reports whether it
// contains triage_disposition.
func strictReportObject(s string) (string, bool) {
	obj, err := extractJSONObject(s)
	if err != nil {
		return "", false
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(obj), &m); err != nil {
		return "", false
	}
	if _, ok := m["triage_disposition"]; !ok {
		return "", false
	}
	return obj, true
}

// OMPRunner is the Prong-2 fallback adapter invoking headless `omp` when Muse
// Code is unavailable in a client environment.
type OMPRunner struct {
	Binary  string
	L2Model string
	L3Model string
	Timeout time.Duration

	// mu guards lazy circuit initialization (OMPRunner is commonly
	// struct-literal constructed, so circuit starts nil).
	mu      sync.Mutex
	circuit *ProviderCircuit
}

// ensureCircuit returns the OMP provider circuit, creating it lazily so
// zero-value struct literals work without panicking.
func (o *OMPRunner) ensureCircuit() *ProviderCircuit {
	if o == nil {
		return NewProviderCircuit("omp", "L2/L3")
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.circuit == nil {
		o.circuit = NewProviderCircuit("omp", "L2/L3")
	}
	return o.circuit
}

func (o *OMPRunner) circuitNow() time.Time {
	return o.ensureCircuit().clockNow()
}

func (o *OMPRunner) checkCircuitPaused() error {
	c := o.ensureCircuit()
	return c.checkPaused(c.clockNow())
}

// beginCircuit captures the circuit generation before an attempt runs.
func (o *OMPRunner) beginCircuit() (uint64, bool, ProviderHealthStatus) {
	c := o.ensureCircuit()
	return c.Begin(c.clockNow())
}

func (o *OMPRunner) recordCircuitSuccess(gen uint64) {
	c := o.ensureCircuit()
	c.RecordSuccess(c.clockNow(), gen)
}

// recordCircuitFailure trips the circuit for a provider failure and
// returns it sentinel-wrapped when classified. Local refusals
// (ErrTriageUnavailable from the daily cap / busy semaphore, missing
// binary) are never recorded.
func (o *OMPRunner) recordCircuitFailure(err error) error {
	if isLocalExecRefusal(err) {
		return err
	}
	c := o.ensureCircuit()
	_ = c.RecordFailure(c.clockNow(), err)
	return wrapProviderError(err)
}

// ProviderHealth reports the OMP provider circuit health.
func (o *OMPRunner) ProviderHealth(now time.Time) []ProviderHealthStatus {
	if o == nil {
		return []ProviderHealthStatus{{Provider: "omp", Tier: "L2/L3", State: HealthStateOff}}
	}
	st := o.ensureCircuit().Status(now)
	if st.Provider == "" {
		st.Provider = "omp"
	}
	if st.Tier == "" {
		st.Tier = "L2/L3"
	}
	return []ProviderHealthStatus{st}
}

// ResetHealth clears any pause on the OMP provider circuit.
func (o *OMPRunner) ResetHealth() {
	if o == nil {
		return
	}
	o.ensureCircuit().Reset()
}

// BuildOMPArgs constructs tool-disabled, no-session `omp` CLI flags.
func BuildOMPArgs(model string) []string {
	args := []string{"--print", "--mode", "json", "--no-tools", "--no-session"}
	if model != "" {
		args = append(args, "--model", model)
	}
	return args
}

// RunL2 and RunL3 delegate to run, which owns circuit accounting: it
// captures the generation via Begin before executing, re-checks Begin
// after acquiring the semaphore slot, records failures, and records
// success against the captured generation.
func (o *OMPRunner) RunL2(ctx context.Context, pkt Packet) (Report, error) {
	if o == nil {
		o = &OMPRunner{}
	}
	return o.run(ctx, pkt, "L2", o.L2Model, nil, "")
}

func (o *OMPRunner) RunL3(ctx context.Context, pkt Packet, l2 *Report, disagreement string) (Report, error) {
	if o == nil {
		o = &OMPRunner{}
	}
	return o.run(ctx, pkt, "L3", o.L3Model, l2, disagreement)
}

// OMP caps mirror the Muse runner: at most 2 concurrent execs and 200
// charged execs per local day, process-wide (OMPRunner is struct-literal
// constructed in cmd, so caps live in package-level state).
var ompSem = make(chan struct{}, 2)

var ompDaily = struct {
	mu    sync.Mutex
	day   string
	count int
}{}

const ompMaxPerDay = 200

func ompDailyCountLocked() int {
	day := time.Now().Format("2006-01-02")
	if ompDaily.day != day {
		ompDaily.day = day
		ompDaily.count = 0
	}
	return ompDaily.count
}

// acquireOMP takes a concurrency slot (blocking until ctx is done) unless
// the daily cap is already reached. The cap is checked again after the
// slot is acquired (callers may have blocked on the semaphore while the
// count reached the cap); on cap error the slot is released.
func acquireOMP(ctx context.Context, critical bool) (func(), error) {
	limit := dailyCapLimit(ompMaxPerDay, critical)
	ompDaily.mu.Lock()
	n := ompDailyCountLocked()
	ompDaily.mu.Unlock()
	if n >= limit {
		return nil, fmt.Errorf("%w: omp daily triage cap reached", ErrTriageUnavailable)
	}
	select {
	case ompSem <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	ompDaily.mu.Lock()
	n = ompDailyCountLocked()
	ompDaily.mu.Unlock()
	if n >= limit {
		<-ompSem
		return nil, fmt.Errorf("%w: omp daily triage cap reached", ErrTriageUnavailable)
	}
	var once sync.Once
	return func() { once.Do(func() { <-ompSem }) }, nil
}

// chargeOMP atomically checks and increments the daily count under
// ompDaily.mu. It reports false (without incrementing) when the cap has
// already been reached, so concurrent starters cannot overshoot it.
func chargeOMP(critical bool) bool {
	ompDaily.mu.Lock()
	defer ompDaily.mu.Unlock()
	if ompDailyCountLocked() >= dailyCapLimit(ompMaxPerDay, critical) {
		return false
	}
	ompDaily.count++
	return true
}

func (o *OMPRunner) run(ctx context.Context, pkt Packet, tier, model string, l2 *Report, disagreement string) (Report, error) {
	if o == nil {
		o = &OMPRunner{}
	}
	if _, paused, st := o.beginCircuit(); paused {
		return Report{}, pausedErrorFromStatus(st)
	}
	release, err := acquireOMP(ctx, isCriticalFloor(pkt))
	if err != nil {
		// Local admission refusal (daily cap or context done while
		// waiting for a slot): never recorded on the circuit.
		return Report{}, err
	}
	defer release()
	// Re-check the circuit after acquiring the semaphore slot: this
	// request may have queued while another request tripped the
	// circuit, and it must not launch a subprocess while paused.
	gen, paused, st := o.beginCircuit()
	if paused {
		return Report{}, pausedErrorFromStatus(st)
	}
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
		return Report{}, o.recordCircuitFailure(err)
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Residual risk: the OMP CLI takes the prompt as an argv argument, so
	// redacted telemetry is visible in the process list (ps) for the exec
	// duration. Unlike `muse exec --prompt-file`, no prompt-file/stdin flag
	// is assumed here; the concurrency + daily caps above bound the abuse
	// surface. Do not invent unknown OMP flags to move the prompt.
	args := append(BuildOMPArgs(model), prompt)
	cmd := exec.CommandContext(runCtx, bin, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return Report{}, o.recordCircuitFailure(fmt.Errorf("omp %s failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String())))
	}
	// Charge the daily cap only now that the process has started;
	// chargeOMP re-checks the cap under ompDaily.mu so concurrent
	// starters cannot overshoot it. On rejection, stop the process.
	if !chargeOMP(isCriticalFloor(pkt)) {
		cancel()
		_ = cmd.Wait()
		// Local daily-cap refusal: never recorded on the circuit.
		return Report{}, fmt.Errorf("%w: omp daily triage cap reached", ErrTriageUnavailable)
	}
	if err := cmd.Wait(); err != nil {
		return Report{}, o.recordCircuitFailure(fmt.Errorf("omp %s failed: %w (stderr: %s)", tier, err, strings.TrimSpace(stderr.String())))
	}
	rep, err := ParseStrictReport(extractMuseJSONLFinalText(stdout.Bytes()))
	if err != nil {
		return Report{}, o.recordCircuitFailure(err)
	}
	o.recordCircuitSuccess(gen)
	rep.Tier = tier
	rep.Model = model
	rep.CreatedAt = time.Now().UTC()
	return rep, nil
}
