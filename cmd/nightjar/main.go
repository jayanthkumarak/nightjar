// Command nightjar is the single-binary local AI agent security orchestrator.
//
// Subcommands:
//
//	nightjar watch   - continuously tail ~/.numbat/records.ndjson across all supported agents
//	nightjar scan    - one-shot scan of a Numbat NDJSON file or directory
//	nightjar gate    - Guardian Mode 1 synchronous pre-read / pre-action hook gate
//	nightjar audit   - Guardian Mode 3 pre-redacted overnight batch audit via Gleaner
//	nightjar tune    - Guardian Mode 4 detector comparison & canary PR replay via Gleaner
//	nightjar agents  - list all 12 supported AI agent families & discovered tamper targets
//	nightjar status  - show capture/scoring coverage, Guardian spend, and tamper counts
//	nightjar alerts  - list recent alerts from the local SQLite ledger
//	nightjar inspect - show redacted session timeline, triggered lenses, and triage reports
//	nightjar purple  - run the 5-suite local purple-team pentest harness
//	nightjar ioc     - IOC threat-intel provider status & single-IOC reputation check
//	nightjar maki    - install/status/uninstall/scan the native MAKI Lua bridge & session import
//	nightjar version - print version and exit
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agentapi"
	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/cockpit"
	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/demo"
	"github.com/jayanthkumarak/nightjar/internal/engine"
	"github.com/jayanthkumarak/nightjar/internal/gleaner"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/maki"
	"github.com/jayanthkumarak/nightjar/internal/purple"
	"github.com/jayanthkumarak/nightjar/internal/redact"
	"github.com/jayanthkumarak/nightjar/internal/sink"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/threatintel"
	"github.com/jayanthkumarak/nightjar/internal/triage"
	"github.com/jayanthkumarak/nightjar/internal/updater"
	"github.com/jayanthkumarak/nightjar/policy"
)

// version is set at release time via the -X main.version ldflag.
var version = "dev"

// rotatingLogWriter is a mutex-guarded append writer that rolls the log
// file when it grows past maxBytes, keeping a rename chain of 3 backups
// (<path>.1, <path>.2, <path>.3; the oldest is discarded). Size is
// checked on every Write.
type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxBytes int64
	file     *os.File
	size     int64
}

func (w *rotatingLogWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return 0, os.ErrClosed
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		w.rotateLocked()
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) rotateLocked() {
	if w.file != nil {
		_ = w.file.Close()
	}
	_ = os.Remove(w.path + ".3")
	for i := 2; i >= 1; i-- {
		_ = os.Rename(w.path+"."+strconv.Itoa(i), w.path+"."+strconv.Itoa(i+1))
	}
	_ = os.Rename(w.path, w.path+".1")
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		// Keep logging to a fresh file best-effort; never fail the write path.
		f, _ = os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
		if f == nil {
			return
		}
	}
	w.file = f
	w.size = 0
}

// setupLogRotation redirects stdout/stderr through a rotating log file
// when NIGHTJAR_LOG_FILE is set (NIGHTJAR_LOG_MAX_MB caps the file in MiB,
// default 10). Unset env keeps the current behaviour exactly.
func setupLogRotation() {
	path := strings.TrimSpace(os.Getenv("NIGHTJAR_LOG_FILE"))
	if path == "" {
		return
	}
	maxMB := int64(10)
	if raw := strings.TrimSpace(os.Getenv("NIGHTJAR_LOG_MAX_MB")); raw != "" {
		if v, err := strconv.ParseInt(raw, 10, 64); err == nil && v > 0 {
			maxMB = v
		}
	}
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "nightjar: log file dir: %v\n", err)
			return
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "nightjar: log file: %v\n", err)
		return
	}
	var size int64
	if fi, err := f.Stat(); err == nil {
		size = fi.Size()
	}
	w := &rotatingLogWriter{path: path, maxBytes: maxMB * 1024 * 1024, file: f, size: size}
	// os.Stdout/os.Stderr are *os.File, so route them through a pipe whose
	// reader copies into the rotating writer (which itself sees every chunk).
	r, pipeW, err := os.Pipe()
	if err != nil {
		_ = f.Close()
		return
	}
	os.Stdout = pipeW
	os.Stderr = pipeW
	go func() { _, _ = io.Copy(w, r) }()
}

// runVersion prints the version line to w and returns exit code 0.
func runVersion(w io.Writer) int {
	_, _ = fmt.Fprintf(w, "nightjar %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
	return 0
}

func main() {
	setupLogRotation()
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "demo":
		err = cmdDemo(args)
	case "up":
		err = cmdUp(args)
	case "cockpit":
		err = cmdCockpit(args)
	case "doctor":
		err = cmdDoctor(args)
	case "init":
		err = cmdInit(args)
	case "show":
		err = cmdShow(args)
	case "investigate":
		err = cmdInvestigate(args)
	case "update":
		err = cmdUpdate(args)
	case "watch":
		err = cmdWatch(args)
	case "scan":
		err = cmdScan(args)
	case "backfill":
		err = cmdBackfill(args)
	case "gate":
		err = cmdGate(args)
	case "audit":
		err = cmdAudit(args)
	case "tune":
		err = cmdTune(args)
	case "agents":
		err = cmdAgents(args)
	case "status":
		err = cmdStatus(args)
	case "alerts":
		err = cmdAlerts(args)
	case "retriage":
		err = cmdRetriage(args)
	case "inspect":
		err = cmdInspect(args)
	case "purple":
		err = cmdPurple(args)
	case "ioc":
		err = cmdIOC(args)
	case "maki":
		err = runMaki(args)
	case "version", "--version", "-version":
		os.Exit(runVersion(os.Stdout))
	case "-h", "--help", "help":
		printUsage()
		return
	default:
		fmt.Fprintf(os.Stderr, "nightjar: unknown subcommand %q\n\n", sub)
		printUsage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "nightjar %s: %v\n", sub, err)
		os.Exit(1)
	}
}

func printUsage() {
	fmt.Print(`nightjar — thin local AI agent security orchestrator (Numbat + 4-Mode Perplexity Guardian + Muse Triage)

Usage:
  nightjar demo    [flags]               Run the complete end-to-end Nightjar system in an isolated sandbox + live Cockpit
  nightjar up      [flags]               Start the full live Nightjar system (Numbat watcher + tamper guard + live Cockpit)
  nightjar cockpit [flags]               Serve the local loopback Cockpit UI + JSON/SSE API over an existing SQLite DB
  nightjar doctor  [--repo DIR]          Verify Numbat, PERPLEXITY_API_KEY, Muse, Gleaner, Tern, and 13-agent coverage
  nightjar init    [flags]               Write ~/.nightjar/config.yaml (0600, never raw API keys) and print next steps
  nightjar show    [--addr HOST:PORT]    Print a ~20-token posture summary + Cockpit URL (for OMP, Muse, Tern, Claude)
  nightjar investigate [flags] [query]   Web-grounded threat check via Perplexity Agent API (POST /v1/agent)
  nightjar update  [flags]               Check or install SHA-256-verified Numbat & Gleaner updates
  nightjar watch   [flags]               Tail ~/.numbat/records.ndjson with liberal all-session Guardian scoring
  nightjar scan    [flags] <path>        Scan a Numbat NDJSON file or directory
  nightjar backfill [flags]              Supplemental Guardian backfill for unscored alerts (batch dry-run by default; --execute to run live)
  nightjar gate    [flags]               Guardian Mode 1 synchronous pre-read / pre-action hook gate
  nightjar audit   [flags]               Guardian Mode 3 pre-redacted overnight batch audit via Gleaner
  nightjar tune    [flags]               Guardian Mode 4 detector comparison & canary PR replay via Gleaner
  nightjar agents  [--project DIR]       List all 12 supported AI agent families & discovered config files
  nightjar status  [--db PATH] [--json]  Show coverage, spend, and tamper health
  nightjar alerts  [--db PATH] [--json]  List recent alerts
  nightjar retriage [--db PATH] [--apply] [--limit N] [--json] Re-evaluate historical open alerts offline (dry-run unless --apply)
  nightjar inspect [--db PATH] <session> Inspect a session's timeline, triggered lenses, and triage
  nightjar purple  [--repo DIR] [--json] Run the 5-suite local purple-team pentest harness
  nightjar ioc status [--db PATH] [--json]  Show IOC threat-intel providers, key wiring & SQLite cache counts
  nightjar ioc check IOCVALUE --db PATH --json   Check one IP, domain, URL, or hash reputation
  nightjar maki install [--home DIR] [--json]  Install the native MAKI live Lua bridge (~/.config/maki/lua/nightjar.lua)
  nightjar maki status [--home DIR] [--json]   Show MAKI bridge, spool, and session-log status
  nightjar maki scan [--home DIR] [--db PATH] [--root DIR]...  Import historical MAKI sessions into SQLite
  nightjar maki uninstall [--home DIR] [--json]  Remove the MAKI live bridge (spool history preserved)
  nightjar version                 Print version and exit
`)
}

func defaultPaths() (numbatFile, dbPath, alertsJSONL string) {
	home, _ := os.UserHomeDir()
	numbatFile = filepath.Join(home, ".numbat", "records.ndjson")
	dbPath = filepath.Join(home, ".nightjar", "nightjar.db")
	alertsJSONL = filepath.Join(home, ".nightjar", "alerts.jsonl")
	return
}

func buildDeciderClient(st store.Store, baseURL, apiKey, model string, webGround bool, maxHr, maxDay int, maxUSD float64) *decider.HTTPClient {
	if baseURL == "" && apiKey == "" {
		return nil // deterministic local-only mode when no decider endpoint/key is configured
	}
	// An empty key against the default remote Perplexity API can never
	// succeed: return nil so the engine's rebuild loop retries it as a
	// key that may appear later. A custom/local URL (e.g.
	// http://127.0.0.1:8080) with an empty key is an intentional keyless
	// local decider and must still build. An empty baseURL resolves to
	// the default remote inside decider.NewHTTPClient, so it counts as
	// remote here too.
	resolved := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if resolved == "" {
		resolved = decider.DefaultBaseURL
	}
	if resolved == decider.DefaultBaseURL && strings.TrimSpace(apiKey) == "" {
		return nil
	}
	return decider.NewHTTPClient(decider.HTTPConfig{
		BaseURL:         baseURL,
		APIKey:          apiKey,
		Model:           model,
		EnableWebGround: webGround,
		Store:           st,
		Budget: decider.BudgetPolicy{
			MaxCallsPerHour: maxHr,
			MaxCallsPerDay:  maxDay,
			MaxUSDPerDay:    maxUSD,
			PricePer1MInput: decider.DefaultPricePer1MInput,
		},
	})
}

func buildAgentAPIClient(st store.Store, apiKey string, zdr bool, ignorePaths []string) *agentapi.Client {
	if strings.TrimSpace(apiKey) == "" {
		return nil
	}
	return agentapi.NewClient(agentapi.Config{
		BaseURL:     os.Getenv("NIGHTJAR_AGENT_API_URL"),
		APIKey:      apiKey,
		ZDRMode:     zdr,
		Store:       st,
		IgnorePaths: ignorePaths,
	})
}

// wireTriageExecStore installs the persistent per-day exec counter on a
// triage runner that supports it (e.g. *triage.MuseRunner.SetExecStore),
// when the store implements triage.ExecCounterStore. Nil-safe no-op otherwise.
func wireTriageExecStore(runner triage.Runner, st store.Store) {
	if runner == nil || st == nil {
		return
	}
	ecs, ok := any(st).(triage.ExecCounterStore)
	if !ok {
		return
	}
	if tiered, ok := runner.(interface {
		Tiers() (triage.Runner, triage.Runner)
	}); ok {
		l2, l3 := tiered.Tiers()
		wireTriageExecStore(l2, st)
		wireTriageExecStore(l3, st)
		return
	}
	setter, ok := runner.(interface{ SetExecStore(triage.ExecCounterStore) })
	if !ok {
		return
	}
	setter.SetExecStore(ecs)
}

// checkCockpitAddr gates non-loopback Cockpit binds (NJ-RT-26): the
// Cockpit has no LAN auth, so binding a non-loopback host requires the
// explicit --allow-non-loopback opt-in. Empty host (":7744"), localhost,
// and loopback IPs are always fine; default behaviour is unchanged.
func checkCockpitAddr(addr string, allowNonLoopback bool) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if host == "" || strings.EqualFold(host, "localhost") {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	if !allowNonLoopback {
		return fmt.Errorf("refusing to bind non-loopback address %q without --allow-non-loopback (Cockpit has no LAN auth)", addr)
	}
	fmt.Fprintf(os.Stderr, "warning: binding Cockpit to non-loopback address %q without LAN auth (--allow-non-loopback)\n", addr)
	return nil
}

// bindCockpitListener binds addr synchronously, retrying bind failures
// (notably EADDRINUSE) with exponential backoff from 5s capped at 5m and
// logging once per retry run. It never returns a bind error: the only
// error path is ctx cancellation, so a busy port keeps the process alive
// until the port frees or shutdown is signalled.
func bindCockpitListener(ctx context.Context, addr string) (net.Listener, error) {
	backoff := 5 * time.Second
	logged := false
	for {
		ln, err := net.Listen("tcp", addr)
		if err == nil {
			return ln, nil
		}
		if !logged {
			fmt.Fprintf(os.Stderr, "cockpit port busy, retrying: %v\n", err)
			logged = true
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		backoff *= 2
		if backoff > 5*time.Minute {
			backoff = 5 * time.Minute
		}
	}
}

func normalizeTriageMode(mode string) string {
	return strings.ToLower(strings.TrimSpace(mode))
}

func effectiveTriageMode(triageMode, tierMode string) string {
	if strings.TrimSpace(tierMode) != "" {
		return tierMode
	}
	return triageMode
}

// triageModeExpectsAgentAPI reports whether a triage mode directly
// consumes the Perplexity Agent API client. "auto" is deliberately
// excluded: auto prefers a local muse binary and only falls back to an
// already-configured Agent API client, so it must not by itself drive
// ExpectAgentAPI / RebuildClients polling in watch.
func triageModeExpectsAgentAPI(mode string) bool {
	switch normalizeTriageMode(mode) {
	case "perplexity-agent", "agent-api":
		return true
	default:
		return false
	}
}

// resolveTriageHTTPConfig builds the OpenAI-compatible triage config from
// CLI/env values. apiKeyEnvName is the NAME of the environment variable
// holding the API key (never the key itself); the key is read from that
// variable here, at runner build time. Under offline (offline=true:
// NIGHTJAR_ZDR or --triage-offline / NIGHTJAR_TRIAGE_OFFLINE) Offline is
// forced on so the openai-compat constructor rejects non-loopback
// endpoints.
func resolveTriageHTTPConfig(baseURL, apiKeyEnvName, l2Model, l3Model string, offline bool) triage.OpenAICompatConfig {
	cfg := triage.OpenAICompatConfig{
		BaseURL: strings.TrimSpace(baseURL),
		ModelL2: l2Model,
		ModelL3: l3Model,
		Offline: offline,
	}
	if name := strings.TrimSpace(apiKeyEnvName); name != "" {
		cfg.APIKey = os.Getenv(name)
	}
	return cfg
}

func buildTierRunner(mode, l2Model, l3Model string, agentCli *agentapi.Client, httpCfg triage.OpenAICompatConfig, offline bool) (triage.Runner, error) {
	switch normalizeTriageMode(mode) {
	case "auto":
		if bin, err := exec.LookPath("muse"); err == nil && bin != "" {
			return triage.NewMuseRunner(triage.MuseConfig{Binary: bin, L2Model: l2Model, L3Model: l3Model}), nil
		}
		if agentCli != nil && agentCli.IsConfigured() {
			return triage.NewAgentAPIRunner(agentCli), nil
		}
		return nil, nil
	case "muse":
		return triage.NewMuseRunner(triage.MuseConfig{L2Model: l2Model, L3Model: l3Model}), nil
	case "omp":
		return &triage.OMPRunner{L2Model: l2Model, L3Model: l3Model}, nil
	case "perplexity-agent", "agent-api":
		if agentCli == nil {
			return nil, nil
		}
		return triage.NewAgentAPIRunner(agentCli), nil
	case "openai-compat":
		cfg := httpCfg
		if offline {
			cfg.Offline = true
		}
		if strings.TrimSpace(cfg.ModelL2) == "" {
			cfg.ModelL2 = l2Model
		}
		if strings.TrimSpace(cfg.ModelL3) == "" {
			cfg.ModelL3 = l3Model
		}
		runner, err := triage.NewOpenAICompatRunner(cfg)
		if err != nil {
			return nil, fmt.Errorf("build openai-compat triage runner: %w", err)
		}
		return runner, nil
	case "off":
		return nil, nil
	default:
		return nil, nil
	}
}

func buildTriageRunner(mode, l2Model, l3Model string, agentCli *agentapi.Client, offline bool) triage.Runner {
	runner, err := buildTierRunner(mode, l2Model, l3Model, agentCli, triage.OpenAICompatConfig{}, offline)
	if err != nil {
		return nil
	}
	return runner
}

// buildTieredTriageRunner builds the L2 and L3 triage runners independently:
// each tier uses its per-tier provider flag when set, otherwise the shared
// --triage mode. It returns nil (no runner) when both tiers resolve to nil.
func buildTieredTriageRunner(triageMode, l2Mode, l3Mode, l2Model, l3Model string, agentCli *agentapi.Client, httpCfg triage.OpenAICompatConfig, offline bool) (triage.Runner, error) {
	effL2 := effectiveTriageMode(triageMode, l2Mode)
	effL3 := effectiveTriageMode(triageMode, l3Mode)
	if normalizeTriageMode(effL2) == normalizeTriageMode(effL3) {
		runner, err := buildTierRunner(effL2, l2Model, l3Model, agentCli, httpCfg, offline)
		if err != nil {
			return nil, err
		}
		if runner == nil {
			return nil, nil
		}
		return triage.NewTieredRunner(runner, runner), nil
	}
	l2Runner, err := buildTierRunner(effL2, l2Model, l3Model, agentCli, httpCfg, offline)
	if err != nil {
		return nil, err
	}
	l3Runner, err := buildTierRunner(effL3, l2Model, l3Model, agentCli, httpCfg, offline)
	if err != nil {
		return nil, err
	}
	if l2Runner == nil && l3Runner == nil {
		return nil, nil
	}
	return triage.NewTieredRunner(l2Runner, l3Runner), nil
}

func splitCSV(v string) []string {
	if strings.TrimSpace(v) == "" {
		return nil
	}
	parts := strings.Split(v, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if s := strings.TrimSpace(p); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// hookManagedPaths filters cfgs to hook-managed install targets only:
// paths containing "hook" (case-insensitive) or whose basename contains
// "settings" (numbat hook install targets agent settings/hook configs).
// MAKI bridge/config files are deliberately excluded: Numbat's hook refresh
// never writes MAKI files, and a broad "maki" substring would wrongly
// rebaseline unrelated paths such as /Users/makiko/... MAKI files remain
// SHA-256 tamper-watched via appendWatchCandidates; they are simply not
// rebaselined by a hook refresh. RebaselinePaths must be scoped to these
// so a hook refresh never silently re-baselines unrelated files.
func hookManagedPaths(cfgs []string) []string {
	var out []string
	for _, p := range cfgs {
		lower := strings.ToLower(p)
		base := strings.ToLower(filepath.Base(p))
		if strings.Contains(lower, "hook") || strings.Contains(base, "settings") {
			out = append(out, p)
		}
	}
	return out
}

// appendWatchCandidates appends known project/home config candidates that
// may be absent at startup (the TamperMonitor baselines absent files as
// "" so later creation is detected) when not already present in cfgs.
func appendWatchCandidates(cfgs []string, home, repo string) []string {
	if repo == "" {
		repo = "."
	}
	if home == "" {
		home, _ = os.UserHomeDir()
	}
	candidates := []string{
		filepath.Join(repo, ".mcp.json"),
		filepath.Join(repo, "CLAUDE.md"),
		filepath.Join(repo, "AGENTS.md"),
		filepath.Join(repo, ".maki", "init.lua"),
		filepath.Join(repo, ".maki", "permissions.toml"),
		filepath.Join(repo, ".maki", "mcp.toml"),
	}
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".claude", "settings.json"),
			filepath.Join(home, ".codex", "config.toml"),
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".config", "maki", "init.lua"),
			filepath.Join(home, ".config", "maki", "plugin.toml"),
			filepath.Join(home, ".config", "maki", "permissions.toml"),
			filepath.Join(home, ".config", "maki", "mcp.toml"),
		)
	}
	seen := make(map[string]bool, len(cfgs)+len(candidates))
	for _, c := range cfgs {
		seen[c] = true
	}
	for _, c := range candidates {
		if !seen[c] {
			seen[c] = true
			cfgs = append(cfgs, c)
		}
	}
	return cfgs
}

// acquireSingleInstanceLock takes a non-blocking exclusive flock on
// <dbDir>/nightjar.lock so only one `watch`/`up` process runs per database
// directory. The returned file must be kept open for the process lifetime;
// closing it (process exit or the deferred close) releases the lock.
func acquireSingleInstanceLock(dbPath string) (*os.File, error) {
	if dbPath == "" || dbPath == ":memory:" {
		return nil, nil
	}
	dir := filepath.Dir(dbPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create db directory %s for lock: %w", dir, err)
	}
	if dir != "" && dir != "." {
		// Tighten a pre-existing (e.g. 0755) directory to private.
		if err := os.Chmod(dir, 0o700); err != nil {
			return nil, fmt.Errorf("chmod db directory %s for lock: %w", dir, err)
		}
	}
	lockPath := filepath.Join(dir, "nightjar.lock")
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open single-instance lock %s: %w", lockPath, err)
	}
	if err := tryLockFile(f); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("another nightjar watch instance is already running (lock held: %s): %w", lockPath, err)
	}
	if err := os.Chmod(lockPath, 0o600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("chmod single-instance lock %s: %w", lockPath, err)
	}
	return f, nil
}

// triageDefaultFromConfig resolves the --triage flag default: config.yaml's
// triage wins when set, otherwise triage is off. An explicit CLI --triage
// always overrides because flag defaults only seed the initial value.
func triageDefaultFromConfig(cfg UserConfig) string {
	if v := strings.TrimSpace(cfg.Triage); v != "" {
		return v
	}
	return "off"
}

// stringDefaultFromConfig returns v when non-empty, else fallback.
func stringDefaultFromConfig(v, fallback string) string {
	if strings.TrimSpace(v) != "" {
		return v
	}
	return fallback
}

// userConfigBool returns *p when the config key was set (non-nil, even
// explicitly false), else fallback.
func userConfigBool(p *bool, fallback bool) bool {
	if p != nil {
		return *p
	}
	return fallback
}

// ignorePathsDefaultFromConfig resolves the --ignore-paths flag default:
// the environment wins, then config.yaml ignore_paths, else empty.
func ignorePathsDefaultFromConfig(cfg UserConfig, envDefault string) string {
	if strings.TrimSpace(envDefault) != "" {
		return envDefault
	}
	if len(cfg.IgnorePaths) > 0 {
		return strings.Join(cfg.IgnorePaths, ",")
	}
	return ""
}

// cmdInit writes ~/.nightjar/config.yaml (0600) from flags. It never
// prompts (--non-interactive is accepted for scripted use) and never
// stores raw API keys: only the name of the env var holding a triage key.
func cmdInit(args []string) error {
	defPath, err := DefaultConfigPath()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPath := fs.String("config", defPath, "Path to config.yaml to write (default ~/.nightjar/config.yaml)")
	_ = fs.Bool("non-interactive", false, "Accepted for scripted use; init never prompts")
	triageMode := fs.String("triage", "off", "Default triage mode: off | auto | muse | omp | perplexity-agent | openai-compat")
	l2Provider := fs.String("l2-provider", "", "L2 triage provider override: muse | omp | perplexity-agent | openai-compat | auto | off")
	l3Provider := fs.String("l3-provider", "", "L3 triage provider override: muse | omp | perplexity-agent | openai-compat | auto | off")
	l2Model := fs.String("l2-model", "", "L2 triage model ID (empty = built-in default)")
	l3Model := fs.String("l3-model", "", "L3 triage model ID (empty = built-in default)")
	triageBaseURL := fs.String("triage-base-url", "", "OpenAI-compatible triage base URL (openai-compat provider)")
	triageAPIKeyEnv := fs.String("triage-api-key-env", "", "Name of the environment variable holding the triage API key (never the key itself)")
	ignoreCSV := fs.String("ignore-paths", "", "Comma-separated directories never sent to external APIs")
	zdr := fs.Bool("zdr", false, "Zero Data Retention mode")
	notify := fs.Bool("notify", true, "Show macOS desktop notifications on alerts")
	triageOffline := fs.Bool("triage-offline", false, "Force openai-compat triage loopback-only/offline")
	addr := fs.String("addr", "127.0.0.1:7744", "Loopback Cockpit bind address")
	force := fs.Bool("force", false, "Overwrite an existing config.yaml")
	if err := fs.Parse(args); err != nil {
		return err
	}
	setFlags := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { setFlags[f.Name] = true })
	switch *triageMode {
	case "off", "auto", "muse", "omp", "perplexity-agent", "openai-compat":
	default:
		return fmt.Errorf("invalid --triage %q: must be one of off|auto|muse|omp|perplexity-agent|openai-compat", *triageMode)
	}
	cfg := UserConfig{
		Triage:          *triageMode,
		L2Provider:      *l2Provider,
		L3Provider:      *l3Provider,
		L2Model:         *l2Model,
		L3Model:         *l3Model,
		TriageBaseURL:   *triageBaseURL,
		TriageAPIKeyEnv: *triageAPIKeyEnv,
		IgnorePaths:     splitCSV(*ignoreCSV),
		Addr:            *addr,
	}
	// Only write boolean keys the user explicitly set; omitted keys stay
	// nil in config.yaml so env vars and built-in defaults (notify=true,
	// NIGHTJAR_TRIAGE_OFFLINE, NIGHTJAR_ZDR) keep working.
	if setFlags["zdr"] {
		cfg.ZDR = zdr
	}
	if setFlags["notify"] {
		cfg.Notify = notify
	}
	if setFlags["triage-offline"] {
		cfg.TriageOffline = triageOffline
	}
	if err := WriteUserConfig(*cfgPath, cfg, *force); err != nil {
		return err
	}
	fmt.Printf("Wrote %s (0600)\n", *cfgPath)
	fmt.Println("Next steps:")
	fmt.Println("  nightjar doctor   # verify Numbat, Gleaner, and API key setup")
	fmt.Println("  nightjar demo     # run the isolated offline demo")
	fmt.Println("  nightjar up       # start live protection")
	fmt.Println("  Set PERPLEXITY_API_KEY locally in your own shell or OS keychain — never paste raw API keys into config.yaml or chat.")
	return nil
}

func cmdWatch(args []string) error {
	defFile, defDB, defJSONL := defaultPaths()
	userCfg, err := loadDefaultUserConfig()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	filePath := fs.String("file", defFile, "Numbat NDJSON telemetry file to tail")
	dbPath := fs.String("db", defDB, "SQLite WAL database path")
	alertsPath := fs.String("alerts-jsonl", defJSONL, "Append alerts as JSONL to this path")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL (defaults to https://api.perplexity.ai when PERPLEXITY_API_KEY is set)")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding on supply-chain / novel-domain Guardian lenses")
	flaggedOnly := fs.Bool("flagged-only", false, "Only call Guardian when local hunts/Numbat rules fire (default false = liberal all-session scoring)")
	triageMode := fs.String("triage", triageDefaultFromConfig(userCfg), "Triage runner per tier: auto | muse | omp | perplexity-agent | openai-compat | off (default: config.yaml triage, else off)")
	l2Provider := fs.String("l2-provider", stringDefaultFromConfig(userCfg.L2Provider, ""), "L2 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l3Provider := fs.String("l3-provider", stringDefaultFromConfig(userCfg.L3Provider, ""), "L3 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l2Model := fs.String("l2-model", stringDefaultFromConfig(userCfg.L2Model, triage.DefaultL2Model), "L2 triage model ID")
	l3Model := fs.String("l3-model", stringDefaultFromConfig(userCfg.L3Model, triage.DefaultL3Model), "L3 escalation model ID")
	triageBaseURL := fs.String("triage-base-url", stringDefaultFromConfig(userCfg.TriageBaseURL, os.Getenv("NIGHTJAR_TRIAGE_BASE_URL")), "OpenAI-compatible triage base URL (openai-compat provider; defaults to NIGHTJAR_TRIAGE_BASE_URL)")
	triageAPIKeyEnv := fs.String("triage-api-key-env", stringDefaultFromConfig(userCfg.TriageAPIKeyEnv, os.Getenv("NIGHTJAR_TRIAGE_API_KEY_ENV")), "Name of environment variable holding the OpenAI-compatible triage API key (openai-compat provider)")
	triageOffline := fs.Bool("triage-offline", userConfigBool(userCfg.TriageOffline, triageOfflineFromEnv()), "Force openai-compat triage loopback-only/offline (default from NIGHTJAR_TRIAGE_OFFLINE)")
	ignoreCSV := fs.String("ignore-paths", ignorePathsDefaultFromConfig(userCfg, os.Getenv("NIGHTJAR_IGNORE_PATHS")), "Comma-separated directories never sent to external APIs")
	watchCfgCSV := fs.String("watch-configs", "", "Comma-separated hook/MCP config files to SHA-256 tamper-monitor (defaults to auto-discover across all 12 agent families)")
	notify := fs.Bool("notify", userConfigBool(userCfg.Notify, true), "Show macOS desktop notifications on alerts")
	pollMS := fs.Int("poll-ms", 1000, "File poll interval in milliseconds")
	defBudget := decider.DefaultBudgetPolicy()
	maxHr := fs.Int("max-calls-hour", defBudget.MaxCallsPerHour, "Guardian API max calls per hour")
	maxDay := fs.Int("max-calls-day", defBudget.MaxCallsPerDay, "Guardian API max calls per day")
	maxUSD := fs.Float64("max-usd-day", defBudget.MaxUSDPerDay, "Guardian API max estimated USD spend per day")
	validateSchema := fs.Bool("validate-schema", false, "Validate every line against vendored Numbat 0.5.0 schema")
	enableCockpit := fs.Bool("cockpit", false, "Also serve the embedded loopback Cockpit UI + SSE API")
	cockpitAddr := fs.String("cockpit-addr", stringDefaultFromConfig(userCfg.Addr, "127.0.0.1:7744"), "Loopback address for the embedded Cockpit server")
	// NJ-RT-26: cmdUp forwards to cmdWatch, so this flag covers `nightjar up` too.
	allowNonLoopbackWatch := fs.Bool("allow-non-loopback", false, "Allow binding Cockpit to a non-loopback address (no LAN auth; explicit opt-in)")
	openBrowser := fs.Bool("open", false, "Automatically open the Cockpit URL in the default browser")
	repoRoot := fs.String("repo", ".", "Repository root (for custom Numbat YAML rules & purple-team harness)")
	autoUpdateMode := fs.String("auto-update", defaultAutoUpdateMode(), "Toolchain auto-update policy for Numbat+Gleaner: check | auto | off")
	updateInterval := fs.String("update-interval", "24h", "Background Numbat+Gleaner update check interval (e.g. 24h, 6h)")
	updateInstallDir := fs.String("install-dir", "", "Optional directory for managed Numbat+Gleaner binaries (defaults to writable existing dir or ~/.nightjar/bin)")
	refreshHooks := fs.Bool("refresh-hooks", false, "Automatically run `numbat hook install` and re-baseline TamperMonitor after upgrading Numbat")
	// Native MAKI ingestion (no upstream Numbat support required): the at-rest
	// session tailer + Lua-bridge spool poller fan in with the Numbat file
	// source by default. cmdUp forwards to cmdWatch, so this covers it too.
	makiEnabled := fs.Bool("maki", true, "also ingest MAKI session logs and Nightjar MAKI bridge spool")
	makiSpool := fs.String("maki-spool", "", "path to Nightjar MAKI bridge NDJSON spool (default ~/.nightjar/maki-events.ndjson)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	parsedUpdMode, err := updater.ParseMode(*autoUpdateMode)
	if err != nil {
		return err
	}
	parsedUpdInterval, err := updater.ParseInterval(*updateInterval)
	if err != nil {
		return err
	}

	lockFile, err := acquireSingleInstanceLock(*dbPath)
	if err != nil {
		return err // main() prints it to stderr and exits 1
	}
	if lockFile != nil {
		defer lockFile.Close() // releases the flock; held for process lifetime
	}

	// Store-open, agent-config discovery/tamper-baseline hashing, and
	// API-key resolution are independent (discovery stats+hashes every
	// watched config and the keychain lookup can block for seconds), so
	// run them concurrently. Error precedence is unchanged: store-open,
	// then file-source, then tamper monitor.
	var (
		st     *store.SQLiteStore
		stErr  error
		cfgs   []string
		tm     *hunt.TamperMonitor
		tmErr  error
		apiKey string
	)
	var startupWG sync.WaitGroup
	startupWG.Add(3)
	go func() {
		defer startupWG.Done()
		st, stErr = store.OpenSQLite(*dbPath)
	}()
	go func() {
		defer startupWG.Done()
		cfgs = splitCSV(*watchCfgCSV)
		if len(cfgs) == 0 {
			home, _ := os.UserHomeDir()
			_, cfgs = agents.DiscoverInstalled(home, *repoRoot)
			cfgs = appendWatchCandidates(cfgs, home, *repoRoot)
		}
		if len(cfgs) > 0 {
			tm, tmErr = hunt.NewTamperMonitor(cfgs)
		}
	}()
	go func() {
		defer startupWG.Done()
		apiKey = agentapi.ResolveAPIKey()
	}()
	startupWG.Wait()
	if stErr != nil {
		return stErr
	}
	defer st.Close()

	src, err := hunt.NewNDJSONFileSource(hunt.FileSourceOptions{
		Path:           *filePath,
		ValidateSchema: *validateSchema,
	})
	if err != nil {
		return err
	}
	// Fan in the native MAKI source (at-rest session JSONL tailer + Lua
	// bridge spool) alongside the Numbat file source, unless disabled or
	// the user explicitly pointed --file at the MAKI spool itself (which
	// would otherwise double-tail the same NDJSON file).
	var ingestSrc hunt.IngestSource = src
	if *makiEnabled {
		home, _ := os.UserHomeDir()
		spoolPath := *makiSpool
		if spoolPath == "" {
			spoolPath = maki.DefaultSpoolPath(home)
		}
		if filepath.Clean(spoolPath) != filepath.Clean(*filePath) {
			makiSrc := maki.NewSource(maki.SourceOptions{HomeDir: home, SpoolPath: spoolPath})
			ingestSrc = hunt.NewMultiSource(src, makiSrc)
		}
	}
	if tmErr != nil {
		return tmErr
	}
	zdrMode := os.Getenv("NIGHTJAR_ZDR") == "1" || os.Getenv("NIGHTJAR_ZDR") == "true" || userConfigBool(userCfg.ZDR, false)
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	var (
		dec     decider.Client
		gateCli cockpit.GateEvaluator
	)
	if httpDec := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, *maxHr, *maxDay, *maxUSD); httpDec != nil {
		dec = httpDec
		gateCli = httpDec
	}
	agentCli := buildAgentAPIClient(st, apiKey, zdrMode, splitCSV(*ignoreCSV))
	offline := zdrMode || *triageOffline
	triageHTTPCfg := resolveTriageHTTPConfig(*triageBaseURL, *triageAPIKeyEnv, *l2Model, *l3Model, offline)
	tri, err := buildTieredTriageRunner(*triageMode, *l2Provider, *l3Provider, *l2Model, *l3Model, agentCli, triageHTTPCfg, offline)
	if err != nil {
		return err
	}
	wireTriageExecStore(tri, st)
	sinks := []sink.AlertSink{
		&sink.SQLiteSink{Store: st},
		&sink.JSONLSink{Path: *alertsPath},
		&sink.MacOSNotifySink{Enabled: *notify},
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Derived cancellable context: a fatal cockpit serve fault (never a
	// bind conflict, which retries forever below) cancels the whole run
	// so cmdWatch returns the cockpit error and exits non-zero (launchd
	// KeepAlive can then restart us) instead of running headless.
	ctx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()
	cockpitErrCh := make(chan error, 1)

	var onHooksRefreshed func() error
	if tm != nil {
		hookFiles := hookManagedPaths(cfgs)
		onHooksRefreshed = func() error {
			_, err := tm.RebaselinePaths(context.Background(), st, hookFiles)
			return err
		}
	}
	updMgr := updater.NewManager(updater.Policy{
		Mode:               parsedUpdMode,
		Interval:           parsedUpdInterval,
		InstallDir:         *updateInstallDir,
		RefreshNumbatHooks: *refreshHooks,
		Store:              st,
		OnHooksRefreshed:   onHooksRefreshed,
	})

	var ckServer *cockpit.Server
	if *enableCockpit {
		home, _ := os.UserHomeDir()
		tiSvc := threatintel.NewService(threatintel.LoadConfigFromDefault(home), st)
		ck, err := cockpit.New(cockpit.Config{
			Store:            st,
			Gate:             gateCli,
			AgentAPI:         agentCli,
			Triage:           tri,
			ThreatIntel:      tiSvc,
			Updater:          updMgr,
			Budget:           decider.BudgetPolicy{MaxCallsPerHour: *maxHr, MaxCallsPerDay: *maxDay, MaxUSDPerDay: *maxUSD, PricePer1MInput: decider.DefaultPricePer1MInput},
			IgnorePaths:      splitCSV(*ignoreCSV),
			WatchedConfigs:   cfgs,
			HomeDir:          home,
			RepoRoot:         *repoRoot,
			ScoreAllSessions: !*flaggedOnly,
			WebGrounding:     *webGround,
			ZDRMode:          zdrMode,
		})
		if err != nil {
			return err
		}
		ckServer = ck
		sinks = append(sinks, ck.AlertSink())
		if err := checkCockpitAddr(*cockpitAddr, *allowNonLoopbackWatch); err != nil {
			return err
		}
		// Bind synchronously BEFORE the engine Watch starts, retrying a
		// busy port with backoff instead of exiting, so a stale listener
		// cannot kill the watcher; when the port frees we serve on the
		// pre-bound listener (cockpit.Server.Handler is the seam, since
		// ListenAndServe does not accept a pre-bound listener).
		ln, bindErr := bindCockpitListener(ctx, *cockpitAddr)
		if bindErr != nil {
			return nil // shutdown signalled while waiting for the port
		}
		srv := &http.Server{Handler: ck.Handler(), ReadHeaderTimeout: 10 * time.Second}
		cockpitDone := make(chan struct{})
		go func() {
			defer close(cockpitDone)
			go func() {
				<-ctx.Done()
				shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer shutCancel()
				_ = srv.Shutdown(shutCtx)
			}()
			serveErr := srv.Serve(ln)
			// Shutdown-driven errors are not faults: if the run context
			// is cancelled, Serve/Shutdown results are ignored so a clean
			// SIGTERM exits 0 with no fatal log.
			if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && ctx.Err() == nil {
				fmt.Fprintf(os.Stderr, "cockpit server error: %v\n", serveErr)
				cockpitErrCh <- serveErr
				cancelRun()
			}
		}()
		// Registered after `defer st.Close()`, so LIFO order runs this
		// first at return: cancel the run and wait for the cockpit
		// goroutine to finish before the deferred store Close runs.
		defer func() {
			cancelRun()
			<-cockpitDone
		}()
		fmt.Printf("nightjar cockpit listening at http://%s\n", *cockpitAddr)
		if *openBrowser {
			openLocalURL("http://" + *cockpitAddr)
		}
		// Offline historical re-triage in the background (0ms added
		// startup latency): re-evaluate stored open alerts under current
		// rules with a 45s-capped context derived from the watch context.
		// The deferred join here is registered after defer st.Close(), so
		// LIFO order runs it first at return: the goroutine cancels and
		// finishes (retriage checks ctx.Err() per alert, and never
		// touches st after cancellation) before the store closes.
		retriCtx, cancelRetri := context.WithTimeout(ctx, 45*time.Second)
		retriDone := make(chan struct{})
		go func() {
			defer close(retriDone)
			defer cancelRetri()
			res, rerr := engine.RetriageStoredOpenAlerts(retriCtx, st, 2000, true)
			if rerr != nil {
				if retriCtx.Err() == nil {
					fmt.Fprintf(os.Stderr, "retriage: %v\n", rerr)
				}
				return
			}
			fmt.Printf("retriage: scanned=%d benign=%d auto_resolved=%d updated=%d left_open=%d human_locked=%d\n",
				res.Scanned, res.Benign, res.AutoResolved, res.Updated, res.LeftOpen, res.HumanLocked)
			ck.Broadcast("overview", nil)
		}()
		defer func() {
			cancelRetri()
			<-retriDone
		}()
	}

	updMgr.StartLoop(ctx, func(rep updater.Report) {
		if ckServer != nil {
			ckServer.Broadcast("updates", rep)
		}
		if rep.UpdatesAvailable > 0 {
			fmt.Printf("[%s] toolchain auto-update (%s): %d update(s) available — run `nightjar update` or click Update in Cockpit\n",
				time.Now().Format(time.Kitchen), rep.Mode, rep.UpdatesAvailable)
		}
	})

	ms := &sink.MultiSink{Sinks: sinks}

	pipe, err := engine.New(engine.Config{
		Store:            st,
		Source:           ingestSrc,
		Decider:          dec,
		AgentAPI:         agentCli,
		Triage:           tri,
		Sink:             ms,
		Tamper:           tm,
		IgnorePaths:      splitCSV(*ignoreCSV),
		ScoreAllSessions: !*flaggedOnly,
		TriageCooldown:   2 * time.Minute,
		// Periodic nil-client rebuild (engine throttles to once/60s after
		// the previous attempt returns): picks up a Perplexity key added to
		// env/keychain after startup without a restart (agentapi re-checks
		// the keychain after its 45s negative TTL; worst-case recovery
		// ~60s rebuild cadence + 45s TTL = ~105s). Expected-client gating:
		// the decider counts as expected only when its URL resolves to
		// the default remote API (retryable empty-key case); a keyless
		// local decider URL builds non-nil above so it never loops.
		// AgentAPI counts as expected when a key already configured it or
		// the triage mode actually consumes the Agent API; in plain muse
		// mode with no key it is intentionally nil and is not rebuilt.
		ExpectDecider: func() bool {
			resolved := strings.TrimRight(strings.TrimSpace(url), "/")
			return resolved == decider.DefaultBaseURL
		}(),
		ExpectAgentAPI:   agentCli != nil || triageModeExpectsAgentAPI(effectiveTriageMode(*triageMode, *l2Provider)) || triageModeExpectsAgentAPI(effectiveTriageMode(*triageMode, *l3Provider)),
		RebuildExpectSet: true,
		RebuildClients: func() (decider.Client, *agentapi.Client) {
			key := agentapi.ResolveAPIKey()
			u := *deciderURL
			if u == "" && key != "" {
				u = decider.DefaultBaseURL
			}
			var dc decider.Client
			if httpDec := buildDeciderClient(st, u, key, *deciderModel, *webGround, *maxHr, *maxDay, *maxUSD); httpDec != nil {
				dc = httpDec
			}
			return dc, buildAgentAPIClient(st, key, zdrMode, splitCSV(*ignoreCSV))
		},
		Logf: func(format string, a ...any) {
			fmt.Printf("[%s] "+format+"\n", append([]any{time.Now().Format(time.Kitchen)}, a...)...)
		},
	})
	if err != nil {
		return err
	}

	// The Cockpit server was built before the pipeline (its AlertSink is
	// one of the pipeline sinks), so wire the pipeline in now that it
	// exists; cmdUp reaches this same path via cmdWatch.
	if ckServer != nil {
		ckServer.SetBackfiller(pipe)
	}
	fmt.Printf("nightjar watching %s (db=%s, decider=%v, score_all=%v, tamper_files=%d, triage=%s, auto_update=%s)\n",
		*filePath, *dbPath, dec != nil, !*flaggedOnly, len(cfgs), *triageMode, parsedUpdMode)
	err = pipe.Watch(ctx, time.Duration(*pollMS)*time.Millisecond, func(rs engine.RunStats, pollErr error) {
		if pollErr != nil {
			fmt.Fprintf(os.Stderr, "[%s] poll error: %v\n", time.Now().Format(time.Kitchen), pollErr)
			return
		}
		if rs.Ingest.InsertedEvents > 0 || rs.AlertsEmitted > 0 || rs.TamperDetected > 0 {
			fmt.Printf("[%s] events=+%d sessions=%d alerts=%d disagreements=%d tamper=%d\n",
				time.Now().Format(time.Kitchen), rs.Ingest.InsertedEvents, rs.SessionsEvaluated,
				rs.AlertsEmitted, rs.Disagreements, rs.TamperDetected)
		}
	})
	// A cockpit fault cancels the run context; surface it as fatal (non-zero
	// exit) rather than treating it as a clean signal-driven shutdown. The
	// goroutine sends on the buffered channel before cancelling, so the error
	// is already available here.
	select {
	case cockErr := <-cockpitErrCh:
		return fmt.Errorf("cockpit server: %w", cockErr)
	default:
	}
	if err == context.Canceled {
		return nil
	}
	return err
}

func cmdScan(args []string) error {
	_, defDB, _ := defaultPaths()
	userCfg, err := loadDefaultUserConfig()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path (use :memory: for ephemeral scan)")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding on supply-chain lenses")
	scoreAll := fs.Bool("score-all", true, "Score all sessions liberally with Guardian when decider is configured")
	triageMode := fs.String("triage", triageDefaultFromConfig(userCfg), "Triage runner during scan: off | muse | omp | perplexity-agent | openai-compat | auto (default: config.yaml triage, else off)")
	l2Provider := fs.String("l2-provider", stringDefaultFromConfig(userCfg.L2Provider, ""), "L2 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l3Provider := fs.String("l3-provider", stringDefaultFromConfig(userCfg.L3Provider, ""), "L3 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l2Model := fs.String("l2-model", stringDefaultFromConfig(userCfg.L2Model, triage.DefaultL2Model), "L2 triage model ID (e.g. muse-ember-1.1 or muse-spark-1.3)")
	l3Model := fs.String("l3-model", stringDefaultFromConfig(userCfg.L3Model, triage.DefaultL3Model), "L3 escalation model ID (e.g. muse-wonder-1.0)")
	triageBaseURL := fs.String("triage-base-url", stringDefaultFromConfig(userCfg.TriageBaseURL, os.Getenv("NIGHTJAR_TRIAGE_BASE_URL")), "OpenAI-compatible triage base URL (openai-compat provider; defaults to NIGHTJAR_TRIAGE_BASE_URL)")
	triageAPIKeyEnv := fs.String("triage-api-key-env", stringDefaultFromConfig(userCfg.TriageAPIKeyEnv, os.Getenv("NIGHTJAR_TRIAGE_API_KEY_ENV")), "Name of environment variable holding the OpenAI-compatible triage API key (openai-compat provider)")
	triageOffline := fs.Bool("triage-offline", userConfigBool(userCfg.TriageOffline, triageOfflineFromEnv()), "Force openai-compat triage loopback-only/offline (default from NIGHTJAR_TRIAGE_OFFLINE)")
	ignoreCSV := fs.String("ignore-paths", ignorePathsDefaultFromConfig(userCfg, os.Getenv("NIGHTJAR_IGNORE_PATHS")), "Comma-separated directories never sent to external APIs")
	eventsOnly := fs.Bool("events-only", false, "Skip Numbat finding records (pure event hunting)")
	validateSchema := fs.Bool("validate-schema", false, "Validate records against vendored Numbat 0.5.0 schema")
	asJSON := fs.Bool("json", false, "Emit JSON summary")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nightjar scan [flags] <ndjson-file-or-dir>")
	}
	target := fs.Arg(0)

	var files []string
	fi, err := os.Stat(target)
	if err != nil {
		return err
	}
	if fi.IsDir() {
		err = filepath.WalkDir(target, func(p string, d os.DirEntry, werr error) error {
			if werr != nil {
				return werr
			}
			if !d.IsDir() && strings.HasSuffix(d.Name(), ".ndjson") {
				files = append(files, p)
			}
			return nil
		})
		if err != nil {
			return err
		}
	} else {
		files = []string{target}
	}

	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	apiKey := agentapi.ResolveAPIKey()
	zdrMode := os.Getenv("NIGHTJAR_ZDR") == "1" || os.Getenv("NIGHTJAR_ZDR") == "true" || userConfigBool(userCfg.ZDR, false)
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	var dec decider.Client
	if httpDec := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, 500, 5000, 10.0); httpDec != nil {
		dec = httpDec
	}
	agentCli := buildAgentAPIClient(st, apiKey, zdrMode, splitCSV(*ignoreCSV))
	offline := zdrMode || *triageOffline
	triageHTTPCfg := resolveTriageHTTPConfig(*triageBaseURL, *triageAPIKeyEnv, *l2Model, *l3Model, offline)
	tri, err := buildTieredTriageRunner(*triageMode, *l2Provider, *l3Provider, *l2Model, *l3Model, agentCli, triageHTTPCfg, offline)
	if err != nil {
		return err
	}
	wireTriageExecStore(tri, st)

	ctx := context.Background()
	totalEvents, totalAlerts := 0, 0
	for _, f := range files {
		src, err := hunt.NewNDJSONFileSource(hunt.FileSourceOptions{
			Path:             f,
			ValidateSchema:   *validateSchema,
			EventsOnly:       *eventsOnly,
			IgnoreCheckpoint: true,
		})
		if err != nil {
			return err
		}
		pipe, err := engine.New(engine.Config{
			Store:            st,
			Source:           src,
			Decider:          dec,
			AgentAPI:         agentCli,
			Triage:           tri,
			Sink:             &sink.SQLiteSink{Store: st},
			IgnorePaths:      splitCSV(*ignoreCSV),
			ScoreAllSessions: *scoreAll,
		})
		if err != nil {
			return err
		}
		rs, err := pipe.PollOnce(ctx)
		if err != nil {
			return err
		}
		totalEvents += rs.Ingest.InsertedEvents
		totalAlerts += rs.AlertsEmitted
	}

	cov, err := st.Coverage(ctx, time.Now().UTC())
	if err != nil {
		return err
	}
	alerts, err := st.ListAlerts(ctx, 50)
	if err != nil {
		return err
	}

	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(map[string]any{
			"files_scanned": len(files),
			"events_loaded": totalEvents,
			"alerts_count":  len(alerts),
			"coverage":      cov,
			"alerts":        alerts,
		})
	}
	fmt.Printf("Scanned %d file(s): %d events across %d sessions -> %d alert(s)\n",
		len(files), cov.TotalEvents, cov.TotalSessions, totalAlerts)
	for _, a := range alerts {
		fmt.Printf("  [%s] %s (%s) — %s\n", strings.ToUpper(a.Severity), a.SessionKey, a.Agent, a.Reason)
	}
	return nil
}

// cmdBackfill runs supplemental Guardian backfills for alerts left unscored
// (budget_exceeded / decider_error). Batch mode is a dry run by default and
// needs --execute to call Guardian live; with --alert-id a single alert is
// backfilled live (the explicit ID is the confirmation). Results print as
// JSON. The original alert rows are never mutated.
func cmdBackfill(args []string) error {
	_, defDB, _ := defaultPaths()
	userCfg, err := loadDefaultUserConfig()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("backfill", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding on supply-chain lenses")
	ignoreCSV := fs.String("ignore-paths", ignorePathsDefaultFromConfig(userCfg, os.Getenv("NIGHTJAR_IGNORE_PATHS")), "Comma-separated directories never sent to external APIs")
	alertID := fs.String("alert-id", "", "Backfill one alert by ID (runs live; explicitness is the confirmation)")
	limit := fs.Int("limit", 10, "Max alerts to backfill in batch mode (1-50)")
	dryRunFlag := fs.Bool("dry-run", false, "Batch mode: only estimate token cost, do not call Guardian (the batch default)")
	execute := fs.Bool("execute", false, "Batch mode: run live backfills instead of a dry run")
	force := fs.Bool("force", false, "Single-alert mode: re-backfill even when a supplemental review already exists")
	if err := fs.Parse(args); err != nil {
		return err
	}
	alertIDStr := strings.TrimSpace(*alertID)
	if *execute && *dryRunFlag {
		return fmt.Errorf("backfill: --dry-run and --execute are mutually exclusive")
	}
	if alertIDStr != "" && *dryRunFlag {
		return fmt.Errorf("backfill: --dry-run cannot be combined with --alert-id (single-alert backfill is live); omit --dry-run or use batch dry-run")
	}
	dryRun := *dryRunFlag
	if alertIDStr == "" && !dryRun {
		dryRun = !*execute
	}
	if alertIDStr == "" {
		if *limit >= 1 {
			if *limit > 50 {
				return fmt.Errorf("backfill: --limit must be between 1 and 50")
			}
		} else {
			return fmt.Errorf("backfill: --limit must be between 1 and 50")
		}
		if *force {
			return fmt.Errorf("backfill: --force requires --alert-id (batch backfill has no force mode)")
		}
	}

	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	ignorePaths := splitCSV(*ignoreCSV)
	// Merge ignore paths recorded through Cockpit feedback when present.
	if fps, ferr := st.ListIgnorePathFeedback(ctx); ferr == nil {
		for _, p := range fps {
			p = strings.TrimSpace(p)
			if p == "" || p == "." || p == "/" {
				continue
			}
			seen := false
			for _, e := range ignorePaths {
				if e == p {
					seen = true
					break
				}
			}
			if !seen {
				ignorePaths = append(ignorePaths, p)
			}
		}
	}

	// Only a live backfill (batch --execute or single-alert mode) needs a
	// Guardian decider; a batch dry run only lists candidates and estimates
	// cost, so it must succeed with no key/URL configured.
	live := alertIDStr != "" || !dryRun
	var decClient decider.Client
	if live {
		apiKey := agentapi.ResolveAPIKey()
		url := *deciderURL
		if url == "" && apiKey != "" {
			url = decider.DefaultBaseURL
		}
		defBudget := decider.DefaultBudgetPolicy()
		dec := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, defBudget.MaxCallsPerHour, defBudget.MaxCallsPerDay, defBudget.MaxUSDPerDay)
		if dec == nil {
			return fmt.Errorf("backfill requires a configured Guardian decider (set PERPLEXITY_API_KEY or --decider-url)")
		}
		decClient = dec
	}
	pipe, err := engine.New(engine.Config{
		Store:       st,
		Decider:     decClient,
		IgnorePaths: ignorePaths,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	if alertIDStr != "" {
		res, err := pipe.BackfillAlert(ctx, alertIDStr, ignorePaths, *force)
		if err != nil {
			return err
		}
		return enc.Encode(res)
	}
	results, err := pipe.BackfillBatch(ctx, ignorePaths, *limit, dryRun)
	if err != nil {
		return err
	}
	if results == nil {
		results = []engine.BackfillResult{}
	}
	return enc.Encode(map[string]any{"results": results})
}

func cmdGate(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	agentName := fs.String("agent", "unknown", "Agent invoking the pre-action gate")
	intent := fs.String("intent", "", "Trusted user prompt / intent")
	action := fs.String("action", "", "Proposed command, tool call, or file read")
	content := fs.String("content", "", "Untrusted payload to inspect (or pass '-' to read stdin)")
	imageCSV := fs.String("images", "", "Comma-separated base64 data:image/... URLs (max 8)")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories never sent to external APIs")
	dbPath := fs.String("db", defDB, "SQLite database path for Guardian usage/budget accounting")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding for package/domain verification")
	if err := fs.Parse(args); err != nil {
		return err
	}

	payload := *content
	if payload == "-" {
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, 256*1024))
		if err != nil {
			return err
		}
		payload = string(raw)
	}

	// Validate images before anything is forwarded: each entry must be a
	// base64 data:image URL of an allowed type with decodable payload.
	// splitCSV splits on commas, so rejoin continuation fragments (base64
	// never contains a comma) onto the preceding data: URL.
	var images []string
	for _, part := range splitCSV(*imageCSV) {
		if strings.HasPrefix(part, "data:image/") {
			images = append(images, part)
		} else if len(images) > 0 {
			images[len(images)-1] += "," + part
		} else {
			images = append(images, part)
		}
	}
	if len(images) > 8 {
		return fmt.Errorf("too many images: max 8")
	}
	for i, img := range images {
		header, data, ok := strings.Cut(img, ",")
		if !ok || !(header == "data:image/png;base64" || header == "data:image/jpeg;base64" || header == "data:image/gif;base64" || header == "data:image/webp;base64") {
			return fmt.Errorf("invalid image data URL at index %d", i)
		}
		if data == "" {
			return fmt.Errorf("invalid image data URL at index %d", i)
		}
		if _, err := base64.StdEncoding.DecodeString(data); err != nil {
			return fmt.Errorf("invalid image data URL at index %d", i)
		}
	}

	// Scrub intent/action/payload so secrets under ignored paths never leave.
	scrubber := redact.NewScrubber(splitCSV(*ignoreCSV))
	if scrubber.ShouldIgnore(*intent, *action, payload) {
		return json.NewEncoder(os.Stdout).Encode(decider.GateDecision{
			Action:           "ask",
			Reason:           "content touches operator-ignored path; not sent to Guardian",
			FailSafeFallback: true,
		})
	}
	scrubbedIntent, _ := scrubber.Text(*intent)
	scrubbedAction, _ := scrubber.Text(*action)
	scrubbedPayload, _ := scrubber.Text(payload)

	// Store-backed usage/budget + cache: fail safe to "ask" if unavailable.
	var st store.Store
	if strings.TrimSpace(*dbPath) != "" {
		opened, err := store.OpenSQLite(*dbPath)
		if err != nil {
			return json.NewEncoder(os.Stdout).Encode(decider.GateDecision{
				Action:           "ask",
				Reason:           "guardian store unavailable; failing safe to ask",
				FailSafeFallback: true,
			})
		}
		defer opened.Close()
		st = opened
	}

	apiKey := agentapi.ResolveAPIKey()
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	defBudget := decider.DefaultBudgetPolicy()
	client := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, defBudget.MaxCallsPerHour, defBudget.MaxCallsPerDay, defBudget.MaxUSDPerDay)
	if client == nil {
		// Fail safe to "ask" when no API key/endpoint is configured.
		return json.NewEncoder(os.Stdout).Encode(decider.GateDecision{
			Action:           "ask",
			Reason:           "guardian API not configured; failing safe to ask",
			FailSafeFallback: true,
		})
	}

	dec := client.EvaluateGate(context.Background(), decider.GateRequest{
		Agent:         agents.NormalizeAgentName(*agentName),
		TrustedIntent: scrubbedIntent,
		ActionSummary: scrubbedAction,
		Content:       scrubbedPayload,
		ImageDataURLs: images,
		WebGrounding:  *webGround,
	})
	return json.NewEncoder(os.Stdout).Encode(dec)
}

// boolEnv reports whether the named environment variable is exactly
// "1" or "true".
func boolEnv(name string) bool {
	v := os.Getenv(name)
	return v == "1" || v == "true"
}

// zdrFromEnv reports whether NIGHTJAR_ZDR enables Zero Data Retention:
// exactly "1" or "true", mirroring the watch/scan/cockpit logic.
func zdrFromEnv() bool {
	return boolEnv("NIGHTJAR_ZDR")
}

// triageOfflineFromEnv reports whether NIGHTJAR_TRIAGE_OFFLINE forces
// openai-compat triage offline (loopback-only): exactly "1" or "true".
func triageOfflineFromEnv() bool {
	return boolEnv("NIGHTJAR_TRIAGE_OFFLINE")
}

// gleanerAPIKey resolves the Perplexity API key only for live, non-ZDR
// Gleaner runs. Dry runs never resolve (and never print) a key, and ZDR
// orgs cannot use the Batch API, so no key is passed there either. The
// process environment is never mutated; the key is passed via options.
func gleanerAPIKey(dryRun, zdr bool) string {
	if dryRun || zdr {
		return ""
	}
	return agentapi.ResolveAPIKey()
}

// preferredToolBin returns ~/.nightjar/bin/<tool> (with .exe on Windows)
// when an executable file is present there, otherwise the bare tool name
// so the adapter falls back to PATH at exec time. Returning the bare name
// when absent keeps dry runs usable without the tool installed.
func preferredToolBin(tool string) string {
	name := tool
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidate := filepath.Join(home, ".nightjar", "bin", name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			if runtime.GOOS == "windows" || info.Mode().Perm()&0o111 != 0 {
				return candidate
			}
		}
	}
	return name
}

func cmdAudit(args []string) error {
	defFile, _, _ := defaultPaths()
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	input := fs.String("input", defFile, "Numbat NDJSON log to redact and audit via Gleaner Mode 3 batch")
	outDir := fs.String("out-dir", "", "Optional parent directory for a retained per-run export (default: unique private temp directory)")
	cfgPath := fs.String("config", "", "Gleaner task root or .gleaner/<task>/task.json (must be committed; default: checkout task verified against embedded copy (requires git checkout))")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories excluded before export")
	zdr := fs.Bool("zdr", zdrFromEnv(), "Set if your Perplexity org uses Zero Data Retention (blocks Batch API)")
	dryRun := fs.Bool("dry-run", false, "Export pre-redacted NDJSON and print exact Gleaner command without executing")
	statusOnly := fs.Bool("status", false, "Poll existing Gleaner batches for status without submitting new input")
	resumeOnly := fs.Bool("resume", false, "Collect completed Gleaner batches by replaying the retained redacted export from the submitting run (no new input is submitted)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *statusOnly && *resumeOnly {
		return fmt.Errorf("--status and --resume are mutually exclusive")
	}
	res, err := gleaner.RunBatchAudit(context.Background(), gleaner.BatchOptions{
		GleanerBin:   preferredToolBin("gleaner"),
		APIKey:       gleanerAPIKey(*dryRun, *zdr),
		SourceNDJSON: *input,
		OutputDir:    *outDir,
		ConfigPath:   *cfgPath,
		IgnorePaths:  splitCSV(*ignoreCSV),
		ZeroDataRet:  *zdr,
		DryRun:       *dryRun,
		StatusOnly:   *statusOnly,
		ResumeOnly:   *resumeOnly,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func cmdTune(args []string) error {
	defFile, _, _ := defaultPaths()
	fs := flag.NewFlagSet("tune", flag.ContinueOnError)
	input := fs.String("input", defFile, "Numbat NDJSON log for Mode 4 detector comparison")
	cfgPath := fs.String("config", "", "Gleaner task root or .gleaner/<task>/task.json (must be committed; default: checkout task verified against embedded copy (requires git checkout))")
	rulesDir := fs.String("rules-dir", "policy/rules", "Numbat YAML rules directory, passed to the Numbat comparator inside the cloned repo")
	canary := fs.String("canary", "report", "Canary mode: report | open-prs (open-prs replays approved existing PRs; it does not create PRs)")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories excluded before export")
	zdr := fs.Bool("zdr", zdrFromEnv(), "Refuse the Gleaner comparison under Zero Data Retention (Gleaner persists local task state)")
	dryRun := fs.Bool("dry-run", false, "Print exact Gleaner detector comparison command without executing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := gleaner.RunDetectorTune(context.Background(), gleaner.TuneOptions{
		GleanerBin:   preferredToolBin("gleaner"),
		NumbatBin:    preferredToolBin("numbat"),
		APIKey:       gleanerAPIKey(*dryRun, *zdr),
		SourceNDJSON: *input,
		ConfigPath:   *cfgPath,
		RulesDir:     *rulesDir,
		CanaryMode:   *canary,
		IgnorePaths:  splitCSV(*ignoreCSV),
		ZeroDataRet:  *zdr,
		DryRun:       *dryRun,
	})
	if err != nil {
		return err
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(res)
}

func cmdAgents(args []string) error {
	fs := flag.NewFlagSet("agents", flag.ContinueOnError)
	projectDir := fs.String("project", ".", "Project directory to scan for agent rules/MCP configs")
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	home, _ := os.UserHomeDir()
	profiles := agents.BuiltInProfiles()
	discovered, watchPaths := agents.DiscoverInstalled(home, *projectDir)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(map[string]any{
			"supported_profiles": profiles,
			"discovered":         discovered,
			"watch_paths":        watchPaths,
		})
	}
	fmt.Printf("Nightjar Supported AI Agents (%d built-in profiles)\n", len(profiles))
	for _, p := range profiles {
		fmt.Printf("  - %-16s %-32s [%s]\n", p.ID, p.DisplayName, p.Category)
	}
	fmt.Printf("\nDiscovered on this host (%d watchable config file(s)):\n", len(watchPaths))
	for _, d := range discovered {
		fmt.Printf("  * %s: %s\n", d.Profile.DisplayName, strings.Join(d.ExistingPaths, ", "))
	}
	return nil
}

// --- MAKI native support ---------------------------------------------------
// Upstream Numbat 0.3.0 has no MAKI agent (its source_agent enum is closed),
// so Nightjar ingests MAKI natively: a live Lua bridge appends spool NDJSON
// and an at-rest session JSONL tailer inserts directly via the store,
// bypassing ~/.numbat/records.ndjson entirely.

// makiStringListFlag collects a repeatable, comma-separated string flag
// (used for `nightjar maki scan --root`).
type makiStringListFlag []string

func (s *makiStringListFlag) String() string {
	if s == nil {
		return ""
	}
	return strings.Join(*s, ",")
}

func (s *makiStringListFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if part = strings.TrimSpace(part); part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

// expandMakiHomePath expands a leading "~" or "~/" against home.
func expandMakiHomePath(home, p string) string {
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, strings.TrimPrefix(p, "~/"))
	}
	return p
}

// resolveMakiHome returns the explicit --home (with ~ expanded) or the
// OS user home directory.
func resolveMakiHome(explicit string) (string, error) {
	if strings.TrimSpace(explicit) != "" {
		if strings.HasPrefix(explicit, "~") {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			return expandMakiHomePath(home, explicit), nil
		}
		return explicit, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("resolve home directory: %w", err)
	}
	return home, nil
}

func printMakiUsage() {
	fmt.Print(`Usage:
  nightjar maki install [--home DIR] [--json]    Install the live Lua bridge into ~/.config/maki
  nightjar maki status [--home DIR] [--json]     Show bridge, spool, and session-log status
  nightjar maki scan [--home DIR] [--db PATH] [--root DIR]... [--include-spool=false]
                                                   Import historical MAKI sessions (and spool) into SQLite
  nightjar maki uninstall [--home DIR] [--json]  Remove the live bridge (spool history preserved)
`)
}

func runMaki(args []string) error {
	if len(args) == 0 {
		printMakiUsage()
		return fmt.Errorf("usage: nightjar maki install|status|uninstall|scan ...")
	}
	switch args[0] {
	case "install":
		return cmdMakiInstall(args[1:])
	case "status":
		return cmdMakiStatus(args[1:])
	case "uninstall":
		return cmdMakiUninstall(args[1:])
	case "scan":
		return cmdMakiScan(args[1:])
	case "-h", "--help", "help":
		printMakiUsage()
		return nil
	default:
		printMakiUsage()
		return fmt.Errorf("unknown maki subcommand %q (want install, status, uninstall, or scan)", args[0])
	}
}

func makiNoPositional(fs *flag.FlagSet, sub string) error {
	if fs.NArg() > 0 {
		return fmt.Errorf("nightjar maki %s takes no arguments (got %q)", sub, fs.Arg(0))
	}
	return nil
}

func cmdMakiInstall(args []string) error {
	fs := flag.NewFlagSet("maki install", flag.ContinueOnError)
	homeFlag := fs.String("home", "", "Home directory containing .config/maki (default: OS user home)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := makiNoPositional(fs, "install"); err != nil {
		return err
	}
	home, err := resolveMakiHome(*homeFlag)
	if err != nil {
		return err
	}
	res, err := maki.InstallBridge(home)
	if err != nil {
		return err
	}
	if *asJSON {
		data, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Println("MAKI live bridge installed (monitor-only)")
	fmt.Printf("  Plugin          : %s\n", res.PluginPath)
	if res.PermissionsUpdated {
		fmt.Printf("  plugin.toml     : %s (permissions updated)\n", res.PluginTOMLPath)
	} else {
		fmt.Printf("  plugin.toml     : %s (permissions already granted)\n", res.PluginTOMLPath)
	}
	if res.InitBlockAdded {
		fmt.Printf("  init.lua block  : added to %s\n", res.InitLuaPath)
	} else {
		fmt.Printf("  init.lua block  : already present in %s\n", res.InitLuaPath)
	}
	fmt.Printf("  Spool           : %s\n", res.SpoolPath)
	for _, w := range res.Warnings {
		fmt.Printf("  Warning: %s\n", w)
	}
	fmt.Println("\nNext steps:")
	fmt.Println("  1. Run `/reload` inside MAKI (or restart MAKI) to load the bridge.")
	fmt.Println("  2. Start `nightjar watch` (or `nightjar up`) — MAKI live spool events and at-rest session logs are ingested automatically.")
	fmt.Println("  3. Check `nightjar maki status` any time; the bridge is monitor-only and never blocks or modifies MAKI tool calls.")
	return nil
}

func cmdMakiUninstall(args []string) error {
	fs := flag.NewFlagSet("maki uninstall", flag.ContinueOnError)
	homeFlag := fs.String("home", "", "Home directory containing .config/maki (default: OS user home)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := makiNoPositional(fs, "uninstall"); err != nil {
		return err
	}
	home, err := resolveMakiHome(*homeFlag)
	if err != nil {
		return err
	}
	if err := maki.UninstallBridge(home); err != nil {
		return err
	}
	st := maki.BridgeStatus(home)
	spoolPath := st.SpoolPath
	if spoolPath == "" {
		spoolPath = maki.DefaultSpoolPath(home)
	}
	if *asJSON {
		data, err := json.MarshalIndent(map[string]any{
			"home_dir":                    home,
			"plugin_path":                 st.PluginPath,
			"init_lua_path":               st.InitLuaPath,
			"spool_path":                  spoolPath,
			"spool_preserved":             true,
			"plugin_toml_restored":        true,
			"plugin_toml_pristine_backup": true,
			"bridge_installed":            st.PluginInstalled,
			"init_block_present":          st.InitBlockPresent,
		}, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Println("MAKI live bridge removed")
	fmt.Printf("  Plugin removed  : %s\n", st.PluginPath)
	fmt.Printf("  init.lua block  : removed from %s\n", st.InitLuaPath)
	fmt.Printf("  Spool preserved : %s (history kept; delete manually if unwanted)\n", spoolPath)
	fmt.Println("  plugin.toml     : original plugin.toml permissions were restored from pristine backup (or removed if install created it, leaving no elevated permissions behind).")
	fmt.Println("Restart MAKI (or run `/reload`) to unload the bridge. At-rest MAKI session logs are still imported by `nightjar watch` / `nightjar maki scan`.")
	return nil
}

func cmdMakiStatus(args []string) error {
	fs := flag.NewFlagSet("maki status", flag.ContinueOnError)
	homeFlag := fs.String("home", "", "Home directory containing .config/maki (default: OS user home)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := makiNoPositional(fs, "status"); err != nil {
		return err
	}
	home, err := resolveMakiHome(*homeFlag)
	if err != nil {
		return err
	}
	st := maki.BridgeStatus(home)
	if *asJSON {
		data, err := json.MarshalIndent(st, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Println("MAKI bridge status")
	fmt.Printf("agent: %s (%s)\n", maki.AgentID, maki.AgentDisplayName)
	fmt.Printf("plugin_installed: %v\n", st.PluginInstalled)
	fmt.Printf("init_block_present: %v\n", st.InitBlockPresent)
	fmt.Printf("plugin_toml_permissions: %v\n", st.PluginTOMLHasPermissions)
	fmt.Printf("plugin_path: %s\n", st.PluginPath)
	fmt.Printf("plugin_toml_path: %s\n", st.PluginTOMLPath)
	fmt.Printf("init_lua_path: %s\n", st.InitLuaPath)
	fmt.Printf("spool_path: %s\n", st.SpoolPath)
	fmt.Printf("spool_exists: %v\n", st.SpoolExists)
	fmt.Printf("spool_bytes: %d\n", st.SpoolBytes)
	fmt.Printf("session_roots: %s\n", strings.Join(st.SessionRoots, ", "))
	fmt.Printf("session_files: %d\n", st.SessionFiles)
	if !st.PluginInstalled {
		fmt.Println("Run 'nightjar maki install' to install the MAKI live bridge")
	}
	return nil
}

func cmdMakiScan(args []string) error {
	fs := flag.NewFlagSet("maki scan", flag.ContinueOnError)
	homeFlag := fs.String("home", "", "Home directory for default MAKI session roots, spool, and DB path (default: OS user home)")
	dbFlag := fs.String("db", "", "SQLite WAL database path (default: home/.nightjar/nightjar.db)")
	var roots makiStringListFlag
	fs.Var(&roots, "root", "MAKI session root directory to scan (repeatable; comma-separated list accepted; default: standard MAKI session roots under --home)")
	fs.Var(&roots, "roots", "Alias for --root")
	spoolFlag := fs.String("spool", "", "MAKI bridge spool NDJSON path (default: home/.nightjar/maki-events.ndjson)")
	includeSpool := fs.Bool("include-spool", true, "Also import the live bridge spool if present (default true; use --include-spool=false for session logs only)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}
	if err := makiNoPositional(fs, "scan"); err != nil {
		return err
	}
	home, err := resolveMakiHome(*homeFlag)
	if err != nil {
		return err
	}
	dbPath := filepath.Join(home, ".nightjar", "nightjar.db")
	if strings.TrimSpace(*dbFlag) != "" {
		dbPath = expandMakiHomePath(home, *dbFlag)
	}
	resolvedRoots := make([]string, 0, len(roots))
	for _, r := range roots {
		resolvedRoots = append(resolvedRoots, expandMakiHomePath(home, r))
	}
	if len(resolvedRoots) == 0 {
		resolvedRoots = maki.DefaultSessionRoots(home)
	}
	spoolPath := maki.DefaultSpoolPath(home)
	if strings.TrimSpace(*spoolFlag) != "" {
		spoolPath = expandMakiHomePath(home, *spoolFlag)
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	src := maki.NewSource(maki.SourceOptions{HomeDir: home, Roots: resolvedRoots, SpoolPath: spoolPath, DisableSpool: !*includeSpool})
	rep, err := src.Poll(ctx, st)
	if err != nil {
		return err
	}
	if *asJSON {
		data, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(data))
		return nil
	}
	fmt.Printf("MAKI scan complete (db=%s)\n", dbPath)
	fmt.Printf("  Session roots: %s\n", strings.Join(resolvedRoots, ", "))
	fmt.Printf("  Inserted events: %d\n", rep.InsertedEvents)
	fmt.Printf("  Deduplicated: %d\n", rep.Deduplicated)
	fmt.Printf("  Touched sessions: %d\n", len(rep.TouchedSessions))
	if len(rep.TouchedSessions) > 0 {
		fmt.Printf("  Sessions: %s\n", strings.Join(rep.TouchedSessions, ", "))
	}
	fmt.Println("Imported MAKI sessions are available in Cockpit immediately; run `nightjar watch` to evaluate hunts and Guardian scoring on them. `nightjar maki scan` itself performs no evaluation and works offline.")
	return nil
}

func printIOCUsage() {
	fmt.Print("Usage:\n  nightjar ioc status [--db PATH] [--json]\n  nightjar ioc check (ip|domain|url|hash) [--db PATH] [--json]\n")
}

func cmdIOC(args []string) error {
	if len(args) == 0 {
		printIOCUsage()
		return fmt.Errorf("usage: nightjar ioc status|check ...")
	}
	switch args[0] {
	case "status":
		return cmdIOCStatus(args[1:])
	case "check":
		return cmdIOCCheck(args[1:])
	case "-h", "--help", "help":
		printIOCUsage()
		return nil
	default:
		printIOCUsage()
		return fmt.Errorf("unknown ioc subcommand %q (want status or check)", args[0])
	}
}

func argAt(args []string, i int) string {
	if len(args) > i && i >= 0 {
		return args[i]
	}
	return ""
}

func parseIOCFlags(args []string) (dbPath string, asJSON bool, positional []string, help bool, err error) {
	_, defDB, _ := defaultPaths()
	dbPath = defDB
	skipNext := false
	for idx, tok := range args {
		if skipNext {
			skipNext = false
			continue
		}
		switch {
		case tok == "-h" || tok == "--help" || tok == "-help":
			help = true
		case tok == "--json" || tok == "-json":
			asJSON = true
		case tok == "--db" || tok == "-db":
			v := argAt(args, idx+1)
			if v == "" {
				return dbPath, asJSON, positional, help, fmt.Errorf("flag %s requires a value", tok)
			}
			dbPath = v
			skipNext = true
		case strings.HasPrefix(tok, "--db="):
			dbPath = strings.TrimPrefix(tok, "--db=")
		case strings.HasPrefix(tok, "-db="):
			dbPath = strings.TrimPrefix(tok, "-db=")
		case strings.HasPrefix(tok, "-") && tok != "-":
			return dbPath, asJSON, positional, help, fmt.Errorf("unknown flag %q", tok)
		default:
			positional = append(positional, tok)
		}
	}
	return dbPath, asJSON, positional, help, nil
}

func openIOCService(dbPath string) (*store.SQLiteStore, *threatintel.Service, error) {
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		return nil, nil, err
	}
	home, _ := os.UserHomeDir()
	svc := threatintel.NewService(threatintel.LoadConfigFromDefault(home), st)
	return st, svc, nil
}

func cmdIOCStatus(args []string) error {
	dbPath, asJSON, positional, help, err := parseIOCFlags(args)
	if err != nil {
		return err
	}
	if help {
		printIOCUsage()
		return nil
	}
	if len(positional) > 0 {
		return fmt.Errorf("nightjar ioc status takes no arguments (got %q)", positional[0])
	}
	st, svc, err := openIOCService(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	rep := svc.Status(context.Background())
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(rep)
	}
	fmt.Printf("IOC Threat Intel (%s)\n", dbPath)
	fmt.Printf("  Enabled: %v\n", rep.Enabled)
	fmt.Printf("  Cache: active=%d malicious=%d\n", rep.CacheActive, rep.CacheMalicious)
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PROVIDER\tTIER\tCONFIGURED\tKEY SOURCE / ENV VAR\tIOC TYPES\tROLE")
	for _, p := range rep.Providers {
		configured := "no"
		if p.Configured {
			configured = "yes"
		}
		keySrc := p.KeySource
		if keySrc == "" {
			keySrc = "not_configured"
		}
		if p.EnvVar != "" && !strings.Contains(keySrc, p.EnvVar) {
			keySrc = keySrc + " (" + p.EnvVar + ")"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", p.Name, p.Tier, configured, keySrc, strings.Join(p.IOCTypes, ","), p.Role)
	}
	return w.Flush()
}

func cmdIOCCheck(args []string) error {
	dbPath, asJSON, positional, help, err := parseIOCFlags(args)
	if err != nil {
		return err
	}
	if help {
		printIOCUsage()
		return nil
	}
	if len(positional) == 0 {
		printIOCUsage()
		return fmt.Errorf("usage: nightjar ioc check (ip|domain|url|hash) [--db PATH] [--json]")
	}
	if len(positional) > 1 {
		return fmt.Errorf("nightjar ioc check takes exactly one IOC argument (got %d)", len(positional))
	}
	raw := positional[0]
	ioc, ok := threatintel.ParseSingleIOC(raw)
	if !ok {
		return fmt.Errorf("could not parse %q as an IOC (expected IP address, domain, URL, or MD5/SHA1/SHA256 hash)", raw)
	}
	st, svc, err := openIOCService(dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep := svc.CheckIOC(ctx, ioc)
	// CLI-01: strip terminal escapes from every provider-derived string
	// before printing (defense in depth; providers already sanitize).
	rep.Summary = threatintel.SanitizeProviderText(rep.Summary)
	rep.IOC.Value = threatintel.SanitizeProviderText(rep.IOC.Value)
	for i := range rep.Providers {
		rep.Providers[i].Summary = threatintel.SanitizeProviderText(rep.Providers[i].Summary)
		rep.Providers[i].Error = threatintel.SanitizeProviderText(rep.Providers[i].Error)
		rep.Providers[i].Reference = threatintel.SanitizeProviderText(rep.Providers[i].Reference)
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(rep)
	}
	fmt.Printf("IOC: %s (%s)\n", rep.IOC.Value, rep.IOC.Type)
	if rep.IOC.URLRedacted {
		fmt.Println("Note: URL query/fragment stripped before lookup (privacy).")
	}
	fmt.Printf("Verdict: %s\n", rep.Verdict)
	if rep.Summary != "" {
		fmt.Printf("Summary: %s\n", rep.Summary)
	}
	if len(rep.Providers) > 0 {
		fmt.Println("Providers:")
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "PROVIDER\tVERDICT\tSCORE\tDETAIL")
		for _, pr := range rep.Providers {
			detail := pr.Summary
			if pr.Error != "" {
				detail = "error: " + pr.Error
			}
			if pr.Reference != "" {
				if detail != "" {
					detail = detail + " "
				}
				detail = detail + pr.Reference
			}
			if pr.Cached {
				detail = detail + " (cached)"
			}
			score := ""
			if pr.Score > 0 {
				score = fmt.Sprintf("%.2f", pr.Score)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", pr.Provider, pr.Verdict, score, detail)
		}
		return w.Flush()
	}
	return nil
}

func cmdStatus(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path")
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	cov, err := st.Coverage(context.Background(), time.Now().UTC())
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(cov)
	}
	pct := 0.0
	if cov.TotalSessions > 0 {
		pct = float64(cov.ScoredSessions) * 100.0 / float64(cov.TotalSessions)
	}
	fmt.Printf("Nightjar Status (%s)\n", *dbPath)
	fmt.Printf("  Events:        %d\n", cov.TotalEvents)
	fmt.Printf("  Sessions:      %d (scored %d / %.1f%%)\n", cov.TotalSessions, cov.ScoredSessions, pct)
	fmt.Printf("  Alerts:        %d (disagreements=%d)\n", cov.TotalAlerts, cov.Disagreements)
	fmt.Printf("  Tamper events: %d\n", cov.TamperEvents)
	fmt.Printf("  Guardian 1h:   %d calls ($%.4f)\n", cov.HourlyDeciderCost.Calls, cov.HourlyDeciderCost.CostUSD)
	fmt.Printf("  Guardian 24h:  %d calls ($%.4f)\n", cov.DailyDeciderCost.Calls, cov.DailyDeciderCost.CostUSD)
	if len(cov.UnscoredByReason) > 0 {
		fmt.Printf("  Unscored:      %v\n", cov.UnscoredByReason)
	}
	return nil
}

func cmdAlerts(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("alerts", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path")
	limit := fs.Int("limit", 25, "Maximum alerts to list")
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	alerts, err := st.ListAlerts(context.Background(), *limit)
	if err != nil {
		return err
	}
	if *asJSON {
		return json.NewEncoder(os.Stdout).Encode(alerts)
	}
	if len(alerts) == 0 {
		fmt.Println("No alerts recorded.")
		return nil
	}
	for _, a := range alerts {
		flagTag := ""
		if a.TriageDisagreement {
			flagTag = " [DISAGREEMENT]"
		}
		fmt.Printf("[%s]%s %s | %s | %s | %s\n",
			strings.ToUpper(a.Severity), flagTag, a.Verdict, a.SessionKey, a.Agent, a.Reason)
	}
	return nil
}

func cmdRetriage(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("retriage", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path")
	apply := fs.Bool("apply", false, "Apply auto-resolutions (default is dry-run preview)")
	limit := fs.Int("limit", 2000, "Maximum open alerts to re-evaluate")
	asJSON := fs.Bool("json", false, "Emit JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("nightjar retriage takes no arguments (got %q)", fs.Arg(0))
	}
	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()
	res, err := engine.RetriageStoredOpenAlerts(context.Background(), st, *limit, *apply)
	if err != nil {
		return err
	}
	if *asJSON {
		b, err := json.MarshalIndent(res, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(b))
		return nil
	}
	mode := "dry-run"
	if *apply {
		mode = "apply"
	}
	fmt.Printf("Retriage (%s, %s)\n", *dbPath, mode)
	fmt.Printf("  Scanned: %d\n", res.Scanned)
	fmt.Printf("  Now benign (retriage_now_benign): %d\n", res.Benign)
	fmt.Printf("  Auto-resolved (policy): %d\n", res.AutoResolved)
	fmt.Printf("  Total to auto-resolve (updated): %d\n", res.Updated)
	fmt.Printf("  Still open: %d\n", res.LeftOpen)
	fmt.Printf("  Human-locked (untouched): %d\n", res.HumanLocked)
	if !*apply {
		fmt.Println("Dry run (no changes written). Re-run with --apply to apply.")
	}
	return nil
}

func cmdInspect(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return fmt.Errorf("usage: nightjar inspect [--db PATH] <session_key>")
	}
	sk := fs.Arg(0)

	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx := context.Background()
	ses, ok, err := st.GetSession(ctx, sk)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("session %q not found", sk)
	}
	evs, err := st.GetSessionTreeEvents(ctx, ses.SessionTreeID, sk)
	if err != nil {
		return err
	}
	hits := hunt.Evaluate(ctx, st, evs)
	slice := hunt.BuildEvidenceSlice(sk, ses.SessionTreeID, evs, hits, nil, hunt.DefaultMaxSliceChars)

	fmt.Printf("Session: %s (agent=%s, canonical=%s, verdict=%s, severity=%s)\n",
		ses.SessionKey, ses.Agent, slice.Signals.CanonicalAgent, ses.LastVerdict, ses.LastSeverity)
	fmt.Printf("Triggered Guardian Lenses: %s (lethal_trifecta=%v, hidden_unicode=%d)\n\n",
		strings.Join(slice.Signals.TriggeredLenses, ", "), slice.Signals.LethalTrifecta, slice.Signals.HiddenUnicodeCount)
	fmt.Println(slice.Content)
	if a, ok, _ := st.GetAlertBySession(ctx, sk); ok {
		fmt.Printf("Alert: %s | floor=%s | disagreement=%v\n", a.AlertID, a.SeverityFloor, a.TriageDisagreement)
		if a.TriageL2JSON != "" {
			fmt.Printf("L2 Triage: %s\n", a.TriageL2JSON)
		}
		if a.TriageL3JSON != "" {
			fmt.Printf("L3 Triage: %s\n", a.TriageL3JSON)
		}
	}
	return nil
}

func cmdPurple(args []string) error {
	fs := flag.NewFlagSet("purple", flag.ContinueOnError)
	repo := fs.String("repo", ".", "Repository root containing testdata/numbat/")
	asJSON := fs.Bool("json", false, "Emit JSON scorecard")
	if err := fs.Parse(args); err != nil {
		return err
	}
	sc := purple.RunAll(context.Background(), *repo)
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(sc)
	} else {
		fmt.Printf("Nightjar Purple-Team Scorecard (%s)\n", sc.GeneratedAt.Format(time.RFC3339))
		for _, s := range sc.Suites {
			status := "PASS"
			if !s.Passed {
				status = "FAIL"
			}
			fmt.Printf("  [%s] %-34s (%dms) — %s\n", status, s.Name, s.DurationMS, s.Summary)
			for _, f := range s.Failures {
				fmt.Printf("         -> %s\n", f)
			}
		}
	}
	if !sc.Passed {
		return fmt.Errorf("one or more purple-team suites failed")
	}
	return nil
}

func cmdDemo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:7744", "Loopback bind address for the live Cockpit")
	repo := fs.String("repo", ".", "Repository root (for purple-team corpus & custom Numbat YAML rules)")
	liveAPI := fs.Bool("live-api", false, "Call live Perplexity Guardian + Agent APIs using PERPLEXITY_API_KEY instead of built-in local emulators")
	liveMuse := fs.Bool("live-muse", false, "Invoke real local muse exec binary instead of built-in demo triage runner")
	l2Model := fs.String("l2-model", triage.DefaultL2Model, "L2 triage model ID when --live-muse is enabled")
	l3Model := fs.String("l3-model", triage.DefaultL3Model, "L3 escalation model ID when --live-muse is enabled")
	triageBackend := fs.String("triage-backend", "muse", "Triage backend: muse (default) or perplexity-agent")
	noOpen := fs.Bool("no-open", false, "Do not automatically open the Cockpit URL in the default browser")
	skipPurple := fs.Bool("skip-purple", false, "Skip initial 0.4s offline purple-team self-test on startup")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	apiKey := agentapi.ResolveAPIKey()
	inst, err := demo.Start(ctx, demo.Options{
		Addr:          *addr,
		RepoRoot:      *repo,
		LiveAPI:       *liveAPI,
		APIKey:        apiKey,
		DeciderURL:    os.Getenv("NIGHTJAR_DECIDER_URL"),
		LiveMuse:      *liveMuse,
		L2Model:       *l2Model,
		L3Model:       *l3Model,
		TriageBackend: *triageBackend,
		SkipPurple:    *skipPurple,
	})
	if err != nil {
		return err
	}
	defer inst.Close()

	// Continuously tail the sandbox NDJSON stream & tamper monitor while serving Cockpit.
	go func() {
		_ = inst.Pipeline.Watch(ctx, 500*time.Millisecond, nil)
	}()

	url := "http://" + *addr
	guardianLabel := "built-in 4-mode local Guardian emulator"
	agentAPILabel := "built-in local /v1/agent emulator"
	if *liveAPI && apiKey != "" {
		guardianLabel = "LIVE Perplexity Guardian 1 Decider (POST /v1/decisions · $0.02/1M)"
		agentAPILabel = "LIVE Perplexity Agent API (POST /v1/agent · web_search)"
	}
	triageLabel := "built-in Muse Ember/Wonder demo runner (with live L2 hijack proof)"
	if *triageBackend == "perplexity-agent" || *triageBackend == "agent-api" {
		triageLabel = "Perplexity Agent API web-grounded triage (" + agentAPILabel + ")"
	} else if *liveMuse {
		triageLabel = "LIVE local muse exec (Ember 1.1 / Wonder 1.0)"
	}

	fmt.Printf("Nightjar End-to-End Demo Running\n")
	fmt.Printf("  Cockpit URL : %s\n", url)
	fmt.Printf("  Sandbox     : %s (real ~/.numbat and ~/.nightjar untouched)\n", inst.SandboxDir)
	fmt.Printf("  Guardian L1 : %s\n", guardianLabel)
	fmt.Printf("  Agent API   : %s\n", agentAPILabel)
	fmt.Printf("  Triage L2/3 : %s\n", triageLabel)
	fmt.Printf("  Tern / Agent: run `nightjar show --addr %s` (~20 tokens)\n", *addr)
	fmt.Printf("Press Ctrl+C to stop cleanly.\n")

	if !*noOpen {
		openLocalURL(url)
	}
	return inst.Cockpit.ListenAndServe(ctx, *addr)
}

// cmdUp launches the complete LIVE local protection system (passive Numbat
// tail + 13-agent SHA-256 tamper watch + Guardian + Muse triage + live Cockpit).
func cmdUp(args []string) error {
	// Prepend --cockpit and --open unless caller overrides them.
	forwarded := append([]string{"--cockpit", "--open"}, args...)
	return cmdWatch(forwarded)
}

func cmdCockpit(args []string) error {
	_, defDB, _ := defaultPaths()
	userCfg, err := loadDefaultUserConfig()
	if err != nil {
		return err
	}
	fs := flag.NewFlagSet("cockpit", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite WAL database path")
	addr := fs.String("addr", stringDefaultFromConfig(userCfg.Addr, "127.0.0.1:7744"), "Loopback bind address")
	allowNonLoopback := fs.Bool("allow-non-loopback", false, "Allow binding Cockpit to a non-loopback address (no LAN auth; explicit opt-in)")
	repo := fs.String("repo", ".", "Repository root")
	ignoreCSV := fs.String("ignore-paths", ignorePathsDefaultFromConfig(userCfg, os.Getenv("NIGHTJAR_IGNORE_PATHS")), "Comma-separated IgnorePaths")
	triageMode := fs.String("triage", triageDefaultFromConfig(userCfg), "Triage runner: muse | omp | perplexity-agent | openai-compat | auto | off (default: config.yaml triage, else off)")
	l2Provider := fs.String("l2-provider", stringDefaultFromConfig(userCfg.L2Provider, ""), "L2 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l3Provider := fs.String("l3-provider", stringDefaultFromConfig(userCfg.L3Provider, ""), "L3 triage provider override (empty = use --triage): muse | omp | perplexity-agent | openai-compat | auto | off")
	l2Model := fs.String("l2-model", stringDefaultFromConfig(userCfg.L2Model, triage.DefaultL2Model), "L2 triage model ID")
	l3Model := fs.String("l3-model", stringDefaultFromConfig(userCfg.L3Model, triage.DefaultL3Model), "L3 escalation model ID")
	triageBaseURL := fs.String("triage-base-url", stringDefaultFromConfig(userCfg.TriageBaseURL, os.Getenv("NIGHTJAR_TRIAGE_BASE_URL")), "OpenAI-compatible triage base URL (openai-compat provider; defaults to NIGHTJAR_TRIAGE_BASE_URL)")
	triageAPIKeyEnv := fs.String("triage-api-key-env", stringDefaultFromConfig(userCfg.TriageAPIKeyEnv, os.Getenv("NIGHTJAR_TRIAGE_API_KEY_ENV")), "Name of environment variable holding the OpenAI-compatible triage API key (openai-compat provider)")
	triageOffline := fs.Bool("triage-offline", userConfigBool(userCfg.TriageOffline, triageOfflineFromEnv()), "Force openai-compat triage loopback-only/offline (default from NIGHTJAR_TRIAGE_OFFLINE)")
	noOpen := fs.Bool("no-open", false, "Do not open browser automatically")
	autoUpdateMode := fs.String("auto-update", defaultAutoUpdateMode(), "Toolchain auto-update policy for Numbat+Gleaner: check | auto | off")
	updateInterval := fs.String("update-interval", "24h", "Background Numbat+Gleaner update check interval")
	if err := fs.Parse(args); err != nil {
		return err
	}
	parsedUpdMode, err := updater.ParseMode(*autoUpdateMode)
	if err != nil {
		return err
	}
	parsedUpdInterval, err := updater.ParseInterval(*updateInterval)
	if err != nil {
		return err
	}

	home, _ := os.UserHomeDir()
	// Store-open, agent-config discovery, and API-key resolution are
	// independent (the keychain lookup can block for seconds), so run
	// them concurrently; error precedence (store-open) is unchanged.
	var (
		st     *store.SQLiteStore
		stErr  error
		cfgs   []string
		apiKey string
	)
	var startupWG sync.WaitGroup
	startupWG.Add(3)
	go func() {
		defer startupWG.Done()
		st, stErr = store.OpenSQLite(*dbPath)
	}()
	go func() {
		defer startupWG.Done()
		_, cfgs = agents.DiscoverInstalled(home, "")
	}()
	go func() {
		defer startupWG.Done()
		apiKey = agentapi.ResolveAPIKey()
	}()
	startupWG.Wait()
	if stErr != nil {
		return stErr
	}
	defer st.Close()

	zdrMode := os.Getenv("NIGHTJAR_ZDR") == "1" || os.Getenv("NIGHTJAR_ZDR") == "true" || userConfigBool(userCfg.ZDR, false)
	var gateCli cockpit.GateEvaluator
	var decClient decider.Client
	if apiKey != "" || os.Getenv("NIGHTJAR_DECIDER_URL") != "" {
		url := os.Getenv("NIGHTJAR_DECIDER_URL")
		if url == "" {
			url = decider.DefaultBaseURL
		}
		defBudget := decider.DefaultBudgetPolicy()
		if httpDec := buildDeciderClient(st, url, apiKey, decider.DefaultModel, false, defBudget.MaxCallsPerHour, defBudget.MaxCallsPerDay, defBudget.MaxUSDPerDay); httpDec != nil {
			gateCli = httpDec
			decClient = httpDec
		}
	}
	agentCli := buildAgentAPIClient(st, apiKey, zdrMode, splitCSV(*ignoreCSV))
	offline := zdrMode || *triageOffline
	triageHTTPCfg := resolveTriageHTTPConfig(*triageBaseURL, *triageAPIKeyEnv, *l2Model, *l3Model, offline)
	tri, err := buildTieredTriageRunner(*triageMode, *l2Provider, *l3Provider, *l2Model, *l3Model, agentCli, triageHTTPCfg, offline)
	if err != nil {
		return err
	}
	wireTriageExecStore(tri, st)
	updMgr := updater.NewManager(updater.Policy{
		Mode:     parsedUpdMode,
		Interval: parsedUpdInterval,
		Store:    st,
	})

	// engine.New only requires a Store (a nil Source/Decider is tolerated),
	// so a backfill-only pipeline is safe to wire here. On error the
	// Cockpit backfill routes are left unconfigured and answer 503.
	var backfiller cockpit.BackfillService
	if pipe, perr := engine.New(engine.Config{
		Store:       st,
		Decider:     decClient,
		IgnorePaths: splitCSV(*ignoreCSV),
	}); perr == nil {
		backfiller = pipe
	}

	tiSvc := threatintel.NewService(threatintel.LoadConfigFromDefault(home), st)
	ck, err := cockpit.New(cockpit.Config{
		Store:            st,
		Gate:             gateCli,
		AgentAPI:         agentCli,
		Triage:           tri,
		ThreatIntel:      tiSvc,
		Backfiller:       backfiller,
		Updater:          updMgr,
		Budget:           decider.DefaultBudgetPolicy(),
		IgnorePaths:      splitCSV(*ignoreCSV),
		WatchedConfigs:   cfgs,
		HomeDir:          home,
		RepoRoot:         *repo,
		ScoreAllSessions: true,
		ZDRMode:          zdrMode,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	updMgr.StartLoop(ctx, func(rep updater.Report) {
		ck.Broadcast("updates", rep)
	})

	if err := checkCockpitAddr(*addr, *allowNonLoopback); err != nil {
		return err
	}
	// Bind before opening the browser so it never hits connection-refused
	// while the server is still starting; serving mirrors
	// cockpit.Server.ListenAndServe on the pre-bound listener (its
	// Handler is the seam), with the same ctx-cancel shutdown.
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		return fmt.Errorf("cockpit listen %s: %w", *addr, err)
	}
	url := "http://" + *addr
	fmt.Printf("Nightjar Cockpit serving %s at %s\n", *dbPath, url)
	if !*noOpen {
		openLocalURL(url)
	}
	srv := &http.Server{Handler: ck.Handler(), ReadHeaderTimeout: 10 * time.Second}
	stopShutdown := context.AfterFunc(ctx, func() {
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})
	defer stopShutdown()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// isNightjarCheckout reports whether dir looks like a Nightjar git
// checkout: a .git entry plus the Nightjar command source tree. The
// Gleaner-backed commands (audit/tune) require such a checkout.
func isNightjarCheckout(dir string) bool {
	if dir == "" {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return false
	}
	if _, err := os.Stat(filepath.Join(dir, "cmd", "nightjar", "main.go")); err == nil {
		return true
	}
	data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	return err == nil && strings.Contains(string(data), "nightjar")
}

// cmdDoctor audits every piece of the local Nightjar stack (Numbat, custom YAML
// rules, Perplexity Guardian key, Muse, Gleaner, Tern, and 13-agent configs).
func cmdDoctor(args []string) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	repo := fs.String("repo", ".", "Repository root")
	if err := fs.Parse(args); err != nil {
		return err
	}

	home, _ := os.UserHomeDir()
	numbatFile, dbPath, _ := defaultPaths()

	// checkBin resolves via preferredToolBin so the managed
	// ~/.nightjar/bin/
	// copy (including the .exe suffix on Windows) is detected.
	checkBin := func(name string) string {
		pref := preferredToolBin(name)
		if strings.ContainsRune(pref, os.PathSeparator) {
			return "OK (" + pref + " · managed by nightjar update)"
		}
		if p, err := exec.LookPath(pref); err == nil {
			return "OK (" + p + ")"
		}
		return "not found on PATH (run `nightjar update` or install manually)"
	}
	resolveToolBin := func(name string) string {
		pref := preferredToolBin(name)
		if strings.ContainsRune(pref, os.PathSeparator) {
			return pref
		}
		if p, err := exec.LookPath(pref); err == nil {
			return p
		}
		return ""
	}

	fmt.Println("Nightjar System Doctor")
	fmt.Println("----------------------")
	fmt.Printf("  Numbat CLI          : %s\n", checkBin("numbat"))
	if fi, err := os.Stat(numbatFile); err == nil {
		fmt.Printf("  Numbat Telemetry    : OK (%s, %.2f MB)\n", numbatFile, float64(fi.Size())/(1024*1024))
	} else {
		fmt.Printf("  Numbat Telemetry    : waiting (%s not created yet — use `nightjar demo` to test offline)\n", numbatFile)
	}
	rulesDir := filepath.Join(*repo, "policy", "rules")
	ruleFiles := []string{
		"nightjar-mcp-config.yaml",
		"nightjar-agent-rules.yaml",
		"nightjar-agent-settings.yaml",
		"nightjar-credential-egress.yaml",
		"nightjar-reverse-shell.yaml",
		"nightjar-download-exec.yaml",
		"nightjar-obfuscated-exec.yaml",
		"nightjar-credential-store-dump.yaml",
		"nightjar-defense-impairment.yaml",
		"nightjar-persistence-backdoor.yaml",
	}
	found := 0
	var missing []string
	for _, name := range ruleFiles {
		if _, err := os.Stat(filepath.Join(rulesDir, name)); err == nil {
			found++
		} else {
			missing = append(missing, name)
		}
	}
	if len(missing) == 0 {
		fmt.Printf("  Custom Numbat YAML  : OK (%d/%d in %s)\n", found, len(ruleFiles), rulesDir)
	} else if embedded, err := policy.EmbeddedCustomRules(); err == nil && len(embedded) == len(ruleFiles) {
		fmt.Printf("  Custom Numbat YAML  : OK (%d/%d embedded — standalone binary; pass --repo \u003ccheckout\u003e for local YAML edits)\n", len(embedded), len(ruleFiles))
	} else {
		fmt.Printf("  Custom Numbat YAML  : %d/%d found in %s (missing: %s)\n", found, len(ruleFiles), rulesDir, strings.Join(missing, ", "))
	}
	if isNightjarCheckout(*repo) {
		fmt.Printf("  Nightjar Checkout   : OK (%s is a Nightjar git checkout — `nightjar audit`/`tune` available)\n", *repo)
	} else {
		fmt.Printf("  Nightjar Checkout   : %s is not a Nightjar git checkout (standalone binary mode; `nightjar audit`/`tune` require a git checkout — pass --repo \u003ccheckout\u003e)\n", *repo)
	}
	if _, keySrc := agentapi.ResolveAPIKeyWithSource(); keySrc != "" {
		switch keySrc {
		case "macos_keychain":
			fmt.Printf("  Perplexity API Key  : OK (macOS Keychain · %s · powers both Guardian /v1/decisions & Agent API /v1/agent)\n", agentapi.KeychainService)
		case "env:PERPLEXITY_API_KEY":
			fmt.Printf("  Perplexity API Key  : OK (PERPLEXITY_API_KEY set · powers both Guardian /v1/decisions & Agent API /v1/agent)\n")
		default:
			fmt.Printf("  Perplexity API Key  : OK (legacy PPLX_API_KEY set · prefer PERPLEXITY_API_KEY)\n")
		}
	} else {
		switch runtime.GOOS {
		case "darwin":
			fmt.Printf("  Perplexity API Key  : missing (save in macOS Keychain with `security add-generic-password -U -a \"$USER\" -s %q -w` or export PERPLEXITY_API_KEY; `nightjar demo` works offline)\n", agentapi.KeychainService)
		case "windows":
			fmt.Printf("  Perplexity API Key  : missing (set the PERPLEXITY_API_KEY environment variable locally — never in config.yaml; `nightjar demo` works offline)\n")
		default:
			fmt.Printf("  Perplexity API Key  : missing (export PERPLEXITY_API_KEY locally — never in config.yaml; `nightjar demo` works offline)\n")
		}
	}
	// Check optional local Decider for Mac (no API key required on Apple Silicon).
	if localDeciderReachable() {
		fmt.Printf("  Decider for Mac     : OK (local server reachable at http://127.0.0.1:8080/v1/decisions — zero API cost)\n")
	} else {
		fmt.Printf("  Decider for Mac     : not running on 127.0.0.1:8080 (optional local Apple Silicon Decisions server)\n")
	}
	fmt.Printf("  Muse Triage CLI     : %s\n", checkBin("muse"))
	fmt.Printf("  OMP CLI             : %s\n", checkBin("omp"))
	if gleanerPath := resolveToolBin("gleaner"); gleanerPath != "" {
		probeCtx, probeCancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, probeErr := exec.CommandContext(probeCtx, gleanerPath, "--help").CombinedOutput()
		probeCancel()
		if probeErr == nil {
			fmt.Printf("  Gleaner Batch CLI   : OK (%s · --help verified)\n", gleanerPath)
		} else {
			fmt.Printf("  Gleaner Batch CLI   : WARN (%s found but --help probe failed: %v)\n", gleanerPath, probeErr)
		}
	} else {
		fmt.Printf("  Gleaner Batch CLI   : %s\n", checkBin("gleaner"))
	}
	fmt.Printf("  Toolchain Updater   : mode=%s (run `nightjar update --check` or `nightjar update --refresh-hooks`)\n", defaultAutoUpdateMode())
	fmt.Printf("  Tern Desktop App    : %s\n", checkBin("tern"))
	if fi, err := os.Stat(dbPath); err == nil {
		fmt.Printf("  Local SQLite Store  : OK (%s, %.2f MB)\n", dbPath, float64(fi.Size())/(1024*1024))
	} else {
		fmt.Printf("  Local SQLite Store  : ready to initialize on first `nightjar up`\n")
	}
	if cfgPath, cfgErr := DefaultConfigPath(); cfgErr != nil {
		fmt.Printf("  Config File         : ERROR (%v)\n", cfgErr)
	} else if _, loadErr := loadDefaultUserConfig(); loadErr != nil {
		fmt.Printf("  Config File         : ERROR (%s: %v)\n", cfgPath, loadErr)
	} else if _, statErr := os.Stat(cfgPath); statErr == nil {
		fmt.Printf("  Config File         : OK (%s)\n", cfgPath)
	} else {
		fmt.Printf("  Config File         : missing (%s — run `nightjar init` for defaults)\n", cfgPath)
	}

	discovered, watchPaths := agents.DiscoverInstalled(home, *repo)
	fmt.Printf("  AI Agent Coverage   : %d/%d families discovered on host (%d config files auto-watched)\n",
		len(discovered), len(agents.BuiltInProfiles()), len(watchPaths))
	for _, d := range discovered {
		fmt.Printf("    - %-20s (%d file(s))\n", d.Profile.DisplayName, len(d.ExistingPaths))
	}
	makiSt := maki.BridgeStatus(home)
	makiBridge := "not installed (run `nightjar maki install` for the live Lua bridge)"
	if makiSt.PluginInstalled && makiSt.InitBlockPresent {
		makiBridge = "live Lua bridge installed (init block present)"
	} else if makiSt.PluginInstalled {
		makiBridge = "plugin installed but init.lua block missing (run `nightjar maki install`)"
	}
	fmt.Printf("  Maki Support        : nightjar native bridge %s; spool %s; Numbat upstream: not supported (native Nightjar adapter active)\n", makiBridge, makiSt.SpoolPath)
	fmt.Println("\nQuickstart:")
	fmt.Println("  1. Instant isolated demo : nightjar demo")
	fmt.Println("  2. Live Mac protection   : export PERPLEXITY_API_KEY=... && nightjar up")
	fmt.Println("  3. Update Numbat+Gleaner : nightjar update --check   (or `nightjar update --refresh-hooks`)")
	fmt.Println("  4. Web-grounded check    : nightjar investigate --effort fast \"Summarize OWASP ASI01 agent goal hijack\"")
	fmt.Println("  5. Offline self-test     : nightjar purple")
	return nil
}

func defaultAutoUpdateMode() string {
	if v := strings.TrimSpace(os.Getenv("NIGHTJAR_AUTO_UPDATE")); v != "" {
		return v
	}
	return updater.ModeCheck
}

// cmdUpdate checks or installs cryptographically verified Numbat and Gleaner
// updates with SHA-256 verification, atomic swap, and SQLite audit logging.
func cmdUpdate(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	checkOnly := fs.Bool("check", false, "Check upstream Numbat and Gleaner versions without installing")
	tool := fs.String("tool", "all", "Tool to update: all | numbat | gleaner")
	installDir := fs.String("install-dir", "", "Target binary directory (defaults to existing writable dir or ~/.nightjar/bin)")
	refreshHooks := fs.Bool("refresh-hooks", false, "Run `numbat hook install` after upgrading Numbat")
	dryRun := fs.Bool("dry-run", false, "Verify plan without writing binaries")
	force := fs.Bool("force", false, "Reinstall even if installed version matches latest")
	dbPath := fs.String("db", defDB, "SQLite WAL database path for update audit history")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var st *store.SQLiteStore
	if opened, err := store.OpenSQLite(*dbPath); err == nil {
		st = opened
		defer st.Close()
	}

	mgr := updater.NewManager(updater.Policy{
		Mode:               updater.ModeCheck,
		InstallDir:         *installDir,
		RefreshNumbatHooks: *refreshHooks,
		Store:              st,
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	if *checkOnly {
		rep, err := mgr.Check(ctx)
		if *asJSON {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(rep)
			return err
		}
		fmt.Printf("Nightjar Toolchain Update Check (install_dir=%s)\n", rep.InstallDir)
		for _, t := range rep.Tools {
			inst := t.InstalledVersion
			if inst == "" {
				inst = "not installed"
			}
			lat := t.LatestVersion
			if lat == "" {
				lat = "unknown"
			}
			fmt.Printf("  - %-8s installed=%-14s latest=%-14s channel=%-20s status=%s\n",
				t.Tool, inst, lat, t.Channel, t.Status)
			if t.Error != "" {
				fmt.Printf("      error: %s\n", t.Error)
			} else if t.Notes != "" {
				fmt.Printf("      note : %s\n", t.Notes)
			}
		}
		if rep.UpdatesAvailable > 0 {
			fmt.Printf("\n%d update(s) available. Run `nightjar update --refresh-hooks` to install verified binaries.\n", rep.UpdatesAvailable)
		} else if err == nil {
			fmt.Println("\nAll managed sensor binaries are up to date.")
		}
		return err
	}

	summary, err := mgr.Apply(ctx, updater.ApplyOptions{
		Tool:         *tool,
		RefreshHooks: *refreshHooks,
		DryRun:       *dryRun,
		Force:        *force,
	})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(summary)
		return err
	}
	fmt.Printf("Nightjar Toolchain Update Results (%s)\n", summary.AppliedAt.Format(time.RFC3339))
	for _, r := range summary.Results {
		fmt.Printf("  - %-8s %-10s %s -> %s | %s\n",
			r.Tool, strings.ToUpper(r.Status), r.FromVersion, r.ToVersion, r.Message)
		if r.InstallPath != "" {
			fmt.Printf("      path: %s\n", r.InstallPath)
		}
	}
	return err
}

func localDeciderReachable() bool {
	cli := &http.Client{Timeout: 300 * time.Millisecond}
	resp, err := cli.Get("http://127.0.0.1:8080/health")
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

// cmdInvestigate queries the Perplexity Agent API (POST https://api.perplexity.ai/v1/agent)
// with live web_search grounding, optionally pulling pre-redacted context from a local alert.
func cmdInvestigate(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("investigate", flag.ContinueOnError)
	effort := fs.String("effort", "low", "Perplexity Agent API effort level: fast | low | medium | high | xhigh | ultra")
	model := fs.String("model", "", "Optional explicit model override (e.g. openai/gpt-6-luna); overrides effort default model")
	alertID := fs.String("alert-id", "", "Optional Nightjar alert ID to load pre-redacted forensic context from SQLite")
	prevID := fs.String("prev-id", "", "Optional previous_response_id for multi-turn follow-up investigation")
	dbPath := fs.String("db", defDB, "SQLite WAL database path (used for --alert-id lookup and usage tracking)")
	zdr := fs.Bool("zdr", os.Getenv("NIGHTJAR_ZDR") == "1" || os.Getenv("NIGHTJAR_ZDR") == "true", "Zero Data Retention mode (omits store:true and previous_response_id)")
	asJSON := fs.Bool("json", false, "Emit structured JSON output")
	if err := fs.Parse(args); err != nil {
		return err
	}

	apiKey := agentapi.ResolveAPIKey()
	if apiKey == "" {
		return agentapi.ErrMissingAPIKey
	}

	question := strings.TrimSpace(strings.Join(fs.Args(), " "))
	var st *store.SQLiteStore
	if _, err := os.Stat(*dbPath); err == nil || *alertID != "" {
		if opened, err := store.OpenSQLite(*dbPath); err == nil {
			st = opened
			defer st.Close()
		}
	}

	if *alertID != "" {
		if st == nil {
			return fmt.Errorf("cannot open SQLite store %s to load alert %s", *dbPath, *alertID)
		}
		rec, ok, err := st.GetAlertByID(context.Background(), *alertID)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("alert %q not found in %s", *alertID, *dbPath)
		}
		if sess, okSess, sessErr := st.GetSession(context.Background(), rec.SessionKey); sessErr == nil && okSess && sess.UnscoredReason == "ignored_path" {
			fmt.Println("Alert session was excluded by operator ignore paths (unscored_reason=ignored_path); investigation stays local-only and nothing was sent to the Agent API.")
			return nil
		}
		ignoreScrubber := redact.NewScrubber(splitCSV(os.Getenv("NIGHTJAR_IGNORE_PATHS")))
		if ignoreScrubber.ShouldIgnore(rec.Reason) {
			fmt.Println("Alert content touches an operator-ignored path; investigation stays local-only and nothing was sent to the Agent API.")
			return nil
		}
		if question == "" {
			question = "Investigate this Nightjar alert using live web search. Identify matching attack techniques, known malicious packages/domains/CVEs, and concise remediation steps."
		}
		question = fmt.Sprintf("%s\n\nAlert Context (pre-redacted):\n- ID: %s\n- Agent: %s | Session: %s\n- Severity: %s (floor=%s) | Verdict: %s\n- Reason: %s\n- Hunts: %s\n",
			question, rec.AlertID, rec.Agent, rec.SessionKey, rec.Severity, rec.SeverityFloor, rec.Verdict, rec.Reason, rec.HuntIDsJSON)
	}
	if question == "" {
		return fmt.Errorf("provide a question or --alert-id (example: nightjar investigate --effort fast \"Check npm advisory for postinstall exfiltration\")")
	}

	cli := buildAgentAPIClient(st, apiKey, *zdr, splitCSV(os.Getenv("NIGHTJAR_IGNORE_PATHS")))
	ans, err := cli.AskWebGrounded(context.Background(), agentapi.AskOptions{
		Question:           question,
		Effort:             *effort,
		Model:              *model,
		PreviousResponseID: *prevID,
		Tools:              []agentapi.Tool{{Type: "web_search"}},
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(ans)
	}

	fmt.Printf("Response ID : %s\n", ans.ResponseID)
	fmt.Printf("Model/Effort: %s (%s)\n", ans.Model, ans.Effort)
	fmt.Printf("Tokens/Cost : %d in / %d out ($%.5f USD) | Redacted secrets: %d\n\n",
		ans.InputTokens, ans.OutputTokens, ans.TotalCostUSD, ans.RedactedSecrets)
	fmt.Println(ans.Answer)
	if len(ans.Citations) > 0 {
		fmt.Println("\nVerified Sources (search_results):")
		for i, c := range ans.Citations {
			title := c.Title
			if title == "" {
				title = c.URL
			}
			fmt.Printf("  %d. %s — %s\n", i+1, title, c.URL)
		}
	}
	return nil
}

// cmdShow emits a ~20-token posture summary + local Cockpit URL so OMP, Muse,
// Claude Code, Codex, and Tern can display Nightjar status without burning tokens.
func cmdShow(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:7744", "Running Nightjar Cockpit address")
	dbPath := fs.String("db", defDB, "Fallback SQLite DB if Cockpit is not running")
	if err := fs.Parse(args); err != nil {
		return err
	}

	cli := &http.Client{Timeout: 1200 * time.Millisecond}
	resp, err := cli.Get("http://" + *addr + "/api/brief")
	if err == nil {
		defer resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			fmt.Printf("%sCockpit: http://%s\n", strings.TrimSpace(string(body))+"\n", *addr)
			return nil
		}
	}

	// Fallback directly to SQLite when daemon isn't running.
	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return fmt.Errorf("cockpit unreachable at %s and db unreadable: %w", *addr, err)
	}
	defer st.Close()
	cov, err := st.Coverage(context.Background(), time.Now().UTC())
	if err != nil {
		return err
	}
	fmt.Printf("Nightjar (offline) | alerts=%d tamper=%d sessions=%d/%d spend=$%.4f/day | start: nightjar up\n",
		cov.TotalAlerts, cov.TamperEvents, cov.ScoredSessions, cov.TotalSessions, cov.DailyDeciderCost.CostUSD)
	return nil
}

// validateLocalBrowserURL allows only plain-http loopback URLs, so a
// config- or env-influenced address can never steer the browser opener
// to an external or file: URL.
func validateLocalBrowserURL(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil {
		return false
	}
	if parsed.Scheme != "http" {
		return false
	}
	switch parsed.Hostname() {
	case "127.0.0.1", "localhost", "::1":
		return true
	default:
		return false
	}
}

func openLocalURL(u string) {
	if !validateLocalBrowserURL(u) {
		return
	}
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		openBin := "open"
		if _, err := os.Stat("/usr/bin/open"); err == nil {
			openBin = "/usr/bin/open"
		}
		cmd = exec.Command(openBin, u)
	case "linux":
		cmd = exec.Command("xdg-open", u)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	default:
		return
	}
	_ = cmd.Start()
}
