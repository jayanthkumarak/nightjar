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
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/agents"
	"github.com/jayanthkumarak/nightjar/internal/decider"
	"github.com/jayanthkumarak/nightjar/internal/engine"
	"github.com/jayanthkumarak/nightjar/internal/gleaner"
	"github.com/jayanthkumarak/nightjar/internal/hunt"
	"github.com/jayanthkumarak/nightjar/internal/purple"
	"github.com/jayanthkumarak/nightjar/internal/sink"
	"github.com/jayanthkumarak/nightjar/internal/store"
	"github.com/jayanthkumarak/nightjar/internal/triage"
)

func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(2)
	}
	sub := os.Args[1]
	args := os.Args[2:]
	var err error
	switch sub {
	case "watch":
		err = cmdWatch(args)
	case "scan":
		err = cmdScan(args)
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
	case "inspect":
		err = cmdInspect(args)
	case "purple":
		err = cmdPurple(args)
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
  nightjar watch   [flags]               Tail ~/.numbat/records.ndjson with liberal all-session Guardian scoring
  nightjar scan    [flags] <path>        Scan a Numbat NDJSON file or directory
  nightjar gate    [flags]               Guardian Mode 1 synchronous pre-read / pre-action hook gate
  nightjar audit   [flags]               Guardian Mode 3 pre-redacted overnight batch audit via Gleaner
  nightjar tune    [flags]               Guardian Mode 4 detector comparison & canary PR replay via Gleaner
  nightjar agents  [--project DIR]       List all 12 supported AI agent families & discovered config files
  nightjar status  [--db PATH] [--json]  Show coverage, spend, and tamper health
  nightjar alerts  [--db PATH] [--json]  List recent alerts
  nightjar inspect [--db PATH] <session> Inspect a session's timeline, triggered lenses, and triage
  nightjar purple  [--repo DIR] [--json] Run the 5-suite purple-team pentest harness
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

func buildTriageRunner(mode, l2Model, l3Model string) triage.Runner {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "muse":
		return triage.NewMuseRunner(triage.MuseConfig{L2Model: l2Model, L3Model: l3Model})
	case "omp":
		return &triage.OMPRunner{L2Model: l2Model, L3Model: l3Model}
	default:
		return nil
	}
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

func cmdWatch(args []string) error {
	defFile, defDB, defJSONL := defaultPaths()
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	filePath := fs.String("file", defFile, "Numbat NDJSON telemetry file to tail")
	dbPath := fs.String("db", defDB, "SQLite WAL database path")
	alertsPath := fs.String("alerts-jsonl", defJSONL, "Append alerts as JSONL to this path")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL (defaults to https://api.perplexity.ai when PPLX_API_KEY is set)")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding on supply-chain / novel-domain Guardian lenses")
	flaggedOnly := fs.Bool("flagged-only", false, "Only call Guardian when local hunts/Numbat rules fire (default false = liberal all-session scoring)")
	triageMode := fs.String("triage", "muse", "Triage runner: muse | omp | off")
	l2Model := fs.String("l2-model", triage.DefaultL2Model, "L2 triage model ID")
	l3Model := fs.String("l3-model", triage.DefaultL3Model, "L3 escalation model ID")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories never sent to external APIs")
	watchCfgCSV := fs.String("watch-configs", "", "Comma-separated hook/MCP config files to SHA-256 tamper-monitor (defaults to auto-discover across all 12 agent families)")
	notify := fs.Bool("notify", true, "Show macOS desktop notifications on alerts")
	pollMS := fs.Int("poll-ms", 1000, "File poll interval in milliseconds")
	maxHr := fs.Int("max-calls-hour", 240, "Guardian API max calls per hour")
	maxDay := fs.Int("max-calls-day", 2500, "Guardian API max calls per day")
	maxUSD := fs.Float64("max-usd-day", 2.0, "Guardian API max estimated USD spend per day")
	validateSchema := fs.Bool("validate-schema", false, "Validate every line against vendored Numbat 0.5.0 schema")
	if err := fs.Parse(args); err != nil {
		return err
	}

	st, err := store.OpenSQLite(*dbPath)
	if err != nil {
		return err
	}
	defer st.Close()

	src, err := hunt.NewNDJSONFileSource(hunt.FileSourceOptions{
		Path:           *filePath,
		ValidateSchema: *validateSchema,
	})
	if err != nil {
		return err
	}

	cfgs := splitCSV(*watchCfgCSV)
	if len(cfgs) == 0 {
		home, _ := os.UserHomeDir()
		_, cfgs = agents.DiscoverInstalled(home, "")
	}
	var tm *hunt.TamperMonitor
	if len(cfgs) > 0 {
		tm, err = hunt.NewTamperMonitor(cfgs)
		if err != nil {
			return err
		}
	}

	apiKey := os.Getenv("PPLX_API_KEY")
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	var dec decider.Client
	if httpDec := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, *maxHr, *maxDay, *maxUSD); httpDec != nil {
		dec = httpDec
	}
	tri := buildTriageRunner(*triageMode, *l2Model, *l3Model)
	ms := &sink.MultiSink{Sinks: []sink.AlertSink{
		&sink.SQLiteSink{Store: st},
		&sink.JSONLSink{Path: *alertsPath},
		&sink.MacOSNotifySink{Enabled: *notify},
	}}

	pipe, err := engine.New(engine.Config{
		Store:            st,
		Source:           src,
		Decider:          dec,
		Triage:           tri,
		Sink:             ms,
		Tamper:           tm,
		IgnorePaths:      splitCSV(*ignoreCSV),
		ScoreAllSessions: !*flaggedOnly,
		TriageCooldown:   2 * time.Minute,
	})
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	fmt.Printf("nightjar watching %s (db=%s, decider=%v, score_all=%v, tamper_files=%d, triage=%s)\n",
		*filePath, *dbPath, dec != nil, !*flaggedOnly, len(cfgs), *triageMode)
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
	if err == context.Canceled {
		return nil
	}
	return err
}

func cmdScan(args []string) error {
	_, defDB, _ := defaultPaths()
	fs := flag.NewFlagSet("scan", flag.ContinueOnError)
	dbPath := fs.String("db", defDB, "SQLite database path (use :memory: for ephemeral scan)")
	deciderURL := fs.String("decider-url", os.Getenv("NIGHTJAR_DECIDER_URL"), "Guardian /v1/decisions base URL")
	deciderModel := fs.String("decider-model", decider.DefaultModel, "Guardian model ID")
	webGround := fs.Bool("web-grounding", false, "Enable live mode=web_grounding on supply-chain lenses")
	scoreAll := fs.Bool("score-all", true, "Score all sessions liberally with Guardian when decider is configured")
	triageMode := fs.String("triage", "off", "Triage runner during scan: off | muse | omp")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories never sent to external APIs")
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

	apiKey := os.Getenv("PPLX_API_KEY")
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	var dec decider.Client
	if httpDec := buildDeciderClient(st, url, apiKey, *deciderModel, *webGround, 500, 5000, 10.0); httpDec != nil {
		dec = httpDec
	}
	tri := buildTriageRunner(*triageMode, triage.DefaultL2Model, triage.DefaultL3Model)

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

func cmdGate(args []string) error {
	fs := flag.NewFlagSet("gate", flag.ContinueOnError)
	agentName := fs.String("agent", "unknown", "Agent invoking the pre-action gate")
	intent := fs.String("intent", "", "Trusted user prompt / intent")
	action := fs.String("action", "", "Proposed command, tool call, or file read")
	content := fs.String("content", "", "Untrusted payload to inspect (or pass '-' to read stdin)")
	imageCSV := fs.String("images", "", "Comma-separated base64 data:image/... URLs (max 8)")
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

	apiKey := os.Getenv("PPLX_API_KEY")
	url := *deciderURL
	if url == "" && apiKey != "" {
		url = decider.DefaultBaseURL
	}
	client := buildDeciderClient(nil, url, apiKey, *deciderModel, *webGround, 240, 2500, 2.0)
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
		TrustedIntent: *intent,
		ActionSummary: *action,
		Content:       payload,
		ImageDataURLs: splitCSV(*imageCSV),
		WebGrounding:  *webGround,
	})
	return json.NewEncoder(os.Stdout).Encode(dec)
}

func cmdAudit(args []string) error {
	defFile, _, _ := defaultPaths()
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	input := fs.String("input", defFile, "Numbat NDJSON log to redact and audit via Gleaner Mode 3 batch")
	outDir := fs.String("out-dir", filepath.Join(os.TempDir(), "nightjar-gleaner"), "Directory for pre-redacted export")
	cfgPath := fs.String("config", "", "Optional Gleaner config file")
	ignoreCSV := fs.String("ignore-paths", os.Getenv("NIGHTJAR_IGNORE_PATHS"), "Comma-separated directories excluded before export")
	zdr := fs.Bool("zdr", false, "Set if your Perplexity org uses Zero Data Retention (blocks Batch API)")
	dryRun := fs.Bool("dry-run", false, "Export pre-redacted NDJSON and print exact Gleaner command without executing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := gleaner.RunBatchAudit(context.Background(), gleaner.BatchOptions{
		SourceNDJSON: *input,
		OutputDir:    *outDir,
		ConfigPath:   *cfgPath,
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

func cmdTune(args []string) error {
	defFile, _, _ := defaultPaths()
	fs := flag.NewFlagSet("tune", flag.ContinueOnError)
	input := fs.String("input", defFile, "Numbat NDJSON log for Mode 4 detector comparison")
	cfgPath := fs.String("config", "", "Optional Gleaner config file")
	rulesDir := fs.String("rules-dir", "policy/rules", "Numbat YAML rules directory for canary PR replay")
	canary := fs.String("canary", "report", "Canary mode: report | open-prs")
	dryRun := fs.Bool("dry-run", false, "Print exact Gleaner detector comparison command without executing")
	if err := fs.Parse(args); err != nil {
		return err
	}
	res, err := gleaner.RunDetectorTune(context.Background(), gleaner.TuneOptions{
		SourceNDJSON: *input,
		ConfigPath:   *cfgPath,
		RulesDir:     *rulesDir,
		CanaryMode:   *canary,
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
