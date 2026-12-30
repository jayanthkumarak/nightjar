// Package gleaner provides a thin subprocess adapter to Perplexity's upstream
// Gleaner CLI for Guardian Mode 3 (overnight batch audits over pre-redacted
// sessions) and Mode 4 (detector comparison + canary PR rule-tuning replay).
// Nightjar never duplicates Gleaner's Batch API polling or PR-opening loops.
package gleaner

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jayanthkumarak/nightjar/internal/redact"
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
}

// Result reports the redacted export path, exact CLI invocation, and output.
type Result struct {
	RedactedExportPath string   `json:"redacted_export_path,omitempty"`
	ExportedLines      int      `json:"exported_lines,omitempty"`
	RedactionsApplied  int      `json:"redactions_applied,omitempty"`
	Command            []string `json:"command"`
	Stdout             string   `json:"stdout,omitempty"`
	DryRun             bool     `json:"dry_run,omitempty"`
}

// ExportRedactedNDJSON scrubs an existing Numbat NDJSON log with Nightjar's
// mandatory session-scoped redaction scrubber before any batch upload so raw
// secrets never leave the machine even during Mode 3/4 Gleaner runs. Mode 4
// (RunDetectorTune) also calls this to materialise a per-run redacted export
// (in a fresh private temp dir) before invoking `gleaner compare`; the raw
// source NDJSON is never passed to Gleaner in either mode. The destination
// is created with O_EXCL so a pre-existing file or symlink at dstPath is
// rejected rather than truncated or followed.
func ExportRedactedNDJSON(srcPath, dstPath string, ignorePaths []string) (lines int, redactions int, err error) {
	in, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, fmt.Errorf("open source ndjson: %w", err)
	}
	defer in.Close()

	exportDir := filepath.Dir(dstPath)
	if err := os.MkdirAll(exportDir, 0o700); err != nil {
		return 0, 0, fmt.Errorf("mkdir export dir: %w", err)
	}
	// MkdirAll does not tighten a pre-existing dir. Only chmod dirs we
	// manage — under os.TempDir() with our nightjar-gleaner prefix — never
	// a caller-chosen OutputDir.
	if isManagedExportDir(exportDir) {
		if err := os.Chmod(exportDir, 0o700); err != nil {
			return 0, 0, fmt.Errorf("chmod export dir: %w", err)
		}
	}
	out, err := os.OpenFile(dstPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, fmt.Errorf("create redacted export: %w", err)
	}
	defer out.Close()

	scrubber := redact.NewScrubber(ignorePaths)
	scanner := bufio.NewScanner(in)
	scanner.Buffer(make([]byte, 64*1024), 4*1024*1024)
	w := bufio.NewWriter(out)

	for scanner.Scan() {
		rawLine := strings.TrimSpace(scanner.Text())
		if rawLine == "" {
			continue
		}
		if scrubber.ShouldIgnore(rawLine) {
			continue
		}
		clean, _ := scrubber.Text(rawLine)
		if _, err := w.WriteString(clean + "\n"); err != nil {
			return lines, scrubber.RedactionCount(), err
		}
		lines++
	}
	if err := scanner.Err(); err != nil {
		return lines, scrubber.RedactionCount(), err
	}
	if err := w.Flush(); err != nil {
		return lines, scrubber.RedactionCount(), err
	}
	return lines, scrubber.RedactionCount(), nil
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

// RunBatchAudit prepares a pre-redacted NDJSON slice and invokes Gleaner in
// Mode 3 (--batch) unless DryRun is true. With no OutputDir, the redacted
// export lands in a fresh per-run private temp dir (never a predictable
// shared /tmp path); that dir is removed after live runs but kept under
// DryRun so the printed export path/command can be inspected.
func RunBatchAudit(ctx context.Context, opts BatchOptions) (Result, error) {
	if opts.ZeroDataRet {
		return Result{}, fmt.Errorf("Perplexity Batch API returns HTTP 403 for Zero Data Retention (ZDR) orgs; run live /v1/decisions instead of --batch")
	}
	bin := opts.GleanerBin
	if bin == "" {
		bin = "gleaner"
	}
	outDir := opts.OutputDir
	managedDir := ""
	if outDir == "" {
		dir, err := os.MkdirTemp("", "nightjar-gleaner-")
		if err != nil {
			return Result{}, fmt.Errorf("mkdir redacted export dir: %w", err)
		}
		outDir = dir
		managedDir = dir
		// Live runs consume the export once Gleaner finishes, so remove
		// the private temp dir on return. DryRun keeps it because the
		// printed command references its --input path for inspection.
		defer func() {
			if !opts.DryRun {
				os.RemoveAll(managedDir)
			}
		}()
	}
	exportPath := filepath.Join(outDir, "redacted-records.ndjson")
	lines, redactions, err := ExportRedactedNDJSON(opts.SourceNDJSON, exportPath, opts.IgnorePaths)
	if err != nil {
		if managedDir != "" {
			os.RemoveAll(managedDir)
		}
		return Result{}, err
	}

	args := []string{"audit", "--batch", "--input", exportPath}
	if opts.ConfigPath != "" {
		args = append(args, "--config", opts.ConfigPath)
	}
	res := Result{
		RedactedExportPath: exportPath,
		ExportedLines:      lines,
		RedactionsApplied:  redactions,
		Command:            append([]string{bin}, args...),
		DryRun:             opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	res.Stdout = string(out)
	if err != nil {
		return res, fmt.Errorf("gleaner batch failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return res, nil
}

// RunDetectorTune builds or runs Guardian Mode 4 (detector comparison + canary
// PR replay) via upstream Gleaner to continuously improve Numbat YAML rules.
// Before building the compare command it materialises a redacted export of
// SourceNDJSON via ExportRedactedNDJSON — the same mechanism Mode 3 uses —
// in a fresh per-run private temp dir, and passes only that export as
// --input; the raw source NDJSON never reaches Gleaner. The export is
// created even under DryRun (mirroring Mode 3) so the printed command's
// --input path exists and can be inspected.
func RunDetectorTune(ctx context.Context, opts TuneOptions) (Result, error) {
	if opts.ZeroDataRet {
		return Result{}, fmt.Errorf("Perplexity Batch API returns HTTP 403 for Zero Data Retention (ZDR) orgs; run live /v1/decisions instead of gleaner compare")
	}
	bin := opts.GleanerBin
	if bin == "" {
		bin = "gleaner"
	}
	mode := opts.CanaryMode
	if mode == "" {
		mode = "report"
	}

	// Materialise a redacted export (per-run private temp dir, never a
	// predictable shared /tmp path) and hand Gleaner only that export.
	var exportPath string
	var lines, redactions int
	if opts.SourceNDJSON != "" {
		exportDir, err := os.MkdirTemp("", "nightjar-gleaner-tune-")
		if err != nil {
			return Result{}, fmt.Errorf("mkdir redacted export dir: %w", err)
		}
		// Live runs consume the export once Gleaner finishes, so the
		// private temp dir is removed on return. DryRun keeps it
		// because the printed command references its --input path.
		defer func() {
			if !opts.DryRun {
				os.RemoveAll(exportDir)
			}
		}()
		exportPath = filepath.Join(exportDir, "records.redacted.ndjson")
		lines, redactions, err = ExportRedactedNDJSON(opts.SourceNDJSON, exportPath, opts.IgnorePaths)
		if err != nil {
			os.RemoveAll(exportDir)
			return Result{}, fmt.Errorf("export redacted records for gleaner compare: %w", err)
		}
	}

	args := []string{"compare", "--canary", mode}
	if opts.ConfigPath != "" {
		args = append(args, "--config", opts.ConfigPath)
	}
	if opts.RulesDir != "" {
		args = append(args, "--rules-dir", opts.RulesDir)
	}
	if exportPath != "" {
		args = append(args, "--input", exportPath)
	}
	res := Result{
		RedactedExportPath: exportPath,
		ExportedLines:      lines,
		RedactionsApplied:  redactions,
		Command:            append([]string{bin}, args...),
		DryRun:             opts.DryRun,
	}
	if opts.DryRun {
		return res, nil
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	out, err := cmd.CombinedOutput()
	res.Stdout = string(out)
	if err != nil {
		return res, fmt.Errorf("gleaner tune failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return res, nil
}
