package gleaner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBatchExportRedactsSecretsAndRespectsZDR(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "records.ndjson")
	raw := `{"record_type":"event","kind":"command.exec","payload":{"command":"export AWS_SECRET=AKIAIOSFODNN7EXAMPLE && echo ok"}}` + "\n" +
		`{"record_type":"event","kind":"file.read","payload":{"path":"/private-vault/secrets.txt"}}` + "\n"
	if err := os.WriteFile(src, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	// ZDR orgs must fail clearly before attempting Batch API.
	if _, err := RunBatchAudit(context.Background(), BatchOptions{
		SourceNDJSON: src,
		OutputDir:    tmp,
		ZeroDataRet:  true,
		DryRun:       true,
	}); err == nil {
		t.Fatal("expected ZDR guard error for --batch")
	}

	res, err := RunBatchAudit(context.Background(), BatchOptions{
		SourceNDJSON: src,
		OutputDir:    tmp,
		IgnorePaths:  []string{"/private-vault"},
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("RunBatchAudit dry-run failed: %v", err)
	}
	if res.ExportedLines != 1 || res.RedactionsApplied == 0 {
		t.Fatalf("unexpected batch export metrics: %+v", res)
	}
	exported, err := os.ReadFile(res.RedactedExportPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(exported), "AKIAIOSFODNN7EXAMPLE") {
		t.Fatalf("raw AWS key leaked into batch export: %s", string(exported))
	}
	if strings.Contains(string(exported), "/private-vault") {
		t.Fatalf("ignored path leaked into batch export: %s", string(exported))
	}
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

func TestRunDetectorTuneRedactsBeforeCompare(t *testing.T) {
	tmp := t.TempDir()
	src := filepath.Join(tmp, "records.ndjson")
	secret := "ghp_1234567890abcdefghijklmnopQRSTUV"
	raw := `{"record_type":"event","kind":"command.exec","payload":{"command":"echo ` + secret + `"}}` + "\n" +
		`{"record_type":"event","kind":"command.exec","payload":{"command":"echo ok"}}` + "\n" +
		`{"record_type":"event","kind":"file.read","payload":{"path":"/private-vault/secrets.txt"}}` + "\n"
	if err := os.WriteFile(src, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}

	argvCapture := filepath.Join(tmp, "argv.txt")
	inputCapture := filepath.Join(tmp, "input.ndjson")
	t.Setenv("NIGHTJAR_FAKE_ARGV", argvCapture)
	t.Setenv("NIGHTJAR_FAKE_INPUT_CONTENT", inputCapture)
	fakeBin := filepath.Join(tmp, "fake-gleaner")
	fakeScript := "#!/bin/sh\n" +
		"printf '%s\\n' \"$@\" > \"$NIGHTJAR_FAKE_ARGV\"\n" +
		"prev=\"\"\n" +
		"for a in \"$@\"; do\n" +
		"  if [ \"$prev\" = \"--input\" ]; then cp \"$a\" \"$NIGHTJAR_FAKE_INPUT_CONTENT\"; fi\n" +
		"  prev=\"$a\"\n" +
		"done\n" +
		"printf 'ok\\n'\n"
	if err := os.WriteFile(fakeBin, []byte(fakeScript), 0o755); err != nil {
		t.Fatal(err)
	}

	inputArg := func(cmd []string) string {
		for i, a := range cmd {
			if a == "--input" && i+1 < len(cmd) {
				return cmd[i+1]
			}
		}
		return ""
	}

	// ZDR must refuse before Gleaner is invoked, mirroring Mode 3.
	if _, err := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin:   fakeBin,
		SourceNDJSON: src,
		ZeroDataRet:  true,
	}); err == nil {
		t.Fatal("expected ZDR guard error for compare")
	}
	if _, err := os.Stat(argvCapture); !os.IsNotExist(err) {
		t.Fatalf("gleaner must not run under ZDR (argv capture err=%v)", err)
	}

	// DryRun: printed command must show the redacted export as --input,
	// and that export must already exist on disk.
	dry, err := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin:   fakeBin,
		SourceNDJSON: src,
		IgnorePaths:  []string{"/private-vault"},
		DryRun:       true,
	})
	if err != nil {
		t.Fatalf("RunDetectorTune dry-run failed: %v", err)
	}
	dryInput := inputArg(dry.Command)
	if dryInput == "" || dryInput == src {
		t.Fatalf("dry-run --input must be the redacted export, not the raw source: %q (%v)", dryInput, dry.Command)
	}
	if dry.RedactedExportPath != dryInput {
		t.Fatalf("dry-run RedactedExportPath %q != --input %q", dry.RedactedExportPath, dryInput)
	}
	if exported, err := os.ReadFile(dryInput); err != nil {
		t.Fatalf("dry-run export does not exist: %v", err)
	} else if strings.Contains(string(exported), secret) || !strings.Contains(string(exported), "[REDACTED:") {
		t.Fatalf("dry-run export not redacted: %s", string(exported))
	}

	// Real run via the fake gleaner binary: it copies the --input file
	// during the run, proving the export existed with redacted content
	// at invocation time and that argv never carried the raw source.
	res, err := RunDetectorTune(context.Background(), TuneOptions{
		GleanerBin:   fakeBin,
		SourceNDJSON: src,
		IgnorePaths:  []string{"/private-vault"},
	})
	if err != nil {
		t.Fatalf("RunDetectorTune failed: %v", err)
	}
	argv, err := os.ReadFile(argvCapture)
	if err != nil {
		t.Fatalf("fake gleaner did not run: %v", err)
	}
	if strings.Contains(string(argv), src) {
		t.Fatalf("raw source leaked into gleaner argv: %s", string(argv))
	}
	gotInput := inputArg(res.Command)
	if gotInput == "" || gotInput == src {
		t.Fatalf("--input must be the redacted export, not the raw source: %q (%v)", gotInput, res.Command)
	}
	if !strings.Contains(string(argv), gotInput) {
		t.Fatalf("gleaner argv does not contain export --input %q: %s", gotInput, string(argv))
	}
	duringRun, err := os.ReadFile(inputCapture)
	if err != nil {
		t.Fatalf("export did not exist during gleaner run: %v", err)
	}
	if strings.Contains(string(duringRun), secret) {
		t.Fatalf("raw secret leaked into tune export: %s", string(duringRun))
	}
	if !strings.Contains(string(duringRun), "[REDACTED:") {
		t.Fatalf("expected [REDACTED: alias in tune export: %s", string(duringRun))
	}
	if !strings.Contains(string(duringRun), "echo ok") {
		t.Fatalf("normal line lost from tune export: %s", string(duringRun))
	}
	if strings.Contains(string(duringRun), "/private-vault") {
		t.Fatalf("ignored path leaked into tune export: %s", string(duringRun))
	}
	if res.ExportedLines != 2 || res.RedactionsApplied == 0 {
		t.Fatalf("unexpected tune export metrics: %+v", res)
	}
}
