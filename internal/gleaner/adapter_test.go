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
