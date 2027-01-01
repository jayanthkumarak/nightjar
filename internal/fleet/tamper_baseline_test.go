package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func w3HashBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func w3HashFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return w3HashBytes(raw)
}

func w3WriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestApprovedBaselineDetectsPersistentDriftWithoutMutating(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "agent.yaml")
	fileB := filepath.Join(dir, "hooks.json")
	w3WriteFile(t, fileA, "version: 1\nmode: enforce\n")
	w3WriteFile(t, fileB, "{\"hooks\":[]}\n")
	hashA := w3HashFile(t, fileA)
	hashB := w3HashFile(t, fileB)

	pub, _, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	input := map[string]string{fileA: hashA, fileB: hashB}
	b := NewApprovedBaseline("dev-1", pub, input)
	// Mutating the caller's map must not alter the baseline's clean copy.
	input[fileA] = strings.Repeat("0", 64)
	delete(input, fileB)

	now := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	if events := b.Check(now); len(events) != 0 {
		t.Fatalf("clean baseline reported events: %+v", events)
	}

	// Unauthorized modification.
	w3WriteFile(t, fileA, "version: 1\nmode: monitor\n")
	tamperedHash := w3HashFile(t, fileA)
	if tamperedHash == hashA {
		t.Fatal("test setup failed: file hash did not change")
	}

	events := b.Check(now)
	if len(events) != 1 {
		t.Fatalf("expected 1 drift event, got %+v", events)
	}
	ev := events[0]
	if ev.Kind != "approved_file_drift" || ev.Target != fileA {
		t.Fatalf("unexpected drift event: %+v", ev)
	}
	if !ev.CreatedAt.Equal(now) {
		t.Errorf("event CreatedAt = %s, want %s", ev.CreatedAt, now)
	}
	if !strings.Contains(ev.Detail, hashA[:12]) || !strings.Contains(ev.Detail, tamperedHash[:12]) {
		t.Errorf("drift detail should include short expected and actual hashes, got %q", ev.Detail)
	}

	// Crucial regression: a second Check while the file is still tampered MUST
	// still report non-compliant instead of silently absorbing the new hash.
	events2 := b.Check(now.Add(time.Minute))
	if len(events2) != 1 || events2[0].Kind != "approved_file_drift" || events2[0].Target != fileA {
		t.Fatalf("second check must keep reporting persistent drift, got %+v", events2)
	}
	events3 := b.Check(now.Add(2 * time.Minute))
	if len(events3) != 1 || events3[0].Kind != "approved_file_drift" {
		t.Fatalf("third check must keep reporting persistent drift, got %+v", events3)
	}

	// The approved baseline itself must still hold the original expected hash.
	if b.approved[fileA] != hashA {
		t.Fatalf("baseline was silently overwritten: got %q want %q", b.approved[fileA], hashA)
	}
	if b.approved[fileB] != hashB {
		t.Fatalf("untampered baseline entry changed: got %q want %q", b.approved[fileB], hashB)
	}

	// Restoring the approved content clears the drift.
	w3WriteFile(t, fileA, "version: 1\nmode: enforce\n")
	if events := b.Check(now.Add(3 * time.Minute)); len(events) != 0 {
		t.Fatalf("restored file should be compliant, got %+v", events)
	}
}

func TestApprovedBaselineReportsMissingAndUnreadableFiles(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing.conf")
	unreadable := filepath.Join(dir, "not-a-file")
	if err := os.Mkdir(unreadable, 0o700); err != nil {
		t.Fatalf("mkdir unreadable target: %v", err)
	}
	expected := strings.Repeat("c", 64)
	b := NewApprovedBaseline("dev-1", nil, map[string]string{
		missing:    expected,
		unreadable: expected,
	})

	now := time.Date(2027, 2, 1, 0, 0, 0, 0, time.UTC)
	events := b.Check(now)
	if len(events) != 2 {
		t.Fatalf("expected 2 events, got %+v", events)
	}
	byTarget := make(map[string]string, len(events))
	for _, ev := range events {
		byTarget[ev.Target] = ev.Kind
		if !ev.CreatedAt.Equal(now) {
			t.Errorf("event CreatedAt = %s, want %s", ev.CreatedAt, now)
		}
		if ev.Detail == "" {
			t.Errorf("event for %s has empty detail", ev.Target)
		}
	}
	if byTarget[missing] != "approved_file_missing" {
		t.Errorf("missing path event = %q, want approved_file_missing", byTarget[missing])
	}
	if byTarget[unreadable] != "approved_file_unreadable" {
		t.Errorf("unreadable path event = %q, want approved_file_unreadable", byTarget[unreadable])
	}

	// Missing/unreadable conditions persist across repeated checks.
	if again := b.Check(now.Add(time.Minute)); len(again) != 2 {
		t.Fatalf("repeated check should still report 2 events, got %+v", again)
	}
	if len(b.approved) != 2 {
		t.Fatalf("Check must not drop approved entries, got %d", len(b.approved))
	}
}

func TestApprovedBaselineApplyPolicyAndAntiRollback(t *testing.T) {
	dir := t.TempDir()
	p1 := filepath.Join(dir, "a.conf")
	p2 := filepath.Join(dir, "b.conf")
	w3WriteFile(t, p1, "alpha")
	w3WriteFile(t, p2, "beta")
	h1 := w3HashFile(t, p1)
	h2 := w3HashFile(t, p2)

	b := NewApprovedBaseline("dev-9", nil, map[string]string{p1: strings.Repeat("0", 64)})
	next := PolicyBundle{
		SchemaVersion:      PolicySchemaVersion,
		Version:            5,
		ApprovedFileHashes: map[string]string{p1: h1, p2: h2},
	}
	if err := b.ApplyPolicy(next); err != nil {
		t.Fatalf("ApplyPolicy v5: %v", err)
	}
	if b.policyVersion != 5 {
		t.Fatalf("policyVersion = %d, want 5", b.policyVersion)
	}
	if len(b.approved) != 2 || b.approved[p1] != h1 || b.approved[p2] != h2 {
		t.Fatalf("unexpected approved map after ApplyPolicy: %+v", b.approved)
	}

	// Mutating the applied bundle's map must not alter the baseline copy.
	next.ApprovedFileHashes[p1] = strings.Repeat("f", 64)
	next.ApprovedFileHashes[filepath.Join(dir, "injected.conf")] = strings.Repeat("e", 64)
	if b.approved[p1] != h1 || len(b.approved) != 2 {
		t.Fatalf("ApplyPolicy did not keep a clean copy of approved hashes: %+v", b.approved)
	}

	// Rollback to an older version is rejected and leaves state untouched.
	rollback := PolicyBundle{
		SchemaVersion:      PolicySchemaVersion,
		Version:            4,
		ApprovedFileHashes: map[string]string{p1: strings.Repeat("9", 64)},
	}
	if err := b.ApplyPolicy(rollback); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("expected ErrPolicyRollback, got %v", err)
	}
	if b.policyVersion != 5 || len(b.approved) != 2 || b.approved[p1] != h1 || b.approved[p2] != h2 {
		t.Fatalf("rollback must not mutate baseline, got version=%d approved=%+v", b.policyVersion, b.approved)
	}

	// Re-applying the same version refreshes the approved map.
	same := PolicyBundle{
		SchemaVersion:      PolicySchemaVersion,
		Version:            5,
		ApprovedFileHashes: map[string]string{p2: h2},
	}
	if err := b.ApplyPolicy(same); err != nil {
		t.Fatalf("ApplyPolicy same version: %v", err)
	}
	if b.policyVersion != 5 || len(b.approved) != 1 || b.approved[p2] != h2 {
		t.Fatalf("unexpected state after same-version apply: version=%d approved=%+v", b.policyVersion, b.approved)
	}
	if events := b.Check(time.Now().UTC()); len(events) != 0 {
		t.Fatalf("unchanged approved file should be compliant, got %+v", events)
	}
}

func TestApprovedBaselineRebaselineWithTokenAndReplayProtection(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "a.conf")
	fileB := filepath.Join(dir, "b.conf")
	w3WriteFile(t, fileA, "a-v1")
	w3WriteFile(t, fileB, "b-v1")
	hashA := w3HashFile(t, fileA)
	hashB := w3HashFile(t, fileB)

	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	b := NewApprovedBaseline("dev-42", pub, map[string]string{fileA: hashA, fileB: hashB})
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

	w3WriteFile(t, fileA, "a-v2-authorized")
	w3WriteFile(t, fileB, "b-v2-unauthorized")
	newHashA := w3HashFile(t, fileA)

	if events := b.Check(now); len(events) != 2 {
		t.Fatalf("expected drift on both files, got %+v", events)
	}

	tok, err := MintMaintenanceToken("dev-42", "sec-admin", "approved agent upgrade", time.Hour, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken: %v", err)
	}
	if err := b.RebaselineWithToken(tok, []string{fileA}, now); err != nil {
		t.Fatalf("RebaselineWithToken: %v", err)
	}
	if b.approved[fileA] != newHashA {
		t.Fatalf("approved hash for %s = %q, want %q", fileA, b.approved[fileA], newHashA)
	}
	if b.approved[fileB] != hashB {
		t.Fatalf("rebaseline must not touch unlisted paths: got %q want %q", b.approved[fileB], hashB)
	}

	events := b.Check(now.Add(time.Minute))
	if len(events) != 1 || events[0].Target != fileB || events[0].Kind != "approved_file_drift" {
		t.Fatalf("only unlisted drifted file should remain non-compliant, got %+v", events)
	}

	// Replaying the same token must be rejected.
	if err := b.RebaselineWithToken(tok, []string{fileA}, now.Add(2*time.Minute)); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("expected ErrTokenReplayed, got %v", err)
	}
	if _, used := b.usedNonces[tok.Nonce]; !used {
		t.Fatal("successful rebaseline must record the token nonce")
	}

	// A fresh token can authorize re-baselining the second path.
	tok2, err := MintMaintenanceToken("dev-42", "sec-admin", "approved agent upgrade", time.Hour, priv, now.Add(3*time.Minute))
	if err != nil {
		t.Fatalf("MintMaintenanceToken 2: %v", err)
	}
	if err := b.RebaselineWithToken(tok2, []string{fileB}, now.Add(4*time.Minute)); err != nil {
		t.Fatalf("RebaselineWithToken second path: %v", err)
	}
	if events := b.Check(now.Add(5 * time.Minute)); len(events) != 0 {
		t.Fatalf("expected fully compliant baseline after authorized rebaseline, got %+v", events)
	}
	if len(b.usedNonces) != 2 {
		t.Fatalf("expected 2 consumed nonces, got %d", len(b.usedNonces))
	}
}

func TestApprovedBaselineRebaselineRejectsInvalidTokens(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.conf")
	w3WriteFile(t, file, "v1")
	h := w3HashFile(t, file)

	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	otherPub, otherPriv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair other: %v", err)
	}
	b := NewApprovedBaseline("dev-7", pub, map[string]string{file: h})
	now := time.Date(2027, 4, 1, 8, 0, 0, 0, time.UTC)
	w3WriteFile(t, file, "v2")

	// Wrong device scope.
	wrongDevice, err := MintMaintenanceToken("dev-other", "sec-admin", "upgrade", time.Hour, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken wrong device: %v", err)
	}
	if err := b.RebaselineWithToken(wrongDevice, []string{file}, now); !errors.Is(err, ErrTokenDeviceMismatch) {
		t.Errorf("expected ErrTokenDeviceMismatch, got %v", err)
	}

	// Signed by a key other than the pinned policy key.
	wrongKey, err := MintMaintenanceToken("dev-7", "sec-admin", "upgrade", time.Hour, otherPriv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken wrong key: %v", err)
	}
	if err := b.RebaselineWithToken(wrongKey, []string{file}, now); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for wrong signing key, got %v", err)
	}

	// Expired token.
	expired, err := MintMaintenanceToken("dev-7", "sec-admin", "upgrade", 10*time.Minute, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken expired: %v", err)
	}
	if err := b.RebaselineWithToken(expired, []string{file}, now.Add(11*time.Minute)); !errors.Is(err, ErrTokenExpired) {
		t.Errorf("expected ErrTokenExpired, got %v", err)
	}

	// Validly signed token whose fields were tampered after signing.
	good, err := MintMaintenanceToken("dev-7", "sec-admin", "upgrade", time.Hour, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken good: %v", err)
	}
	tampered := good
	tampered.Reason = "unrelated change"
	if err := b.RebaselineWithToken(tampered, []string{file}, now); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature for tampered token, got %v", err)
	}

	// Baseline pinned to a different key must reject a token signed by priv.
	otherBaseline := NewApprovedBaseline("dev-7", otherPub, map[string]string{file: h})
	if err := otherBaseline.RebaselineWithToken(good, []string{file}, now); !errors.Is(err, ErrInvalidSignature) {
		t.Errorf("expected ErrInvalidSignature against other pinned key, got %v", err)
	}

	// Baseline with no pinned key cannot verify a token at all.
	noKeyBaseline := NewApprovedBaseline("dev-7", nil, map[string]string{file: h})
	if err := noKeyBaseline.RebaselineWithToken(good, []string{file}, now); err == nil {
		t.Error("expected error when baseline has no pinned key")
	}

	// Empty path list is rejected without consuming the nonce.
	if err := b.RebaselineWithToken(good, nil, now); err == nil {
		t.Error("expected error for empty rebaseline path list")
	}

	// None of the failed attempts may mutate the approved baseline or consume
	// the valid token's nonce.
	if b.approved[file] != h {
		t.Fatalf("failed rebaselines mutated approved hash: got %q want %q", b.approved[file], h)
	}
	if len(b.usedNonces) != 0 {
		t.Fatalf("failed rebaselines must not consume nonces, got %d", len(b.usedNonces))
	}
	if events := b.Check(now); len(events) != 1 || events[0].Kind != "approved_file_drift" {
		t.Fatalf("baseline should still report drift after rejected tokens, got %+v", events)
	}

	// The same valid token still works once presented correctly.
	if err := b.RebaselineWithToken(good, []string{file}, now); err != nil {
		t.Fatalf("valid token rejected after earlier failures: %v", err)
	}
	if events := b.Check(now); len(events) != 0 {
		t.Fatalf("expected compliant baseline after valid rebaseline, got %+v", events)
	}
	if len(b.usedNonces) != 1 {
		t.Fatalf("expected 1 consumed nonce, got %d", len(b.usedNonces))
	}
}

func TestApprovedBaselineRebaselineMissingPathIsAtomic(t *testing.T) {
	dir := t.TempDir()
	existing := filepath.Join(dir, "a.conf")
	w3WriteFile(t, existing, "v1")
	h := w3HashFile(t, existing)
	missing := filepath.Join(dir, "missing.conf")

	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	b := NewApprovedBaseline("dev-1", pub, map[string]string{existing: h})
	now := time.Date(2027, 5, 1, 0, 0, 0, 0, time.UTC)
	w3WriteFile(t, existing, "v2")
	newHash := w3HashFile(t, existing)

	tok, err := MintMaintenanceToken("dev-1", "sec-admin", "upgrade", time.Hour, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken: %v", err)
	}
	if err := b.RebaselineWithToken(tok, []string{existing, missing}, now); err == nil {
		t.Fatal("expected error when a requested path is missing")
	}
	if b.approved[existing] != h {
		t.Fatalf("partial rebaseline must not mutate existing path: got %q want %q", b.approved[existing], h)
	}
	if len(b.usedNonces) != 0 {
		t.Fatal("failed rebaseline must not consume the token nonce")
	}

	// The same token remains usable for a valid retry.
	if err := b.RebaselineWithToken(tok, []string{existing}, now); err != nil {
		t.Fatalf("retry with the same token: %v", err)
	}
	if b.approved[existing] != newHash {
		t.Fatalf("approved hash after retry = %q, want %q", b.approved[existing], newHash)
	}
	if events := b.Check(now); len(events) != 0 {
		t.Fatalf("expected compliant baseline after retry, got %+v", events)
	}
}

func TestApprovedBaselineConcurrentCheck(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.conf")
	w3WriteFile(t, file, "stable")
	h := w3HashFile(t, file)
	b := NewApprovedBaseline("dev-1", nil, map[string]string{file: h})

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if events := b.Check(time.Now().UTC()); len(events) != 0 {
					t.Errorf("unexpected tamper events: %+v", events)
				}
			}
		}()
	}
	wg.Wait()
}

func TestApprovedBaselineNoncePersistenceAcrossRestart(t *testing.T) {
	dir := t.TempDir()
	fileA := filepath.Join(dir, "a.conf")
	w3WriteFile(t, fileA, "v1")
	hashA := w3HashFile(t, fileA)
	noncePath := filepath.Join(dir, "used-nonces.json")

	pub, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	now := time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC)

	b1 := NewApprovedBaseline("dev-persist", pub, map[string]string{fileA: hashA})
	if err := b1.SetNonceStorePath(noncePath); err != nil {
		t.Fatalf("SetNonceStorePath b1: %v", err)
	}
	w3WriteFile(t, fileA, "v2")
	tok, err := MintMaintenanceToken("dev-persist", "sec-admin", "upgrade", time.Hour, priv, now)
	if err != nil {
		t.Fatalf("MintMaintenanceToken: %v", err)
	}
	if err := b1.RebaselineWithToken(tok, []string{fileA}, now); err != nil {
		t.Fatalf("b1 RebaselineWithToken: %v", err)
	}

	// Simulate process restart: fresh ApprovedBaseline loads persisted nonces and rejects replay.
	b2 := NewApprovedBaseline("dev-persist", pub, map[string]string{fileA: w3HashFile(t, fileA)})
	if err := b2.SetNonceStorePath(noncePath); err != nil {
		t.Fatalf("SetNonceStorePath b2: %v", err)
	}
	w3WriteFile(t, fileA, "v3-attacker")
	if err := b2.RebaselineWithToken(tok, []string{fileA}, now.Add(5*time.Minute)); !errors.Is(err, ErrTokenReplayed) {
		t.Fatalf("M7 violated: expected ErrTokenReplayed after restart, got %v", err)
	}
}
