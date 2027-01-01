package fleet

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/store"
)

// fleetTestStore opens a file-backed FleetStore in a private temp directory.
func fleetTestStore(t *testing.T) (*FleetStore, string) {
	t.Helper()
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "fleet.db")
	s, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("OpenFleetStore: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, dbPath
}

// fleetTestNow is a fixed, deterministic clock for most tests.
var fleetTestNow = time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)

func fleetMintToken(t *testing.T, id string, maxUses int, expires time.Time) EnrollmentToken {
	t.Helper()
	plain, hash, err := GenerateOpaqueToken("njf_enr_")
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	t.Logf("token %s plain=%s", id, plain)
	return EnrollmentToken{
		ID:        id,
		Label:     "label-" + id,
		TokenHash: hash,
		MaxUses:   maxUses,
		ExpiresAt: expires,
		CreatedAt: fleetTestNow,
	}
}

func fleetEnrollDev(tokenHash string, n int) (string, Device) {
	plain, hash, err := GenerateOpaqueToken("njf_dev_")
	if err != nil {
		panic(err)
	}
	dev := Device{
		DeviceID:      fmt.Sprintf("dev-%d", n),
		Hostname:      fmt.Sprintf("host-%d", n),
		OS:            "darwin",
		Arch:          "arm64",
		AgentVersion:  "1.0.0",
		UserRef:       "user@example.com",
		TokenHash:     hash,
		Sensors:       []SensorStatus{{Kind: "numbat", Installed: true, Active: true}},
		PolicyVersion: 1,
	}
	_ = plain
	return tokenHash, dev
}

func TestOpenFleetStoreFilePermissions(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "nested", "fleet.db")
	s, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("OpenFleetStore: %v", err)
	}
	defer func() { _ = s.Close() }()

	info, err := os.Stat(dbPath)
	if err != nil {
		t.Fatalf("stat db: %v", err)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("db file perm = %o, want 0600", perm)
		}
		dirInfo, err := os.Stat(filepath.Dir(dbPath))
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm&0o077 != 0 {
			t.Fatalf("db dir perm = %o, want no group/other bits", perm)
		}
	}

	// Reopening the same path must succeed (idempotent schema).
	s2, err := OpenFleetStore(dbPath)
	if err != nil {
		t.Fatalf("reopen OpenFleetStore: %v", err)
	}
	if err := s2.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestEnrollmentTokenLifecycle(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	tok := fleetMintToken(t, "tok-1", 5, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}

	list, err := s.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if len(list) != 1 {
		t.Fatalf("len(list) = %d, want 1", len(list))
	}
	got := list[0]
	if got.ID != tok.ID || got.TokenHash != tok.TokenHash || got.MaxUses != 5 || got.Uses != 0 || got.Revoked {
		t.Fatalf("stored token mismatch: %+v", got)
	}
	if !got.ExpiresAt.Equal(tok.ExpiresAt) || !got.CreatedAt.Equal(fleetTestNow) {
		t.Fatalf("token timestamps mismatch: expires=%v created=%v", got.ExpiresAt, got.CreatedAt)
	}

	// Duplicate id must fail (primary key).
	if err := s.CreateEnrollmentToken(ctx, tok); err == nil {
		t.Fatal("duplicate token id accepted")
	}

	if err := s.RevokeEnrollmentToken(ctx, "tok-1"); err != nil {
		t.Fatalf("RevokeEnrollmentToken: %v", err)
	}
	list, err = s.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens after revoke: %v", err)
	}
	if !list[0].Revoked {
		t.Fatal("token not marked revoked")
	}

	// Revoked token must not enroll.
	_, dev := fleetEnrollDev(tok.TokenHash, 1)
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("revoked token enroll err = %v, want ErrInvalidEnrollmentToken", err)
	}

	// Unknown token id on revoke.
	if err := s.RevokeEnrollmentToken(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RevokeEnrollmentToken unknown err = %v, want ErrNotFound", err)
	}
}

func TestConsumeEnrollmentTokenExpiredAndUnknownAndExhausted(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	// Unknown hash.
	_, dev := fleetEnrollDev("deadbeef", 1)
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, "deadbeef", dev, fleetTestNow); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("unknown token err = %v, want ErrInvalidEnrollmentToken", err)
	}

	// Expired token.
	exp := fleetMintToken(t, "tok-exp", 3, fleetTestNow.Add(-time.Minute))
	if err := s.CreateEnrollmentToken(ctx, exp); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	_, dev2 := fleetEnrollDev(exp.TokenHash, 2)
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, exp.TokenHash, dev2, fleetTestNow); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("expired token err = %v, want ErrInvalidEnrollmentToken", err)
	}

	// Exhausted token (max_uses reached).
	tok := fleetMintToken(t, "tok-2", 2, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	for i := 0; i < 2; i++ {
		_, dev := fleetEnrollDev(tok.TokenHash, i)
		if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow); err != nil {
			t.Fatalf("enroll %d: %v", i, err)
		}
	}
	_, dev3 := fleetEnrollDev(tok.TokenHash, 3)
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev3, fleetTestNow); !errors.Is(err, ErrInvalidEnrollmentToken) {
		t.Fatalf("exhausted token err = %v, want ErrInvalidEnrollmentToken", err)
	}
	list, _ := s.ListEnrollmentTokens(ctx)
	for _, tk := range list {
		if tk.ID == "tok-2" && tk.Uses != 2 {
			t.Fatalf("uses = %d, want 2", tk.Uses)
		}
	}
}

func TestConsumeEnrollmentTokenAtomicRace(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	const maxUses = 3
	const goroutines = 12
	tok := fleetMintToken(t, "tok-race", maxUses, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}

	var okCount, failCount int64
	var wg sync.WaitGroup
	var mu sync.Mutex
	enrolled := make(map[string]bool)
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			_, dev := fleetEnrollDev(tok.TokenHash, n)
			dev.DeviceID = fmt.Sprintf("race-dev-%d", n)
			got, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow)
			if err != nil {
				if !errors.Is(err, ErrInvalidEnrollmentToken) {
					t.Errorf("goroutine %d unexpected err: %v", n, err)
				}
				atomic.AddInt64(&failCount, 1)
				return
			}
			if got.DeviceID != dev.DeviceID || got.Status != DeviceStatusActive {
				t.Errorf("goroutine %d bad device: %+v", n, got)
			}
			mu.Lock()
			enrolled[dev.DeviceID] = true
			mu.Unlock()
			atomic.AddInt64(&okCount, 1)
		}(i)
	}
	wg.Wait()

	if okCount != maxUses {
		t.Fatalf("successful enrolls = %d, want %d", okCount, maxUses)
	}
	if failCount != goroutines-maxUses {
		t.Fatalf("failed enrolls = %d, want %d", failCount, goroutines-maxUses)
	}
	list, err := s.ListEnrollmentTokens(ctx)
	if err != nil {
		t.Fatalf("ListEnrollmentTokens: %v", err)
	}
	if list[0].Uses != maxUses {
		t.Fatalf("final uses = %d, want %d", list[0].Uses, maxUses)
	}
	if len(enrolled) != maxUses {
		t.Fatalf("distinct enrolled devices = %d, want %d", len(enrolled), maxUses)
	}
}

func TestEnrollAuthenticateAndGetDevice(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	tok := fleetMintToken(t, "tok-auth", 5, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	plain, hash, err := GenerateOpaqueToken("njf_dev_")
	if err != nil {
		t.Fatalf("GenerateOpaqueToken: %v", err)
	}
	dev := Device{
		DeviceID:     "dev-auth",
		Hostname:     "macbook-pro",
		OS:           "darwin",
		Arch:         "arm64",
		AgentVersion: "1.2.3",
		UserRef:      "jane@example.com",
		TokenHash:    hash,
		Sensors:      []SensorStatus{{Kind: "santa", Installed: true, Active: true, Version: "2025.1"}},
	}
	enrolled, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow)
	if err != nil {
		t.Fatalf("ConsumeEnrollmentTokenAndEnroll: %v", err)
	}
	if enrolled.Status != DeviceStatusActive || !enrolled.EnrolledAt.Equal(fleetTestNow) {
		t.Fatalf("bad enrolled device: %+v", enrolled)
	}

	got, found, err := s.GetDevice(ctx, "dev-auth")
	if err != nil || !found {
		t.Fatalf("GetDevice: found=%v err=%v", found, err)
	}
	if got.Hostname != "macbook-pro" || got.TokenHash != hash || len(got.Sensors) != 1 || got.Sensors[0].Kind != "santa" {
		t.Fatalf("GetDevice mismatch: %+v", got)
	}

	_, found, err = s.GetDevice(ctx, "missing")
	if err != nil || found {
		t.Fatalf("GetDevice missing: found=%v err=%v", found, err)
	}

	// Correct plaintext token authenticates.
	auth, err := s.AuthenticateDevice(ctx, plain)
	if err != nil {
		t.Fatalf("AuthenticateDevice: %v", err)
	}
	if auth.DeviceID != "dev-auth" {
		t.Fatalf("authenticated device id = %s", auth.DeviceID)
	}

	// Wrong token.
	if _, err := s.AuthenticateDevice(ctx, "njf_dev_wrong"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("wrong token err = %v, want ErrUnauthorized", err)
	}
	// Empty token.
	if _, err := s.AuthenticateDevice(ctx, ""); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("empty token err = %v, want ErrUnauthorized", err)
	}

	// Revoked device authenticates as revoked (never as valid).
	if err := s.RevokeDevice(ctx, "dev-auth", fleetTestNow); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if _, err := s.AuthenticateDevice(ctx, plain); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked auth err = %v, want ErrDeviceRevoked", err)
	}
}

func TestHeartbeatUpdatesAndStaleComputation(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	tok := fleetMintToken(t, "tok-hb", 5, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	_, hash, _ := GenerateOpaqueToken("njf_dev_")
	dev := Device{DeviceID: "dev-hb", Hostname: "old-host", OS: "linux", Arch: "amd64",
		AgentVersion: "0.9.0", TokenHash: hash}
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	later := fleetTestNow.Add(30 * time.Minute)
	req := HeartbeatRequest{
		AgentVersion:  "1.1.0",
		Hostname:      "new-host",
		OS:            "darwin", // changed
		Arch:          "",       // empty: preserved
		PolicyVersion: 4,
		Sensors:       []SensorStatus{{Kind: "numbat", Installed: true, Active: true}},
	}
	updated, err := s.RecordHeartbeat(ctx, "dev-hb", req, later)
	if err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	if updated.AgentVersion != "1.1.0" || updated.Hostname != "new-host" || updated.OS != "darwin" {
		t.Fatalf("heartbeat did not update facts: %+v", updated)
	}
	if updated.Arch != "amd64" {
		t.Fatalf("empty arch should be preserved, got %q", updated.Arch)
	}
	if updated.PolicyVersion != 4 || len(updated.Sensors) != 1 || !updated.LastSeenAt.Equal(later) {
		t.Fatalf("heartbeat fields wrong: %+v", updated)
	}

	// Stale computation: within window stays active.
	devices, err := s.ListDevices(ctx, time.Hour, later)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if devices[0].Status != DeviceStatusActive {
		t.Fatalf("status = %s, want active", devices[0].Status)
	}

	// Beyond window becomes stale.
	muchLater := later.Add(2 * time.Hour)
	devices, err = s.ListDevices(ctx, time.Hour, muchLater)
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if devices[0].Status != DeviceStatusStale {
		t.Fatalf("status = %s, want stale", devices[0].Status)
	}
	// Exactly at the boundary is not yet stale (strictly greater required).
	devices, err = s.ListDevices(ctx, time.Hour, later.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListDevices boundary: %v", err)
	}
	if devices[0].Status != DeviceStatusActive {
		t.Fatalf("boundary status = %s, want active", devices[0].Status)
	}

	// Heartbeat after revocation is rejected, and revoked devices are never
	// reported stale.
	if err := s.RevokeDevice(ctx, "dev-hb", muchLater); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	if _, err := s.RecordHeartbeat(ctx, "dev-hb", req, muchLater.Add(time.Minute)); !errors.Is(err, ErrDeviceRevoked) {
		t.Fatalf("revoked heartbeat err = %v, want ErrDeviceRevoked", err)
	}
	devices, err = s.ListDevices(ctx, time.Hour, muchLater.Add(time.Hour))
	if err != nil {
		t.Fatalf("ListDevices: %v", err)
	}
	if devices[0].Status != DeviceStatusRevoked {
		t.Fatalf("revoked device status = %s, want revoked", devices[0].Status)
	}
	if devices[0].RevokedAt == nil || !devices[0].RevokedAt.Equal(muchLater) {
		t.Fatalf("revoked_at not recorded: %+v", devices[0].RevokedAt)
	}

	// Unknown device heartbeat / revoke.
	if _, err := s.RecordHeartbeat(ctx, "ghost", req, later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown heartbeat err = %v, want ErrNotFound", err)
	}
	if err := s.RevokeDevice(ctx, "ghost", later); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown revoke err = %v, want ErrNotFound", err)
	}
}

func TestSignedPolicyMonotonicStorage(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	// Empty store.
	latest, err := s.LatestSignedPolicy(ctx)
	if err != nil || latest != nil {
		t.Fatalf("LatestSignedPolicy empty: %v %+v", err, latest)
	}
	next, err := s.NextPolicyVersion(ctx)
	if err != nil || next != 1 {
		t.Fatalf("NextPolicyVersion empty: %d %v", next, err)
	}

	_, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	sign := func(version int64) SignedPolicyBundle {
		signed, err := SignPolicyBundle(PolicyBundle{
			SchemaVersion: PolicySchemaVersion,
			Version:       version,
			PublishedBy:   "sec-admin",
			HeartbeatSec:  60,
			Sensors:       map[string]SensorPolicy{"numbat": {Enabled: true, Mode: "enforce"}},
		}, priv)
		if err != nil {
			t.Fatalf("SignPolicyBundle v%d: %v", version, err)
		}
		return signed
	}

	v1 := sign(1)
	if err := s.SaveSignedPolicy(ctx, v1, "sec-admin", fleetTestNow); err != nil {
		t.Fatalf("SaveSignedPolicy v1: %v", err)
	}
	v2 := sign(2)
	if err := s.SaveSignedPolicy(ctx, v2, "sec-admin", fleetTestNow.Add(time.Minute)); err != nil {
		t.Fatalf("SaveSignedPolicy v2: %v", err)
	}

	// Rollback attempt: same and lower versions must be rejected.
	if err := s.SaveSignedPolicy(ctx, v2, "sec-admin", fleetTestNow); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("duplicate version err = %v, want ErrPolicyRollback", err)
	}
	if err := s.SaveSignedPolicy(ctx, v1, "sec-admin", fleetTestNow); !errors.Is(err, ErrPolicyRollback) {
		t.Fatalf("downgrade err = %v, want ErrPolicyRollback", err)
	}

	latest, err = s.LatestSignedPolicy(ctx)
	if err != nil {
		t.Fatalf("LatestSignedPolicy: %v", err)
	}
	if latest == nil || latest.Version != 2 || string(latest.PayloadJSON) != string(v2.PayloadJSON) ||
		latest.SignatureB64 != v2.SignatureB64 || latest.PublicKeyB64 != v2.PublicKeyB64 {
		t.Fatalf("latest policy mismatch: %+v", latest)
	}
	next, err = s.NextPolicyVersion(ctx)
	if err != nil || next != 3 {
		t.Fatalf("NextPolicyVersion: %d %v", next, err)
	}
}

func TestAlertUpsertAndResolution(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	// Enroll a device so hostname join works.
	tok := fleetMintToken(t, "tok-alert", 5, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	_, hash, _ := GenerateOpaqueToken("njf_dev_")
	dev := Device{DeviceID: "dev-alert", Hostname: "alert-host", TokenHash: hash}
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, dev, fleetTestNow); err != nil {
		t.Fatalf("enroll: %v", err)
	}

	mk := func(id, sev string) store.AlertRecord {
		return store.AlertRecord{
			AlertID:          id,
			SessionKey:       "sess-1",
			Agent:            "numbat",
			Verdict:          "malicious",
			Severity:         sev,
			Reason:           "rule match " + id,
			ResolutionStatus: "open",
			CreatedAt:        fleetTestNow,
			UpdatedAt:        fleetTestNow,
		}
	}

	n, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat",
		[]store.AlertRecord{mk("al-1", "high"), mk("al-2", "low")}, fleetTestNow)
	if err != nil || n != 2 {
		t.Fatalf("UpsertFleetAlerts: n=%d err=%v", n, err)
	}

	alerts, err := s.ListFleetAlerts(ctx, "open", "", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts: %v", err)
	}
	if len(alerts) != 2 {
		t.Fatalf("open alerts = %d, want 2", len(alerts))
	}
	if alerts[0].Hostname != "alert-host" {
		t.Fatalf("hostname join failed: %+v", alerts[0])
	}

	// Filter by severity.
	high, err := s.ListFleetAlerts(ctx, "open", "high", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts severity: %v", err)
	}
	if len(high) != 1 || high[0].AlertID != "al-1" {
		t.Fatalf("severity filter: %+v", high)
	}

	// Human resolution.
	if err := s.ResolveFleetAlert(ctx, "dev-alert", "al-1", "resolved", "jane", fleetTestNow.Add(time.Minute)); err != nil {
		t.Fatalf("ResolveFleetAlert: %v", err)
	}
	resolved, err := s.ListFleetAlerts(ctx, "resolved", "", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts resolved: %v", err)
	}
	if len(resolved) != 1 || resolved[0].ResolvedBy != "jane" {
		t.Fatalf("resolved alert: %+v", resolved)
	}

	// Re-ingest the same alert at equal severity: resolution must be
	// preserved even though the payload refreshes.
	again := mk("al-1", "high")
	again.Reason = "rule match al-1 v2"
	again.ResolutionStatus = "open"
	if _, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat", []store.AlertRecord{again}, fleetTestNow.Add(2*time.Minute)); err != nil {
		t.Fatalf("re-ingest: %v", err)
	}
	all, err := s.ListFleetAlerts(ctx, "", "", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts all: %v", err)
	}
	for _, a := range all {
		if a.AlertID == "al-1" {
			if a.ResolutionStatus != "resolved" || a.ResolvedBy != "jane" {
				t.Fatalf("human resolution clobbered: %+v", a)
			}
			if a.Record.Reason != "rule match al-1 v2" {
				t.Fatalf("payload not refreshed: %+v", a.Record)
			}
		}
	}

	// Re-ingest at higher severity: alert must reopen.
	esc := mk("al-1", "critical")
	esc.ResolutionStatus = "open"
	if _, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat", []store.AlertRecord{esc}, fleetTestNow.Add(3*time.Minute)); err != nil {
		t.Fatalf("escalate re-ingest: %v", err)
	}
	openCritical, err := s.ListFleetAlerts(ctx, "open", "critical", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts critical: %v", err)
	}
	if len(openCritical) != 1 || openCritical[0].AlertID != "al-1" {
		t.Fatalf("escalated alert not reopened: %+v", openCritical)
	}

	// H2: Compromised endpoint cannot self-resolve on insert or downgrade severity on upsert.
	selfResolved := mk("al-3", "high")
	selfResolved.ResolutionStatus = "resolved"
	if _, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat", []store.AlertRecord{selfResolved}, fleetTestNow.Add(4*time.Minute)); err != nil {
		t.Fatalf("self-resolved ingest: %v", err)
	}
	downgraded := mk("al-1", "low")
	downgraded.ResolutionStatus = "resolved"
	if _, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat", []store.AlertRecord{downgraded}, fleetTestNow.Add(5*time.Minute)); err != nil {
		t.Fatalf("downgraded ingest: %v", err)
	}
	allAfterH2, err := s.ListFleetAlerts(ctx, "", "", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts after H2: %v", err)
	}
	for _, a := range allAfterH2 {
		if a.AlertID == "al-3" && a.ResolutionStatus != "open" {
			t.Fatalf("H2 violated: endpoint self-resolved alert on insert: %+v", a)
		}
		if a.AlertID == "al-1" && (a.Record.Severity != "critical" || a.ResolutionStatus != "open") {
			t.Fatalf("H2 violated: endpoint downgraded or closed alert: %+v", a)
		}
	}

	// H3: Resolving colliding alert_id on dev-alert must not affect dev-alert-2.
	tok2 := fleetMintToken(t, "tok-alert-2", 2, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok2); err != nil {
		t.Fatalf("CreateEnrollmentToken 2: %v", err)
	}
	_, hash2, _ := GenerateOpaqueToken("njf_dev_")
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok2.TokenHash, Device{
		DeviceID:  "dev-alert-2",
		Hostname:  "alert-host-2",
		TokenHash: hash2,
	}, fleetTestNow); err != nil {
		t.Fatalf("enroll dev-alert-2: %v", err)
	}
	if _, err := s.UpsertFleetAlerts(ctx, "dev-alert-2", "numbat", []store.AlertRecord{mk("al-1", "critical")}, fleetTestNow.Add(6*time.Minute)); err != nil {
		t.Fatalf("ingest colliding alert on dev-alert-2: %v", err)
	}
	if err := s.ResolveFleetAlert(ctx, "dev-alert", "al-1", "resolved", "jane", fleetTestNow.Add(7*time.Minute)); err != nil {
		t.Fatalf("ResolveFleetAlert scoped: %v", err)
	}
	openAfterScoped, err := s.ListFleetAlerts(ctx, "open", "critical", 0)
	if err != nil {
		t.Fatalf("ListFleetAlerts open critical: %v", err)
	}
	if len(openAfterScoped) != 1 || openAfterScoped[0].DeviceID != "dev-alert-2" {
		t.Fatalf("H3 violated: resolving dev-alert/al-1 affected dev-alert-2: %+v", openAfterScoped)
	}

	// H1: Re-enrolling an existing/revoked device_id must fail instead of overwriting it.
	if err := s.RevokeDevice(ctx, "dev-alert-2", fleetTestNow.Add(8*time.Minute)); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}
	_, hash3, _ := GenerateOpaqueToken("njf_dev_")
	if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok2.TokenHash, Device{
		DeviceID:  "dev-alert-2",
		Hostname:  "hijacked-host",
		TokenHash: hash3,
	}, fleetTestNow.Add(9*time.Minute)); err == nil {
		t.Fatal("H1 violated: re-enrolling existing revoked device_id succeeded")
	}

	// Invalid resolution status and unknown alert id.
	if err := s.ResolveFleetAlert(ctx, "dev-alert", "al-1", "bogus", "jane", fleetTestNow); err == nil {
		t.Fatal("invalid resolution status accepted")
	}
	if err := s.ResolveFleetAlert(ctx, "dev-alert", "ghost-alert", "resolved", "jane", fleetTestNow); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown alert err = %v, want ErrNotFound", err)
	}

	// Empty batch is a no-op.
	if n, err := s.UpsertFleetAlerts(ctx, "dev-alert", "numbat", nil, fleetTestNow); err != nil || n != 0 {
		t.Fatalf("empty batch: n=%d err=%v", n, err)
	}

	// Limit is honored.
	limited, err := s.ListFleetAlerts(ctx, "", "", 1)
	if err != nil {
		t.Fatalf("ListFleetAlerts limited: %v", err)
	}
	if len(limited) != 1 {
		t.Fatalf("limit not honored: %d", len(limited))
	}
}

func TestTamperIngest(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	tok := fleetMintToken(t, "tok-tamper", 5, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	for i, id := range []string{"dev-a", "dev-b"} {
		_, hash, _ := GenerateOpaqueToken("njf_dev_")
		d := Device{DeviceID: id, Hostname: "host-" + id, TokenHash: hash}
		if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, d, fleetTestNow.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("enroll %s: %v", id, err)
		}
	}

	events := []store.TamperEvent{
		{Kind: "sensor_stop", Target: "numbat", Detail: "launchctl unload", CreatedAt: fleetTestNow},
		{Kind: "config_drift", Target: "/etc/nightjar.conf", Detail: "hash mismatch", CreatedAt: fleetTestNow},
	}
	n, err := s.RecordFleetTamper(ctx, "dev-a", "numbat", events, fleetTestNow)
	if err != nil || n != 2 {
		t.Fatalf("RecordFleetTamper: n=%d err=%v", n, err)
	}
	if n, err := s.RecordFleetTamper(ctx, "dev-b", "santa", events[:1], fleetTestNow); err != nil || n != 1 {
		t.Fatalf("RecordFleetTamper dev-b: n=%d err=%v", n, err)
	}

	// Device-scoped listing.
	got, err := s.ListFleetTamper(ctx, "dev-a", 0)
	if err != nil {
		t.Fatalf("ListFleetTamper: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("dev-a tamper events = %d, want 2", len(got))
	}
	if got[0].Hostname != "host-dev-a" {
		t.Fatalf("hostname join failed: %+v", got[0])
	}
	if got[0].Event.Kind != "config_drift" || got[1].Event.Kind != "sensor_stop" {
		t.Fatalf("newest-first order broken: %+v", got)
	}

	// Fleet-wide listing and limit.
	all, err := s.ListFleetTamper(ctx, "", 0)
	if err != nil {
		t.Fatalf("ListFleetTamper all: %v", err)
	}
	if len(all) != 3 {
		t.Fatalf("fleet tamper events = %d, want 3", len(all))
	}
	limited, err := s.ListFleetTamper(ctx, "", 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("limited tamper: len=%d err=%v", len(limited), err)
	}
}

func TestBrokerUsageAggregation(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	recs := []BrokerUsageRecord{
		{DeviceID: "dev-1", Tier: "guardian", Model: "g-1", InputTokens: 100, OutputTokens: 50, CostUSD: 0.01, CreatedAt: fleetTestNow.Add(-2 * time.Hour)},
		{DeviceID: "dev-1", Tier: "l2", Model: "l2-1", InputTokens: 200, OutputTokens: 80, CostUSD: 0.02, CreatedAt: fleetTestNow.Add(-1 * time.Hour)},
		{DeviceID: "dev-2", Tier: "l3", Model: "l3-1", InputTokens: 400, OutputTokens: 160, CostUSD: 0.04, CreatedAt: fleetTestNow.Add(-30 * time.Minute)},
		{DeviceID: "dev-2", Tier: "guardian", Model: "g-1", InputTokens: 10, OutputTokens: 5, CostUSD: 0.001, CreatedAt: fleetTestNow.Add(-72 * time.Hour)},
	}
	for _, rec := range recs {
		if err := s.RecordBrokerUsage(ctx, rec); err != nil {
			t.Fatalf("RecordBrokerUsage: %v", err)
		}
	}

	n, err := s.DeviceBrokerCallsSince(ctx, "dev-1", fleetTestNow.Add(-90*time.Minute))
	if err != nil {
		t.Fatalf("DeviceBrokerCallsSince: %v", err)
	}
	if n != 1 {
		t.Fatalf("dev-1 calls since = %d, want 1", n)
	}

	sum, err := s.FleetBrokerUsageSince(ctx, fleetTestNow.Add(-24*time.Hour))
	if err != nil {
		t.Fatalf("FleetBrokerUsageSince: %v", err)
	}
	if sum.Calls != 3 || sum.InputTokens != 700 || sum.OutputTokens != 290 {
		t.Fatalf("usage counts wrong: %+v", sum)
	}
	if diff := sum.CostUSD - 0.07; diff < -1e-9 || diff > 1e-9 {
		t.Fatalf("cost = %f, want 0.07", sum.CostUSD)
	}

	// Window entirely after all records.
	empty, err := s.FleetBrokerUsageSince(ctx, fleetTestNow.Add(10*24*time.Hour))
	if err != nil || empty.Calls != 0 {
		t.Fatalf("empty window: %+v err=%v", empty, err)
	}
}

func TestAuditLog(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	entries := []struct{ actor, action, target, detail string }{
		{"admin", "token.create", "tok-1", "minted 5-use token"},
		{"admin", "policy.publish", "v1", "initial policy"},
		{"jane", "device.revoke", "dev-9", "stolen laptop"},
	}
	for i, e := range entries {
		if err := s.AppendAudit(ctx, e.actor, e.action, e.target, e.detail, fleetTestNow.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("AppendAudit: %v", err)
		}
	}

	log, err := s.ListAudit(ctx, 0)
	if err != nil {
		t.Fatalf("ListAudit: %v", err)
	}
	if len(log) != 3 {
		t.Fatalf("audit entries = %d, want 3", len(log))
	}
	// Newest first.
	if log[0].Action != "device.revoke" || log[0].Actor != "jane" || log[2].Action != "token.create" {
		t.Fatalf("audit order/content wrong: %+v", log)
	}
	if log[0].ID <= log[1].ID || log[1].ID <= log[2].ID {
		t.Fatalf("audit ids not monotonic: %d %d %d", log[0].ID, log[1].ID, log[2].ID)
	}

	limited, err := s.ListAudit(ctx, 2)
	if err != nil || len(limited) != 2 {
		t.Fatalf("ListAudit limit: len=%d err=%v", len(limited), err)
	}
}

func TestOverview(t *testing.T) {
	s, _ := fleetTestStore(t)
	ctx := context.Background()

	// Policy so LatestPolicyVersion and pinning key are populated.
	_, priv, err := GenerateEd25519Keypair()
	if err != nil {
		t.Fatalf("GenerateEd25519Keypair: %v", err)
	}
	signed, err := SignPolicyBundle(PolicyBundle{
		SchemaVersion: PolicySchemaVersion,
		Version:       7,
		PublishedBy:   "sec-admin",
		HeartbeatSec:  60,
		Sensors:       map[string]SensorPolicy{"numbat": {Enabled: true, Mode: "enforce"}},
	}, priv)
	if err != nil {
		t.Fatalf("SignPolicyBundle: %v", err)
	}
	if err := s.SaveSignedPolicy(ctx, signed, "sec-admin", fleetTestNow); err != nil {
		t.Fatalf("SaveSignedPolicy: %v", err)
	}

	// Enroll three devices through real tokens.
	tok := fleetMintToken(t, "tok-ov", 10, fleetTestNow.Add(time.Hour))
	if err := s.CreateEnrollmentToken(ctx, tok); err != nil {
		t.Fatalf("CreateEnrollmentToken: %v", err)
	}
	now := fleetTestNow
	for i, spec := range []struct {
		id      string
		sensors []SensorStatus
	}{
		{"ov-active", []SensorStatus{{Kind: "numbat", Installed: true}, {Kind: "santa", Installed: true}}},
		{"ov-stale", []SensorStatus{{Kind: "numbat", Installed: true}}},
		{"ov-revoked", []SensorStatus{{Kind: "santa", Installed: true}}},
	} {
		_, hash, _ := GenerateOpaqueToken("njf_dev_")
		d := Device{DeviceID: spec.id, Hostname: "h-" + spec.id, TokenHash: hash, Sensors: spec.sensors}
		if _, err := s.ConsumeEnrollmentTokenAndEnroll(ctx, tok.TokenHash, d, now.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("enroll %s: %v", spec.id, err)
		}
	}
	// ov-stale last heartbeat is 2h old; ov-active heartbeats now.
	if _, err := s.RecordHeartbeat(ctx, "ov-active", HeartbeatRequest{
		AgentVersion: "1.0.0", PolicyVersion: 7, Sensors: []SensorStatus{
			{Kind: "numbat", Installed: true}, {Kind: "santa", Installed: true},
		},
	}, now.Add(10*time.Minute)); err != nil {
		t.Fatalf("heartbeat: %v", err)
	}
	if err := s.RevokeDevice(ctx, "ov-revoked", now); err != nil {
		t.Fatalf("RevokeDevice: %v", err)
	}

	// Alerts: two open (critical + high) and one resolved.
	openRecs := []store.AlertRecord{
		{AlertID: "ov-crit", Severity: "critical", ResolutionStatus: "open", CreatedAt: now, UpdatedAt: now},
		{AlertID: "ov-high", Severity: "high", ResolutionStatus: "open", CreatedAt: now, UpdatedAt: now},
		{AlertID: "ov-old", Severity: "low", ResolutionStatus: "resolved", CreatedAt: now, UpdatedAt: now},
	}
	if _, err := s.UpsertFleetAlerts(ctx, "ov-active", "numbat", openRecs, now); err != nil {
		t.Fatalf("UpsertFleetAlerts: %v", err)
	}
	if err := s.ResolveFleetAlert(ctx, "ov-active", "ov-old", "resolved", "sec-analyst", now); err != nil {
		t.Fatalf("ResolveFleetAlert ov-old: %v", err)
	}

	// Tamper: one inside 24h, one outside.
	if _, err := s.RecordFleetTamper(ctx, "ov-active", "numbat",
		[]store.TamperEvent{{Kind: "sensor_stop", Target: "numbat", CreatedAt: now}}, now); err != nil {
		t.Fatalf("RecordFleetTamper: %v", err)
	}
	if _, err := s.RecordFleetTamper(ctx, "ov-active", "numbat",
		[]store.TamperEvent{{Kind: "old", Target: "x", CreatedAt: now}}, now.Add(-48*time.Hour)); err != nil {
		t.Fatalf("RecordFleetTamper old: %v", err)
	}

	// Broker usage inside 24h.
	if err := s.RecordBrokerUsage(ctx, BrokerUsageRecord{
		DeviceID: "ov-active", Tier: "guardian", Model: "g", InputTokens: 50, OutputTokens: 25, CostUSD: 0.02, CreatedAt: now,
	}); err != nil {
		t.Fatalf("RecordBrokerUsage: %v", err)
	}

	// ov-active was last seen at now+10m (50m before eval) and ov-stale at
	// now+1s (~60m before eval), so a 55m window splits them correctly.
	ov, err := s.Overview(ctx, 55*time.Minute, now.Add(time.Hour))
	if err != nil {
		t.Fatalf("Overview: %v", err)
	}
	if ov.DevicesTotal != 3 || ov.DevicesActive != 1 || ov.DevicesStale != 1 || ov.DevicesRevoked != 1 {
		t.Fatalf("device buckets wrong: %+v", ov)
	}
	if ov.OpenAlerts != 2 || ov.CriticalAlerts != 1 || ov.HighAlerts != 1 {
		t.Fatalf("alert buckets wrong: %+v", ov)
	}
	if ov.TamperEvents24h != 1 {
		t.Fatalf("tamper24h = %d, want 1", ov.TamperEvents24h)
	}
	if ov.LatestPolicyVersion != 7 {
		t.Fatalf("latestPolicyVersion = %d, want 7", ov.LatestPolicyVersion)
	}
	if ov.BrokerUsage24h.Calls != 1 || ov.BrokerUsage24h.InputTokens != 50 || ov.BrokerUsage24h.CostUSD < 0.019 || ov.BrokerUsage24h.CostUSD > 0.021 {
		t.Fatalf("broker usage wrong: %+v", ov.BrokerUsage24h)
	}
	if ov.SensorCoverage["numbat"] != 2 || ov.SensorCoverage["santa"] != 2 {
		t.Fatalf("sensor coverage wrong: %+v", ov.SensorCoverage)
	}
	if ov.PolicyPublicKeyB64 != signed.PublicKeyB64 {
		t.Fatal("policy public key not surfaced in overview")
	}
}
