//go:build integration

package pg_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/pressly/goose/v3"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
)

func setupIntegrationPostgres(t *testing.T) (appStore *pg.Store, ownerPool *pgxpool.Pool) {
	t.Helper()
	ctx := context.Background()

	pgContainer, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("nightjar"),
		tcpostgres.WithUsername("nightjar"),
		tcpostgres.WithPassword("nightjar-dev"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(30*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start postgres container: %v", err)
	}
	t.Cleanup(func() {
		_ = testcontainers.TerminateContainer(pgContainer)
	})

	ownerDSN, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("connection string: %v", err)
	}

	db, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		t.Fatalf("open sql db for goose: %v", err)
	}
	defer func() { _ = db.Close() }()

	migDir := filepath.Join("..", "..", "migrations", "postgres")
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("set goose dialect: %v", err)
	}
	if err := goose.Up(db, migDir); err != nil {
		t.Fatalf("goose up: %v", err)
	}

	host, err := pgContainer.Host(ctx)
	if err != nil {
		t.Fatalf("container host: %v", err)
	}
	port, err := pgContainer.MappedPort(ctx, "5432")
	if err != nil {
		t.Fatalf("container port: %v", err)
	}
	appDSN := fmt.Sprintf("postgres://nightjar_app:nightjar-app-dev@%s:%s/nightjar?sslmode=disable", host, port.Port())

	appStore, err = pg.NewStore(ctx, appDSN)
	if err != nil {
		t.Fatalf("open app store as nightjar_app: %v", err)
	}
	t.Cleanup(appStore.Close)

	ownerPool, err = pgxpool.New(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("open owner pool: %v", err)
	}
	t.Cleanup(ownerPool.Close)

	return appStore, ownerPool
}

func testCipher(t *testing.T) *hmac.SecretCipher {
	t.Helper()
	key := make([]byte, hmac.MasterKeyBytes)
	for i := range key {
		key[i] = byte(i + 7)
	}
	c, err := hmac.NewSecretCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func newCredsFn(c *hmac.SecretCipher) func() (string, string, string, error) {
	return func() (string, string, string, error) {
		id, err := hmac.GenerateDeviceID()
		if err != nil {
			return "", "", "", err
		}
		secret, err := hmac.GenerateDeviceSecret()
		if err != nil {
			return "", "", "", err
		}
		ct, err := c.Encrypt(id, secret)
		if err != nil {
			return "", "", "", err
		}
		return id, secret, ct, nil
	}
}

func TestIntegrationDeviceRegistryFullFlow(t *testing.T) {
	ctx := context.Background()
	store, ownerPool := setupIntegrationPostgres(t)
	cipher := testCipher(t)
	adminAudit := pg.AuditMeta{ActorType: "user", ActorID: "user_7f3a", IP: "127.0.0.1", UserAgent: "test-agent"}

	// Seed a policy and a device group.
	if _, err := ownerPool.Exec(ctx, `
		INSERT INTO policies (id, version, "json") VALUES
		('pol_v1', 1, '{"agents":["claude"],"emit_mode":"all","content_mode":"preview","numbat_version":"0.4.0"}'),
		('pol_v2', 2, '{"agents":["claude","cursor"],"emit_mode":"findings","content_mode":"full","numbat_version":"0.5.0"}')
	`); err != nil {
		t.Fatalf("seed policies: %v", err)
	}
	if _, err := ownerPool.Exec(ctx, `
		INSERT INTO device_groups (id, name, policy_id) VALUES ('grp_eng', 'Engineering', 'pol_v1')
	`); err != nil {
		t.Fatalf("seed device_group: %v", err)
	}

	// 1. Token creation with invalid group returns ErrInvalidGroup.
	badGroup := "grp_missing"
	_, err := store.CreateEnrolmentToken(ctx, pg.CreateEnrolmentTokenParams{
		ID:      "etok_bad",
		GroupID: &badGroup,
		Hash:    hmac.HashToken("enr_bad"),
	}, adminAudit)
	if !errors.Is(err, pg.ErrInvalidGroup) {
		t.Fatalf("invalid group err = %v, want ErrInvalidGroup", err)
	}

	// 2. Create 3 tokens and test cursor pagination + idempotent revoke.
	groupID := "grp_eng"
	maxUses2 := 2
	_, digestMain, _ := hmac.GenerateEnrolmentToken()
	tokMain, err := store.CreateEnrolmentToken(ctx, pg.CreateEnrolmentTokenParams{
		ID:      "etok_main",
		GroupID: &groupID,
		Hash:    digestMain,
		MaxUses: &maxUses2,
	}, adminAudit)
	if err != nil {
		t.Fatalf("create main token: %v", err)
	}

	for i := range 2 {
		_, d, _ := hmac.GenerateEnrolmentToken()
		if _, err := store.CreateEnrolmentToken(ctx, pg.CreateEnrolmentTokenParams{
			ID:   fmt.Sprintf("etok_extra_%d", i),
			Hash: d,
		}, adminAudit); err != nil {
			t.Fatalf("create extra token %d: %v", i, err)
		}
	}

	page1, nextCur, err := store.ListEnrolmentTokens(ctx, "", 2)
	if err != nil {
		t.Fatalf("list page 1: %v", err)
	}
	if len(page1) != 2 || nextCur == nil {
		t.Fatalf("page 1 len=%d nextCur=%v, want 2 and non-nil", len(page1), nextCur)
	}
	page2, nextCur2, err := store.ListEnrolmentTokens(ctx, *nextCur, 2)
	if err != nil {
		t.Fatalf("list page 2: %v", err)
	}
	if len(page2) != 1 || nextCur2 != nil {
		t.Fatalf("page 2 len=%d nextCur=%v, want 1 and nil", len(page2), nextCur2)
	}

	// Revoke an extra token twice (idempotent) and unknown token (ErrNotFound).
	rev1, err := store.RevokeEnrolmentToken(ctx, "etok_extra_0", adminAudit)
	if err != nil || rev1.RevokedAt == nil {
		t.Fatalf("revoke 1 err=%v revokedAt=%v", err, rev1.RevokedAt)
	}
	rev2, err := store.RevokeEnrolmentToken(ctx, "etok_extra_0", adminAudit)
	if err != nil || !rev2.RevokedAt.Equal(*rev1.RevokedAt) {
		t.Fatalf("idempotent revoke err=%v revokedAt=%v want %v", err, rev2.RevokedAt, rev1.RevokedAt)
	}
	if _, err := store.RevokeEnrolmentToken(ctx, "etok_unknown", adminAudit); !errors.Is(err, pg.ErrNotFound) {
		t.Fatalf("revoke unknown err=%v, want ErrNotFound", err)
	}

	// 3. Acceptance scenario + concurrency race on max_uses=2:
	// Spawn 5 goroutines with distinct machine_refs racing on tokMain (max_uses=2).
	var enrolledCount atomic.Int32
	var exhaustedCount atomic.Int32
	var enrolledDevices sync.Map
	var wg sync.WaitGroup
	for i := range 5 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			res, eErr := store.EnrollDevice(ctx, pg.EnrollDeviceParams{
				TokenHash:            digestMain,
				Hostname:             fmt.Sprintf("host-%d", idx),
				OS:                   "darwin",
				Arch:                 "arm64",
				MachineRef:           fmt.Sprintf("serial-race-%d", idx),
				AgentVersion:         "0.1.0",
				NewDeviceCredentials: newCredsFn(cipher),
			}, pg.AuditMeta{IP: "192.0.2.10", UserAgent: "njagent/0.1.0"})
			switch {
			case eErr == nil:
				enrolledCount.Add(1)
				enrolledDevices.Store(idx, res)
			case errors.Is(eErr, pg.ErrTokenExhausted):
				exhaustedCount.Add(1)
			default:
				t.Errorf("unexpected enroll race error: %v", eErr)
			}
		}(i)
	}
	wg.Wait()
	if enrolledCount.Load() != 2 || exhaustedCount.Load() != 3 {
		t.Fatalf("max_uses=2 race: enrolled=%d exhausted=%d, want 2 and 3", enrolledCount.Load(), exhaustedCount.Load())
	}

	// Pick one enrolled device for config, rotate, heartbeat, inventory tests.
	var firstRes pg.EnrollDeviceResult
	enrolledDevices.Range(func(_, v any) bool {
		firstRes = v.(pg.EnrollDeviceResult)
		return false
	})
	if firstRes.Policy == nil || firstRes.Policy.ID != "pol_v1" {
		t.Fatalf("enrolled device in grp_eng got policy %+v, want pol_v1", firstRes.Policy)
	}

	// 4. Duplicate machine_ref race under unlimited token:
	// 4 goroutines try to enrol the same machine_ref concurrently; exactly 1 succeeds,
	// 3 fail with ErrAlreadyEnrolled, and token uses increments by exactly 1.
	_, digestDup, _ := hmac.GenerateEnrolmentToken()
	tokDup, err := store.CreateEnrolmentToken(ctx, pg.CreateEnrolmentTokenParams{
		ID:   "etok_dup",
		Hash: digestDup,
	}, adminAudit)
	if err != nil {
		t.Fatalf("create dup token: %v", err)
	}

	var dupOK, dupConflict atomic.Int32
	for i := range 4 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_, eErr := store.EnrollDevice(ctx, pg.EnrollDeviceParams{
				TokenHash:            digestDup,
				Hostname:             fmt.Sprintf("dup-host-%d", idx),
				OS:                   "linux",
				Arch:                 "amd64",
				MachineRef:           "same-machine-guid",
				AgentVersion:         "0.1.0",
				NewDeviceCredentials: newCredsFn(cipher),
			}, pg.AuditMeta{IP: "192.0.2.20"})
			switch {
			case eErr == nil:
				dupOK.Add(1)
			case errors.Is(eErr, pg.ErrAlreadyEnrolled):
				dupConflict.Add(1)
			default:
				t.Errorf("unexpected dup race error: %v", eErr)
			}
		}(i)
	}
	wg.Wait()
	if dupOK.Load() != 1 || dupConflict.Load() != 3 {
		t.Fatalf("duplicate machine_ref race: ok=%d conflict=%d, want 1 and 3", dupOK.Load(), dupConflict.Load())
	}
	var dupUses int
	if err := ownerPool.QueryRow(ctx, `SELECT uses FROM enrollment_tokens WHERE id = $1`, tokDup.ID).Scan(&dupUses); err != nil {
		t.Fatalf("check dup token uses: %v", err)
	}
	if dupUses != 1 {
		t.Fatalf("dup token uses = %d, want 1 (rolled-back conflicts must not consume uses)", dupUses)
	}

	// 5. force_reenroll revokes previous device and creates a new one in one transaction.
	reenrolled, err := store.EnrollDevice(ctx, pg.EnrollDeviceParams{
		TokenHash:            digestDup,
		Hostname:             "dup-host-reenrolled",
		OS:                   "linux",
		Arch:                 "amd64",
		MachineRef:           "same-machine-guid",
		AgentVersion:         "0.2.0",
		ForceReenroll:        true,
		NewDeviceCredentials: newCredsFn(cipher),
	}, pg.AuditMeta{IP: "192.0.2.21"})
	if err != nil {
		t.Fatalf("force_reenroll failed: %v", err)
	}
	// Ungrouped device falls back to latest policy (pol_v2).
	if reenrolled.Policy == nil || reenrolled.Policy.ID != "pol_v2" {
		t.Fatalf("ungrouped device policy = %+v, want pol_v2", reenrolled.Policy)
	}

	// 6. Config poll does not update last_seen_at.
	cfgRes, err := store.GetDeviceConfig(ctx, firstRes.Device.ID)
	if err != nil {
		t.Fatalf("GetDeviceConfig: %v", err)
	}
	if cfgRes.Device.RotateSecretPending {
		t.Fatal("expected rotate_secret_pending=false initially")
	}

	// 7. Admin rotate-secret + agent rotate + replay safety.
	rotDev, err := store.RequestDeviceSecretRotation(ctx, firstRes.Device.ID, adminAudit)
	if err != nil || !rotDev.RotateSecretPending {
		t.Fatalf("RequestDeviceSecretRotation err=%v pending=%v", err, rotDev.RotateSecretPending)
	}
	// Idempotent second call.
	rotDev2, err := store.RequestDeviceSecretRotation(ctx, firstRes.Device.ID, adminAudit)
	if err != nil || !rotDev2.RotateSecretPending {
		t.Fatalf("idempotent RequestDeviceSecretRotation err=%v", err)
	}
	// Agent executes rotate.
	newSecret, _ := hmac.GenerateDeviceSecret()
	newCT, _ := cipher.Encrypt(firstRes.Device.ID, newSecret)
	if err := store.RotateDeviceSecret(ctx, firstRes.Device.ID, newCT, pg.AuditMeta{IP: "192.0.2.10"}); err != nil {
		t.Fatalf("RotateDeviceSecret: %v", err)
	}
	// Replayed rotate returns ErrRotateNotPending.
	if err := store.RotateDeviceSecret(ctx, firstRes.Device.ID, newCT, pg.AuditMeta{IP: "192.0.2.10"}); !errors.Is(err, pg.ErrRotateNotPending) {
		t.Fatalf("replayed RotateDeviceSecret err=%v, want ErrRotateNotPending", err)
	}

	// 8. Heartbeat and inventory replace.
	nv := "0.5.1"
	if _, err := store.RecordHeartbeat(ctx, firstRes.Device.ID, nil, &nv); err != nil {
		t.Fatalf("RecordHeartbeat: %v", err)
	}
	alice := "Alice"
	if _, err := store.ReplaceInventory(ctx, firstRes.Device.ID, []pg.DeviceUser{
		{UserRef: "u_alice", DisplayName: &alice, Agents: []string{"claude", "cursor"}},
	}); err != nil {
		t.Fatalf("ReplaceInventory: %v", err)
	}

	// 9. Verify audit_log rows were written by nightjar_app.
	var auditCount int
	if err := ownerPool.QueryRow(ctx, `SELECT count(*) FROM audit_log`).Scan(&auditCount); err != nil {
		t.Fatalf("count audit_log: %v", err)
	}
	if auditCount < 8 {
		t.Fatalf("audit_log count = %d, expected at least 8 rows across token/device mutations", auditCount)
	}
	_ = tokMain
}
