//go:build integration

package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/pressly/goose/v3"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	tcredpanda "github.com/testcontainers/testcontainers-go/modules/redpanda"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// integrationInfra is the live backing stack for gateway integration tests:
// PostgreSQL 16 (migrated with goose), Redpanda, and Redis, plus a gateway
// handler wired to the real Kafka producer and Redis replay cache.
type integrationInfra struct {
	t         *testing.T
	store     *pg.Store
	owner     *pgxpool.Pool
	brokers   []string
	redisAddr string
	cipher    *hmac.SecretCipher
	handler   http.Handler
	server    *httptest.Server
	consumer  *kgo.Client

	// Cumulative consumption state across polls.
	rawSeen    []*kgo.Record
	dlqSeen    []*kgo.Record
	uniqueSeen map[string]int
}

func startIntegrationInfra(t *testing.T) *integrationInfra {
	t.Helper()
	ctx := context.Background()

	// PostgreSQL 16 with all migrations applied.
	pgContainer, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("nightjar"),
		tcpostgres.WithUsername("nightjar"),
		tcpostgres.WithPassword("nightjar-dev"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(90*time.Second),
		),
	)
	if err != nil {
		t.Fatalf("start postgres container: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(pgContainer) })

	ownerDSN, err := pgContainer.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatalf("postgres connection string: %v", err)
	}
	sqldb, err := sql.Open("pgx", ownerDSN)
	if err != nil {
		t.Fatalf("open sql db for goose: %v", err)
	}
	defer func() { _ = sqldb.Close() }()
	if err := goose.SetDialect("postgres"); err != nil {
		t.Fatalf("set goose dialect: %v", err)
	}
	if err := goose.Up(sqldb, filepath.Join("..", "..", "migrations", "postgres")); err != nil {
		t.Fatalf("goose up: %v", err)
	}

	host, err := pgContainer.Host(ctx)
	if err != nil {
		t.Fatalf("postgres host: %v", err)
	}
	mappedPort, err := pgContainer.MappedPort(ctx, "5432")
	if err != nil {
		t.Fatalf("postgres port: %v", err)
	}
	appDSN := fmt.Sprintf("postgres://nightjar_app:nightjar-app-dev@%s:%s/nightjar?sslmode=disable", host, mappedPort.Port())
	store, err := pg.NewStore(ctx, appDSN)
	if err != nil {
		t.Fatalf("open app store as nightjar_app: %v", err)
	}
	t.Cleanup(store.Close)
	owner, err := pgxpool.New(ctx, ownerDSN)
	if err != nil {
		t.Fatalf("open owner pool: %v", err)
	}
	t.Cleanup(owner.Close)

	// Redpanda (Kafka API).
	rpContainer, err := tcredpanda.Run(ctx, "redpandadata/redpanda:v26.1.22")
	if err != nil {
		t.Fatalf("start redpanda container: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(rpContainer) })
	seedBroker, err := rpContainer.KafkaSeedBroker(ctx)
	if err != nil {
		t.Fatalf("redpanda seed broker: %v", err)
	}
	waitForKafkaProduceReady(t, seedBroker)

	// Redis for the replay cache.
	redisContainer, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "redis:7-alpine",
			ExposedPorts: []string{"6379/tcp"},
			WaitingFor:   wait.ForLog("Ready to accept connections").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start redis container: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(redisContainer) })
	redisHost, err := redisContainer.Host(ctx)
	if err != nil {
		t.Fatalf("redis host: %v", err)
	}
	redisPort, err := redisContainer.MappedPort(ctx, "6379")
	if err != nil {
		t.Fatalf("redis port: %v", err)
	}
	redisAddr := redisHost + ":" + redisPort.Port()

	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 21)
	}
	cipher, err := hmac.NewSecretCipher(key)
	if err != nil {
		t.Fatalf("test cipher: %v", err)
	}
	producer, err := kafka.NewFranzProducer([]string{seedBroker}, "nightjar-integration-test")
	if err != nil {
		t.Fatalf("franz producer: %v", err)
	}
	t.Cleanup(producer.Close)
	replay := NewRedisReplayCache(redisAddr)
	t.Cleanup(func() { _ = replay.Close() })

	metrics := telemetry.NewMetrics(prometheus.NewRegistry())
	// Generous limits: the acceptance run ships 100k lines in large batches.
	handler := newHandler(store, cipher, "http://ingest.test", metrics, nil,
		WithIngestProducer(producer),
		WithIngestReplayCache(replay),
		WithIngestValidator(schema.NewValidator()),
		WithIngestRateLimiter(NewRateLimiter(10_000_000, 100_000_000, 0, 0)),
		WithIngestLimits(defaultMaxCompressedBytes, defaultMaxDecompressedBytes),
		WithIngestAuthStore(store),
	)
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	consumer, err := kgo.NewClient(
		kgo.SeedBrokers(seedBroker),
		kgo.ConsumeTopics(kafka.TopicRawNumbat, kafka.TopicDLQIngest),
		kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()),
	)
	if err != nil {
		t.Fatalf("kafka consumer: %v", err)
	}
	t.Cleanup(consumer.Close)

	return &integrationInfra{
		t: t, store: store, owner: owner,
		brokers: []string{seedBroker}, redisAddr: redisAddr,
		cipher: cipher, handler: handler, server: server, consumer: consumer,
		uniqueSeen: map[string]int{},
	}
}

// waitForKafkaProduceReady blocks until Redpanda can actually accept a
// produce for the gateway's topics. The redpanda module's own wait only
// proves the broker process started: it renders auto_create_topics_enabled
// from its default (false) and nothing else in this repo creates topics,
// so a produce to raw.numbat/dlq.ingest otherwise fails with
// UNKNOWN_TOPIC_OR_PARTITION forever — CI run 50264296285 answered 503 for
// the whole 8-minute ship window, not just during startup. Port mapping
// (and even broker startup) is therefore not readiness: create both topics
// explicitly, then poll metadata until each has a partition with a leader.
func waitForKafkaProduceReady(t *testing.T, seedBroker string) {
	t.Helper()
	topics := []string{kafka.TopicRawNumbat, kafka.TopicDLQIngest}
	client, err := kgo.NewClient(kgo.SeedBrokers(seedBroker))
	if err != nil {
		t.Fatalf("kafka readiness client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	var lastErr error
	for {
		if err := createTopicsOnce(ctx, client, topics); err != nil {
			lastErr = err
		} else if err := topicsHaveLeader(ctx, client, topics); err != nil {
			lastErr = err
		} else {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("redpanda not produce-ready for %v within 90s: %v", topics, lastErr)
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func createTopicsOnce(ctx context.Context, client *kgo.Client, topics []string) error {
	req := &kmsg.CreateTopicsRequest{TimeoutMillis: 10_000}
	for _, topic := range topics {
		req.Topics = append(req.Topics, kmsg.CreateTopicsRequestTopic{
			Topic:             topic,
			NumPartitions:     1,
			ReplicationFactor: 1,
		})
	}
	resp, err := client.Request(ctx, req)
	if err != nil {
		return err
	}
	createResp, ok := resp.(*kmsg.CreateTopicsResponse)
	if !ok {
		return fmt.Errorf("create topics: unexpected response %T", resp)
	}
	for _, topic := range createResp.Topics {
		// 0 = ok, 36 = TOPIC_ALREADY_EXISTS (a poll retry after a lost ack).
		if topic.ErrorCode != 0 && topic.ErrorCode != 36 {
			return fmt.Errorf("create topic %s: kafka error code %d", topic.Topic, topic.ErrorCode)
		}
	}
	return nil
}

func topicsHaveLeader(ctx context.Context, client *kgo.Client, topics []string) error {
	req := &kmsg.MetadataRequest{}
	for _, topic := range topics {
		name := topic
		req.Topics = append(req.Topics, kmsg.MetadataRequestTopic{Topic: &name})
	}
	resp, err := client.Request(ctx, req)
	if err != nil {
		return err
	}
	metaResp, ok := resp.(*kmsg.MetadataResponse)
	if !ok {
		return fmt.Errorf("metadata: unexpected response %T", resp)
	}
	if len(metaResp.Topics) != len(topics) {
		return fmt.Errorf("metadata: got %d topics, want %d", len(metaResp.Topics), len(topics))
	}
	for _, topic := range metaResp.Topics {
		name := ""
		if topic.Topic != nil {
			name = *topic.Topic
		}
		if topic.ErrorCode != 0 {
			return fmt.Errorf("metadata topic %s: kafka error code %d", name, topic.ErrorCode)
		}
		leaderReady := false
		for _, partition := range topic.Partitions {
			if partition.ErrorCode == 0 && partition.Leader >= 0 {
				leaderReady = true
			}
		}
		if !leaderReady {
			return fmt.Errorf("metadata topic %s: no partition leader yet", name)
		}
	}
	return nil
}

func (fx *integrationInfra) createFullDevice(t *testing.T, deviceID, secret string) {
	t.Helper()
	ct, err := fx.cipher.Encrypt(deviceID, secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.owner.Exec(context.Background(), `
		INSERT INTO devices (id, hostname, os, arch, machine_ref, mode, secret_hash, health)
		VALUES ($1, 'it-host', 'linux', 'amd64', $2, 'full', $3, 'ok')
	`, deviceID, "mr-"+deviceID, ct); err != nil {
		t.Fatalf("insert full device: %v", err)
	}
}

func (fx *integrationInfra) createLiteDevice(t *testing.T, deviceID, token string) {
	t.Helper()
	sum := sha256.Sum256([]byte(token))
	digest := "sha256:" + hex.EncodeToString(sum[:])
	if _, err := fx.owner.Exec(context.Background(), `
		INSERT INTO devices (id, hostname, os, arch, machine_ref, mode, secret_hash, health)
		VALUES ($1, 'it-host', 'linux', 'amd64', $2, 'lite', $3, 'ok')
	`, deviceID, "mr-"+deviceID, digest); err != nil {
		t.Fatalf("insert lite device: %v", err)
	}
}

func (fx *integrationInfra) post(deviceID, userRef string, body []byte, headers map[string]string) (int, []byte) {
	fx.t.Helper()
	req, err := http.NewRequest(http.MethodPost, fx.server.URL+"/v1/ingest/numbat/"+deviceID+"/"+userRef, bytes.NewReader(body))
	if err != nil {
		fx.t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		fx.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		fx.t.Fatal(err)
	}
	return resp.StatusCode, out
}

func signHeaders(secret string, ts time.Time, wire []byte, extra map[string]string) map[string]string {
	tss := strconv.FormatInt(ts.Unix(), 10)
	h := map[string]string{
		"Content-Type":       "application/x-ndjson",
		hmac.HeaderTimestamp: tss,
		hmac.HeaderSignature: hmac.ComputeSignature(secret, tss, wire),
	}
	for k, v := range extra {
		h[k] = v
	}
	return h
}

// consumeUntil polls until the cumulative unique raw dedupe_keys and DLQ
// counts reach their targets, or ctx expires. All observed records
// accumulate on the infra for later assertions.
func (fx *integrationInfra) consumeUntil(ctx context.Context, wantUniqueRaw, wantDLQ int) {
	fx.t.Helper()
	for {
		if len(fx.uniqueSeen) >= wantUniqueRaw && len(fx.dlqSeen) >= wantDLQ {
			return
		}
		fetches := fx.consumer.PollFetches(ctx)
		if ctx.Err() != nil {
			return
		}
		fetches.EachRecord(func(r *kgo.Record) {
			switch r.Topic {
			case kafka.TopicRawNumbat:
				fx.rawSeen = append(fx.rawSeen, r)
				var env kafka.Envelope
				if err := json.Unmarshal(r.Value, &env); err != nil {
					fx.t.Fatalf("raw record not an envelope: %v", err)
				}
				if env.DedupeKey == "" {
					fx.t.Fatal("raw envelope missing dedupe_key")
				}
				fx.uniqueSeen[env.DedupeKey]++
			case kafka.TopicDLQIngest:
				fx.dlqSeen = append(fx.dlqSeen, r)
			}
		})
	}
}

// awaitCounts polls until the cumulative targets are met or timeout expires.
func (fx *integrationInfra) awaitCounts(wantUniqueRaw, wantDLQ int, timeout time.Duration) {
	fx.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	fx.consumeUntil(ctx, wantUniqueRaw, wantDLQ)
}

// drainFor polls for a fixed duration, appending everything observed.
// It backs the "zero new produces" assertions after negative probes.
func (fx *integrationInfra) drainFor(d time.Duration) {
	fx.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	// Targets already met: consumeUntil polls until ctx expires.
	fx.consumeUntil(ctx, len(fx.uniqueSeen)+1, len(fx.dlqSeen)+1)
}

func validIntegrationEvent(eventID, runID string) string {
	return `{"schema_version":"0.5.0","record_type":"event","run_id":"` + runID + `",` +
		`"endpoint":{"hostname":"h","os":"linux","arch":"amd64","username":"u","uid":"1"},` +
		`"event_id":"` + eventID + `","source_agent":"claude-code","source_type":"hook",` +
		`"event_type":"command.exec","confidence":"high","evidence":{"artifact_type":"a"}}`
}

// --- end-to-end HMAC + bearer + replay + DLQ against live infra ---

func TestIntegrationIngestEndToEnd(t *testing.T) {
	fx := startIntegrationInfra(t)
	now := time.Now().UTC()

	const hmacDev, hmacSecret = "d_aa10000000000001", "it-hmac-secret-0123456789abcdef"
	const liteDev, liteToken = "d_bb10000000000001", "it-lite-token-abcdef0123456789"
	fx.createFullDevice(t, hmacDev, hmacSecret)
	fx.createLiteDevice(t, liteDev, liteToken)

	hmacBody := []byte(
		validIntegrationEvent("it-evt-001", "run-1") + "\n" +
			validIntegrationEvent("it-evt-002", "run-1") + "\n" +
			`{"not-valid-json` + "\n" +
			`{"schema_version":"9.9.9","record_type":"event","event_id":"it-evt-x"}` + "\n",
	)
	status, hmacOut := fx.post(hmacDev, "u_it", hmacBody, signHeaders(hmacSecret, now, hmacBody, nil))
	if status != http.StatusOK {
		t.Fatalf("hmac status = %d, body = %s", status, hmacOut)
	}
	var got ingestSuccess
	if err := json.Unmarshal(hmacOut, &got); err != nil {
		t.Fatal(err)
	}
	if got.Accepted != 2 || got.Rejected != 2 {
		t.Fatalf("hmac accepted/rejected = %d/%d, want 2/2", got.Accepted, got.Rejected)
	}

	liteBody := []byte(validIntegrationEvent("it-evt-101", "run-2") + "\n")
	status, out := fx.post(liteDev, "u_lite", liteBody, map[string]string{
		"Content-Type":  "application/x-ndjson",
		"Authorization": "Bearer " + liteToken,
	})
	if status != http.StatusOK {
		t.Fatalf("bearer status = %d, body = %s", status, out)
	}

	raw, dlq, unique := fx.rawSeen, fx.dlqSeen, fx.uniqueSeen
	fx.awaitCounts(3, 2, 2*time.Minute)
	raw, dlq, unique = fx.rawSeen, fx.dlqSeen, fx.uniqueSeen
	if len(raw) != 3 {
		t.Fatalf("raw records = %d, want 3", len(raw))
	}
	if len(dlq) != 2 {
		t.Fatalf("dlq records = %d, want 2", len(dlq))
	}
	for _, r := range raw {
		if string(r.Key) != hmacDev && string(r.Key) != liteDev {
			t.Fatalf("raw key = %q, want device id", r.Key)
		}
	}
	for k, n := range unique {
		if n != 1 {
			t.Fatalf("dedupe_key %q seen %d times, want exactly once", k, n)
		}
	}
	// User ref is recorded verbatim on every envelope.
	for _, r := range raw {
		var env kafka.Envelope
		if err := json.Unmarshal(r.Value, &env); err != nil {
			t.Fatal(err)
		}
		if env.UserRef != "u_it" && env.UserRef != "u_lite" {
			t.Fatalf("user_ref = %q", env.UserRef)
		}
		if env.ReceivedAt.IsZero() || env.IngestID == "" {
			t.Fatalf("envelope missing received_at/ingest_id: %+v", env)
		}
	}

	// Replay the identical HMAC batch: stored 200, zero new produces.
	status, replayOut := fx.post(hmacDev, "u_it", hmacBody, signHeaders(hmacSecret, now, hmacBody, nil))
	if status != http.StatusOK || string(replayOut) != string(hmacOut) {
		t.Fatalf("replay status = %d, body = %s, want stored %s", status, replayOut, hmacOut)
	}
	fx.drainFor(15 * time.Second)
	if len(fx.rawSeen) != 3 || len(fx.dlqSeen) != 2 {
		t.Fatalf("replay produced: raw=%d dlq=%d, want 3/2", len(fx.rawSeen), len(fx.dlqSeen))
	}

	// Tampered signature is a generic 401 with nothing produced.
	bad := signHeaders(hmacSecret, now, hmacBody, nil)
	bad[hmac.HeaderSignature] = "sha256:" + strings.Repeat("0", 64)
	if status, _ := fx.post(hmacDev, "u_it", hmacBody, bad); status != http.StatusUnauthorized {
		t.Fatalf("tampered status = %d, want 401", status)
	}

	// Revoked device gets 403.
	if _, err := fx.owner.Exec(context.Background(), `UPDATE devices SET revoked_at = now() WHERE id = $1`, liteDev); err != nil {
		t.Fatal(err)
	}
	status, out = fx.post(liteDev, "u_lite", liteBody, map[string]string{
		"Content-Type":  "application/x-ndjson",
		"Authorization": "Bearer " + liteToken,
	})
	if status != http.StatusForbidden {
		t.Fatalf("revoked status = %d, body = %s, want 403", status, out)
	}

	// Broker failure surfaces as 503 (producer to a refused port; kgo
	// produce timeout bounds the wait).
	badProducer, err := kafka.NewFranzProducer([]string{"127.0.0.1:1"}, "nightjar-integration-broken")
	if err != nil {
		t.Fatal(err)
	}
	defer badProducer.Close()
	broken := newHandler(fx.store, fx.cipher, "http://ingest.test", telemetry.NewMetrics(prometheus.NewRegistry()), nil,
		WithIngestProducer(badProducer),
		WithIngestReplayCache(NewRedisReplayCache(fx.redisAddr)),
		WithIngestValidator(schema.NewValidator()),
		WithIngestRateLimiter(NewRateLimiter(10_000_000, 100_000_000, 0, 0)),
		WithIngestAuthStore(fx.store),
	)
	brokenServer := httptest.NewServer(broken)
	defer brokenServer.Close()
	single := []byte(validIntegrationEvent("it-evt-999", "run-9") + "\n")
	req, _ := http.NewRequest(http.MethodPost, brokenServer.URL+"/v1/ingest/numbat/"+hmacDev+"/u_it", bytes.NewReader(single))
	for k, v := range signHeaders(hmacSecret, time.Now().UTC(), single, nil) {
		req.Header.Set(k, v)
	}
	httpClient := &http.Client{Timeout: 90 * time.Second}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("broken-broker request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("broken broker status = %d, want 503", resp.StatusCode)
	}
}

// --- real numbat ship acceptance ---

func acceptanceRecordCount(t *testing.T) int {
	t.Helper()
	raw := strings.TrimSpace(os.Getenv("NJ_ACCEPTANCE_RECORDS"))
	if raw == "" {
		return 100000
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		t.Fatalf("NJ_ACCEPTANCE_RECORDS must be a positive integer, got %q", os.Getenv("NJ_ACCEPTANCE_RECORDS"))
	}
	return n
}

func TestIntegrationNumbatShipAcceptance(t *testing.T) {
	bin := strings.TrimSpace(os.Getenv("NJ_NUMBAT_BIN"))
	if bin == "" {
		t.Fatal("NJ_NUMBAT_BIN is required: path to the pinned numbat binary under test")
	}
	if st, err := os.Stat(bin); err != nil || st.IsDir() {
		t.Fatalf("NJ_NUMBAT_BIN is not an executable file: %s (%v)", bin, err)
	}
	n := acceptanceRecordCount(t)

	fx := startIntegrationInfra(t)

	const shipDev = "d_cc10000000000001"
	shipSecret, err := hmac.GenerateDeviceSecret()
	if err != nil {
		t.Fatal(err)
	}
	fx.createFullDevice(t, shipDev, shipSecret)

	// Generate N valid unique NDJSON fixture records.
	inputPath := filepath.Join(t.TempDir(), "accept.ndjson")
	f, err := os.Create(inputPath)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < n; i++ {
		line := validIntegrationEvent(fmt.Sprintf("ship-evt-%08d", i), fmt.Sprintf("ship-run-%06d", i/1000))
		if _, err := io.WriteString(f, line+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}

	shipURL := fx.server.URL + "/v1/ingest/numbat/" + shipDev + "/u_ship"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "ship",
		"--input-file", inputPath,
		"--http-url", shipURL,
		"--http-auth", "hmac-sha256",
		"--http-gzip",
		"--http-allow-insecure",
		"--poll", "200ms",
	)
	cmd.Env = append(os.Environ(), "NUMBAT_HTTP_HMAC_KEY="+shipSecret)
	var shipOut bytes.Buffer
	cmd.Stdout = &shipOut
	cmd.Stderr = &shipOut
	if err := cmd.Start(); err != nil {
		t.Fatalf("start numbat ship: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()

	// Zero loss: every fixture record lands in raw.numbat. Fail fast if ship exits early.
	consumeCtx, consumeCancel := context.WithTimeout(context.Background(), 8*time.Minute)
	defer consumeCancel()
	var earlyExitErr error
	var earlyExited bool
	doneConsume := make(chan struct{})
	go func() {
		defer close(doneConsume)
		fx.consumeUntil(consumeCtx, n, 0)
	}()
	select {
	case <-doneConsume:
	case err := <-waitCh:
		earlyExited = true
		earlyExitErr = err
		// Give consumer a short window in case ship exited cleanly right after final batch.
		select {
		case <-doneConsume:
		case <-time.After(5 * time.Second):
			consumeCancel()
			<-doneConsume
		}
	}
	if len(fx.uniqueSeen) != n {
		if earlyExited {
			t.Fatalf("ship exited early (%v) with %d/%d unique dedupe_keys; output:\n%s", earlyExitErr, len(fx.uniqueSeen), n, shipOut.String())
		}
		t.Fatalf("unique dedupe_keys = %d, want %d (zero loss); ship output:\n%s", len(fx.uniqueSeen), n, shipOut.String())
	}
	// Ship has delivered everything; stop it before the negative probes.
	cancel()
	if !earlyExited {
		select {
		case err := <-waitCh:
			// Ship may exit 0 once the checkpoint reaches EOF, or die on
			// cancel; either is fine now that delivery is verified.
			_ = err
		case <-time.After(30 * time.Second):
			t.Fatal("numbat ship did not exit after cancel")
		}
	}
	if len(fx.rawSeen) != n {
		t.Fatalf("raw.numbat records = %d, want exactly %d (zero duplicates)", len(fx.rawSeen), n)
	}
	for k, c := range fx.uniqueSeen {
		if c != 1 {
			t.Fatalf("dedupe_key %q seen %d times, want exactly once", k, c)
		}
	}

	// Tampered signature gets 401 with nothing produced.
	tamperBody := []byte(validIntegrationEvent("ship-evt-tamper", "run-t") + "\n")
	bad := signHeaders(shipSecret, time.Now().UTC(), tamperBody, nil)
	bad[hmac.HeaderSignature] = "sha256:" + strings.Repeat("f", 64)
	if status, _ := fx.post(shipDev, "u_ship", tamperBody, bad); status != http.StatusUnauthorized {
		t.Fatalf("tampered status = %d, want 401", status)
	}

	// 9 MiB decompressed gets 413 with nothing produced.
	big := bytes.Repeat([]byte("x"), 9<<20)
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	if _, err := gz.Write(big); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	wire := gzBuf.Bytes()
	status, out := fx.post(shipDev, "u_ship", wire, signHeaders(shipSecret, time.Now().UTC(), wire, map[string]string{
		"Content-Encoding": "gzip",
	}))
	if status != http.StatusRequestEntityTooLarge {
		t.Fatalf("9 MiB status = %d, body = %s, want 413", status, out)
	}

	// No negative probe produced anything: totals are unchanged.
	fx.drainFor(15 * time.Second)
	if len(fx.rawSeen) != n {
		t.Fatalf("raw.numbat records after negatives = %d, want %d", len(fx.rawSeen), n)
	}
}
