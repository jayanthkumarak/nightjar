//go:build integration

package main

import (
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	awss3 "github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/testcontainers/testcontainers-go"
	tcredpanda "github.com/testcontainers/testcontainers-go/modules/redpanda"
	"github.com/testcontainers/testcontainers-go/wait"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"

	"github.com/jayanthkumarak/nightjar/internal/kafka"
	njs3 "github.com/jayanthkumarak/nightjar/internal/s3"
)

// TestRawArchiverIntegration produces envelopes with known record
// lines to a real Redpanda, runs the archiver against a real Silo
// (MinIO fork, the local-stack object store), and asserts the flushed
// object decompresses to the exact input lines under the
// archive/raw/date=.../hour=.../<ingest_id>.ndjson.zst key.
//
// Self-provisioned with testcontainers, mirroring
// cmd/ingest-gateway's integration tests: the CI test-integration job
// only needs Docker plus `go test -tags=integration` over this
// package (see Makefile test-integration), so no NJ_* env is required
// and the test never skips there.
func TestRawArchiverIntegration(t *testing.T) {
	ctx := context.Background()

	// Redpanda (Kafka API), same pinned image as the local stack.
	rpContainer, err := tcredpanda.Run(ctx, "redpandadata/redpanda:v26.1.22")
	if err != nil {
		t.Fatalf("start redpanda container: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(rpContainer) })
	seedBroker, err := rpContainer.KafkaSeedBroker(ctx)
	if err != nil {
		t.Fatalf("redpanda seed broker: %v", err)
	}
	waitForTopicsReady(t, seedBroker, []string{kafka.TopicRawNumbat, kafka.TopicDLQArchive})

	// Silo (MinIO fork) object storage, same pinned image as
	// deploy/compose (service `minio`, ADR 0006).
	siloContainer, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:        "docker.io/pgsty/silo:RELEASE.2026-12-16T00-00-00Z",
			Cmd:          []string{"server", "/data"},
			ExposedPorts: []string{"9000/tcp"},
			Env: map[string]string{
				"MINIO_ROOT_USER":     "nightjar",
				"MINIO_ROOT_PASSWORD": "nightjar-dev",
			},
			WaitingFor: wait.ForListeningPort("9000/tcp").WithStartupTimeout(90 * time.Second),
		},
		Started: true,
	})
	if err != nil {
		t.Fatalf("start silo container: %v", err)
	}
	t.Cleanup(func() { _ = testcontainers.TerminateContainer(siloContainer) })
	siloHost, err := siloContainer.Host(ctx)
	if err != nil {
		t.Fatalf("silo host: %v", err)
	}
	siloPort, err := siloContainer.MappedPort(ctx, "9000")
	if err != nil {
		t.Fatalf("silo port: %v", err)
	}
	endpoint := fmt.Sprintf("http://%s:%s", siloHost, siloPort.Port())

	const bucket = "nj-archive-it"
	store, err := njs3.NewClient(ctx, njs3.Config{
		Bucket:    bucket,
		Endpoint:  endpoint,
		Region:    "us-east-1",
		AccessKey: "nightjar",
		SecretKey: "nightjar-dev",
	})
	if err != nil {
		t.Fatalf("s3 client: %v", err)
	}
	// Silo accepts TCP before the S3 API is fully ready; poll bucket
	// creation until it sticks.
	ensureDeadline := time.Now().Add(90 * time.Second)
	for {
		if err = store.EnsureBucket(ctx); err == nil {
			break
		}
		if time.Now().After(ensureDeadline) {
			t.Fatalf("ensure bucket within deadline: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	// Independent SDK client for verification GETs (the archiver's
	// store intentionally exposes Put only).
	verify := newVerifyClient(t, endpoint, bucket)

	// Known original lines, including whitespace/key-order/unicode
	// variants that must survive byte-identically.
	lines := []string{
		`{"schema_version":"0.5.0","record_type":"event","event_id":"evt_1","msg":"first"}`,
		`{ "z": 1,  "a": [1, 2, 3], "spaced": true }`,
		"{\"msg\":\"héllo wörld → 世界\",\"emoji\":\"🚀\"}",
		`{"schema_version":"0.5.0","record_type":"event","event_id":"evt_4","msg":"last"}`,
	}
	const ingestID = "01JF6Z8Q4M2D3K9V7T1R5B8N0C"
	received := time.Date(2026, 12, 17, 18, 4, 11, 231_000_000, time.UTC)

	producer, err := kafka.NewFranzProducer([]string{seedBroker}, "nightjar-raw-archiver-it")
	if err != nil {
		t.Fatalf("franz producer: %v", err)
	}
	t.Cleanup(producer.Close)
	msgs := make([]kafka.Message, 0, len(lines))
	for _, line := range lines {
		msgs = append(msgs, kafka.Message{
			Topic: kafka.TopicRawNumbat,
			Key:   "d_it",
			Value: envelopeBytes(t, ingestID, "d_it", received, line),
		})
	}
	if err := producer.ProduceBatch(ctx, msgs); err != nil {
		t.Fatalf("produce envelopes: %v", err)
	}

	// Run the archiver (its consumer group starts within the default
	// reset window of the just-produced records) until the object
	// appears, then cancel and expect a clean drain.
	consumer, err := kafka.NewFranzConsumer([]string{seedBroker}, "nightjar-raw-archiver-it",
		kafka.ConsumerGroupArchive, []string{kafka.TopicRawNumbat})
	if err != nil {
		t.Fatalf("franz consumer: %v", err)
	}
	t.Cleanup(consumer.Close)
	archiver := NewArchiver(consumer, store, producer, 32<<20, 200*time.Millisecond, nil)
	runCtx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- archiver.Run(runCtx) }()

	wantKey := "archive/raw/date=2026-12-17/hour=18/" + ingestID + ".ndjson.zst"
	var objectBytes []byte
	getDeadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(getDeadline) {
		select {
		case err := <-done:
			t.Fatalf("archiver exited before flushing: %v", err)
		default:
		}
		out, gerr := verify.GetObject(ctx, &awss3.GetObjectInput{
			Bucket: aws.String(bucket), Key: aws.String(wantKey),
		})
		if gerr == nil {
			objectBytes, err = io.ReadAll(out.Body)
			_ = out.Body.Close()
			if err != nil {
				t.Fatalf("read archive object: %v", err)
			}
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if objectBytes == nil {
		cancel()
		t.Fatalf("archive object %q not found within deadline", wantKey)
	}

	got := decompressLines(t, objectBytes)
	if len(got) != len(lines) {
		t.Fatalf("archived lines = %d, want %d: %q", len(got), len(lines), got)
	}
	for i := range lines {
		if got[i] != lines[i] {
			t.Fatalf("line %d not byte-identical:\n got %q\nwant %q", i, got[i], lines[i])
		}
	}

	// Exactly one object under the ingest prefix (first flush, no suffix).
	list, err := verify.ListObjectsV2(ctx, &awss3.ListObjectsV2Input{
		Bucket: aws.String(bucket), Prefix: aws.String("archive/raw/"),
	})
	if err != nil {
		t.Fatalf("list objects: %v", err)
	}
	if len(list.Contents) != 1 || aws.ToString(list.Contents[0].Key) != wantKey {
		var keys []string
		for _, o := range list.Contents {
			keys = append(keys, aws.ToString(o.Key))
		}
		t.Fatalf("bucket objects = %v, want [%q]", keys, wantKey)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("archiver drain after cancel: %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("archiver did not stop after cancel")
	}
}

func newVerifyClient(t *testing.T, endpoint, _ string) *awss3.Client {
	t.Helper()
	cfg, err := awsconfig.LoadDefaultConfig(context.Background(),
		awsconfig.WithRegion("us-east-1"),
		awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider("nightjar", "nightjar-dev", "")),
	)
	if err != nil {
		t.Fatalf("verify aws config: %v", err)
	}
	return awss3.NewFromConfig(cfg, func(o *awss3.Options) {
		o.UsePathStyle = true
		o.BaseEndpoint = aws.String(endpoint)
	})
}

// waitForTopicsReady creates topics explicitly and polls until each
// has a partition leader. Redpanda does not auto-create topics in
// this setup, and broker startup alone is not produce readiness
// (mirrors cmd/ingest-gateway's waitForKafkaProduceReady).
func waitForTopicsReady(t *testing.T, seedBroker string, topics []string) {
	t.Helper()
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
			t.Fatalf("redpanda not ready for %v within 90s: %v", topics, lastErr)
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
		// 0 = ok, 36 = TOPIC_ALREADY_EXISTS (a poll retry).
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
	if len(metaResp.Topics) != len(topics) {
		return fmt.Errorf("metadata: got %d topics, want %d (%s)", len(metaResp.Topics), len(topics), strings.Join(topics, ","))
	}
	return nil
}
