package main

import (
	"testing"
	"time"
)

func TestLoadConfigRequiresEnv(t *testing.T) {
	for _, k := range []string{"NJ_KAFKA_BROKERS", "NJ_ARCHIVE_S3_BUCKET"} {
		t.Setenv(k, "")
	}
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for missing required config")
	}
	t.Setenv("NJ_KAFKA_BROKERS", "localhost:9092")
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for missing NJ_ARCHIVE_S3_BUCKET")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Setenv("NJ_KAFKA_BROKERS", "localhost:9092, localhost:9093")
	t.Setenv("NJ_ARCHIVE_S3_BUCKET", "nj-test")
	for _, k := range []string{
		"NJ_ARCHIVE_S3_ENDPOINT", "NJ_ARCHIVE_S3_REGION",
		"NJ_ARCHIVE_S3_ACCESS_KEY", "NJ_ARCHIVE_S3_SECRET_KEY",
		"NJ_KAFKA_CLIENT_ID", "NJ_ARCHIVE_CONSUMER_GROUP",
		"NJ_ARCHIVE_FLUSH_INTERVAL", "NJ_ARCHIVE_FLUSH_BYTES",
	} {
		t.Setenv(k, "")
	}
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.KafkaBrokers) != 2 {
		t.Fatalf("brokers = %v", cfg.KafkaBrokers)
	}
	if cfg.S3Bucket != "nj-test" {
		t.Fatalf("bucket = %q", cfg.S3Bucket)
	}
	if cfg.KafkaClientID != "nightjar-raw-archiver" || cfg.ConsumerGroup != "nightjar-raw-archiver" {
		t.Fatalf("client/group = %q/%q", cfg.KafkaClientID, cfg.ConsumerGroup)
	}
	if cfg.S3Region != "us-east-1" {
		t.Fatalf("region = %q", cfg.S3Region)
	}
	if cfg.FlushInterval != 5*time.Second {
		t.Fatalf("flush interval = %v", cfg.FlushInterval)
	}
	if cfg.FlushBytes != 32<<20 {
		t.Fatalf("flush bytes = %d, want %d", cfg.FlushBytes, 32<<20)
	}
	if cfg.S3Endpoint != "" || cfg.S3AccessKey != "" || cfg.S3SecretKey != "" {
		t.Fatalf("optional s3 fields = %+v", cfg)
	}
}

func TestLoadConfigOverrides(t *testing.T) {
	t.Setenv("NJ_KAFKA_BROKERS", "broker:9092")
	t.Setenv("NJ_ARCHIVE_S3_BUCKET", "archive-bucket")
	t.Setenv("NJ_ARCHIVE_S3_ENDPOINT", "http://localhost:9100")
	t.Setenv("NJ_ARCHIVE_S3_REGION", "eu-west-1")
	t.Setenv("NJ_ARCHIVE_S3_ACCESS_KEY", "ak")
	t.Setenv("NJ_ARCHIVE_S3_SECRET_KEY", "sk")
	t.Setenv("NJ_KAFKA_CLIENT_ID", "custom-client")
	t.Setenv("NJ_ARCHIVE_CONSUMER_GROUP", "custom-group")
	t.Setenv("NJ_ARCHIVE_FLUSH_INTERVAL", "250ms")
	t.Setenv("NJ_ARCHIVE_FLUSH_BYTES", "1048576")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.S3Endpoint != "http://localhost:9100" || cfg.S3Region != "eu-west-1" {
		t.Fatalf("s3 = %+v", cfg)
	}
	if cfg.S3AccessKey != "ak" || cfg.S3SecretKey != "sk" {
		t.Fatalf("s3 keys not loaded")
	}
	if cfg.KafkaClientID != "custom-client" || cfg.ConsumerGroup != "custom-group" {
		t.Fatalf("kafka ids = %q/%q", cfg.KafkaClientID, cfg.ConsumerGroup)
	}
	if cfg.FlushInterval != 250*time.Millisecond || cfg.FlushBytes != 1048576 {
		t.Fatalf("flush = %v/%d", cfg.FlushInterval, cfg.FlushBytes)
	}
}

func TestLoadConfigRejectsBadValues(t *testing.T) {
	t.Setenv("NJ_KAFKA_BROKERS", "broker:9092")
	t.Setenv("NJ_ARCHIVE_S3_BUCKET", "archive-bucket")
	for _, tc := range []struct{ key, val string }{
		{"NJ_ARCHIVE_FLUSH_BYTES", "0"},
		{"NJ_ARCHIVE_FLUSH_BYTES", "-5"},
		{"NJ_ARCHIVE_FLUSH_BYTES", "not-a-number"},
		{"NJ_ARCHIVE_FLUSH_INTERVAL", "not-a-duration"},
		{"NJ_ARCHIVE_FLUSH_INTERVAL", "0s"},
		{"NJ_ARCHIVE_FLUSH_INTERVAL", "-1s"},
	} {
		// Reset the sibling knob so only tc is invalid.
		t.Setenv("NJ_ARCHIVE_FLUSH_BYTES", "")
		t.Setenv("NJ_ARCHIVE_FLUSH_INTERVAL", "")
		t.Setenv(tc.key, tc.val)
		if _, err := loadConfig(); err == nil {
			t.Fatalf("%s=%q: expected error", tc.key, tc.val)
		}
	}
}
