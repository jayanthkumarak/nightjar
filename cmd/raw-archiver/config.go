package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// config is the raw archiver's NJ_-prefixed environment configuration,
// parsed once at startup. The process fails fast on missing or invalid
// values, mirroring cmd/normalizer.
type config struct {
	KafkaBrokers  []string
	KafkaClientID string
	ConsumerGroup string

	S3Bucket    string
	S3Endpoint  string
	S3Region    string
	S3AccessKey string
	S3SecretKey string

	FlushInterval time.Duration
	FlushBytes    int64
}

const defaultFlushBytes = 32 << 20 // 32 MiB of uncompressed records per buffer

func loadConfig() (config, error) {
	var cfg config
	brokers := os.Getenv("NJ_KAFKA_BROKERS")
	if brokers == "" {
		return cfg, fmt.Errorf("NJ_KAFKA_BROKERS is required")
	}
	for _, b := range strings.Split(brokers, ",") {
		if b = strings.TrimSpace(b); b != "" {
			cfg.KafkaBrokers = append(cfg.KafkaBrokers, b)
		}
	}
	if len(cfg.KafkaBrokers) == 0 {
		return cfg, fmt.Errorf("NJ_KAFKA_BROKERS is required")
	}
	cfg.S3Bucket = os.Getenv("NJ_ARCHIVE_S3_BUCKET")
	if cfg.S3Bucket == "" {
		return cfg, fmt.Errorf("NJ_ARCHIVE_S3_BUCKET is required")
	}
	if (os.Getenv("NJ_ARCHIVE_S3_ACCESS_KEY") == "") != (os.Getenv("NJ_ARCHIVE_S3_SECRET_KEY") == "") {
		return cfg, fmt.Errorf("NJ_ARCHIVE_S3_ACCESS_KEY and NJ_ARCHIVE_S3_SECRET_KEY must be set together")
	}
	cfg.S3Endpoint = os.Getenv("NJ_ARCHIVE_S3_ENDPOINT")
	cfg.S3Region = envOr("NJ_ARCHIVE_S3_REGION", "us-east-1")
	cfg.S3AccessKey = os.Getenv("NJ_ARCHIVE_S3_ACCESS_KEY")
	cfg.S3SecretKey = os.Getenv("NJ_ARCHIVE_S3_SECRET_KEY")
	cfg.KafkaClientID = envOr("NJ_KAFKA_CLIENT_ID", "nightjar-raw-archiver")
	cfg.ConsumerGroup = envOr("NJ_ARCHIVE_CONSUMER_GROUP", "nightjar-raw-archiver")

	var err error
	if cfg.FlushInterval, err = durationEnv("NJ_ARCHIVE_FLUSH_INTERVAL", 5*time.Second); err != nil {
		return cfg, err
	}
	cfg.FlushBytes = defaultFlushBytes
	if v := os.Getenv("NJ_ARCHIVE_FLUSH_BYTES"); v != "" {
		n, perr := strconv.ParseInt(v, 10, 64)
		if perr != nil || n <= 0 {
			return cfg, fmt.Errorf("NJ_ARCHIVE_FLUSH_BYTES must be a positive integer (bytes)")
		}
		cfg.FlushBytes = n
	}
	return cfg, nil
}

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func durationEnv(key string, def time.Duration) (time.Duration, error) {
	v := os.Getenv(key)
	if v == "" {
		return def, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("%s must be a positive duration", key)
	}
	return d, nil
}
