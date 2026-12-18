package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

type config struct {
	KafkaBrokers    []string
	KafkaClientID   string
	RedisAddr       string
	ClickHouseDSN   string
	PostgresDSN     string
	CHBatchRows     int
	CHBatchInterval time.Duration
	EnrichCacheTTL  time.Duration
}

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
	cfg.RedisAddr = os.Getenv("NJ_REDIS_ADDR")
	if cfg.RedisAddr == "" {
		return cfg, fmt.Errorf("NJ_REDIS_ADDR is required")
	}
	cfg.ClickHouseDSN = os.Getenv("NJ_CLICKHOUSE_DSN")
	if cfg.ClickHouseDSN == "" {
		return cfg, fmt.Errorf("NJ_CLICKHOUSE_DSN is required")
	}
	cfg.PostgresDSN = os.Getenv("NJ_POSTGRES_DSN")
	if cfg.PostgresDSN == "" {
		return cfg, fmt.Errorf("NJ_POSTGRES_DSN is required")
	}
	cfg.KafkaClientID = envOr("NJ_KAFKA_CLIENT_ID", "nightjar-normalizer")
	cfg.CHBatchRows = 10000
	if v := os.Getenv("NJ_CH_BATCH_ROWS"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return cfg, fmt.Errorf("NJ_CH_BATCH_ROWS must be a positive integer")
		}
		cfg.CHBatchRows = n
	}
	var err error
	if cfg.CHBatchInterval, err = durationEnv("NJ_CH_BATCH_INTERVAL", time.Second); err != nil {
		return cfg, err
	}
	if cfg.EnrichCacheTTL, err = durationEnv("NJ_ENRICH_CACHE_TTL", 60*time.Second); err != nil {
		return cfg, err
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
