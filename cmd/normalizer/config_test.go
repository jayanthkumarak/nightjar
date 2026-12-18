package main

import "testing"

func TestLoadConfigRequiresEnv(t *testing.T) {
	for _, k := range []string{"NJ_KAFKA_BROKERS", "NJ_REDIS_ADDR", "NJ_CLICKHOUSE_DSN", "NJ_POSTGRES_DSN"} {
		t.Setenv(k, "")
	}
	if _, err := loadConfig(); err == nil {
		t.Fatal("expected error for missing required config")
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	t.Setenv("NJ_KAFKA_BROKERS", "localhost:9092, localhost:9093")
	t.Setenv("NJ_REDIS_ADDR", "localhost:6379")
	t.Setenv("NJ_CLICKHOUSE_DSN", "clickhouse://localhost:9000/nightjar")
	t.Setenv("NJ_POSTGRES_DSN", "postgres://localhost/nightjar")
	t.Setenv("NJ_KAFKA_CLIENT_ID", "")
	t.Setenv("NJ_CH_BATCH_ROWS", "")
	t.Setenv("NJ_CH_BATCH_INTERVAL", "")
	t.Setenv("NJ_ENRICH_CACHE_TTL", "")
	cfg, err := loadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.KafkaBrokers) != 2 || cfg.KafkaClientID != "nightjar-normalizer" || cfg.CHBatchRows != 10000 {
		t.Fatalf("config: %+v", cfg)
	}
	if cfg.CHBatchInterval.String() != "1s" || cfg.EnrichCacheTTL.String() != "1m0s" {
		t.Fatalf("durations: %v %v", cfg.CHBatchInterval, cfg.EnrichCacheTTL)
	}
}
