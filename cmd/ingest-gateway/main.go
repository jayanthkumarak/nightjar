// Command ingest-gateway serves the Nightjar agent control API
// (api/agent-openapi.yaml) and, starting in T1.2, the Numbat ingest endpoint.
package main

import (
	"context"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jayanthkumarak/nightjar/internal/hmac"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/pg"
	"github.com/jayanthkumarak/nightjar/internal/schema"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
	"github.com/prometheus/client_golang/prometheus"
)

var version = "dev"

func main() {
	logger := telemetry.NewJSONLogger(os.Stdout)

	cfg, err := loadConfigFromEnv()
	if err != nil {
		logger.Error("ingest-gateway configuration error", "err", err)
		os.Exit(1)
	}

	cipher, err := hmac.NewSecretCipher(cfg.SecretEncryptionKey)
	if err != nil {
		logger.Error("ingest-gateway cipher init failed", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := pg.NewStore(ctx, cfg.DatabaseDSN)
	if err != nil {
		logger.Error("ingest-gateway database connection failed", "err", err)
		os.Exit(1)
	}
	defer store.Close()

	producer, err := kafka.NewFranzProducer(cfg.KafkaBrokers, cfg.KafkaClientID)
	if err != nil {
		logger.Error("ingest-gateway kafka init failed", "err", err)
		os.Exit(1)
	}
	defer producer.Close()

	replay := NewRedisReplayCache(cfg.RedisAddr)
	defer func() { _ = replay.Close() }()

	metrics := telemetry.NewMetrics(prometheus.DefaultRegisterer)

	handler := newHandler(store, cipher, cfg.IngestBaseURL, metrics, logger,
		WithIngestProducer(producer),
		WithIngestReplayCache(replay),
		WithIngestValidator(schema.NewValidator()),
		WithIngestRateLimiter(NewRateLimiter(float64(cfg.RatePerSecond), cfg.RateBurst, float64(cfg.DeviceRatePerSecond), cfg.RateBurst)),
		WithIngestLimits(cfg.MaxCompressedBytes, cfg.MaxDecompressedBytes),
		WithIngestAuthStore(store),
	)

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()
	logger.Info("ingest-gateway listening", "addr", cfg.HTTPAddr, "version", version)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		logger.Error("ingest-gateway exited", "err", err)
		os.Exit(1)
	}
}
