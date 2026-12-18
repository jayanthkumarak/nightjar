// Command raw-archiver consumes raw.numbat envelopes and writes the
// archive/raw/ object layout as zstd-compressed NDJSON, byte-identical
// to the ingested lines. See docs/raw-archive.md.
package main

import (
	"context"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jayanthkumarak/nightjar/internal/kafka"
	njs3 "github.com/jayanthkumarak/nightjar/internal/s3"
	"github.com/jayanthkumarak/nightjar/internal/telemetry"
)

func main() {
	logger := telemetry.NewJSONLogger(os.Stdout)
	slog.SetDefault(logger)
	if err := run(logger); err != nil {
		logger.Error("raw-archiver exited", "error", err.Error())
		os.Exit(1)
	}
}

func run(logger *slog.Logger) error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	store, err := njs3.NewClient(ctx, njs3.Config{
		Bucket:    cfg.S3Bucket,
		Endpoint:  cfg.S3Endpoint,
		Region:    cfg.S3Region,
		AccessKey: cfg.S3AccessKey,
		SecretKey: cfg.S3SecretKey,
	})
	if err != nil {
		return err
	}
	if err := store.EnsureBucket(ctx); err != nil {
		return err
	}
	logger.Info("raw-archiver: object store ready", "bucket", cfg.S3Bucket)

	producer, err := kafka.NewFranzProducer(cfg.KafkaBrokers, cfg.KafkaClientID)
	if err != nil {
		return err
	}
	defer producer.Close()

	consumer, err := kafka.NewFranzConsumer(cfg.KafkaBrokers, cfg.KafkaClientID, cfg.ConsumerGroup,
		[]string{kafka.TopicRawNumbat})
	if err != nil {
		return err
	}
	defer consumer.Close()

	archiver := NewArchiver(consumer, store, producer, cfg.FlushBytes, cfg.FlushInterval, logger)
	logger.Info("raw-archiver: consuming", "topic", kafka.TopicRawNumbat, "group", cfg.ConsumerGroup)
	return archiver.Run(ctx)
}
