// Command normalizer consumes raw.numbat and raw.sentinel, maps each
// record to an AgentEvent, and writes batches to ClickHouse. See
// docs/normalizer.md.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/jayanthkumarak/nightjar/internal/ch"
	"github.com/jayanthkumarak/nightjar/internal/kafka"
	"github.com/jayanthkumarak/nightjar/internal/normalize"
)

// kafkaPublisher adapts kafka.Producer to normalize.Publisher.
type kafkaPublisher struct{ p kafka.Producer }

func (k kafkaPublisher) Publish(ctx context.Context, msgs []normalize.Outgoing) error {
	batch := make([]kafka.Message, 0, len(msgs))
	for _, m := range msgs {
		batch = append(batch, kafka.Message{Topic: m.Topic, Key: m.Key, Value: m.Value})
	}
	return k.p.ProduceBatch(ctx, batch)
}

func main() {
	if err := run(); err != nil {
		slog.Error("normalizer exited", "error", err.Error())
		os.Exit(1)
	}
}

func run() error {
	cfg, err := loadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	deduper := normalize.NewRedisDeduper(cfg.RedisAddr)
	defer func() {
		if err := deduper.Close(); err != nil {
			slog.Error("close deduper", "error", err.Error())
		}
	}()

	writer, err := ch.NewWriter(cfg.ClickHouseDSN, cfg.CHBatchRows, cfg.CHBatchInterval)
	if err != nil {
		return err
	}
	defer func() {
		if err := writer.Close(); err != nil {
			slog.Error("close clickhouse writer", "error", err.Error())
		}
	}()

	pool, err := pgxpool.New(ctx, cfg.PostgresDSN)
	if err != nil {
		return fmt.Errorf("open postgres pool: %w", err)
	}
	defer pool.Close()
	enricher := normalize.NewCachedEnricher(&pgEnricher{pool: pool}, cfg.EnrichCacheTTL)

	producer, err := kafka.NewFranzProducer(cfg.KafkaBrokers, cfg.KafkaClientID)
	if err != nil {
		return err
	}
	defer producer.Close()

	consumer, err := kafka.NewFranzConsumer(cfg.KafkaBrokers, cfg.KafkaClientID, kafka.ConsumerGroupNormal,
		[]string{kafka.TopicRawNumbat, kafka.TopicRawSentinel})
	if err != nil {
		return err
	}
	defer consumer.Close()

	svc := &normalize.Service{
		Deduper:   deduper,
		Enricher:  enricher,
		Writer:    writer,
		Publisher: kafkaPublisher{p: producer},
	}

	for {
		msgs, err := consumer.Fetch(ctx)
		if err != nil {
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				return writer.Flush(context.Background())
			}
			return err
		}
		if len(msgs) == 0 {
			// Idle poll: let the batch interval flush buffered rows.
			if err := writer.Flush(ctx); err != nil {
				return err
			}
			continue
		}
		values := make([][]byte, 0, len(msgs))
		for _, m := range msgs {
			values = append(values, m.Value)
		}
		// Commit only after Process flushes ClickHouse and publishes.
		if err := svc.Process(ctx, values); err != nil {
			return err
		}
		if err := consumer.Commit(ctx, msgs); err != nil {
			return fmt.Errorf("commit offsets: %w", err)
		}
	}
}
