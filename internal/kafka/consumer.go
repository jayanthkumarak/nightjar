package kafka

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/twmb/franz-go/pkg/kgo"
)

// Consumed is one fetched Kafka record. Record is retained for commits.
type Consumed struct {
	Topic string
	Key   []byte
	Value []byte
	rec   *kgo.Record
}

// Consumer fetches records and commits offsets manually.
type Consumer interface {
	Fetch(ctx context.Context) ([]Consumed, error)
	Commit(ctx context.Context, msgs []Consumed) error
	Close()
}

// FranzConsumer implements Consumer with franz-go manual commits.
type FranzConsumer struct {
	client *kgo.Client
}

func NewFranzConsumer(brokers []string, clientID, group string, topics []string) (*FranzConsumer, error) {
	if len(brokers) == 0 {
		return nil, errors.New("kafka brokers are required")
	}
	if group == "" {
		group = ConsumerGroupNormal
	}
	if clientID == "" {
		clientID = "nightjar-normalizer"
	}
	client, err := kgo.NewClient(
		kgo.SeedBrokers(brokers...),
		kgo.ClientID(clientID),
		kgo.ConsumerGroup(group),
		kgo.ConsumeTopics(topics...),
		kgo.DisableAutoCommit(),
		// Broker waits at most 500ms for a fetch to fill. A bare integer
		// here is nanoseconds, not milliseconds.
		kgo.FetchMaxWait(500 * time.Millisecond),
	)
	if err != nil {
		return nil, fmt.Errorf("new kafka consumer: %w", err)
	}
	return &FranzConsumer{client: client}, nil
}

func (c *FranzConsumer) Fetch(ctx context.Context) ([]Consumed, error) {
	fetches := c.client.PollFetches(ctx)
	if err := fetches.Err(); err != nil {
		// Context cancellation is not a fatal fetch error for the caller loop.
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, fmt.Errorf("poll fetches: %w", err)
	}
	var out []Consumed
	fetches.EachRecord(func(r *kgo.Record) {
		out = append(out, Consumed{Topic: r.Topic, Key: r.Key, Value: r.Value, rec: r})
	})
	return out, nil
}

func (c *FranzConsumer) Commit(ctx context.Context, msgs []Consumed) error {
	if len(msgs) == 0 {
		return nil
	}
	recs := make([]*kgo.Record, 0, len(msgs))
	for _, m := range msgs {
		if m.rec != nil {
			recs = append(recs, m.rec)
		}
	}
	if len(recs) == 0 {
		return nil
	}
	return c.client.CommitRecords(ctx, recs...)
}

func (c *FranzConsumer) Close() {
	if c != nil && c.client != nil {
		c.client.Close()
	}
}
