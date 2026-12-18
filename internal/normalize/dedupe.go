package normalize

import (
	"context"

	"github.com/redis/go-redis/v9"
)

// Deduper reports whether a dedupe key was already seen. A hit drops
// the record. An error is not a hit: the caller logs and continues.
type Deduper interface {
	Seen(ctx context.Context, key string) (bool, error)
}

// RedisDeduper implements Deduper with SET nj:dedupe:<key> NX EX 604800.
type RedisDeduper struct {
	client *redis.Client
}

func NewRedisDeduper(addr string) *RedisDeduper {
	return &RedisDeduper{client: redis.NewClient(&redis.Options{Addr: addr})}
}

func (d *RedisDeduper) Close() error {
	if d == nil || d.client == nil {
		return nil
	}
	return d.client.Close()
}

// RedisKey returns the full Redis key for a dedupe key.
func RedisKey(dedupeKey string) string { return DedupeKeyPrefix + dedupeKey }

func (d *RedisDeduper) Seen(ctx context.Context, key string) (bool, error) {
	ok, err := d.client.SetNX(ctx, RedisKey(key), "1", DedupeTTL).Result()
	if err != nil {
		return false, err
	}
	// SetNX returns true when the key was set (first sighting).
	return !ok, nil
}
