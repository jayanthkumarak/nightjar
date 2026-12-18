package main

import (
	"context"
	"errors"
	"time"

	"github.com/redis/go-redis/v9"
)

// replayTTL is the duplicate-suppression window for HMAC requests.
const replayTTL = 10 * time.Minute

// ReplayCache suppresses duplicate HMAC deliveries by returning the
// stored success response for a replayed (device_id, timestamp,
// signature) triple. Implementations must be safe for concurrent use.
type ReplayCache interface {
	// Get returns the stored response body and true on a cache hit.
	Get(ctx context.Context, key string) ([]byte, bool, error)
	// Set stores body under key for ttl. It should use SET NX EX
	// semantics so the first response wins.
	Set(ctx context.Context, key string, body []byte, ttl time.Duration) error
}

// ReplayKey builds the Redis key for an HMAC request. sigHex is the
// lowercase hex signature without the "sha256=" prefix.
func ReplayKey(deviceID, timestamp, sigHex string) string {
	return "numbat:replay:" + deviceID + ":" + timestamp + ":" + sigHex
}

// RedisReplayCache is the production ReplayCache backed by go-redis/v9.
type RedisReplayCache struct {
	client *redis.Client
}

// NewRedisReplayCache dials Redis at addr (e.g. "redis:6379"). It does not
// block on reachability; command failures surface from Get/Set so the
// handler can fail open.
func NewRedisReplayCache(addr string) *RedisReplayCache {
	return &RedisReplayCache{
		client: redis.NewClient(&redis.Options{Addr: addr}),
	}
}

// Get fetches the stored response body for key.
func (c *RedisReplayCache) Get(ctx context.Context, key string) ([]byte, bool, error) {
	if c == nil || c.client == nil {
		return nil, false, errors.New("redis replay cache is not initialized")
	}
	data, err := c.client.Get(ctx, key).Bytes()
	if err != nil {
		if errors.Is(err, redis.Nil) {
			return nil, false, nil
		}
		return nil, false, err
	}
	return data, true, nil
}

// Set stores body under key for ttl, keeping the first response on races.
func (c *RedisReplayCache) Set(ctx context.Context, key string, body []byte, ttl time.Duration) error {
	if c == nil || c.client == nil {
		return errors.New("redis replay cache is not initialized")
	}
	return c.client.SetNX(ctx, key, body, ttl).Err()
}

// Close releases the underlying Redis connection pool.
func (c *RedisReplayCache) Close() error {
	if c == nil || c.client == nil {
		return nil
	}
	return c.client.Close()
}
