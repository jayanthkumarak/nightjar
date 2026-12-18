package main

import (
	"math"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// maxDeviceLimiters bounds the per-device limiter map so memory cannot
// grow unbounded with the number of distinct device IDs seen. When full,
// one arbitrary entry is evicted to make room.
const maxDeviceLimiters = 10000

// bucket wraps a token bucket with its configured rate so a retry-after
// estimate can be computed when a reservation fails.
type bucket struct {
	limiter *rate.Limiter
	rps     float64
	burst   int
}

func newBucket(rps float64, burst int) *bucket {
	if rps <= 0 || burst <= 0 {
		return nil
	}
	return &bucket{
		limiter: rate.NewLimiter(rate.Limit(rps), burst),
		rps:     rps,
		burst:   burst,
	}
}

// checkReserve probes whether n tokens are available without consuming
// them. It returns 0 when the request fits, or the seconds to wait
// (minimum 1) when it does not.
func (b *bucket) checkReserve(now time.Time, n int) int {
	if b == nil || n <= 0 {
		return 0
	}
	r := b.limiter.ReserveN(now, n)
	delay := r.Delay()
	ok := r.OK()
	r.Cancel()
	if !ok {
		// n exceeds the burst: the bucket can never hold that many
		// tokens at once. Report the time to accumulate n tokens.
		return int(math.Ceil(float64(n)/b.rps)) + 1
	}
	if delay <= 0 {
		return 0
	}
	return int(math.Ceil(delay.Seconds()))
}

// RateLimiter gates ingest by NDJSON line count with a deployment-wide
// (in-memory, per-pod) token bucket plus an optional bounded per-device
// bucket map. A zero or negative rate disables that bucket.
type RateLimiter struct {
	mu       sync.Mutex
	global   *bucket
	devices  map[string]*bucket
	devRPS   float64
	devBurst int
}

// NewRateLimiter builds a RateLimiter. globalRPS/globalBurst configure the
// deployment-wide bucket; deviceRPS/deviceBurst configure the optional
// per-device bucket (deviceRPS <= 0 disables it). deviceBurst falls back
// to globalBurst when non-positive.
func NewRateLimiter(globalRPS float64, globalBurst int, deviceRPS float64, deviceBurst int) *RateLimiter {
	if deviceRPS > 0 && deviceBurst <= 0 {
		deviceBurst = globalBurst
	}
	return &RateLimiter{
		global:   newBucket(globalRPS, globalBurst),
		devices:  make(map[string]*bucket),
		devRPS:   deviceRPS,
		devBurst: deviceBurst,
	}
}

// deviceBucket returns the limiter for deviceID, creating it on first use
// with a simple eviction when the map is full. Callers must hold l.mu.
func (l *RateLimiter) deviceBucket(deviceID string) *bucket {
	if l == nil || l.devRPS <= 0 {
		return nil
	}
	if b, ok := l.devices[deviceID]; ok {
		return b
	}
	if len(l.devices) >= maxDeviceLimiters {
		for k := range l.devices {
			delete(l.devices, k)
			break
		}
	}
	b := newBucket(l.devRPS, l.devBurst)
	l.devices[deviceID] = b
	return b
}

// Allow reports whether n lines may be ingested now, consuming tokens from
// both buckets on success. On failure it returns allowed=false with the
// seconds until the request is expected to fit (minimum 1) for the
// Retry-After header.
func (l *RateLimiter) Allow(deviceID string, n int) (allowed bool, retryAfterSeconds int) {
	if l == nil || n <= 0 {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if wait := l.global.checkReserve(now, n); wait > 0 {
		if wait < 1 {
			wait = 1
		}
		return false, wait
	}
	if b := l.deviceBucket(deviceID); b != nil {
		if wait := b.checkReserve(now, n); wait > 0 {
			if wait < 1 {
				wait = 1
			}
			return false, wait
		}
	}
	if l.global != nil {
		_ = l.global.limiter.AllowN(now, n)
	}
	if b, ok := l.devices[deviceID]; ok && b != nil {
		_ = b.limiter.AllowN(now, n)
	}
	return true, 0
}

// DeviceBuckets returns the current number of per-device limiters.
// It exists for tests to assert the map stays bounded.
func (l *RateLimiter) DeviceBuckets() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.devices)
}
