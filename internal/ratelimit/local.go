// Package ratelimit supplies a bounded process-local token bucket for the demo.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

const maxBuckets = 65536

type bucket struct {
	tokens  float64
	updated time.Time
	full    time.Time // when it will have refilled, and so match a new bucket
}
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]bucket
}

func New() *Limiter { return &Limiter{buckets: map[string]bucket{}} }

// evict makes room by dropping, out of a few arbitrary buckets, the one closest
// to full. Callers being throttled are the furthest from full, so a flood of
// new addresses neither locks out visitors nor readily resets a throttled one.
func (l *Limiter) evict() {
	var victim string
	var earliest time.Time
	n := 0
	for k, b := range l.buckets {
		if n == 0 || b.full.Before(earliest) {
			victim, earliest = k, b.full
		}
		if n++; n == 16 {
			break
		}
	}
	delete(l.buckets, victim)
}

func (l *Limiter) Allow(key string, capacity int, refill float64) (bool, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= maxBuckets {
			l.evict()
		}
		b = bucket{tokens: float64(capacity), updated: now}
	}
	b.tokens = math.Min(float64(capacity), b.tokens+now.Sub(b.updated).Seconds()*refill)
	b.updated = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	b.full = now.Add(time.Duration((float64(capacity) - b.tokens) / refill * float64(time.Second)))
	l.buckets[key] = b
	retry := 0
	if !allowed {
		retry = int(math.Ceil((1 - b.tokens) / refill))
	}
	return allowed, int(b.tokens), retry
}
