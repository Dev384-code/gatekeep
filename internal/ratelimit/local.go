// Package ratelimit supplies a bounded process-local token bucket for the demo.
package ratelimit

import (
	"math"
	"sync"
	"time"
)

type bucket struct {
	tokens  float64
	updated time.Time
}
type Limiter struct {
	mu      sync.Mutex
	buckets map[string]bucket
}

func New() *Limiter { return &Limiter{buckets: map[string]bucket{}} }
func (l *Limiter) Allow(key string, capacity int, refill float64) (bool, int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if len(l.buckets) >= 10000 {
		for k, b := range l.buckets {
			if now.Sub(b.updated) > 5*time.Minute {
				delete(l.buckets, k)
			}
		}
		if len(l.buckets) >= 10000 {
			if _, ok := l.buckets[key]; !ok {
				return false, 0, 1
			}
		}
	}
	b, ok := l.buckets[key]
	if !ok {
		b = bucket{float64(capacity), now}
	}
	b.tokens = math.Min(float64(capacity), b.tokens+now.Sub(b.updated).Seconds()*refill)
	b.updated = now
	allowed := b.tokens >= 1
	if allowed {
		b.tokens--
	}
	l.buckets[key] = b
	retry := 0
	if !allowed {
		retry = int(math.Ceil((1 - b.tokens) / refill))
	}
	return allowed, int(b.tokens), retry
}
