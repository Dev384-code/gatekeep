// Package shared keeps rate limits, counters and bans that several gateways can
// share through Redis. Without Redis, or while it is unreachable, each gateway
// uses its own memory: traffic keeps flowing with per-instance limits.
package shared

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/redis/go-redis/v9"

	"github.com/Dev384-code/gatekeep/internal/ratelimit"
)

// Timeout limits one Redis operation of the stores opened after it is set. A
// slower answer counts as an outage.
var Timeout = 150 * time.Millisecond

const (
	// pause is how long Redis is left alone after a failure, so that an outage
	// costs one timeout now and then instead of one per request.
	pause   = 3 * time.Second
	maxBans = 10000
	prefix  = "gatekeep:"
)

// Ban blocks an address until a time.
type Ban struct {
	IP     string    `json:"ip"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

// Store implements limits, counters and bans. Its zero value is not usable.
type Store struct {
	limiter *ratelimit.Limiter
	windows *ratelimit.Windows
	mu      sync.Mutex
	bans    map[string]Ban

	client *redis.Client
	limit  time.Duration // for one operation
	retry  atomic.Int64  // UnixNano before which Redis is not tried
	down   atomic.Bool
	// OnChange, when set, is told when Redis becomes unreachable or recovers.
	OnChange func(up bool, err error)
}

// New returns a store. An empty address keeps everything in memory.
func New(address, password string) *Store { return open(address, password, Timeout) }

func open(address, password string, timeout time.Duration) *Store {
	s := &Store{limit: timeout, limiter: ratelimit.New(), windows: ratelimit.NewWindows(), bans: map[string]Ban{}}
	if address != "" {
		s.client = redis.NewClient(&redis.Options{Addr: address, Password: password, DialTimeout: timeout, ReadTimeout: timeout, WriteTimeout: timeout, MaxRetries: -1, ContextTimeoutEnabled: true})
	}
	return s
}

// Close releases the connection.
func (s *Store) Close() {
	if s.client != nil {
		_ = s.client.Close()
	}
}

// Ping reports whether Redis, if configured, answers.
func (s *Store) Ping(ctx context.Context) error {
	if s.client == nil {
		return nil
	}
	return s.client.Ping(ctx).Err()
}

// try runs f against Redis and reports whether its result can be used.
func (s *Store) try(f func(context.Context) error) bool {
	if s.client == nil || time.Now().UnixNano() < s.retry.Load() {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.limit)
	defer cancel()
	err := f(ctx)
	if err != nil && err != redis.Nil {
		s.retry.Store(time.Now().Add(pause).UnixNano())
		if !s.down.Swap(true) {
			slog.Error("Redis unreachable; using local limits and bans", "error", err)
			if s.OnChange != nil {
				s.OnChange(false, err)
			}
		}
		return false
	}
	// A late success during the pause is not a recovery.
	if time.Now().UnixNano() >= s.retry.Load() && s.down.Swap(false) {
		slog.Info("Redis reachable again")
		if s.OnChange != nil {
			s.OnChange(true, nil)
		}
	}
	return true
}

// One script reads, refills, spends and stores a bucket, so two gateways can
// never spend the same token. Redis supplies the clock.
var bucket = redis.NewScript(`
local capacity, refill = tonumber(ARGV[1]), tonumber(ARGV[2])
local t = redis.call('TIME')
local now = t[1] + t[2] / 1000000
local b = redis.call('HMGET', KEYS[1], 'tokens', 'at')
local tokens, at = tonumber(b[1]) or capacity, tonumber(b[2]) or now
tokens = math.min(capacity, tokens + math.max(0, now - at) * refill)
local allowed = 0
if tokens >= 1 then allowed = 1; tokens = tokens - 1 end
redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'at', string.format('%.6f', now))
redis.call('PEXPIRE', KEYS[1], math.ceil((capacity - tokens) / refill * 1000) + 1000)
local retry = 0
if allowed == 0 then retry = math.ceil((1 - tokens) / refill) end
return {allowed, math.floor(tokens), retry}`)

// Allow spends a token from the bucket under key. It returns whether there was
// one, how many remain, and after how many seconds to retry.
func (s *Store) Allow(key string, capacity int, refill float64) (bool, int, int) {
	var r []int64
	if s.try(func(ctx context.Context) (err error) {
		r, err = bucket.Run(ctx, s.client, []string{prefix + "rl:" + key}, capacity, refill).Int64Slice()
		return err
	}) && len(r) == 3 {
		return r[0] == 1, int(r[1]), int(r[2])
	}
	return s.limiter.Allow(key, capacity, refill)
}

var count = redis.NewScript(`
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now - ARGV[2])
if redis.call('ZSCORE', KEYS[1], ARGV[1]) or redis.call('ZCARD', KEYS[1]) < tonumber(ARGV[3]) then
  redis.call('ZADD', KEYS[1], now, ARGV[1])
end
redis.call('PEXPIRE', KEYS[1], ARGV[2])
return redis.call('ZCARD', KEYS[1])`)

// Count adds member to a sliding window and returns its distinct members. An
// empty member always counts as new.
func (s *Store) Count(key, member string, d time.Duration) int {
	n := 0
	if s.try(func(ctx context.Context) (err error) {
		id := member
		if id == "" {
			id = "\x00" + rand.Text()
		}
		n, err = count.Run(ctx, s.client, []string{prefix + "win:" + key}, id, d.Milliseconds(), ratelimit.MaxMembers).Int()
		return err
	}) {
		return n
	}
	return s.windows.Count(key, member, d, time.Now())
}

// Forget clears counters.
func (s *Store) Forget(keys ...string) {
	if len(keys) == 0 {
		return
	}
	s.windows.Forget(keys...)
	names := make([]string, len(keys))
	for i, k := range keys {
		names[i] = prefix + "win:" + k
	}
	s.try(func(ctx context.Context) error { return s.client.Del(ctx, names...).Err() })
}

// Ban stores a ban. It reports false when too many are active.
func (s *Store) Ban(b Ban) bool {
	left := time.Until(b.Until)
	if left <= 0 {
		return false
	}
	s.mu.Lock()
	s.prune()
	full := len(s.bans) >= maxBans
	if !full {
		s.bans[b.IP] = b
	}
	s.mu.Unlock()
	data, err := json.Marshal(b)
	if err == nil && s.try(func(ctx context.Context) error {
		return s.client.Set(ctx, prefix+"ban:"+b.IP, data, left).Err()
	}) {
		return true
	}
	return !full
}

// Unban removes a ban.
func (s *Store) Unban(ip string) {
	s.mu.Lock()
	delete(s.bans, ip)
	s.mu.Unlock()
	s.try(func(ctx context.Context) error { return s.client.Del(ctx, prefix+"ban:"+ip).Err() })
}

// Banned returns the active ban of an address.
func (s *Store) Banned(ip string) (Ban, bool) {
	var b Ban
	found := false
	if s.try(func(ctx context.Context) error {
		data, err := s.client.Get(ctx, prefix+"ban:"+ip).Bytes()
		if err == nil {
			found = json.Unmarshal(data, &b) == nil
		}
		return err
	}) {
		return b, found
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	b, found = s.bans[ip]
	if found && b.Until.Before(time.Now()) {
		delete(s.bans, ip)
		found = false
	}
	return b, found
}

// Bans lists active bans.
func (s *Store) Bans() []Ban {
	out := []Ban{}
	if s.try(func(ctx context.Context) error {
		out = out[:0]
		scan := s.client.Scan(ctx, 0, prefix+"ban:*", 500).Iterator()
		var keys []string
		for key := range scan.Vals(ctx) {
			if keys = append(keys, key); len(keys) == maxBans {
				break
			}
		}
		if err := scan.Err(); err != nil || len(keys) == 0 {
			return err
		}
		values, err := s.client.MGet(ctx, keys...).Result()
		for _, v := range values {
			var b Ban
			if text, ok := v.(string); ok && json.NewDecoder(strings.NewReader(text)).Decode(&b) == nil {
				out = append(out, b)
			}
		}
		return err
	}) {
		return out
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prune()
	out = out[:0]
	for _, b := range s.bans {
		out = append(out, b)
	}
	return out
}

// prune requires s.mu.
func (s *Store) prune() {
	now := time.Now()
	for ip, b := range s.bans {
		if b.Until.Before(now) {
			delete(s.bans, ip)
		}
	}
}
