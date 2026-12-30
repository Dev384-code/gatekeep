package ratelimit

import (
	"strconv"
	"sync"
	"time"
)

const (
	maxWindows = 20000
	// MaxMembers bounds what one window remembers; counts stop there.
	MaxMembers = 1000
)

type window struct {
	members map[string]time.Time
	expires time.Time
}

// Windows counts things in sliding windows.
type Windows struct {
	mu      sync.Mutex
	entries map[string]*window
	next    uint64
}

func NewWindows() *Windows { return &Windows{entries: map[string]*window{}} }

// Count adds member to the window under key and returns how many distinct
// members it saw within the last d. An empty member always counts as new.
func (w *Windows) Count(key, member string, d time.Duration, now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	if member == "" {
		w.next++
		member = "\x00" + strconv.FormatUint(w.next, 10)
	}
	e := w.entries[key]
	if e == nil {
		if len(w.entries) >= maxWindows {
			w.evict(now)
		}
		e = &window{members: map[string]time.Time{}}
		w.entries[key] = e
	}
	for m, at := range e.members {
		if now.Sub(at) >= d {
			delete(e.members, m)
		}
	}
	if _, known := e.members[member]; known || len(e.members) < MaxMembers {
		e.members[member] = now
	}
	e.expires = now.Add(d)
	return len(e.members)
}

// Forget clears windows.
func (w *Windows) Forget(keys ...string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, k := range keys {
		delete(w.entries, k)
	}
}

// evict drops, out of a few arbitrary windows, the one that expires first.
func (w *Windows) evict(now time.Time) {
	var victim string
	var earliest time.Time
	n := 0
	for k, e := range w.entries {
		if e.expires.Before(now) {
			delete(w.entries, k)
			continue
		}
		if n == 0 || e.expires.Before(earliest) {
			victim, earliest = k, e.expires
		}
		if n++; n == 16 {
			break
		}
	}
	if len(w.entries) >= maxWindows {
		delete(w.entries, victim)
	}
}
