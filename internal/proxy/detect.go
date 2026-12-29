package proxy

import (
	"time"

	"github.com/Dev384-code/bulwark/internal/config"
)

const (
	maxTracked   = 10000
	strikeMemory = 24 * time.Hour
)

var banSteps = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour}

// suspect counts one IP's suspicious behavior in the current window.
type suspect struct {
	start    time.Time
	auth     int
	waf      int
	missing  map[string]struct{}
	strikes  int
	lastBan  time.Time
	lastSeen time.Time
}

// observe updates the counters for an event and returns a new ban, if one is
// due. It requires s.mu.
func (s *state) observe(e Event, d config.Detection, now time.Time) *Ban {
	missing := e.Status == 404
	if d.Mode != "ban" || (e.Action != "auth_deny" && e.Action != "waf_block" && !missing) {
		return nil
	}
	window := time.Duration(d.WindowSeconds) * time.Second
	u := s.suspects[e.Source]
	if u == nil {
		if len(s.suspects) >= maxTracked && now.Sub(s.swept) >= time.Second {
			s.swept = now
			for ip, x := range s.suspects {
				if now.Sub(x.lastSeen) > window && now.Sub(x.lastBan) > strikeMemory {
					delete(s.suspects, ip)
				}
			}
		}
		if len(s.suspects) >= maxTracked {
			return nil
		}
		u = &suspect{}
		s.suspects[e.Source] = u
	}
	u.lastSeen = now
	if now.Sub(u.start) > window {
		u.start, u.auth, u.waf, u.missing = now, 0, 0, map[string]struct{}{}
	}
	reason := ""
	switch {
	case e.Action == "auth_deny":
		if u.auth++; u.auth >= d.AuthFailures {
			reason = "repeated authentication failures"
		}
	case e.Action == "waf_block":
		if u.waf++; u.waf >= d.WAFBlocks {
			reason = "repeated attack payloads"
		}
	case missing:
		// Distinct paths, so a client polling one missing page is not banned.
		if u.missing[e.Path] = struct{}{}; len(u.missing) >= d.NotFound {
			reason = "path enumeration"
		}
	}
	if reason == "" {
		return nil
	}
	if s.pruneBans(now); len(s.bans) >= maxTracked {
		return nil
	}
	if now.Sub(u.lastBan) > strikeMemory {
		u.strikes = 0
	}
	ban := Ban{IP: e.Source, Until: now.Add(banSteps[min(u.strikes, len(banSteps)-1)]), Reason: reason}
	u.strikes++
	u.lastBan, u.start = now, time.Time{}
	s.bans[e.Source] = ban
	return &ban
}

// pruneBans requires s.mu.
func (s *state) pruneBans(now time.Time) {
	for ip, b := range s.bans {
		if b.Until.Before(now) {
			delete(s.bans, ip)
		}
	}
}
