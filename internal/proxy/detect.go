package proxy

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/Dev384-code/bulwark/internal/config"
	"github.com/Dev384-code/bulwark/internal/shared"
	"github.com/Dev384-code/bulwark/internal/waf"
)

const (
	strikeMemory = 24 * time.Hour

	// Sign-in detectors.
	accountFailures = 10
	accountWindow   = 5 * time.Minute
	ownFailures     = 3 // before an address is blamed for a failing account
	sprayAccounts   = 15
	sprayWindow     = 10 * time.Minute
)

// banSteps lengthen the bans of an address that keeps offending within a day.
var banSteps = []time.Duration{15 * time.Minute, time.Hour, 24 * time.Hour}

// digest keeps names and paths out of shared memory.
func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:12])
}

type finding struct {
	kind, reason, severity, mitre string
	ban                           bool
	least                         time.Duration // shortest ban
	reset                         []string      // counters to clear once acted on
}

// detect updates the counters for an event and acts on what they show.
func (g *Gateway) detect(e Event, d config.Detection) {
	if d.Mode == "off" || e.trusted {
		return
	}
	if e.Route != "" {
		if f := g.traffic.observe(e.Route, e.Time); f != nil {
			g.act(Event{Source: "all", Route: e.Route, Simulated: e.Simulated}, *f, d)
		}
	}
	window := time.Duration(d.WindowSeconds) * time.Second
	switch {
	case e.Action == "auth_deny":
		key := "auth:" + e.Source
		if g.store.Count(key, "", window) >= d.AuthFailures {
			g.act(e, finding{kind: "auth_failures", reason: "repeated authentication failures", severity: "high", mitre: "T1110", ban: true, reset: []string{key}}, d)
		}
	case e.Action == "waf_block":
		if slices.ContainsFunc(e.Matches, func(m waf.Match) bool { return m.RuleID == "SCAN-1001" }) {
			g.act(e, finding{kind: "scanner", reason: "known scanner", severity: "medium", mitre: "T1595.002"}, d)
		}
		key := "waf:" + e.Source
		if g.store.Count(key, "", window) >= d.WAFBlocks {
			g.act(e, finding{kind: "attack_payloads", reason: "repeated attack payloads", severity: "high", mitre: "T1190", ban: true, reset: []string{key}}, d)
		}
	case e.login != "":
		g.detectLogin(e, d)
	case e.Status == 404:
		// Distinct paths, so a client polling one missing page is not banned.
		key := "missing:" + e.Source
		if g.store.Count(key, digest(e.Path), window) >= d.NotFound {
			g.act(e, finding{kind: "path_enumeration", reason: "path enumeration", severity: "high", mitre: "T1595.003", ban: true, least: 30 * time.Minute, reset: []string{key}}, d)
		}
	}
}

// detectLogin watches one sign-in attempt. e.login is a digest of the account.
func (g *Gateway) detectLogin(e Event, d config.Detection) {
	failed := e.Status == 401 || e.Status == 403
	if g.signins.observe(e.Route, failed, e.Time) {
		g.act(Event{Source: "all", Route: e.Route, Simulated: e.Simulated}, finding{kind: "credential_stuffing", reason: "sign-in failures jumped across all addresses", severity: "critical", mitre: "T1110.004"}, d)
	}
	if !failed {
		return
	}
	names, own, account := "names:"+e.Source, "own:"+e.Source, "account:"+e.Route+":"+e.login
	distinct := g.store.Count(names, e.login, sprayWindow)
	mine := g.store.Count(own, e.login+time.Now().String(), accountWindow)
	total := g.store.Count(account, "", accountWindow)
	switch {
	case distinct >= sprayAccounts:
		g.act(e, finding{kind: "password_spraying", reason: "password spraying", severity: "high", mitre: "T1110.003", ban: true, reset: []string{names, own}}, d)
	case total >= accountFailures && mine >= ownFailures:
		g.act(e, finding{kind: "brute_force", reason: "sign-in brute force", severity: "high", mitre: "T1110.001", ban: true, reset: []string{own, account}}, d)
	case total >= accountFailures:
		// Many addresses, one account. Banning whoever failed last could hit its owner.
		g.act(Event{Source: "all", Route: e.Route, Simulated: e.Simulated}, finding{kind: "distributed_brute_force", reason: "one account attacked from many addresses", severity: "high", mitre: "T1110.001"}, d)
	}
}

// act raises an alert and, where the finding and the mode call for it, bans.
func (g *Gateway) act(e Event, f finding, d config.Detection) {
	message := f.reason
	if f.ban && d.Mode == "ban" {
		strikes := g.store.Count("strikes:"+e.Source, "", strikeMemory)
		length := max(f.least, banSteps[min(strikes, len(banSteps))-1])
		ban := shared.Ban{IP: e.Source, Until: time.Now().Add(length), Reason: f.reason}
		if g.store.Ban(ban) {
			slog.Warn("automatic ban", "source", ban.IP, "reason", ban.Reason, "until", ban.Until)
			g.audit("system:detector", "ban", ban.IP, nil, ban)
			message += fmt.Sprintf("; banned for %s", length)
		}
		// Otherwise one more failure after an early unban would ban again.
		g.store.Forget(f.reset...)
	}
	g.alerts.raise(Alert{Severity: f.severity, Kind: f.kind, Source: e.Source, Route: e.Route, Message: message, Mitre: f.mitre, Simulated: e.Simulated})
}

// spikes compares each route's request rate with its own recent past.
type spikes struct {
	mu     sync.Mutex
	routes map[string]*series
}
type series struct {
	start   time.Time
	count   int
	history []int
}

const (
	spikeStep    = 10 * time.Second
	spikeHistory = 60 // ten minutes
	spikeWarmup  = 12
	spikeLeast   = 100 // requests per step below which nothing is a spike
)

func median(v []int) float64 {
	s := slices.Sorted(slices.Values(v))
	if n := len(s); n%2 == 0 {
		return float64(s[n/2-1]+s[n/2]) / 2
	}
	return float64(s[len(s)/2])
}

// limit is the median plus six times the median absolute deviation.
func limit(history []int) float64 {
	m := median(history)
	deviations := make([]int, len(history))
	for i, x := range history {
		deviations[i] = max(x-int(m), int(m)-x)
	}
	return m + 6*max(1, median(deviations))
}

// observe counts a request and reports a spike once per step.
func (s *spikes) observe(route string, now time.Time) *finding {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.routes[route]
	if x == nil {
		x = &series{start: now}
		s.routes[route] = x
	}
	if quiet := int(now.Sub(x.start) / spikeStep); quiet >= 1 {
		x.history = append(x.history, x.count)
		x.history = append(x.history, make([]int, min(quiet-1, spikeHistory))...)
		if n := len(x.history); n > spikeHistory {
			x.history = slices.Clone(x.history[n-spikeHistory:])
		}
		x.start, x.count = x.start.Add(time.Duration(quiet)*spikeStep), 0
	}
	x.count++
	if len(x.history) < spikeWarmup || x.count < spikeLeast {
		return nil
	}
	if most := limit(x.history); float64(x.count-1) <= most && float64(x.count) > most || x.count == spikeLeast && float64(x.count) > most {
		return &finding{kind: "traffic_spike", reason: fmt.Sprintf("more than %d requests in 10 seconds, usually %.0f", x.count-1, median(x.history)), severity: "medium", mitre: "T1499"}
	}
	return nil
}

// signins compares the current share of failed sign-ins with the last hour's.
type signins struct {
	mu     sync.Mutex
	routes map[string]*minutes
	// alarm is when each route last alerted; its limit stays tighter for a while.
	alarm map[string]time.Time
}
type minutes struct {
	start  time.Time
	now    [2]int // attempts, failures
	before [][2]int
}

const (
	stuffingLeast = 30 // attempts in a minute
	stuffingCalm  = 10 * time.Minute
)

func (s *signins) observe(route string, failed bool, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.routes[route]
	if m == nil {
		m = &minutes{start: now}
		s.routes[route] = m
	}
	if now.Sub(m.start) >= time.Minute {
		if m.before = append(m.before, m.now); len(m.before) > 60 {
			m.before = m.before[1:]
		}
		m.start, m.now = now, [2]int{}
	}
	m.now[0]++
	if failed {
		m.now[1]++
	}
	usual := 0.0
	attempts, failures := 0, 0
	for _, x := range m.before {
		attempts, failures = attempts+x[0], failures+x[1]
	}
	if attempts > 0 {
		usual = float64(failures) / float64(attempts)
	}
	if m.now[0] < stuffingLeast || float64(m.now[1])/float64(m.now[0]) < max(0.5, usual+0.3) {
		return false
	}
	s.alarm[route] = now
	return true
}

// tight reports whether a route was recently under credential stuffing.
func (s *signins) tight(route string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	at, ok := s.alarm[route]
	return ok && now.Sub(at) < stuffingCalm
}
