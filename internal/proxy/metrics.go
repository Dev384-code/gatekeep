package proxy

import (
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"
)

// stageBuckets are histogram upper bounds in seconds.
var stageBuckets = [...]float64{0.00005, 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.05, 0.25}

type stageTimes struct {
	buckets [len(stageBuckets)]uint64
	sum     float64
	count   uint64
}

// metrics counts by labels whose values are all bounded: configured routes,
// status codes and loaded rules.
type metrics struct {
	mu        sync.Mutex
	requests  map[[2]string]uint64
	blocked   map[[2]string]uint64
	stages    map[string]*stageTimes
	upstreams uint64
}

func add(m *map[[2]string]uint64, a, b string) {
	if *m == nil {
		*m = map[[2]string]uint64{}
	}
	(*m)[[2]string{a, b}]++
}

func (m *metrics) request(e Event) {
	m.mu.Lock()
	defer m.mu.Unlock()
	add(&m.requests, e.Route, strconv.Itoa(e.Status))
	if e.Action == "waf_block" {
		for _, x := range e.Matches {
			add(&m.blocked, x.RuleID, x.Category)
		}
	}
}

func (m *metrics) stage(name string, start time.Time) {
	d := time.Since(start).Seconds()
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stages == nil {
		m.stages = map[string]*stageTimes{}
	}
	s := m.stages[name]
	if s == nil {
		s = &stageTimes{}
		m.stages[name] = s
	}
	s.sum += d
	s.count++
	for i, most := range stageBuckets {
		if d <= most {
			s.buckets[i]++
			break
		}
	}
}

func (m *metrics) upstream() {
	m.mu.Lock()
	m.upstreams++
	m.mu.Unlock()
}

func (g *Gateway) writeMetrics(w http.ResponseWriter, _ *http.Request) {
	bans := len(g.store.Bans())
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	labeled := func(name, a, b string, values map[[2]string]uint64) {
		fmt.Fprintf(w, "# TYPE %s counter\n", name)
		keys := make([][2]string, 0, len(values))
		for k := range values {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(x, y [2]string) int { return slices.Compare(x[:], y[:]) })
		for _, k := range keys {
			fmt.Fprintf(w, "%s{%s=%q,%s=%q} %d\n", name, a, k[0], b, k[1], values[k])
		}
	}
	g.metrics.mu.Lock()
	defer g.metrics.mu.Unlock()
	labeled("gatekeep_requests_total", "route", "status", g.metrics.requests)
	labeled("gatekeep_blocked_total", "rule", "category", g.metrics.blocked)
	fmt.Fprintf(w, "# TYPE gatekeep_upstream_errors_total counter\ngatekeep_upstream_errors_total %d\n", g.metrics.upstreams)
	fmt.Fprint(w, "# TYPE gatekeep_stage_duration_seconds histogram\n")
	for _, name := range []string{"rate_limit", "auth", "waf"} {
		s := g.metrics.stages[name]
		if s == nil {
			continue
		}
		var total uint64
		for i, most := range stageBuckets {
			total += s.buckets[i]
			fmt.Fprintf(w, "gatekeep_stage_duration_seconds_bucket{stage=%q,le=\"%g\"} %d\n", name, most, total)
		}
		fmt.Fprintf(w, "gatekeep_stage_duration_seconds_bucket{stage=%q,le=\"+Inf\"} %d\ngatekeep_stage_duration_seconds_sum{stage=%q} %g\ngatekeep_stage_duration_seconds_count{stage=%q} %d\n", name, s.count, name, s.sum, name, s.count)
	}
	g.state.mu.Lock()
	defer g.state.mu.Unlock()
	fmt.Fprintf(w, "# TYPE gatekeep_ratelimit_rejections_total counter\ngatekeep_ratelimit_rejections_total %d\n# TYPE gatekeep_auth_denied_total counter\ngatekeep_auth_denied_total %d\n", g.state.throttled, g.state.denied)
	fmt.Fprint(w, "# TYPE gatekeep_request_duration_seconds histogram\n")
	var total uint64
	for i, most := range latencyBuckets {
		total += g.state.latency[i]
		fmt.Fprintf(w, "gatekeep_request_duration_seconds_bucket{le=\"%g\"} %d\n", most/1000, total)
	}
	fmt.Fprintf(w, "gatekeep_request_duration_seconds_bucket{le=\"+Inf\"} %d\ngatekeep_request_duration_seconds_sum %g\ngatekeep_request_duration_seconds_count %d\n", g.state.requests, g.state.latencySum/1000, g.state.requests)
	fmt.Fprintf(w, "# TYPE gatekeep_active_bans gauge\ngatekeep_active_bans %d\n", bans)
	if j := g.state.journal; j != nil {
		fmt.Fprintf(w, "# TYPE gatekeep_events_dropped_total counter\ngatekeep_events_dropped_total %d\n# TYPE gatekeep_event_queue_depth gauge\ngatekeep_event_queue_depth %d\n", j.dropped.Load(), len(j.queue))
	}
	for i, f := range g.forwarders {
		if i == 0 {
			fmt.Fprint(w, "# TYPE gatekeep_forward_dropped_total counter\n")
		}
		fmt.Fprintf(w, "gatekeep_forward_dropped_total{to=%q} %d\n", f.name, f.dropped.Load())
	}
}
