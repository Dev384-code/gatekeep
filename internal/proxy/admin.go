package proxy

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/bulwark/internal/config"
	"github.com/Dev384-code/bulwark/internal/ratelimit"
	"github.com/Dev384-code/bulwark/internal/waf"
)

//go:embed dashboard/*
var dashboard embed.FS

// accuracy holds the measured detection results; see docs/EVALUATION.md.
//
//go:embed accuracy.json
var accuracy json.RawMessage

type Event struct {
	Time      time.Time   `json:"time"`
	RequestID string      `json:"request_id"`
	Method    string      `json:"method"`
	Path      string      `json:"path"`
	Source    string      `json:"source"`
	Principal string      `json:"principal,omitempty"`
	Route     string      `json:"route"`
	Action    string      `json:"action"`
	Status    int         `json:"status"`
	Score     int         `json:"score"`
	Matches   []waf.Match `json:"matches"`
	Duration  float64     `json:"duration_ms"`
	Simulated bool        `json:"simulated,omitempty"`
}
type Ban struct {
	IP     string    `json:"ip"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}
type state struct {
	mu         sync.Mutex
	events     []Event
	requests   uint64
	blocks     uint64
	throttled  uint64
	denied     uint64
	bans       map[string]Ban
	limiter    *ratelimit.Limiter
	suspects   map[string]*suspect
	swept      time.Time
	latency    [len(latencyBuckets)]uint64
	latencySum float64
	journal    *journal
}

// latencyBuckets are histogram upper bounds in milliseconds.
var latencyBuckets = [...]float64{1, 2.5, 5, 10, 25, 50, 100, 250, 1000, 5000}

func newState() *state {
	return &state{events: []Event{}, bans: map[string]Ban{}, suspects: map[string]*suspect{}, limiter: ratelimit.New()}
}

// record stores an event and returns any automatic ban it caused.
func (s *state) record(e Event, d config.Detection) *Ban {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	if e.Action == "waf_block" || e.Action == "ban_block" {
		s.blocks++
	}
	if e.Action == "auth_deny" || e.Action == "scope_deny" || e.Action == "auth_unavailable" {
		s.denied++
	}
	if e.Status == 429 {
		s.throttled++
	}
	s.events = append(s.events, e)
	if len(s.events) > 500 {
		s.events = append([]Event(nil), s.events[len(s.events)-500:]...)
	}
	s.latencySum += e.Duration
	for i, limit := range latencyBuckets {
		if e.Duration <= limit {
			s.latency[i]++
			break
		}
	}
	if s.journal != nil {
		s.journal.add(e)
	}
	return s.observe(e, d, time.Now())
}
func (s *state) banned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.bans[ip].Until.Before(time.Now()) {
		delete(s.bans, ip)
		return false
	}
	return true
}

type responseWriter struct {
	http.ResponseWriter
	status int
}

func (w *responseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
		w.ResponseWriter.WriteHeader(code)
	}
}
func (w *responseWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func (g *Gateway) Admin() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /healthz", g.Health())
	mux.Handle("GET /readyz", g.Health())
	mux.HandleFunc("POST /api/v1/login", g.login)
	mux.HandleFunc("POST /api/v1/signup", g.signup)
	mux.HandleFunc("GET /api/v1/signup/status", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, map[string]bool{"open": g.current.Load().config.Admin.Signup})
	})
	mux.HandleFunc("GET /api/v1/users", g.listUsers)
	mux.HandleFunc("POST /api/v1/users", g.changeUser)
	mux.HandleFunc("GET /api/v1/session", func(w http.ResponseWriter, r *http.Request) {
		s, u, ok := g.sessions.find(r, g.users())
		if !ok {
			respond(w, 401, "")
			return
		}
		writeJSON(w, map[string]string{"user": u.Name, "role": u.Role, "csrf": s.csrf})
	})
	mux.HandleFunc("POST /api/v1/logout", func(w http.ResponseWriter, r *http.Request) {
		g.sessions.remove(r)
		setCookie(w, r, "", -1)
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/audit", func(w http.ResponseWriter, r *http.Request) {
		g.auditMu.Lock()
		records := append([]AuditRecord{}, g.audits...)
		g.auditMu.Unlock()
		writeJSON(w, records)
	})
	mux.HandleFunc("POST /api/v1/routes/policy", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Route string `json:"route"`
			policy
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || g.setPolicy(actor(r), input.Route, input.policy) != nil {
			respond(w, 400, "")
			return
		}
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		events := append([]Event{}, g.state.events...)
		g.state.mu.Unlock()
		q := r.URL.Query()
		if q.Has("action") || q.Has("source") || q.Has("q") {
			events = slices.DeleteFunc(events, func(e Event) bool {
				return (q.Has("action") && e.Action != q.Get("action")) || (q.Has("source") && e.Source != q.Get("source")) || !strings.Contains(e.Path, q.Get("q"))
			})
		}
		writeJSON(w, events)
	})
	mux.HandleFunc("GET /api/v1/stats/summary", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		out := map[string]any{"requests": g.state.requests, "blocked": g.state.blocks, "throttled": g.state.throttled, "denied": g.state.denied, "retained": len(g.state.events), "capacity": 500, "storage": "memory"}
		durations := make([]float64, len(g.state.events))
		for i, e := range g.state.events {
			durations[i] = e.Duration
		}
		if g.state.journal != nil {
			out["storage"], out["dropped"] = "disk", g.state.journal.dropped.Load()
		}
		g.state.mu.Unlock()
		slices.Sort(durations)
		for name, p := range map[string]float64{"p50": .5, "p95": .95, "p99": .99} {
			out[name] = 0.0
			if n := len(durations); n > 0 {
				out[name] = durations[int(math.Ceil(p*float64(n)))-1]
			}
		}
		writeJSON(w, out)
	})
	mux.HandleFunc("GET /api/v1/accuracy", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, accuracy) })
	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, g.rules.Load().Rules()) })
	mux.HandleFunc("GET /api/v1/routes", func(w http.ResponseWriter, r *http.Request) {
		routes := []any{}
		for _, rt := range g.current.Load().routes {
			routes = append(routes, map[string]any{"name": rt.Name, "prefix": rt.PathPrefix, "auth": rt.Auth, "scopes": rt.Scopes, "mode": rt.WAFMode, "threshold": rt.WAFThreshold, "capacity": rt.RateCapacity, "refill": rt.RateRefill})
		}
		writeJSON(w, routes)
	})
	mux.HandleFunc("POST /api/v1/rules/test", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Payload string `json:"payload"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&input) != nil {
			respond(w, 400, "")
			return
		}
		writeJSON(w, g.rules.Load().InspectFields(map[string]string{"playground": input.Payload}, waf.Options{Threshold: 5}))
	})
	mux.HandleFunc("GET /api/v1/bans", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		defer g.state.mu.Unlock()
		bans := []Ban{}
		for ip, ban := range g.state.bans {
			if ban.Until.After(time.Now()) {
				bans = append(bans, ban)
			} else {
				delete(g.state.bans, ip)
			}
		}
		writeJSON(w, bans)
	})
	mux.HandleFunc("POST /api/v1/bans", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			IP     string `json:"ip"`
			Remove bool   `json:"remove"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || net.ParseIP(input.IP) == nil {
			respond(w, 400, "")
			return
		}
		ip, action := net.ParseIP(input.IP).String(), "ban"
		var before, after any
		g.state.mu.Lock()
		if old, ok := g.state.bans[ip]; ok {
			before = old
		}
		if input.Remove {
			action = "unban"
			delete(g.state.bans, ip)
		} else {
			if g.state.pruneBans(time.Now()); len(g.state.bans) >= maxTracked {
				g.state.mu.Unlock()
				respond(w, 429, "")
				return
			}
			ban := Ban{IP: ip, Until: time.Now().Add(15 * time.Minute), Reason: "manual"}
			g.state.bans[ip], after = ban, ban
		}
		g.state.mu.Unlock()
		g.audit(actor(r), action, ip, before, after)
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/demo", g.demo)
	mux.HandleFunc("GET /api/v1/events/stream", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		f, ok := w.(http.Flusher)
		if !ok {
			return
		}
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			g.state.mu.Lock()
			n := g.state.requests
			g.state.mu.Unlock()
			if _, _, ok := g.sessions.find(r, g.users()); !ok {
				return
			}
			// The stream outlives the server's write timeout, one write at a time.
			_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := fmt.Fprintf(w, "data: {\"requests\":%d}\n\n", n); err != nil {
				return
			}
			f.Flush()
			select {
			case <-r.Context().Done():
				return
			case <-g.stopped:
				return
			case <-ticker.C:
			}
		}
	})
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		defer g.state.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		fmt.Fprintf(w, "# TYPE bulwark_requests_total counter\nbulwark_requests_total %d\n# TYPE bulwark_blocked_total counter\nbulwark_blocked_total %d\n# TYPE bulwark_ratelimit_rejections_total counter\nbulwark_ratelimit_rejections_total %d\n# TYPE bulwark_auth_denied_total counter\nbulwark_auth_denied_total %d\n", g.state.requests, g.state.blocks, g.state.throttled, g.state.denied)
		fmt.Fprint(w, "# TYPE bulwark_request_duration_seconds histogram\n")
		var total uint64
		for i, limit := range latencyBuckets {
			total += g.state.latency[i]
			fmt.Fprintf(w, "bulwark_request_duration_seconds_bucket{le=\"%g\"} %d\n", limit/1000, total)
		}
		fmt.Fprintf(w, "bulwark_request_duration_seconds_bucket{le=\"+Inf\"} %d\nbulwark_request_duration_seconds_sum %g\nbulwark_request_duration_seconds_count %d\n", g.state.requests, g.state.latencySum/1000, g.state.requests)
		g.state.pruneBans(time.Now())
		fmt.Fprintf(w, "# TYPE bulwark_active_bans gauge\nbulwark_active_bans %d\n", len(g.state.bans))
		if g.state.journal != nil {
			fmt.Fprintf(w, "# TYPE bulwark_events_dropped_total counter\nbulwark_events_dropped_total %d\n# TYPE bulwark_event_queue_length gauge\nbulwark_event_queue_length %d\n", g.state.journal.dropped.Load(), len(g.state.journal.queue))
		}
	})
	assets, _ := fs.Sub(dashboard, "dashboard")
	mux.Handle("GET /", http.FileServer(http.FS(assets)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			respond(w, 403, "")
			return
		}
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'")
		w.Header().Set("Cache-Control", "no-store")
		// Defense in depth beside sessions and CSRF tokens: reject cross-origin reads
		// and require a non-simple header for mutations to prevent drive-by requests.
		if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
			respond(w, 403, "")
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site == "cross-site" {
			respond(w, 403, "")
			return
		}
		if r.Method != "GET" && r.Method != "HEAD" {
			if r.Header.Get("X-Bulwark-Local") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				respond(w, 403, "")
				return
			}
		}
		_, user, ok := g.authorize(w, r)
		if !ok {
			return
		}
		mux.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), actorKey{}, user.Name)))
	})
}

type actorKey struct{}

func actor(r *http.Request) string {
	name, _ := r.Context().Value(actorKey{}).(string)
	return name
}
