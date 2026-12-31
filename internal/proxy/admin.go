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

	"github.com/Dev384-code/gatekeep/internal/shared"
	"github.com/Dev384-code/gatekeep/internal/waf"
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
	UserAgent string      `json:"user_agent,omitempty"`
	Principal string      `json:"principal,omitempty"`
	Route     string      `json:"route"`
	Mode      string      `json:"mode,omitempty"`
	Action    string      `json:"action"`
	Status    int         `json:"status"`
	Score     int         `json:"score"`
	Matches   []waf.Match `json:"matches"`
	Duration  float64     `json:"duration_ms"`
	Simulated bool        `json:"simulated,omitempty"`
	Indicator string      `json:"indicator,omitempty"` // the known bad value it fits

	trusted bool   // on the allow list
	login   string // digest of the account, for sign-in attempts
}
type state struct {
	mu         sync.Mutex
	events     []Event
	requests   uint64
	blocks     uint64
	throttled  uint64
	denied     uint64
	all        totals
	latency    [len(latencyBuckets)]uint64
	latencySum float64
	journal    *journal
}

// latencyBuckets are histogram upper bounds in milliseconds.
var latencyBuckets = [...]float64{1, 2.5, 5, 10, 25, 50, 100, 250, 1000, 5000}

func newState() *state {
	return &state{events: []Event{}}
}

// record stores an event.
func (s *state) record(e Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.requests++
	s.all.add(e)
	if e.Action == "waf_block" || e.Action == "ban_block" || e.Action == "ioc_block" || e.Action == "deny_list" {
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
		out := map[string]any{"requests": g.state.all.Requests, "blocked": g.state.all.Blocked, "throttled": g.state.all.Throttled, "denied": g.state.all.Denied, "since": g.state.all.Since, "retained": len(g.state.events), "capacity": 500, "storage": "memory"}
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
	mux.HandleFunc("GET /api/v1/routes", func(w http.ResponseWriter, r *http.Request) {
		routes := []any{}
		for _, rt := range g.current.Load().routes {
			routes = append(routes, map[string]any{"name": rt.Name, "prefix": rt.PathPrefix, "auth": rt.Auth, "scopes": rt.Scopes, "mode": rt.WAFMode, "threshold": rt.WAFThreshold, "paranoia": rt.WAFParanoia, "login": rt.Login != nil, "capacity": rt.RateCapacity, "refill": rt.RateRefill})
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
		bans := g.store.Bans()
		slices.SortFunc(bans, func(a, b shared.Ban) int { return b.Until.Compare(a.Until) })
		writeJSON(w, bans)
	})
	mux.HandleFunc("POST /api/v1/bans", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			IP      string `json:"ip"`
			Remove  bool   `json:"remove"`
			Minutes int    `json:"minutes"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || input.Minutes < 0 || input.Minutes > 43200 {
			respond(w, 400, "")
			return
		}
		if input.Minutes == 0 {
			input.Minutes = 15
		}
		g.changeBan(w, r, input.IP, input.Remove, time.Duration(input.Minutes)*time.Minute)
	})
	mux.HandleFunc("DELETE /api/v1/bans/{ip}", func(w http.ResponseWriter, r *http.Request) {
		g.changeBan(w, r, r.PathValue("ip"), true, 0)
	})
	g.adminRules(mux)
	g.adminIndicators(mux)
	g.adminOperations(mux)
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
	mux.HandleFunc("GET /metrics", g.writeMetrics)
	assets, _ := fs.Sub(dashboard, "dashboard")
	mux.Handle("GET /", http.FileServer(http.FS(assets)))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) && !slices.Contains(g.current.Load().config.Admin.Hosts, host) {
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
			if r.Header.Get("X-GateKeep-Local") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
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

// changeBan adds or removes a ban for the request's user.
func (g *Gateway) changeBan(w http.ResponseWriter, r *http.Request, address string, remove bool, length time.Duration) {
	parsed := net.ParseIP(address)
	if parsed == nil {
		respond(w, 400, "")
		return
	}
	ip, action := parsed.String(), "ban"
	var before, after any
	if old, ok := g.store.Banned(ip); ok {
		before = old
	}
	if remove {
		action = "unban"
		g.store.Unban(ip)
	} else {
		ban := shared.Ban{IP: ip, Until: time.Now().Add(length), Reason: "manual"}
		if !g.store.Ban(ban) {
			respond(w, 429, "")
			return
		}
		after = ban
	}
	g.auditFrom(remote(r), actor(r), action, ip, before, after)
	writeJSON(w, map[string]bool{"ok": true})
}

// remote is the address of the person using the admin API.
func remote(r *http.Request) string {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	return ip
}

type actorKey struct{}

func actor(r *http.Request) string {
	name, _ := r.Context().Value(actorKey{}).(string)
	return name
}
