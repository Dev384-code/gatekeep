package proxy

import (
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/bulwark/internal/ratelimit"
	"github.com/Dev384-code/bulwark/internal/waf"
)

//go:embed dashboard/*
var dashboard embed.FS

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
}
type Ban struct {
	IP    string    `json:"ip"`
	Until time.Time `json:"until"`
}
type state struct {
	mu        sync.Mutex
	events    []Event
	requests  uint64
	blocks    uint64
	throttled uint64
	denied    uint64
	bans      map[string]time.Time
	limiter   *ratelimit.Limiter
}

func newState() *state {
	return &state{events: []Event{}, bans: map[string]time.Time{}, limiter: ratelimit.New()}
}
func (s *state) record(e Event) {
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
}
func (s *state) banned(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	until := s.bans[ip]
	if until.Before(time.Now()) {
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
	mux.HandleFunc("GET /api/v1/events", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		events := append([]Event{}, g.state.events...)
		g.state.mu.Unlock()
		writeJSON(w, events)
	})
	mux.HandleFunc("GET /api/v1/stats/summary", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		defer g.state.mu.Unlock()
		writeJSON(w, map[string]any{"requests": g.state.requests, "blocked": g.state.blocks, "throttled": g.state.throttled, "denied": g.state.denied, "retained": len(g.state.events), "capacity": 500, "storage": "memory"})
	})
	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, waf.Rules()) })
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
		writeJSON(w, waf.InspectFields(map[string]string{"playground": input.Payload}, 5))
	})
	mux.HandleFunc("GET /api/v1/bans", func(w http.ResponseWriter, r *http.Request) {
		g.state.mu.Lock()
		defer g.state.mu.Unlock()
		bans := []Ban{}
		for ip, until := range g.state.bans {
			if until.After(time.Now()) {
				bans = append(bans, Ban{ip, until})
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
		g.state.mu.Lock()
		if input.Remove {
			delete(g.state.bans, input.IP)
		} else {
			if len(g.state.bans) >= 10000 {
				g.state.mu.Unlock()
				respond(w, 429, "")
				return
			}
			g.state.bans[input.IP] = time.Now().Add(15 * time.Minute)
		}
		g.state.mu.Unlock()
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /api/v1/demo", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Kind string `json:"kind"`
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil {
			respond(w, 400, "")
			return
		}
		payloads := map[string]string{"benign": "hoodie", "sqli": "' OR 1=1 --", "xss": "<script>alert(1)</script>", "traversal": "../../etc/passwd", "command": "; whoami", "ssrf": "http://169.254.169.254/latest/meta-data/"}
		p, ok := payloads[input.Kind]
		if !ok {
			respond(w, 400, "")
			return
		}
		target := "/api/products?search=" + url.QueryEscape(p)
		req := httptest.NewRequest("GET", target, nil)
		req.RemoteAddr = "127.0.0.1:1"
		rec := httptest.NewRecorder()
		g.ServeHTTP(rec, req)
		var body any
		_ = json.Unmarshal(rec.Body.Bytes(), &body)
		writeJSON(w, map[string]any{"status": rec.Code, "request_id": rec.Header().Get("X-Request-ID"), "response": body})
	})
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
			if _, err := fmt.Fprintf(w, "data: {\"requests\":%d}\n\n", n); err != nil {
				return
			}
			f.Flush()
			select {
			case <-r.Context().Done():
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
		// The local demo API has no remote-login surface. Reject cross-origin reads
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
		mux.ServeHTTP(w, r)
	})
}
