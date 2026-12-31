package proxy

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Dev384-code/gatekeep/internal/auth"
	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/shared"
	"github.com/Dev384-code/gatekeep/internal/waf"
)

type route struct {
	config.Route
	proxy *httputil.ReverseProxy
}
type snapshot struct {
	routes []route
	auth   *auth.Authenticator
	config config.Config
}

// match returns the index of the longest matching route, or -1.
func (s *snapshot) match(p string) int {
	for i := range s.routes {
		if strings.HasPrefix(p, s.routes[i].PathPrefix) {
			return i
		}
	}
	return -1
}

// canonical resolves dot segments and repeated slashes, as an upstream might.
func canonical(p string) string {
	clean := path.Clean("/" + p)
	if clean != "/" && (strings.HasSuffix(p, "/") || strings.HasSuffix(p, "/.") || strings.HasSuffix(p, "/..")) {
		clean += "/"
	}
	return clean
}

type Gateway struct {
	current atomic.Pointer[snapshot]
	client  *http.Client
	state   *state
	rules   atomic.Pointer[waf.Engine]

	store      *shared.Store
	alerts     *alerts
	traffic    spikes
	signins    signins
	metrics    metrics
	forwarders []*forwarder
	searching  chan struct{}
	// Reread loads the configuration file again, for the reload endpoint.
	Reread func() error

	rulesMu   sync.Mutex
	changes   waf.Changes
	rulesPath string

	reloadMu  sync.Mutex
	sessions  *sessions
	accounts  accounts
	iocs      indicators
	auditMu   sync.Mutex
	audits    []AuditRecord
	auditPath string
	stopped   chan struct{} // admin streams end
	closed    chan struct{} // background work ends
	stopOnce  sync.Once
	// totalsDone closes once the totals are saved; nil without storage.
	totalsDone chan struct{}
}

func New(c *config.Config) (*Gateway, error) {
	g := &Gateway{state: newState(), sessions: newSessions(), traffic: spikes{routes: map[string]*series{}}, signins: signins{routes: map[string]*minutes{}, alarm: map[string]time.Time{}}, searching: make(chan struct{}, 1), stopped: make(chan struct{}), closed: make(chan struct{}), client: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	g.rules.Store(waf.Default())
	g.iocs.now.Store(newIndex(nil))
	if err := g.Reload(c); err != nil {
		return nil, err
	}
	if c.DataDir != "" {
		if err := g.openStorage(c); err != nil {
			return nil, err
		}
	} else if c.Postgres.URLEnv != "" {
		return nil, errors.New("postgres needs data_dir, where events wait while it is unreachable")
	}
	g.forwarders = newForwarders(c.Forward)
	for _, f := range g.forwarders {
		go f.run(g.closed)
	}
	g.alerts = newAlerts(c.Alerts, func(a Alert) {
		for _, f := range g.forwarders {
			f.add(ecsAlert(a))
		}
	})
	if c.DataDir != "" {
		g.alerts.load(filepath.Join(c.DataDir, "alerts.jsonl"))
	}
	go g.alerts.run(g.closed)
	g.store = shared.New(c.Redis.Address, os.Getenv(c.Redis.PasswordEnv))
	g.store.OnChange = func(up bool, _ error) {
		if !up {
			g.alerts.raise(Alert{Severity: "high", Kind: "redis_unreachable", Source: "gateway", Message: "Redis is unreachable; limits and bans apply per gateway"})
		}
	}
	return g, nil
}

// Reload atomically replaces the configuration, or leaves it unchanged on error.
func (g *Gateway) Reload(c *config.Config) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	return g.reload(c)
}
func (g *Gateway) reload(c *config.Config) error {
	if err := c.Validate(); err != nil {
		return err
	}
	old := g.current.Load()
	var previous *auth.Authenticator
	if old != nil {
		previous = old.auth
	}
	s := &snapshot{auth: auth.New(c.Auth, previous), config: *c}
	for _, r := range c.Routes {
		u, _ := url.Parse(r.Upstream)
		p := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			// ReverseProxy drops parameters containing semicolons, which breaks
			// legitimate URLs. The WAF has inspected the query exactly as sent.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			for _, h := range []string{"Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-IP", "X-Request-ID", "X-Auth-Principal"} {
				pr.Out.Header.Del(h)
			}
			stripSessionCookie(pr.Out.Header)
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Request-ID", pr.In.Header.Get("X-Request-ID"))
			if p, ok := pr.In.Context().Value(principalKey{}).(*auth.Principal); ok {
				// The gateway consumed the API key; the upstream gets the identity only.
				pr.Out.Header.Del("X-API-Key")
				pr.Out.Header.Set("X-Auth-Principal", url.QueryEscape(p.ID))
			}
		}, Transport: &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext, MaxIdleConns: 100, MaxIdleConnsPerHost: 32, IdleConnTimeout: 90 * time.Second, TLSHandshakeTimeout: 5 * time.Second, ResponseHeaderTimeout: 10 * time.Second}, ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			g.metrics.upstream()
			slog.Error("upstream failed", "request_id", r.Header.Get("X-Request-ID"))
			respond(w, 502, r.Header.Get("X-Request-ID"))
		}, ModifyResponse: func(res *http.Response) error {
			res.Header.Del("Server")
			res.Header.Del("X-Powered-By")
			if res.StatusCode >= 500 {
				g.metrics.upstream()
				_ = res.Body.Close()
				body := []byte(`{"error":"upstream failure","request_id":"` + res.Request.Header.Get("X-Request-ID") + `"}`)
				res.Body = io.NopCloser(bytes.NewReader(body))
				res.ContentLength = int64(len(body))
				res.Header = make(http.Header)
				res.Header.Set("Content-Type", "application/json")
			}
			res.Header.Set("X-Request-ID", res.Request.Header.Get("X-Request-ID"))
			res.Header.Set("X-Content-Type-Options", "nosniff")
			res.Header.Set("Referrer-Policy", "no-referrer")
			res.Header.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
			return nil
		}}
		s.routes = append(s.routes, route{r, p})
	}
	sort.SliceStable(s.routes, func(i, j int) bool { return len(s.routes[i].PathPrefix) > len(s.routes[j].PathPrefix) })
	g.current.Store(s)
	if old != nil {
		for _, r := range old.routes {
			r.proxy.Transport.(*http.Transport).CloseIdleConnections()
		}
	}
	return nil
}

type principalKey struct{}

func respond(w http.ResponseWriter, status int, id string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(status), "request_id": id})
}
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	tracked := &responseWriter{ResponseWriter: w}
	w = tracked
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	snap := g.current.Load()
	access := &snap.config.Access
	if client := access.Client(ip, r.Header.Values("X-Forwarded-For")); client != ip {
		ip = client
		r.RemoteAddr = net.JoinHostPort(ip, "0")
	}
	event := Event{Time: time.Now().UTC(), Method: r.Method, Path: r.URL.Path, Source: ip, UserAgent: shorten(r.UserAgent()), Action: "allow", Matches: []waf.Match{}, Simulated: r.Context().Value(simulatedKey{}) != nil, trusted: access.Allowed(ip)}
	defer func() {
		event.Status = tracked.status
		event.Duration = float64(time.Since(start).Microseconds()) / 1000
		g.metrics.request(event)
		g.state.record(event)
		for _, f := range g.forwarders {
			f.add(ecs(event))
		}
		g.detect(event, snap.config.Detection)
	}()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		http.Error(w, "unavailable", 503)
		return
	}
	id := hex.EncodeToString(b)
	event.RequestID = id
	r.Header.Set("X-Request-ID", id)
	w.Header().Set("X-Request-ID", id)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
	if r.TLS != nil {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	defer func() {
		slog.Info("request", "request_id", id, "method", r.Method, "duration_ms", time.Since(start).Milliseconds())
	}()
	if access.Denied(ip) {
		event.Action = "deny_list"
		respond(w, 403, id)
		return
	}
	if !event.trusted {
		if _, banned := g.store.Banned(ip); banned {
			event.Action = "ban_block"
			respond(w, 403, id)
			return
		}
		if g.indicated(&event) {
			event.Action = "ioc_block"
			respond(w, 403, id)
			return
		}
	}
	matched := snap.match(r.URL.Path)
	// If an upstream would resolve this path to another route, that route's
	// authentication and limits could be bypassed. Refuse the ambiguity.
	if matched >= 0 && matched != snap.match(canonical(r.URL.Path)) {
		event.Action = "path_ambiguous"
		respond(w, 400, id)
		return
	}
	if matched < 0 {
		respond(w, 404, id)
		return
	}
	rt := snap.routes[matched]
	event.Route, event.Mode = rt.Name, rt.WAFMode
	stage := time.Now()
	allowed, remaining, retry := true, rt.RateCapacity, 0
	if !event.trusted {
		allowed, remaining, retry = g.store.Allow("ip:"+rt.Name+":"+ip, rt.RateCapacity, rt.RateRefill)
	}
	g.metrics.stage("rate_limit", stage)
	w.Header().Set("RateLimit-Limit", strconv.Itoa(rt.RateCapacity))
	w.Header().Set("RateLimit-Remaining", strconv.Itoa(remaining))
	if !allowed {
		event.Action = "rate_limit"
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		respond(w, 429, id)
		return
	}
	attempt := rt.Login != nil && r.Method == http.MethodPost && r.URL.Path == rt.Login.Path
	if attempt && !event.trusted {
		most, window := rt.Login.Attempts, time.Duration(rt.Login.WindowSeconds)*time.Second
		if g.signins.tight(rt.Name, time.Now()) {
			most = max(1, most/2)
		}
		// A sliding window: unlike a bucket, it saves up no burst.
		if g.store.Count("login:"+rt.Name+":"+ip, "", window) > most {
			event.Action = "rate_limit"
			w.Header().Set("Retry-After", strconv.Itoa(rt.Login.WindowSeconds))
			respond(w, 429, id)
			return
		}
	}
	if rt.Auth == "required" {
		stage = time.Now()
		principal, err := snap.auth.Authenticate(r)
		g.metrics.stage("auth", stage)
		if errors.Is(err, auth.ErrUnavailable) {
			event.Action = "auth_unavailable"
			respond(w, 503, id)
			return
		}
		if err != nil {
			event.Action = "auth_deny"
			w.Header().Set("WWW-Authenticate", `Bearer realm="gatekeep"`)
			respond(w, 401, id)
			return
		}
		event.Principal = principal.ID
		// A second bucket per caller, so one credential cannot multiply its limit
		// by spreading requests over many addresses.
		allowed, left, retry := g.store.Allow("principal:"+rt.Name+":"+principal.ID, rt.RateCapacity, rt.RateRefill)
		w.Header().Set("RateLimit-Remaining", strconv.Itoa(min(remaining, left)))
		if !allowed {
			event.Action = "rate_limit"
			w.Header().Set("Retry-After", strconv.Itoa(retry))
			respond(w, 429, id)
			return
		}
		if !auth.Authorized(principal, rt.Scopes, r.Method) {
			event.Action = "scope_deny"
			w.Header().Set("WWW-Authenticate", `Bearer realm="gatekeep", error="insufficient_scope"`)
			respond(w, 403, id)
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), principalKey{}, principal))
	}
	r.Body = http.MaxBytesReader(w, r.Body, rt.MaxBodyBytes)
	body, err := io.ReadAll(r.Body)
	_ = r.Body.Close()
	if err != nil {
		if _, ok := err.(*http.MaxBytesError); ok {
			respond(w, 413, id)
		} else {
			respond(w, 400, id)
		}
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	if rt.WAFMode != "off" {
		stage = time.Now()
		result, err := g.rules.Load().Inspect(r, body, waf.Options{Threshold: rt.WAFThreshold, Paranoia: rt.WAFParanoia, Exclusions: rt.WAFExclusions})
		g.metrics.stage("waf", stage)
		if err != nil && rt.WAFOnError == "open" {
			slog.Warn("request forwarded without inspection", "request_id", id, "route", rt.Name)
		} else if err != nil {
			event.Action = "inspection_error"
			respond(w, 400, id)
			return
		}
		event.Score = result.Score
		event.Matches = result.Matches
		if result.Blocked {
			if rt.WAFMode == "block" {
				event.Action = "waf_block"
				respond(w, 403, id)
				return
			}
			event.Action = "waf_detect"
		}
	}
	if attempt {
		event.login = digest(strings.ToLower(loginName(body, r.Header.Get("Content-Type"), rt.Login.UserField)))
	}
	rt.proxy.ServeHTTP(w, r)
}

// loginName reads the account name from a sign-in request.
func loginName(body []byte, contentType, field string) string {
	if strings.HasPrefix(contentType, "application/x-www-form-urlencoded") {
		form, _ := url.ParseQuery(string(body))
		return form.Get(field)
	}
	var fields map[string]any
	_ = json.Unmarshal(body, &fields)
	name, _ := fields[field].(string)
	return name
}

func shorten(s string) string {
	if len(s) > 256 {
		s = s[:256]
	}
	return strings.ToValidUTF8(s, "?")
}
func (g *Gateway) Health() http.Handler {
	m := http.NewServeMux()
	m.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	m.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ready, stop := context.WithTimeout(r.Context(), 2*time.Second)
		defer stop()
		if g.store.Ping(ready) != nil {
			http.Error(w, "redis unavailable", 503)
			return
		}
		if j := g.state.journal; j != nil && j.database != nil {
			if _, err := j.database.search(ready, query{limit: 1}); err != nil {
				http.Error(w, "postgres unavailable", 503)
				return
			}
		}
		for _, rt := range g.current.Load().routes {
			ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
			req, _ := http.NewRequestWithContext(ctx, "GET", rt.Upstream+"/healthz", nil)
			res, err := g.client.Do(req)
			cancel()
			if err != nil {
				http.Error(w, "upstream unavailable", 503)
				return
			}
			_ = res.Body.Close()
			if res.StatusCode != 200 {
				http.Error(w, "upstream unavailable", 503)
				return
			}
		}
		w.WriteHeader(200)
	})
	return m
}
