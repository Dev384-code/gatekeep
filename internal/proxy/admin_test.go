package proxy

import (
	"bufio"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/password"
)

const testPassword = "a long test password"

// Hashing is deliberately slow, so tests share one hash.
var testHash = sync.OnceValue(func() string {
	h, err := password.Hash(testPassword)
	if err != nil {
		panic(err)
	}
	return h
})

func testConfig(t *testing.T, h http.HandlerFunc) *config.Config {
	t.Helper()
	if h == nil {
		h = func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }
	}
	upstream := httptest.NewServer(h)
	t.Cleanup(upstream.Close)
	users := []config.AdminUser{}
	for _, role := range []string{"viewer", "analyst", "admin"} {
		users = append(users, config.AdminUser{Name: role + "1", Role: role, PasswordHash: testHash()})
	}
	return &config.Config{Listen: "127.0.0.1:8443", AdminListen: "127.0.0.1:9090", Admin: config.Admin{Users: users},
		Routes: []config.Route{{Name: "test", PathPrefix: "/api/", Upstream: upstream.URL}}}
}
func testGateway(t *testing.T, c *config.Config) *Gateway {
	t.Helper()
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	return g
}
func hit(g *Gateway, target, ip string) int {
	r := httptest.NewRequest("GET", target, nil)
	r.RemoteAddr = ip + ":123"
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	return w.Code
}

type client struct {
	h      http.Handler
	cookie *http.Cookie
	csrf   string
}

func (c *client) do(method, path, body string, edit ...func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://localhost:9090"+path, strings.NewReader(body))
	if method != "GET" {
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-GateKeep-Local", "1")
		r.Header.Set("X-CSRF-Token", c.csrf)
	}
	if c.cookie != nil {
		r.AddCookie(c.cookie)
	}
	for _, f := range edit {
		f(r)
	}
	w := httptest.NewRecorder()
	c.h.ServeHTTP(w, r)
	return w
}
func signIn(t *testing.T, g *Gateway, user string) *client {
	t.Helper()
	c := &client{h: g.Admin()}
	w := c.do("POST", "/api/v1/login", `{"username":"`+user+`","password":"`+testPassword+`"}`)
	var out struct{ CSRF string }
	if err := json.Unmarshal(w.Body.Bytes(), &out); w.Code != 200 || err != nil || out.CSRF == "" {
		t.Fatalf("login %d %s", w.Code, w.Body)
	}
	c.cookie, c.csrf = w.Result().Cookies()[0], out.CSRF
	if !c.cookie.HttpOnly || c.cookie.SameSite != http.SameSiteStrictMode {
		t.Fatal("weak session cookie")
	}
	return c
}

func TestProtectionCounters(t *testing.T) {
	c := testConfig(t, nil)
	c.Routes[0].RateCapacity, c.Routes[0].RateRefill = 2, .001
	g := testGateway(t, c)
	for i, tc := range []struct {
		path   string
		status int
	}{{"/api/products?search=%27%20OR%201%3D1%20--", 403}, {"/api/products?search=hoodie", 200}, {"/api/products", 429}} {
		if got := hit(g, tc.path, "192.0.2.1"); got != tc.status {
			t.Fatalf("case %d: %d", i, got)
		}
	}
	if g.state.requests != 3 || g.state.blocks != 1 || g.state.throttled != 1 {
		t.Fatal("incorrect event counters")
	}
}

func TestAdminAuthorization(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	clients := []*client{{h: g.Admin()}, signIn(t, g, "viewer1"), signIn(t, g, "analyst1"), signIn(t, g, "admin1")}
	for _, tc := range []struct {
		method, path, body string
		want               [4]int // anonymous, viewer, analyst, admin
	}{
		{"GET", "/", "", [4]int{200, 200, 200, 200}},
		{"GET", "/healthz", "", [4]int{200, 200, 200, 200}},
		{"GET", "/metrics", "", [4]int{200, 200, 200, 200}},
		{"GET", "/api/v1/session", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/events", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/stats/summary", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/rules", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/accuracy", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/routes", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/bans", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/audit", "", [4]int{401, 403, 403, 200}},
		{"GET", "/api/v1/users", "", [4]int{401, 403, 403, 200}},
		{"POST", "/api/v1/users", `{"name":"nobody","role":"admin"}`, [4]int{401, 403, 403, 404}},
		{"GET", "/api/v1/signup/status", "", [4]int{200, 200, 200, 200}},
		{"GET", "/app.js", "", [4]int{200, 200, 200, 200}},
		{"GET", "/api/v1/unknown", "", [4]int{401, 404, 404, 404}},
		{"POST", "/api/v1/rules/test", `{"payload":"<script>"}`, [4]int{401, 403, 200, 200}},
		{"POST", "/api/v1/demo", `{"kind":"benign"}`, [4]int{401, 403, 200, 200}},
		{"POST", "/api/v1/bans", `{"ip":"192.0.2.9"}`, [4]int{401, 403, 200, 200}},
		{"GET", "/api/v1/iocs", "", [4]int{401, 200, 200, 200}},
		{"GET", "/api/v1/iocs/export?format=csv", "", [4]int{401, 403, 200, 200}},
		{"POST", "/api/v1/iocs", `{"text":"203.0.113.77","action":"watch"}`, [4]int{401, 403, 200, 200}},
		{"POST", "/api/v1/routes/policy", `{"route":"test","mode":"block","threshold":5}`, [4]int{401, 403, 403, 200}},
		{"POST", "/api/v1/unknown", `{}`, [4]int{401, 403, 403, 405}},
	} {
		for i, c := range clients {
			got := c.do(tc.method, tc.path, tc.body).Code
			// ServeMux answers 404 or 405 for unknown mutations; both are fine.
			if got != tc.want[i] && !(tc.want[i] == 405 && got == 404) {
				t.Errorf("%s %s as user %d: got %d want %d", tc.method, tc.path, i, got, tc.want[i])
			}
		}
	}
	admin := clients[3]
	body := `{"payload":"x"}`
	for name, edit := range map[string]func(*http.Request){
		"missing CSRF":  func(r *http.Request) { r.Header.Del("X-CSRF-Token") },
		"other CSRF":    func(r *http.Request) { r.Header.Set("X-CSRF-Token", clients[2].csrf) },
		"cross origin":  func(r *http.Request) { r.Header.Set("Origin", "https://evil.test") },
		"cross site":    func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"rebound host":  func(r *http.Request) { r.Host = "evil.test:9090" },
		"simple header": func(r *http.Request) { r.Header.Del("X-GateKeep-Local") },
	} {
		if got := admin.do("POST", "/api/v1/rules/test", body, edit).Code; got != 403 {
			t.Errorf("%s: %d", name, got)
		}
	}
	if got := admin.do("POST", "/api/v1/logout", "{}").Code; got != 200 {
		t.Fatal("logout", got)
	}
	if got := admin.do("GET", "/api/v1/events", "").Code; got != 401 {
		t.Error("session survived logout", got)
	}
}

func TestSessionsFollowConfiguration(t *testing.T) {
	c := testConfig(t, nil)
	g := testGateway(t, c)
	s := signIn(t, g, "admin1")
	next := *c
	next.Admin.Users = []config.AdminUser{{Name: "admin1", Role: "viewer", PasswordHash: testHash()}}
	if err := g.Reload(&next); err != nil {
		t.Fatal(err)
	}
	if got := s.do("GET", "/api/v1/audit", "").Code; got != 403 {
		t.Error("demotion ignored", got)
	}
	next.Admin.Users = nil
	if err := g.Reload(&next); err != nil {
		t.Fatal(err)
	}
	if got := s.do("GET", "/api/v1/events", "").Code; got != 503 {
		t.Error("API open without users", got)
	}
	if err := g.Reload(c); err != nil {
		t.Fatal(err)
	}
	s = signIn(t, g, "admin1")
	for _, x := range g.sessions.active {
		x.lastUsed = time.Now().Add(-sessionIdle - time.Second)
	}
	if got := s.do("GET", "/api/v1/events", "").Code; got != 401 {
		t.Error("idle session accepted", got)
	}
}

func TestLoginThrottleAndAudit(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	c := &client{h: g.Admin()}
	codes := map[int]int{}
	for range 11 {
		codes[c.do("POST", "/api/v1/login", `{"username":"my secret","password":"x"}`).Code]++
	}
	if codes[401] < 10 || codes[429] > 1 {
		t.Errorf("login codes %v", codes)
	}
	data, _ := json.Marshal(g.audits)
	if strings.Contains(string(data), "my secret") || !strings.Contains(string(data), "login_failed") {
		t.Errorf("audit %s", data)
	}
}

func TestPolicyChange(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	s := signIn(t, g, "admin1")
	const attack = "/api/x?q=%3Cscript%3E"
	if hit(g, attack, "192.0.2.1") != 403 {
		t.Fatal("not blocked")
	}
	for _, bad := range []string{`{"route":"nope","mode":"off","threshold":5}`, `{"route":"test","mode":"bad","threshold":5}`, `{"route":"test","mode":"off","threshold":101}`, `{"route":"test"}`} {
		if got := s.do("POST", "/api/v1/routes/policy", bad).Code; got != 400 {
			t.Errorf("%s: %d", bad, got)
		}
	}
	if got := s.do("POST", "/api/v1/routes/policy", `{"route":"test","mode":"detect","threshold":7}`).Code; got != 200 {
		t.Fatal(got)
	}
	if hit(g, attack, "192.0.2.1") != 200 {
		t.Error("detect mode still blocks")
	}
	last := g.audits[len(g.audits)-1]
	if last.Actor != "admin1" || last.Before != (policy{"block", 5}) || last.After != (policy{"detect", 7}) {
		t.Errorf("audit %+v", last)
	}
}

func TestSessionCookieStaysOutOfUpstream(t *testing.T) {
	var cookie string
	g := testGateway(t, testConfig(t, func(_ http.ResponseWriter, r *http.Request) { cookie = r.Header.Get("Cookie") }))
	r := httptest.NewRequest("GET", "/api/x", nil)
	r.Header.Set("Cookie", "a=1; gatekeep_session=secret; b=2")
	g.ServeHTTP(httptest.NewRecorder(), r)
	if cookie != "a=1; b=2" {
		t.Errorf("upstream saw %q", cookie)
	}
}

func TestStream(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	s := signIn(t, g, "viewer1")
	server := httptest.NewServer(g.Admin())
	defer server.Close()
	r, _ := http.NewRequest("GET", server.URL+"/api/v1/events/stream", nil)
	r.AddCookie(s.cookie)
	res, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	if !lines.Scan() || !strings.HasPrefix(lines.Text(), `data: {"requests":`) {
		t.Fatal("no stream data", lines.Text())
	}
	g.StopStreams()
	ended := make(chan struct{})
	go func() {
		for lines.Scan() {
		}
		close(ended)
	}()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("stream blocks shutdown")
	}
}
