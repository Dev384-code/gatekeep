package proxy

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/alicebob/miniredis/v2"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/shared"
	"github.com/Dev384-code/gatekeep/internal/waf"
)

func kinds(g *Gateway) []string {
	var out []string
	for _, a := range g.alerts.recent() {
		out = append(out, a.Kind+" "+a.Source)
	}
	return out
}

func loginGateway(t *testing.T) (*Gateway, func(ip, user, password string) int) {
	c := testConfig(t, func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Username, Password string }
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Password != "right" {
			w.WriteHeader(401)
		}
	})
	c.Routes[0].RateCapacity = 10000
	c.Routes[0].Login = &config.Login{Path: "/api/login", Attempts: 100}
	g := testGateway(t, c)
	return g, func(ip, user, password string) int {
		body, _ := json.Marshal(map[string]string{"username": user, "password": password})
		r := httptest.NewRequest("POST", "/api/login", strings.NewReader(string(body)))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr = ip + ":1"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
}

func TestSignInDetectors(t *testing.T) {
	g, login := loginGateway(t)
	for range 10 {
		login("192.0.2.1", "alice", "wrong")
	}
	if login("192.0.2.1", "alice", "right") != 403 || !slices.Contains(kinds(g), "brute_force 192.0.2.1") {
		t.Errorf("brute force: %v", kinds(g))
	}
	for i := range 15 {
		login("192.0.2.2", fmt.Sprint("user", i), "Winter2026")
	}
	if login("192.0.2.2", "x", "right") != 403 || !slices.Contains(kinds(g), "password_spraying 192.0.2.2") {
		t.Errorf("spraying: %v", kinds(g))
	}
	// Many addresses against one account: alert, but do not ban whoever came last.
	for i := range 12 {
		login(fmt.Sprint("198.51.100.", i), "bob", "wrong")
	}
	if login("198.51.100.11", "bob", "right") != 200 || !slices.Contains(kinds(g), "distributed_brute_force all") {
		t.Errorf("distributed: %v", kinds(g))
	}
	if slices.ContainsFunc(kinds(g), func(s string) bool { return strings.HasPrefix(s, "credential_stuffing") }) == false {
		t.Errorf("no stuffing alert after %d mostly failed sign-ins", 37)
	}
	if !g.signins.tight("test", time.Now()) {
		t.Error("sign-in limit not tightened")
	}
}

func TestSignInLimit(t *testing.T) {
	g, login := loginGateway(t)
	g.current.Load().routes[0].Login.Attempts = 3
	for i := range 4 {
		if got := login("192.0.2.1", "a", "right"); (got == 429) != (i == 3) {
			t.Errorf("attempt %d: %d", i, got)
		}
	}
	// Normal, mostly successful traffic raises nothing.
	for i := range 40 {
		login(fmt.Sprint("198.51.100.", i), fmt.Sprint(i), map[bool]string{true: "wrong", false: "right"}[i%10 == 0])
	}
	if got := kinds(g); len(got) != 0 {
		t.Error(got)
	}
}

func TestSpikes(t *testing.T) {
	s, now := spikes{routes: map[string]*series{}}, time.Now()
	step := func(n int) (found int) {
		for i := range n {
			if s.observe("r", now.Add(time.Duration(i)*time.Millisecond)) != nil {
				found++
			}
		}
		now = now.Add(spikeStep)
		return found
	}
	for i := range 20 {
		if step(40+i%5) != 0 {
			t.Error("steady traffic reported")
		}
	}
	if n := step(400); n != 1 {
		t.Errorf("spike reported %d times", n)
	}
	if step(45) != 0 {
		t.Error("calm after a spike reported")
	}
}

func TestAccessLists(t *testing.T) {
	c := testConfig(t, nil)
	c.Access = config.Access{Allow: []string{"192.0.2.8"}, Deny: []string{"203.0.113.0/24"}, TrustedProxies: []string{"10.0.0.0/8"}}
	c.Routes[0].RateCapacity, c.Routes[0].RateRefill = 2, 0.001
	g := testGateway(t, c)
	send := func(peer, forwarded, target string) int {
		r := httptest.NewRequest("GET", target, nil)
		r.RemoteAddr = net.JoinHostPort(peer, "1")
		if forwarded != "" {
			r.Header.Set("X-Forwarded-For", forwarded)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w.Code
	}
	for range 5 {
		if send("192.0.2.8", "", "/api/x") != 200 {
			t.Error("allowed address limited")
		}
	}
	if send("192.0.2.8", "", "/api/x?q=<script>") != 403 {
		t.Error("allow list bypasses the WAF")
	}
	if send("203.0.113.9", "", "/api/x") != 403 || send("::ffff:203.0.113.9", "", "/api/x") != 403 {
		t.Error("denied address accepted")
	}
	if send("10.0.0.1", "203.0.113.9", "/api/x") != 403 {
		t.Error("client behind a trusted proxy not recognized")
	}
	// The client's own claim comes first; the proxy appended the real address.
	if send("10.0.0.1", "192.0.2.8, 203.0.113.9", "/api/x") != 403 {
		t.Error("client chose its own address")
	}
	if send("192.0.2.77", "192.0.2.8", "/api/x") != 200 || g.state.events[len(g.state.events)-1].Source != "192.0.2.77" {
		t.Error("untrusted peer named its address")
	}
}

func TestAlertDelivery(t *testing.T) {
	received := make(chan string, 20)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
	}))
	defer hook.Close()
	t.Setenv("TEST_HOOK", hook.URL)
	c := testConfig(t, nil)
	c.Alerts = config.Alerts{WebhookURLEnv: "TEST_HOOK"}
	c.DataDir = t.TempDir()
	g := testGateway(t, c)
	for range 500 {
		g.alerts.raise(Alert{Severity: "high", Kind: "a", Source: "x"})
	}
	g.alerts.raise(Alert{Severity: "medium", Kind: "b", Source: "x"})
	g.alerts.raise(Alert{Severity: "critical", Kind: "c", Source: "x", Simulated: true})
	select {
	case body := <-received:
		if !strings.Contains(body, `"kind":"a"`) {
			t.Error(body)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	time.Sleep(100 * time.Millisecond)
	if len(received) != 0 {
		t.Errorf("%d extra messages", len(received))
	}
	if a := g.alerts.recent(); len(a) != 3 || a[2].Count != 500 {
		t.Errorf("%+v", a)
	}
	g.Close()
	g = testGateway(t, c)
	defer g.Close()
	if len(g.alerts.recent()) != 3 {
		t.Error("alerts lost on restart")
	}
}

func TestForwarding(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lines := make(chan string, 10)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		s := bufio.NewScanner(conn)
		for s.Scan() {
			lines <- s.Text()
		}
	}()
	posts := make(chan string, 10)
	attempts := 0
	hec := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if attempts++; attempts == 1 {
			w.WriteHeader(503) // the forwarder must try again
			return
		}
		body, _ := io.ReadAll(r.Body)
		posts <- r.Header.Get("Authorization") + string(body)
	}))
	defer hec.Close()
	t.Setenv("TEST_TOKEN", "abc")
	c := testConfig(t, nil)
	c.Forward = config.Forward{Syslog: l.Addr().String(), Splunk: config.Splunk{URL: hec.URL, TokenEnv: "TEST_TOKEN"}}
	g := testGateway(t, c)
	hit(g, "/api/x?search=%27+OR+1=1+--", "192.0.2.1")
	defer g.Close()
	for name, ch := range map[string]chan string{"syslog": lines, "splunk": posts} {
		select {
		case got := <-ch:
			_, text, _ := strings.Cut(got, "{")
			for _, want := range []string{`"action":"waf_block"`, `"ip":"192.0.2.1"`, `"id":"SQLI-1001"`, `"id":"T1190"`, `"@timestamp"`, `"type":["denied"]`} {
				if !strings.Contains(text, want) {
					t.Errorf("%s: no %s in %s", name, want, got)
				}
			}
			if name == "splunk" && !strings.HasPrefix(got, "Splunk abc") {
				t.Error("no token")
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s received nothing", name)
		}
	}
}

func at(i int) Event {
	return Event{Time: time.Date(2026, 12, 30, 0, 0, i/2, 0, time.UTC), RequestID: fmt.Sprintf("%04d", i), Path: fmt.Sprint("/", i%3), Source: "a", Action: "allow", Matches: []waf.Match{{RuleID: fmt.Sprint("R-", i%2)}}}
}

// pages walks every page of a search and checks the order.
func pages(t *testing.T, g *Gateway, v url.Values) (ids []string) {
	t.Helper()
	for range 100 {
		q, err := parseQuery(v)
		if err != nil {
			t.Fatal(err)
		}
		events, next, err := g.search(context.Background(), q)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			ids = append(ids, e.RequestID)
		}
		if next == "" {
			if !slices.IsSortedFunc(ids, func(a, b string) int { return strings.Compare(b, a) }) {
				t.Error("not newest first")
			}
			return ids
		}
		v.Set("cursor", next)
	}
	t.Fatal("endless pages")
	return nil
}

func searchAll(t *testing.T, g *Gateway) {
	t.Helper()
	// Events share times in pairs, so pages split between equal times.
	if ids := pages(t, g, url.Values{"limit": {"7"}}); len(ids) != 100 || len(slices.Compact(slices.Clone(ids))) != 100 {
		t.Errorf("%d events", len(ids))
	}
	if ids := pages(t, g, url.Values{"limit": {"3"}, "rule": {"R-1"}, "q": {"/2"}, "from": {"2026-12-30T00:00:10Z"}, "to": {"2026-12-30T00:00:20Z"}}); len(ids) != 3 {
		t.Errorf("filters: %v", ids)
	}
}

func TestSearchFiles(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	g := testGateway(t, c)
	defer g.Close()
	g.state.journal.limit = 9000 // rotates several times
	for i := 0; i < 100; i += 10 {
		var batch []Event
		for n := range 10 {
			batch = append(batch, at(i+n))
		}
		if err := g.state.journal.write(batch); err != nil {
			t.Fatal(err)
		}
	}
	searchAll(t, g)
	for _, bad := range []string{"limit=0", "limit=x", "from=yesterday", "cursor=!", "cursor=eA"} {
		v, _ := url.ParseQuery(bad)
		if _, err := parseQuery(v); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

// broken imitates a database that can be switched off.
type broken struct {
	mu     sync.Mutex
	down   bool
	events map[string]Event
}

func (b *broken) write(_ context.Context, batch []Event) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		return errors.New("down")
	}
	for _, e := range batch {
		b.events[e.RequestID] = e
	}
	return nil
}
func (b *broken) search(context.Context, query) ([]Event, error) { return nil, nil }
func (b *broken) expire(context.Context, time.Time) error        { return nil }
func (b *broken) close()                                         {}

func TestSpool(t *testing.T) {
	db := &broken{down: true, events: map[string]Event{}}
	dir := t.TempDir()
	j, _, err := openJournalWith(dir, db, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 50 {
		j.add(at(i))
	}
	time.Sleep(journalFlush + 300*time.Millisecond)
	j.close()
	if n := len(readLines[Event](j.spool)); n != 50 || len(db.events) != 0 {
		t.Fatalf("%d events spooled", n)
	}
	// The next start finds the database working and catches up.
	db.down = false
	j, _, err = openJournalWith(dir, db, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(journalFlush + 300*time.Millisecond)
	j.close()
	if info, _ := os.Stat(j.spool); len(db.events) != 50 || info.Size() != 0 || j.dropped.Load() != 0 {
		t.Errorf("%d events stored, %d bytes left", len(db.events), info.Size())
	}
}

// TestPostgres needs a real server, which CI provides.
func TestPostgres(t *testing.T) {
	address := os.Getenv("GATEKEEP_TEST_POSTGRES")
	if address == "" {
		t.Skip("GATEKEEP_TEST_POSTGRES is not set")
	}
	ctx := context.Background()
	p, err := openPostgres(ctx, address)
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if _, err := p.pool.Exec(ctx, "DROP TABLE IF EXISTS events"); err != nil {
		t.Fatal(err)
	}
	var batch []Event
	for i := range 100 {
		batch = append(batch, at(i))
	}
	batch[0].Path = "/\x00\xff0"
	for range 2 { // repeating a batch must not duplicate it
		if err := p.write(ctx, batch); err != nil {
			t.Fatal(err)
		}
	}
	g := testGateway(t, testConfig(t, nil))
	g.state.journal = &journal{database: p}
	searchAll(t, g)
	if err := p.write(ctx, []Event{{Time: time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC), RequestID: "old"}}); err != nil {
		t.Fatal(err)
	}
	if err := p.expire(ctx, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	if ids := pages(t, g, url.Values{"limit": {"500"}}); len(ids) != 100 {
		t.Errorf("%d events after expiry", len(ids))
	}
}

func TestSharedGateways(t *testing.T) {
	// A busy machine must not look like an outage here.
	defer func(d time.Duration) { shared.Timeout = d }(shared.Timeout)
	shared.Timeout = 5 * time.Second
	m := miniredis.RunT(t)
	c := testConfig(t, nil)
	c.Redis.Address = m.Addr()
	c.Routes[0].RateCapacity, c.Routes[0].RateRefill = 4, 0.001
	a, b := testGateway(t, c), testGateway(t, c)
	defer a.Close()
	defer b.Close()
	got := []int{}
	for range 3 {
		got = append(got, hit(a, "/api/x", "192.0.2.1"), hit(b, "/api/x", "192.0.2.1"))
	}
	if fmt.Sprint(got) != "[200 200 200 200 429 429]" {
		t.Error(got)
	}
	s := signIn(t, a, "analyst1")
	if s.do("POST", "/api/v1/bans", `{"ip":"192.0.2.9","minutes":5}`).Code != 200 || hit(b, "/api/x", "192.0.2.9") != 403 {
		t.Error("ban not shared")
	}
	if s.do("DELETE", "/api/v1/bans/192.0.2.9", "").Code != 200 || hit(b, "/api/x", "192.0.2.9") != 200 {
		t.Error("removal not shared")
	}
	m.Close()
	if hit(a, "/api/x", "192.0.2.50") != 200 || !slices.Contains(kinds(a), "redis_unreachable gateway") {
		t.Error("an outage stops traffic or raises no alert")
	}
}

func TestRuleManagement(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	g := testGateway(t, c)
	rule := `{"id":"SHOP-1001","name":"Coupon probing","category":"Business logic","severity":"critical","paranoia":1,"operator":"regex","pattern":"coupon-\\d{6}","tests":{"match":["coupon-123456"],"no_match":["coupon"]}}`
	if signIn(t, g, "analyst1").do("POST", "/api/v1/rules", rule).Code != 403 {
		t.Error("analyst can add rules")
	}
	s := signIn(t, g, "admin1")
	do := func(method, path, body string, want int) {
		t.Helper()
		if got := s.do(method, path, body); got.Code != want {
			t.Errorf("%s %s: %d %s", method, path, got.Code, got.Body)
		}
	}
	do("POST", "/api/v1/rules", rule, 200)
	do("POST", "/api/v1/rules", rule, 400)
	do("POST", "/api/v1/rules", strings.Replace(rule, `coupon-\\d{6}`, "(", 1), 400)
	if hit(g, "/api/x?c=coupon-123456", "192.0.2.1") != 403 {
		t.Error("custom rule inactive")
	}
	do("PUT", "/api/v1/rules/SHOP-1001", `{"rule":`+strings.Replace(rule, `"critical"`, `"notice"`, 1)+`}`, 200)
	if hit(g, "/api/x?c=coupon-123456", "192.0.2.1") != 200 {
		t.Error("custom rule not replaced")
	}
	do("PUT", "/api/v1/rules/JNDI-1001", `{"enabled":false}`, 200)
	do("PUT", "/api/v1/rules/JNDI-1001", `{}`, 400)
	do("PUT", "/api/v1/rules/JNDI-1001", `{"rule":`+rule+`}`, 400)
	do("PUT", "/api/v1/rules/NOPE-1001", `{"enabled":false}`, 400)
	do("DELETE", "/api/v1/rules/JNDI-1001", "", 400)
	g.Close()
	g = testGateway(t, c)
	defer g.Close()
	if hit(g, "/api/x?c=${jndi:x}", "192.0.2.1") != 200 || g.rules.Load().Rule("SHOP-1001") == nil {
		t.Error("rule changes lost on restart")
	}
	s = signIn(t, g, "admin1")
	do("PUT", "/api/v1/rules/JNDI-1001", `{"enabled":true}`, 200)
	do("DELETE", "/api/v1/rules/SHOP-1001", "", 200)
	if hit(g, "/api/x?c=${jndi:x}", "192.0.2.1") != 403 || g.rules.Load().Rule("SHOP-1001") != nil {
		t.Error("changes not undone")
	}
	if last := g.audits[len(g.audits)-1]; last.Action != "rule_delete" || last.Before == nil || last.Source == "" {
		t.Errorf("%+v", last)
	}
	data, err := os.ReadFile(filepath.Join(c.DataDir, "rules.json"))
	if err != nil || strings.Contains(string(data), "SHOP") {
		t.Error(string(data), err)
	}
}

func TestOperations(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	hit(g, "/api/x?q=<script>", "192.0.2.1")
	s, viewer := signIn(t, g, "admin1"), signIn(t, g, "viewer1")
	if s.do("POST", "/api/v1/config/reload", "{}").Code != 501 {
		t.Error("reload without a file")
	}
	g.Reread = func() error { return errors.New("bad route") }
	if got := s.do("POST", "/api/v1/config/reload", "{}"); got.Code != 422 || !strings.Contains(got.Body.String(), "bad route") {
		t.Error(got.Code, got.Body)
	}
	g.Reread = func() error { return nil }
	if s.do("POST", "/api/v1/config/reload", "{}").Code != 200 {
		t.Error("reload")
	}
	if viewer.do("GET", "/debug/pprof/", "").Code != 403 || s.do("GET", "/debug/pprof/", "").Code != 200 {
		t.Error("profiles must be for admins")
	}
	for _, path := range []string{"/api/v1/alerts", "/api/v1/events/search?limit=1", "/api/v1/openapi.yaml"} {
		if got := viewer.do("GET", path, "").Code; got != 200 {
			t.Errorf("%s: %d", path, got)
		}
	}
	if viewer.do("GET", "/api/v1/events/search?limit=x", "").Code != 400 {
		t.Error("bad query accepted")
	}
	metrics := viewer.do("GET", "/metrics", "").Body.String()
	for _, want := range []string{`gatekeep_requests_total{route="test",status="403"} 1`, `gatekeep_blocked_total{rule="XSS-1001",category="Cross-site scripting"} 1`, `gatekeep_stage_duration_seconds_count{stage="waf"} 1`, "gatekeep_upstream_errors_total 0"} {
		if !strings.Contains(metrics, want) {
			t.Errorf("no %s", want)
		}
	}
}

func TestInspectionFailureModes(t *testing.T) {
	for mode, want := range map[string]int{"closed": 400, "open": 200} {
		c := testConfig(t, nil)
		c.Routes[0].WAFOnError = mode
		g := testGateway(t, c)
		r := httptest.NewRequest("POST", "/api/x", strings.NewReader("{"))
		r.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		if g.ServeHTTP(w, r); w.Code != want {
			t.Errorf("%s: %d", mode, w.Code)
		}
	}
}

// TestDocumentedAPI compares the registered routes with the OpenAPI document.
func TestDocumentedAPI(t *testing.T) {
	var doc struct{ Paths map[string]map[string]any }
	if err := yaml.Unmarshal(openAPI, &doc); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for path, methods := range doc.Paths {
		for m := range methods {
			if m != "parameters" {
				documented[strings.ToUpper(m)+" "+path] = true
			}
		}
	}
	files, _ := filepath.Glob("*.go")
	pattern := regexp.MustCompile(`mux\.Handle(?:Func)?\("([A-Z]+ /[^"]+)"`)
	registered := map[string]bool{}
	for _, f := range files {
		data, _ := os.ReadFile(f)
		for _, m := range pattern.FindAllStringSubmatch(string(data), -1) {
			if registered[m[1]] = true; !documented[m[1]] && !strings.HasPrefix(m[1], "GET /debug/pprof/") {
				t.Errorf("%s is not documented", m[1])
			}
		}
	}
	for d := range documented {
		if !registered[d] {
			t.Errorf("%s is documented but does not exist", d)
		}
	}
	if len(registered) < 25 {
		t.Errorf("only %d routes found", len(registered))
	}
}

// The dashboard's totals must not begin again after a restart.
func TestTotalsSurviveRestart(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	attack := "/api/products?search=%27%20OR%201%3D1%20--"
	want := func(g *Gateway, requests, blocked float64) {
		t.Helper()
		var got map[string]any
		_ = json.Unmarshal(signIn(t, g, "viewer1").do("GET", "/api/v1/stats/summary", "").Body.Bytes(), &got)
		if got["requests"] != requests || got["blocked"] != blocked {
			t.Fatal(got)
		}
	}
	g := testGateway(t, c)
	hit(g, "/api/x", "192.0.2.1")
	hit(g, attack, "192.0.2.1")
	want(g, 2, 1)
	g.Close()
	g = testGateway(t, c)
	want(g, 2, 1)
	hit(g, attack, "192.0.2.1")
	g.Close()
	// Installations from before the totals were saved count their stored events.
	if err := os.Remove(filepath.Join(c.DataDir, "totals.json")); err != nil {
		t.Fatal(err)
	}
	g = testGateway(t, c)
	want(g, 3, 2)
	g.Close()
}
