package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
)

func TestAutomaticBans(t *testing.T) {
	notFound := func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/ok" {
			w.WriteHeader(404)
		}
	}
	c := testConfig(t, notFound)
	c.Detection = config.Detection{WAFBlocks: 3, NotFound: 4}
	g := testGateway(t, c)
	for i := range 3 {
		if got := hit(g, "/api/ok?q=%3Cscript%3E", "192.0.2.1"); got != 403 {
			t.Fatal(i, got)
		}
	}
	if hit(g, "/api/ok", "192.0.2.1") != 403 || hit(g, "/api/ok", "192.0.2.2") != 200 {
		t.Error("attacker not banned, or a bystander was")
	}
	for range 10 {
		hit(g, "/api/same", "192.0.2.3")
	}
	if hit(g, "/api/ok", "192.0.2.3") != 200 {
		t.Error("banned for polling one missing page")
	}
	for i := range 4 {
		hit(g, fmt.Sprintf("/api/%d", i), "192.0.2.4")
	}
	// Bans also cover paths outside any route.
	if hit(g, "/api/ok", "192.0.2.4") != 403 || hit(g, "/nowhere", "192.0.2.4") != 403 {
		t.Error("enumeration not banned")
	}
	if last := g.audits[len(g.audits)-1]; last.Actor != "system:detector" || last.Target != "192.0.2.4" {
		t.Errorf("audit %+v", last)
	}
}

func TestBanEscalation(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	d := config.Detection{Mode: "ban", WindowSeconds: 60, AuthFailures: 2, NotFound: 2, WAFBlocks: 9}
	deny := Event{Source: "192.0.2.1", Action: "auth_deny", Status: 401}
	length := func(e Event) time.Duration {
		b, ok := g.store.Banned(e.Source)
		if !ok {
			return 0
		}
		return time.Until(b.Until).Round(time.Minute)
	}
	for i, want := range append(banSteps, 24*time.Hour) {
		g.detect(deny, d)
		if length(deny) != 0 {
			t.Fatal("banned too early")
		}
		g.detect(deny, d)
		if got := length(deny); got != want {
			t.Errorf("ban %d lasts %v, want %v", i, got, want)
		}
		g.store.Unban(deny.Source)
	}
	for i := range 2 {
		g.detect(Event{Source: "192.0.2.2", Status: 404, Path: fmt.Sprint(i)}, d)
	}
	if got := length(Event{Source: "192.0.2.2"}); got != 30*time.Minute {
		t.Errorf("enumeration ban lasts %v", got)
	}
	for _, mode := range []string{"alert", "off"} {
		d.Mode = mode
		e := Event{Source: "192.0.2.3" + mode, Action: "auth_deny"}
		for range 5 {
			g.detect(e, d)
		}
		if length(e) != 0 {
			t.Errorf("mode %s bans", mode)
		}
		alerted := slices.ContainsFunc(g.alerts.recent(), func(a Alert) bool { return a.Source == e.Source })
		if alerted != (mode == "alert") {
			t.Errorf("mode %s: alerted %v", mode, alerted)
		}
	}
}

func TestStorageSurvivesRestart(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = filepath.Join(t.TempDir(), "data")
	g := testGateway(t, c)
	for range 5 {
		hit(g, "/api/before", "192.0.2.1")
	}
	g.audit("alice", "ban", "x", nil, nil)
	g.Close()
	// Simulate a crash part way through a line.
	f, err := os.OpenFile(filepath.Join(c.DataDir, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"time":"20`)
	f.Close()
	g = testGateway(t, c)
	hit(g, "/api/after", "192.0.2.1")
	g.Close()
	g = testGateway(t, c)
	defer g.Close()
	if n := len(g.state.events); n != 6 || g.state.events[5].Path != "/api/after" {
		t.Errorf("%d events restored", n)
	}
	if len(g.audits) != 1 || g.audits[0].Actor != "alice" {
		t.Errorf("audits %+v", g.audits)
	}
}

func TestJournalRotation(t *testing.T) {
	j, _, err := openJournal(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	j.close()
	j.limit = 300
	for i := range 20 {
		if err := j.write([]Event{{Path: fmt.Sprint("/", i)}}); err != nil {
			t.Fatal(err)
		}
	}
	files, _ := filepath.Glob(j.path + "*")
	if len(files) != journalBackups+1 {
		t.Errorf("files %v", files)
	}
	recent := readLines[Event](j.path)
	if len(recent) == 0 || recent[len(recent)-1].Path != "/19" {
		data, _ := json.Marshal(recent)
		t.Errorf("latest event lost: %s", data)
	}
}

func TestDemoScenarios(t *testing.T) {
	c := testConfig(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(404) })
	g := testGateway(t, c)
	s := signIn(t, g, "analyst1")
	if got := s.do("POST", "/api/v1/demo", `{"kind":"enumeration"}`); got.Code != 200 {
		t.Fatal(got.Code)
	}
	if len(g.store.Bans()) != 1 || !g.state.events[0].Simulated {
		t.Error("enumeration demo not banned or not labeled")
	}
	c = testConfig(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(401) })
	c.Routes[0].Login = &config.Login{Path: c.Routes[0].PathPrefix + "login"}
	g = testGateway(t, c)
	s = signIn(t, g, "analyst1")
	if got := s.do("POST", "/api/v1/demo", `{"kind":"signin"}`); got.Code != 200 || len(g.store.Bans()) != 1 {
		t.Error("password guessing demo not banned:", got.Code, g.store.Bans())
	}
	if got := s.do("POST", "/api/v1/demo", `{"kind":"nope"}`).Code; got != 400 {
		t.Error(got)
	}
}

// Attempts faster than the clock ticks must still count one by one.
func TestFastGuessesAreBanned(t *testing.T) {
	g := testGateway(t, testConfig(t, nil))
	now := time.Now()
	for range accountFailures {
		g.detectLogin(Event{Time: now, Source: "203.0.113.4", Route: "test", Status: 401, login: "someone"}, g.current.Load().config.Detection)
	}
	if len(g.store.Bans()) != 1 {
		t.Error("not banned")
	}
}
