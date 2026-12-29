package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Dev384-code/bulwark/internal/config"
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
	s, now := newState(), time.Now()
	d := config.Detection{Mode: "ban", WindowSeconds: 60, AuthFailures: 2, NotFound: 9, WAFBlocks: 9}
	deny := Event{Source: "a", Action: "auth_deny", Status: 401}
	attack := func(at time.Time) time.Duration {
		if s.observe(deny, d, at) != nil {
			t.Fatal("banned too early")
		}
		b := s.observe(deny, d, at)
		if b == nil {
			t.Fatal("not banned")
		}
		return b.Until.Sub(at)
	}
	for i, want := range append(banSteps, time.Hour) {
		if got := attack(now); got != want {
			t.Errorf("ban %d lasts %v, want %v", i, got, want)
		}
		now = now.Add(2 * time.Hour)
	}
	if got := attack(now.Add(strikeMemory)); got != time.Minute {
		t.Errorf("strikes never expire: %v", got)
	}
	// Slow failures stay below the threshold; mode off disables everything.
	for i := range 5 {
		if s.observe(Event{Source: "b", Action: "auth_deny"}, d, now.Add(time.Duration(i)*2*time.Minute)) != nil {
			t.Error("window did not reset")
		}
	}
	d.Mode = "off"
	for range 5 {
		if s.observe(deny, d, now) != nil {
			t.Error("detection off still bans")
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
	if len(g.state.bans) != 1 || !g.state.events[0].Simulated {
		t.Error("enumeration demo not banned or not labeled")
	}
	if got := s.do("POST", "/api/v1/demo", `{"kind":"nope"}`).Code; got != 400 {
		t.Error(got)
	}
}
