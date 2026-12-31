package proxy

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestParseIndicator(t *testing.T) {
	for in, want := range map[string]string{
		"203[.]0[.]113[.]7": "ip 203.0.113.7/32", "198.51.100.9/24": "ip 198.51.100.0/24", "2001:db8::1": "ip 2001:db8::1/128", "::ffff:203.0.113.7": "ip 203.0.113.7/32",
		"ua: SQLMap": "user_agent sqlmap", "/WP-login.php": "path /wp-login.php", " /a/../.env ": "path /.env",
	} {
		if kind, value, err := parseIndicator(in); err != nil || kind+" "+value != want {
			t.Error(in, kind, value, err)
		}
	}
	for _, in := range []string{"", "0.0.0.0/0", "::/0", "127.0.0.1", "10.1.2.3", "192.168.0.0/16", "::1", "fd00::1", "ua:moz", "ua:mozilla", "/", "example.com", "8.0.0.0/7"} {
		if kind, value, err := parseIndicator(in); err == nil {
			t.Error("accepted", in, kind, value)
		}
	}
}

func TestIndicators(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	g := testGateway(t, c)
	s := signIn(t, g, "analyst1")
	post := func(body string, want int) string {
		t.Helper()
		w := s.do("POST", "/api/v1/iocs", body)
		if w.Code != want {
			t.Fatal(w.Code, w.Body)
		}
		return w.Body.String()
	}
	if got := post(`{"text":"# a list\n203.0.113.0/24 ; SBL1\n10.0.0.1\n/api/old","action":"block","note":"=cmd()"}`, 200); !strings.Contains(got, `"added":2`) || !strings.Contains(got, `"line":3`) {
		t.Fatal(got)
	}
	post(`{"text":"ua:badtool","action":"watch"}`, 200)
	post(`{"text":"10.0.0.1","action":"block"}`, 400)
	post(`{"text":"203.0.113.9","action":"allow"}`, 400)
	post(`{"remove":"nope"}`, 404)
	if got := hit(g, "/api/x", "203.0.113.5"); got != 403 {
		t.Error("listed range let through:", got)
	}
	if got := hit(g, "/api//OLD", "192.0.2.1"); got != 403 {
		t.Error("listed path let through:", got)
	}
	if got := hit(g, "/api/x", "192.0.2.1"); got != 200 {
		t.Error("other address refused:", got)
	}
	r := httptest.NewRequest("GET", "/api/x", nil)
	r.RemoteAddr = "192.0.2.2:1"
	r.Header.Set("User-Agent", "Mozilla BadTool/1")
	w := httptest.NewRecorder()
	if g.ServeHTTP(w, r); w.Code != 200 {
		t.Error("watched tool refused:", w.Code)
	}
	events := g.state.events
	if e := events[len(events)-1]; e.Indicator != "badtool" || e.Action != "allow" || events[0].Action != "ioc_block" {
		t.Error("events do not name the indicator")
	}
	if got := kinds(g); len(got) != 3 {
		t.Error("alerts:", got)
	}
	rows, err := csv.NewReader(s.do("GET", "/api/v1/iocs/export?format=csv", "").Body).ReadAll()
	if err != nil || len(rows) != 4 || rows[1][3] != "'=cmd()" {
		t.Error("csv:", rows, err)
	}
	var bundle struct {
		Objects []struct{ ID, Pattern string }
	}
	if err := json.Unmarshal(s.do("GET", "/api/v1/iocs/export?format=stix", "").Body.Bytes(), &bundle); err != nil || len(bundle.Objects) != 3 || bundle.Objects[0].Pattern != "[ipv4-addr:value ISSUBSET '203.0.113.0/24']" || len(bundle.Objects[0].ID) != 47 {
		t.Error("stix:", bundle, err)
	}
	g.Close()
	g = testGateway(t, c)
	if got := hit(g, "/api/x", "203.0.113.5"); got != 403 {
		t.Error("list lost on restart:", got)
	}
	s = signIn(t, g, "analyst1")
	post(`{"remove":"203.0.113.0/24"}`, 200)
	if got := hit(g, "/api/x", "203.0.113.5"); got != 200 {
		t.Error("removed range still refused:", got)
	}
	g.Close()
	x := newIndex([]Indicator{{Type: "ip", Value: "203.0.113.5/32", Action: "block", Expires: time.Now().Add(-time.Second)}})
	if x.match("203.0.113.5", "/", "", time.Now()) != nil {
		t.Error("expired indicator still active")
	}
}

func BenchmarkIndicators(b *testing.B) {
	var list []Indicator
	for i := range 49000 {
		list = append(list, Indicator{Type: "ip", Value: fmt.Sprintf("%d.%d.%d.0/24", 20+i>>16, i>>8&255, i&255), Action: "block", Expires: time.Now().Add(time.Hour)})
	}
	for i := range indicatorTexts {
		list = append(list, Indicator{Type: "user_agent", Value: fmt.Sprintf("tool-%d", i), Action: "block", Expires: time.Now().Add(time.Hour)})
	}
	x := newIndex(list)
	for b.Loop() {
		x.match("192.0.2.1", "/api/products", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/143.0", time.Now())
	}
}
