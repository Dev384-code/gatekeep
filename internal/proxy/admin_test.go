package proxy

import (
	"github.com/Dev384-code/bulwark/internal/config"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestProtectionAndAdmin(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }))
	defer upstream.Close()
	c := &config.Config{Listen: "127.0.0.1:8443", AdminListen: "127.0.0.1:9090", Routes: []config.Route{{Name: "test", PathPrefix: "/api/", Upstream: upstream.URL, RateCapacity: 2, RateRefill: .001}}}
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for i, tc := range []struct {
		path   string
		status int
	}{{"/api/products?search=%27%20OR%201%3D1%20--", 403}, {"/api/products?search=hoodie", 200}, {"/api/products", 429}} {
		r := httptest.NewRequest("GET", tc.path, nil)
		r.RemoteAddr = "192.0.2.1:123"
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("case %d: %d", i, w.Code)
		}
	}
	if g.state.requests != 3 || g.state.blocks != 1 || g.state.throttled != 1 {
		t.Fatal("incorrect event counters")
	}
	for _, tc := range []struct {
		host, origin, header string
		want                 int
	}{{"localhost:9090", "", "1", 200}, {"localhost:9090", "https://evil.test", "1", 403}, {"localhost:9090", "", "", 403}, {"evil.test:9090", "", "1", 403}} {
		r := httptest.NewRequest("POST", "http://"+tc.host+"/api/v1/rules/test", strings.NewReader(`{"payload":"<script>"}`))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("X-Bulwark-Local", tc.header)
		w := httptest.NewRecorder()
		g.Admin().ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatalf("admin host %s: got %d", tc.host, w.Code)
		}
	}
	r := httptest.NewRequest("GET", "http://localhost:9090/", nil)
	w := httptest.NewRecorder()
	g.Admin().ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "Gateway overview") {
		t.Fatal("dashboard unavailable")
	}
}
