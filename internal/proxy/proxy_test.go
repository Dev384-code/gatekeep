package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dev384-code/gatekeep/internal/config"
)

func TestGateway(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("X-Forwarded-For"), "spoof") {
			t.Error("forwarded spoof accepted")
		}
		if r.Header.Get("X-Request-ID") == "spoof" {
			t.Error("request ID spoof accepted")
		}
		if r.URL.Path == "/api/fail" {
			w.WriteHeader(500)
			_, _ = w.Write([]byte("secret stack trace"))
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))
	defer upstream.Close()
	c := &config.Config{Listen: "127.0.0.1:8443", AdminListen: "127.0.0.1:9090", Routes: []config.Route{{Name: "test", PathPrefix: "/api/", Upstream: upstream.URL, MaxBodyBytes: 8}}}
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path, body string
		status     int
	}{{"/api/echo", "hello", 200}, {"/api/echo", "123456789", 413}, {"/missing", "", 404}, {"/api/fail", "", 500}} {
		t.Run(tc.path+tc.body, func(t *testing.T) {
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.Header.Set("X-Forwarded-For", "spoof")
			r.Header.Set("X-Request-ID", "spoof")
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d want %d: %s", w.Code, tc.status, w.Body.String())
			}
			if w.Header().Get("X-Request-ID") == "" {
				t.Error("missing request ID")
			}
			if strings.Contains(w.Body.String(), "secret") {
				t.Error("upstream information leaked")
			}
			if tc.status == 200 && w.Body.String() != tc.body {
				t.Error("body modified")
			}
		})
	}
	bad := *c
	bad.Routes = nil
	if g.Reload(&bad) == nil {
		t.Fatal("accepted invalid config")
	}
	w := httptest.NewRecorder()
	g.ServeHTTP(w, httptest.NewRequest("GET", "/api/echo", nil))
	if w.Code != 200 {
		t.Error("invalid reload replaced active configuration")
	}
}
