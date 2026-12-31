package proxy

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Dev384-code/gatekeep/internal/auth"
	"github.com/Dev384-code/gatekeep/internal/config"
)

func TestRouteAuthentication(t *testing.T) {
	var seen http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.Header.Clone() }))
	defer upstream.Close()
	key, hash, err := auth.GenerateAPIKey()
	if err != nil {
		t.Fatal(err)
	}
	// WAF off: path protection must not depend on it.
	c := &config.Config{Listen: "127.0.0.1:1", AdminListen: "127.0.0.1:2",
		Admin: config.Admin{Users: []config.AdminUser{{Name: "admin1", Role: "admin", PasswordHash: testHash()}}},
		Auth: config.Auth{APIKeys: []config.APIKey{{ID: "ci", SHA256: hash, Scopes: []string{"read"}}},
			JWT: &config.JWT{Issuer: "i", Audience: "a", JWKSURL: "http://127.0.0.1:1/jwks"}},
		Routes: []config.Route{
			{Name: "public", PathPrefix: "/api/", Upstream: upstream.URL, WAFMode: "off"},
			{Name: "admin", PathPrefix: "/api/admin/", Upstream: upstream.URL, WAFMode: "off", Auth: "required", Scopes: map[string][]string{"GET": {"read"}, "POST": {"write"}}},
			{Name: "limited", PathPrefix: "/limited/", Upstream: upstream.URL, Auth: "required", RateCapacity: 2, RateRefill: .001},
		}}
	g, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, target, ip string, h map[string]string) *httptest.ResponseRecorder {
		seen = nil
		r := httptest.NewRequest(method, target, nil)
		r.RemoteAddr = ip + ":1"
		r.Header.Set("X-Auth-Principal", "key:spoof")
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		return w
	}
	withKey := map[string]string{"X-API-Key": key}
	unsigned := map[string]string{"Authorization": "Bearer eyJhbGciOiJFUzI1NiIsImtpZCI6IngifQ.e30.AAAA"}
	for _, tc := range []struct {
		name, method, target string
		headers              map[string]string
		status               int
		action               string
	}{
		{"public", "GET", "/api/x", nil, 200, "allow"},
		{"anonymous", "GET", "/api/admin/x", nil, 401, "auth_deny"},
		{"bad key", "GET", "/api/admin/x", map[string]string{"X-API-Key": "bad"}, 401, "auth_deny"},
		{"allowed", "GET", "/api/admin/x", withKey, 200, "allow"},
		{"missing scope", "POST", "/api/admin/x", withKey, 403, "scope_deny"},
		{"unlisted method", "DELETE", "/api/admin/x", withKey, 403, "scope_deny"},
		{"keys unreachable", "GET", "/api/admin/x", unsigned, 503, "auth_unavailable"},
		{"dot segments", "GET", "/api/x/../admin/x", nil, 400, "path_ambiguous"},
		{"encoded dots", "GET", "/api/x/%2e%2e/admin/x", nil, 400, "path_ambiguous"},
		{"encoded slash", "GET", "/api/x/..%2fadmin/x", nil, 400, "path_ambiguous"},
		{"double slash", "GET", "/api//admin/x", nil, 400, "path_ambiguous"},
		{"single dot", "GET", "/api/./admin/x", nil, 400, "path_ambiguous"},
		{"escaped letter", "GET", "/api/%61dmin/x", nil, 401, "auth_deny"},
		{"harmless double slash", "GET", "/api//x", nil, 200, "allow"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := do(tc.method, tc.target, "192.0.2.1", tc.headers)
			event := g.state.events[len(g.state.events)-1]
			if w.Code != tc.status || event.Action != tc.action {
				t.Fatalf("got %d %s, want %d %s", w.Code, event.Action, tc.status, tc.action)
			}
			if (seen != nil) != (tc.status == 200) {
				t.Fatal("denied request reached the upstream, or allowed one did not")
			}
			if (tc.status == 401 || tc.action == "scope_deny") && w.Header().Get("WWW-Authenticate") == "" {
				t.Error("missing challenge")
			}
			if tc.status != 200 {
				return
			}
			wantPrincipal := ""
			if tc.headers != nil {
				wantPrincipal = "key%3Aci"
			}
			if seen.Get("X-Auth-Principal") != wantPrincipal || seen.Get("X-API-Key") != "" {
				t.Errorf("upstream identity %q, key forwarded %v", seen.Get("X-Auth-Principal"), seen.Get("X-API-Key") != "")
			}
		})
	}
	if g.state.denied != 6 {
		t.Errorf("denied counter %d", g.state.denied)
	}
	// One key from three addresses shares a bucket.
	for i, want := range []int{200, 200, 429} {
		if w := do("GET", "/limited/x", "192.0.2."+string(rune('2'+i)), withKey); w.Code != want {
			t.Fatalf("request %d: %d", i, w.Code)
		}
	}
	// Neither the key nor its hash appears in admin output.
	s := signIn(t, g, "admin1")
	for _, path := range []string{"/api/v1/events", "/api/v1/routes"} {
		w := s.do("GET", path, "")
		if w.Code != 200 || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), hash) {
			t.Errorf("%s: status %d or credential leaked", path, w.Code)
		}
	}
}
