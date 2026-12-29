package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuthConfig(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	key := "auth:\n  api_keys:\n    - {id: ci, sha256: " + hash + ", scopes: [read], expires_at: 2030-01-01T00:00:00Z}\n"
	jwt := func(s string) string { return "auth:\n  jwt: {issuer: i, audience: a, " + s + "}\n" }
	for _, tc := range []struct {
		name, auth, route string
		valid             bool
	}{
		{"default off", "", "", true},
		{"api key", key, "    auth: required\n    scopes: {GET: [read], '*': [admin]}\n", true},
		{"jwt https", jwt("jwks_url: 'https://id.example/jwks'"), "    auth: required\n", true},
		{"jwt loopback", jwt("jwks_url: 'http://127.0.0.1:1/jwks', clock_skew_seconds: 0"), "    auth: required\n", true},
		{"jwt plaintext", jwt("jwks_url: 'http://id.example/jwks'"), "", false},
		{"jwt HMAC", jwt("jwks_url: 'https://id.example/jwks', algorithms: [HS256]"), "", false},
		{"jwt none", jwt("jwks_url: 'https://id.example/jwks', algorithms: [none]"), "", false},
		{"jwt skew", jwt("jwks_url: 'https://id.example/jwks', clock_skew_seconds: 301"), "", false},
		{"jwt no url", jwt("algorithms: [RS256]"), "", false},
		{"no issuer", "auth:\n  jwt: {audience: a, jwks_url: 'https://id.example/jwks'}\n", "", false},
		{"required without credentials", "", "    auth: required\n", false},
		{"scopes without auth", key, "    scopes: {GET: [read]}\n", false},
		{"lowercase method", key, "    auth: required\n    scopes: {get: [read]}\n", false},
		{"scope with space", key, "    auth: required\n    scopes: {GET: ['a b']}\n", false},
		{"bad mode", key, "    auth: optional\n", false},
		{"plaintext key", "auth:\n  api_keys: [{id: ci, sha256: secret}]\n", "", false},
		{"duplicate key", key + "    - {id: other, sha256: " + strings.ToUpper(hash) + "}\n", "", false},
		{"duplicate id", key + "    - {id: ci, sha256: " + strings.Repeat("cd", 32) + "}\n", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "c.yaml")
			data := "listen: '127.0.0.1:1'\nadmin_listen: '127.0.0.1:2'\n" + tc.auth + "routes:\n  - name: test\n    path_prefix: /api/\n    upstream: http://localhost\n" + tc.route
			if err := os.WriteFile(p, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Load(p); (err == nil) != tc.valid {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
