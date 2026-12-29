package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	for _, tc := range []struct {
		name, extra string
		valid       bool
	}{
		{"valid", "", true},
		{"unknown", "unexpected: value\n", false},
		{"multiple", "---\nlisten: ':9999'\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			data := "listen: '127.0.0.1:8443'\nadmin_listen: '127.0.0.1:9090'\nroutes:\n  - name: test\n    path_prefix: /api/\n    upstream: http://localhost:8000\n" + tc.extra
			if err := os.WriteFile(p, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			_, err := Load(p)
			if (err == nil) != tc.valid {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}

func TestValidation(t *testing.T) {
	for _, tc := range []struct {
		name, upstream, prefix string
		limit                  int64
		valid                  bool
	}{
		{"valid", "http://localhost:8000", "/api/", 0, true},
		{"scheme", "file:///etc/passwd", "/api/", 0, false},
		{"credentials", "http://user:pass@localhost", "/api/", 0, false},
		{"prefix", "http://localhost", "api/", 0, false},
		{"limit", "http://localhost", "/api/", -1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := Config{Listen: "127.0.0.1:8443", AdminListen: "127.0.0.1:9090", Routes: []Route{{Name: "test", Upstream: tc.upstream, PathPrefix: tc.prefix, MaxBodyBytes: tc.limit}}}
			if (c.Validate() == nil) != tc.valid {
				t.Fatal("unexpected validation result")
			}
		})
	}
}
