package main

import (
	"bytes"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/password"
	"github.com/Dev384-code/gatekeep/internal/proxy"
)

func TestCommands(t *testing.T) {
	hash, err := password.Hash("a long test password")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "c.yaml")
	text := "listen: '127.0.0.1:1'\nadmin_listen: '127.0.0.1:2'\ndata_dir: '" + filepath.ToSlash(filepath.Join(t.TempDir(), "unused")) + "'\nadmin: {users: [{name: root, role: admin, password_hash: '" + hash + "'}]}\nroutes: [{name: a, path_prefix: /, upstream: 'http://127.0.0.1:3'}]\n"
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	if err := check(path); err != nil {
		t.Fatal(err)
	}
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.DataDir); err == nil {
		t.Error("check created the data directory")
	}
	c.DataDir = ""
	g, err := proxy.New(c)
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(g.Admin())
	defer s.Close()
	if _, err := dial(s.URL, "root", "wrong"); err == nil {
		t.Error("wrong password accepted")
	}
	if _, err := dial("http://192.0.2.1:9090", "root", "x"); err == nil || !strings.Contains(err.Error(), "https") {
		t.Error("password would be sent in the clear:", err)
	}
	api, err := dial(s.URL, "root", "a long test password")
	if err != nil {
		t.Fatal(err)
	}
	for _, step := range []struct{ command, want string }{
		{"status", "REQUESTS"}, {"rules", "SQLI-1001"}, {"rules off SQLI-1001", "done"}, {"rules", "SQLI-1001   false"}, {"rules on SQLI-1001", "done"},
		{"test ../../etc/passwd", "blocked true"}, {"bans add 192.0.2.9 5", "done"}, {"bans", "192.0.2.9"}, {"bans remove 192.0.2.9", "done"}, {"alerts", "SEVERITY"}, {"events limit=5", "ACTION"},
	} {
		var out bytes.Buffer
		if err := run(api, strings.Fields(step.command), &out); err != nil || !strings.Contains(out.String(), step.want) {
			t.Errorf("%s: %v\n%s", step.command, err, out.String())
		}
	}
	for _, bad := range []string{"nonsense", "bans add", "rules off NOPE-1", "bans add 192.0.2.9 x"} {
		if run(api, strings.Fields(bad), &bytes.Buffer{}) == nil {
			t.Error("accepted:", bad)
		}
	}
	var out bytes.Buffer
	if err := table(&out, []map[string]any{{"path": "/\x1b[2J"}}, "path"); err != nil || strings.Contains(out.String(), "\x1b") {
		t.Error("terminal control characters printed")
	}
}
