package config

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWatch(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.yaml")
	write := func(listen, name string) {
		data := "listen: '" + listen + "'\nadmin_listen: '127.0.0.1:2'\nroutes:\n  - {name: " + name + ", path_prefix: /, upstream: 'http://localhost'}\n"
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("127.0.0.1:1", "first")
	initial, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	applied := make(chan string, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Watch(ctx, path, initial, func(c *Config) error { applied <- c.Routes[0].Name; return nil })
	time.Sleep(300 * time.Millisecond) // let Watch read the original file
	// Neither a listener change nor an invalid file may be applied.
	write("127.0.0.1:3", "moved")
	time.Sleep(1500 * time.Millisecond)
	write("127.0.0.1:1", "''")
	time.Sleep(1500 * time.Millisecond)
	write("127.0.0.1:1", "second")
	select {
	case got := <-applied:
		if got != "second" {
			t.Fatalf("applied %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("valid change not applied")
	}
}

func TestAdminAndDetectionConfig(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"plaintext password": func(c *Config) { c.Admin.Users = []AdminUser{{Name: "a", Role: "admin", PasswordHash: "hunter2"}} },
		"bad role":           func(c *Config) { c.Admin.Users = []AdminUser{{Name: "a", Role: "root"}} },
		"bad name":           func(c *Config) { c.Admin.Users = []AdminUser{{Name: "a b", Role: "admin"}} },
		"detection mode":     func(c *Config) { c.Detection.Mode = "alert" },
		"detection range":    func(c *Config) { c.Detection.NotFound = -1 },
	} {
		c := Config{Listen: "127.0.0.1:1", AdminListen: "127.0.0.1:2", Routes: []Route{{Name: "x", PathPrefix: "/", Upstream: "http://localhost"}}}
		if err := c.Validate(); err != nil {
			t.Fatal(err)
		}
		edit(&c)
		if c.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
