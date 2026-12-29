package proxy

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSignup(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	g := testGateway(t, c)
	anyone := &client{h: g.Admin()}
	body := `{"username":"newbie","password":"` + testPassword + `"}`
	post := func(path, body string, want int) {
		t.Helper()
		if got := anyone.do("POST", path, body).Code; got != want {
			t.Fatalf("%s %s: got %d want %d", path, body, got, want)
		}
	}
	post("/api/v1/signup", body, 403) // off by default
	next := *c
	next.Admin.Signup = true
	if err := g.Reload(&next); err != nil {
		t.Fatal(err)
	}
	post("/api/v1/signup", `{"username":"bad name","password":"`+testPassword+`"}`, 400)
	post("/api/v1/signup", `{"username":"newbie","password":"short"}`, 400)
	post("/api/v1/signup", `{"username":"admin1","password":"`+testPassword+`"}`, 409)
	post("/api/v1/signup", `{"username":"newbie","password":"`+testPassword+`","role":"admin","approved":true}`, 202)
	post("/api/v1/signup", body, 409)
	post("/api/v1/login", body, 403) // waiting for approval
	post("/api/v1/login", `{"username":"newbie","password":"a wrong password"}`, 401)

	admin := signIn(t, g, "admin1")
	if w := admin.do("GET", "/api/v1/users", ""); strings.Contains(w.Body.String(), "pbkdf2") || !strings.Contains(w.Body.String(), `"name":"newbie","role":"viewer","approved":false`) {
		t.Fatalf("user list: %s", w.Body)
	}
	for body, want := range map[string]int{`{"name":"newbie","role":"root"}`: 400, `{"name":"newbie"}`: 400, `{"name":"admin1","remove":true}`: 404} {
		if got := admin.do("POST", "/api/v1/users", body).Code; got != want {
			t.Errorf("%s: %d", body, got)
		}
	}
	if got := admin.do("POST", "/api/v1/users", `{"name":"newbie","role":"analyst"}`).Code; got != 200 {
		t.Fatal(got)
	}
	g.Close()

	// The approved account survives a restart, and removal ends its session.
	g = testGateway(t, &next)
	defer g.Close()
	user, admin := signIn(t, g, "newbie"), signIn(t, g, "admin1")
	if got := user.do("POST", "/api/v1/rules/test", `{"payload":"x"}`).Code; got != 200 {
		t.Error("analyst role missing", got)
	}
	if got := user.do("POST", "/api/v1/users", `{"name":"newbie","role":"admin"}`).Code; got != 403 {
		t.Error("self promotion", got)
	}
	if got := admin.do("POST", "/api/v1/users", `{"name":"newbie","remove":true}`).Code; got != 200 {
		t.Fatal(got)
	}
	if got := user.do("GET", "/api/v1/events", "").Code; got != 401 {
		t.Error("removed user still signed in", got)
	}
}

func TestDamagedAccountsFileStopsStartup(t *testing.T) {
	c := testConfig(t, nil)
	c.DataDir = t.TempDir()
	if err := os.WriteFile(filepath.Join(c.DataDir, "accounts.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := New(c); err == nil {
		t.Fatal("damaged accounts file ignored")
	}
}
