package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/Dev384-code/gatekeep/internal/auth"
	"github.com/Dev384-code/gatekeep/internal/config"
)

func TestIssuedTokenAuthenticates(t *testing.T) {
	h, err := handler("iss", "aud")
	if err != nil {
		t.Fatal(err)
	}
	s := httptest.NewServer(h)
	defer s.Close()
	res, err := http.Post(s.URL+"/token?sub=alice&scope=read+write", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var out struct {
		Token string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		t.Fatal(err)
	}
	skew := 0
	a := auth.New(config.Auth{JWT: &config.JWT{Issuer: "iss", Audience: "aud", JWKSURL: s.URL + "/.well-known/jwks.json", Algorithms: []string{"ES256"}, ClockSkewSeconds: &skew}}, nil)
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+out.Token)
	p, err := a.Authenticate(r)
	if err != nil || p.ID != "jwt:alice" || !p.Scopes["read"] || !p.Scopes["write"] {
		t.Fatalf("%+v %v", p, err)
	}
}

func TestLoopbackOnly(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:1": true, "[::1]:1": true, "0.0.0.0:1": false, ":1": false, "192.168.1.2:1": false} {
		if (checkLoopback(addr) == nil) != ok {
			t.Errorf("%s: want allowed=%v", addr, ok)
		}
	}
}
