package config

import (
	"encoding/hex"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Auth configures credentials shared by all routes that require authentication.
type Auth struct {
	APIKeys []APIKey `yaml:"api_keys"`
	JWT     *JWT     `yaml:"jwt"`
}

// APIKey stores only the SHA-256 of a generated high-entropy key.
type APIKey struct {
	ID        string     `yaml:"id"`
	SHA256    string     `yaml:"sha256"`
	Scopes    []string   `yaml:"scopes"`
	ExpiresAt *time.Time `yaml:"expires_at"`
	Revoked   bool       `yaml:"revoked"`
}
type JWT struct {
	Issuer           string   `yaml:"issuer"`
	Audience         string   `yaml:"audience"`
	JWKSURL          string   `yaml:"jwks_url"`
	Algorithms       []string `yaml:"algorithms"`
	ClockSkewSeconds *int     `yaml:"clock_skew_seconds"`
}

var (
	keyIDPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	methodPattern = regexp.MustCompile(`^(?:\*|[A-Z]+)$`)
)

func validScope(s string) bool { return s != "" && !strings.ContainsAny(s, " \t\r\n") }

func (a *Auth) validate() error {
	ids, hashes := map[string]bool{}, map[string]bool{}
	for i := range a.APIKeys {
		k := &a.APIKeys[i]
		k.SHA256 = strings.ToLower(k.SHA256)
		if !keyIDPattern.MatchString(k.ID) || ids[k.ID] {
			return fmt.Errorf("API key %q: duplicate or invalid id", k.ID)
		}
		if b, err := hex.DecodeString(k.SHA256); err != nil || len(b) != 32 || hashes[k.SHA256] {
			return fmt.Errorf("API key %q: sha256 must be 64 unique hex characters", k.ID)
		}
		for _, s := range k.Scopes {
			if !validScope(s) {
				return fmt.Errorf("API key %q: invalid scope", k.ID)
			}
		}
		ids[k.ID], hashes[k.SHA256] = true, true
	}
	if a.JWT == nil {
		return nil
	}
	j := a.JWT
	if j.Issuer == "" || j.Audience == "" {
		return fmt.Errorf("JWT issuer and audience are required")
	}
	u, err := url.Parse(j.JWKSURL)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("invalid JWKS URL")
	}
	ip := net.ParseIP(u.Hostname())
	loopback := u.Hostname() == "localhost" || (ip != nil && ip.IsLoopback())
	if u.Scheme != "https" && !(u.Scheme == "http" && loopback) {
		return fmt.Errorf("JWKS URL must use HTTPS unless it is loopback")
	}
	if len(j.Algorithms) == 0 {
		j.Algorithms = []string{"RS256", "ES256"}
	}
	for _, alg := range j.Algorithms {
		if alg != "RS256" && alg != "ES256" {
			return fmt.Errorf("JWT algorithm %q is not allowed", alg)
		}
	}
	if j.ClockSkewSeconds == nil {
		skew := 30
		j.ClockSkewSeconds = &skew
	}
	if *j.ClockSkewSeconds < 0 || *j.ClockSkewSeconds > 300 {
		return fmt.Errorf("JWT clock skew must be 0..300 seconds")
	}
	return nil
}

func (r *Route) validateAuth(a *Auth) error {
	if r.Auth == "" {
		r.Auth = "off"
	}
	if r.Auth != "off" && r.Auth != "required" {
		return fmt.Errorf("route %q: auth must be off or required", r.Name)
	}
	if r.Auth == "required" && len(a.APIKeys) == 0 && a.JWT == nil {
		return fmt.Errorf("route %q: auth required but no credentials configured", r.Name)
	}
	if r.Auth == "off" && len(r.Scopes) > 0 {
		return fmt.Errorf("route %q: scopes need auth: required", r.Name)
	}
	for method, scopes := range r.Scopes {
		if !methodPattern.MatchString(method) || method == "HEAD" {
			return fmt.Errorf("route %q: invalid scope method %q (HEAD follows GET)", r.Name, method)
		}
		for _, s := range scopes {
			if !validScope(s) {
				return fmt.Errorf("route %q: invalid scope", r.Name)
			}
		}
	}
	return nil
}
