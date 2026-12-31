package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Dev384-code/gatekeep/internal/config"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
func ecJWK(kid string, k *ecdsa.PrivateKey) map[string]string {
	return map[string]string{"kty": "EC", "crv": "P-256", "use": "sig", "kid": kid, "x": b64(k.X.FillBytes(make([]byte, 32))), "y": b64(k.Y.FillBytes(make([]byte, 32)))}
}
func rsaJWK(kid string, k *rsa.PrivateKey) map[string]string {
	return map[string]string{"kty": "RSA", "alg": "RS256", "kid": kid, "n": b64(k.N.Bytes()), "e": b64(big.NewInt(int64(k.E)).Bytes())}
}
func newEC(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// provider is a controllable JWKS endpoint.
type provider struct {
	*httptest.Server
	mu    sync.Mutex
	keys  []map[string]string
	down  bool
	calls atomic.Int32
}

func newProvider(t *testing.T, keys ...map[string]string) *provider {
	p := &provider{keys: keys}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.calls.Add(1)
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.down {
			w.WriteHeader(500)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": p.keys})
	}))
	t.Cleanup(p.Close)
	return p
}
func (p *provider) set(down bool, keys ...map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.down, p.keys = down, keys
}

type clock struct{ offset atomic.Int64 }

func (c *clock) now() time.Time          { return time.Now().Add(time.Duration(c.offset.Load())) }
func (c *clock) advance(d time.Duration) { c.offset.Add(int64(d)) }

func jwtConfig(t *testing.T, url string) config.Auth {
	t.Helper()
	c := config.Config{Listen: "127.0.0.1:1", AdminListen: "127.0.0.1:2",
		Auth:   config.Auth{JWT: &config.JWT{Issuer: "iss", Audience: "aud", JWKSURL: url}},
		Routes: []config.Route{{Name: "x", PathPrefix: "/", Upstream: "http://localhost"}}}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	return c.Auth
}
func newJWTAuth(t *testing.T, url string) (*Authenticator, *clock) {
	a, c := New(jwtConfig(t, url), nil), &clock{}
	a.now, a.keys.now = c.now, c.now
	return a, c
}
func good(now time.Time) jwt.MapClaims {
	return jwt.MapClaims{"iss": "iss", "aud": "aud", "sub": "alice", "scope": "a b", "iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(2 * time.Hour).Unix()}
}
func sign(t *testing.T, m jwt.SigningMethod, key any, header map[string]any, c jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(m, c)
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}
func bearer(a *Authenticator, token string) (*Principal, error) {
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return a.Authenticate(r)
}

func TestJWT(t *testing.T) {
	ec, other := newEC(t), newEC(t)
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPublic, _ := x509.MarshalPKIXPublicKey(&rk.PublicKey)
	p := newProvider(t, ecJWK("ec", ec), rsaJWK("rsa", rk))
	a, _ := newJWTAuth(t, p.URL)
	now := time.Now()
	es, rs := jwt.SigningMethodES256, jwt.SigningMethodRS256
	kid := func(k string) map[string]any { return map[string]any{"kid": k} }
	with := func(k string, v any) jwt.MapClaims {
		c := good(now)
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
		return c
	}
	for _, tc := range []struct {
		name, token string
		ok          bool
	}{
		{"ES256", sign(t, es, ec, kid("ec"), good(now)), true},
		{"RS256", sign(t, rs, rk, kid("rsa"), good(now)), true},
		{"audience list", sign(t, es, ec, kid("ec"), with("aud", []string{"other", "aud"})), true},
		{"expired within skew", sign(t, es, ec, kid("ec"), with("exp", now.Add(-10*time.Second).Unix())), true},
		{"expired", sign(t, es, ec, kid("ec"), with("exp", now.Add(-time.Minute).Unix())), false},
		{"no expiry", sign(t, es, ec, kid("ec"), with("exp", nil)), false},
		{"not yet valid", sign(t, es, ec, kid("ec"), with("nbf", now.Add(time.Minute).Unix())), false},
		{"issued in future", sign(t, es, ec, kid("ec"), with("iat", now.Add(time.Minute).Unix())), false},
		{"wrong issuer", sign(t, es, ec, kid("ec"), with("iss", "evil")), false},
		{"no issuer", sign(t, es, ec, kid("ec"), with("iss", nil)), false},
		{"wrong audience", sign(t, es, ec, kid("ec"), with("aud", "evil")), false},
		{"no audience", sign(t, es, ec, kid("ec"), with("aud", nil)), false},
		{"no subject", sign(t, es, ec, kid("ec"), with("sub", nil)), false},
		{"forged signature", sign(t, es, other, kid("ec"), good(now)), false},
		{"no kid", sign(t, es, ec, nil, good(now)), false},
		{"wrong key type", sign(t, es, ec, kid("rsa"), good(now)), false},
		{"critical header", sign(t, es, ec, map[string]any{"kid": "ec", "crit": []string{"x"}}, good(now)), false},
		{"alg none", sign(t, jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, kid("ec"), good(now)), false},
		{"HMAC with public key", sign(t, jwt.SigningMethodHS256, rsaPublic, kid("rsa"), good(now)), false},
		{"RS512", sign(t, jwt.SigningMethodRS512, rk, kid("rsa"), good(now)), false},
		{"garbage", "a.b.c", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := bearer(a, tc.token)
			if (err == nil) != tc.ok {
				t.Fatalf("got error %v", err)
			}
			if tc.ok && (got.ID != "jwt:alice" || !got.Scopes["a"] || !got.Scopes["b"]) {
				t.Fatalf("wrong principal %+v", got)
			}
			if !tc.ok && !errors.Is(err, ErrUnauthenticated) {
				t.Fatalf("wrong error %v", err)
			}
		})
	}
}

func TestJWKSLifecycle(t *testing.T) {
	first, second := newEC(t), newEC(t)
	p := newProvider(t, ecJWK("1", first))
	a, c := newJWTAuth(t, p.URL)
	token := func(k *ecdsa.PrivateKey, id string) string {
		return sign(t, jwt.SigningMethodES256, k, map[string]any{"kid": id}, good(time.Now()))
	}
	want := func(step, tok string, target error, calls int32) {
		t.Helper()
		if _, err := bearer(a, tok); !errors.Is(err, target) {
			t.Fatalf("%s: got %v, want %v", step, err, target)
		}
		if p.calls.Load() != calls {
			t.Fatalf("%s: %d fetches, want %d", step, p.calls.Load(), calls)
		}
	}
	// Concurrent first use shares one fetch.
	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := bearer(a, token(first, "1")); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	want("cached", token(first, "1"), nil, 1)
	p.set(false, ecJWK("2", second))
	want("unknown key inside cooldown", token(second, "2"), ErrUnauthenticated, 1)
	c.advance(jwksCooldown)
	want("unknown key refresh", token(second, "2"), nil, 2)
	want("rotated-out key", token(first, "1"), ErrUnauthenticated, 2)

	// A reload with the same URL keeps the cache.
	b := New(jwtConfig(t, p.URL), a)
	if b.keys != a.keys {
		t.Fatal("reload discarded cached keys")
	}

	// During an outage cached keys work until the staleness limit, then fail closed.
	p.set(true)
	c.advance(jwksRefresh + time.Second)
	if _, err := bearer(a, token(second, "2")); err != nil {
		t.Fatal("stale key refused during outage:", err)
	}
	c.advance(jwksMaxStale)
	if _, err := bearer(a, token(second, "2")); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired keys trusted:", err)
	}
	p.set(false, ecJWK("2", second))
	c.advance(jwksCooldown)
	if _, err := bearer(a, token(second, "2")); err != nil {
		t.Fatal("no recovery:", err)
	}
}

func TestParseJWKS(t *testing.T) {
	k := newEC(t)
	weak := map[string]string{"kty": "RSA", "kid": "weak", "n": b64(make([]byte, 128)), "e": "AQAB"}
	offCurve := ecJWK("off", k)
	offCurve["y"] = offCurve["x"]
	enc := ecJWK("enc", k)
	enc["use"] = "enc"
	for _, tc := range []struct {
		name string
		keys []map[string]string
		n    int
	}{
		{"skips unusable", []map[string]string{weak, offCurve, enc, ecJWK("", k), ecJWK("ok", k)}, 1},
		{"none usable", []map[string]string{weak, offCurve, enc}, 0},
		{"duplicate id", []map[string]string{ecJWK("a", k), ecJWK("a", newEC(t))}, 0},
	} {
		data, _ := json.Marshal(map[string]any{"keys": tc.keys})
		got, err := parseJWKS(data)
		if len(got) != tc.n || (err == nil) != (tc.n > 0) {
			t.Errorf("%s: %d keys, %v", tc.name, len(got), err)
		}
	}
}

func TestAPIKeys(t *testing.T) {
	past, future := time.Now().Add(-time.Second), time.Now().Add(time.Hour)
	var c config.Auth
	keys := map[string]string{}
	for _, k := range []config.APIKey{{ID: "good", Scopes: []string{"read"}, ExpiresAt: &future}, {ID: "forever"}, {ID: "expired", ExpiresAt: &past}, {ID: "revoked", Revoked: true}} {
		key, hash, err := GenerateAPIKey()
		if err != nil {
			t.Fatal(err)
		}
		k.SHA256 = hash
		keys[k.ID] = key
		c.APIKeys = append(c.APIKeys, k)
	}
	a := New(c, nil)
	try := func(h http.Header) (*Principal, error) {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header = h
		return a.Authenticate(r)
	}
	for id, ok := range map[string]bool{"good": true, "forever": true, "expired": false, "revoked": false} {
		p, err := try(http.Header{"X-Api-Key": {keys[id]}})
		if (err == nil) != ok || (ok && p.ID != "key:"+id) {
			t.Errorf("%s: %+v %v", id, p, err)
		}
	}
	for name, h := range map[string]http.Header{
		"none":              {},
		"wrong":             {"X-Api-Key": {"nope"}},
		"hash as key":       {"X-Api-Key": {c.APIKeys[0].SHA256}},
		"two keys":          {"X-Api-Key": {keys["good"], keys["good"]}},
		"two credentials":   {"X-Api-Key": {keys["good"]}, "Authorization": {"Bearer x"}},
		"bearer, no JWT":    {"Authorization": {"Bearer x"}},
		"basic":             {"Authorization": {"Basic eDp5"}},
		"scheme only":       {"Authorization": {"Bearer"}},
		"key in bearer":     {"Authorization": {"Bearer " + keys["good"]}},
		"empty key present": {"X-Api-Key": {""}},
	} {
		if _, err := try(h); !errors.Is(err, ErrUnauthenticated) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestAuthorized(t *testing.T) {
	p := &Principal{Scopes: set([]string{"read", "extra"})}
	rules := map[string][]string{"GET": {"read"}, "POST": {"read", "write"}}
	for _, tc := range []struct {
		method string
		rules  map[string][]string
		want   bool
	}{
		{"GET", rules, true}, {"HEAD", rules, true}, {"POST", rules, false}, {"DELETE", rules, false}, {"get", rules, false},
		{"DELETE", nil, true}, {"DELETE", map[string][]string{"*": {"read"}}, true}, {"DELETE", map[string][]string{"*": {"admin"}}, false},
	} {
		if Authorized(p, tc.rules, tc.method) != tc.want {
			t.Errorf("%s with %v: want %v", tc.method, tc.rules, tc.want)
		}
	}
}
