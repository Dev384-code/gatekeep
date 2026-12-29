// Package auth authenticates requests with hashed API keys or JWTs signed by
// keys from a JWKS endpoint, and checks scopes.
package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/Dev384-code/bulwark/internal/config"
)

var (
	// ErrUnauthenticated means credentials are absent or invalid (401).
	ErrUnauthenticated = errors.New("unauthenticated")
	// ErrUnavailable means signing keys cannot be obtained; fail closed (503).
	ErrUnavailable = errors.New("authentication unavailable")
)

// Principal is an authenticated caller. ID is namespaced by credential type,
// so a JWT subject can never collide with an API key ID.
type Principal struct {
	ID     string
	Scopes map[string]bool
}

type apiKey struct {
	id      string
	hash    []byte
	scopes  map[string]bool
	expires time.Time
	revoked bool
}

type Authenticator struct {
	apiKeys []apiKey
	keys    *keySet
	parser  *jwt.Parser
	now     func() time.Time
}

// New builds an authenticator from validated configuration. When the JWKS URL
// is unchanged, cached keys carry over from previous so that a reload does not
// depend on the identity provider being reachable. previous may be nil.
func New(c config.Auth, previous *Authenticator) *Authenticator {
	a := &Authenticator{now: time.Now}
	for _, k := range c.APIKeys {
		hash, _ := hex.DecodeString(k.SHA256)
		entry := apiKey{id: k.ID, hash: hash, scopes: set(k.Scopes), revoked: k.Revoked}
		if k.ExpiresAt != nil {
			entry.expires = *k.ExpiresAt
		}
		a.apiKeys = append(a.apiKeys, entry)
	}
	if j := c.JWT; j != nil {
		if previous != nil && previous.keys != nil && previous.keys.url == j.JWKSURL {
			a.keys = previous.keys
		} else {
			a.keys = newKeySet(j.JWKSURL)
		}
		a.parser = jwt.NewParser(
			jwt.WithValidMethods(j.Algorithms),
			jwt.WithIssuer(j.Issuer),
			jwt.WithAudience(j.Audience),
			jwt.WithExpirationRequired(),
			jwt.WithIssuedAt(),
			jwt.WithLeeway(time.Duration(*j.ClockSkewSeconds)*time.Second),
			jwt.WithStrictDecoding(),
			jwt.WithTimeFunc(func() time.Time { return a.now() }),
		)
	}
	return a
}

// Authenticate accepts exactly one credential: X-API-Key or a bearer JWT.
func (a *Authenticator) Authenticate(r *http.Request) (*Principal, error) {
	keys, bearer := r.Header.Values("X-API-Key"), r.Header.Values("Authorization")
	if len(keys)+len(bearer) != 1 {
		return nil, ErrUnauthenticated
	}
	if len(keys) == 1 {
		return a.apiKey(keys[0])
	}
	scheme, token, ok := strings.Cut(bearer[0], " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") || a.parser == nil {
		return nil, ErrUnauthenticated
	}
	return a.jwt(r, strings.TrimSpace(token))
}

func (a *Authenticator) apiKey(presented string) (*Principal, error) {
	sum := sha256.Sum256([]byte(presented))
	var found *apiKey
	// Compare against every key so timing does not reveal which one matched.
	for i := range a.apiKeys {
		if subtle.ConstantTimeCompare(sum[:], a.apiKeys[i].hash) == 1 {
			found = &a.apiKeys[i]
		}
	}
	if found == nil || found.revoked || (!found.expires.IsZero() && !a.now().Before(found.expires)) {
		return nil, ErrUnauthenticated
	}
	return &Principal{ID: "key:" + found.id, Scopes: found.scopes}, nil
}

type claims struct {
	jwt.RegisteredClaims
	Scope string `json:"scope"`
}

func (a *Authenticator) jwt(r *http.Request, token string) (*Principal, error) {
	var c claims
	_, err := a.parser.ParseWithClaims(token, &c, func(t *jwt.Token) (any, error) {
		kid, _ := t.Header["kid"].(string)
		// RFC 7515: tokens with critical extensions we do not understand are invalid.
		if _, critical := t.Header["crit"]; kid == "" || critical {
			return nil, errUnknownKey
		}
		k, err := a.keys.get(r.Context(), kid)
		if err != nil {
			return nil, err
		}
		if k.alg != t.Method.Alg() {
			return nil, errUnknownKey
		}
		return k.key, nil
	})
	if errors.Is(err, errKeysUnavailable) {
		return nil, ErrUnavailable
	}
	if err != nil || c.Subject == "" {
		return nil, ErrUnauthenticated
	}
	return &Principal{ID: "jwt:" + c.Subject, Scopes: set(strings.Fields(c.Scope))}, nil
}

// Authorized reports whether p holds every scope the route requires for method.
// With rules present, a method that has no rule is denied. HEAD follows GET.
func Authorized(p *Principal, rules map[string][]string, method string) bool {
	if len(rules) == 0 {
		return true
	}
	if method == http.MethodHead {
		method = http.MethodGet
	}
	required, ok := rules[method]
	if !ok {
		if required, ok = rules["*"]; !ok {
			return false
		}
	}
	for _, scope := range required {
		if !p.Scopes[scope] {
			return false
		}
	}
	return true
}

// GenerateAPIKey returns a random 256-bit key and the hash to configure. The
// key's entropy is why a fast hash is sufficient.
func GenerateAPIKey() (key, hash string, err error) {
	b := make([]byte, 32)
	if _, err = rand.Read(b); err != nil {
		return "", "", err
	}
	key = "bwk_" + base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(key))
	return key, hex.EncodeToString(sum[:]), nil
}

func set(values []string) map[string]bool {
	m := make(map[string]bool, len(values))
	for _, v := range values {
		m[v] = true
	}
	return m
}
