package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	jwksRefresh  = 10 * time.Minute
	jwksMaxStale = time.Hour
	jwksCooldown = 10 * time.Second
	jwksMaxBytes = 1 << 20
)

var (
	errUnknownKey      = errors.New("unknown signing key")
	errKeysUnavailable = errors.New("signing keys unavailable")
)

type signingKey struct {
	alg string
	key crypto.PublicKey
}

// keySet caches a remote JWKS. Keys refresh periodically and when an unknown
// key ID appears; a cooldown bounds fetches caused by attacker-chosen key IDs.
// Keys older than jwksMaxStale are never trusted.
type keySet struct {
	url    string
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]signingKey
	fetched   time.Time
	attempted time.Time
	inflight  chan struct{}
}

func newKeySet(url string) *keySet {
	return &keySet{url: url, now: time.Now, client: &http.Client{
		Timeout:       5 * time.Second,
		Transport:     &http.Transport{Proxy: nil, TLSHandshakeTimeout: 5 * time.Second, IdleConnTimeout: 90 * time.Second},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// lookup requires s.mu.
func (s *keySet) lookup(kid string) (signingKey, error) {
	if s.keys == nil || s.now().Sub(s.fetched) > jwksMaxStale {
		return signingKey{}, errKeysUnavailable
	}
	if k, ok := s.keys[kid]; ok {
		return k, nil
	}
	return signingKey{}, errUnknownKey
}

func (s *keySet) get(ctx context.Context, kid string) (signingKey, error) {
	s.mu.Lock()
	key, err := s.lookup(kid)
	now := s.now()
	due := err != nil || now.Sub(s.fetched) > jwksRefresh
	if due && s.inflight == nil && (s.attempted.IsZero() || now.Sub(s.attempted) >= jwksCooldown) {
		s.attempted = now
		s.inflight = make(chan struct{})
		// Detached from the request so one client disconnecting cannot fail others.
		go s.refresh(s.inflight)
	}
	wait := s.inflight
	s.mu.Unlock()
	if err == nil || wait == nil {
		return key, err
	}
	select {
	case <-wait:
	case <-ctx.Done():
		return signingKey{}, errKeysUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.lookup(kid)
}

func (s *keySet) refresh(done chan struct{}) {
	keys, err := s.fetch()
	s.mu.Lock()
	defer s.mu.Unlock()
	if err != nil {
		slog.Error("JWKS refresh failed", "error", err)
	} else {
		s.keys, s.fetched = keys, s.now()
	}
	s.inflight = nil
	close(done)
}

func (s *keySet) fetch() (map[string]signingKey, error) {
	res, err := s.client.Get(s.url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", res.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(res.Body, jwksMaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > jwksMaxBytes {
		return nil, errors.New("document too large")
	}
	return parseJWKS(data)
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// parseJWKS skips unsupported keys, but rejects a set with no usable key or
// with an ambiguous key ID.
func parseJWKS(data []byte) (map[string]signingKey, error) {
	var doc struct {
		Keys []jwk `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, errors.New("invalid JWKS document")
	}
	keys := map[string]signingKey{}
	for _, j := range doc.Keys {
		k, ok := j.parse()
		if !ok {
			continue
		}
		if _, dup := keys[j.Kid]; dup {
			return nil, errors.New("duplicate key ID")
		}
		keys[j.Kid] = k
	}
	if len(keys) == 0 {
		return nil, errors.New("no usable signing keys")
	}
	return keys, nil
}

func (j jwk) parse() (signingKey, bool) {
	if j.Kid == "" || (j.Use != "" && j.Use != "sig") {
		return signingKey{}, false
	}
	number := func(s string) *big.Int {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			return new(big.Int)
		}
		return new(big.Int).SetBytes(b)
	}
	switch {
	case j.Kty == "RSA" && (j.Alg == "" || j.Alg == "RS256"):
		n, e := number(j.N), number(j.E)
		if n.BitLen() < 2048 || n.BitLen() > 8192 || !e.IsInt64() || e.Int64() < 3 || e.Int64() > 1<<31-1 || e.Bit(0) == 0 {
			return signingKey{}, false
		}
		return signingKey{"RS256", &rsa.PublicKey{N: n, E: int(e.Int64())}}, true
	case j.Kty == "EC" && j.Crv == "P-256" && (j.Alg == "" || j.Alg == "ES256"):
		x, y := number(j.X), number(j.Y)
		if x.BitLen() > 256 || y.BitLen() > 256 {
			return signingKey{}, false
		}
		point := make([]byte, 65)
		point[0] = 4 // uncompressed
		x.FillBytes(point[1:33])
		y.FillBytes(point[33:])
		// Also verifies that the point is on the curve.
		k, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
		if err != nil {
			return signingKey{}, false
		}
		return signingKey{"ES256", k}, true
	}
	return signingKey{}, false
}
