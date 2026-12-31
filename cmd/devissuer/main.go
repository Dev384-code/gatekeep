// Command devissuer is a DEVELOPMENT-ONLY token issuer. It signs any subject
// and scope requested, so it refuses to listen beyond loopback. Its key lives
// in memory and changes on every start.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func handler(issuer, audience string) (http.Handler, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kid := rand.Text()
	enc := func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
	jwks := map[string]any{"keys": []any{map[string]string{
		"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": kid,
		"x": enc(key.X.FillBytes(make([]byte, 32))), "y": enc(key.Y.FillBytes(make([]byte, 32))),
	}}}
	reply := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(v)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) { reply(w, jwks) })
	mux.HandleFunc("POST /token", func(w http.ResponseWriter, r *http.Request) {
		subject := r.URL.Query().Get("sub")
		if subject == "" {
			http.Error(w, "sub is required", http.StatusBadRequest)
			return
		}
		now := time.Now()
		token := jwt.NewWithClaims(jwt.SigningMethodES256, jwt.MapClaims{
			"iss": issuer, "aud": audience, "sub": subject, "scope": r.URL.Query().Get("scope"),
			"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(15 * time.Minute).Unix(),
		})
		token.Header["kid"] = kid
		signed, err := token.SignedString(key)
		if err != nil {
			http.Error(w, "signing failed", http.StatusInternalServerError)
			return
		}
		reply(w, map[string]any{"access_token": signed, "token_type": "Bearer", "expires_in": 900})
	})
	return mux, nil
}

func checkLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return fmt.Errorf("the development issuer only listens on a loopback IP, not %q", host)
	}
	return nil
}

func main() {
	addr := flag.String("listen", "127.0.0.1:18081", "loopback listen address")
	issuer := flag.String("issuer", "http://127.0.0.1:18081", "iss claim")
	audience := flag.String("audience", "gatekeep-lab", "aud claim")
	flag.Parse()
	if err := checkLoopback(*addr); err != nil {
		log.Fatal(err)
	}
	h, err := handler(*issuer, *audience)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("DEVELOPMENT ONLY token issuer on http://%s", *addr)
	s := &http.Server{Addr: *addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServe())
}
