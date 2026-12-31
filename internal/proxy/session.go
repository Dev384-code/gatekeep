package proxy

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/password"
	"github.com/Dev384-code/gatekeep/internal/ratelimit"
)

const (
	sessionCookie  = "gatekeep_session"
	sessionIdle    = 30 * time.Minute
	sessionMaximum = 8 * time.Hour
	maxSessions    = 1000
)

type session struct {
	user     string
	hash     string // password hash at login; a password change ends the session
	csrf     string
	created  time.Time
	lastUsed time.Time
}

// sessions keeps only a digest of each token.
type sessions struct {
	mu     sync.Mutex
	active map[[32]byte]*session
	logins *ratelimit.Limiter
	// verifying bounds concurrent password hashing, which is deliberately slow.
	verifying chan struct{}
}

func newSessions() *sessions {
	return &sessions{active: map[[32]byte]*session{}, logins: ratelimit.New(), verifying: make(chan struct{}, 2)}
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	_, err := rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b), err
}

func (s *sessions) create(u config.AdminUser) (token string, created session, err error) {
	if token, err = randomToken(); err != nil {
		return "", session{}, err
	}
	csrf, err := randomToken()
	if err != nil {
		return "", session{}, err
	}
	now := time.Now()
	n := &session{user: u.Name, hash: u.PasswordHash, csrf: csrf, created: now, lastUsed: now}
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.active) >= maxSessions {
		var oldest [32]byte
		at := now
		for k, x := range s.active {
			if !x.lastUsed.After(at) {
				oldest, at = k, x.lastUsed
			}
		}
		delete(s.active, oldest)
	}
	s.active[sha256.Sum256([]byte(token))] = n
	return token, *n, nil
}

// find returns the session and its account as currently configured, so role
// changes and removals apply immediately.
func (s *sessions) find(r *http.Request, users []config.AdminUser) (session, config.AdminUser, bool) {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return session{}, config.AdminUser{}, false
	}
	key := sha256.Sum256([]byte(c.Value))
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.active[key]
	if x == nil {
		return session{}, config.AdminUser{}, false
	}
	if now.Sub(x.lastUsed) <= sessionIdle && now.Sub(x.created) <= sessionMaximum {
		for _, u := range users {
			if u.Name == x.user && u.PasswordHash == x.hash {
				x.lastUsed = now
				return *x, u, true
			}
		}
	}
	delete(s.active, key)
	return session{}, config.AdminUser{}, false
}

func (s *sessions) remove(r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil {
		s.mu.Lock()
		delete(s.active, sha256.Sum256([]byte(c.Value)))
		s.mu.Unlock()
	}
}

func setCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	// Secure is set with TLS. nosemgrep: go.lang.security.audit.net.cookie-missing-secure.cookie-missing-secure
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode}) // #nosec G124 -- Secure is set with TLS; without it the listener is loopback only
}

func (g *Gateway) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input) != nil {
		respond(w, 400, "")
		return
	}
	users := g.users()
	if len(users) == 0 {
		respond(w, 503, "")
		return
	}
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	release, ok := g.allowCredentialAttempt(w, r)
	if !ok {
		return
	}
	defer release()
	var user config.AdminUser
	pending := false
	list := g.accounts.snapshot()
	if i := named(list, input.Username); i >= 0 && !list[i].Approved {
		user, pending = config.AdminUser{Name: list[i].Name, PasswordHash: list[i].PasswordHash}, true
	}
	for _, u := range users {
		if u.Name == input.Username {
			user, pending = u, false
		}
	}
	if !password.Verify(user.PasswordHash, input.Password) {
		// Only known names are recorded: people type passwords into this field.
		name := user.Name
		if name == "" {
			name = "unknown"
		}
		g.audit(name, "login_failed", ip, nil, nil)
		respond(w, 401, "")
		return
	}
	// Only someone who knows the password learns that the account is waiting.
	if pending {
		respond(w, 403, "")
		return
	}
	token, created, err := g.sessions.create(user)
	if err != nil {
		respond(w, 503, "")
		return
	}
	g.audit(user.Name, "login", ip, nil, nil)
	setCookie(w, r, token, int(sessionMaximum.Seconds()))
	writeJSON(w, map[string]string{"user": user.Name, "role": user.Role, "csrf": created.csrf})
}

// isAsset reports whether path is a file of the dashboard, which holds no data.
func isAsset(path string) bool {
	info, err := fs.Stat(dashboard, "dashboard"+path)
	return err == nil && !info.IsDir()
}

var roleRank = map[string]int{"viewer": 1, "analyst": 2, "admin": 3}

// requiredRole returns "" for public paths. Anything unlisted needs a session,
// and any unlisted mutation needs an admin.
func requiredRole(method, path string) string {
	if (method == http.MethodGet || method == http.MethodHead) && isAsset(path) {
		return ""
	}
	switch path {
	case "/healthz", "/readyz", "/metrics", "/", "/api/v1/login", "/api/v1/signup", "/api/v1/signup/status":
		return ""
	case "/api/v1/audit", "/api/v1/users":
		return "admin"
	case "/api/v1/logout":
		return "viewer"
	}
	if strings.HasPrefix(path, "/debug/") {
		return "admin"
	}
	if path == "/api/v1/iocs/export" {
		return "analyst"
	}
	if method == http.MethodDelete && strings.HasPrefix(path, "/api/v1/bans/") {
		return "analyst"
	}
	if method == http.MethodGet || method == http.MethodHead {
		return "viewer"
	}
	switch path {
	case "/api/v1/rules/test", "/api/v1/demo", "/api/v1/bans", "/api/v1/iocs":
		return "analyst"
	}
	return "admin"
}

// authorize enforces sessions, roles and CSRF tokens; it responds on failure.
func (g *Gateway) authorize(w http.ResponseWriter, r *http.Request) (session, config.AdminUser, bool) {
	need := requiredRole(r.Method, r.URL.Path)
	if need == "" {
		return session{}, config.AdminUser{}, true
	}
	users := g.users()
	if len(users) == 0 {
		respond(w, 503, "")
		return session{}, config.AdminUser{}, false
	}
	s, u, ok := g.sessions.find(r, users)
	if !ok {
		respond(w, 401, "")
		return s, u, false
	}
	mutation := r.Method != http.MethodGet && r.Method != http.MethodHead
	if roleRank[u.Role] < roleRank[need] || (mutation && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) != 1) {
		respond(w, 403, "")
		return s, u, false
	}
	return s, u, true
}

// stripSessionCookie keeps the admin session from reaching upstreams: browsers
// share cookies between ports of one host.
func stripSessionCookie(h http.Header) {
	var kept []string
	for _, line := range h.Values("Cookie") {
		for _, part := range strings.Split(line, ";") {
			part = strings.TrimSpace(part)
			if name, _, _ := strings.Cut(part, "="); part != "" && strings.TrimSpace(name) != sessionCookie {
				kept = append(kept, part)
			}
		}
	}
	h.Del("Cookie")
	if len(kept) > 0 {
		h.Set("Cookie", strings.Join(kept, "; "))
	}
}
