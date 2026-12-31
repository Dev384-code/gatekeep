package proxy

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/password"
)

const (
	maxPending  = 50
	maxAccounts = 1000
)

// account is a person who signed up. It grants nothing until an admin approves it.
type account struct {
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	PasswordHash string    `json:"password_hash"`
	Approved     bool      `json:"approved"`
	Created      time.Time `json:"created"`
}

type accounts struct {
	mu   sync.Mutex
	path string
	list []account
}

func (a *accounts) load(path string) error {
	a.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	// Refuse a damaged file: starting empty would overwrite it later.
	return json.Unmarshal(data, &a.list)
}

// update applies change to a copy and keeps it only once it is stored.
func (a *accounts) update(change func([]account) ([]account, error)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	next, err := change(slices.Clone(a.list))
	if err != nil {
		return err
	}
	if a.path != "" {
		data, err := json.MarshalIndent(next, "", "  ")
		if err != nil {
			return err
		}
		if err = os.WriteFile(a.path+".tmp", data, 0600); err != nil {
			return err
		}
		if err = os.Rename(a.path+".tmp", a.path); err != nil {
			return err
		}
	}
	a.list = next
	return nil
}

func (a *accounts) snapshot() []account {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.list)
}

func named(list []account, name string) int {
	return slices.IndexFunc(list, func(x account) bool { return x.Name == name })
}

// users returns everyone who may sign in. Configured users win a name clash.
func (g *Gateway) users() []config.AdminUser {
	users := slices.Clone(g.current.Load().config.Admin.Users)
	configured := len(users)
	for _, a := range g.accounts.snapshot() {
		clash := slices.ContainsFunc(users[:configured], func(u config.AdminUser) bool { return u.Name == a.Name })
		if a.Approved && !clash {
			users = append(users, config.AdminUser{Name: a.Name, Role: a.Role, PasswordHash: a.PasswordHash})
		}
	}
	return users
}

// allowCredentialAttempt throttles sign-in and sign-up together, because both
// hash passwords. On success the caller must call release.
func (g *Gateway) allowCredentialAttempt(w http.ResponseWriter, r *http.Request) (release func(), ok bool) {
	ip, _, _ := net.SplitHostPort(r.RemoteAddr)
	if ok, _, _ := g.sessions.logins.Allow(ip, 10, 0.2); !ok {
		w.Header().Set("Retry-After", "5")
		respond(w, 429, "")
		return nil, false
	}
	select {
	case g.sessions.verifying <- struct{}{}:
		return func() { <-g.sessions.verifying }, true
	case <-r.Context().Done():
		return nil, false
	}
}

var (
	errNameTaken = errors.New("name taken")
	errFull      = errors.New("too many accounts")
	errNoAccount = errors.New("no such account")
)

func (g *Gateway) signup(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !g.current.Load().config.Admin.Signup {
		respond(w, 403, "")
		return
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&input) != nil || !config.ValidName(input.Username) {
		respond(w, 400, "")
		return
	}
	release, ok := g.allowCredentialAttempt(w, r)
	if !ok {
		return
	}
	defer release()
	hash, err := password.Hash(input.Password)
	if err != nil {
		respond(w, 400, "")
		return
	}
	err = g.accounts.update(func(list []account) ([]account, error) {
		taken := slices.ContainsFunc(g.current.Load().config.Admin.Users, func(u config.AdminUser) bool { return u.Name == input.Username })
		if taken || named(list, input.Username) >= 0 {
			return nil, errNameTaken
		}
		pending := 0
		for _, a := range list {
			if !a.Approved {
				pending++
			}
		}
		if pending >= maxPending || len(list) >= maxAccounts {
			return nil, errFull
		}
		return append(list, account{Name: input.Username, Role: "viewer", PasswordHash: hash, Created: time.Now().UTC()}), nil
	})
	switch {
	case errors.Is(err, errNameTaken):
		respond(w, 409, "")
	case errors.Is(err, errFull):
		respond(w, 429, "")
	case err != nil:
		respond(w, 500, "")
	default:
		g.audit(input.Username, "signup", input.Username, nil, nil)
		w.WriteHeader(202)
		writeJSON(w, map[string]string{"status": "pending"})
	}
}

type person struct {
	Name     string     `json:"name"`
	Role     string     `json:"role"`
	Approved bool       `json:"approved"`
	Source   string     `json:"source"`
	Created  *time.Time `json:"created,omitempty"`
}

func (g *Gateway) listUsers(w http.ResponseWriter, _ *http.Request) {
	people := []person{}
	for _, u := range g.current.Load().config.Admin.Users {
		people = append(people, person{Name: u.Name, Role: u.Role, Approved: true, Source: "configuration"})
	}
	for _, a := range g.accounts.snapshot() {
		people = append(people, person{a.Name, a.Role, a.Approved, "signup", &a.Created})
	}
	writeJSON(w, people)
}

// changeUser approves, re-roles or removes someone who signed up. Configured
// users can only be changed in the configuration file.
func (g *Gateway) changeUser(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name   string `json:"name"`
		Role   string `json:"role"`
		Remove bool   `json:"remove"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024)).Decode(&input) != nil || (!input.Remove && roleRank[input.Role] == 0) {
		respond(w, 400, "")
		return
	}
	type access struct {
		Role     string `json:"role"`
		Approved bool   `json:"approved"`
	}
	var before, after any
	action := "user_role"
	err := g.accounts.update(func(list []account) ([]account, error) {
		i := named(list, input.Name)
		if i < 0 {
			return nil, errNoAccount
		}
		before = access{list[i].Role, list[i].Approved}
		if input.Remove {
			action = "user_remove"
			return slices.Delete(list, i, i+1), nil
		}
		if !list[i].Approved {
			action = "user_approve"
		}
		list[i].Role, list[i].Approved = input.Role, true
		after = access{input.Role, true}
		return list, nil
	})
	switch {
	case errors.Is(err, errNoAccount):
		respond(w, 404, "")
	case err != nil:
		respond(w, 500, "")
	default:
		g.audit(actor(r), action, input.Name, before, after)
		writeJSON(w, map[string]bool{"ok": true})
	}
}
