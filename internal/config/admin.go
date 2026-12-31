package config

import (
	"fmt"

	"github.com/Dev384-code/gatekeep/internal/password"
	"github.com/Dev384-code/gatekeep/internal/waf"
)

// Admin lists the accounts that may use the admin API. With none configured
// the API is closed, not open.
type Admin struct {
	Users []AdminUser `yaml:"users"`
	// Signup lets people request an account, which an admin must approve.
	Signup bool `yaml:"signup"`
	// Hosts are names, besides loopback ones, under which the admin port may be
	// reached. Checking them stops DNS rebinding.
	Hosts []string `yaml:"hosts"`
}
type AdminUser struct {
	Name         string `yaml:"name"`
	Role         string `yaml:"role"`
	PasswordHash string `yaml:"password_hash"`
}

// Detection sets how much suspicious behavior from one IP, within one window,
// triggers an alert and, in the mode ban, an automatic ban.
type Detection struct {
	Mode          string `yaml:"mode"`
	WindowSeconds int    `yaml:"window_seconds"`
	AuthFailures  int    `yaml:"auth_failures"`
	NotFound      int    `yaml:"not_found"`
	WAFBlocks     int    `yaml:"waf_blocks"`
}

// ValidName reports whether s is acceptable as a user name.
func ValidName(s string) bool { return keyIDPattern.MatchString(s) }

func (a *Admin) validate() error {
	seen := map[string]bool{}
	for _, u := range a.Users {
		if !keyIDPattern.MatchString(u.Name) || seen[u.Name] {
			return fmt.Errorf("admin user %q: duplicate or invalid name", u.Name)
		}
		if u.Role != "viewer" && u.Role != "analyst" && u.Role != "admin" {
			return fmt.Errorf("admin user %q: role must be viewer, analyst or admin", u.Name)
		}
		if !password.Valid(u.PasswordHash) {
			return fmt.Errorf("admin user %q: password_hash must come from -hash-password", u.Name)
		}
		seen[u.Name] = true
	}
	return nil
}

func (d *Detection) validate() error {
	if d.Mode == "" {
		d.Mode = "ban"
	}
	if d.Mode != "ban" && d.Mode != "alert" && d.Mode != "off" {
		return fmt.Errorf("detection mode must be ban, alert or off")
	}
	for _, f := range []struct {
		value    *int
		fallback int
	}{{&d.WindowSeconds, 60}, {&d.AuthFailures, 10}, {&d.NotFound, 30}, {&d.WAFBlocks, 10}} {
		if *f.value == 0 {
			*f.value = f.fallback
		}
		if *f.value < 1 || *f.value > 1000 {
			return fmt.Errorf("detection values must be 1..1000")
		}
	}
	return nil
}

func (r *Route) validateExclusions() error {
	for _, e := range r.WAFExclusions {
		if !waf.Known(e.Rule) {
			return fmt.Errorf("route %q: exclusion names unknown rule %q", r.Name, e.Rule)
		}
	}
	return nil
}
