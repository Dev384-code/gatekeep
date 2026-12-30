package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"reflect"
	"strings"
)

// Platform holds the connections to other systems. They are set up once, so
// changing them needs a restart. Secrets are named by environment variable and
// never written in the file.
type Platform struct {
	Redis    Redis    `yaml:"redis"`
	Postgres Postgres `yaml:"postgres"`
	Alerts   Alerts   `yaml:"alerts"`
	Forward  Forward  `yaml:"forward"`
}

// Redis shares limits and bans between gateways.
type Redis struct {
	Address     string `yaml:"address"`
	PasswordEnv string `yaml:"password_env"`
}

// Postgres stores events. The connection URL comes from the environment.
type Postgres struct {
	URLEnv        string `yaml:"url_env"`
	RetentionDays int    `yaml:"retention_days"`
}

// Alerts sends alerts to a Slack, Discord or generic JSON webhook.
type Alerts struct {
	WebhookURLEnv string `yaml:"webhook_url_env"`
	MinSeverity   string `yaml:"min_severity"`
}

// Forward sends every event to a SIEM.
type Forward struct {
	// Syslog is a TCP address, as used by Wazuh.
	Syslog string `yaml:"syslog"`
	Splunk Splunk `yaml:"splunk"`
}

// Splunk is an HTTP Event Collector.
type Splunk struct {
	URL      string `yaml:"url"`
	TokenEnv string `yaml:"token_env"`
}

// Access lists addresses or CIDR ranges.
type Access struct {
	// Allow skips bans, limits and detection, but never the WAF or authentication.
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
	// TrustedProxies may name the client in X-Forwarded-For.
	TrustedProxies []string `yaml:"trusted_proxies"`

	allow, deny, proxies []netip.Prefix
}

// Login marks the sign-in endpoint of an API, for the credential detectors.
type Login struct {
	Path          string `yaml:"path"`
	UserField     string `yaml:"user_field"`
	Attempts      int    `yaml:"attempts"`
	WindowSeconds int    `yaml:"window_seconds"`
}

// Severities orders alert severities.
var Severities = map[string]int{"medium": 1, "high": 2, "critical": 3}

func requireEnv(name, purpose string) error {
	if name != "" && os.Getenv(name) == "" {
		return fmt.Errorf("%s: environment variable %s is not set", purpose, name)
	}
	return nil
}

func (p *Platform) validate() error {
	if p.Redis.Address != "" {
		if _, _, err := net.SplitHostPort(p.Redis.Address); err != nil {
			return fmt.Errorf("redis address: %w", err)
		}
	}
	if p.Postgres.RetentionDays == 0 {
		p.Postgres.RetentionDays = 30
	}
	if p.Postgres.RetentionDays < 1 || p.Postgres.RetentionDays > 3650 {
		return errors.New("postgres retention_days must be 1..3650")
	}
	if p.Alerts.MinSeverity == "" {
		p.Alerts.MinSeverity = "high"
	}
	if Severities[p.Alerts.MinSeverity] == 0 {
		return errors.New("alerts min_severity must be medium, high or critical")
	}
	if p.Forward.Syslog != "" {
		if _, _, err := net.SplitHostPort(p.Forward.Syslog); err != nil {
			return fmt.Errorf("syslog address: %w", err)
		}
	}
	if s := p.Forward.Splunk; s.URL != "" {
		if u, err := url.Parse(s.URL); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || s.TokenEnv == "" {
			return errors.New("splunk needs an http or https url and a token_env")
		}
	}
	for _, e := range [][2]string{{p.Redis.PasswordEnv, "redis"}, {p.Postgres.URLEnv, "postgres"}, {p.Alerts.WebhookURLEnv, "alerts"}, {p.Forward.Splunk.TokenEnv, "splunk"}} {
		if err := requireEnv(e[0], e[1]); err != nil {
			return err
		}
	}
	if name := p.Alerts.WebhookURLEnv; name != "" {
		if u, err := url.Parse(os.Getenv(name)); err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return errors.New("the alert webhook must be an http or https URL")
		}
	}
	return nil
}

func prefixes(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, err := netip.ParseAddr(s)
			if err != nil {
				return nil, fmt.Errorf("access: %q is not an IP address or CIDR range", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

func (a *Access) validate() (err error) {
	for _, l := range []struct {
		from []string
		to   *[]netip.Prefix
	}{{a.Allow, &a.allow}, {a.Deny, &a.deny}, {a.TrustedProxies, &a.proxies}} {
		if *l.to, err = prefixes(l.from); err != nil {
			return err
		}
	}
	return nil
}

func contains(list []netip.Prefix, ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	for _, p := range list {
		if p.Contains(a.Unmap().WithZone("")) {
			return true
		}
	}
	return false
}

// Allowed reports whether ip is on the allow list.
func (a *Access) Allowed(ip string) bool { return contains(a.allow, ip) }

// Denied reports whether ip is on the deny list.
func (a *Access) Denied(ip string) bool { return contains(a.deny, ip) }

// Client returns the address of the client, given the connected peer and the
// X-Forwarded-For values. Only trusted proxies are believed: reading from the
// right, the first address that is not one of them is the client.
func (a *Access) Client(peer string, forwarded []string) string {
	if ip, err := netip.ParseAddr(peer); err == nil {
		peer = ip.Unmap().WithZone("").String()
	}
	if !contains(a.proxies, peer) {
		return peer
	}
	hops := strings.Split(strings.Join(forwarded, ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		peer = ip.Unmap().WithZone("").String()
		if !contains(a.proxies, peer) {
			break
		}
	}
	return peer
}

func (r *Route) validateLogin() error {
	l := r.Login
	if l == nil {
		return nil
	}
	if !strings.HasPrefix(l.Path, r.PathPrefix) {
		return fmt.Errorf("route %q: login path must be inside the route", r.Name)
	}
	if l.UserField == "" {
		l.UserField = "username"
	}
	if l.Attempts == 0 {
		l.Attempts = 10
	}
	if l.WindowSeconds == 0 {
		l.WindowSeconds = 60
	}
	if l.Attempts < 1 || l.Attempts > 1000 || l.WindowSeconds < 1 || l.WindowSeconds > 3600 {
		return fmt.Errorf("route %q: login attempts must be 1..1000 and window_seconds 1..3600", r.Name)
	}
	return nil
}

// Compatible reports whether next can replace c without a restart.
func (c *Config) Compatible(next *Config) error {
	if next.Listen != c.Listen || next.AdminListen != c.AdminListen || next.TLSCert != c.TLSCert || next.TLSKey != c.TLSKey || next.DataDir != c.DataDir || !reflect.DeepEqual(next.Platform, c.Platform) {
		return errors.New("listener, TLS, data_dir, redis, postgres, alerts and forward changes require a restart")
	}
	return nil
}
