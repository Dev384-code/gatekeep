package config

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/Dev384-code/gatekeep/internal/waf"
)

type Route struct {
	Name          string          `yaml:"name"`
	PathPrefix    string          `yaml:"path_prefix"`
	Upstream      string          `yaml:"upstream"`
	MaxBodyBytes  int64           `yaml:"max_body_bytes"`
	WAFMode       string          `yaml:"waf_mode"`
	WAFThreshold  int             `yaml:"waf_threshold"`
	WAFParanoia   int             `yaml:"waf_paranoia"`
	WAFExclusions []waf.Exclusion `yaml:"waf_exclusions"`
	// WAFOnError is closed, which refuses requests that cannot be inspected, or open.
	WAFOnError   string  `yaml:"waf_on_error"`
	Login        *Login  `yaml:"login"`
	RateCapacity int     `yaml:"rate_capacity"`
	RateRefill   float64 `yaml:"rate_refill"`
	Auth         string  `yaml:"auth"`
	// Scopes maps an HTTP method, or "*", to the scopes it requires.
	Scopes map[string][]string `yaml:"scopes"`
}
type Config struct {
	Listen      string `yaml:"listen"`
	AdminListen string `yaml:"admin_listen"`
	TLSCert     string `yaml:"tls_cert"`
	TLSKey      string `yaml:"tls_key"`
	// DataDir stores events and audit records; empty keeps them in memory.
	DataDir   string    `yaml:"data_dir"`
	Admin     Admin     `yaml:"admin"`
	Detection Detection `yaml:"detection"`
	Auth      Auth      `yaml:"auth"`
	Access    Access    `yaml:"access"`
	Platform  `yaml:",inline"`
	Routes    []Route `yaml:"routes"`
}

func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	d := yaml.NewDecoder(f)
	d.KnownFields(true)
	var c Config
	if err = d.Decode(&c); err != nil {
		return nil, err
	}
	var extra any
	if err = d.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected a single YAML document")
	}
	if err = c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}
func (c *Config) Validate() error {
	for _, addr := range []string{c.Listen, c.AdminListen} {
		if _, _, err := net.SplitHostPort(addr); err != nil {
			return fmt.Errorf("invalid listen address: %w", err)
		}
	}
	if c.Listen == c.AdminListen {
		return fmt.Errorf("gateway and admin addresses must differ")
	}
	if (c.TLSCert == "") != (c.TLSKey == "") {
		return fmt.Errorf("TLS cert and key must be configured together")
	}
	if len(c.Routes) == 0 {
		return fmt.Errorf("at least one route required")
	}
	for _, validate := range []func() error{c.Auth.validate, c.Admin.validate, c.Detection.validate, c.Access.validate, c.Platform.validate} {
		if err := validate(); err != nil {
			return err
		}
	}
	names := map[string]bool{}
	prefixes := map[string]bool{}
	for i := range c.Routes {
		r := &c.Routes[i]
		u, err := url.Parse(r.Upstream)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return fmt.Errorf("route %q: invalid upstream", r.Name)
		}
		if r.Name == "" || names[r.Name] || prefixes[r.PathPrefix] || !strings.HasPrefix(r.PathPrefix, "/") {
			return fmt.Errorf("route %q: duplicate or invalid route", r.Name)
		}
		names[r.Name] = true
		if err := r.validateAuth(&c.Auth); err != nil {
			return err
		}
		if err := r.validateExclusions(); err != nil {
			return err
		}
		if r.WAFMode == "" {
			r.WAFMode = "block"
		}
		if r.WAFMode != "block" && r.WAFMode != "detect" && r.WAFMode != "off" {
			return fmt.Errorf("invalid WAF mode")
		}
		if r.WAFOnError == "" {
			r.WAFOnError = "closed"
		}
		if r.WAFOnError != "closed" && r.WAFOnError != "open" {
			return fmt.Errorf("route %q: waf_on_error must be closed or open", r.Name)
		}
		if err := r.validateLogin(); err != nil {
			return err
		}
		if r.WAFThreshold == 0 {
			r.WAFThreshold = 5
		}
		if r.WAFThreshold < 1 || r.WAFThreshold > 100 {
			return fmt.Errorf("invalid WAF threshold")
		}
		if r.WAFParanoia == 0 {
			r.WAFParanoia = 1
		}
		if r.WAFParanoia < 1 || r.WAFParanoia > 3 {
			return fmt.Errorf("route %q: waf_paranoia must be 1, 2 or 3", r.Name)
		}
		if r.RateCapacity == 0 {
			r.RateCapacity = 120
		}
		if r.RateRefill == 0 {
			r.RateRefill = 20
		}
		if r.RateCapacity < 1 || r.RateCapacity > 10000 || r.RateRefill <= 0 || r.RateRefill > 10000 {
			return fmt.Errorf("invalid rate limit")
		}
		prefixes[r.PathPrefix] = true
		if r.MaxBodyBytes == 0 {
			r.MaxBodyBytes = 1048576
		}
		if r.MaxBodyBytes < 1 || r.MaxBodyBytes > 16777216 {
			return fmt.Errorf("route %q: body limit must be 1..16777216", r.Name)
		}
	}
	return nil
}
