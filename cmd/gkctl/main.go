// Command gkctl manages a running gateway through its admin API.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/proxy"
)

const usage = `Usage: gkctl [-admin URL] COMMAND

  check FILE             validate a configuration file; needs no gateway
  status                 totals since the gateway started
  events [KEY=VALUE...]  search events: from, to, source, user, rule, action, q, limit
  alerts                 recent alerts
  rules                  list rules
  rules on|off ID        turn a rule on or off
  test PAYLOAD           show which rules a payload trips
  bans                   list bans
  bans add IP [MINUTES]  ban an address, for 15 minutes unless given
  bans remove IP         lift a ban
  reload                 apply the configuration file

All but check sign in with GATEKEEP_USER and GATEKEEP_PASSWORD from the environment.
`

var errUsage = errors.New("unknown command; run gkctl without arguments for help")

type client struct {
	base, csrf string
	http       *http.Client
}

func (c *client) call(method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, c.base+"/api/v1/"+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GateKeep-Local", "1")
	req.Header.Set("X-CSRF-Token", c.csrf)
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		var problem struct{ Detail string }
		_ = json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&problem)
		return fmt.Errorf("%s %s: %s %s", method, path, res.Status, problem.Detail)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(res.Body).Decode(out)
}

func dial(base, user, password string) (*client, error) {
	u, err := url.Parse(base)
	if err != nil || u.Host == "" {
		return nil, errors.New("the admin address must be a URL")
	}
	// The password would cross the network in the clear.
	if h := u.Hostname(); u.Scheme != "https" && h != "127.0.0.1" && h != "::1" && h != "localhost" {
		return nil, errors.New("use https for an admin address that is not on this computer")
	}
	if user == "" || password == "" {
		return nil, errors.New("set GATEKEEP_USER and GATEKEEP_PASSWORD")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, err
	}
	c := &client{base: strings.TrimRight(base, "/"), http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}
	var session struct{ CSRF string }
	if err := c.call("POST", "login", map[string]string{"username": user, "password": password}, &session); err != nil {
		return nil, err
	}
	c.csrf = session.CSRF
	return c, nil
}

// table prints chosen keys of JSON objects.
func table(w io.Writer, rows []map[string]any, keys ...string) error {
	t := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(t, strings.ToUpper(strings.Join(keys, "\t")))
	for _, r := range rows {
		var cells []string
		for _, k := range keys {
			// Quoting anything unusual keeps logged requests from controlling the terminal.
			cell := fmt.Sprint(r[k])
			if q := fmt.Sprintf("%q", cell); r[k] == nil {
				cell = "-"
			} else if q != `"`+cell+`"` {
				cell = q
			}
			cells = append(cells, cell)
		}
		fmt.Fprintln(t, strings.Join(cells, "\t"))
	}
	return t.Flush()
}

func run(c *client, args []string, w io.Writer) error {
	var rows []map[string]any
	arg := func(i int) string {
		if i < len(args) {
			return args[i]
		}
		return ""
	}
	done := func(err error) error {
		if err == nil {
			fmt.Fprintln(w, "done")
		}
		return err
	}
	switch command := arg(0) + " " + arg(1); {
	case arg(0) == "status" && len(args) == 1:
		var stats map[string]any
		if err := c.call("GET", "stats/summary", nil, &stats); err != nil {
			return err
		}
		return table(w, []map[string]any{stats}, "requests", "blocked", "denied", "throttled", "p50", "p95", "p99")
	case arg(0) == "events":
		q := url.Values{}
		for _, a := range args[1:] {
			k, v, ok := strings.Cut(a, "=")
			if !ok {
				return errUsage
			}
			q.Set(k, v)
		}
		var page struct{ Events []map[string]any }
		if err := c.call("GET", "events/search?"+q.Encode(), nil, &page); err != nil {
			return err
		}
		return table(w, page.Events, "time", "source", "method", "path", "action", "status", "score")
	case arg(0) == "alerts" && len(args) == 1:
		if err := c.call("GET", "alerts", nil, &rows); err != nil {
			return err
		}
		return table(w, rows, "time", "severity", "kind", "source", "count", "message")
	case arg(0) == "rules" && len(args) == 1:
		if err := c.call("GET", "rules", nil, &rows); err != nil {
			return err
		}
		return table(w, rows, "id", "enabled", "severity", "paranoia", "name")
	case (command == "rules on" || command == "rules off") && len(args) == 3:
		return done(c.call("PUT", "rules/"+url.PathEscape(args[2]), map[string]bool{"enabled": args[1] == "on"}, nil))
	case arg(0) == "test" && len(args) == 2:
		var result struct {
			Score   int
			Blocked bool
			Matches []map[string]any
		}
		if err := c.call("POST", "rules/test", map[string]string{"payload": args[1]}, &result); err != nil {
			return err
		}
		fmt.Fprintf(w, "score %d, blocked %t\n", result.Score, result.Blocked)
		return table(w, result.Matches, "rule_id", "score", "name")
	case arg(0) == "bans" && len(args) == 1:
		if err := c.call("GET", "bans", nil, &rows); err != nil {
			return err
		}
		return table(w, rows, "ip", "until", "reason")
	case command == "bans add" && (len(args) == 3 || len(args) == 4):
		ban := map[string]any{"ip": args[2]}
		if len(args) == 4 {
			ban["minutes"] = json.Number(args[3])
		}
		return done(c.call("POST", "bans", ban, nil))
	case command == "bans remove" && len(args) == 3:
		return done(c.call("DELETE", "bans/"+url.PathEscape(args[2]), nil, nil))
	case arg(0) == "reload" && len(args) == 1:
		return done(c.call("POST", "config/reload", struct{}{}, nil))
	}
	return errUsage
}

func check(path string) error {
	c, err := config.Load(path)
	if err != nil {
		return err
	}
	// Only the routes are built: a check must not open files that a running
	// gateway is using, or connect to anything.
	c.DataDir, c.Platform = "", config.Platform{}
	_, err = proxy.New(c)
	return err
}

func main() {
	admin := flag.String("admin", "http://127.0.0.1:9090", "admin address")
	flag.Usage = func() { fmt.Fprint(os.Stderr, usage) }
	flag.Parse()
	args := flag.Args()
	if len(args) == 0 {
		flag.Usage()
		os.Exit(2)
	}
	var err error
	if args[0] == "check" && len(args) == 2 {
		if err = check(args[1]); err == nil {
			fmt.Println("valid")
		}
	} else {
		var c *client
		if c, err = dial(*admin, os.Getenv("GATEKEEP_USER"), os.Getenv("GATEKEEP_PASSWORD")); err == nil {
			err = run(c, args, os.Stdout)
			_ = c.call("POST", "logout", struct{}{}, nil)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "gkctl:", err)
		os.Exit(1)
	}
}
