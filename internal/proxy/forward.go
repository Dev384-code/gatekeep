package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync/atomic"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
)

// ecs renders an event with Elastic Common Schema field names.
func ecs(e Event) map[string]any {
	kind := "allowed"
	if e.Status >= 400 && e.Action != "allow" && e.Action != "waf_detect" {
		kind = "denied"
	}
	out := map[string]any{
		"@timestamp": e.Time.Format(time.RFC3339Nano),
		"request_id": e.RequestID,
		"event":      map[string]any{"id": e.RequestID, "kind": "event", "category": []string{"web"}, "action": e.Action, "type": []string{kind}, "duration": int64(e.Duration * 1e6)},
		"source":     map[string]any{"ip": e.Source},
		"http":       map[string]any{"request": map[string]any{"method": e.Method}, "response": map[string]any{"status_code": e.Status}},
		"url":        map[string]any{"path": e.Path},
		"observer":   map[string]any{"product": "gatekeep", "type": "waf"},
	}
	if e.Principal != "" {
		out["user"] = map[string]any{"id": e.Principal}
	}
	if e.UserAgent != "" {
		out["user_agent"] = map[string]any{"original": e.UserAgent}
	}
	if e.Indicator != "" {
		out["labels"] = map[string]any{"indicator": e.Indicator}
	}
	own := map[string]any{"route": e.Route, "mode": e.Mode, "score": e.Score}
	if e.Simulated {
		own["simulated"] = true
	}
	if len(e.Matches) > 0 {
		m := e.Matches[0]
		out["rule"] = map[string]any{"id": m.RuleID, "name": m.Name, "category": m.Category}
		out["threat"] = map[string]any{"technique": map[string]any{"id": m.Mitre}}
		own["match"] = map[string]any{"field": m.Field, "excerpt": m.Excerpt}
		ids := []string{}
		for _, m := range e.Matches {
			ids = append(ids, m.RuleID)
		}
		own["rules"] = ids
	}
	out["gatekeep"] = own
	return out
}

func ecsAlert(a Alert) map[string]any {
	return map[string]any{
		"@timestamp": a.Time.Format(time.RFC3339Nano),
		"event":      map[string]any{"kind": "alert", "action": a.Kind, "type": []string{"info"}},
		"source":     map[string]any{"ip": a.Source},
		"message":    a.Message,
		"threat":     map[string]any{"technique": map[string]any{"id": a.Mitre}},
		"observer":   map[string]any{"product": "gatekeep", "type": "waf"},
		"gatekeep":   map[string]any{"severity": a.Severity, "route": a.Route, "simulated": a.Simulated},
	}
}

// forwarder sends events to one SIEM. It never delays requests: when the
// destination is down and the queue is full, events are dropped and counted.
type forwarder struct {
	name    string
	queue   chan []byte
	dropped atomic.Uint64
	deliver func([][]byte) error
	done    chan struct{}
}

func newForwarders(c config.Forward) []*forwarder {
	var out []*forwarder
	if c.Syslog != "" {
		out = append(out, &forwarder{name: "syslog", queue: make(chan []byte, 10000), done: make(chan struct{}), deliver: syslog(c.Syslog)})
	}
	if c.Splunk.URL != "" {
		out = append(out, &forwarder{name: "splunk", queue: make(chan []byte, 10000), done: make(chan struct{}), deliver: splunk(c.Splunk.URL, os.Getenv(c.Splunk.TokenEnv))})
	}
	return out
}

func (f *forwarder) add(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	select {
	case f.queue <- data:
	default:
		f.dropped.Add(1)
	}
}

func (f *forwarder) run(stop <-chan struct{}) {
	defer close(f.done)
	for {
		var batch [][]byte
		select {
		case <-stop:
			for len(f.queue) > 0 {
				batch = append(batch, <-f.queue)
			}
			if len(batch) > 0 && f.deliver(batch) != nil {
				slog.Error("last events not forwarded", "to", f.name, "count", len(batch))
			}
			return
		case x := <-f.queue:
			batch = append(batch, x)
		}
		for len(batch) < 200 && len(f.queue) > 0 {
			batch = append(batch, <-f.queue)
		}
		wait := time.Second
		for warned := false; ; {
			err := f.deliver(batch)
			if err == nil {
				if warned {
					slog.Info("event forwarding recovered", "to", f.name)
				}
				break
			}
			if !warned {
				slog.Error("event forwarding failed; retrying", "to", f.name, "error", err)
				warned = true
			}
			select {
			case <-stop:
				return
			case <-time.After(wait):
			}
			wait = min(2*wait, 30*time.Second)
		}
	}
}

// syslog writes one RFC 5424 line per event over a kept TCP connection.
func syslog(address string) func([][]byte) error {
	host, _ := os.Hostname()
	if host == "" {
		host = "-"
	}
	var conn net.Conn
	return func(batch [][]byte) (err error) {
		if conn == nil {
			if conn, err = net.DialTimeout("tcp", address, 3*time.Second); err != nil {
				conn = nil
				return err
			}
		}
		var b bytes.Buffer
		for _, x := range batch {
			fmt.Fprintf(&b, "<134>1 %s %s gatekeep - - - %s\n", time.Now().UTC().Format(time.RFC3339), host, x)
		}
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err = conn.Write(b.Bytes()); err != nil {
			_ = conn.Close()
			conn = nil
		}
		return err
	}
}

// splunk posts events to an HTTP Event Collector.
func splunk(url, token string) func([][]byte) error {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return func(batch [][]byte) error {
		var b bytes.Buffer
		for _, x := range batch {
			fmt.Fprintf(&b, `{"sourcetype":"gatekeep","event":%s}`, x)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", url, &b)
		if err != nil {
			return errors.New("invalid address")
		}
		req.Header.Set("Authorization", "Splunk "+token)
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			return err
		}
		_ = res.Body.Close()
		if res.StatusCode >= 300 {
			return fmt.Errorf("status %d", res.StatusCode)
		}
		return nil
	}
}
