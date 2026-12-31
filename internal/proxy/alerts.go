package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
)

const (
	alertQuiet = 10 * time.Minute // repeats within this only raise the count
	alertsKept = 200
)

// Alert is something a person should look at.
type Alert struct {
	Time      time.Time `json:"time"`
	Last      time.Time `json:"last"`
	Severity  string    `json:"severity"`
	Kind      string    `json:"kind"`
	Source    string    `json:"source"`
	Route     string    `json:"route,omitempty"`
	Message   string    `json:"message"`
	Mitre     string    `json:"mitre,omitempty"`
	Count     int       `json:"count"`
	Simulated bool      `json:"simulated,omitempty"`
}

// alerts groups repeats, so that one attack sends one message.
type alerts struct {
	mu      sync.Mutex
	list    []*Alert
	webhook string
	least   int
	queue   chan Alert
	forward func(Alert)
	client  *http.Client
	path    string
}

func newAlerts(c config.Alerts, forward func(Alert)) *alerts {
	return &alerts{webhook: os.Getenv(c.WebhookURLEnv), least: config.Severities[c.MinSeverity], queue: make(chan Alert, 100), forward: forward, client: &http.Client{Timeout: 5 * time.Second}}
}

func (a *alerts) raise(x Alert) {
	x.Time = time.Now().UTC()
	x.Last, x.Count = x.Time, 1
	a.mu.Lock()
	for _, old := range a.list {
		if old.Kind == x.Kind && old.Source == x.Source && old.Route == x.Route && x.Time.Sub(old.Time) < alertQuiet {
			old.Count++
			old.Last = x.Time
			a.mu.Unlock()
			return
		}
	}
	if a.list = append(a.list, &x); len(a.list) > alertsKept {
		a.list = append([]*Alert(nil), a.list[len(a.list)-alertsKept:]...)
	}
	sent := x
	if a.path != "" {
		a.save(sent)
	}
	a.mu.Unlock()
	slog.Warn("alert", "kind", sent.Kind, "severity", sent.Severity, "source", sent.Source)
	if a.forward != nil {
		a.forward(sent)
	}
	// Demonstration traffic must not page anyone.
	if a.webhook == "" || sent.Simulated || config.Severities[sent.Severity] < a.least {
		return
	}
	select {
	case a.queue <- sent:
	default:
		slog.Error("alert queue full; message dropped")
	}
}

// load restores earlier alerts and stores new ones from now on.
func (a *alerts) load(path string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.path = path
	old := readLines[Alert](path)
	for _, x := range old[max(0, len(old)-alertsKept):] {
		a.list = append(a.list, &x)
	}
}

func (a *alerts) save(x Alert) {
	line, err := json.Marshal(x)
	if err != nil {
		return
	}
	f, err := openAppend(a.path)
	if err == nil {
		_, err = f.Write(append(line, '\n'))
		if closed := f.Close(); err == nil {
			err = closed
		}
	}
	if err != nil {
		slog.Error("alert not stored", "error", err)
	}
}

func (a *alerts) recent() []Alert {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]Alert, 0, len(a.list))
	for i := len(a.list) - 1; i >= 0; i-- {
		out = append(out, *a.list[i])
	}
	return out
}

// run delivers messages until stop closes. The URL is a secret, so errors that
// contain it are not logged.
func (a *alerts) run(stop <-chan struct{}) {
	for {
		select {
		case <-stop:
			return
		case x := <-a.queue:
			if !a.send(x) {
				time.Sleep(time.Second)
				if !a.send(x) {
					slog.Error("alert webhook failed", "kind", x.Kind)
				}
			}
		}
	}
}

func (a *alerts) send(x Alert) bool {
	text := fmt.Sprintf("[%s] GateKeep: %s (source %s)", strings.ToUpper(x.Severity), x.Message, x.Source)
	var payload any = x
	if u, err := url.Parse(a.webhook); err == nil {
		switch host := u.Hostname(); {
		case strings.HasSuffix(host, "slack.com"):
			payload = map[string]string{"text": text}
		case strings.HasSuffix(host, "discord.com"):
			payload = map[string]string{"content": text}
		}
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "POST", a.webhook, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := a.client.Do(req)
	if err != nil {
		return false
	}
	_ = res.Body.Close()
	return res.StatusCode < 300
}
