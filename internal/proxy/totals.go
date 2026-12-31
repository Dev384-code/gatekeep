package proxy

import (
	"encoding/json"
	"log/slog"
	"os"
	"strconv"
	"time"
)

// totals counts decisions since the first recorded one. Unlike the metrics,
// which begin again with the process, they survive restarts.
type totals struct {
	Requests  uint64    `json:"requests"`
	Blocked   uint64    `json:"blocked"`
	Denied    uint64    `json:"denied"`
	Throttled uint64    `json:"throttled"`
	Since     time.Time `json:"since"`
}

const totalsEvery = time.Second

func (t *totals) add(e Event) {
	if t.Requests == 0 {
		t.Since = e.Time
	}
	t.Requests++
	switch e.Action {
	case "waf_block", "ban_block", "ioc_block", "deny_list":
		t.Blocked++
	case "auth_deny", "scope_deny", "auth_unavailable":
		t.Denied++
	}
	if e.Status == 429 {
		t.Throttled++
	}
}

// loadTotals reads the saved totals. Without any, it counts the stored events.
func loadTotals(path, events string) totals {
	var t totals
	data, err := os.ReadFile(path)
	if err == nil {
		if err = json.Unmarshal(data, &t); err == nil {
			return t
		}
		slog.Error("saved totals unreadable; counting stored events", "error", err)
		t = totals{}
	}
	for i := journalBackups; i >= 0; i-- {
		name := events
		if i > 0 {
			name += "." + strconv.Itoa(i)
		}
		for _, e := range readLines[Event](name) {
			t.add(e)
		}
	}
	return t
}

// keepTotals saves the totals when they change, until stop closes.
func (g *Gateway) keepTotals(path string, saved totals, stop <-chan struct{}) {
	defer close(g.totalsDone)
	ticker := time.NewTicker(totalsEvery)
	defer ticker.Stop()
	save := func() {
		g.state.mu.Lock()
		now := g.state.all
		g.state.mu.Unlock()
		if now == saved {
			return
		}
		data, err := json.Marshal(now)
		if err == nil {
			if err = os.WriteFile(path+".tmp", data, 0600); err == nil {
				err = os.Rename(path+".tmp", path)
			}
		}
		if err != nil {
			slog.Error("totals not saved", "error", err)
			return
		}
		saved = now
	}
	for {
		select {
		case <-ticker.C:
			save()
		case <-stop:
			save()
			return
		}
	}
}
