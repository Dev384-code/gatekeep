package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
)

// AuditRecord describes one administrative or automatic change.
type AuditRecord struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Source string    `json:"source,omitempty"`
	Action string    `json:"action"`
	Target string    `json:"target"`
	Before any       `json:"before,omitempty"`
	After  any       `json:"after,omitempty"`
}

func (g *Gateway) audit(actor, action, target string, before, after any) {
	g.auditFrom("", actor, action, target, before, after)
}

// auditFrom also records the address a change came from.
func (g *Gateway) auditFrom(source, actor, action, target string, before, after any) {
	r := AuditRecord{time.Now().UTC(), actor, source, action, target, before, after}
	g.auditMu.Lock()
	defer g.auditMu.Unlock()
	g.audits = append(g.audits, r)
	if len(g.audits) > 500 {
		g.audits = slices.Clone(g.audits[len(g.audits)-500:])
	}
	if g.auditPath == "" {
		return
	}
	line, err := json.Marshal(r)
	if err == nil {
		f, openErr := openAppend(g.auditPath)
		if err = openErr; err == nil {
			_, err = f.Write(append(line, '\n'))
			if e := f.Close(); err == nil {
				err = e
			}
		}
	}
	if err != nil {
		slog.Error("audit write failed", "action", action, "error", err)
	}
}

type policy struct {
	Mode      string `json:"mode"`
	Threshold int    `json:"threshold"`
}

// setPolicy changes a route's WAF policy until the next restart or file reload.
func (g *Gateway) setPolicy(actor, name string, p policy) error {
	g.reloadMu.Lock()
	defer g.reloadMu.Unlock()
	c := g.current.Load().config
	c.Routes = slices.Clone(c.Routes)
	i := slices.IndexFunc(c.Routes, func(r config.Route) bool { return r.Name == name })
	if i < 0 || p.Mode == "" || p.Threshold == 0 {
		return fmt.Errorf("unknown route or incomplete policy")
	}
	before := policy{c.Routes[i].WAFMode, c.Routes[i].WAFThreshold}
	c.Routes[i].WAFMode, c.Routes[i].WAFThreshold = p.Mode, p.Threshold
	if err := g.reload(&c); err != nil {
		return err
	}
	g.audit(actor, "route_policy", name, before, p)
	return nil
}

// openStorage loads history and starts persisting events and audit records.
func (g *Gateway) openStorage(c *config.Config) error {
	dir := c.DataDir
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	if err := g.accounts.load(filepath.Join(dir, "accounts.json")); err != nil {
		return fmt.Errorf("accounts.json: %w", err)
	}
	if err := g.loadRules(filepath.Join(dir, "rules.json")); err != nil {
		return fmt.Errorf("rules.json: %w", err)
	}
	if err := g.iocs.load(filepath.Join(dir, "iocs.json")); err != nil {
		return fmt.Errorf("iocs.json: %w", err)
	}
	var db database
	if name := c.Postgres.URLEnv; name != "" {
		p, err := openPostgres(context.Background(), os.Getenv(name))
		if err != nil {
			return err
		}
		db = p
	}
	j, recent, err := openJournalWith(dir, db, time.Duration(c.Postgres.RetentionDays)*24*time.Hour)
	if err != nil {
		return err
	}
	g.state.journal = j
	path := filepath.Join(dir, "totals.json")
	g.state.all = loadTotals(path, j.path)
	g.totalsDone = make(chan struct{})
	go g.keepTotals(path, totals{}, g.closed)
	g.state.events = append(g.state.events, recent...)
	g.auditPath = filepath.Join(dir, "audit.jsonl")
	g.audits = readLines[AuditRecord](g.auditPath)
	if len(g.audits) > 500 {
		g.audits = g.audits[len(g.audits)-500:]
	}
	return nil
}

// StopStreams ends live admin streams so that server shutdown can complete.
func (g *Gateway) StopStreams() { g.stopOnce.Do(func() { close(g.stopped) }) }

// Close flushes stored events. Call it once, after the servers have stopped.
func (g *Gateway) Close() {
	g.StopStreams()
	close(g.closed)
	for _, f := range g.forwarders {
		<-f.done
	}
	if g.totalsDone != nil {
		<-g.totalsDone
	}
	if g.state.journal != nil {
		g.state.journal.close()
	}
	g.store.Close()
}
