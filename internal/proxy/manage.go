package proxy

import (
	_ "embed"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/pprof" // #nosec G108 -- the default mux is never served; profiles need an admin session
	"os"
	"slices"

	"github.com/Dev384-code/gatekeep/internal/waf"
)

//go:embed openapi.yaml
var openAPI []byte

// loadRules applies the rule changes saved by an earlier run. A rule removed
// from the built-in packs since then must not stop the gateway from starting.
func (g *Gateway) loadRules(path string) error {
	g.rulesPath = path
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var c waf.Changes
	if err := json.Unmarshal(data, &c); err != nil {
		return err
	}
	c.Disabled = slices.DeleteFunc(c.Disabled, func(id string) bool {
		custom := slices.ContainsFunc(c.Custom, func(r waf.Rule) bool { return r.ID == id })
		if !custom && !waf.Known(id) {
			slog.Warn("saved change names an unknown rule", "rule", id)
			return true
		}
		return false
	})
	return g.applyRules(c, false)
}

// applyRules replaces the active rules once they are valid and saved.
func (g *Gateway) applyRules(c waf.Changes, save bool) error {
	e, err := waf.Changed(c)
	if err != nil {
		return err
	}
	if save && g.rulesPath != "" {
		data, err := json.MarshalIndent(c, "", "  ")
		if err != nil {
			return err
		}
		if err := os.WriteFile(g.rulesPath+".tmp", data, 0600); err != nil {
			return errStorage
		}
		if err := os.Rename(g.rulesPath+".tmp", g.rulesPath); err != nil {
			return errStorage
		}
	}
	g.changes = c
	g.rules.Store(e)
	return nil
}

var errStorage = errors.New("the change could not be saved")

// editRules applies one change and answers the request.
func (g *Gateway) editRules(w http.ResponseWriter, r *http.Request, action, id string, change func(*waf.Changes) (before, after any, err error)) {
	g.rulesMu.Lock()
	defer g.rulesMu.Unlock()
	next := waf.Changes{Disabled: slices.Clone(g.changes.Disabled), Custom: slices.Clone(g.changes.Custom)}
	before, after, err := change(&next)
	if err == nil {
		err = g.applyRules(next, true)
	}
	if err != nil {
		status := 400
		if errors.Is(err, errStorage) {
			status = 500
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(status), "detail": err.Error()})
		return
	}
	g.auditFrom(remote(r), actor(r), action, id, before, after)
	writeJSON(w, map[string]bool{"ok": true})
}

func (g *Gateway) adminRules(mux *http.ServeMux) {
	unknown := errors.New("unknown rule")
	mux.HandleFunc("GET /api/v1/rules", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, g.rules.Load().Rules()) })
	decode := func(w http.ResponseWriter, r *http.Request, v any) bool {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 32768))
		if d.Decode(v) != nil {
			respond(w, 400, "")
			return false
		}
		return true
	}
	mux.HandleFunc("POST /api/v1/rules", func(w http.ResponseWriter, r *http.Request) {
		var rule waf.Rule
		if !decode(w, r, &rule) {
			return
		}
		g.editRules(w, r, "rule_create", rule.ID, func(c *waf.Changes) (any, any, error) {
			c.Custom = append(c.Custom, rule)
			return nil, rule, nil
		})
	})
	// PUT turns any rule on or off; for a custom rule it can also replace it.
	mux.HandleFunc("PUT /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		var input struct {
			Enabled *bool     `json:"enabled"`
			Rule    *waf.Rule `json:"rule"`
		}
		if !decode(w, r, &input) {
			return
		}
		g.editRules(w, r, "rule_update", id, func(c *waf.Changes) (before, after any, err error) {
			old := g.rules.Load().Rule(id)
			if old == nil {
				return nil, nil, unknown
			}
			if input.Enabled == nil && input.Rule == nil {
				return nil, nil, errors.New("nothing to change")
			}
			was, now := map[string]any{"enabled": old.Enabled}, map[string]any{"enabled": old.Enabled}
			if input.Enabled != nil {
				c.Disabled = slices.DeleteFunc(c.Disabled, func(x string) bool { return x == id })
				if !*input.Enabled {
					c.Disabled = append(c.Disabled, id)
				}
				now["enabled"] = *input.Enabled
			}
			if input.Rule != nil {
				i := slices.IndexFunc(c.Custom, func(x waf.Rule) bool { return x.ID == id })
				if i < 0 || input.Rule.ID != id {
					return nil, nil, errors.New("only custom rules can be replaced, and the ID must stay the same")
				}
				was["rule"], now["rule"] = c.Custom[i], *input.Rule
				c.Custom[i] = *input.Rule
			}
			return was, now, nil
		})
	})
	mux.HandleFunc("DELETE /api/v1/rules/{id}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		g.editRules(w, r, "rule_delete", id, func(c *waf.Changes) (any, any, error) {
			i := slices.IndexFunc(c.Custom, func(x waf.Rule) bool { return x.ID == id })
			if i < 0 {
				return nil, nil, errors.New("only custom rules can be deleted; turn a built-in rule off instead")
			}
			old := c.Custom[i]
			c.Custom = slices.Delete(c.Custom, i, i+1)
			c.Disabled = slices.DeleteFunc(c.Disabled, func(x string) bool { return x == id })
			return old, nil, nil
		})
	})
}

func (g *Gateway) adminOperations(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/alerts", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, g.alerts.recent()) })
	mux.HandleFunc("GET /api/v1/events/search", func(w http.ResponseWriter, r *http.Request) {
		q, err := parseQuery(r.URL.Query())
		if err != nil {
			respond(w, 400, "")
			return
		}
		events, next, err := g.search(r.Context(), q)
		if err != nil {
			respond(w, 503, "")
			return
		}
		writeJSON(w, map[string]any{"events": events, "next": next})
	})
	mux.HandleFunc("POST /api/v1/config/reload", func(w http.ResponseWriter, r *http.Request) {
		if g.Reread == nil {
			respond(w, 501, "")
			return
		}
		if err := g.Reread(); err != nil {
			slog.Error("config reload rejected", "error", err)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(422)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "configuration rejected", "detail": err.Error()})
			return
		}
		g.auditFrom(remote(r), actor(r), "config_reload", "configuration", nil, nil)
		writeJSON(w, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /api/v1/openapi.yaml", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(openAPI)
	})
	// Admins only; see requiredRole.
	mux.HandleFunc("GET /debug/pprof/", pprof.Index)
	mux.HandleFunc("GET /debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("GET /debug/pprof/trace", pprof.Trace)
	mux.HandleFunc("GET /debug/pprof/symbol", pprof.Symbol)
}
