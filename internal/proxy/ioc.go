package proxy

import (
	"crypto/rand"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Indicator is an indicator of compromise: an address, a tool name or a path
// that is known to belong to attackers.
type Indicator struct {
	Type    string    `json:"type"` // ip, user_agent or path
	Value   string    `json:"value"`
	Action  string    `json:"action"` // block, or watch, which only alerts
	Note    string    `json:"note,omitempty"`
	Added   time.Time `json:"added"`
	By      string    `json:"by"`
	Expires time.Time `json:"expires"` // addresses change owners, so none is kept for ever
}

const (
	indicatorsMost = 50000
	indicatorTexts = 1000 // tool names and paths, which are compared one by one
	indicatorDays  = 90
)

// index answers lookups. It is replaced, never changed.
type index struct {
	list  []Indicator
	nets  map[netip.Prefix]*Indicator
	bits  map[int]bool // prefix lengths in use, plus 1000 for IPv4
	paths map[string]*Indicator
	tools []*Indicator
}

type indicators struct {
	mu   sync.Mutex
	path string
	now  atomic.Pointer[index]
}

func newIndex(list []Indicator) *index {
	x := &index{list: list, nets: map[netip.Prefix]*Indicator{}, bits: map[int]bool{}, paths: map[string]*Indicator{}}
	for i := range list {
		switch v := &list[i]; v.Type {
		case "ip":
			if p, err := netip.ParsePrefix(v.Value); err == nil {
				x.nets[p] = v
				bits := p.Bits()
				if p.Addr().Is4() {
					bits += 1000
				}
				x.bits[bits] = true
			}
		case "path":
			x.paths[v.Value] = v
		case "user_agent":
			x.tools = append(x.tools, v)
		}
	}
	return x
}

// match returns the indicator that a request fits. A blocking one wins.
func (x *index) match(ip, path, agent string, now time.Time) *Indicator {
	var found *Indicator
	keep := func(v *Indicator) {
		if v != nil && now.Before(v.Expires) && (found == nil || v.Action == "block") {
			found = v
		}
	}
	if a, err := netip.ParseAddr(ip); err == nil && len(x.nets) > 0 {
		a = a.Unmap().WithZone("")
		for bits := range x.bits {
			if v4 := bits >= 1000; v4 != a.Is4() {
				continue
			}
			if p, err := a.Prefix(bits % 1000); err == nil {
				keep(x.nets[p])
			}
		}
	}
	if len(x.paths) > 0 {
		keep(x.paths[strings.ToLower(canonical(path))])
	}
	if len(x.tools) > 0 && agent != "" {
		agent = strings.ToLower(agent)
		for _, v := range x.tools {
			if strings.Contains(agent, v.Value) {
				keep(v)
			}
		}
	}
	return found
}

// parseIndicator reads one line of a list. Reports write addresses as
// 192[.]0[.]2[.]1 so that nobody opens them by accident; that is undone here.
func parseIndicator(line string) (kind, value string, err error) {
	s := strings.NewReplacer("[.]", ".", "(.)", ".", "[:]", ":").Replace(strings.TrimSpace(line))
	if name, ok := strings.CutPrefix(strings.ToLower(s), "ua:"); ok {
		name = strings.TrimSpace(name)
		if len(name) < 4 || len(name) > 200 || strings.HasPrefix("mozilla/5.0", name) {
			return "", "", errors.New("a tool name needs 4 to 200 characters and must not fit ordinary browsers")
		}
		return "user_agent", name, nil
	}
	if strings.HasPrefix(s, "/") {
		s = strings.ToLower(canonical(s))
		if len(s) < 4 || len(s) > 500 || strings.ContainsAny(s, " ?") {
			return "", "", errors.New("a path needs 4 to 500 characters, without spaces or a query")
		}
		return "path", s, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return "", "", errors.New("not an IP address, a range, a /path or ua:name")
		}
		a = a.Unmap().WithZone("")
		p = netip.PrefixFrom(a, a.BitLen())
	}
	p = p.Masked()
	least := 8
	if p.Addr().Is6() {
		least = 19
	}
	if p.Bits() < least {
		return "", "", errors.New("the range is too large")
	}
	// A list must not lock out the network that the gateway serves.
	for _, own := range []string{"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "::/127", "fc00::/7", "fe80::/10"} {
		if p.Overlaps(netip.MustParsePrefix(own)) {
			return "", "", errors.New("private and local addresses are not accepted")
		}
	}
	return "ip", p.String(), nil
}

func (s *indicators) load(path string) error {
	s.path = path
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var list []Indicator
	if err := json.Unmarshal(data, &list); err != nil {
		return err
	}
	s.now.Store(newIndex(list))
	return nil
}

// change replaces the list with what edit returns, once that is saved.
func (s *indicators) change(edit func([]Indicator) ([]Indicator, error)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	list, err := edit(slices.DeleteFunc(slices.Clone(s.now.Load().list), func(v Indicator) bool { return !now.Before(v.Expires) }))
	if err != nil {
		return err
	}
	if s.path != "" {
		data, err := json.Marshal(list)
		if err != nil {
			return err
		}
		if os.WriteFile(s.path+".tmp", data, 0600) != nil || os.Rename(s.path+".tmp", s.path) != nil {
			return errStorage
		}
	}
	s.now.Store(newIndex(list))
	return nil
}

func (g *Gateway) adminIndicators(mux *http.ServeMux) {
	fail := func(w http.ResponseWriter, status int, detail string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": http.StatusText(status), "detail": detail})
	}
	active := func() []Indicator {
		now, out := time.Now(), []Indicator{}
		for _, v := range g.iocs.now.Load().list {
			if now.Before(v.Expires) {
				out = append(out, v)
			}
		}
		return out
	}
	mux.HandleFunc("GET /api/v1/iocs", func(w http.ResponseWriter, _ *http.Request) {
		list := active()
		slices.Reverse(list)
		writeJSON(w, map[string]any{"total": len(list), "indicators": list[:min(len(list), 500)]})
	})
	mux.HandleFunc("POST /api/v1/iocs", func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Text   string `json:"text"`
			Action string `json:"action"`
			Note   string `json:"note"`
			Days   int    `json:"days"`
			Remove string `json:"remove"` // a value to take off the list instead
		}
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<20)).Decode(&in) != nil {
			respond(w, 400, "")
			return
		}
		if in.Remove != "" {
			var old *Indicator
			err := g.iocs.change(func(list []Indicator) ([]Indicator, error) {
				i := slices.IndexFunc(list, func(v Indicator) bool { return v.Value == in.Remove })
				if i < 0 {
					return nil, errors.New("that indicator is not on the list")
				}
				old = &list[i]
				copied := *old
				old = &copied
				return slices.Delete(list, i, i+1), nil
			})
			if err != nil {
				status := 404
				if errors.Is(err, errStorage) {
					status = 500
				}
				fail(w, status, err.Error())
				return
			}
			g.auditFrom(remote(r), actor(r), "ioc_remove", in.Remove, map[string]any{"action": old.Action}, nil)
			writeJSON(w, map[string]bool{"ok": true})
			return
		}
		if in.Days == 0 {
			in.Days = indicatorDays
		}
		if (in.Action != "block" && in.Action != "watch") || in.Days < 1 || in.Days > 365 || len(in.Note) > 200 {
			fail(w, 400, "choose block or watch, 1 to 365 days and a note of up to 200 characters")
			return
		}
		type problem struct {
			Line   int    `json:"line"`
			Reason string `json:"reason"`
		}
		now := time.Now().UTC()
		added, skipped, problems := []Indicator{}, 0, []problem{}
		seen := map[string]bool{}
		for i, line := range strings.Split(in.Text, "\n") {
			// Published lists put remarks after ; or #.
			if cut := strings.IndexAny(line, "#;"); cut >= 0 {
				line = line[:cut]
			}
			if strings.TrimSpace(line) == "" {
				continue
			}
			kind, value, err := parseIndicator(line)
			if err != nil {
				if skipped++; len(problems) < 5 {
					problems = append(problems, problem{i + 1, err.Error()})
				}
				continue
			}
			if !seen[value] {
				seen[value] = true
				added = append(added, Indicator{kind, value, in.Action, in.Note, now, actor(r), now.Add(time.Duration(in.Days) * 24 * time.Hour)})
			}
		}
		if len(added) == 0 {
			detail := "the list is empty"
			if len(problems) > 0 {
				detail = fmt.Sprintf("line %d: %s", problems[0].Line, problems[0].Reason)
			}
			fail(w, 400, detail)
			return
		}
		err := g.iocs.change(func(list []Indicator) ([]Indicator, error) {
			list = append(slices.DeleteFunc(list, func(v Indicator) bool { return seen[v.Value] }), added...)
			texts := 0
			for _, v := range list {
				if v.Type != "ip" {
					texts++
				}
			}
			if len(list) > indicatorsMost || texts > indicatorTexts {
				return nil, fmt.Errorf("the list would hold more than %d indicators or %d tools and paths", indicatorsMost, indicatorTexts)
			}
			return list, nil
		})
		if err != nil {
			status := 400
			if errors.Is(err, errStorage) {
				status = 500
			}
			fail(w, status, err.Error())
			return
		}
		g.auditFrom(remote(r), actor(r), "ioc_add", fmt.Sprintf("%d indicators", len(added)), nil, map[string]any{"action": in.Action, "days": in.Days})
		writeJSON(w, map[string]any{"added": len(added), "skipped": skipped, "problems": problems})
	})
	// Only the list itself is exported, never who visited: visitors' addresses
	// are personal data.
	mux.HandleFunc("GET /api/v1/iocs/export", func(w http.ResponseWriter, r *http.Request) {
		list := active()
		switch r.URL.Query().Get("format") {
		case "csv":
			w.Header().Set("Content-Type", "text/csv; charset=utf-8")
			w.Header().Set("Content-Disposition", `attachment; filename="gatekeep-iocs.csv"`)
			c := csv.NewWriter(w)
			_ = c.Write([]string{"type", "value", "action", "note", "added", "expires"})
			for _, v := range list {
				note := v.Note
				if note != "" && strings.ContainsAny(note[:1], "=+-@\t\r") {
					note = "'" + note // spreadsheets would run it as a formula
				}
				_ = c.Write([]string{v.Type, v.Value, v.Action, note, v.Added.Format(time.RFC3339), v.Expires.Format(time.RFC3339)})
			}
			c.Flush()
		case "stix":
			w.Header().Set("Content-Type", "application/stix+json;version=2.1")
			w.Header().Set("Content-Disposition", `attachment; filename="gatekeep-iocs.json"`)
			_ = json.NewEncoder(w).Encode(stix(list))
		default:
			respond(w, 400, "")
		}
	})
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = io.ReadFull(rand.Reader, b)
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// stix writes the list in the format that threat intelligence tools share.
func stix(list []Indicator) map[string]any {
	const layout = "2006-01-02T15:04:05.000Z"
	quote := strings.NewReplacer(`\`, `\\`, `'`, `\'`)
	like := strings.NewReplacer(`\`, `\\`, `'`, `\'`, `%`, `\\%`, `_`, `\\_`)
	objects := []any{}
	for _, v := range list {
		var pattern string
		switch v.Type {
		case "ip":
			kind := "ipv4-addr"
			if strings.Contains(v.Value, ":") {
				kind = "ipv6-addr"
			}
			pattern = fmt.Sprintf("[%s:value ISSUBSET '%s']", kind, v.Value)
		case "user_agent":
			pattern = fmt.Sprintf("[network-traffic:extensions.'http-request-ext'.request_header.'User-Agent' LIKE '%%%s%%']", like.Replace(v.Value))
		case "path":
			pattern = fmt.Sprintf("[network-traffic:extensions.'http-request-ext'.request_value = '%s']", quote.Replace(v.Value))
		}
		o := map[string]any{"type": "indicator", "spec_version": "2.1", "id": "indicator--" + uuid(), "created": v.Added.Format(layout), "modified": v.Added.Format(layout),
			"name": v.Value, "pattern": pattern, "pattern_type": "stix", "valid_from": v.Added.Format(layout), "valid_until": v.Expires.UTC().Format(layout), "indicator_types": []string{"malicious-activity"}}
		if v.Note != "" {
			o["description"] = v.Note
		}
		objects = append(objects, o)
	}
	return map[string]any{"type": "bundle", "id": "bundle--" + uuid(), "objects": objects}
}

// indicated records that a request fits an indicator and reports whether to
// refuse it.
func (g *Gateway) indicated(e *Event) bool {
	v := g.iocs.now.Load().match(e.Source, e.Path, e.UserAgent, e.Time)
	if v == nil {
		return false
	}
	e.Indicator = v.Value
	message := "request fits a known bad " + map[string]string{"ip": "address", "user_agent": "tool", "path": "path"}[v.Type] + " (" + v.Value + ")"
	if v.Action == "block" {
		message += "; refused"
	}
	g.alerts.raise(Alert{Severity: "high", Kind: "ioc_match", Source: e.Source, Message: message, Simulated: e.Simulated})
	if v.Action == "block" {
		slog.Warn("indicator matched", "request_id", e.RequestID)
	}
	return v.Action == "block"
}
