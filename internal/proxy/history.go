package proxy

import (
	"context"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Dev384-code/gatekeep/internal/waf"
)

// query selects stored events, newest first.
type query struct {
	from, to                              time.Time
	source, principal, rule, action, text string
	// beforeTime and beforeID continue after the last event of a page.
	beforeTime time.Time
	beforeID   string
	limit      int
}

var errQuery = errors.New("invalid query")

func parseQuery(v url.Values) (query, error) {
	q := query{source: v.Get("source"), principal: v.Get("user"), rule: v.Get("rule"), action: v.Get("action"), text: v.Get("q"), limit: 50}
	for name, t := range map[string]*time.Time{"from": &q.from, "to": &q.to} {
		if s := v.Get(name); s != "" {
			parsed, err := time.Parse(time.RFC3339, s)
			if err != nil {
				return q, errQuery
			}
			*t = parsed
		}
	}
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 500 {
			return q, errQuery
		}
		q.limit = n
	}
	if s := v.Get("cursor"); s != "" {
		data, err := base64.RawURLEncoding.DecodeString(s)
		at, id, ok := strings.Cut(string(data), "|")
		if err != nil || !ok {
			return q, errQuery
		}
		if q.beforeTime, err = time.Parse(time.RFC3339Nano, at); err != nil {
			return q, errQuery
		}
		q.beforeID = id
	}
	return q, nil
}

// cursor marks where the page after e starts.
func cursor(e Event) string {
	return base64.RawURLEncoding.EncodeToString([]byte(e.Time.Format(time.RFC3339Nano) + "|" + e.RequestID))
}

// newer orders events by time, then by ID.
func newer(a, b Event) int {
	if c := b.Time.Compare(a.Time); c != 0 {
		return c
	}
	return strings.Compare(b.RequestID, a.RequestID)
}

func (q query) matches(e Event) bool {
	return (q.from.IsZero() || !e.Time.Before(q.from)) && (q.to.IsZero() || e.Time.Before(q.to)) &&
		(q.source == "" || e.Source == q.source) && (q.principal == "" || e.Principal == q.principal) &&
		(q.action == "" || e.Action == q.action) && strings.Contains(e.Path, q.text) &&
		(q.rule == "" || slices.ContainsFunc(e.Matches, func(m waf.Match) bool { return m.RuleID == q.rule })) &&
		(q.beforeTime.IsZero() || newer(Event{Time: q.beforeTime, RequestID: q.beforeID}, e) < 0)
}

// search returns a page of events and the cursor of the next, if any.
func (g *Gateway) search(ctx context.Context, q query) ([]Event, string, error) {
	// One at a time: a search may read every stored file.
	select {
	case g.searching <- struct{}{}:
		defer func() { <-g.searching }()
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	want := q
	want.limit++ // one more shows whether there is another page
	var found []Event
	var err error
	switch j := g.state.journal; {
	case j == nil:
		g.state.mu.Lock()
		found = slices.Clone(g.state.events)
		g.state.mu.Unlock()
		found = slices.DeleteFunc(found, func(e Event) bool { return !q.matches(e) })
	case j.database != nil:
		found, err = j.database.search(ctx, want)
	default:
		found = j.search(want)
	}
	if err != nil {
		return nil, "", err
	}
	slices.SortFunc(found, newer)
	if len(found) <= q.limit {
		return append([]Event{}, found...), "", nil
	}
	found = found[:q.limit]
	return found, cursor(found[q.limit-1]), nil
}

// search reads the files from newest to oldest until it has enough.
func (j *journal) search(q query) []Event {
	var found []Event
	for i := range journalBackups + 1 {
		path := j.path
		if i > 0 {
			path += "." + strconv.Itoa(i)
		}
		found = append(found, slices.DeleteFunc(readLines[Event](path), func(e Event) bool { return !q.matches(e) })...)
		if len(found) >= q.limit {
			break
		}
	}
	return found
}
