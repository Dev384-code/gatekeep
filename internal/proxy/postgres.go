package proxy

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// database stores events. Its methods may block, so only the journal's own
// goroutine and searches call them.
type database interface {
	write(context.Context, []Event) error
	search(context.Context, query) ([]Event, error)
	expire(context.Context, time.Time) error
	close()
}

type postgres struct{ pool *pgxpool.Pool }

const schema = `
CREATE TABLE IF NOT EXISTS events (
  time timestamptz NOT NULL, id text NOT NULL, source text NOT NULL, principal text NOT NULL,
  action text NOT NULL, path text NOT NULL, rules text[] NOT NULL, data jsonb NOT NULL,
  PRIMARY KEY (time, id)
) PARTITION BY RANGE (time);
CREATE INDEX IF NOT EXISTS events_source ON events (source, time DESC);
CREATE INDEX IF NOT EXISTS events_rules ON events USING gin (rules);`

func openPostgres(ctx context.Context, url string) (*postgres, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		// The error could quote the URL, which holds the password.
		return nil, fmt.Errorf("invalid PostgreSQL URL")
	}
	return &postgres{pool}, nil
}

func (p *postgres) close() { p.pool.Close() }

func partition(t time.Time) (name string, start time.Time) {
	start = t.UTC().Truncate(24 * time.Hour)
	return "events_" + start.Format("20060102"), start
}

// prepare creates the table and the daily partitions a batch needs. Two
// gateways may start together, so an advisory lock serializes it.
func (p *postgres) prepare(ctx context.Context, tx pgx.Tx, batch []Event) error {
	days := map[string]time.Time{}
	for _, e := range batch {
		name, start := partition(e.Time)
		days[name] = start
	}
	names := make([]string, 0, len(days))
	for name := range days {
		names = append(names, name)
	}
	var present int
	if err := tx.QueryRow(ctx, "SELECT count(*) FROM pg_class WHERE relname = ANY($1) AND relispartition", names).Scan(&present); err != nil {
		return err
	}
	if present == len(days) {
		return nil
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(7203115)"); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, schema); err != nil {
		return err
	}
	for name, start := range days {
		// The names and dates come from the clock, never from a client.
		if _, err := tx.Exec(ctx, fmt.Sprintf("CREATE TABLE IF NOT EXISTS %s PARTITION OF events FOR VALUES FROM ('%s') TO ('%s')", name, start.Format(time.RFC3339), start.Add(24*time.Hour).Format(time.RFC3339))); err != nil {
			return err
		}
	}
	return nil
}

// write stores a batch in one transaction. Repeating a batch adds nothing.
func (p *postgres) write(ctx context.Context, batch []Event) error {
	return pgx.BeginFunc(ctx, p.pool, func(tx pgx.Tx) error {
		if err := p.prepare(ctx, tx, batch); err != nil {
			return err
		}
		var b pgx.Batch
		for _, e := range batch {
			// PostgreSQL cannot hold null bytes, which a path may contain.
			e.Path, e.UserAgent, e.Principal, e.Indicator = clean(e.Path), clean(e.UserAgent), clean(e.Principal), clean(e.Indicator)
			e.Matches = slices.Clone(e.Matches)
			for i := range e.Matches {
				e.Matches[i].Field, e.Matches[i].Excerpt = clean(e.Matches[i].Field), clean(e.Matches[i].Excerpt)
			}
			data, err := json.Marshal(e)
			if err != nil {
				return err
			}
			rules := []string{}
			for _, m := range e.Matches {
				rules = append(rules, m.RuleID)
			}
			b.Queue("INSERT INTO events VALUES ($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING", e.Time, e.RequestID, e.Source, e.Principal, e.Action, e.Path, rules, string(data))
		}
		return tx.SendBatch(ctx, &b).Close()
	})
}

func clean(s string) string { return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?") }

func (p *postgres) search(ctx context.Context, q query) ([]Event, error) {
	where, args := []string{"true"}, []any{}
	add := func(condition string, values ...any) {
		for _, v := range values {
			args = append(args, v)
			condition = strings.Replace(condition, "?", fmt.Sprintf("$%d", len(args)), 1)
		}
		where = append(where, condition)
	}
	if !q.from.IsZero() {
		add("time >= ?", q.from)
	}
	if !q.to.IsZero() {
		add("time < ?", q.to)
	}
	if !q.beforeTime.IsZero() {
		// The database keeps microseconds; the cursor comes from its own rows.
		add("(time, id) < (?, ?)", q.beforeTime, q.beforeID)
	}
	for column, v := range map[string]string{"source": q.source, "principal": q.principal, "action": q.action} {
		if v != "" {
			add(column+" = ?", v)
		}
	}
	if q.rule != "" {
		add("rules @> ARRAY[?]", q.rule)
	}
	if q.text != "" {
		add("strpos(path, ?) > 0", q.text)
	}
	args = append(args, q.limit)
	rows, err := p.pool.Query(ctx, fmt.Sprintf("SELECT time, data FROM events WHERE %s ORDER BY time DESC, id DESC LIMIT $%d", strings.Join(where, " AND "), len(args)), args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (e Event, err error) {
		var at time.Time
		var data []byte
		if err = row.Scan(&at, &data); err == nil {
			err = json.Unmarshal(data, &e)
			e.Time = at.UTC()
		}
		return e, err
	})
}

// expire drops the daily partitions that end before a time.
func (p *postgres) expire(ctx context.Context, before time.Time) error {
	rows, err := p.pool.Query(ctx, "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = to_regclass('events')")
	if err != nil {
		return err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, name := range names {
		day, err := time.Parse("events_20060102", name)
		if err != nil || day.Add(24*time.Hour).After(before) {
			continue
		}
		if _, err := p.pool.Exec(ctx, "DROP TABLE "+pgx.Identifier{name}.Sanitize()); err != nil {
			return err
		}
		slog.Info("expired events removed", "day", day.Format(time.DateOnly))
	}
	return nil
}
