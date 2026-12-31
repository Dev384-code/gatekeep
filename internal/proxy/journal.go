package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"time"
)

const (
	journalBatch   = 500
	journalFlush   = 500 * time.Millisecond
	journalBytes   = 10 << 20
	journalBackups = 5
)

// journal appends events to a rotating JSON-lines file. Requests never wait for
// the disk: when the queue is full, events are dropped and counted.
type journal struct {
	path    string
	limit   int64
	queue   chan Event
	quit    chan struct{}
	done    chan struct{}
	dropped atomic.Uint64

	// With a database, events go there, and wait in the spool file while it is
	// unreachable.
	database database
	spool    string
	retry    time.Time
	expired  time.Time
	keep     time.Duration
}

const (
	databaseLimit = 5 * time.Second
	databasePause = 5 * time.Second
	spoolBytes    = 200 << 20
)

func openJournal(dir string) (*journal, []Event, error) { return openJournalWith(dir, nil, 0) }

func openJournalWith(dir string, db database, keep time.Duration) (*journal, []Event, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, err
	}
	j := &journal{path: filepath.Join(dir, "events.jsonl"), limit: journalBytes, queue: make(chan Event, 8192), quit: make(chan struct{}), done: make(chan struct{}), database: db, keep: keep, spool: filepath.Join(dir, "events.spool.jsonl")}
	recent := append(readLines[Event](j.path+".1"), readLines[Event](j.path)...)
	if len(recent) > 500 {
		recent = recent[len(recent)-500:]
	}
	if db != nil {
		ctx, cancel := context.WithTimeout(context.Background(), databaseLimit)
		defer cancel()
		if stored, err := db.search(ctx, query{limit: 500}); err == nil {
			slices.Reverse(stored)
			recent = stored
		}
	}
	f, err := openAppend(j.path)
	if err != nil {
		return nil, nil, err
	}
	if err = f.Close(); err != nil {
		return nil, nil, err
	}
	go j.run()
	return j, recent, nil
}

// openAppend also terminates a line left incomplete by a crash.
func openAppend(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0600)
	if err != nil {
		return nil, err
	}
	if info, err := f.Stat(); err == nil && info.Size() > 0 {
		last := make([]byte, 1)
		if _, err := f.ReadAt(last, info.Size()-1); err == nil && last[0] != '\n' {
			_, _ = f.Write([]byte("\n"))
		}
	}
	return f, nil
}

// readLines returns every well-formed record and skips damaged ones.
func readLines[T any](path string) []T {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []T
	s := bufio.NewScanner(f)
	s.Buffer(nil, 1<<20)
	for s.Scan() {
		var v T
		if json.Unmarshal(s.Bytes(), &v) == nil {
			out = append(out, v)
		}
	}
	return out
}

func (j *journal) add(e Event) {
	select {
	case j.queue <- e:
	default:
		j.dropped.Add(1)
	}
}

func (j *journal) run() {
	defer close(j.done)
	ticker := time.NewTicker(journalFlush)
	defer ticker.Stop()
	var batch []Event
	flush := func() {
		if len(batch) == 0 {
			return
		}
		if err := j.store(batch); err != nil {
			j.dropped.Add(uint64(len(batch)))
			slog.Error("event journal write failed", "error", err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case e := <-j.queue:
			if batch = append(batch, e); len(batch) >= journalBatch {
				flush()
			}
		case <-ticker.C:
			flush()
			j.maintain()
		case <-j.quit:
			for {
				select {
				case e := <-j.queue:
					batch = append(batch, e)
					continue
				default:
				}
				flush()
				return
			}
		}
	}
}

// store sends a batch to the database, or to the spool when that fails.
func (j *journal) store(batch []Event) error {
	if j.database == nil {
		return j.write(batch)
	}
	if time.Now().After(j.retry) {
		ctx, cancel := context.WithTimeout(context.Background(), databaseLimit)
		defer cancel()
		err := j.database.write(ctx, batch)
		if err == nil {
			return nil
		}
		slog.Error("event database unreachable; keeping events on disk", "error", err)
		j.retry = time.Now().Add(databasePause)
	}
	if info, err := os.Stat(j.spool); err == nil && info.Size() > spoolBytes {
		return errors.New("event spool is full")
	}
	return appendEvents(j.spool, batch)
}

// maintain replays the spool once the database is back, and removes old events.
func (j *journal) maintain() {
	now := time.Now()
	if j.database == nil || now.Before(j.retry) {
		return
	}
	if info, err := os.Stat(j.spool); err == nil && info.Size() > 0 {
		events := readLines[Event](j.spool)
		for batch := range slices.Chunk(events, journalBatch) {
			ctx, cancel := context.WithTimeout(context.Background(), databaseLimit)
			err := j.database.write(ctx, batch)
			cancel()
			if err != nil {
				// Batches stored already are ignored when they are repeated.
				j.retry = now.Add(databasePause)
				return
			}
		}
		if err := os.Truncate(j.spool, 0); err != nil {
			slog.Error("event spool not cleared", "error", err)
		}
		slog.Info("spooled events stored", "count", len(events))
	}
	if now.Sub(j.expired) > time.Hour {
		j.expired = now
		ctx, cancel := context.WithTimeout(context.Background(), databaseLimit)
		defer cancel()
		if err := j.database.expire(ctx, now.Add(-j.keep)); err != nil {
			slog.Error("expired events not removed", "error", err)
		}
	}
}

func appendEvents(path string, batch []Event) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range batch {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	f, err := openAppend(path)
	if err != nil {
		return err
	}
	_, err = f.Write(b.Bytes())
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

func (j *journal) write(batch []Event) error {
	if info, err := os.Stat(j.path); err == nil && info.Size() > 0 && info.Size()+int64(len(batch))*300 > j.limit {
		_ = os.Remove(j.path + "." + strconv.Itoa(journalBackups))
		for i := journalBackups - 1; i > 0; i-- {
			_ = os.Rename(j.path+"."+strconv.Itoa(i), j.path+"."+strconv.Itoa(i+1))
		}
		if err := os.Rename(j.path, j.path+".1"); err != nil {
			slog.Error("event journal rotation failed", "error", err)
		}
	}
	return appendEvents(j.path, batch)
}

// close flushes queued events.
func (j *journal) close() {
	close(j.quit)
	<-j.done
	if j.database != nil {
		j.database.close()
	}
}
