package proxy

import (
	"bufio"
	"bytes"
	"encoding/json"
	"log/slog"
	"os"
	"path/filepath"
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
}

func openJournal(dir string) (*journal, []Event, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, nil, err
	}
	j := &journal{path: filepath.Join(dir, "events.jsonl"), limit: journalBytes, queue: make(chan Event, 8192), quit: make(chan struct{}), done: make(chan struct{})}
	recent := append(readLines[Event](j.path+".1"), readLines[Event](j.path)...)
	if len(recent) > 500 {
		recent = recent[len(recent)-500:]
	}
	f, err := openAppend(j.path)
	if err != nil {
		return nil, nil, err
	}
	f.Close()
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
		if err := j.write(batch); err != nil {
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

func (j *journal) write(batch []Event) error {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	for _, e := range batch {
		if err := enc.Encode(e); err != nil {
			return err
		}
	}
	if info, err := os.Stat(j.path); err == nil && info.Size() > 0 && info.Size()+int64(b.Len()) > j.limit {
		_ = os.Remove(j.path + "." + strconv.Itoa(journalBackups))
		for i := journalBackups - 1; i > 0; i-- {
			_ = os.Rename(j.path+"."+strconv.Itoa(i), j.path+"."+strconv.Itoa(i+1))
		}
		if err := os.Rename(j.path, j.path+".1"); err != nil {
			slog.Error("event journal rotation failed", "error", err)
		}
	}
	f, err := openAppend(j.path)
	if err != nil {
		return err
	}
	_, err = f.Write(b.Bytes())
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// close flushes queued events.
func (j *journal) close() {
	close(j.quit)
	<-j.done
}
