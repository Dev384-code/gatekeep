package shared

import (
	"context"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/alicebob/miniredis/v2"
)

// servers returns the Redis addresses to test: an in-process imitation always,
// and a real server when GATEKEEP_TEST_REDIS names one, as CI does.
func servers(t *testing.T) map[string]string {
	m := miniredis.RunT(t)
	out := map[string]string{"miniredis": m.Addr()}
	if real := os.Getenv("GATEKEEP_TEST_REDIS"); real != "" {
		out["redis"] = real
	}
	return out
}

func TestInstancesShareLimits(t *testing.T) {
	for name, address := range servers(t) {
		t.Run(name, func(t *testing.T) {
			key := fmt.Sprint("k", time.Now().UnixNano())
			var allowed atomic.Int32
			var wg sync.WaitGroup
			for range 2 {
				s := open(address, "", 10*time.Second) // the imitation is slow under load
				defer s.Close()
				if err := s.Ping(context.Background()); err != nil {
					t.Fatal(err)
				}
				for range 50 {
					wg.Add(1)
					go func() {
						defer wg.Done()
						if ok, _, _ := s.Allow(key, 20, 0.001); ok {
							allowed.Add(1)
						}
					}()
				}
			}
			wg.Wait()
			if allowed.Load() != 20 {
				t.Errorf("two gateways allowed %d of a limit of 20", allowed.Load())
			}
			a, b := open(address, "", 10*time.Second), open(address, "", 10*time.Second)
			defer a.Close()
			defer b.Close()
			if ok, left, retry := a.Allow(key, 20, 0.001); ok || left != 0 || retry < 1 {
				t.Error(ok, left, retry)
			}
			a.Count(key, "x", time.Minute)
			a.Count(key, "x", time.Minute)
			if n := b.Count(key, "", time.Minute); n != 2 {
				t.Errorf("window holds %d", n)
			}
			if !a.Ban(Ban{IP: key, Until: time.Now().Add(time.Minute), Reason: "r"}) {
				t.Error("ban refused")
			}
			if got, ok := b.Banned(key); !ok || got.Reason != "r" || len(b.Bans()) == 0 {
				t.Error("ban not shared")
			}
			b.Unban(key)
			if _, ok := a.Banned(key); ok {
				t.Error("removal not shared")
			}
		})
	}
}

func TestFallback(t *testing.T) {
	m := miniredis.RunT(t)
	s := New(m.Addr(), "")
	defer s.Close()
	var changes []bool
	s.OnChange = func(up bool, _ error) { changes = append(changes, up) }
	s.Ban(Ban{IP: "a", Until: time.Now().Add(time.Hour)})
	m.Close()
	for i := range 3 {
		if ok, _, _ := s.Allow("k", 2, 0.001); ok != (i < 2) {
			t.Errorf("request %d: %v", i, ok)
		}
	}
	if _, ok := s.Banned("a"); !ok {
		t.Error("ban lost in an outage")
	}
	if s.Count("w", "", time.Minute) != 1 {
		t.Error("window lost")
	}
	if err := m.Restart(); err != nil {
		t.Fatal(err)
	}
	s.retry.Store(0)
	s.Allow("k", 2, 0.001)
	if fmt.Sprint(changes) != "[false true]" {
		t.Errorf("changes %v", changes)
	}
}

func TestExpiry(t *testing.T) {
	s := New("", "")
	s.Ban(Ban{IP: "a", Until: time.Now().Add(20 * time.Millisecond)})
	if _, ok := s.Banned("a"); !ok {
		t.Error("not banned")
	}
	time.Sleep(30 * time.Millisecond)
	if _, ok := s.Banned("a"); ok || len(s.Bans()) != 0 {
		t.Error("ban did not expire")
	}
	if s.Ban(Ban{IP: "a"}) {
		t.Error("expired ban stored")
	}
}
