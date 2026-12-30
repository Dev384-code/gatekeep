package ratelimit

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestConcurrentCapacity(t *testing.T) {
	l := New()
	var accepted atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _, _ := l.Allow("same", 10, 0.001); ok {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 10 {
		t.Fatalf("accepted %d", accepted.Load())
	}
	if ok, _, retry := l.Allow("same", 10, 0.001); ok || retry < 1 {
		t.Fatal("missing throttle")
	}
	if ok, _, _ := l.Allow("other", 10, 1); !ok {
		t.Fatal("buckets not isolated")
	}
}

func TestFloodOfKeys(t *testing.T) {
	l := New()
	for range 11 {
		l.Allow("throttled", 10, 0.001)
	}
	for i := range maxBuckets + 5000 {
		if ok, _, _ := l.Allow(strconv.Itoa(i), 10, 0.001); !ok {
			t.Fatalf("new key %d refused", i)
		}
	}
	if len(l.buckets) > maxBuckets {
		t.Fatalf("%d buckets", len(l.buckets))
	}
	if ok, _, _ := l.Allow("throttled", 10, 0.001); ok {
		t.Fatal("flood reset a throttled key")
	}
}

func TestWindows(t *testing.T) {
	w, now := NewWindows(), time.Now()
	for i, want := range []int{1, 2, 3} {
		if n := w.Count("a", "", time.Minute, now.Add(time.Duration(i)*20*time.Second)); n != want {
			t.Errorf("%d, want %d", n, want)
		}
	}
	// The first is now a minute old.
	if n := w.Count("a", "", time.Minute, now.Add(time.Minute)); n != 3 {
		t.Errorf("sliding window holds %d", n)
	}
	w.Count("b", "x", time.Minute, now)
	if n := w.Count("b", "x", time.Minute, now); n != 1 {
		t.Errorf("distinct members %d", n)
	}
	for i := range maxWindows + 100 {
		w.Count(strconv.Itoa(i), "", time.Minute, now)
	}
	if len(w.entries) > maxWindows {
		t.Errorf("%d windows", len(w.entries))
	}
}
