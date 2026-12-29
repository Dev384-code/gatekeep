package ratelimit

import (
	"sync"
	"sync/atomic"
	"testing"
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
