// Command loadtest measures gateway overhead in-process against a local echo
// server. It is closed-loop: each worker waits for a response before sending
// again, so results do not describe behavior at a fixed arrival rate.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/bulwark/internal/config"
	"github.com/Dev384-code/bulwark/internal/proxy"
)

func run(url string, workers int, d time.Duration) (latencies []time.Duration, failures int) {
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: workers}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	body := `{"review":"` + strings.Repeat("an ordinary sentence ", 20) + `"}`
	var mu sync.Mutex
	var wg sync.WaitGroup
	end := time.Now().Add(d)
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine []time.Duration
			bad := 0
			for time.Now().Before(end) {
				start := time.Now()
				res, err := client.Post(url+"/api/reviews?page=2", "application/json", strings.NewReader(body))
				if err == nil {
					_, err = io.Copy(io.Discard, res.Body)
					res.Body.Close()
				}
				if err != nil || res.StatusCode != 200 {
					bad++
					continue
				}
				mine = append(mine, time.Since(start))
			}
			mu.Lock()
			defer mu.Unlock()
			latencies, failures = append(latencies, mine...), failures+bad
		}()
	}
	wg.Wait()
	return latencies, failures
}

func main() {
	workers := flag.Int("workers", 16, "concurrent clients")
	duration := flag.Duration("duration", 5*time.Second, "time per measurement")
	rounds := flag.Int("rounds", 3, "times to repeat all scenarios, interleaved")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	log.SetOutput(os.Stderr) // SetDefault redirected it to the discarded handler
	echo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(w, r.Body) }))
	defer echo.Close()
	gateway := func(mode string) string {
		// Limits are at their maximum so that they do not reject the test itself.
		g, err := proxy.New(&config.Config{Listen: "127.0.0.1:1", AdminListen: "127.0.0.1:2", Routes: []config.Route{{Name: "echo", PathPrefix: "/api/", Upstream: echo.URL, WAFMode: mode, RateCapacity: 10000, RateRefill: 10000}}})
		if err != nil {
			log.Fatal(err)
		}
		return httptest.NewServer(g).URL
	}
	scenarios := []struct{ name, url string }{{"direct", echo.URL}, {"gateway, WAF off", gateway("off")}, {"gateway, WAF on", gateway("block")}}
	fmt.Printf("%s %s/%s, %d CPUs, %d workers, %s per run\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU(), *workers, *duration)
	for _, s := range scenarios {
		run(s.url, *workers, 500*time.Millisecond) // warm up
	}
	for round := range *rounds {
		for _, s := range scenarios {
			l, failures := run(s.url, *workers, *duration)
			if len(l) == 0 {
				log.Fatalf("%s: every request failed", s.name)
			}
			slices.Sort(l)
			at := func(p float64) float64 { return float64(l[int(p*float64(len(l)-1))].Microseconds()) / 1000 }
			fmt.Printf("round %d  %-17s %7.0f req/s  p50 %6.2f ms  p95 %6.2f ms  p99 %6.2f ms  failures %d\n", round+1, s.name, float64(len(l))/duration.Seconds(), at(.5), at(.95), at(.99), failures)
		}
	}
}
