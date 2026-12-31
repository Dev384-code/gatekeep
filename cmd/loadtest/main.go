// Command loadtest measures gateway overhead in-process against a local echo
// server. By default it is closed-loop: each worker waits for a response before
// sending again, which finds the highest throughput. With -rates it sends at
// fixed rates instead, and counts latency from when a request was due, so that a
// slow answer cannot hide the wait of those behind it.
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
	"runtime/metrics"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/proxy"
)

var body = `{"review":"` + strings.Repeat("an ordinary sentence ", 20) + `"}`

func send(client *http.Client, url string) bool {
	res, err := client.Post(url+"/api/reviews?page=2", "application/json", strings.NewReader(body))
	if err != nil {
		return false
	}
	defer res.Body.Close()
	_, err = io.Copy(io.Discard, res.Body)
	return err == nil && res.StatusCode == 200
}

// fixed sends rate requests per second, whether or not earlier ones finished.
func fixed(url string, rate int, d time.Duration) (latencies []time.Duration, failures int) {
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
	n := int(float64(rate) * d.Seconds())
	took := make([]time.Duration, n) // zero marks a failure
	var wg sync.WaitGroup
	start := time.Now()
	for i := range n {
		due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
		time.Sleep(time.Until(due))
		wg.Add(1)
		go func() {
			defer wg.Done()
			if send(client, url) {
				took[i] = max(1, time.Since(due))
			}
		}()
	}
	wg.Wait()
	for _, t := range took {
		if t == 0 {
			failures++
		} else {
			latencies = append(latencies, t)
		}
	}
	return latencies, failures
}

// busy returns the CPU seconds this process has used so far. The runtime
// updates the figure during garbage collection only.
func busy() float64 {
	runtime.GC()
	s := []metrics.Sample{{Name: "/cpu/classes/total:cpu-seconds"}, {Name: "/cpu/classes/idle:cpu-seconds"}}
	metrics.Read(s)
	return s[0].Value.Float64() - s[1].Value.Float64()
}

func run(url string, workers int, d time.Duration) (latencies []time.Duration, failures int) {
	client := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: workers}, Timeout: 10 * time.Second}
	defer client.CloseIdleConnections()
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
				if !send(client, url) {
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
	rates := flag.String("rates", "", "comma-separated fixed rates, such as 250,1000; empty measures throughput")
	flag.Parse()
	var fixedRates []int
	for _, x := range strings.FieldsFunc(*rates, func(r rune) bool { return r == ',' }) {
		rate, err := strconv.Atoi(x)
		if err != nil || rate < 1 {
			log.Fatalf("bad rate %q", x)
		}
		fixedRates = append(fixedRates, rate)
	}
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
	report := func(round int, name string, l []time.Duration, failures int, extra string) {
		if len(l) == 0 {
			log.Fatalf("%s: every request failed", name)
		}
		slices.Sort(l)
		at := func(p float64) float64 { return float64(l[int(p*float64(len(l)-1))].Microseconds()) / 1000 }
		fmt.Printf("round %d  %-17s %7.0f req/s  p50 %6.2f ms  p95 %6.2f ms  p99 %6.2f ms  failures %d%s\n", round+1, name, float64(len(l))/duration.Seconds(), at(.5), at(.95), at(.99), failures, extra)
	}
	for round := range *rounds {
		for _, s := range scenarios {
			if len(fixedRates) == 0 {
				l, failures := run(s.url, *workers, *duration)
				report(round, s.name, l, failures, "")
			}
		}
		for _, rate := range fixedRates {
			for _, s := range scenarios {
				before, start := busy(), time.Now()
				l, failures := fixed(s.url, rate, *duration)
				cpu := (busy() - before) / time.Since(start).Seconds()
				var m runtime.MemStats
				runtime.ReadMemStats(&m)
				report(round, s.name, l, failures, fmt.Sprintf("  CPU %.2f cores  memory %d MB", cpu, m.Sys>>20))
			}
		}
	}
}
