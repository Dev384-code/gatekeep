// Command evaluate replays labeled requests through the gateway in-process and
// reports how many attacks it refuses and how many normal requests it wrongly
// refuses. Nothing leaves the process: the upstream is a local stub.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"

	"github.com/Dev384-code/bulwark/internal/config"
	"github.com/Dev384-code/bulwark/internal/proxy"
	"github.com/Dev384-code/bulwark/internal/waf"
)

type record struct {
	Set      string            `json:"set"`
	Attack   bool              `json:"attack"`
	Category string            `json:"category"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Data     string            `json:"data"`
	Matches  []waf.Match       `json:"matches,omitempty"` // output only
}

// Tally counts one category. Invalid requests cannot be sent at all.
type Tally struct {
	Total   int            `json:"total"`
	Refused int            `json:"refused"`
	Invalid int            `json:"invalid"`
	Reasons map[string]int `json:"reasons"`
}

func (t Tally) rate() float64 { return float64(t.Refused) / float64(max(1, t.Total)) }

// Set reports how a set of requests fared.
type Set struct {
	Attacks map[string]*Tally `json:"attacks"`
	Normal  map[string]*Tally `json:"normal"`
}

func sum(m map[string]*Tally) Tally {
	var s Tally
	for _, t := range m {
		s.Total += t.Total
		s.Refused += t.Refused
		s.Invalid += t.Invalid
	}
	return s
}

// Headers that describe the original connection or its encoding, not content.
var dropped = map[string]bool{"Host": true, "Content-Length": true, "Connection": true, "Transfer-Encoding": true}

func build(r record) (*http.Request, error) {
	u, err := url.ParseRequestURI(r.URL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(r.Method, "http://gateway"+u.RequestURI(), strings.NewReader(r.Data))
	if err != nil {
		return nil, err
	}
	for k, v := range r.Headers {
		if !dropped[http.CanonicalHeaderKey(k)] && !strings.HasPrefix(k, ":") {
			req.Header.Set(k, v)
		}
	}
	return req, nil
}

func main() {
	threshold := flag.Int("threshold", 5, "WAF score threshold")
	paranoia := flag.Int("paranoia", 1, "WAF paranoia level, 1 to 3")
	only := flag.String("set", "", "comma-separated sets to run; empty runs all")
	misses := flag.String("misses", "", "write wrongly judged requests to this file")
	out := flag.String("out", "", "write the results as JSON to this file")
	flag.Parse()
	slog.SetDefault(slog.New(slog.NewJSONHandler(io.Discard, nil)))
	log.SetOutput(os.Stderr) // SetDefault redirected it to the discarded handler
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body) }))
	defer upstream.Close()
	g, err := proxy.New(&config.Config{Listen: "127.0.0.1:1", AdminListen: "127.0.0.1:2", Detection: config.Detection{Mode: "off"},
		Routes: []config.Route{{Name: "all", PathPrefix: "/", Upstream: upstream.URL, WAFThreshold: *threshold, WAFParanoia: *paranoia, MaxBodyBytes: 16 << 20, RateCapacity: 10000, RateRefill: 10000}}})
	if err != nil {
		log.Fatal(err)
	}
	var missFile *bufio.Writer
	if *misses != "" {
		f, err := os.Create(*misses)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		missFile = bufio.NewWriter(f)
		defer missFile.Flush()
	}
	sets := map[string]*Set{}
	var mu sync.Mutex
	judge := func(line []byte, n int) {
		var r record
		if err := json.Unmarshal(line, &r); err != nil {
			log.Fatalf("bad record: %v", err)
		}
		if *only != "" && !slices.Contains(strings.Split(*only, ","), r.Set) {
			return
		}
		req, err := build(r)
		var refused bool
		var reason string
		if err == nil {
			// Spread over addresses, so that rate limits do not affect the result.
			req.RemoteAddr = fmt.Sprintf("10.0.%d.%d:1", n>>8&15, n&255)
			w := httptest.NewRecorder()
			g.ServeHTTP(w, req)
			refused, reason = w.Code != 200, fmt.Sprint(w.Code)
			if w.Code == 429 || w.Code >= 500 {
				log.Fatalf("status %d for %s %.200s would invalidate the measurement", w.Code, r.Method, r.URL)
			}
		}
		mu.Lock()
		defer mu.Unlock()
		s := sets[r.Set]
		if s == nil {
			s = &Set{map[string]*Tally{}, map[string]*Tally{}}
			sets[r.Set] = s
		}
		m := s.Normal
		if r.Attack {
			m = s.Attacks
		}
		t := m[r.Category]
		if t == nil {
			t = &Tally{Reasons: map[string]int{}}
			m[r.Category] = t
		}
		if err != nil {
			t.Invalid++
			return
		}
		t.Total++
		t.Reasons[reason]++
		if refused {
			t.Refused++
		}
		if missFile != nil && refused != r.Attack {
			if again, err := build(r); err == nil {
				result, _ := waf.Default().Inspect(again, []byte(r.Data), waf.Options{Threshold: *threshold, Paranoia: *paranoia})
				r.Matches = result.Matches
			}
			_ = json.NewEncoder(missFile).Encode(r)
		}
	}
	type job struct {
		line []byte
		n    int
	}
	jobs := make(chan job, 256)
	var wg sync.WaitGroup
	for range max(1, runtime.NumCPU()/2) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				judge(j.line, j.n)
			}
		}()
	}
	n := 0
	for _, path := range flag.Args() {
		f, err := os.Open(path)
		if err != nil {
			log.Fatal(err)
		}
		s := bufio.NewScanner(f)
		s.Buffer(nil, 64<<20)
		for ; s.Scan(); n++ {
			jobs <- job{slices.Clone(s.Bytes()), n}
		}
		if err := s.Err(); err != nil {
			log.Fatal(err)
		}
		f.Close()
	}
	close(jobs)
	wg.Wait()
	names := []string{}
	for k := range sets {
		names = append(names, k)
	}
	slices.Sort(names)
	for _, name := range names {
		s := sets[name]
		fmt.Printf("\n%s\n", name)
		for _, part := range []struct {
			label string
			m     map[string]*Tally
		}{{"attacks refused", s.Attacks}, {"normal wrongly refused", s.Normal}} {
			if len(part.m) == 0 {
				continue
			}
			all := sum(part.m)
			fmt.Printf("  %-24s %6d of %6d  %6.2f%%  (invalid: %d)\n", part.label, all.Refused, all.Total, 100*all.rate(), all.Invalid)
			if part.label != "attacks refused" {
				continue
			}
			mean := 0.0
			for _, k := range slices.Sorted(func(yield func(string) bool) {
				for k := range part.m {
					if !yield(k) {
						return
					}
				}
			}) {
				t := part.m[k]
				mean += t.rate() / float64(len(part.m))
				fmt.Printf("    %-22s %6d of %6d  %6.2f%%\n", k, t.Refused, t.Total, 100*t.rate())
			}
			fmt.Printf("    %-22s %25.2f%%\n", "average of categories", 100*mean)
		}
	}
	if *out != "" {
		data, err := json.MarshalIndent(sets, "", "  ")
		if err == nil {
			err = os.WriteFile(*out, append(data, '\n'), 0600)
		}
		if err != nil {
			log.Fatal(err)
		}
	}
}
