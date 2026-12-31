// Command evaluate replays labeled requests through the gateway in-process and
// reports how many attacks it refuses and how many normal requests it wrongly
// refuses. Nothing leaves the process: the upstream is a local stub.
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

	"github.com/Dev384-code/gatekeep/internal/config"
	"github.com/Dev384-code/gatekeep/internal/proxy"
	"github.com/Dev384-code/gatekeep/internal/replay"
	"github.com/Dev384-code/gatekeep/internal/waf"
)

func main() {
	threshold := flag.Int("threshold", 5, "WAF score threshold")
	paranoia := flag.Int("paranoia", 1, "WAF paranoia level, 1 to 3")
	raw := flag.Bool("raw", false, "ablation: run the rules alone, without decoding values first")
	rules := flag.Bool("rules", false, "run the rules alone, for comparison with -raw")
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
	options := waf.Options{Threshold: *threshold, Paranoia: *paranoia, Raw: *raw}
	inspect := func(req *http.Request, r replay.Record) (waf.Result, error) {
		return waf.Default().Inspect(req, []byte(r.Data), options)
	}
	judge := func(req *http.Request, r replay.Record, n int) (bool, string, any, error) {
		if *raw || *rules {
			result, err := inspect(req, r)
			return err != nil || result.Blocked, fmt.Sprint(err != nil, result.Blocked), result.Matches, nil
		}
		// Spread over addresses, so that rate limits do not affect the result.
		req.RemoteAddr = fmt.Sprintf("10.0.%d.%d:1", n>>8&15, n&255)
		w := httptest.NewRecorder()
		g.ServeHTTP(w, req)
		if w.Code == 429 || w.Code >= 500 {
			return false, "", nil, fmt.Errorf("status %d for %s %.200s would invalidate the measurement", w.Code, r.Method, r.URL)
		}
		refused := w.Code != 200
		var matches any
		if *misses != "" && refused != r.Attack {
			if again, err := replay.Build(r); err == nil {
				result, _ := inspect(again, r)
				matches = result.Matches
			}
		}
		return refused, fmt.Sprint(w.Code), matches, nil
	}
	var missFile io.Writer
	if *misses != "" {
		f, err := os.Create(*misses)
		if err != nil {
			log.Fatal(err)
		}
		defer f.Close()
		missFile = f
	}
	sets, err := replay.Run(flag.Args(), *only, missFile, judge)
	if err != nil {
		log.Fatal(err)
	}
	replay.Print(sets)
	if *out != "" {
		if err := replay.Save(sets, *out); err != nil {
			log.Fatal(err)
		}
	}
}
