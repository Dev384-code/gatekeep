// Command coraza judges the same labeled requests as cmd/evaluate with OWASP
// Coraza and the Core Rule Set, as a baseline. It is a separate module so that
// the gateway does not depend on either.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"

	coreruleset "github.com/corazawaf/coraza-coreruleset/v4"
	"github.com/corazawaf/coraza/v3"

	"github.com/Dev384-code/gatekeep/internal/replay"
)

func main() {
	paranoia := flag.Int("paranoia", 1, "CRS paranoia level, 1 to 4")
	only := flag.String("set", "", "comma-separated sets to run; empty runs all")
	misses := flag.String("misses", "", "write wrongly judged requests to this file")
	out := flag.String("out", "", "write the results as JSON to this file")
	flag.Parse()
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithRootFS(coreruleset.FS).WithDirectives(fmt.Sprintf(`
Include @coraza.conf-recommended
Include @crs-setup.conf.example
SecAction "id:900000,phase:1,pass,t:none,nolog,setvar:tx.blocking_paranoia_level=%d"
Include @owasp_crs/*.conf
SecRuleEngine On
SecAuditEngine Off
SecRequestBodyLimit 16777216
SecRequestBodyInMemoryLimit 16777216
`, *paranoia)))
	if err != nil {
		log.Fatal(err)
	}
	judge := func(req *http.Request, r replay.Record, _ int) (bool, string, any, error) {
		tx := waf.NewTransaction()
		defer tx.Close()
		tx.ProcessConnection("192.0.2.1", 1, "192.0.2.2", 80)
		tx.ProcessURI(req.URL.RequestURI(), req.Method, "HTTP/1.1")
		tx.AddRequestHeader("Host", req.Host)
		tx.SetServerName(req.Host)
		for k, vs := range req.Header {
			for _, v := range vs {
				tx.AddRequestHeader(k, v)
			}
		}
		if r.Data != "" {
			tx.AddRequestHeader("Content-Length", fmt.Sprint(len(r.Data)))
		}
		it := tx.ProcessRequestHeaders()
		if it == nil && r.Data != "" {
			var err error
			if it, _, err = tx.WriteRequestBody([]byte(r.Data)); err != nil {
				return false, "", nil, err
			}
		}
		if it == nil {
			var err error
			if it, err = tx.ProcessRequestBody(); err != nil {
				return false, "", nil, err
			}
		}
		if it == nil {
			return false, "allowed", nil, nil
		}
		// Rules without a message only steer the evaluation.
		var rules []string
		for _, m := range tx.MatchedRules() {
			if m.Message() != "" {
				rules = append(rules, fmt.Sprintf("%d %.120s", m.Rule().ID(), m.Data()))
			}
		}
		return true, fmt.Sprint(it.Status), rules, nil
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
