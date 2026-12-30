package waf

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestPackExamples(t *testing.T) {
	for _, r := range Default().Rules() {
		if err := r.SelfTest(); err != nil {
			t.Error(err)
		}
		if r.OWASP == "" || r.Mitre == "" {
			t.Errorf("%s has no OWASP or ATT&CK mapping", r.ID)
		}
	}
}

func FuzzParseRules(f *testing.F) {
	f.Add("- {id: AB-1000, name: a, category: b, severity: notice, paranoia: 1, operator: regex, pattern: x, tests: {match: [x], no_match: [y]}}")
	f.Add("- id: 1")
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParseRules(strings.NewReader(s)) })
}

func custom(change func(*Rule)) Rule {
	r := Rule{ID: "SHOP-1001", Name: "Coupon probing", Category: "Business logic", Severity: "critical", Paranoia: 1, Operator: "regex", Pattern: `coupon-\d{6}`, Tests: Tests{[]string{"coupon-123456"}, []string{"coupon"}}}
	change(&r)
	return r
}

func TestChanges(t *testing.T) {
	e, err := Changed(Changes{Disabled: []string{"XSS-1001", "XSS-1002", "XSS-1003", "XSS-1004"}, Custom: []Rule{custom(func(*Rule) {})}})
	if err != nil {
		t.Fatal(err)
	}
	o := Options{Threshold: 5}
	if e.InspectFields(map[string]string{"a": "<script>"}, o).Blocked || !e.InspectFields(map[string]string{"a": "coupon-123456"}, o).Blocked {
		t.Error("changes not applied")
	}
	if !Default().InspectFields(map[string]string{"a": "<script>"}, o).Blocked {
		t.Error("changes leaked into the built-in rules")
	}
	for name, change := range map[string]func(*Rule){
		"bad pattern":        func(r *Rule) { r.Pattern = "(" },
		"matches everything": func(r *Rule) { r.Pattern = "x*" },
		"failing example":    func(r *Rule) { r.Tests.Match = []string{"nothing"} },
		"wrong example":      func(r *Rule) { r.Tests.NoMatch = []string{"coupon-999999"} },
		"no examples":        func(r *Rule) { r.Tests = Tests{} },
		"taken ID":           func(r *Rule) { r.ID = "XSS-1001" },
		"bad ID":             func(r *Rule) { r.ID = "x" },
		"bad severity":       func(r *Rule) { r.Severity = "high" },
		"bad paranoia":       func(r *Rule) { r.Paranoia = 4 },
		"internal operator":  func(r *Rule) { r.Operator, r.Pattern = "libinjection_xss", "" },
		"short word":         func(r *Rule) { r.Operator, r.Pattern, r.Words = "words", "", []string{"a"} },
	} {
		if _, err := Changed(Changes{Custom: []Rule{custom(change)}}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := Changed(Changes{Disabled: []string{"NOPE-1000"}}); err == nil {
		t.Error("unknown rule disabled")
	}
}

func TestScoring(t *testing.T) {
	run := func(target string, paranoia int) Result {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.RawQuery = target
		got, err := Default().Inspect(r, nil, Options{Threshold: 5, Paranoia: paranoia})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	if got := run("a=1&a=2", 1); got.Score != 2 || got.Blocked {
		t.Errorf("repeated parameter alone: %+v", got)
	}
	// Two weak signals add up to a refusal.
	if got := run("a=%252525252541&a=2", 1); got.Score != 5 || !got.Blocked {
		t.Errorf("weak signals: %+v", got)
	}
	if got := run("ids[]=1&ids[]=2", 1); got.Score != 0 {
		t.Errorf("list parameter: %+v", got)
	}
	if one, two := run("a=<b>hi</b>", 1), run("a=<b>hi</b>", 2); one.Score != 0 || two.Score != 3 {
		t.Errorf("paranoia: %+v %+v", one, two)
	}
}

func TestExcerpts(t *testing.T) {
	e := func(name, value string) string {
		got := Default().InspectFields(map[string]string{name: value}, Options{Threshold: 5})
		if len(got.Matches) == 0 {
			t.Fatal("no match")
		}
		return got.Matches[0].Excerpt
	}
	if got := e("body.password", "<script>hunter2"); got != "[redacted]" {
		t.Error(got)
	}
	if got := e("q", "<script>"+strings.Repeat("x", 200)); got == "" || len(got) > 64 {
		t.Error(got)
	}
}

func TestWords(t *testing.T) {
	m := newMatcher([]string{"/.env", "/var/log/", "/env/x"})
	for v, want := range map[string]bool{".env": true, "a/.ENV?x": true, "/.environment": false, "x.env": false, "..//var\\\\log/y": true, "/var/logs": false, "env/x": true, "": false} {
		if _, got := m.find(v); got != want {
			t.Errorf("%q: %v", v, got)
		}
	}
}
