package waf

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBypasses(t *testing.T) {
	for name, payload := range map[string]string{
		"malformed escape":   "%3Cscript%3E%zz",
		"comment separator":  "1 union/**/select 1",
		"comment in keyword": "1 un/**/ion select 1",
		"multiline comment":  "1 union/*\n*/select 1",
		"versioned comment":  "1 /*!50000union*/ select 1",
		"fullwidth":          "＜script＞",
		"entity then escape": "&#37;3Cscript%3E",
	} {
		if !InspectFields(map[string]string{"x": payload}, 5).Blocked {
			t.Errorf("%s bypassed", name)
		}
	}
	multipart := func(disposition, body string) string {
		return "--b\r\nContent-Disposition: form-data; " + disposition + "\r\n\r\n" + body + "\r\n--b--\r\n"
	}
	for _, tc := range []struct {
		name, ct, encoding, body string
		blocked, fail            bool
	}{
		{"duplicate key", "application/json", "", `{"a":"<script>","a":"x"}`, true, false},
		{"escaped JSON as text", "text/plain", "", `{"a":"\u003cscript\u003e"}`, true, false},
		{"escaped JSON untyped", "", "", `{"a":"\u003cscript\u003e"}`, true, false},
		{"JSON suffix", "application/vnd.api+json", "", `{"a":"\u003cscript\u003e"}`, true, false},
		{"JSON trailing", "application/json", "", `{} {}`, false, true},
		{"gzip", "application/json", "gzip", "x", false, true},
		{"utf-7", "text/html; charset=utf-7", "", "+ADw-script+AD4-", false, true},
		{"form", "application/x-www-form-urlencoded", "", "a=%3Cscript%3E", true, false},
		{"multipart field", "multipart/form-data; boundary=b", "", multipart(`name="a"`, "<script>"), true, false},
		{"multipart filename", "multipart/form-data; boundary=b", "", multipart(`name="a"; filename="../../x"`, "hi"), true, false},
		{"binary upload", "multipart/form-data; boundary=b", "", multipart(`name="a"; filename="x.bin"`, "\x00\x01"), false, false},
		{"broken multipart", "multipart/form-data; boundary=b", "", "nothing", false, true},
		{"benign JSON", "application/json", "", `{"a":[1,true,null,{"b":"hi"}]}`, false, false},
	} {
		r := httptest.NewRequest("POST", "/x", nil)
		if tc.ct != "" {
			r.Header.Set("Content-Type", tc.ct)
		}
		r.Header.Set("Content-Encoding", tc.encoding)
		got, err := Inspect(r, []byte(tc.body), 5)
		if got.Blocked != tc.blocked || (err != nil) != tc.fail {
			t.Errorf("%s: %+v %v", tc.name, got, err)
		}
	}
}

// The corpus itself is not in the repository, so these keep what it taught.
func TestCorpusLessons(t *testing.T) {
	inspect := func(target, header, value string) Result {
		r := httptest.NewRequest("GET", "/", nil)
		r.URL.RawQuery = target
		if header != "" {
			r.Header.Set(header, value)
		}
		got, err := Inspect(r, nil, 5)
		if err != nil {
			t.Errorf("%s %s: %v", target, value, err)
		}
		return got
	}
	for _, tc := range [][3]string{
		{"q=${jndi:ldap://x/a}"},
		{"q=${${::-j}${::-n}di:ldap://x/a}"},
		{"", "X-Api-Version", "${jndi:ldap://x/a}"},
		{"", "User-Agent", "() { :; }; echo x"},
		{"", "Accept", "() { :; }; echo x"},
		{"q=<!DOCTYPE a [<!ENTITY b SYSTEM 'file:///x'>]>"},
		{"f=..%c0%af..%c0%afx"},
		{"f=..%c1%9c..%c1%9cx"},
		{"f=%u002e%u002e%u002fx"},
		{"f=0x2e0x2e/x"},
		{"f=x%c0%9vboot.ini"},
		{"f=/etc/passwd"},
		{"q=1;ls -la"},
		{"q=ipconfig /all"},
		{"q=1 and 1=1"},
		{"q=x') or ('a'='a"},
		{"q=1 union(select 2)"},
		{"q=admin'--"},
		{"q=%22 onfocus=%22alert(1)%22"},
		{"q=vbscript:x"},
		{"", "Cookie", "a=1; b=<script>"},
	} {
		if !inspect(tc[0], tc[1], tc[2]).Blocked {
			t.Errorf("missed %q", tc)
		}
	}
	for _, tc := range [][3]string{
		{"family=Inter:wght@400;700&display=swap"},
		{"filter=(type eq \"Deal\" AND language co \"en\")"},
		{"q=more...\\\" text"},
		{"q=100%"},
		{"q=`cn=category`"},
		{"q=rock and roll; ideas"},
		{"q=select a gift from the list"},
		{"", "Cookie", "_dd_s=logs=1&id=5f2c&created=1; id=7; type=a"},
		{"", "Cookie", "refresh_token=ab-xp_Q9z"},
		{"", "Accept", "text/html;q=0.9,*/*;q=0.8"},
	} {
		if got := inspect(tc[0], tc[1], tc[2]); got.Blocked {
			t.Errorf("wrongly refused %q: %+v", tc, got.Matches)
		}
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("Content-Type", "application/x-protobuf")
	if got, err := Inspect(r, []byte("\x00\x01\x02"), 5); err != nil || got.Blocked {
		t.Errorf("binary body: %+v %v", got, err)
	}
}

func TestExclusions(t *testing.T) {
	r := httptest.NewRequest("GET", "/x?html=%3Cscript%3E&other=1", nil)
	if got, _ := Inspect(r, nil, 5, Exclusion{"XSS-1001", "query.html"}, Exclusion{"XSS-1004", "query.html"}); got.Blocked {
		t.Error("exclusion ignored")
	}
	if got, _ := Inspect(r, nil, 5, Exclusion{"XSS-1001", "query.other"}); !got.Blocked {
		t.Error("exclusion too broad")
	}
}

func BenchmarkInspect(b *testing.B) {
	body := []byte(`{"review":"` + strings.Repeat("a perfectly ordinary sentence. ", 30) + `"}`)
	r := httptest.NewRequest("POST", "/api/reviews?page=2", nil)
	r.Header.Set("Content-Type", "application/json")
	for b.Loop() {
		if _, err := Inspect(r, body, 5); err != nil {
			b.Fatal(err)
		}
	}
}

// FuzzPrefilter checks that skipping a rule never hides a match.
func FuzzPrefilter(f *testing.F) {
	for _, s := range []string{"' or 1", "or 1=1", "union all select", "pg_sleep (", "; drop x", "< svg ", "javascript :", "<a onx =", "c:\\windows\\", "/etc/shadow", "| cat ", "$(x)", "`x`", "https://10.0.0.1/", "nikto", "\x00", "UNION \u017fELECT", "${jndi:x", "() { :; }", "<!entity x", "ipconfig /all", "boot.ini", "..\\x", "(select x", "' or true", "a'--", "phpinfo()", "/bin/sh", "@@version", "union(select", "&& ls -l", "vbscript:", "having 1=1", "xi:include", "ma\u017fscan", "ni\u212ato"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range variants(s) {
			for i := range builtin.rules {
				r := &builtin.rules[i]
				if _, found := r.find(v); r.Operator == "regex" && !found && r.re.MatchString(v) {
					t.Fatalf("%s skipped for %q", r.ID, v)
				}
			}
		}
	})
}
