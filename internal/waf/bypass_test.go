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

func TestExclusions(t *testing.T) {
	r := httptest.NewRequest("GET", "/x?html=%3Cscript%3E&other=1", nil)
	if got, _ := Inspect(r, nil, 5, Exclusion{"XSS-1001", "query.html"}); got.Blocked {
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
	for _, s := range []string{"' or 1", "or 1=1", "union all select", "pg_sleep (", "; drop x", "< svg ", "javascript :", "<a onx =", "c:\\windows\\", "/etc/shadow", "| cat ", "$(x)", "`x`", "https://10.0.0.1/", "nikto", "\x00", "UNION \u017fELECT", "ma\u017fscan", "ni\u212ato"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		for _, v := range variants(s) {
			for i := range rules {
				if rules[i].re.MatchString(v) && !rules[i].matches(v) {
					t.Fatalf("%s skipped for %q", rules[i].ID, v)
				}
			}
		}
	})
}
