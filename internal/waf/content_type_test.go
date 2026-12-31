package waf

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// Seen in recorded traffic: a site's script set the type twice.
func TestRepeatedContentType(t *testing.T) {
	inspect := func(contentType, body string) (Result, error) {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("Content-Type", contentType)
		return Default().Inspect(r, []byte(body), Options{Threshold: 5, Paranoia: 1})
	}
	if res, err := inspect("application/json, application/json", `{"a":"hello"}`); err != nil || res.Blocked {
		t.Fatal("ordinary request refused:", res, err)
	}
	if res, err := inspect("application/json,application/JSON", `{"a":"\u003cscript\u003ealert(1)\u003c/script\u003e"}`); err != nil || !res.Blocked {
		t.Fatal("attack not found:", res, err)
	}
	for _, ct := range []string{"application/json, text/plain", "application/json,", "application/json" + strings.Repeat(", application/json", 3) + ", x/y"} {
		if _, err := inspect(ct, `{}`); err == nil {
			t.Fatal("ambiguous type accepted:", ct)
		}
	}
}
