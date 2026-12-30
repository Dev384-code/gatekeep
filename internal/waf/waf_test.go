package waf

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// Inspect and InspectFields use the built-in rules at the default level.
func Inspect(r *http.Request, body []byte, threshold int, x ...Exclusion) (Result, error) {
	return Default().Inspect(r, body, Options{Threshold: threshold, Exclusions: x})
}
func InspectFields(values map[string]string, threshold int) Result {
	return Default().InspectFields(values, Options{Threshold: threshold})
}

func TestRules(t *testing.T) {
	for _, payload := range []string{"' OR 1=1 --", "1 UNION SELECT password FROM users", "<script>alert(1)</script>", "<img src=x onerror=alert(1)>", "%252e%252e%252fetc/passwd", "; whoami", "http://169.254.169.254/latest/meta-data/", "sqlmap/1.8", "%00", "; drop table users"} {
		t.Run(payload, func(t *testing.T) {
			if !InspectFields(map[string]string{"test": payload}, 5).Blocked {
				t.Fatal("attack not detected")
			}
		})
	}
	for _, payload := range []string{"O'Brien", "Oregon", "Order of 1=1 widgets", "Please select a hoodie", "a + b = c", "日本語のレビュー", "https://example.com/products", "drop shoulder hoodie"} {
		t.Run(payload, func(t *testing.T) {
			if InspectFields(map[string]string{"test": payload}, 5).Blocked {
				t.Fatal("benign input blocked")
			}
		})
	}
}
func TestRequestTargets(t *testing.T) {
	r := httptest.NewRequest("POST", "/api/reviews", nil)
	r.Header.Set("Content-Type", "application/json")
	got, err := Inspect(r, []byte(`{"review":{"body":"<script>alert(1)</script>"}}`), 5)
	if err != nil || !got.Blocked {
		t.Fatal("nested JSON bypass", err)
	}
	if _, err = Inspect(r, []byte(`{"broken":`), 5); err == nil {
		t.Fatal("malformed JSON accepted")
	}
	deep := strings.Repeat("[", 35) + `"hello"` + strings.Repeat("]", 35)
	if _, err = Inspect(r, []byte(deep), 5); err == nil {
		t.Fatal("depth limit missing")
	}
	r = httptest.NewRequest("GET", "/api/products?search=hoodie", nil)
	r.Header.Set("User-Agent", "sqlmap/1.8")
	got, err = Inspect(r, nil, 5)
	if err != nil || !got.Blocked {
		t.Fatal("scanner bypass")
	}
}
func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"%252e%252e%252f", "%zz", "こんにちは", "<script>", "\x00"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _ = Normalize(s) })
}
