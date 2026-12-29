// Package waf provides the first, explainable rule pack for the local lab.
package waf

import (
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Score    int    `json:"score"`
	re       *regexp.Regexp
}
type Match struct {
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Field    string `json:"field"`
	Score    int    `json:"score"`
}
type Result struct {
	Score   int     `json:"score"`
	Matches []Match `json:"matches"`
	Blocked bool    `json:"blocked"`
}

var rules = []Rule{
	{ID: "SQLI-1001", Name: "SQL boolean injection", Category: "SQL injection", Pattern: `(?i)(?:['"\x60]\s*(?:or|and)\s+['"\w]|\b(?:or|and)\s+\d+\s*=\s*\d+)`, Score: 5},
	{ID: "SQLI-1002", Name: "UNION SELECT injection", Category: "SQL injection", Pattern: `(?i)\bunion\s+(?:all\s+)?select\b`, Score: 5},
	{ID: "SQLI-1003", Name: "SQL time delay or destructive statement", Category: "SQL injection", Pattern: `(?i)(?:\b(?:sleep|benchmark|pg_sleep)\s*\(|;\s*(?:drop|delete|insert|update)\b)`, Score: 5},
	{ID: "XSS-1001", Name: "Executable HTML tag", Category: "Cross-site scripting", Pattern: `(?i)<\s*(?:script|iframe|object|embed|svg)\b`, Score: 5},
	{ID: "XSS-1002", Name: "HTML event handler or script URI", Category: "Cross-site scripting", Pattern: `(?i)(?:<[^>]*\bon\w+\s*=|javascript\s*:)`, Score: 5},
	{ID: "PATH-1001", Name: "Path traversal", Category: "Path traversal", Pattern: `(?:\.\.[/\\]|/etc/(?:passwd|shadow)|[a-z]:\\windows\\)`, Score: 5},
	{ID: "CMDI-1001", Name: "Shell command chaining", Category: "Command injection", Pattern: `(?i)(?:[;|&]\s*(?:cat|id|whoami|curl|wget|bash|sh|powershell|rm)\b|\$\([^)]*\)|\x60[^\x60]+\x60)`, Score: 5},
	{ID: "SSRF-1001", Name: "Internal network URL", Category: "SSRF", Pattern: `(?i)https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|169\.254\.169\.254|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2}|\[::1\])(?:[:/]|$)`, Score: 5},
	{ID: "SCAN-1001", Name: "Known scanner fingerprint", Category: "Scanner", Pattern: `(?i)\b(?:sqlmap|nikto|nuclei|masscan|acunetix)\b`, Score: 5},
	{ID: "PROTO-1001", Name: "Null byte", Category: "Protocol anomaly", Pattern: "\x00", Score: 5},
}
var comments = regexp.MustCompile(`/\*.*?\*/`)

func init() {
	for i := range rules {
		rules[i].re = regexp.MustCompile(rules[i].Pattern)
	}
}
func Rules() []Rule { return append([]Rule(nil), rules...) }
func Normalize(s string) string {
	for i := 0; i < 3; i++ {
		d, e := url.QueryUnescape(s)
		if e != nil || d == s {
			break
		}
		s = d
	}
	s = html.UnescapeString(s)
	s = strings.ToLower(s)
	s = comments.ReplaceAllString(s, "")
	return strings.Join(strings.Fields(s), " ")
}
func InspectFields(fields map[string]string, threshold int) Result {
	result := Result{Matches: []Match{}}
	seen := map[string]bool{}
	for field, value := range fields {
		value = Normalize(value)
		for _, rule := range rules {
			if !seen[rule.ID] && rule.re.MatchString(value) {
				result.Matches = append(result.Matches, Match{rule.ID, rule.Name, rule.Category, field, rule.Score})
				result.Score += rule.Score
				seen[rule.ID] = true
			}
		}
	}
	result.Blocked = result.Score >= threshold
	return result
}
func Inspect(r *http.Request, body []byte, threshold int) (Result, error) {
	fields := map[string]string{"path": r.URL.EscapedPath()}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return Result{}, fmt.Errorf("invalid query")
	}
	for k, vs := range query {
		fields["query.name."+k] = k
		fields["query."+k] = strings.Join(vs, " ")
	}
	for _, k := range []string{"User-Agent", "Referer", "Cookie"} {
		fields["header."+k] = r.Header.Get(k)
	}
	ct := strings.ToLower(strings.Split(r.Header.Get("Content-Type"), ";")[0])
	if len(body) > 0 {
		switch ct {
		case "application/json":
			var value any
			if err := json.Unmarshal(body, &value); err != nil {
				return Result{}, fmt.Errorf("invalid JSON")
			}
			var walk func(any, string, int) error
			walk = func(v any, path string, depth int) error {
				if depth > 32 {
					return fmt.Errorf("JSON too deep")
				}
				switch x := v.(type) {
				case string:
					fields[path] = x
				case map[string]any:
					for k, v := range x {
						fields[path+".key."+k] = k
						if err := walk(v, path+"."+k, depth+1); err != nil {
							return err
						}
					}
				case []any:
					for i, v := range x {
						if err := walk(v, fmt.Sprintf("%s[%d]", path, i), depth+1); err != nil {
							return err
						}
					}
				}
				return nil
			}
			if err := walk(value, "body", 0); err != nil {
				return Result{}, err
			}
		case "application/x-www-form-urlencoded":
			values, e := url.ParseQuery(string(body))
			if e != nil {
				return Result{}, e
			}
			for k, vs := range values {
				fields["form.name."+k] = k
				fields["form."+k] = strings.Join(vs, " ")
			}
		default:
			fields["body"] = string(body)
		}
	}
	return InspectFields(fields, threshold), nil
}
