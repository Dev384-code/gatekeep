// Package waf provides the first, explainable rule pack for the local lab.
package waf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type Rule struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Score    int    `json:"score"`
	re       *regexp.Regexp
	// needs lists substrings, one of which appears in every possible match. The
	// regular expression only runs when one is present, which is much cheaper.
	needs []string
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
	{ID: "SQLI-1001", Name: "SQL boolean injection", Category: "SQL injection", Pattern: `(?i)(?:['"\x60]\s*(?:or|and)\s+['"\w]|\b(?:or|and)\s+\d+\s*=\s*\d+)`, Score: 5, needs: []string{"'", "\"", "`", "="}},
	{ID: "SQLI-1002", Name: "UNION SELECT injection", Category: "SQL injection", Pattern: `(?i)\bunion\s+(?:all\s+)?select\b`, Score: 5, needs: []string{"union"}},
	{ID: "SQLI-1003", Name: "SQL time delay or destructive statement", Category: "SQL injection", Pattern: `(?i)(?:\b(?:sleep|benchmark|pg_sleep)\s*\(|;\s*(?:drop|delete|insert|update)\b)`, Score: 5, needs: []string{"(", ";"}},
	{ID: "XSS-1001", Name: "Executable HTML tag", Category: "Cross-site scripting", Pattern: `(?i)<\s*(?:script|iframe|object|embed|svg)\b`, Score: 5, needs: []string{"<"}},
	{ID: "XSS-1002", Name: "HTML event handler or script URI", Category: "Cross-site scripting", Pattern: `(?i)(?:<[^>]*\bon\w+\s*=|javascript\s*:)`, Score: 5, needs: []string{"<", "javascript"}},
	{ID: "PATH-1001", Name: "Path traversal", Category: "Path traversal", Pattern: `(?:\.\.[/\\]|/etc/(?:passwd|shadow)|[a-z]:\\windows\\)`, Score: 5, needs: []string{"..", "/etc/", "windows"}},
	{ID: "CMDI-1001", Name: "Shell command chaining", Category: "Command injection", Pattern: `(?i)(?:[;|&]\s*(?:cat|id|whoami|curl|wget|bash|sh|powershell|rm)\b|\$\([^)]*\)|\x60[^\x60]+\x60)`, Score: 5, needs: []string{";", "|", "&", "$(", "`"}},
	{ID: "SSRF-1001", Name: "Internal network URL", Category: "SSRF", Pattern: `(?i)https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|169\.254\.169\.254|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2}|\[::1\])(?:[:/]|$)`, Score: 5, needs: []string{"http"}},
	{ID: "SCAN-1001", Name: "Known scanner fingerprint", Category: "Scanner", Pattern: `(?i)\b(?:sqlmap|nikto|nuclei|masscan|acunetix)\b`, Score: 5, needs: []string{"sqlmap", "nikto", "nuclei", "masscan", "acunetix"}},
	{ID: "PROTO-1001", Name: "Null byte", Category: "Protocol anomaly", Pattern: "\x00", Score: 5, needs: []string{"\x00"}},
}

func init() {
	for i := range rules {
		rules[i].re = regexp.MustCompile(rules[i].Pattern)
	}
}
func Rules() []Rule { return append([]Rule(nil), rules...) }

// Exclusion disables one rule for one field, or for all fields when Field is empty.
type Exclusion struct {
	Rule  string `yaml:"rule" json:"rule"`
	Field string `yaml:"field" json:"field,omitempty"`
}

func (r *Rule) matches(v string) bool {
	for _, n := range r.needs {
		if strings.Contains(v, n) {
			return r.re.MatchString(v)
		}
	}
	return false
}

func Known(id string) bool {
	for _, r := range rules {
		if r.ID == id {
			return true
		}
	}
	return false
}

type field struct{ name, value string }

func evaluate(fields []field, threshold int, exclusions []Exclusion) Result {
	result := Result{Matches: []Match{}}
	seen := map[string]bool{}
	excluded := func(rule, name string) bool {
		for _, e := range exclusions {
			if e.Rule == rule && (e.Field == "" || e.Field == name) {
				return true
			}
		}
		return false
	}
	for _, f := range fields {
		values := variants(f.value)
		for _, rule := range rules {
			// Uploaded files may legitimately contain null bytes.
			if seen[rule.ID] || excluded(rule.ID, f.name) || (rule.ID == "PROTO-1001" && strings.HasPrefix(f.name, "file.")) {
				continue
			}
			for _, v := range values {
				if rule.matches(v) {
					// Names can come from the client; keep events small.
					name := f.name
					if len(name) > 128 {
						name = strings.ToValidUTF8(name[:128], "")
					}
					result.Matches = append(result.Matches, Match{rule.ID, rule.Name, rule.Category, name, rule.Score})
					result.Score += rule.Score
					seen[rule.ID] = true
					break
				}
			}
		}
	}
	result.Blocked = result.Score >= threshold
	return result
}

func InspectFields(values map[string]string, threshold int) Result {
	fields := make([]field, 0, len(values))
	for k, v := range values {
		fields = append(fields, field{k, v})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].name < fields[j].name })
	return evaluate(fields, threshold, nil)
}

func addValues(fields []field, kind string, values url.Values) []field {
	for k, vs := range values {
		// Joined, because some servers concatenate repeated parameters.
		fields = append(fields, field{kind + ".name." + k, k}, field{kind + "." + k, strings.Join(vs, " ")})
	}
	return fields
}

// walkJSON reads tokens rather than decoding into a map, so that every value of
// a duplicated key is inspected, not just the one Go would keep.
func walkJSON(body []byte) ([]field, error) {
	d := json.NewDecoder(bytes.NewReader(body))
	d.UseNumber()
	var fields []field
	var walk func(string, int) error
	walk = func(path string, depth int) error {
		if depth > 32 {
			return errors.New("JSON too deep")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		switch x := t.(type) {
		case string:
			fields = append(fields, field{path, x})
		case json.Delim:
			for i := 0; d.More(); i++ {
				next := fmt.Sprintf("%s[%d]", path, i)
				if x == '{' {
					k, err := d.Token()
					if err != nil {
						return err
					}
					name, _ := k.(string)
					next = path + "." + name
					fields = append(fields, field{path + ".key." + name, name})
				}
				if err := walk(next, depth+1); err != nil {
					return err
				}
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk("body", 0); err != nil {
		return nil, fmt.Errorf("invalid JSON: %w", err)
	}
	if _, err := d.Token(); err != io.EOF {
		return nil, errors.New("invalid JSON: trailing data")
	}
	return fields, nil
}

func walkMultipart(body []byte, boundary string) ([]field, error) {
	var fields []field
	m := multipart.NewReader(bytes.NewReader(body), boundary)
	for n := 0; ; n++ {
		p, err := m.NextRawPart()
		if err == io.EOF && n > 0 {
			return fields, nil
		}
		if err != nil || n >= 1000 {
			return nil, errors.New("invalid multipart body")
		}
		data, err := io.ReadAll(p)
		if err != nil {
			return nil, errors.New("invalid multipart body")
		}
		// The raw header is inspected because FileName strips directories.
		fields = append(fields, field{"form.disposition", p.Header.Get("Content-Disposition")})
		kind := "form."
		if p.FileName() != "" {
			kind = "file."
		}
		fields = append(fields, field{kind + p.FormName(), string(data)})
	}
}

// Inspect returns an error for bodies it cannot interpret; callers must refuse
// those requests, since the upstream might interpret them.
func Inspect(r *http.Request, body []byte, threshold int, exclusions ...Exclusion) (Result, error) {
	fields := []field{{"path", r.URL.EscapedPath()}}
	query, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return Result{}, errors.New("invalid query")
	}
	fields = addValues(fields, "query", query)
	for _, k := range []string{"User-Agent", "Referer", "Cookie"} {
		fields = append(fields, field{"header." + k, strings.Join(r.Header.Values(k), " ")})
	}
	if len(body) > 0 {
		if e := strings.TrimSpace(r.Header.Get("Content-Encoding")); e != "" && !strings.EqualFold(e, "identity") {
			return Result{}, errors.New("compressed bodies are not supported")
		}
		types := r.Header.Values("Content-Type")
		if len(types) > 1 {
			return Result{}, errors.New("repeated content type")
		}
		var ct string
		var params map[string]string
		if len(types) == 1 {
			if ct, params, err = mime.ParseMediaType(types[0]); err != nil {
				return Result{}, errors.New("invalid content type")
			}
		}
		switch strings.ToLower(params["charset"]) {
		case "", "utf-8", "us-ascii", "iso-8859-1":
		default:
			return Result{}, errors.New("unsupported charset")
		}
		var more []field
		switch {
		case ct == "application/json" || strings.HasSuffix(ct, "+json"):
			more, err = walkJSON(body)
		case ct == "application/x-www-form-urlencoded":
			var values url.Values
			if values, err = url.ParseQuery(string(body)); err == nil {
				more = addValues(nil, "form", values)
			}
		case strings.HasPrefix(ct, "multipart/"):
			more, err = walkMultipart(body, params["boundary"])
		default:
			more = []field{{"body", string(body)}}
			// Many servers parse JSON whatever the declared type, and JSON
			// escapes would hide a payload from the raw inspection.
			if parsed, e := walkJSON(body); e == nil {
				more = append(more, parsed...)
			}
		}
		if err != nil {
			return Result{}, err
		}
		fields = append(fields, more...)
	}
	return evaluate(fields, threshold, exclusions), nil
}
