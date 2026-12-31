// Package waf inspects requests with explainable rules, which live in packs/.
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
	"strings"
)

type Match struct {
	RuleID   string `json:"rule_id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Field    string `json:"field"`
	Excerpt  string `json:"excerpt,omitempty"`
	Mitre    string `json:"mitre,omitempty"`
	Score    int    `json:"score"`
}
type Result struct {
	Score   int     `json:"score"`
	Matches []Match `json:"matches"`
	Blocked bool    `json:"blocked"`
}

// Exclusion disables one rule for one field, or for all fields when Field is empty.
type Exclusion struct {
	Rule  string `yaml:"rule" json:"rule"`
	Field string `yaml:"field" json:"field,omitempty"`
}

type field struct {
	name, value string
	minor       bool // a header that only allHeaders rules inspect
}

// parseValues splits a query like url.ParseQuery, but keeps what that rejects:
// semicolons stay in the value and malformed escapes stay as they are, so the
// text is inspected instead of the request being refused.
func parseValues(raw string) url.Values {
	values := url.Values{}
	for _, pair := range strings.Split(raw, "&") {
		if pair != "" {
			k, v, _ := strings.Cut(pair, "=")
			values.Add(unescape(k), unescape(v))
		}
	}
	return values
}

func addValues(fields []field, kind string, values url.Values) []field {
	for k, vs := range values {
		// Joined, because some servers concatenate repeated parameters.
		fields = append(fields, field{name: kind + ".name." + k, value: k}, field{name: kind + "." + k, value: strings.Join(vs, " ")})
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
			fields = append(fields, field{name: path, value: x})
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
					fields = append(fields, field{name: path + ".key." + name, value: name})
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

// once reduces "a/b, a/b" to "a/b". Browsers send that when a script sets the
// type twice. Differing types stay as they are, and so are refused.
func once(contentType string) string {
	first, rest, repeated := strings.Cut(contentType, ",")
	for repeated {
		var next string
		next, rest, repeated = strings.Cut(rest, ",")
		if !strings.EqualFold(strings.TrimSpace(next), strings.TrimSpace(first)) {
			return contentType
		}
	}
	return first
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
		fields = append(fields, field{name: "form.disposition", value: p.Header.Get("Content-Disposition")})
		kind := "form."
		if p.FileName() != "" {
			kind = "file."
		}
		fields = append(fields, field{name: kind + p.FormName(), value: string(data)})
	}
}

// Inspect returns an error for bodies it cannot interpret; callers must refuse
// those requests, since the upstream might interpret them.
func (e *Engine) Inspect(r *http.Request, body []byte, o Options) (Result, error) {
	fields := addValues([]field{{name: "path", value: r.URL.EscapedPath()}}, "query", parseValues(r.URL.RawQuery))
	for k, vs := range r.Header {
		if k == "Cookie" {
			// One at a time: the separators would look like command chaining.
			for _, c := range strings.Split(strings.Join(vs, ";"), ";") {
				name, _, _ := strings.Cut(strings.TrimSpace(c), "=")
				fields = append(fields, field{name: "cookie." + name, value: c})
			}
			continue
		}
		fields = append(fields, field{name: "header." + k, value: strings.Join(vs, " "), minor: k != "User-Agent" && k != "Referer"})
	}
	var err error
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
			if ct, params, err = mime.ParseMediaType(once(types[0])); err != nil {
				return Result{}, errors.New("invalid content type")
			}
		}
		switch strings.ToLower(params["charset"]) {
		case "", "utf-8", "utf8", "us-ascii", "iso-8859-1", "latin1", "windows-1252":
		default:
			return Result{}, errors.New("unsupported charset")
		}
		var more []field
		switch {
		case ct == "application/json" || strings.HasSuffix(ct, "+json"):
			more, err = walkJSON(body)
		case ct == "application/x-www-form-urlencoded":
			more = addValues(nil, "form", parseValues(string(body)))
		case strings.HasPrefix(ct, "multipart/"):
			more, err = walkMultipart(body, params["boundary"])
		default:
			more = []field{{name: "body", value: string(body)}}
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
	return e.evaluate(fields, structure(r, body, fields), o), nil
}

// structure lists the names of the structural checks that a request fails.
func structure(r *http.Request, body []byte, fields []field) []string {
	var failed []string
	if len(body) > 0 && r.Header.Get("Content-Type") == "" {
		failed = append(failed, "untyped_body")
	}
	seen := map[string]bool{}
	pairs := strings.Split(r.URL.RawQuery, "&")
	for _, p := range pairs {
		k, _, _ := strings.Cut(p, "=")
		k = unescape(k)
		// "ids[]=1&ids[]=2" is how many frameworks send a list.
		if p != "" && !strings.HasSuffix(k, "[]") && seen[k] {
			failed = append(failed, "repeated_parameter")
			break
		}
		seen[k] = true
	}
	if len(pairs) > 255 {
		failed = append(failed, "many_parameters")
	}
	for _, f := range fields {
		if !f.minor && f.name != "body" && !strings.HasPrefix(f.name, "file.") && !settled(f.value) {
			return append(failed, "still_encoded")
		}
	}
	return failed
}
