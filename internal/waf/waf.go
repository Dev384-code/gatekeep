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
	"slices"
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
	// also, when set, is a second group of which one must occur too.
	also []string
	// allHeaders applies the rule to every header, not only the usual ones.
	allHeaders bool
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
	{ID: "SQLI-1001", Name: "SQL boolean injection", Category: "SQL injection", Pattern: `(?i)(?:['"][)\s]*\b(?:or|and)\s+\(*(?:true|false|exists)\b|['"\x60][)\s]*(?:\bor\b|\band\b|\|\||&&)[^&=<>]{0,40}(?:[=<>]|\blike\b|\bis\s+(?:not\s+)?null\b|\bin\s*\()|\b(?:or|and)\s+\(?\d+\s*(?:=|<|>|like\b)\s*\(?['"]?\w|^\W{0,3}(?:or|and)\s+[^\s=]+\s*(?:=|<|>|like\b))`, Score: 5, needs: []string{`or`, `and`, `||`, `&&`}, also: []string{`=`, `<`, `>`, `like`, `null`, `in(`, `in (`, `true`, `false`, `exists`}},
	{ID: "SQLI-1002", Name: "UNION SELECT injection", Category: "SQL injection", Pattern: `(?i)\bunion[\s(]+(?:all[\s(]+|distinct[\s(]+)?select`, Score: 5, needs: []string{`union`}},
	{ID: "SQLI-1003", Name: "SQL time delay or destructive statement", Category: "SQL injection", Pattern: `(?i)(?:\b(?:sleep|benchmark|pg_sleep|randomblob)\s*\(\s*['"\d(]|\bwaitfor\s+delay\b|;\s*(?:drop|delete|insert|update|exec|shutdown|declare)\b\s+[\w@'"]|;\s*shutdown\b)`, Score: 5, needs: []string{`(`, `waitfor`, `;`}},
	{ID: "SQLI-1004", Name: "Database functions and system tables", Category: "SQL injection", Pattern: `(?i)(?:\binformation_schema\b|@@(?:version|hostname|datadir|servername)|\bload_file\s*\(|\bxp_(?:cmdshell|dirtree|fileexist|subdirs|reg(?:read|write|delete)\w*|servicecontrol|availablemedia|enumerrorlogs)\b|\bdbms_\w+\.|\butl_(?:http|inaddr)\b|\bpg_(?:catalog|user|shadow|read_file)\b|\bsys(?:objects|columns)\b|\binto\s+(?:out|dump)file\b|\bsysibm\.|\bconvert\s*\(\s*int\b|\b(?:extractvalue|updatexml)\s*\(|\bcurrent_setting\s*\()`, Score: 5, needs: []string{`information_schema`, `@@`, `load_file`, `xp_`, `dbms_`, `utl_`, `pg_`, `sysobjects`, `syscolumns`, `sysibm`, `into`, `convert`, `extractvalue`, `updatexml`, `current_setting`}},
	{ID: "SQLI-1005", Name: "Injected SELECT statement", Category: "SQL injection", Pattern: `(?i)(?:\(\s*select\b[\s(@*'"\w]|\bselect\s*(?:@|\*|null\b|\(|(?:char|chr|concat|count|user|version|database|mid|substring|ascii|if|case)\s*\()|\bselect\b.{1,120}\bfrom\s+(?:dual|users|mysql\.|all_tables|user_tables|v\$)|\bhaving\s+['"]?\d+['"]?\s*[=<>]|\b(?:order|group)\s+by\s+\d+(?:\s*,\s*\d+)*\s*(?:--|#|/\*|$))`, Score: 5, needs: []string{`select`, `having`, `order by`, `group by`}},
	{ID: "SQLI-1006", Name: "SQL string closed and commented out", Category: "SQL injection", Pattern: `(?i)(?:['"][)\s;]*(?:--|/\*)|['"][)\s]*#\s*$|^\w{0,20}['"][)\s]*;?\s*(?:--|#))`, Score: 5, needs: []string{`'`, `"`}},
	{ID: "XSS-1001", Name: "Executable HTML tag", Category: "Cross-site scripting", Pattern: `(?i)<\s*/?\s*(?:script|iframe|object|embed|svg|applet|base\s|meta\s+http|link\s+rel\s*=\s*['"]?(?:stylesheet|import)[^>]*(?:javascript|https?):)`, Score: 5, needs: []string{`<`}},
	{ID: "XSS-1002", Name: "HTML event handler or script URI", Category: "Cross-site scripting", Pattern: `(?i)(?:<[^>]*[\s"'/]on[a-z]{3,40}\s*=|(?:^|[\s"'/>])on[a-z]{3,40}\s*=\s*['"]?[^&'"<>]{0,60}[(\x60]|(?:java|vb|live)script\s*:|-moz-binding|\bexpression\s*\(\s*['"(]?(?:alert|prompt|confirm|document|window|eval)|<style[^>]*(?:javascript|@import)|<style[^<]*(?:javascript:|@import\s*['"(]))`, Score: 5, needs: []string{`on`, `script`, `-moz-binding`, `expression`, `<style`}, also: []string{`=`, `:`, `-moz-binding`, `(`, `<style`}},
	{ID: "XSS-1003", Name: "Script calling browser functions", Category: "Cross-site scripting", Pattern: `(?i)(?:(?:^|[^.\w])(?:alert|prompt|confirm)\s*(?:\?\.)?\s*[(\x60]\s*(?:['"/\d)]|document|string|xss)|\bdocument\s*\.\s*(?:cookie|write|vulnerable)\b\s*[=(]|\bstring\s*\.\s*fromcharcode\s*\()`, Score: 5, needs: []string{`alert`, `prompt`, `confirm`, `document`, `fromcharcode`}},
	{ID: "PATH-1001", Name: "Path traversal", Category: "Path traversal", Pattern: `(?:(?:^|[^.])\.[\x00-\x1f\x7f^?]{0,3}\.[\x00-\x1f\x7f\x{fffd}^?]{0,8}[/\\]|\.{4,}(?://|\\\\))`, Score: 5, needs: []string{`.`}, also: []string{`/`, `\`}},
	{ID: "PATH-1002", Name: "Sensitive system file", Category: "Path traversal", Pattern: `(?i)(?:(?:\b|%\w\w)etc(?:%\w\w|[^\w\s]){1,40}(?:passwd|shadow|hosts|issue|group|sudoers|crontab|ssh|apache2|httpd|mysql)\b|boot\.ini\b|\bwin\.ini\b|windows(?:%\w\w|[^\w\s]){1,40}(?:system32|win\.ini|repair)\b|[/\\]proc[/\\](?:self|version|\d+)\b|\bweb-inf\b|\bphp://(?:filter|input)|\b(?:file|expect|phar|zip)://)`, Score: 5, needs: []string{`etc`, `boot.ini`, `win.ini`, `windows`, `proc`, `web-inf`, `://`}},
	{ID: "CMDI-1001", Name: "Shell command chaining", Category: "Command injection", Pattern: `(?i)(?:(?:[;|]|&&)\s*(?:/?(?:usr/)?s?bin/)?(?:cat|ls|dir|id|whoami|uname|curl|wget|bash|sh|zsh|ksh|powershell|cmd|rm|nc|netcat|ping|nslookup|ipconfig|ifconfig|netstat|net|echo|type|sleep|python\d?|perl|php|ruby|telnet|tftp|chmod|ps|reg|systeminfo)(?:\.exe)?(?:\s+[-/\w.'"$\\{*]|\s*[;|&]|\s*$)|&\s*(?:whoami|uname|curl|wget|bash|powershell|nslookup|ipconfig|ifconfig|netstat|systeminfo|(?:ls|cat|dir|ping|echo|net|type|id)\s+(?:[-/"'$]|[a-z]:|view\b|user\b)))`, Score: 5, needs: []string{`;`, `|`, `&`}},
	{ID: "CMDI-1002", Name: "Shell substitution or shell path", Category: "Command injection", Pattern: `(?i)(?:\$\(\s*(?:[<(]|(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|ping|echo|sleep|printf|expr|nslookup)\b)|\x60\s*(?:cat|ls|id|whoami|uname|curl|wget|bash|sh|nc|ping|echo|sleep|nslookup)\b[^=\x60]*\x60|/bin/(?:ba|z|k|c)?sh\b|/bin/(?:cat|ls|id|uname|nc|ping|echo)\b|\bcmd(?:\.exe)?\s*/[ck]\b|\$\{?ifs\b)`, Score: 5, needs: []string{`$`, "`", `/bin/`, `cmd`}},
	{ID: "CMDI-1003", Name: "Injected server-side code", Category: "Command injection", Pattern: `(?i)(?:<\?(?:php\b|=|\s*(?:echo|system|exec|passthru)\b)|\bphpinfo\s*\(|(?:^|[^.\w])(?:shell_exec|passthru|proc_open|popen|system|exec|pcntl_exec|assert|eval)\s*\(\s*['"$]|\bbase64_decode\s*\(|<!--\s*#\s*(?:exec|include|echo)\b)`, Score: 5, needs: []string{`<?`, `(`, `<!--`}},
	{ID: "CMDI-1005", Name: "Bare system command", Category: "Command injection", Pattern: `(?i)^\s*(?:(?:ipconfig|ifconfig|whoami|uname|netstat|systeminfo)(?:\s+[-/]\w+)*\s*$|(?:ls|dir|cat)\s+(?:-\w+|/|[a-z]:\\))`, Score: 5, needs: []string{`ipconfig`, `ifconfig`, `whoami`, `uname`, `netstat`, `systeminfo`, `ls `, `dir `, `cat `}},
	{ID: "CMDI-1004", Name: "Shellshock function definition", Category: "Command injection", Pattern: `^\s*\(\s*\)\s*\{`, Score: 5, needs: []string{`{`}, allHeaders: true},
	{ID: "JNDI-1001", Name: "Log4Shell lookup", Category: "Command injection", Pattern: `(?i)\$\{\s*(?:jndi\b|(?:lower|upper|env|sys|java|date|ctx|main|web|k8s|docker|bundle|log4j|map|marker)\s*:|[^{}]{0,60}:-)`, Score: 5, needs: []string{`${`}, allHeaders: true},
	{ID: "XXE-1001", Name: "XML external entity", Category: "XML external entity", Pattern: `(?i)(?:<!entity\b|<!doctype[^>\[]*(?:\[|\bsystem\b)|\bxi:include\b|[+ ]adwaiq-)`, Score: 5, needs: []string{`<!`, `xi:include`, `+adwaiq-`, ` adwaiq-`}},
	{ID: "SSRF-1001", Name: "Internal network URL", Category: "SSRF", Pattern: `(?i)https?://(?:localhost|127(?:\.\d+){3}|0\.0\.0\.0|169\.254\.169\.254|10(?:\.\d+){3}|192\.168(?:\.\d+){2}|172\.(?:1[6-9]|2\d|3[01])(?:\.\d+){2}|\[::1\])(?:[:/]|$)`, Score: 5, needs: []string{`http`}},
	{ID: "SCAN-1001", Name: "Known scanner fingerprint", Category: "Scanner", Pattern: `(?i)\b(?:sqlmap|nikto|nuclei|masscan|acunetix)\b`, Score: 5, needs: []string{`sqlmap`, `nikto`, `nuclei`, `masscan`, `acunetix`}},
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

func containsAny(v string, list []string) bool {
	return slices.ContainsFunc(list, func(n string) bool { return strings.Contains(v, n) })
}

func (r *Rule) matches(v string) bool {
	return containsAny(v, r.needs) && (r.also == nil || containsAny(v, r.also)) && r.re.MatchString(v)
}

func Known(id string) bool {
	for _, r := range rules {
		if r.ID == id {
			return true
		}
	}
	return false
}

type field struct {
	name, value string
	minor       bool // a header that only allHeaders rules inspect
}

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
			// Files and raw bodies may legitimately contain null bytes.
			if seen[rule.ID] || excluded(rule.ID, f.name) || (f.minor && !rule.allHeaders) || (rule.ID == "PROTO-1001" && (f.name == "body" || strings.HasPrefix(f.name, "file."))) {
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
		fields = append(fields, field{name: k, value: v})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].name < fields[j].name })
	return evaluate(fields, threshold, nil)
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
func Inspect(r *http.Request, body []byte, threshold int, exclusions ...Exclusion) (Result, error) {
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
			if ct, params, err = mime.ParseMediaType(types[0]); err != nil {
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
	return evaluate(fields, threshold, exclusions), nil
}
