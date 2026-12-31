package waf

import (
	"embed"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/corazawaf/libinjection-go"
	"go.yaml.in/yaml/v3"
)

//go:embed packs/*.yaml
var packs embed.FS

// Rule describes one detection. Every rule carries examples that must and must
// not match; loading does not run them, but the tests and gkctl do.
type Rule struct {
	ID       string `yaml:"id" json:"id"`
	Name     string `yaml:"name" json:"name"`
	Category string `yaml:"category" json:"category"`
	OWASP    string `yaml:"owasp" json:"owasp,omitempty"`
	Mitre    string `yaml:"mitre" json:"mitre,omitempty"`
	// Severity sets the score: critical 5, error 4, warning 3, notice 2.
	Severity string `yaml:"severity" json:"severity"`
	// Paranoia is the lowest route level, 1 to 3, at which the rule runs.
	Paranoia int `yaml:"paranoia" json:"paranoia"`
	// Operator is regex, words, libinjection_sqli, libinjection_xss or structure.
	Operator string `yaml:"operator" json:"operator"`
	Pattern  string `yaml:"pattern" json:"pattern,omitempty"`
	// Words are path-like keywords found in a single pass over the value.
	Words []string `yaml:"words" json:"words,omitempty"`
	// Check names a structural check, listed in structure().
	Check string `yaml:"check" json:"check,omitempty"`
	// Needs lists lowercase substrings, one of which appears in every possible
	// match, and Also a second such group. The regular expression runs only when
	// they are present, which is much cheaper. FuzzPrefilter verifies them.
	Needs []string `yaml:"needs" json:"-"`
	Also  []string `yaml:"also" json:"-"`
	// AllHeaders applies the rule to every header, not only the usual ones.
	AllHeaders bool  `yaml:"all_headers" json:"all_headers,omitempty"`
	Tests      Tests `yaml:"tests" json:"tests"`

	Score   int  `yaml:"-" json:"score"`
	Enabled bool `yaml:"-" json:"enabled"`
	Custom  bool `yaml:"-" json:"custom"`
	re      *regexp.Regexp
	words   *matcher
}

// Tests are the examples a rule must and must not match.
type Tests struct {
	Match   []string `yaml:"match" json:"match,omitempty"`
	NoMatch []string `yaml:"no_match" json:"no_match,omitempty"`
}

var severities = map[string]int{"critical": 5, "error": 4, "warning": 3, "notice": 2}

var ruleID = regexp.MustCompile(`^[A-Z]{2,10}-[0-9]{4}$`)

// prepare validates a rule and compiles it.
func (r *Rule) prepare() error {
	if !ruleID.MatchString(r.ID) {
		return fmt.Errorf("rule %q: the ID must look like ABC-1234", r.ID)
	}
	fail := func(format string, a ...any) error { return fmt.Errorf("rule "+r.ID+": "+format, a...) }
	if r.Name == "" || r.Category == "" || len(r.Name) > 100 || len(r.Category) > 100 {
		return fail("name and category are required, up to 100 characters")
	}
	if r.Score = severities[r.Severity]; r.Score == 0 {
		return fail("severity must be critical, error, warning or notice")
	}
	if r.Paranoia < 1 || r.Paranoia > 3 {
		return fail("paranoia must be 1, 2 or 3")
	}
	if (r.Operator == "regex") != (r.Pattern != "") || (r.Operator == "words") != (len(r.Words) > 0) || (r.Operator == "structure") != (r.Check != "") {
		return fail("the operator needs its own field: pattern, words or check")
	}
	switch r.Operator {
	case "regex":
		if len(r.Pattern) > 4096 {
			return fail("the pattern is too long")
		}
		re, err := regexp.Compile(r.Pattern)
		if err != nil {
			return fail("%w", err)
		}
		if re.MatchString("") {
			return fail("the pattern matches empty text, so it would match every request")
		}
		r.re = re
	case "words":
		if slices.ContainsFunc(r.Words, func(w string) bool { return len(w) < 3 }) {
			return fail("words need at least 3 characters")
		}
		r.words = newMatcher(r.Words)
	case "libinjection_sqli", "libinjection_xss", "structure":
	default:
		return fail("unknown operator %q", r.Operator)
	}
	if r.Operator != "structure" && (len(r.Tests.Match) == 0 || len(r.Tests.NoMatch) == 0) {
		return fail("at least one match and one no_match example is required")
	}
	r.Enabled = true
	return nil
}

// SelfTest runs the rule's own examples.
func (r *Rule) SelfTest() error {
	hit := func(s string) bool {
		return slices.ContainsFunc(variants(s), func(v string) bool { _, ok := r.find(v); return ok })
	}
	for _, s := range r.Tests.Match {
		if !hit(s) {
			return fmt.Errorf("rule %s misses its example %q", r.ID, s)
		}
	}
	for _, s := range r.Tests.NoMatch {
		if hit(s) {
			return fmt.Errorf("rule %s wrongly matches its example %q", r.ID, s)
		}
	}
	return nil
}

// ParseRules reads a rule pack and rejects unknown fields and duplicate IDs.
func ParseRules(in io.Reader) ([]Rule, error) {
	d := yaml.NewDecoder(in)
	d.KnownFields(true)
	var rules []Rule
	if err := d.Decode(&rules); err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for i := range rules {
		if err := rules[i].prepare(); err != nil {
			return nil, err
		}
		if seen[rules[i].ID] {
			return nil, fmt.Errorf("duplicate rule %s", rules[i].ID)
		}
		seen[rules[i].ID] = true
	}
	return rules, nil
}

// Engine is an immutable set of rules, safe for concurrent use.
type Engine struct{ rules []Rule }

var builtin = func() *Engine {
	e := &Engine{}
	files, err := packs.ReadDir("packs")
	for _, file := range files {
		var f io.ReadCloser
		if f, err = packs.Open("packs/" + file.Name()); err != nil {
			break
		}
		var rules []Rule
		if rules, err = ParseRules(f); err != nil {
			break
		}
		e.rules = append(e.rules, rules...)
	}
	if err != nil {
		panic(err) // the packs are compiled in, and tested
	}
	slices.SortFunc(e.rules, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return e
}()

// Default returns the engine with the built-in rules.
func Default() *Engine { return builtin }

// Changes are an administrator's edits to the built-in rules.
type Changes struct {
	Disabled []string `json:"disabled"`
	Custom   []Rule   `json:"custom"`
}

// Changed returns the built-in rules with c applied. Custom rules must pass
// their own examples.
func Changed(c Changes) (*Engine, error) {
	e := &Engine{rules: slices.Clone(builtin.rules)}
	if len(c.Custom) > 200 {
		return nil, errors.New("too many custom rules")
	}
	for _, r := range c.Custom {
		if r.Operator != "regex" && r.Operator != "words" {
			return nil, fmt.Errorf("rule %s: custom rules use the operator regex or words", r.ID)
		}
		if err := r.prepare(); err != nil {
			return nil, err
		}
		if e.Rule(r.ID) != nil {
			return nil, fmt.Errorf("rule %s already exists", r.ID)
		}
		if err := r.SelfTest(); err != nil {
			return nil, err
		}
		r.Custom, r.Needs, r.Also = true, nil, nil
		e.rules = append(e.rules, r)
	}
	for _, id := range c.Disabled {
		r := e.Rule(id)
		if r == nil {
			return nil, fmt.Errorf("unknown rule %s", id)
		}
		r.Enabled = false
	}
	return e, nil
}

// Rules returns a copy of the rules.
func (e *Engine) Rules() []Rule { return slices.Clone(e.rules) }

// Rule returns the rule with an ID, or nil.
func (e *Engine) Rule(id string) *Rule {
	if i := slices.IndexFunc(e.rules, func(r Rule) bool { return r.ID == id }); i >= 0 {
		return &e.rules[i]
	}
	return nil
}

// Known reports whether id is a built-in rule.
func Known(id string) bool { return builtin.Rule(id) != nil }

func containsAny(v string, list []string) bool {
	return slices.ContainsFunc(list, func(n string) bool { return strings.Contains(v, n) })
}

// find returns the part of v that matches.
func (r *Rule) find(v string) (string, bool) {
	if (len(r.Needs) > 0 && !containsAny(v, r.Needs)) || (len(r.Also) > 0 && !containsAny(v, r.Also)) {
		return "", false
	}
	switch r.Operator {
	case "regex":
		if at := r.re.FindStringIndex(v); at != nil {
			return v[at[0]:at[1]], true
		}
	case "words":
		return r.words.find(v)
	case "libinjection_sqli":
		// Without punctuation there is nothing to inject with.
		if strings.ContainsAny(v, `'"()`) || strings.ContainsAny(v, "=;|&#-*/") && strings.Contains(v, " ") {
			hit, _ := libinjection.IsSQLi(v)
			return v, hit
		}
	case "libinjection_xss":
		if strings.ContainsAny(v, "<=") {
			return v, libinjection.IsXSS(v)
		}
	}
	return "", false
}

// Options are a route's inspection settings.
type Options struct {
	Threshold  int
	Paranoia   int // 0 means 1
	Exclusions []Exclusion
	// Raw skips decoding. It exists to measure what decoding contributes.
	Raw bool
}

var secret = regexp.MustCompile(`(?i)pass|pwd|token|secret|auth|session|api.?key|cookie|credential|\bsid\b`)

// excerpt shortens matched text and hides it where a secret is likely.
func excerpt(name, s string) string {
	if secret.MatchString(name) || secret.MatchString(s) {
		return "[redacted]"
	}
	if r := []rune(s); len(r) > 64 {
		s = string(r[:64])
	}
	return strings.ToValidUTF8(s, "\uFFFD")
}

func (e *Engine) evaluate(fields []field, failed []string, o Options) Result {
	result := Result{Matches: []Match{}}
	seen := make([]bool, len(e.rules))
	excluded := func(rule, name string) bool {
		return slices.ContainsFunc(o.Exclusions, func(x Exclusion) bool { return x.Rule == rule && (x.Field == "" || x.Field == name) })
	}
	add := func(i int, name, text string) {
		r := &e.rules[i]
		// Names can come from the client; keep events small.
		if len(name) > 128 {
			name = strings.ToValidUTF8(name[:128], "")
		}
		result.Matches = append(result.Matches, Match{r.ID, r.Name, r.Category, name, text, r.Mitre, r.Score})
		result.Score += r.Score
		seen[i] = true
	}
	active := func(r *Rule) bool { return r.Enabled && r.Paranoia <= max(1, o.Paranoia) }
	for i := range e.rules {
		if r := &e.rules[i]; active(r) && r.Check != "" && slices.Contains(failed, r.Check) && !excluded(r.ID, "request") {
			add(i, "request", "")
		}
	}
	for _, f := range fields {
		values := []string{f.value}
		if !o.Raw {
			values = variants(f.value)
		}
		for i := range e.rules {
			r := &e.rules[i]
			// Files and raw bodies may legitimately contain null bytes.
			if seen[i] || r.Check != "" || !active(r) || (f.minor && !r.AllHeaders) || excluded(r.ID, f.name) || (r.ID == "PROTO-1001" && (f.name == "body" || strings.HasPrefix(f.name, "file."))) || (strings.HasPrefix(r.Operator, "libinjection") && !tokenized(f.name)) {
				continue
			}
			for _, v := range values {
				if text, ok := r.find(v); ok {
					add(i, f.name, excerpt(f.name, text))
					break
				}
			}
		}
	}
	result.Blocked = result.Score >= o.Threshold
	return result
}

// tokenized reports whether the tokenizer inspects a field. It expects a single
// value, and misjudges whole documents, headers and cookies.
func tokenized(name string) bool {
	return name != "body" && name != "path" && name != "form.disposition" && !strings.HasPrefix(name, "file.") && !strings.HasPrefix(name, "header.") && !strings.HasPrefix(name, "cookie.")
}

// InspectFields evaluates named values, for the dry-run endpoint.
func (e *Engine) InspectFields(values map[string]string, o Options) Result {
	fields := make([]field, 0, len(values))
	for k, v := range values {
		fields = append(fields, field{name: k, value: v})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i].name < fields[j].name })
	return e.evaluate(fields, nil, o)
}
