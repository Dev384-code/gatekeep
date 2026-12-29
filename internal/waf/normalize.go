package waf

import (
	"html"
	"regexp"
	"strings"

	"golang.org/x/text/unicode/norm"
)

var (
	comments = regexp.MustCompile(`(?s)/\*.*?\*/`)
	// MySQL executes the contents of versioned comments, so keep them.
	versioned = regexp.MustCompile(`(?s)/\*!\d*(.*?)\*/`)
)

func unhex(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// unescape decodes every valid escape and leaves malformed ones alone. A strict
// decoder would let one stray "%zz" hide the rest of a payload.
func unescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '+' {
			b = append(b, ' ')
			continue
		}
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b = append(b, hi<<4|lo)
				i += 2
				continue
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

func decode(s string) string {
	for range 4 {
		d := norm.NFKC.String(html.UnescapeString(unescape(s)))
		if d == s {
			break
		}
		s = d
	}
	return versioned.ReplaceAllString(strings.ToLower(s), " $1 ")
}

func squeeze(s string) string { return strings.Join(strings.Fields(s), " ") }

// Normalize decodes a value and treats comments as whitespace.
func Normalize(s string) string { return squeeze(comments.ReplaceAllString(decode(s), " ")) }

// variants covers comments used as separators (union/**/select) and comments
// used to split keywords (un/**/ion).
func variants(s string) []string {
	d := decode(s)
	spaced := squeeze(comments.ReplaceAllString(d, " "))
	joined := squeeze(comments.ReplaceAllString(d, ""))
	if spaced == joined {
		return []string{spaced}
	}
	return []string{spaced, joined}
}
