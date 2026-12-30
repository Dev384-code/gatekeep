package waf

import (
	"html"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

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
		if s[i] == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U') {
			if n, err := strconv.ParseUint(s[i+2:i+6], 16, 16); err == nil {
				b = utf8.AppendRune(b, rune(n))
				i += 5
				continue
			}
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

// overlong replaces invalid UTF-8 that lenient decoders read as ASCII, such as
// C0 AF for a slash. Valid text never contains these lead bytes.
func overlong(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	b := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		n := 0
		switch c := s[i]; {
		case c == 0xC0 || c == 0xC1:
			n = 1
		case c == 0xE0:
			n = 2
		case c == 0xF0:
			n = 3
		case c == 0xF8:
			n = 4
		case c == 0xFC:
			n = 5
		}
		if n > 0 && i+n < len(s) {
			if _, size := utf8.DecodeRuneInString(s[i:]); size == 1 {
				padding := true
				for _, c := range []byte(s[i+1 : i+n]) {
					padding = padding && c == 0x80
				}
				if padding {
					// Only the low bits count, even in a malformed last byte.
					low := s[i+n] & 0x3F
					if n == 1 && low != '.' && low != '/' {
						low |= s[i] & 1 << 6
					}
					b = append(b, low)
					i += n
					continue
				}
			}
		}
		b = append(b, s[i])
	}
	return string(b)
}

// hexText turns "0x2e", "0x2f" and "0x5c" written as text into the character.
var hexText = strings.NewReplacer("0x2e", ".", "0x2E", ".", "0x2f", "/", "0x2F", "/", "0x5c", "\\", "0x5C", "\\")

func pass(s string) string {
	return norm.NFKC.String(html.UnescapeString(overlong(unescape(s))))
}

// settled reports whether decode reaches text that decodes no further.
func settled(s string) bool {
	if !strings.ContainsAny(s, "%&") {
		return true
	}
	for range 4 {
		s = pass(s)
	}
	return pass(s) == s
}

func decode(s string) string {
	for range 4 {
		d := pass(s)
		if d == s {
			break
		}
		s = d
	}
	return versioned.ReplaceAllString(strings.ToLower(hexText.Replace(s)), " $1 ")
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
