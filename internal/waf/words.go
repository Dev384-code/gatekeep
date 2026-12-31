package waf

// matcher finds any of many path-like words in one pass (Aho-Corasick). Text is
// treated as if it began with a slash, backslashes and repeated slashes count as
// one slash, and a word that does not end in a slash must end at a boundary.
type matcher struct {
	next [][256]int32
	word []string // the longest word ending in each state
}

func newMatcher(words []string) *matcher {
	m := &matcher{next: make([][256]int32, 1), word: make([]string, 1)}
	for _, w := range words {
		s := int32(0)
		for i := range len(w) {
			c := lower(w[i])
			if m.next[s][c] == 0 {
				m.next = append(m.next, [256]int32{})
				m.word = append(m.word, "")
				m.next[s][c] = int32(len(m.next) - 1) // #nosec G115 -- one state per letter of the built-in keywords
			}
			s = m.next[s][c]
		}
		m.word[s] = w
	}
	fail := make([]int32, len(m.next))
	var queue []int32
	for _, t := range m.next[0] {
		if t != 0 {
			queue = append(queue, t)
		}
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		if m.word[s] == "" {
			m.word[s] = m.word[fail[s]]
		}
		for c, t := range m.next[s] {
			if t == 0 {
				m.next[s][c] = m.next[fail[s]][c]
				continue
			}
			fail[t] = m.next[fail[s]][c]
			queue = append(queue, t)
		}
	}
	return m
}

func lower(c byte) byte {
	if c == '\\' {
		return '/'
	}
	if c >= 'A' && c <= 'Z' {
		return c + 32
	}
	return c
}

func (m *matcher) find(v string) (string, bool) {
	s, previous := m.next[0]['/'], byte('/')
	for i := range len(v) {
		c := lower(v[i])
		if c == '/' && previous == '/' {
			continue
		}
		previous = c
		s = m.next[s][c]
		w := m.word[s]
		if w == "" {
			continue
		}
		if w[len(w)-1] == '/' || i+1 == len(v) || !wordByte(v[i+1]) {
			return w, true
		}
	}
	return "", false
}

func wordByte(c byte) bool {
	c = lower(c)
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c >= 0x80
}
