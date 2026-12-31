// Package replay judges labeled requests and counts how many a firewall
// refuses. It is shared by the evaluations of GateKeep and of its baseline.
package replay

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
)

// Record is one labeled request.
type Record struct {
	Set      string            `json:"set"`
	Attack   bool              `json:"attack"`
	Category string            `json:"category"`
	Method   string            `json:"method"`
	URL      string            `json:"url"`
	Headers  map[string]string `json:"headers"`
	Data     string            `json:"data"`
	Matches  any               `json:"matches,omitempty"` // output only
}

// Tally counts one category. Invalid requests cannot be sent at all.
type Tally struct {
	Total   int            `json:"total"`
	Refused int            `json:"refused"`
	Invalid int            `json:"invalid"`
	Reasons map[string]int `json:"reasons"`
}

// Rate is the refused share.
func (t Tally) Rate() float64 { return float64(t.Refused) / float64(max(1, t.Total)) }

// Set reports how a set of requests fared.
type Set struct {
	Attacks map[string]*Tally `json:"attacks"`
	Normal  map[string]*Tally `json:"normal"`
}

// Sum adds up tallies.
func Sum(m map[string]*Tally) Tally {
	var s Tally
	for _, t := range m {
		s.Total += t.Total
		s.Refused += t.Refused
		s.Invalid += t.Invalid
	}
	return s
}

// Headers that describe the original connection or its encoding, not content.
var dropped = map[string]bool{"Host": true, "Content-Length": true, "Connection": true, "Transfer-Encoding": true}

// Build turns a record into a request.
func Build(r Record) (*http.Request, error) {
	u, err := url.ParseRequestURI(r.URL)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(r.Method, "http://shop.example"+u.RequestURI(), strings.NewReader(r.Data))
	if err != nil {
		return nil, err
	}
	for k, v := range r.Headers {
		if !dropped[http.CanonicalHeaderKey(k)] && !strings.HasPrefix(k, ":") {
			req.Header.Set(k, v)
		}
	}
	return req, nil
}

// Judge decides about request number n. reason groups the outcomes, and
// details are kept with wrongly judged requests.
type Judge func(req *http.Request, r Record, n int) (refused bool, reason string, details any, err error)

// Run replays the files. Empty sets selects all; misses, when not nil, receives
// the wrongly judged requests.
func Run(files []string, sets string, misses io.Writer, judge Judge) (map[string]*Set, error) {
	out := map[string]*Set{}
	var mu sync.Mutex
	var failure error
	one := func(line []byte, n int) error {
		var r Record
		if err := json.Unmarshal(line, &r); err != nil {
			return fmt.Errorf("bad record: %w", err)
		}
		if sets != "" && !slices.Contains(strings.Split(sets, ","), r.Set) {
			return nil
		}
		req, invalid := Build(r)
		var refused bool
		var reason string
		if invalid == nil {
			var err error
			if refused, reason, r.Matches, err = judge(req, r, n); err != nil {
				return err
			}
		}
		mu.Lock()
		defer mu.Unlock()
		s := out[r.Set]
		if s == nil {
			s = &Set{map[string]*Tally{}, map[string]*Tally{}}
			out[r.Set] = s
		}
		m := s.Normal
		if r.Attack {
			m = s.Attacks
		}
		t := m[r.Category]
		if t == nil {
			t = &Tally{Reasons: map[string]int{}}
			m[r.Category] = t
		}
		if invalid != nil {
			t.Invalid++
			return nil
		}
		t.Total++
		t.Reasons[reason]++
		if refused {
			t.Refused++
		}
		if misses != nil && refused != r.Attack {
			return json.NewEncoder(misses).Encode(r)
		}
		return nil
	}
	type job struct {
		line []byte
		n    int
	}
	jobs := make(chan job, 256)
	var wg sync.WaitGroup
	for range max(1, runtime.NumCPU()/2) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				if err := one(j.line, j.n); err != nil {
					mu.Lock()
					failure = err
					mu.Unlock()
				}
			}
		}()
	}
	n := 0
	var err error
	for _, path := range files {
		var f *os.File
		if f, err = os.Open(path); err != nil {
			break
		}
		s := bufio.NewScanner(f)
		s.Buffer(nil, 64<<20)
		for ; s.Scan(); n++ {
			jobs <- job{slices.Clone(s.Bytes()), n}
		}
		err = s.Err()
		_ = f.Close() // only read from
		if err != nil {
			break
		}
	}
	close(jobs)
	wg.Wait()
	if err == nil {
		err = failure
	}
	return out, err
}

func keys[T any](m map[string]T) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Print writes a readable summary, and Save the full counts.
func Print(sets map[string]*Set) {
	for _, name := range keys(sets) {
		s := sets[name]
		attacks, normal := Sum(s.Attacks), Sum(s.Normal)
		fmt.Printf("\n%s\n", name)
		if len(s.Attacks) > 0 {
			fmt.Printf("  %-24s %6d of %6d  %6.2f%%  (invalid: %d)\n", "attacks refused", attacks.Refused, attacks.Total, 100*attacks.Rate(), attacks.Invalid)
			mean := 0.0
			for _, k := range keys(s.Attacks) {
				t := s.Attacks[k]
				mean += t.Rate() / float64(len(s.Attacks))
				fmt.Printf("    %-22s %6d of %6d  %6.2f%%\n", k, t.Refused, t.Total, 100*t.Rate())
			}
			fmt.Printf("    %-22s %25.2f%%\n", "average of categories", 100*mean)
		}
		if len(s.Normal) > 0 {
			fmt.Printf("  %-24s %6d of %6d  %6.2f%%  (invalid: %d)\n", "normal wrongly refused", normal.Refused, normal.Total, 100*normal.Rate(), normal.Invalid)
		}
		if attacks.Refused > 0 && normal.Total > 0 {
			precision := float64(attacks.Refused) / float64(attacks.Refused+normal.Refused)
			fmt.Printf("  precision %.4f, F1 %.4f\n", precision, 2*precision*attacks.Rate()/(precision+attacks.Rate()))
		}
	}
}

// Save writes the full counts as JSON.
func Save(sets map[string]*Set, path string) error {
	data, err := json.MarshalIndent(sets, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0600)
}
