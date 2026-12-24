// Package web maps what one web origin answers: it asks, learns from each
// answer what to ask next, and stops when nothing new comes back.
package web

import (
	"encoding/json"
	"io"
	"sync"
	"time"
)

// A Fact is one thing the target showed, with what is needed to see it again.
type Fact struct {
	Kind     string            `json:"kind"` // route, file, client-route, param, host, product, open, hole, access
	URL      string            `json:"url"`
	In       string            `json:"in,omitempty"` // where the params go when not in the query or a form: json
	Method   string            `json:"method,omitempty"`
	Status   int               `json:"status,omitempty"`
	Length   int               `json:"length,omitempty"`
	Type     string            `json:"type,omitempty"`
	Title    string            `json:"title,omitempty"`
	Location string            `json:"location,omitempty"`
	Params   []string          `json:"params,omitempty"`
	Product  string            `json:"product,omitempty"`
	Version  string            `json:"version,omitempty"`
	Name     string            `json:"name,omitempty"`      // of what stands open
	Severity string            `json:"severity,omitempty"`  // as the template rates it
	CVE      []string          `json:"cve,omitempty"`       // known holes of the version, those that were used first
	Used     []string          `json:"exploited,omitempty"` // of those, the ones known to have been used
	As       map[string]string `json:"as,omitempty"`        // what each role got: the status, and where it was sent
	Same     [][]string        `json:"same,omitempty"`      // the roles that got the same
	Linked   []string          `json:"linked,omitempty"`    // the roles whose pages lead there
	Also     []string          `json:"also,omitempty"`      // queries that change nothing for anybody
	Anywhere bool              `json:"anywhere,omitempty"`  // a made-up address answers so too: it is no hole of a known product
	Rule     string            `json:"rule"`                // the rule that asked
	From     string            `json:"from,omitempty"`      // the answer that led to it
	Caller   string            `json:"called_by,omitempty"` // who called the address that the request held
	Check    string            `json:"check,omitempty"`
	At       int               `json:"at,omitempty"` // seconds into the run
}

// Sink writes each fact once, as it is found.
type Sink struct {
	mu   sync.Mutex
	enc  *json.Encoder
	seen map[string]bool
	N    map[string]int

	begin time.Time
}

func NewSink(w io.Writer) *Sink {
	e := json.NewEncoder(w)
	e.SetEscapeHTML(false)
	return &Sink{enc: e, seen: map[string]bool{}, N: map[string]int{}, begin: time.Now()}
}

// Add reports whether the fact is new; key names it within its kind.
func (s *Sink) Add(key string, f Fact) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	key = f.Kind + " " + key
	if s.seen[key] {
		return false
	}
	s.seen[key] = true
	s.N[f.Kind]++
	f.At = int(time.Since(s.begin).Seconds())
	_ = s.enc.Encode(f)
	return true
}
