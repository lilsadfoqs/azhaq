package prints

import (
	"bytes"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

//go:embed probes.json.gz
var probeData []byte

// A Step is one request of a probe. What stands in {{ }} is filled in before
// it is sent.
type Step struct {
	Method string            `json:"m"`
	Path   string            `json:"p"`
	Header map[string]string `json:"h"`
	Body   string            `json:"b"`
	Follow int               `json:"-"` // redirects
}

// A Probe shows one known hole by what the target answers to it.
type Probe struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Severity string   `json:"sev"`
	CVE      []string `json:"cve"`
	Product  string   `json:"cpe"`
	All      bool     `json:"all"`  // each block has to fit, in order; else one is enough
	Post     bool     `json:"post"` // it sends more than questions
	Blocks   []*block `json:"b"`
}

type block struct {
	template
	Steps  []Step `json:"r"`
	Whole  bool   `json:"seq"` // looked at when all steps are answered
	Follow int    `json:"go"`
}

// Probes reads the data once, without the few that cannot be read here.
var Probes = sync.OnceValue(func() []*Probe {
	var all []*Probe
	z, err := gzip.NewReader(bytes.NewReader(probeData))
	if err != nil {
		panic(err)
	}
	if err := json.NewDecoder(z).Decode(&all); err != nil {
		panic(err)
	}
	return all
})

func (p *Probe) ready() bool {
	for _, b := range p.Blocks {
		if !b.ready() {
			return false
		}
	}
	return true
}

var reBlank = regexp.MustCompile(`\{\{(\w+)\}\}`)

// Fits sends the steps and says whether the answers show the hole, and which
// step showed it. ASK gives nil when there is no answer. KNOWN is what stands
// in {{ }}: BaseURL, Hostname and the like.
func (p *Probe) Fits(known map[string]string, ask func(Step) *Answer) (last Step, ok bool) {
	if !p.ready() {
		return last, false
	}
	vars := map[string]string{}
	for k, v := range known {
		vars[k] = v
	}
	for _, b := range p.Blocks {
		fits, answered := false, false
		if last, fits, answered = b.fits(vars, ask); !answered {
			return last, false
		}
		if fits && !p.All {
			return last, true
		}
		if !fits && p.All {
			return last, false
		}
	}
	return last, p.All
}

func (b *block) fits(vars map[string]string, ask func(Step) *Answer) (s Step, ok, answered bool) {
	for i, s := range b.Steps {
		blank := false
		fill := func(x string) string {
			return reBlank.ReplaceAllStringFunc(x, func(m string) string {
				v, ok := vars[m[2:len(m)-2]]
				blank = blank || !ok
				return v
			})
		}
		do := Step{Method: s.Method, Path: fill(s.Path), Body: fill(s.Body), Header: map[string]string{}, Follow: b.Follow}
		for k, v := range s.Header {
			do.Header[fill(k)] = fill(v)
		}
		if blank {
			return do, false, false // an earlier answer did not hold what is needed
		}
		a := ask(do)
		if a == nil {
			return do, false, false
		}
		head := header(a.Header)
		told := false
		for _, x := range b.X {
			for _, re := range x.res {
				if m := re.FindStringSubmatch(part(x.Part, a, head)); m != nil && x.Group < len(m) {
					vars[x.Name], told = m[x.Group], true
					break
				}
			}
		}
		n := "_" + strconv.Itoa(i+1)
		if b.Whole {
			vars["body"+n], vars["header"+n], vars["all_headers"+n] = string(a.Body), head, head
			vars["response"+n], vars["status_code"+n] = head+"\n"+string(a.Body), strconv.Itoa(a.Status)
			for _, k := range []string{"content_type", "location", "server", "set_cookie", "content_length"} {
				vars[k+n] = strings.Join(a.Header.Values(strings.ReplaceAll(k, "_", "-")), "\n")
			}
			vars["title"+n] = title(a.Body)
			if i < len(b.Steps)-1 {
				continue
			}
		}
		a.Vars = vars
		if len(b.M) == 0 && told || len(b.M) > 0 && b.template.fits(a, head) {
			return do, true, true
		}
		if i == len(b.Steps)-1 {
			return do, false, true
		}
	}
	return s, false, true
}

// Elsewhere is the same probe at an address nobody has heard of: names in the
// path become made-up ones, and without a path those of the query do. What
// fits there as well does not show the hole of a product. BACK gives a page
// the true names again: many repeat what they were asked for.
func (p *Probe) Elsewhere(word func(int) string) (other *Probe, back *strings.Replacer) {
	q, names := *p, map[string]string{}
	made := func(n string) string {
		if names[n] == "" {
			names[n] = word(max(len(n), 6))
		}
		return names[n]
	}
	q.Blocks = nil
	for _, b := range p.Blocks {
		c := &block{Steps: make([]Step, len(b.Steps)), Whole: b.Whole, Follow: b.Follow}
		c.template.M, c.template.X, c.template.And = b.M, b.X, b.And
		for i, s := range b.Steps {
			route, query, asks := strings.Cut(s.Path, "?")
			if reName.MatchString(route) {
				route = reName.ReplaceAllStringFunc(route, func(m string) string { return "/" + made(m[1:]) })
			} else if asks {
				query = reKey.ReplaceAllStringFunc(query, func(m string) string {
					k := strings.TrimLeft(m, "&")
					return m[:len(m)-len(k)] + made(k[:len(k)-1]) + "="
				})
			}
			if s.Path = route; asks {
				s.Path += "?" + query
			}
			c.Steps[i] = s
		}
		q.Blocks = append(q.Blocks, c)
	}
	var pairs []string
	for n, m := range names {
		pairs = append(pairs, m, n)
	}
	return &q, strings.NewReplacer(pairs...)
}

// Quiet is what is left of a probe that only asks questions, nil when that
// shows nothing. Steps that stand by themselves are kept.
func (p *Probe) Quiet() *Probe {
	if !p.Post {
		return p
	}
	q := *p
	q.Blocks, q.Post = nil, false
	for _, b := range p.Blocks {
		c := &block{Whole: b.Whole, Follow: b.Follow}
		c.template.M, c.template.X, c.template.And = b.M, b.X, b.And
		for _, s := range b.Steps {
			if s.Method == "GET" || s.Method == "HEAD" || s.Method == "OPTIONS" {
				c.Steps = append(c.Steps, s)
			}
		}
		if n := len(c.Steps); n < len(b.Steps) && (p.All || b.Whole || len(b.X) > 0) {
			return nil
		} else if n > 0 {
			q.Blocks = append(q.Blocks, c)
		}
	}
	if len(q.Blocks) == 0 {
		return nil
	}
	return &q
}

// Same: both send the same.
func (p *Probe) Same(q *Probe) bool {
	for i, b := range p.Blocks {
		for j, s := range b.Steps {
			if s.Path != q.Blocks[i].Steps[j].Path {
				return false
			}
		}
	}
	return true
}

// Sign is what the last answer has to hold.
func (p *Probe) Sign() string {
	var b strings.Builder
	for _, m := range p.Blocks[len(p.Blocks)-1].M {
		if m.T != "status" && m.Part != "header" && m.Part != "content_type" {
			for _, v := range m.V {
				b.Write(v)
			}
		}
	}
	return b.String()
}

var (
	// A directory or file that a product has, not the way out of it (..%2f) nor
	// what is reached that way.
	reName = regexp.MustCompile(`^/[A-Za-z0-9_-]+`)
	reKey  = regexp.MustCompile(`(?:^|&)[A-Za-z0-9_.\[\]-]+=`)
	reStep = regexp.MustCompile(`^\s*(<=|>=|!=|==|=|<|>|~>)?\s*v?(\d[\w.+-]*)\s*$`)
)

// within: a version keeps all of the bounds: "< 1.2.3", ">= 1.0, < 2".
func within(v string, bounds []string) bool {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if v == "" || v[0] < '0' || v[0] > '9' {
		return false
	}
	for _, all := range bounds {
		for _, x := range strings.Split(all, ",") {
			m := reStep.FindStringSubmatch(x)
			if m == nil {
				return false
			}
			c, ok := compare(v, m[2]), false
			switch m[1] {
			case "", "=", "==":
				ok = c == 0
			case "!=":
				ok = c != 0
			case "<":
				ok = c < 0
			case "<=":
				ok = c <= 0
			case ">":
				ok = c > 0
			case ">=", "~>":
				ok = c >= 0
			}
			if !ok {
				return false
			}
		}
	}
	return len(bounds) > 0
}
