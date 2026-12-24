package names

import (
	"context"
	_ "embed"
	"math/rand/v2"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

//go:embed words.txt
var words string

// Words are the names most often seen under a domain, the most seen first.
func Words() []string { return strings.Fields(words) }

// Fact is a name that is there.
type Fact struct {
	Kind  string       `json:"kind"` // name, or lead: others wrote it down, but its zone answers every name the same way
	Name  string       `json:"name"`
	Addr  []netip.Addr `json:"addr,omitempty"`
	Alias []string     `json:"alias,omitempty"`
	Rule  string       `json:"rule"` // the one that gave it first
	Check string       `json:"check"`
}

// Tally is what one rule gave.
type Tally struct {
	Gave  int `json:"gave"`  // names
	There int `json:"there"` // of them, those that are there
	Alone int `json:"alone"` // of those, the ones no other rule gave
}

// Run finds the names under one domain.
type Run struct {
	DNS    *DNS
	Asker  *Asker
	Domain string
	Words  []string
	Emit   func(Fact)
	// Sources is how long to wait for others. A choice.
	Sources time.Duration
	Bad     map[string]string // sources that did not finish, and why
	Silent  int               // names no server would say anything about

	under *regexp.Regexp
	mu    sync.Mutex
	by    map[string]map[string]bool // name: rules that gave it
	there map[string]bool
	addrs map[netip.Addr]bool
	nets  map[netip.Prefix]bool
	zones map[string]*zone
	wg    sync.WaitGroup
	quiet map[string]string // names without an answer so far: rule
	room  chan struct{}
	open  atomic.Int64 // names being asked for that someone wrote down
}

// Do finds until there is nothing more to follow.
func (r *Run) Do(ctx context.Context) map[string]Tally {
	r.under = regexp.MustCompile(`(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+` + regexp.QuoteMeta(r.Domain))
	r.by, r.there, r.quiet = map[string]map[string]bool{}, map[string]bool{}, map[string]string{}
	r.addrs, r.nets, r.zones = map[netip.Addr]bool{}, map[netip.Prefix]bool{}, map[string]*zone{}
	r.room = make(chan struct{}, 1000)
	r.records(ctx, r.Domain)
	r.spawn(func() {
		sub, stop := context.WithTimeout(ctx, r.Sources)
		defer stop()
		r.Bad = r.Asker.All(sub, r.Domain, func(source, text string) { r.read(ctx, text, source) })
	})
	r.spawn(func() {
		for _, w := range r.Words {
			// Names that others know go first.
			for r.open.Load() > 50 && ctx.Err() == nil {
				time.Sleep(5 * time.Millisecond)
			}
			r.try(ctx, w+"."+r.Domain, "word")
		}
	})
	r.wg.Wait()
	for last := -1; len(r.there) > last && ctx.Err() == nil; { // as long as it gives new names
		last = len(r.there)
		for _, n := range r.pieces() {
			r.try(ctx, n, "piece")
		}
		r.wg.Wait()
	}
	// Once all is calm, those without an answer are asked again.
	for last := 0; len(r.quiet) > 0 && len(r.quiet) != last && ctx.Err() == nil; {
		again := r.quiet
		last, r.quiet = len(again), map[string]string{}
		for n, rule := range again {
			r.ask(ctx, n, rule)
		}
		r.wg.Wait()
	}
	r.Silent = len(r.quiet)
	out := map[string]Tally{}
	for n, rules := range r.by {
		for x := range rules {
			t := out[x]
			t.Gave++
			if r.there[n] {
				t.There++
				if len(rules) == 1 {
					t.Alone++
				}
			}
			out[x] = t
		}
	}
	return out
}

func (r *Run) spawn(f func()) { r.wg.Go(f) }

// guess: a rule that gives names nobody wrote down.
func guess(rule string) bool { return rule == "word" || rule == "piece" }

var escapes = regexp.MustCompile(`\\u[0-9a-f]{4}|\\[nrt"/]|%[0-9a-f]{2}`)

// read takes every name under the domain out of a text.
func (r *Run) read(ctx context.Context, text, rule string) {
	text = escapes.ReplaceAllString(strings.ToLower(text), " ")
	for _, m := range r.under.FindAllStringIndex(text, -1) {
		if end := m[1]; end < len(text) && (text[end] == '-' || text[end] == '_' || text[end] >= '0' && text[end] <= '9' || text[end] >= 'a' && text[end] <= 'z' ||
			text[end] == '.' && end+1 < len(text) && text[end+1] >= 'a' && text[end+1] <= 'z') {
			continue
		}
		r.try(ctx, text[m[0]:m[1]], rule)
	}
}

// try asks for a name, once, and for the names above it.
func (r *Run) try(ctx context.Context, name, rule string) {
	if name == r.Domain || !strings.HasSuffix(name, "."+r.Domain) || len(name) > 253 {
		return
	}
	r.mu.Lock()
	seen := r.by[name] != nil
	if !seen {
		r.by[name] = map[string]bool{}
	}
	r.by[name][rule] = true
	r.mu.Unlock()
	if seen || ctx.Err() != nil {
		return
	}
	r.ask(ctx, name, rule)
	_, up, _ := strings.Cut(name, ".")
	r.try(ctx, up, "parent")
}

func (r *Run) ask(ctx context.Context, name, rule string) {
	if !guess(rule) {
		r.open.Add(1)
	}
	r.room <- struct{}{}
	r.spawn(func() {
		a := r.DNS.Look(ctx, name)
		<-r.room
		if !guess(rule) {
			r.open.Add(-1)
		}
		if !a.OK || !r.met(ctx, name, rule, a) {
			r.mu.Lock()
			r.quiet[name] = rule
			r.mu.Unlock()
		}
	})
}

// met follows what a name that is there leads to. It is false when nothing
// could be said about its zone.
func (r *Run) met(ctx context.Context, name, rule string, a Reply) bool {
	if len(a.Addr) == 0 && len(a.Alias) == 0 {
		return true // not there, or only names below it
	}
	_, up, _ := strings.Cut(name, ".")
	own, known := r.own(ctx, up, a)
	if !known {
		return false
	}
	if !own {
		if !guess(rule) {
			r.Emit(Fact{Kind: "lead", Name: name, Addr: a.Addr, Alias: a.Alias, Rule: rule, Check: "dig +short " + name})
		}
		return true
	}
	r.mu.Lock()
	r.there[name] = true
	r.mu.Unlock()
	r.Emit(Fact{Kind: "name", Name: name, Addr: a.Addr, Alias: a.Alias, Rule: rule, Check: "dig +short " + name})
	for _, x := range a.Alias {
		r.read(ctx, x, "alias")
	}
	r.records(ctx, name)
	for _, x := range a.Addr {
		r.reverse(ctx, x)
	}
	return true
}

// records reads what a name says about others: mail, name servers, notes.
func (r *Run) records(ctx context.Context, name string) {
	for _, k := range []dnsmessage.Type{dnsmessage.TypeMX, dnsmessage.TypeNS, dnsmessage.TypeTXT, dnsmessage.TypeSOA} {
		r.spawn(func() {
			for _, x := range r.DNS.Ask(ctx, name, k).Names {
				r.read(ctx, x, "record")
			}
		})
	}
}

// reverse asks for the names of an address and, when one is under the
// domain, for those of the addresses beside it.
func (r *Run) reverse(ctx context.Context, a netip.Addr) {
	r.mu.Lock()
	seen := r.addrs[a]
	r.addrs[a] = true
	r.mu.Unlock()
	if seen || !a.IsGlobalUnicast() || a.IsPrivate() {
		return
	}
	r.spawn(func() {
		hit := false
		for _, x := range r.DNS.Ask(ctx, backwards(a), dnsmessage.TypePTR).Names {
			hit = hit || strings.HasSuffix(x, "."+r.Domain)
			r.read(ctx, x, "reverse")
		}
		if !hit || !a.Is4() {
			return
		}
		net, _ := a.Prefix(24)
		r.mu.Lock()
		seen := r.nets[net]
		r.nets[net] = true
		r.mu.Unlock()
		if seen {
			return
		}
		for x := net.Addr(); net.Contains(x); x = x.Next() {
			r.spawn(func() {
				for _, n := range r.DNS.Ask(ctx, backwards(x), dnsmessage.TypePTR).Names {
					r.read(ctx, n, "reverse beside")
				}
			})
		}
	})
}

// zone is what the names right under one name get when they are not there.
type zone struct {
	mu    sync.Mutex
	known bool // enough made-up names had an answer
	any   bool
	addr  map[netip.Addr]bool
	alias map[string]bool
	many  bool // not always the same addresses
}

func madeUp(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = "abcdefghijklmnopqrstuvwxyz"[rand.IntN(26)]
	}
	return string(b)
}

// more asks n made-up names and says whether they showed anything new, and
// whether enough of them had an answer.
func (z *zone) more(ctx context.Context, d *DNS, up string, n int) (grew, enough bool) {
	got := make([]Reply, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() { got[i] = d.Look(ctx, madeUp(8+i%7)+"."+up) })
	}
	wg.Wait()
	said := 0
	for _, a := range got {
		if a.OK {
			said++
		}
		if len(a.Addr) == 0 && len(a.Alias) == 0 {
			continue
		}
		fresh := 0
		for _, x := range a.Addr {
			if !z.addr[x] {
				z.addr[x] = true
				fresh++
			}
		}
		for _, x := range a.Alias {
			if !z.alias[x] {
				z.alias[x] = true
				grew = true
			}
		}
		z.many = z.many || z.any && fresh > 0
		grew = grew || fresh > 0
		z.any = true
	}
	z.known = z.known || said >= 3
	return grew, said >= 3
}

// like: the answer is one that a made-up name could have had.
func (z *zone) like(a Reply) bool {
	if len(a.Alias) > 0 && z.alias[a.Alias[len(a.Alias)-1]] {
		return true
	}
	if len(a.Addr) == 0 {
		return false
	}
	return !slices.ContainsFunc(a.Addr, func(x netip.Addr) bool {
		if z.addr[x] {
			return false
		}
		if z.many {
			bits := 24
			if !x.Is4() {
				bits = 48
			}
			p, _ := x.Prefix(bits)
			for y := range z.addr {
				if p.Contains(y) {
					return false
				}
			}
		}
		return true
	})
}

// own: the answer is the name's own. Where a zone answers any name, made-up
// ones are asked until they show nothing new.
func (r *Run) own(ctx context.Context, up string, a Reply) (own, known bool) {
	r.mu.Lock()
	z := r.zones[up]
	if z == nil {
		z = &zone{addr: map[netip.Addr]bool{}, alias: map[string]bool{}}
		r.zones[up] = z
	}
	r.mu.Unlock()
	z.mu.Lock()
	defer z.mu.Unlock()
	if !z.known {
		z.more(ctx, r.DNS, up, 4)
	}
	if !z.any {
		return true, z.known
	}
	for !z.like(a) {
		grew, ok := z.more(ctx, r.DNS, up, 8)
		if !ok {
			return false, false
		}
		if !grew {
			return true, true
		}
	}
	return false, true
}
