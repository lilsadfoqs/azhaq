package web

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"fmt"
	"maps"
	"math"
	"math/rand/v2"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

//go:embed params.txt
var paramsList string

// Names are the names of parameters most often seen in web applications, by how
// many sites use them (names.py).
func Names() []string { return strings.Fields(paramsList) }

//go:embed more.txt
var moreList string

// MoreNames are those that follow, by how many sites of the public Common
// Crawl index use them (names.py).
func MoreNames() []string { return strings.Fields(moreList) }

const (
	together = 250 // names in one ask, a choice: some 4 kB of address
	fewest   = 8
	most     = 250       // names that most sites use are asked first
	few      = 50        // and so many at once: more of them are found. Choices
	turns    = 9         // of a name and of made-up ones on a page that changes, a choice: by chance one page of two kinds passes once in 260,000
	often    = 3         // pages that take a name: from then on it is no name of thousands that may fit by chance
	fewer    = 4         // and has so many turns. Choices
	alike    = 5         // addresses with one page that are listened to at once: an error may hide what is behind it
	singles  = 2_000_000 // names that wait to be asked one by one: 32 MB, a choice
	silent   = 25        // and after those, how many may be silent in a row before the rest is left. Both are choices
)

// hearing is what a page answers to names it does not know.
type hearing struct {
	mu     sync.Mutex // of pool, still and drift, when names are asked one by one
	method string
	u      *url.URL
	pool   []sent          // what made-up names got, each kind once
	still  bool            // the same to the byte, whatever is sent
	drift  int             // words that change by themselves
	common map[string]bool // numbers and words that all of them have
	size   int             // names it takes at once
	bare   []byte          // the page without a question
	echo   int             // how often it repeats the value of a name it does not know
}

// sent keeps an answer with the words of the question: of the names, and of
// the values.
type sent struct {
	*Answer
	sum           [32]byte // of the body without the question, which many pages repeat
	names, values map[string]bool
}

var reIdent = regexp.MustCompile(`(?:\bname|\bid)\s*=\s*["']([\w.\[\]-]{1,40})["']|["']([A-Za-z_]\w{0,39})["']\s*:|\b(?:var|let|const)\s+([A-Za-z_]\w{0,39})`)

// spoken are the words of a page that may well be names it listens to.
func spoken(a *Answer) (out []string) {
	seen := map[string]bool{}
	for _, m := range reIdent.FindAllSubmatch(a.Body[:min(len(a.Body), 1<<18)], 2000) {
		for _, x := range m[1:] {
			if n := string(x); n != "" && !seen[n] {
				seen[n] = true
				out = append(out, n)
			}
		}
	}
	return out
}

func (r *Run) send(ctx context.Context, h *hearing, names []string, value func(string) string) sent {
	q, s := url.Values{}, sent{names: map[string]bool{}, values: map[string]bool{}}
	add := func(to map[string]bool, text string) {
		eachWord([]byte(text), func(w string) { to[w] = true })
	}
	for _, n := range names {
		v := value(n)
		q.Set(n, v)
		add(s.names, n)
		add(s.values, v)
	}
	u, body := *h.u, ""
	if h.method == "GET" {
		if u.RawQuery != "" {
			u.RawQuery += "&"
		}
		u.RawQuery += q.Encode()
	} else {
		body = q.Encode()
	}
	s.Answer = r.Client.Ask(ctx, h.method, &u, body)
	if s.Status == 0 && ctx.Err() == nil && !r.well(ctx) {
		r.rest(ctx) // it went away: nothing was heard, which is not that it does not listen
		s.Answer = r.Client.Ask(ctx, h.method, &u, body)
	}
	s.sum = s.Answer.sum
	if at := bytes.IndexByte(s.Body, '='); len(names) > 0 && at >= 0 {
		var is []string
		for _, n := range names {
			pair := url.QueryEscape(n) + "=" + url.QueryEscape(q.Get(n))
			// initial-scale=1 is no answer to scale=1.
			if !bytes.Contains(s.Body, []byte(pair)) || bytes.Contains(h.bare, []byte(pair)) {
				continue
			}
			for _, before := range []string{"&amp;", "&#38;", "&#038;", "&", "?", ""} {
				is = append(is, before+pair, "")
			}
		}
		if len(is) > 0 {
			s.sum = sha256.Sum256([]byte(strings.NewReplacer(is...).Replace(string(s.Body))))
		}
	}
	return s
}

// other counts what sets two answers apart, but for the names sent, and for
// the values where any value is repeated.
func (h *hearing) other(a, b sent) (n int) {
	for _, x := range [][2]map[string]bool{{a.words(), b.words()}, {b.words(), a.words()}} {
		for w := range x[0] {
			if !x[1][w] && !a.names[w] && !b.names[w] && !(h.echo > 0 && (a.values[w] || b.values[w])) {
				n++
			}
		}
	}
	return n
}

// alike: many names get the page that one gets.
func (h *hearing) alike(plain, again sent, many ...sent) bool {
	drift := h.other(plain, again)
	for _, x := range many {
		if place(x) != place(plain) || x.sum != plain.sum && h.other(x, plain) > 2*drift+3 {
			return false
		}
	}
	return true
}

// shown is how often a value that was sent is in the answer, of the one that is
// there most. The values are random, so none is there by chance.
func (s sent) shown() (most int) {
	var body []byte
	for v := range s.values {
		if len(v) < 7 {
			continue
		}
		n := strings.Count(strings.ToLower(s.Location), v)
		if s.words()[v] {
			if body == nil && len(s.Body) <= 1<<18 {
				body = bytes.ToLower(s.Body)
			}
			n += max(1, bytes.Count(body, []byte(v)))
		}
		most = max(most, n)
	}
	return most
}

// place is where an answer sends, without its query, which often repeats ours.
func place(a sent) string {
	p, _, _ := strings.Cut(a.Location, "?")
	return p
}

// heard: the answer is none of those that made-up names got.
func (h *hearing) heard(got sent) bool {
	if got.shown() > h.echo {
		return true
	}
	for _, x := range h.pool {
		if got.Status == x.Status && place(got) == place(x) && (got.sum == x.sum || !h.still && h.other(got, x) <= 2*h.drift) {
			return h.lacks(got)
		}
	}
	return true
}

// lacks: something that every made-up name got is not in the answer. This
// tells a number that changed, which is no word.
func (h *hearing) lacks(got sent) bool {
	if h.still || len(got.Body) > 1<<18 {
		return false
	}
	has := marks(got)
	for m := range h.common {
		if !has[m] {
			return true
		}
	}
	return false
}

var reMark = regexp.MustCompile(`[A-Za-z0-9]+`)

func marks(s sent) map[string]bool {
	out := map[string]bool{}
	for _, m := range reMark.FindAll(s.Body, -1) {
		out[string(m)] = true
	}
	return out
}

// learn adds what a made-up name got. A page may repeat its address only where
// that is short, so not when many names are asked.
func (h *hearing) learn(x sent) {
	h.echo = max(h.echo, x.shown())
	if x.Body != nil {
		if now := marks(x); h.common == nil {
			h.common = now
		} else {
			maps.DeleteFunc(h.common, func(m string, _ bool) bool { return !now[m] })
		}
	}
	for _, y := range h.pool {
		if x.sum == y.sum && x.Status == y.Status && place(x) == place(y) {
			return
		}
	}
	like := 0
	for _, y := range h.pool {
		if h.still = false; x.Status == y.Status && place(x) == place(y) {
			h.drift = max(h.drift, h.other(x, y))
			like++
		}
	}
	// Three of a kind tell how much a page changes by itself; a page that is
	// never the same would fill the memory.
	if like < 3 {
		x.slim()
		h.pool = append(h.pool, x)
	}
}

func madeUpNames(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = letters(4 + i%9)
	}
	return out
}

var reOddName = regexp.MustCompile(`[^A-Za-z0-9_-]`)

// likeName is a made-up name as long as this one, with the odd characters of it:
// some servers write a.b as a_b, and send on to the address they made of it,
// whatever the name.
func likeName(n string) string {
	if !reOddName.MatchString(n) {
		return letters(max(4, len(n)))
	}
	out := letters(3)
	for _, c := range n {
		if s := string(c); reOddName.MatchString(s) {
			out += s
		} else {
			out += letters(1)
		}
	}
	return out
}

func one(string) string    { return "1" }
func word(n string) string { return letters(7) }

// listen finds the names a page answers to: many at once, then the half that
// made a difference, and in the end each by itself, twice, beside a made-up
// name of the same length with the same value.
func (r *Run) listen(ctx context.Context, at *hearer, ask []string, known bool) (paid bool) {
	u, method := at.u, at.method
	names, seen := make([]string, 0, len(ask)), map[string]bool{}
	r.mu.Lock()
	for _, n := range at.takes { // a name that is known would be found in every ask it is part of
		seen[n] = true
	}
	if !at.asked {
		at.asked = true
		r.askedOf++
	}
	seenElsewhere := map[string]bool{}
	if known {
		for _, n := range r.heardAt {
			seenElsewhere[n] = true
		}
	}
	share := [2]map[string]float64{{}, {}} // of the pages that were asked, those that take a name, for each value
	for i, taken := range r.taken {
		for n, pages := range taken {
			share[i][n] = float64(pages) / float64(r.askedOf+1)
		}
	}
	r.mu.Unlock()
	for _, n := range ask {
		if !seen[n] && !(r.Keep && reEnds.MatchString(n)) {
			seen[n] = true
			names = append(names, n)
		}
	}
	var since int64
	if n, ok := ctx.Value(sentKey{}).(*count); ok {
		since = n.Load()
	}
	found, denied, after := map[string]bool{}, false, func() {}
	defer func() { after() }()
	defer func() {
		if ctx.Err() == nil && !known {
			r.mu.Lock()
			r.Listened = append(r.Listened, method+" "+address(u))
			r.mu.Unlock()
		}
	}()
	bare := r.send(ctx, &hearing{method: method, u: u}, nil, word)
	for nth, value := range []func(string) string{word, one} {
		h := &hearing{method: method, u: u, size: together, still: true, bare: bare.Body}
		var a, b, c sent
		fits, alone := 0, 0 // names that get the status one does; how often the value of one is shown
		for h.echo = 1; ; {
			plain, again := r.send(ctx, h, madeUpNames(1), value), r.send(ctx, h, madeUpNames(1), value)
			a, b, c = r.send(ctx, h, madeUpNames(h.size), value), r.send(ctx, h, madeUpNames(h.size), value), r.send(ctx, h, madeUpNames(h.size), value)
			alone = max(alone, plain.shown(), again.shown())
			if a.Status == 0 || b.Status == 0 || c.Status == 0 || plain.Status == 0 {
				if plain.Status == 0 || h.size < 2*fewest {
					r.unheard("no answer", len(names))
					return paid
				}
				h.size /= 2 // too long an address for it
				continue
			}
			if bare.Status/100 == 2 && plain.Status/100 > 2 && plain.Status < 500 {
				h.echo = plain.shown()
				h.learn(plain)
				rest := names[:0:0]
				for _, n := range names { // those that other pages take do not say what the rest is worth
					if seenElsewhere[n] || share[0][n]+share[1][n] > 0 {
						paid = ctx.Err() == nil && r.single(ctx, h, at, n, known) || paid
					} else {
						rest = append(rest, n)
					}
				}
				r.singly(h, at, rest)
				return paid
			}
			if method == "POST" && (plain.Status == 405 || plain.Status == 404 || plain.Status == 501) && !denied && !known {
				denied = true
				if names = r.denies(ctx, plain, at, names, len(r.More) > 0 && len(ask) > 0 && ask[0] == r.More[0], found, &after); len(names) == 0 {
					return paid
				}
			}
			if i := slices.IndexFunc(names, reOddName.MatchString); i >= 0 && h.alike(plain, again, a, b, c) {
				odd := func() sent { return r.send(ctx, h, append(madeUpNames(h.size-1), likeName(names[i])), value) }
				if !h.alike(plain, again, odd()) && !h.alike(plain, again, odd()) {
					n := len(names)
					names = slices.DeleteFunc(names, reOddName.MatchString)
					r.unheard("any name with such characters changes the page", n-len(names))
				}
			}
			if a.Status == plain.Status && b.Status == plain.Status && c.Status == plain.Status {
				if fits = max(fits, h.size); h.alike(plain, again, a, b, c) {
					break
				}
			}
			// It minds how many there are, or how long the address is, which may
			// look like its usual refusal; or it changes by itself.
			if h.size /= 2; h.size < fewest {
				if h.size = fits; fits == 0 {
					r.unheard("the status changes by itself, or with how many are asked", len(names))
					return paid
				}
				a, b, c = r.send(ctx, h, madeUpNames(h.size), value), r.send(ctx, h, madeUpNames(h.size), value), r.send(ctx, h, madeUpNames(h.size), value)
				break
			}
		}
		h.echo = alone
		for _, x := range []sent{a, b, c} {
			h.learn(x)
		}
		r.took(ctx, "to know the page", &since)
		var halve func(some []string, what string)
		halve = func(some []string, what string) {
			if ctx.Err() != nil || len(some) == 0 {
				return
			}
			got := r.send(ctx, h, some, value)
			r.took(ctx, what, &since)
			if got.Status == 0 {
				r.unheard("no answer", len(some))
				return
			}
			if !h.heard(got) {
				return
			}
			if len(some) > 1 {
				halve(some[:len(some)/2], "halves")
				halve(some[len(some)/2:], "halves")
				return
			}
			if n := some[0]; !found[n] {
				if what = "one name, in vain"; r.sure(ctx, h, n, value(n)) {
					what, found[n] = "one name", true
					paid = r.tell(h, at, n, value(n), known) || paid
				}
				r.took(ctx, what, &since)
			}
		}
		names = slices.DeleteFunc(names, func(n string) bool { return found[n] })
		for _, some := range groups(names, share[nth], h.size) {
			halve(slices.DeleteFunc(some, func(n string) bool { return found[n] }), "the list")
		}
	}
	return paid
}

// groups puts names in groups to be asked at once. A name that many pages
// take is likely found again, and each find costs a halving: so a group of
// such ends where half of them would hold one that is taken (ln 2 of a name).
// The others are dealt out, those that most sites use first, for names that stand together in the list are often
// of one application, where one undoes what another does (cat=1&day=1); and
// those that were asked in a group before are dealt out among them once more.
func groups(names []string, share map[string]float64, size int) (out [][]string) {
	names = slices.Clone(names)
	slices.SortStableFunc(names, func(a, b string) int { return cmp.Compare(share[b], share[a]) })
	known := 0
	for known < len(names) && share[names[known]] > 0 {
		known++
	}
	var rest []string
	for from := 0; from < known; {
		to, sum := from+1, share[names[from]]
		for to < known && to-from < size && sum+share[names[to]] <= math.Ln2 {
			sum += share[names[to]]
			to++
		}
		if to-from > 1 {
			rest = append(rest, names[from:to]...)
		}
		out, from = append(out, slices.Clone(names[from:to])), to
	}
	if known == len(names) {
		return out
	}
	rest = append(rest, names[known:]...)
	deal := func(names []string, size int) {
		for g, n := 0, (len(names)+size-1)/size; g < n; g++ {
			var some []string
			for i := g; i < len(names); i += n {
				some = append(some, names[i])
			}
			out = append(out, some)
		}
	}
	first := min(len(rest), most)
	deal(rest[:first], min(size, few))
	deal(rest[first:], size)
	return out
}

// took adds the requests an ask made since then to what they were for.
func (r *Run) took(ctx context.Context, what string, since *int64) {
	n, ok := ctx.Value(sentKey{}).(*count)
	if !ok {
		return
	}
	now := n.Load()
	r.mu.Lock()
	if r.Listening == nil {
		r.Listening = map[string]int64{}
	}
	r.Listening[what] += now - *since
	r.mu.Unlock()
	*since = now
}

// A denial is what pages that take no POST do with names. An application may
// listen to some everywhere (_method=PUT), before it looks who is asked.
type denial struct {
	names []string // those it listens to
	pages []*hearer
	done  bool
}

// denies gives the names to try at a page that takes no POST: all of them at
// the first page that refuses in this way, and what was heard there at the
// others. A web server refuses for its files and an application for its pages.
func (r *Run) denies(ctx context.Context, no sent, at *hearer, names []string, more bool, found map[string]bool, after *func()) []string {
	k := fmt.Sprintf("%v %d %x", more, no.Status, face(no.Answer))
	r.mu.Lock()
	defer r.mu.Unlock()
	d := r.denied[k]
	switch {
	case d == nil:
		if r.denied == nil {
			r.denied = map[string]*denial{}
		}
		d = &denial{}
		r.denied[k] = d
		*after = func() {
			r.mu.Lock()
			for n := range found {
				d.names = append(d.names, n)
			}
			d.done = true
			r.mu.Unlock()
			for _, x := range d.pages {
				if len(d.names) > 0 {
					r.listen(ctx, x, d.names, false)
				}
			}
		}
		return names
	case !d.done:
		d.pages = append(d.pages, at)
		return nil
	}
	return slices.DeleteFunc(slices.Clone(d.names), func(n string) bool { return !slices.Contains(names, n) })
}

// tell gives the address as it was asked: a page may take a name only beside
// the ones it had (?page=list). A name that was known before, from a link or
// another page, pays only where such names are asked for: that all pages take
// it does not make the whole list worth asking.
func (r *Run) tell(h *hearing, at *hearer, name, v string, known bool) bool {
	check := "curl -sk '" + strings.ReplaceAll(h.u.String(), "'", "%27") + "'"
	if h.method == "GET" {
		check += " -G"
	}
	paid := r.Sink.Add(h.method+" "+Route(h.u)+" listens "+name, Fact{Kind: "param", URL: h.u.String(), Method: h.method, Params: []string{name}, Rule: "listen", Check: check + " --data-urlencode '" + name + "=" + v + "'"})
	r.mu.Lock()
	defer r.mu.Unlock()
	at.takes = append(at.takes, name)
	r.found = time.Now()
	i := 0
	if v == one(name) {
		i = 1
	}
	if r.taken[i] == nil {
		r.taken[i] = map[string]int{}
	}
	r.taken[i][name]++
	paid = paid && (known || !r.heard[name])
	r.knows(name)
	return paid
}

// A hearer is a page that may take names.
type hearer struct {
	u      *url.URL
	method string
	own    []string // names on the page itself; nil when they were asked
	takes  []string // names that were heard there
	took   float64  // seconds the page took to answer
	given  int      // of heardAt, those that it was asked for
	full   bool     // and all of Names
	strict bool     // it refuses any name it does not know
	asked  bool
	queued bool
}

// knows keeps a name that some page took, or that a link or a form has: most
// likely others take it too. All pages are queued for the first, then whenever
// there are four times as many (a choice), and once more at the end.
func (r *Run) knows(name string) {
	if r.heard[name] {
		return
	}
	r.heard[name] = true
	if r.heardAt = append(r.heardAt, name); len(r.heardAt) >= 4*r.called {
		r.recall()
	}
}

// recall queues the pages that were not asked for all the names known now: a
// few requests a page, where the whole list takes a hundred.
func (r *Run) recall() (some bool) {
	r.called = len(r.heardAt)
	for _, x := range r.hearers {
		if !x.queued && len(r.lacking(x)) > 0 {
			r.queue(x)
			some = true
		}
	}
	return some
}

func (r *Run) queue(x *hearer) {
	g := r.group("listen heard", "")
	g.asks = append(g.asks, ask{u: x.u, rule: g.rule, name: x.method, took: x.took, who: x})
	x.queued, r.stale = true, 0
	r.cond.Signal()
}

// lacking are the names known now that a page was not asked for.
func (r *Run) lacking(x *hearer) []string {
	names := append(slices.Clone(x.own), r.heardAt[x.given:]...)
	if x.full {
		if r.listed == nil {
			r.listed = map[string]bool{}
			for _, n := range r.Names {
				r.listed[n] = true
			}
		}
		names = slices.DeleteFunc(names, func(n string) bool { return r.listed[n] })
	}
	return names
}

// fresh gives those names and marks them as asked for.
func (r *Run) fresh(x *hearer, full bool) []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	names := r.lacking(x)
	if !full {
		x.queued = false
	}
	x.own, x.given, x.full = nil, len(r.heardAt), x.full || full
	return names
}

// singly queues the names of a page that refuses whoever asks with a name it
// does not know: there a name is not heard among others. It takes thousands of
// asks a page, so only a few such pages have it until one pays.
func (r *Run) singly(h *hearing, at *hearer, names []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	g := r.group("listen singly", h.method+" "+address(h.u))
	g.h, g.who, at.strict = h, at, true
	if r.singles += len(names); r.singles > singles {
		r.singles -= len(names)
		r.rules[g.rule].Left += len(names)
		return
	}
	// The words of the page itself and the names of the list take turns.
	had := g.names[g.next:]
	all := make([]string, 0, len(had)+len(names))
	for i := range max(len(had), len(names)) {
		if i < len(had) {
			all = append(all, had[i])
		}
		if i < len(names) {
			all = append(all, names[i])
		}
	}
	g.names, g.next = all, 0
	r.stale = 0
	r.cond.Broadcast()
}

func (r *Run) single(ctx context.Context, h *hearing, at *hearer, name string, known bool) bool {
	v := word(name)
	x := r.send(ctx, h, []string{name}, func(string) string { return v })
	if x.Status == 0 {
		r.unheard("no answer", 1)
		return false
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.heard(x) && r.sure(ctx, h, name, v) && r.tell(h, at, name, v, known)
}

// sure wants the same from a name three times, each time after a made-up one
// of the same length with the same value: never may it get what those got. A
// server that is busy fails now and then, whoever asks, so what a made-up name
// got for the first time counts when another gets it too.
func (r *Run) sure(ctx context.Context, h *hearing, name, v string) bool {
	same := func(string) string { return v }
	rounds, times := 3, turns
	r.mu.Lock()
	if r.taken[0][name]+r.taken[1][name] >= often {
		rounds, times = 2, fewer
	}
	r.mu.Unlock()
	fake := func() sent { return r.send(ctx, h, []string{likeName(name)}, same) }
	is := map[int][]sent{}
	for range 5 {
		not := fake()
		if not.Status != 0 && h.heard(not) {
			if again := fake(); again.Status == not.Status && place(again) == place(not) {
				h.learn(again)
			} else {
				not = again
			}
		}
		x := r.send(ctx, h, []string{name}, same)
		if not.Status == 0 || x.Status == 0 {
			return false
		}
		if !h.heard(not) || h.usual(not) {
			h.learn(not)
		}
		is[x.Status] = append(is[x.Status], x)
		for _, y := range is[x.Status] {
			if !h.heard(y) {
				return false
			}
		}
		if len(is[x.Status]) == rounds {
			// A status that no made-up name got is no chance, unless it is
			// one that a server gives when it has enough.
			return h.still || !h.usual(x) && !refuses(x.Answer) || r.certain(ctx, h, name, v, is[x.Status], times-rounds)
		}
	}
	return false
}

// certain asks for a name and for made-up ones in any order, on a page that
// changes by itself: of thousands of names some fit by chance. A made-up one
// that is heard teaches how much the page changes. It does not count, and what
// the name got so far, was, has to stand apart from that too.
func (r *Run) certain(ctx context.Context, h *hearing, name, v string, was []sent, turns int) bool {
	same := func(string) string { return v }
	for own, made, taught := 0, 0, 0; own < turns || made < turns; {
		if made >= turns || own < turns && rand.IntN(2) == 0 {
			x := r.send(ctx, h, []string{name}, same)
			if x.Status == 0 || !h.heard(x) {
				return false
			}
			was = append(was, x)
			own++
			continue
		}
		x := r.send(ctx, h, []string{likeName(name)}, same)
		if x.Status == 0 {
			return false
		}
		if !h.heard(x) {
			made++
			continue
		}
		if taught++; taught > 2*turns {
			return false
		}
		h.learn(x)
		for _, y := range was {
			if !h.heard(y) {
				return false
			}
		}
	}
	return true
}

// usual: made-up names got this status and place before.
func (h *hearing) usual(got sent) bool {
	for _, x := range h.pool {
		if got.Status == x.Status && place(got) == place(x) {
			return true
		}
	}
	return false
}

func (r *Run) unheard(why string, n int) {
	r.mu.Lock()
	if r.Unheard == nil {
		r.Unheard = map[string]int{}
	}
	r.Unheard[why] += n
	r.mu.Unlock()
}

// takesForm asks the address a form sends to, with nothing in the body, and
// tells the names of the form when a made-up address beside it gets another
// answer: a form may be older than what it was for.
func (r *Run) takesForm(ctx context.Context, u *url.URL) (paid bool) {
	post := func(u *url.URL) *Answer { return r.Client.Ask(ctx, "POST", u, "") }
	x := post(u)
	switch x.Status {
	case 0, 404, 405, 410, 501:
		return false
	}
	again, y, z := post(u), post(r.madeUp(u)), post(r.madeUp(u))
	if again.Status != x.Status || x.like(y, 0) || x.like(z, 0) || x.Status == y.Status && x.goes() == y.goes() && !x.bin && !y.bin && steady(x, again, y, z) == 0 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, f := range r.told[exactly(u)] {
		if f.Method == "POST" {
			paid = r.Sink.Add(f.Method+" "+Route(u)+" "+f.In+" "+strings.Join(f.Params, ","), f) || paid
		}
	}
	return paid
}

// hear queues a page to be listened to, once for each page and each shape of
// address.
func (r *Run) hear(a *Answer) {
	k, s := face(a), sha256.Sum256([]byte(shape(a.URL)))
	if r.faces[s] > 0 {
		return
	}
	r.faces[k]++
	r.faces[s]++
	own := spoken(a)
	for _, m := range []string{"GET", "POST"} {
		if m == "GET" || r.Post {
			x := &hearer{u: a.URL, method: m, own: own, took: a.took.Seconds()}
			r.hearers = append(r.hearers, x)
			if len(own) > 0 || len(r.heardAt) > 0 {
				r.queue(x)
			}
			g := r.group("listen", m+" "+address(a.URL))
			if r.faces[k] > alike {
				g = r.group("listen alike", m+string(k[:]))
			}
			g.asks = append(g.asks, ask{u: a.URL, rule: g.rule, name: m, took: x.took, who: x})
			if len(r.More) > 0 {
				g = r.group("listen more", m)
				g.asks = append(g.asks, ask{u: a.URL, rule: g.rule, name: m, took: x.took, who: x})
			}
			r.stale = 0
			r.cond.Signal()
		}
	}
}

// face is a page by its words, but for those of its address.
func face(a *Answer) [32]byte {
	var ws []string
	own := strings.ToLower(a.URL.Path)
	for w := range a.words() {
		if !strings.Contains(own, w) {
			ws = append(ws, w)
		}
	}
	sort.Strings(ws)
	return sha256.Sum256([]byte(a.Header.Get("Content-Type") + strings.Join(ws, " ") + "|" + a.goes()))
}
