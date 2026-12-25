package web

import (
	"cmp"
	"context"
	"fmt"
	"hash/fnv"
	"maps"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// A Role is somebody who may use the target, and the headers that say who.
type Role struct {
	Name   string
	Client *Client

	at     *url.URL // where the session shows; nil: nowhere yet
	mine   [2]*Answer
	other  [2]*Answer // what nobody gets there
	nobody *Client
	tried  map[string]bool // where it did not
	links  map[string]bool
}

// Nobody is the name of who has no session.
const Nobody = "nobody"

// As is the same client for somebody else: they share the pace.
func (c *Client) As(h http.Header) *Client {
	all := c.Header.Clone()
	for k, v := range h {
		all[k] = v
	}
	return &Client{HTTP: c.HTTP, Header: all, Rate: c.Rate, pace: c.pace}
}

// reEnds are the addresses and names that end a session, reAlters those that
// may take something away when a link to them is only followed.
var (
	reEnds   = regexp.MustCompile(`(?i)(?:log|sign)[_-]?(?:out|off)|(?:end|kill|destroy|close|clear)[_-]?session|d[eé]connexion|abmeld|cerrar[_-]?sesi|dang[_-]?xuat`)
	reAlters = regexp.MustCompile(`(?i)(?:^|[/_.=?&-])(?:delete|remove|destroy|drop|erase|purge|uninstall|deactivate|disable|revoke|reset|truncate|wipe)(?:$|[/_.=?&A-Z-])`)
)

// keeps says whether an address may be asked by somebody with a session.
func keeps(u *url.URL) bool {
	at := u.Path + "?" + u.RawQuery
	return !reEnds.MatchString(at) && !reAlters.MatchString(at)
}

// reActs is what makes the target do something each time it is asked:
// ?action=stopall, /restart. A page with ?start=20 only shows another part.
var reActs = regexp.MustCompile(`(?i)(?:=(?:start|clear|flush|run|execute)|[/=](?:stop|restart|reboot|shutdown|kill|halt|poweroff))(?:[_-]?all)?(?:$|[/&?#])`)

// acts says whether an address is to be asked no more often than a visitor
// does who follows the link to it.
func acts(u *url.URL) bool { return !keeps(u) || reActs.MatchString(u.Path+"?"+u.RawQuery) }

// shows says whether the session makes a difference at an address.
func (p *Role) shows(ctx context.Context, at *url.URL) bool {
	mine := [2]*Answer{p.Client.Get(ctx, at), p.Client.Get(ctx, at)}
	other := [2]*Answer{p.nobody.Get(ctx, at), p.nobody.Get(ctx, at)}
	for _, a := range []*Answer{mine[0], mine[1], other[0], other[1]} {
		if a.Status == 0 {
			return false
		}
	}
	if mine[0].Status != mine[1].Status || other[0].Status != other[1].Status || onePage(mine, other) {
		return false
	}
	p.at, p.mine, p.other = at, mine, other
	return true
}

// So many addresses are looked at in one go for a difference, and in all when
// the run is over. Choices.
const (
	seekAtOnce = 10
	seekAtEnd  = 200
	batch      = 50 // addresses compared before the sessions are looked at again
)

// seek looks for an address where the session shows among those found: the
// first page of an application that a script draws is the same for all.
func (p *Role) seek(ctx context.Context, r *Run) {
	r.mu.Lock()
	var keys []string
	for k := range r.places {
		if !p.tried[k] {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	at := make([]*url.URL, 0, seekAtOnce)
	for _, k := range keys[:min(len(keys), seekAtOnce)] {
		p.tried[k], at = true, append(at, r.places[k])
	}
	r.mu.Unlock()
	for _, u := range at {
		if p.shows(ctx, u) {
			return
		}
	}
}

// onePage: two answers one got and two another got are the same page. What
// differs between the two of one of them does not count.
func onePage(a, b [2]*Answer) bool {
	if a[0].Status != b[0].Status || a[0].Location != b[0].Location && a[0].goes() != b[0].goes() {
		return false
	}
	return a[0].sum == b[0].sum || steady(a[0], a[1], b[0], b[1]) == 0 && a[0].bin == b[0].bin && (!a[0].bin || a[0].size == b[0].size)
}

// watch ends the run when the session does: from then on everything would be
// read as nobody.
func (r *Run) watch(ctx context.Context, p *Role) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.Watch):
		}
		if p.at == nil {
			p.seek(ctx, r)
		} else if p.ended(ctx) {
			r.mu.Lock()
			r.over, r.Stopped = true, "the session of "+p.Name+" ended"
			r.quit()
			r.cond.Broadcast()
			r.mu.Unlock()
			return
		}
	}
}

func (p *Role) ended(ctx context.Context) bool {
	now := [2]*Answer{p.Client.Get(ctx, p.at), p.Client.Get(ctx, p.at)}
	return now[0].Status != 0 && onePage(now, p.other) && !onePage(now, p.mine)
}

// Of the time there is, so much may be over when a part ends. What nobody has
// to guess comes first: following links and comparing what that gave. All are
// choices.
const (
	tillRead     = 0.35 // each has followed links
	tillCompared = 0.55
	tillGuessed  = 0.85 // the first has been read in full; then what that gave is compared
)

// A comparison is of what roles get at the addresses found so far.
type comparison struct {
	base   *Run
	roles  []*Role
	nobody *Role
	notes  []string
	places map[string]*url.URL
	alike  map[string]int
	done   map[string]bool
	views  []*view
}

// Roles reads the target as each of them and as nobody, and compares what they
// get at every address that one of them was given. All follow links, and after
// that the first is read in full. It gives that run, and what went wrong with
// the sessions.
func Roles(ctx context.Context, base *Run, roles []*Role, start *url.URL) (first map[string]Tally, notes []string) {
	c := &comparison{base: base, roles: roles, nobody: &Role{Name: Nobody, Client: base.Client}, places: map[string]*url.URL{}, alike: map[string]int{}, done: map[string]bool{}}
	begin := time.Now()
	end, limited := ctx.Deadline()
	till := func(share float64) (context.Context, context.CancelFunc) {
		if !limited {
			return context.WithCancel(ctx)
		}
		return context.WithDeadline(ctx, begin.Add(time.Duration(share*float64(end.Sub(begin)))))
	}
	for i, p := range append(slices.Clone(roles), c.nobody) {
		r := &Run{Client: p.Client, Sink: base.Sink, Prints: base.Prints, Threads: base.Threads, In: base.In}
		if i == 0 && base.Guesses != nil { // short lists, and what they lead to is much
			r.Guesses = map[string][]string{"known": base.Guesses["known"], "open": base.Guesses["open"]}
		}
		part, stop := till(tillRead * float64(i+1) / float64(len(roles)+1))
		c.read(part, r, p, start)
		stop()
	}
	part, stop := till(tillCompared)
	c.compare(part, true)
	stop()
	part, stop = till(tillGuessed)
	base.Client = roles[0].Client
	first = c.read(part, base, roles[0], start)
	stop()
	for _, p := range roles {
		if p.at == nil {
			c.note("the session of " + p.Name + " made no difference anywhere: it may not have held")
		}
	}
	c.compare(ctx, true)
	if n := c.alike[""]; n > 0 {
		c.note(strconv.Itoa(n) + " addresses differ from others only in values and were not compared")
	}
	if n := len(c.places) - len(c.done); n > 0 {
		c.note(strconv.Itoa(n) + " addresses were not compared")
	}
	return first, c.notes
}

func (c *comparison) note(s string) {
	if s != "" && !slices.Contains(c.notes, s) {
		c.notes = append(c.notes, s)
	}
}

// read is one run as somebody.
func (c *comparison) read(ctx context.Context, r *Run, p *Role, start *url.URL) map[string]Tally {
	r.places, r.alike = c.places, c.alike // one set for all
	r.ways, r.Keep, r.Watch = newWays(), p != c.nobody, 20*time.Second
	if r.Keep {
		if p.tried == nil {
			p.nobody, p.tried = c.nobody.Client, map[string]bool{}
			p.shows(ctx, start)
		}
		r.role = p
	}
	halt := func() {}
	if r == c.base && p.at != nil {
		// A target may be gone when the run is over.
		aside, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		wg.Go(func() {
			for {
				select {
				case <-aside.Done():
					return
				case <-time.After(between):
				}
				c.compare(aside, false)
			}
		})
		halt = func() { stop(); wg.Wait() }
	}
	rules := r.Do(ctx, start)
	halt()
	if r.Keep {
		r.watching.Wait()
		for n := -1; p.at == nil && ctx.Err() == nil && n != len(p.tried) && n < seekAtEnd; {
			n = len(p.tried)
			p.seek(ctx, r)
		}
		if p.at != nil && r.Stopped == "" && ctx.Err() == nil && p.ended(ctx) {
			r.Stopped = "the session of " + p.Name + " ended"
		}
	}
	c.note(r.Stopped)
	if p.links == nil {
		p.links = map[string]bool{}
	}
	for k := range r.ways.reached() {
		p.links[k] = true
	}
	return rules
}

// ended gives the roles whose session is over.
func (c *comparison) ended(ctx context.Context) (over []*Role) {
	for _, p := range c.roles {
		if p.at != nil && p.ended(ctx) {
			over = append(over, p)
			c.note("the session of " + p.Name + " ended")
		}
	}
	return over
}

// between comparisons while the target is read, which may not last: a choice.
var between = 30 * time.Second

// compare asks for every address that was not compared yet as everybody, those
// that pages lead to first, and tells what they got. While the target is still
// read, those that are not steady wait for the last time.
func (c *comparison) compare(ctx context.Context, last bool) {
	// Who is signed out by now would only show what nobody gets.
	out := c.ended(ctx)
	all := append(slices.DeleteFunc(slices.Clone(c.roles), func(p *Role) bool { return slices.Contains(out, p) }), c.nobody)
	if len(all) == 1 || ctx.Err() != nil {
		return
	}
	var keys []string
	c.base.mu.Lock()
	places := maps.Clone(c.places)
	c.base.mu.Unlock()
	for k := range places {
		if !c.done[k] {
			keys = append(keys, k)
		}
	}
	linked := func(k string) int {
		if slices.ContainsFunc(all, func(p *Role) bool { return p.links[k] }) {
			return 0
		}
		return 1
	}
	slices.SortFunc(keys, func(a, b string) int { return cmp.Or(cmp.Compare(linked(a), linked(b)), cmp.Compare(a, b)) })
	views := make([]*view, len(keys))
	for from := 0; from < len(keys) && ctx.Err() == nil; from += batch {
		to := min(len(keys), from+batch)
		next := make(chan int)
		var wg sync.WaitGroup
		for range max(1, c.base.Threads) {
			wg.Go(func() {
				for i := range next {
					if v := look(ctx, all, keys[i], places[keys[i]]); ctx.Err() == nil {
						views[i] = v
					}
				}
			})
		}
		for i := from; i < to; i++ {
			next <- i
		}
		close(next)
		wg.Wait()
		if ctx.Err() == nil && len(c.ended(ctx)) > len(out) {
			clear(views[from:to])
			break
		}
	}
	views = slices.DeleteFunc(views, func(v *view) bool { return v == nil })
	// One page may change what another shows, and everybody at once may be too
	// many. So what was not steady is asked again with nothing else going on.
	for i, dry := 0, 0; last && i < len(views) && dry < shaky && ctx.Err() == nil; i++ {
		if v := views[i]; !v.steady {
			if dry++; !quiet(ctx) {
				break
			}
			if v = look(ctx, all, v.key, v.u); v.steady {
				views[i], dry = v, 0
			}
		}
	}
	views = slices.DeleteFunc(views, func(v *view) bool {
		silent := !slices.ContainsFunc(v.first, func(a *Answer) bool { return a.Status != 0 })
		return silent || !v.steady && !last
	})
	for _, v := range views {
		c.done[v.key] = true
	}
	// A query that changes nothing for anybody is no address of its own. What
	// was told before is told again when there are more of them.
	bare, again := map[string]*view{}, map[*view]bool{}
	for i, v := range slices.Concat(c.views, views) {
		if v.u.RawQuery == "" && v.steady && v.n == len(all) {
			bare[v.key] = v
			again[v] = i < len(c.views)
		}
	}
	var more []*view
	views = slices.DeleteFunc(views, func(v *view) bool {
		b := bare[Route(v.u)]
		if b == nil || b == v || !v.steady || !v.sameAs(b) {
			return false
		}
		if b.also = append(b.also, "?"+v.u.RawQuery); again[b] {
			again[b] = false
			more = append(more, b)
		}
		return true
	})
	c.views = append(c.views, views...)
	frame := frames(slices.DeleteFunc(slices.Clone(c.views), func(v *view) bool { return v.n != len(all) }), len(all))
	for _, v := range append(views, more...) {
		v.tell(c.base.Sink, all, frame)
	}
}

const (
	// Of addresses that differ only in numbers this many are compared, and of
	// those that differ only in the values of a query so many. Both are choices.
	alikeNumbers = 3
	alikeValues  = 300
	// So many addresses in a row that are not steady alone either end the second
	// look. A choice.
	shaky = 20
)

// quiet lets the target finish what it is at.
func quiet(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(200 * time.Millisecond):
		return true
	}
}

// ways keeps which address leads to which. What leads to an address counts only
// if the pages from the start lead there: not what was found by a guess.
type ways struct {
	mu    sync.Mutex
	ids   map[string]int32
	names []string
	to    []map[int32]bool
}

func newWays() *ways {
	w := &ways{ids: map[string]int32{}}
	w.id("") // the start
	return w
}

func (w *ways) id(k string) int32 {
	i, ok := w.ids[k]
	if !ok {
		i = int32(len(w.names))
		w.ids[k], w.names, w.to = i, append(w.names, k), append(w.to, nil)
	}
	return i
}

// add: a page leads to an address; nil is the start.
func (w *ways) add(from, to *url.URL) {
	if w == nil {
		return
	}
	k := ""
	if from != nil {
		k = spot(from)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	a, b := w.id(k), w.id(spot(to))
	if w.to[a] == nil {
		w.to[a] = map[int32]bool{}
	}
	w.to[a][b] = true
}

func (w *ways) reached() map[string]bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	out := map[string]bool{}
	for next := []int32{0}; len(next) > 0; {
		i := next[len(next)-1]
		next = next[:len(next)-1]
		for j := range w.to[i] {
			if k := w.names[j]; !out[k] {
				out[k], next = true, append(next, j)
			}
		}
	}
	return out
}

// place keeps an address for the comparison of roles. Its query counts: many
// applications have all of their pages at one path. The lock is held.
func (r *Run) place(u *url.URL) {
	k := spot(u)
	if r.places[k] == nil {
		n, v := reNumber.ReplaceAllString(k, "N"), shape(u)
		if u.RawQuery != "" || n != k {
			if r.alike[n] >= alikeNumbers || r.alike[v] >= alikeValues {
				if r.alike["not "+k]++; r.alike["not "+k] == 1 {
					r.alike[""]++
				}
				return
			}
			r.alike[n]++
			if v != n {
				r.alike[v]++
			}
		}
		r.places[k] = u
	}
}

// spot is a route with its query, without what is new for each session.
func spot(u *url.URL) string {
	q := u.Query()
	for k := range q {
		if reToken.MatchString(k) {
			delete(q, k)
		}
	}
	if len(q) == 0 {
		return Route(u)
	}
	return Route(u) + "?" + q.Encode()
}

var reToken = regexp.MustCompile(`(?i)csrf|xsrf|nonce|token|^_$`)

// refused: the answer keeps somebody out, by itself or by sending them to
// where one signs in.
func refused(a *Answer) bool {
	return a.Status == 401 || a.Status == 403 || a.Status == 404 || a.Status == 407 || a.Status/100 == 3 && reSignIn.MatchString(a.Location)
}

var reSignIn = regexp.MustCompile(`(?i)log[_-]?[io]n|sign[_-]?[io]n|auth|sso|account/session`)

// A view is what everybody was given at one address.
type view struct {
	key    string
	u      *url.URL
	n      int        // roles that were compared
	first  []*Answer  // without their bodies
	second []int      // the status of the other time
	unlike [][]bool   // they differ in more than words
	own    [][]string // the words that i got both times and j never: own[i*n+j]
	said   []uint64   // the words that each got both times
	also   []string
	steady bool
	page   bool // all who were let in got a page, not data
	told   bool
}

// sameAs: everybody gets there what they get at the other.
func (v *view) sameAs(b *view) bool {
	for i, a := range v.first {
		if a.Status != b.first[i].Status || a.Location != b.first[i].Location || a.size != b.first[i].size && a.bin || v.said[i] != b.said[i] {
			return false
		}
	}
	return true
}

// Of the words that set two pages apart this many are kept; a page with more
// of them is another. A choice.
const ownWords = 400

// look asks one address as everybody, twice.
func look(ctx context.Context, all []*Role, key string, u *url.URL) *view {
	n := len(all)
	v := &view{key: key, u: u, n: n, steady: true, page: true, own: make([][]string, n*n)}
	got, words := make([][2]*Answer, n), make([][2]map[string]bool, n)
	for i, p := range all {
		got[i] = [2]*Answer{p.Client.Get(ctx, u), p.Client.Get(ctx, u)}
		v.first = append(v.first, &Answer{URL: u, Status: got[i][0].Status, Location: got[i][0].Location, size: got[i][0].size, bin: got[i][0].bin})
		if v.second = append(v.second, got[i][1].Status); got[i][0].Status == 0 || got[i][0].Status != got[i][1].Status {
			v.steady = false
		}
		if got[i][0].Status/100 == 2 && !strings.Contains(got[i][0].Type, "html") {
			v.page = false
		}
	}
	if !v.steady {
		return v
	}
	for i := range all {
		words[i] = [2]map[string]bool{content(got[i][0]), content(got[i][1])}
		var both []string
		for w := range words[i][0] {
			if words[i][1][w] {
				both = append(both, w)
			}
		}
		slices.Sort(both)
		h := fnv.New64a()
		for _, w := range both {
			h.Write([]byte(w + " "))
		}
		v.said = append(v.said, h.Sum64())
	}
	for i, a := range got {
		row := make([]bool, n)
		for j, b := range got {
			switch x, y := a[0], b[0]; {
			case i == j || x.Status == y.Status && x.sum == y.sum && x.Location == y.Location:
				continue
			case x.Status != y.Status || x.Location != y.Location && x.goes() != y.goes() || x.bin != y.bin || x.bin && x.size != y.size:
				row[j] = true
				continue
			}
			var own []string
			for w := range words[i][0] {
				if words[i][1][w] && !words[j][0][w] && !words[j][1][w] {
					own = append(own, w)
				}
			}
			if row[j] = len(own) > ownWords; !row[j] {
				v.own[i*n+j] = own
			}
		}
		v.unlike = append(v.unlike, row)
	}
	return v
}

var reContent = regexp.MustCompile(`[\pL\pN_]+`)

// content is the words and numbers of an answer. A long one with letters and
// digits is a key.
func content(a *Answer) map[string]bool {
	set := map[string]bool{}
	if a.bin {
		return set
	}
	for _, w := range reContent.FindAll(a.Body[:min(len(a.Body), 1<<20)], -1) {
		if len(w) < 8 || !strings.ContainsAny(string(w), "0123456789") {
			set[strings.ToLower(string(w))] = true
		}
	}
	return set
}

// frames finds the words that set two roles apart all over the site: a name, a
// menu. They are not what an address gives. They stand on three pages and in
// half of the sections of the site: a choice. Buttons that one section has on
// all its pages are its own. Where there are not three sections, a fifth of the
// pages will do. Data has no frame.
func frames(views []*view, n int) []map[string]bool {
	out := make([]map[string]bool, n*n)
	for k := range out {
		out[k] = map[string]bool{}
		if k/n == k%n {
			continue
		}
		pages, sections := 0, map[string]bool{}
		count, in := map[string]int{}, map[string]map[string]bool{}
		for _, v := range views {
			if !v.steady || !v.page || v.first[k/n].Status/100 != 2 || v.first[k%n].Status/100 != 2 {
				continue
			}
			s := section(v.u)
			sections[s] = true
			if len(v.own[k]) > 0 {
				pages++
			}
			for _, w := range v.own[k] {
				if count[w]++; in[w] == nil {
					in[w] = map[string]bool{}
				}
				in[w][s] = true
			}
		}
		for w, c := range count {
			if c >= 3 && (len(sections) >= 3 && 2*len(in[w]) >= len(sections) || len(sections) < 3 && c*5 >= pages) {
				out[k][w] = true
			}
		}
	}
	return out
}

// section is the part of a site that an address is in: its first directory, or
// the first value asked for where one page serves them all.
func section(u *url.URL) string {
	first, rest, _ := strings.Cut(strings.Trim(u.Path, "/"), "/")
	if _, q, ok := strings.Cut(u.RawQuery, "="); ok && rest == "" {
		q, _, _ = strings.Cut(q, "&")
		return first + "?" + q
	}
	return first
}

// tell writes who got what at one address.
func (v *view) tell(sink *Sink, all []*Role, frame []map[string]bool) {
	f, key := Fact{Kind: "access", URL: v.u.String()}, v.key
	if v.told {
		key += " and " + strconv.Itoa(len(v.also))
	}
	v.told = true
	if !v.steady {
		f.Rule, f.As = "not the same twice", map[string]string{}
		for i, p := range all {
			f.As[p.Name] = strings.ReplaceAll(fmt.Sprintf("%d, then %d", v.first[i].Status, v.second[i]), "0, then 0", "no answer")
		}
		sink.Add(key, f)
		return
	}
	n := len(all)
	like := func(i, j int) bool {
		for _, k := range []int{i*n + j, j*n + i} {
			for _, w := range v.own[k] {
				if !frame[k][w] {
					return false
				}
			}
		}
		return !v.unlike[i][j] && !v.unlike[j][i]
	}
	f.As, f.Linked, f.Also = map[string]string{}, []string{}, v.also
	var heads []int
	given, kept := map[int]int{}, 0            // of those that got the same, how many were not kept out
	led, not := map[int]bool{}, map[int]bool{} // and whether the pages of one lead there, and those of one do not
	for i, p := range all {
		a := v.first[i]
		if f.As[p.Name] = strconv.Itoa(a.Status); a.Status/100 == 3 {
			f.As[p.Name] += " " + a.Location
		}
		if p.links[v.key] {
			f.Linked = append(f.Linked, p.Name)
		}
		at := slices.IndexFunc(heads, func(h int) bool { return like(h, i) })
		if at < 0 {
			at, heads, f.Same = len(heads), append(heads, i), append(f.Same, nil)
		}
		f.Same[at] = append(f.Same[at], p.Name)
		if refused(a) {
			kept++
			continue
		}
		given[at]++
		led[at], not[at] = led[at] || p.links[v.key], not[at] || !p.links[v.key]
	}
	open := false
	for at := range given {
		open = open || led[at] && not[at]
	}
	switch {
	case open && !slices.Contains(f.Linked, Nobody):
		f.Rule = "given without a link"
	case len(given) > 1:
		f.Rule = "a page of one's own"
	case len(given) > 0 && kept > 0:
		f.Rule = "refused to some"
	case len(given) == 0:
		f.Rule = "kept from all"
	default:
		f.Rule = "the same for all"
	}
	f.Check = "curl -ski '" + strings.ReplaceAll(v.u.String(), "'", "%27") + "'"
	sink.Add(key, f)
}
