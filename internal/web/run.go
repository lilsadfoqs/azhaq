package web

import (
	"cmp"
	"context"
	"crypto/sha256"
	_ "embed"
	"hash/maphash"
	"maps"
	"math"
	"math/rand/v2"
	"net"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

// words.txt is SecLists common.txt (MIT) in its own order: on the first sites
// measured, sorting it by how common each name is met the hits later, not
// sooner. known.txt holds the paths that two or more nuclei templates (MIT)
// ask for, the most asked first; rare.txt those that one asks for. long.txt is
// what SecLists raft-medium-directories.txt (MIT) has beyond these.
var (
	//go:embed words.txt
	wordsList string
	//go:embed known.txt
	knownList string
	//go:embed rare.txt
	rareList string
	//go:embed long.txt
	longList string
)

// Guesses are the names tried without having been seen, by rule. "known",
// "open", "word", "rare" and "long" are tried at the root, "word" in every directory,
// and "long" in those where a word was found.
func Guesses() map[string][]string {
	return only(map[string][]string{"known": strings.Fields(knownList), "word": strings.Fields(wordsList), "rare": strings.Fields(rareList), "long": strings.Fields(longList), "product": prints.Load().Paths(), "open": prints.Load().OpenPaths()})
}

// ByPrints are the addresses that tell a product or stand open, for a run that
// is to know a server and not all it holds.
func ByPrints() map[string][]string {
	return only(map[string][]string{"product": prints.Load().Paths(), "open": prints.Load().OpenPaths()})
}

// only leaves in "open" what no other list has.
func only(g map[string][]string) map[string][]string {
	have := map[string]bool{}
	for k, l := range g {
		for _, x := range l {
			have[strings.TrimPrefix(x, "/")] = have[strings.TrimPrefix(x, "/")] || k != "open"
		}
	}
	g["open"] = slices.DeleteFunc(g["open"], func(x string) bool { return have[strings.TrimPrefix(x, "/")] })
	return g
}

// before is what each rule gave on the open sites and applications, so that a
// run starts with what pays. A rule that is not here starts even.
var before = map[string]Tally{
	"known":              {Asked: 3987, Paid: 40},
	"product":            {Asked: 8110, Paid: 1},
	"open":               {Asked: 1057, Paid: 12},
	"copy":               {Asked: 4000, Paid: 1}, // chosen: after the common names
	"listen":             {Asked: 731, Paid: 70, Sent: 731 * 50},
	"listen alike":       {Asked: 176, Sent: 176 * 50},
	"listen heard":       {Asked: 10, Paid: 5, Sent: 130}, // chosen
	"listen singly":      {Asked: 1000, Paid: 1},          // chosen: here an ask is a name
	"listen form":        {Asked: 1, Paid: 1, Sent: 2},    // chosen
	"listen more":        {Asked: 412, Paid: 14, Sent: 412 * 200},
	"probe":              {Asked: 6000, Paid: 1}, // chosen: after what tells a product
	"probe called":       {Asked: 1, Paid: 1},    // chosen: at once
	"plugin":             {Asked: 100, Paid: 1},  // chosen: only asked of WordPress
	"description":        {Asked: 100, Paid: 1},  // chosen: one tells all addresses of an API
	"word":               {Asked: 71244, Paid: 132},
	"rare":               {Asked: 43164, Paid: 28},
	"long":               {Asked: 26450, Paid: 1},
	"word in directory":  {Asked: 525330, Paid: 52},
	"word beside static": {Asked: 35714},
	"long in directory":  {Asked: 4470050, Paid: 46},
}

const (
	// A shape is an address with its numbers and values taken out. One that
	// led to no new shape this many times in a row is a trap (a calendar, a
	// filter); the rest of it is left and counted. A choice.
	dryLimit = 200

	// What a run may hold, choices: some 200 MB of addresses to ask, and some
	// 80 MB of words of answers to made-up names.
	room      = 200_000
	wordsKept = 1_000_000
	// What before says counts for as much as half a hit here: a target soon
	// shows its own rate. A choice.
	trust = 0.5
	// So many names at the start of the list are worth about the same. A
	// choice: of the 401 names that 30 targets took, 81 were among the first
	// 100, 122 among 300, 162 among 1,000 and 215 among 3,000.
	early = 100
	// The names at the root are tried to the end, and so are the words in the
	// directories when that takes under twice this. All else is asked for this
	// long, and then only while it is expected to give one thing a minute at the
	// speed the target answers; what is left is counted. Both are choices. Of
	// 1,291 addresses that others found as well, after two minutes 125 came from
	// the names at the root, 34 from links that still paid, 3 from the rest.
	full = 2 * time.Minute
	// An address that has a name in it more often than this leads to itself: a
	// page there writes links that make it longer. A choice.
	again = 2
	// Where each answer is another one, a page and made-up names are asked for
	// so many times more, twice where the page did not change. Choices: of 200 words that come and go, one stands
	// apart by chance on one page in some 2,600.
	tells = 8
	// So many times in a row words of a page that look like an address are
	// followed to a page with more of them. A choice.
	mentioned = 2
	// Pages looked at a second time at the end, the shallowest first; all when
	// one of these shows something new. A choice.
	glance = 200
	// The common names at the root are what every other tool asks first. When
	// so much of the time is over and some are left, they go before all but
	// what the pages lead to. Both are choices.
	tillCommon = 0.4
	tillHeard  = 0.7 // then all pages get the names that others took since
	ahead      = 0.02
	// How long to wait for a target that stopped answering. A choice.
	patience = 5 * time.Minute
)

var (
	reStatic = regexp.MustCompile(`(?i)\.(css|m?js|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp4|webm|mp3)$`)
	reOdd    = regexp.MustCompile(`[^\w.~-]`)
	reNumber = regexp.MustCompile(`[0-9a-fA-F]{8,}|\d+`)
	digits   = regexp.MustCompile(`^\d+$`)
)

type ask struct {
	name  string // the guess, as its list writes it; to listen: the method
	u     *url.URL
	rule  string
	from  string
	tries int      // times it was put back because the target was unwell
	fell  int      // times the target went away while it was asked
	alone bool     // no other that is suspected is asked with it
	hops  int      // words that look like an address led to a page with such words, so often in a row
	h     *hearing // of a name that is asked by itself
	took  float64  // to listen: the seconds the page took to answer
	who   *hearer  // to listen: the page
	probe *prints.Probe
}

var minute = 60.0 // seconds; a test has shorter ones

// A group is a set of asks that are expected to pay alike.
type group struct {
	key   string
	rule  string
	asks  []ask
	dir   *url.URL // for guesses: where they are tried
	h     *hearing // for names that are asked one by one: the page
	who   *hearer
	spent float64 // the seconds that a request took there, of so many asks
	done  int
	after *group // the short list for the same directory
	names []string
	next  int
	asked int
	paid  int
	dry   int
}

type Tally struct {
	Asked int `json:"asked"`
	Sent  int `json:"requests,omitempty"`
	Paid  int `json:"paid"`
	Left  int `json:"left,omitempty"`

	Seconds float64 `json:"seconds,omitempty"` // of all threads together

	done int // asks that are over, whose requests are in Sent
	dry  int // and how many since one paid
	open int // those that led to asks for single names
}

// A Run maps one origin.
type Run struct {
	Client    *Client
	Sink      *Sink
	Guesses   map[string][]string
	Threads   int
	In        func(*url.URL) bool // what belongs to the target
	Prints    *prints.Set         // tells products by answers; nil: do not
	Probes    []*prints.Probe     // that show known holes; nil: do not
	Names     []string            // of parameters, tried on each page; nil: do not
	More      []string            // rarer ones, tried after everything else
	Back      *Back               // where the target may call; nil: do not send what makes it
	Post      bool                // try them in the body of a POST as well
	Listened  []string            // pages whose parameters were looked for, each with its method
	Listening map[string]int64    // the requests that listening took, by what they were for
	Unheard   map[string]int      // names that were not, and why
	Full      time.Duration       // 0: full
	Pause     time.Duration       // before a target that is unwell is asked again; 0: a second
	Stopped   string              // why the run ended before its time
	Fell      [][]string          // what was being asked each time the target went away
	Deadly    []string            // what it went away at each time it was asked, the last time without another suspect
	Keep      bool                // somebody's session: do not ask what ends it, or takes things away
	Watch     time.Duration       // how often to see whether the session still holds
	Left      []string            // what was not asked for that

	mu       sync.Mutex
	cond     *sync.Cond
	groups   map[string]*group
	order    []*group
	rules    map[string]*Tally
	seen     map[uint64]bool // addresses queued, by their hash: there may be millions
	shapes   map[string]bool
	nested   []string
	pages    map[[32]byte]*reading // sets of links read, and where
	hot      []*group              // the groups most likely to pay, best first, as of late
	stale    int                   // asks until hot is made again
	begin    time.Time
	asked    int
	floor    float64
	made     atomic.Int64       // requests, those of asks that are not over too
	found    time.Time          // when something new was found last
	quit     func()             // ends the run
	under    map[*underway]bool // the pages that are being listened to
	soon     bool               // the names at the root take little time: they go first
	near     bool               // and so do the words in the directories
	busy     int
	calls    int // ports that wait for the target to call
	over     bool
	sick     bool // it gives every name one refusal, or no answer
	suspects []ask
	trial    bool // one of them is being asked
	beside   map[string]*sibling
	numbers  map[string]string // where any number gets the same: the first one asked
	kept     []string          // keys of beside, the oldest first
	words    int               // that they hold
	waiting  int               // asks in groups
	swept    int               // what was asked at the last sweep
	first    sibling           // made-up names at the root, before anything else
	guessing float64           // the seconds that names in directories took
	guesses  int               // so many of them
	known    map[string]string // products: version
	faces    map[[32]byte]int  // pages listened to
	singles  int               // names that wait for pages that refuse unknown names
	tried    float64           // depth of the names these were asked for one by one
	heard    map[string]bool   // names that some page took, or that a link or a form has
	heardAt  []string          // the same, the first first
	taken    [2]map[string]int // how many pages take a name, with a word and with a number
	askedOf  int               // pages that were asked for names
	hearers  []*hearer         // pages that may take them
	listed   map[string]bool   // Names
	called   int               // how many names there were when all pages were queued for them
	scored   time.Time         // when all groups were looked at, and how long that took
	scan     time.Duration
	there    map[string]bool   // routes that are there
	told     map[string][]Fact // parameters of routes that may not be
	start    *url.URL
	late     bool                // the common names at the root are to be asked now
	spent    float64             // seconds of all threads
	sent     int                 // requests in that time
	places   map[string]*url.URL // routes that are there, as they were asked first
	denied   map[string]*denial  // to names of the first lists, and of the last
	watching sync.WaitGroup      // of the session
	ways     *ways               // which page leads where; nil: not kept
	alike    map[string]int      // of those, how many differ only in numbers, or only in values
	role     *Role               // whose session to watch
	read     map[string]page     // pages with links, and the start, as they were
	looks    int                 // times they were looked at again
	news     bool                // the last look showed an address not seen before
}

type page struct {
	u    *url.URL
	face [32]byte
	hops int
}

// A reading is where a set of links was read: how many times, and how deep the
// shallowest page was.
type reading struct{ times, depth int }

type sibling struct {
	once  sync.Once
	mu    sync.Mutex // of a, b and drift
	a, b  *Answer
	drift int
	check sync.Mutex // held while they are asked for again
	apart int        // answers that were found to stand apart from them
}

func (s *sibling) two() (a, b *Answer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.a, s.b
}

// like: an answer is no other than what the two made-up names got.
func (s *sibling) like(a *Answer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return a.like(s.a, s.drift) || a.like(s.b, s.drift)
}

// Do runs until nothing is left to ask or ctx ends, and returns what each
// rule asked, what it gave and what it left.
func (r *Run) Do(ctx context.Context, start ...*url.URL) map[string]Tally {
	r.cond, r.begin, r.floor, r.found = sync.NewCond(&r.mu), time.Now(), 0, time.Now()
	ctx, r.quit = context.WithCancel(ctx)
	defer r.quit()
	r.under = map[*underway]bool{}
	if r.Full == 0 {
		r.Full = full
	}
	r.groups, r.rules, r.seen, r.shapes, r.beside, r.numbers, r.pages = map[string]*group{}, map[string]*Tally{}, map[uint64]bool{}, map[string]bool{}, map[string]*sibling{}, map[string]string{}, map[[32]byte]*reading{}
	root := *start[0]
	root.Path, root.RawPath, root.RawQuery = "/x", "", ""
	r.start, r.late, r.spent, r.sent = start[0], false, 0, 0
	r.made.Store(0)
	if end, ok := ctx.Deadline(); ok {
		late := time.AfterFunc(time.Duration(tillCommon*float64(time.Until(end))), func() {
			r.mu.Lock()
			r.late, r.stale = true, 0
			r.mu.Unlock()
		})
		defer late.Stop()
		short := time.AfterFunc(time.Duration(tillHeard*float64(time.Until(end))), func() {
			r.mu.Lock()
			r.recall()
			r.mu.Unlock()
		})
		defer short.Stop()
	}
	r.first.a, r.first.b = r.Client.Get(ctx, r.madeUp(&root)), r.Client.Get(ctx, r.madeUp(&root))
	if r.first.a.Status == 0 && !r.well(ctx) {
		r.rest(ctx) // one that answered another role may have died since
		r.first.a, r.first.b = r.Client.Get(ctx, r.madeUp(&root)), r.Client.Get(ctx, r.madeUp(&root))
	}
	r.known, r.faces, r.heard, r.read = map[string]string{}, map[[32]byte]int{}, map[string]bool{}, map[string]page{}
	r.heardAt, r.hearers, r.called = nil, nil, 0
	r.taken, r.askedOf = [2]map[string]int{}, 0
	r.there, r.told = map[string]bool{}, map[string][]Fact{}
	if r.places == nil {
		r.places, r.alike = map[string]*url.URL{}, map[string]int{}
	}
	if r.role != nil {
		ctx, stop := context.WithCancel(ctx)
		defer stop()
		r.watching.Go(func() { r.watch(ctx, r.role) })
	}
	r.products(r.first.a, "*")
	r.mu.Lock()
	for _, u := range start {
		for _, p := range []string{"", "/", "/robots.txt", "/sitemap.xml"} {
			v := *u
			if p != "" {
				v.Path, v.RawPath, v.RawQuery = p, "", ""
			}
			r.push(ask{u: &v, rule: "start"})
			r.ways.add(nil, &v)
		}
		r.dirs(u, true, 0)
	}
	r.probes(start)
	r.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { r.mu.Lock(); r.over = true; r.cond.Broadcast(); r.mu.Unlock() })
	defer stop()
	lulls := sync.WaitGroup{}
	lulls.Go(func() { r.lull(ctx) })
	defer lulls.Wait() // after quit
	var wg sync.WaitGroup
	for range max(1, r.Threads) {
		wg.Go(func() { r.work(ctx) })
	}
	wg.Wait()
	r.quit()
	out := map[string]Tally{}
	for _, g := range r.order {
		n := len(g.asks)
		if g.dir != nil || g.h != nil {
			n += len(g.names) - g.next
		}
		r.rules[g.rule].Left += n
	}
	for k, t := range r.rules {
		if *t != (Tally{}) {
			out[k] = *t
		}
	}
	return out
}

func (r *Run) work(ctx context.Context) {
	for {
		r.mu.Lock()
		var g *group
		var a ask
		for {
			if r.over = r.over || ctx.Err() != nil; r.over {
				r.mu.Unlock()
				return
			}
			if r.sick {
				r.cond.Wait()
				continue
			}
			if len(r.suspects) > 0 && !r.trial {
				a, r.suspects, r.trial = r.suspects[0], r.suspects[1:], true
				a.alone, g = true, r.group("again", "")
				break
			}
			if g = r.best(); g != nil {
				a = r.take(g)
				break
			}
			if r.busy == 0 {
				if r.calls > 0 {
					r.cond.Wait()
					continue
				}
				if r.recall() || r.lookAgain() {
					continue
				}
				r.over = true
				r.cond.Broadcast()
				r.mu.Unlock()
				return
			}
			r.cond.Wait()
		}
		r.busy++
		now, stop := context.WithCancel(ctx)
		me := &underway{time.Now(), stop}
		if strings.HasPrefix(a.rule, "listen") {
			r.under[me] = true
		}
		r.mu.Unlock()
		sent, begin := &count{all: &r.made}, time.Now()
		paid := r.one(context.WithValue(now, sentKey{}, sent), a)
		took := time.Since(begin).Seconds()
		r.mu.Lock()
		r.busy--
		delete(r.under, me)
		cut := now.Err() != nil
		stop()
		if a.alone {
			r.trial = false
		}
		t := r.rules[g.rule]
		t.Sent, t.done, t.dry = t.Sent+int(sent.Load()), t.done+1, t.dry+1
		if a.h == nil && a.who != nil && a.who.strict && !paid {
			// What the page is worth is not known before its names are asked for.
			t.open, t.dry = t.open+1, t.dry-1
		}
		t.Seconds, r.spent, r.sent = t.Seconds+took, r.spent+took, r.sent+int(sent.Load())
		if cut && !paid { // the time was over before this one was
			t.Asked--
			t.Left++
		}
		if paid {
			g.paid++
			t.Paid++
			r.found = time.Now()
			g.dry, t.dry = 0, 0
		} else if g.rule != "again" && g.rule != "second look" {
			g.dry++
		}
		if g.dir != nil {
			r.guessing, r.guesses = r.guessing+took, r.guesses+1
		}
		if g.rule == "listen singly" {
			r.tried += depth(g.asked) - depth(g.asked-1)
			g.spent, g.done = g.spent+took/float64(max(1, sent.Load())), g.done+1
		}
		r.cond.Broadcast()
		r.mu.Unlock()
	}
}

// underway is a page that is being listened to.
type underway struct {
	begin time.Time
	stop  func()
}

// lull ends what has been under way for a minute when, after the time in which
// all is asked, nothing new was found for as long and no names are left at the
// root: it may be one page that takes a quarter of a minute for each answer.
// With nothing else that is worth asking the run is over.
func (r *Run) lull(ctx context.Context) {
	quiet := time.Duration(minute * float64(time.Second))
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(quiet / 30):
		}
		r.mu.Lock()
		if !r.sick && r.calls == 0 && time.Since(r.begin) > r.Full+quiet && time.Since(r.found) > quiet && !r.rooted() {
			r.recall() // the names that were heard, at the pages that were not asked for them
			more := r.best() != nil
			for x := range r.under {
				if time.Since(x.begin) > quiet {
					x.stop()
				} else {
					more = true
				}
			}
			if more {
				r.found = time.Now()
			} else {
				r.over = true
				r.quit()
			}
			r.cond.Broadcast()
		}
		r.mu.Unlock()
	}
}

// namesTake is how long the names left at the root take, all threads together,
// and how long with the words in the directories. They are what every tool asks
// first, and listening is what may be too much for a target. So they go first
// when that is less than Full, or twice that with the directories: a choice.
func (r *Run) namesTake() (root, near time.Duration) {
	n, more, asked, spent := 0, 0, 1.0, max(r.first.a.took, r.first.b.took).Seconds()
	for _, g := range r.order {
		if g.dir != nil && g.dir.Path == "/" {
			n += len(g.names) - g.next
		} else if g.rule == "word in directory" {
			more += len(g.names) - g.next
		}
	}
	for _, k := range []string{"known", "word", "rare", "long", "word in directory"} {
		if t := r.rules[k]; t != nil {
			asked, spent = asked+float64(t.done), spent+t.Seconds
		}
	}
	each := spent / asked / float64(max(1, r.Threads)) * float64(time.Second)
	return time.Duration(float64(n) * each), time.Duration(float64(n+more) * each)
}

// rooted: there are names at the root, or probes, that are still to be asked.
func (r *Run) rooted() bool {
	for _, g := range r.order {
		if g.dir != nil && g.dir.Path == "/" && g.next < len(g.names) || strings.HasPrefix(g.rule, "probe") && len(g.asks) > 0 {
			return true
		}
	}
	return false
}

// lookAgain queues the pages read once more when nothing else is left: a site
// may change while it is mapped, and one that has just started shows little.
func (r *Run) lookAgain() bool {
	if r.looks > 0 && !r.news || r.looks > 3 {
		return false
	}
	all := make([]page, 0, len(r.read))
	for _, p := range r.read {
		if !acts(p.u) {
			all = append(all, p)
		}
	}
	slices.SortFunc(all, func(a, b page) int {
		return cmp.Or(cmp.Compare(strings.Count(a.u.Path, "/"), strings.Count(b.u.Path, "/")), cmp.Compare(a.u.String(), b.u.String()))
	})
	if r.looks == 0 {
		all = all[:min(len(all), glance)]
	}
	r.looks, r.news, r.stale = r.looks+1, false, 0
	g := r.group("second look", "")
	for _, p := range all {
		g.asks = append(g.asks, ask{u: p.u, rule: "second look", hops: p.hops})
	}
	r.cond.Broadcast()
	return len(all) > 0
}

// score is how much a request of a group's next ask is likely to pay, judged by
// its own record on top of one hit at the rate of its rule, and by how many
// requests an ask of the rule takes. Below 0: nothing to ask.
func (r *Run) score(x *group) float64 {
	limit := dryLimit
	switch x.rule {
	case "listen alike", "listen more":
		limit = silent
	case "probe", "probe called":
		limit = len(r.Probes) + 1
	}
	if x.dir == nil && x.h == nil && (len(x.asks) == 0 || x.dry >= limit) || (x.dir != nil || x.h != nil) && len(x.asks) == 0 && x.next >= len(x.names) {
		return -1
	}
	// All 46 finds of the long list on the open applications were in
	// directories where the short one had found something; the 56 others took
	// 1.5 million asks and gave nothing.
	if x.after != nil && x.after.paid == 0 {
		return -1
	}
	t, b := r.rules[x.rule], before[x.rule]
	if x.dir != nil && r.floor > 0 && b.Asked > 0 && b.Paid+t.Paid == 0 {
		return -1 // it never gave anything, anywhere
	}
	rate := (float64(t.Paid) + trust) / (float64(t.Asked-t.open) + trust*float64(b.Asked+1)/(float64(b.Paid)+0.5))
	// What it gave at first says little when it has long given nothing.
	rate = min(rate, (1+trust)/float64(t.dry+1))
	s := (float64(x.paid) + 1) / (float64(x.asked) + 1/rate)
	if x.rule == "listen singly" {
		// The names stand by how many sites use them, and the n-th gives
		// about one n-th of what the first does. So a page that took some is
		// asked for more of them, but not for all before the others get any.
		mean := (float64(t.Paid) + trust) / (r.tried + trust)
		s = (float64(x.paid) + 1) / (depth(x.asked) + 1/mean) / float64(x.asked+early)
	}
	cost := 1.0
	if b.Sent > 0 {
		cost = float64(b.Sent) / float64(b.Asked)
	}
	// What an ask takes, in requests that take as long as most do here: where
	// pages are slow, a name that is not there costs little beside them.
	none := 1e-3 // what a made-up name took at the start
	if r.first.a != nil && r.first.b != nil {
		none = max(1e-6, min(r.first.a.took, r.first.b.took).Seconds())
	}
	if r.guesses > 0 { // the first answers of a target may be slow
		none = r.guessing / float64(r.guesses)
	}
	each := (r.spent + none) / float64(r.sent+1)
	if n := float64(t.done + 1); x.dir != nil {
		cost = (t.Seconds + none) / each / n
	} else { // many requests to one page may take what those to others did, or what this page does
		took := 0.0
		if x.h != nil {
			took = (x.who.took + x.spent) / float64(x.done+1) // a page may be slow the first time only
		} else {
			took = x.asks[0].took
		}
		cost = max((t.Seconds/each+cost)/n, (float64(t.Sent)+cost)/n*took/each)
	}
	s /= max(0.01, cost)
	near := x.rule == "word in directory" && r.near
	if s < r.floor && !(x.dir != nil && x.dir.Path == "/") && !near && !strings.HasPrefix(x.rule, "probe") {
		return -1
	}
	if x.dir != nil && x.dir.Path == "/" && (r.soon || x.rule == "word" && r.late) || near {
		s = max(s, ahead)
	}
	if x.rule == "listen heard" {
		s = min(s, ahead/2) // after them
	}
	return s
}

// best is the group with the best score. There may be thousands: all are
// looked at now and then, the best of them at every ask.
func (r *Run) best() (g *group) {
	for again := false; ; again = true {
		if r.stale <= 0 || again || time.Since(r.scored) > max(r.Full/100, 20*r.scan) {
			begin := time.Now()
			type scored struct {
				g *group
				s float64
			}
			var all []scored
			for _, x := range r.order {
				if s := r.score(x); s >= 0 {
					all = append(all, scored{x, s})
				}
			}
			slices.SortStableFunc(all, func(a, b scored) int { return cmp.Compare(b.s, a.s) })
			r.hot = r.hot[:0]
			for _, x := range all[:min(len(all), 32)] {
				r.hot = append(r.hot, x.g)
			}
			r.stale = min(len(r.order), 1000)
			root, near := r.namesTake()
			r.soon, r.near = root < r.Full, near < 2*r.Full
			if spent := time.Since(r.begin); spent > r.Full {
				r.floor = spent.Seconds() / minute / float64(r.made.Load()+1)
			}
			r.scored = time.Now()
			r.scan = r.scored.Sub(begin)
		}
		top := -1.0
		for _, x := range r.hot {
			if s := r.score(x); s > top {
				top, g = s, x
			}
		}
		if g != nil || again {
			r.stale--
			return g
		}
	}
}

func (r *Run) take(g *group) (a ask) {
	if g.dir != nil {
		u := *g.dir
		name, query, _ := strings.Cut(strings.TrimPrefix(g.names[g.next], "/"), "?")
		u.Path, u.RawPath, u.RawQuery = g.dir.Path+name, "", asSent(query)
		if p, err := url.PathUnescape(u.Path); err == nil && p != u.Path {
			u.Path, u.RawPath = p, u.Path
		}
		a = ask{u: &u, rule: g.rule, from: g.dir.String(), name: g.names[g.next]}
		g.next++
		r.seen[mark(&u)] = true
	} else if g.h != nil && len(g.asks) == 0 {
		a = ask{u: g.h.u, rule: g.rule, name: g.names[g.next], h: g.h, who: g.who}
		g.next++
		r.singles--
	} else {
		a, g.asks = g.asks[0], g.asks[1:]
		if !own(g.rule) {
			r.waiting--
		}
	}
	g.asked++
	r.asked++
	r.rules[g.rule].Asked++
	return a
}

func (r *Run) group(rule, key string) *group {
	g := r.groups[rule+" "+key]
	if g == nil {
		g = &group{rule: rule, key: rule + " " + key}
		r.groups[g.key] = g
		r.order = append(r.order, g)
		r.tally(rule)
	}
	return g
}

func (r *Run) tally(rule string) *Tally {
	if r.rules[rule] == nil {
		r.rules[rule] = &Tally{}
	}
	return r.rules[rule]
}

// depth is what the first n names of the list are worth together.
func depth(n int) float64 { return math.Log(float64(n+early) / early) }

// own: asks that are queued once, and not for what pages lead to.
func own(rule string) bool {
	return strings.HasPrefix(rule, "probe") || strings.HasPrefix(rule, "listen")
}

// sweep lets go of groups that are not asked any more.
func (r *Run) sweep() {
	r.swept = r.asked
	keep := r.order[:0]
	for _, g := range r.order {
		if g.dir == nil && !own(g.rule) {
			if len(g.asks) > 0 && g.dry >= dryLimit {
				r.rules[g.rule].Left += len(g.asks)
				r.waiting -= len(g.asks)
				g.asks = nil
			} else if len(g.asks) == 0 && g.dry < dryLimit {
				delete(r.groups, g.key)
				continue
			}
		}
		keep = append(keep, g)
	}
	clear(r.order[len(keep):])
	r.order = keep
}

func repeats(p string) bool {
	seen := map[string]int{}
	for _, s := range strings.Split(p, "/") {
		if seen[s]++; s != "" && seen[s] > again {
			return true
		}
	}
	return false
}

// push queues an address once.
func (r *Run) push(a ask) bool {
	k := mark(a.u)
	if r.seen[k] {
		return false
	}
	if repeats(a.u.Path) {
		r.seen[k] = true
		r.tally(a.rule).Left++
		return false
	}
	if (r.waiting >= room || len(r.order) >= 2*room) && r.asked >= r.swept+10_000 {
		r.sweep()
	}
	// A site may lead to new addresses without end.
	if r.waiting >= room && (strings.Count(a.u.Path, "/") > 3 || r.waiting >= 2*room) {
		r.tally(a.rule).Left++
		return false
	}
	r.seen[k] = true
	r.waiting++
	g := r.group(a.rule, shape(a.u))
	if g.asks = append(g.asks, a); len(g.asks) == 1 && len(r.hot) < 200 {
		r.hot = append(r.hot, g)
	}
	r.cond.Signal()
	return true
}

// dirs queues every directory an address is in and, when the address is
// real, the guesses in each. A link alone says little: a page shown under a
// wrong address has links to directories that are not there.
func (r *Run) dirs(u *url.URL, real bool, hops int) {
	static := reStatic.MatchString(u.Path)
	for p := u.Path; p != ""; {
		p = p[:strings.LastIndexByte(p, '/')+1]
		if real {
			r.guess(&url.URL{Scheme: u.Scheme, Host: u.Host, Path: p}, static)
		}
		if p == "/" || p == "" {
			return
		}
		bare := &url.URL{Scheme: u.Scheme, Host: u.Host, Path: strings.TrimSuffix(p, "/")}
		if p != u.Path {
			r.push(ask{u: bare, rule: "parent", from: u.String(), hops: hops})
		}
		p = bare.Path
	}
}

// descriptions are the names under which an API is described, beside what it
// serves or among the files of the pages about it: those of the generators and
// servers that write one, besides those of the other lists. A choice.
var descriptions = []string{"swagger.json", "swagger.yaml", "swagger.yml", "openapi.yaml", "openapi.yml", "openapi3.json", "openapi3.yaml", "api-docs", "v2/api-docs", "v3/api-docs", "swagger/v1/swagger.json", "swagger/doc.json"}

// inside is the list for a directory: the plain names that templates ask for
// most, then the words.
func (r *Run) inside() []string {
	if r.nested == nil {
		for _, w := range r.Guesses["known"] {
			if !strings.Contains(strings.TrimSuffix(w, "/"), "/") {
				r.nested = append(r.nested, w)
			}
		}
		first := len(r.nested)
		for _, w := range r.Guesses["word"] {
			if !slices.Contains(r.nested[:first], w) {
				r.nested = append(r.nested, w)
			}
		}
	}
	return r.nested
}

func (r *Run) guess(d *url.URL, static bool) {
	if repeats(d.Path) {
		return
	}
	if d.Path != "/" {
		if g := r.group("description", address(d)); g.dir == nil && r.Guesses["known"] != nil {
			g.dir, g.names = d, descriptions
		}
		rule := "word in directory"
		if static {
			rule = "word beside static"
		}
		g := r.groups["guess "+address(d)]
		if g == nil {
			g = r.group("guess", address(d))
			g.dir, g.names = d, r.inside()
			l := r.group("long in directory", address(d))
			l.dir, l.names, l.after = d, r.Guesses["long"], g
		} else if static || g.rule == rule {
			return
		}
		g.rule = rule // a directory that holds a page is not a static one
		if r.rules[rule] == nil {
			r.rules[rule] = &Tally{}
		}
		return
	}
	for _, rule := range []string{"known", "product", "open", "word", "rare", "long"} {
		if g := r.group(rule, address(d)); g.dir == nil {
			g.dir, g.names = d, r.Guesses[rule]
		}
	}
	if g := r.group("copy", address(d)); g.dir == nil && r.Prints != nil && r.Guesses["open"] != nil {
		g.dir, g.names = d, r.Prints.Copies(d.Hostname())
	}
}

// one asks one address, records what it shows and queues what it leads to.
func (r *Run) one(ctx context.Context, q ask) (paid bool) {
	switch q.rule {
	case "listen", "listen alike":
		return r.listen(ctx, q.who, append(r.fresh(q.who, true), r.Names...), false)
	case "listen heard":
		names := r.fresh(q.who, false)
		return len(names) > 0 && r.listen(ctx, q.who, names, true)
	case "listen more":
		return r.listen(ctx, q.who, r.More, false)
	case "listen form":
		return r.takesForm(ctx, q.u)
	case "listen singly":
		return r.single(ctx, q.h, q.who, q.name, false)
	case "probe", "probe called":
		return r.probe(ctx, q.u, q.probe, q.rule != "probe")
	}
	if r.Keep && !keeps(q.u) {
		if before[q.rule].Asked == 0 {
			r.mu.Lock()
			if at := Route(q.u); !slices.Contains(r.Left, at) {
				r.Left = append(r.Left, at)
			}
			r.mu.Unlock()
		}
		return false
	}
	a := r.Client.Get(ctx, q.u)
	real := r.real(ctx, a)
	guess := q.rule == "parent" || before[q.rule].Asked > 0
	if a.Status == 0 || real && refuses(a) {
		if r.unwell(ctx, q, a.Status != 0) {
			return false
		}
		// It may have been unwell a moment ago.
		if r.Client.Get(ctx, q.u).Status != a.Status && r.unwell(ctx, q, false) {
			return false
		}
	}
	if real && guess {
		// What a made-up name got at first is not all it can get, and a query
		// may be refused wherever it is sent.
		beside := r.asLong(a.URL)
		beside.RawQuery = a.URL.RawQuery
		if x := r.Client.Get(ctx, beside); a.like(x, 0) || a.fails(x) {
			return false
		}
	}
	if real && guess {
		again := r.Client.Get(ctx, q.u) // a guess has to answer twice
		if refuses(again) && again.Status != a.Status && r.unwell(ctx, q, false) {
			return false
		}
		real = again.Status == a.Status && again.goes() == a.goes() && !r.anywhere(ctx, a) && r.stands(ctx, a)
	}
	if real && q.rule == "script" { // of what a script puts together much is not there
		real = !r.anywhere(ctx, a)
	}
	if !real && q.rule == "parent" && !strings.HasSuffix(q.u.Path, "/") && a.Status != 0 {
		v := *q.u
		v.Path, v.RawPath = v.Path+"/", ""
		r.mu.Lock()
		r.push(ask{u: &v, rule: "parent", from: q.from, hops: q.hops})
		r.mu.Unlock()
	}
	if a.Status == 0 || guess && !real {
		return false
	}
	leads, title := read(a)
	f := Fact{URL: a.URL.String(), Status: a.Status, Length: len(a.Body), Type: a.Type, Title: title, Location: a.Location, Rule: q.rule, From: q.from}
	f.Check = "curl -ski '" + strings.ReplaceAll(f.URL, "'", "%27") + "'"
	switch {
	case real && reStatic.MatchString(a.URL.Path):
		f.Kind = "file"
	case real:
		f.Kind = "route"
	case a.Status < 300 && q.rule != "start":
		f.Kind = "client-route" // the page every name gets; only the browser tells it apart
		// Where a page leads there: who gets what is worth knowing, of pages that are one for a few.
		if q.name == "" {
			to := links(a, leads)
			page := "page " + string(to[:])
			r.mu.Lock()
			if r.alike[page]++; r.alike[page] <= alikeNumbers || !strings.HasPrefix(a.Type, "text/html") {
				r.place(a.URL)
			}
			r.mu.Unlock()
		}
	}
	if f.Kind != "" {
		paid = r.Sink.Add(Route(a.URL), f)
	}
	if q.rule == "product" { // some tell themselves in a refusal
		r.products(a, q.name)
	} else if real {
		r.products(a, a.URL.RequestURI())
	}
	if real {
		r.opens(a)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if at, now := address(a.URL), face(a); real && (len(leads) > 0 || q.rule == "start") {
		if old, ok := r.read[at]; ok && old.face != now {
			delete(r.faces, sha256.Sum256([]byte(shape(a.URL)))) // to be listened to anew
		}
		r.read[at] = page{a.URL, now, q.hops}
	}
	// A page that only sends on to itself with a slash takes nothing.
	to := resolve(a.URL, Lead{Ref: a.Location})
	slashed := a.Location != "" && to != nil && to.Path == a.URL.Path+"/" && hostPort(to) == hostPort(a.URL)
	if f.Kind == "route" && !slashed && len(r.Names) > 0 {
		if acts(a.URL) {
			r.tally("listen").Left++
		} else {
			r.hear(a)
		}
	}
	if real {
		k := exactly(a.URL)
		r.there[k] = true
		if f.Kind == "route" {
			r.place(a.URL)
		}
		for _, p := range r.told[k] {
			r.Sink.Add(p.Method+" "+Route(a.URL)+" "+p.In+" "+strings.Join(p.Params, ","), p)
		}
		delete(r.told, k)
		r.dirs(a.URL, true, q.hops)
		// One that leads to itself with a slash is a directory, whatever the
		// directory itself answers.
		if slashed {
			r.dirs(to, true, q.hops)
		}
	}
	fresh := false
	// A server may show one page under any address below it, and there its
	// links lead to ever deeper ones. So a set of links is read three times (a
	// choice), and again only where it stands less deep: the first time may
	// have been the wrong address.
	k, depth := links(a, leads), strings.Count(a.URL.Path, "/")
	at := r.pages[k]
	if at == nil {
		at = &reading{depth: depth}
		r.pages[k] = at
	}
	if at.times++; len(leads) > 0 && at.times > 3 && depth >= at.depth {
		for _, l := range leads { // but a form without an address sends to its own page
			if u := resolve(a.URL, l); l.Rule == "form" && u != nil && r.In(u) {
				r.params(u, l, f.URL)
			}
		}
		leads = nil
		if a.Location != "" {
			leads = []Lead{{Ref: a.Location, Rule: "redirect"}}
		}
	}
	at.depth = min(at.depth, depth)
	for _, l := range leads {
		u := resolve(a.URL, l)
		if u == nil {
			continue
		}
		if !r.In(u) {
			r.Sink.Add(u.Host, Fact{Kind: "host", URL: u.Scheme + "://" + u.Host, Rule: l.Rule, From: f.URL})
			continue
		}
		// Words that look like an address lead ever deeper where any address
		// shows some.
		hops := 0
		if l.Rule == "mention" {
			if hops = q.hops + 1; hops > mentioned {
				r.tally(l.Rule).Left++
				continue
			}
		}
		r.ways.add(a.URL, u)
		r.params(u, l, f.URL)
		r.plugin(u, f.URL)
		if s := shape(u); !r.shapes[s] {
			r.shapes[s], fresh = true, true
		}
		if r.push(ask{u: u, rule: l.Rule, from: f.URL, hops: hops}) && q.rule == "second look" {
			r.news = true
		}
		r.dirs(u, false, hops)
	}
	if guess {
		return paid
	}
	// A page pays when it shows a kind of address not seen before; one more
	// number in a known shape is not that.
	return fresh || paid && !reNumber.MatchString(a.URL.Path)
}

// products records what an answer tells about the software behind it: each
// product once, and again when its version shows.
func (r *Run) products(a *Answer, at string) {
	if r.Prints == nil || a.Status == 0 {
		return
	}
	for _, p := range r.Prints.Read(prints.Answer{Path: at, Status: a.Status, Header: a.Header, Body: a.Body}) {
		r.mu.Lock()
		old, seen := r.known[p.Product]
		news := !seen || p.Version != "" && old != p.Version
		if news {
			r.known[p.Product] = p.Version
		}
		r.mu.Unlock()
		if !seen && p.Product == "WordPress" {
			r.plugins(a)
		}
		if news {
			r.Sink.Add(p.Product+" "+p.Version, Fact{Kind: "product", URL: a.URL.String(), Product: p.Product, Version: p.Version, Rule: p.By, Check: "curl -ski '" + strings.ReplaceAll(a.URL.String(), "'", "%27") + "'"})
			if all, used := r.Prints.CVEs(p.Product, p.Version); len(all) > 0 && (p.By != "title" || r.Prints.Named(p.Product)) {
				r.Sink.Add(p.Product+" "+p.Version, Fact{Kind: "hole", URL: a.URL.String(), Product: p.Product, Version: p.Version, CVE: all, Used: used, Rule: "version", Check: "curl -ski '" + strings.ReplaceAll(a.URL.String(), "'", "%27") + "'"})
			}
		}
	}
}

// links is what a page leads to as it is written there, without what changes
// from one showing to the next: the values of parameters, its own address.
func links(a *Answer, leads []Lead) [32]byte {
	var all []string
	for _, l := range leads {
		ref, query, _ := strings.Cut(l.Ref, "?")
		if len(a.URL.Path) > 1 {
			ref = strings.ReplaceAll(ref, a.URL.Path, "")
		}
		names := append([]string(nil), l.Params...)
		for _, kv := range strings.Split(query, "&") {
			k, _, _ := strings.Cut(kv, "=")
			names = append(names, k)
		}
		sort.Strings(names)
		all = append(all, l.Method+" "+ref+"?"+strings.Join(names, "&"))
	}
	sort.Strings(all)
	return sha256.Sum256([]byte(strings.Join(slices.Compact(all), "\n")))
}

func (r *Run) params(u *url.URL, l Lead, from string) {
	names := append([]string(nil), l.Params...)
	for k, v := range u.Query() {
		if k != "" && !(v[0] == "" && digits.MatchString(k)) { // ?1734 is the number of a version
			names = append(names, k)
		}
	}
	if len(names) == 0 || reStatic.MatchString(u.Path) { // a file minds none: it is the number of a version
		return
	}
	for _, n := range names {
		r.knows(n)
	}
	sort.Strings(names)
	m := l.Method
	if m == "" {
		m = "GET"
	}
	v := *u
	v.RawQuery = ""
	f := Fact{Kind: "param", URL: v.String(), Method: m, In: l.In, Params: names, Rule: l.Rule, From: from}
	// A description of an API says what it takes, and so does a form that sends
	// a body, whatever its address gives to who only looks; that is tried where
	// a body may be sent. A link, a script or a form that asks for a page may be
	// old.
	k := exactly(u)
	body := l.Rule == "form" && m != "GET"
	try := body && m == "POST" && r.Post && !acts(u)
	if body && !try || l.Rule == "api" || r.there[k] {
		r.Sink.Add(m+" "+Route(u)+" "+l.In+" "+strings.Join(names, ","), f)
	} else if len(r.told[k]) < 20 {
		if r.told[k] = append(r.told[k], f); try {
			g := r.group("listen form", "")
			g.asks = append(g.asks, ask{u: u, rule: g.rule, name: m})
			r.cond.Signal()
		}
	}
}

// unwell puts an ask back, to be made again when the target is well. With
// sure, an answer of a target that is well stands, and unwell is false.
func (r *Run) unwell(ctx context.Context, q ask, sure bool) bool {
	if ctx.Err() != nil {
		return !sure
	}
	well := r.well(ctx)
	if well && sure {
		return false
	}
	if q.tries++; well {
		q.tries++ // it is this address that says nothing, or now this, now that
	} else {
		q.fell++
		r.rest(ctx)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	// What was asked twice when the target went away may be what does it. Such
	// asks go one after another; one that does it again is not asked any more.
	if q.alone && !well {
		r.Deadly = append(r.Deadly, "GET "+q.u.String())
		r.tally(q.rule).Left++
		return true
	}
	if q.fell > 1 {
		r.suspects = append(r.suspects, q)
		return true
	}
	if q.tries < 4 {
		g := r.group("again", "")
		g.asks = append(g.asks, q)
		r.stale = 0
	} else {
		r.tally(q.rule).Left++ // it never got an answer
	}
	return true
}

// refuses: an answer that a server, or one before it, gives to anything when
// it is unwell or has had enough.
func refuses(a *Answer) bool {
	return a.Status == 0 || a.Status == 403 || a.Status == 429 || a.Status >= 500
}

// well: a made-up name is not refused, or it always was. No answer is never
// the usual one: then the page the run starts with has to answer.
func (r *Run) well(ctx context.Context) bool {
	now := r.Client.Get(ctx, r.madeUp(r.first.a.URL))
	if now.Status == 0 {
		return r.Client.Get(ctx, r.start).Status != 0
	}
	return !refuses(now) || now.Status == r.first.a.Status || now.Status == r.first.b.Status
}

// rest holds the run until the target is well again, or for good.
func (r *Run) rest(ctx context.Context) {
	r.mu.Lock()
	if r.sick {
		for r.sick {
			r.cond.Wait()
		}
		r.mu.Unlock()
		return
	}
	r.sick = true
	r.mu.Unlock()
	begin, wait, well, fell := time.Now(), r.Pause, false, false
	if wait == 0 {
		wait = time.Second
	}
	for limit := min(300*wait, patience); !well && ctx.Err() == nil && time.Since(begin) < limit; wait = min(2*wait, 30*time.Second) {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
		}
		if well = r.well(ctx); !well && !fell {
			fell = true
			if asks := r.Client.atCut(); len(asks) > 0 && len(r.Fell) < 5 {
				r.Fell = append(r.Fell, asks)
			}
		}
	}
	r.mu.Lock()
	r.sick = false
	if !well && ctx.Err() == nil {
		r.over, r.Stopped = true, "the target stopped answering, or refuses every name"
		r.quit()
	}
	r.cond.Broadcast()
	r.mu.Unlock()
}

// madeUp is an address that is not there, in the same directory and of the
// same kind as u.
func (r *Run) madeUp(u *url.URL) *url.URL {
	dir, odd, ext, dot, slash := kind(u)
	n := dot + letters(12) + odd + ext
	if slash {
		n += "/"
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: dir + n}
}

// asLong is a made-up address as long as this one, with digits where it has
// some: a server may take any name that is short enough, or fail for any with
// a number in it. For a number alone see stands.
func (r *Run) asLong(u *url.URL) *url.URL {
	dir, odd, ext, dot, slash := kind(u)
	name := strings.TrimSuffix(path.Base(u.Path), ext)
	if odd != "" || dot != "" {
		return r.madeUp(u)
	}
	n := letters(max(4, len(name)))
	if !digits.MatchString(name) {
		n = alikeName(name)
	}
	if n += ext; slash {
		n += "/"
	}
	return &url.URL{Scheme: u.Scheme, Host: u.Host, Path: dir + n}
}

// alikeName has a letter for each letter, a digit for each digit and all else
// as it is; a short one gets more letters, or it may well be there.
func alikeName(name string) string {
	out := []byte(name)
	for i, c := range out {
		switch {
		case c >= '0' && c <= '9':
			out[i] = byte('0' + rand.IntN(10))
		case c >= 'a' && c <= 'z':
			out[i] = letters(1)[0]
		case c >= 'A' && c <= 'Z':
			out[i] = letters(1)[0] - 32
		}
	}
	return string(out) + letters(max(0, 4-len(out)))
}

// kind is what a server may look at in a name without knowing it. Of a name
// with a dot in front that is how it starts: many refuse all of ".ht".
func kind(u *url.URL) (dir, odd, ext, dot string, slash bool) {
	p, slash := strings.CutSuffix(u.Path, "/")
	dir, name := path.Split(p)
	if dir == "" {
		dir = "/"
	}
	if ext = path.Ext(strings.TrimPrefix(name, ".")); strings.HasPrefix(name, ".") {
		dot = name[:min(3, len(name))]
	}
	if len(ext) > 6 {
		ext = ""
	}
	return dir, reOdd.FindString(name), ext, dot, slash
}

// real says whether an answer is the address's own: there is one, and it is
// not what two made-up names beside it get.
func (r *Run) real(ctx context.Context, a *Answer) bool {
	switch a.Status {
	case 0, 404, 410, 414, 431: // nothing there, or nobody looked: the address is too long
		return false
	}
	if a.URL.Path == "/" {
		return true
	}
	dir, odd, ext, dot, slash := kind(a.URL)
	made := func() *Answer { return r.Client.Get(ctx, r.madeUp(a.URL)) }
	key := a.URL.Host + dir + "|" + ext + "|" + odd + "|" + dot
	if slash {
		key += "|slash"
	}
	return !r.same(ctx, a, key, made) && ctx.Err() == nil
}

// stands says whether a guess stands for itself. Where any number gets the same
// as this one, the first that was asked stands for all, but for an error of the
// server.
func (r *Run) stands(ctx context.Context, a *Answer) bool {
	dir, _, ext, _, slash := kind(a.URL)
	if !digits.MatchString(strings.TrimSuffix(path.Base(a.URL.Path), ext)) {
		return true
	}
	key := a.URL.Host + dir + "|" + ext + "|number"
	if !r.same(ctx, a, key, func() *Answer {
		u := r.madeUp(a.URL)
		u.Path = dir + strconv.Itoa(1e8+rand.IntN(9e8)) + ext
		if slash {
			u.Path += "/"
		}
		return r.Client.Get(ctx, u)
	}) {
		return true
	}
	if a.Status >= 500 {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.numbers[key] == "" {
		r.numbers[key] = a.URL.Path
	}
	return r.numbers[key] == a.URL.Path
}

// anywhere says whether a name gets this answer in directories that are not
// there: some servers look at the end of the path only.
func (r *Run) anywhere(ctx context.Context, a *Answer) bool {
	p, slash := strings.CutSuffix(a.URL.Path, "/")
	dir, name := path.Split(p)
	if dir == "/" {
		return false
	}
	if slash {
		name += "/"
	}
	return r.same(ctx, a, a.URL.Host+"|anywhere|"+name, func() *Answer {
		return r.Client.Get(ctx, &url.URL{Scheme: a.URL.Scheme, Host: a.URL.Host, Path: "/" + letters(12) + "/" + name})
	})
}

// same compares an answer with two made-up ones, asked once for each key.
// keep lets go of the oldest made-up answers when all of them hold too many
// words; one that is wanted again is asked for again.
func (r *Run) keep(key string, s *sibling) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.kept = append(r.kept, key)
	hold := func(s *sibling) int {
		a, b := s.two()
		return len(a.words()) + len(b.words()) + 100
	}
	r.words += hold(s)
	for r.words > wordsKept && len(r.kept) > 1 {
		if old := r.beside[r.kept[0]]; old != nil && old != s {
			r.words -= hold(old)
			delete(r.beside, r.kept[0])
		}
		r.kept = r.kept[1:]
	}
}

func (r *Run) same(ctx context.Context, a *Answer, key string, made func() *Answer) bool {
	r.mu.Lock()
	s := r.beside[key]
	if s == nil {
		s = &sibling{}
		r.beside[key] = s
	}
	r.mu.Unlock()
	s.once.Do(func() {
		s.a, s.b = made(), made()
		for try := 0; try < 3 && (refuses(s.a) || refuses(s.b)) && !r.well(ctx); try++ {
			r.rest(ctx)
			s.a, s.b = made(), made()
		}
		s.drift = apart(s.a, s.b)
		s.a.slim()
		s.b.slim()
		r.keep(key, s)
	})
	for {
		was, _ := s.two()
		if r.asMadeUp(ctx, a, s, made) {
			return true
		}
		// What fails now may have worked when the made-up names were asked.
		if a.Status >= 500 && a.Status != was.Status {
			if x, y := made(), made(); x.Status == a.Status && y.Status == a.Status {
				return a.like(x, 0) || a.fails(x) || a.fails(y) || steady(a, r.Client.Get(ctx, a.URL), x, y) == 0
			}
		}
		if !r.renew(s, was, made) {
			return false
		}
	}
}

// renew: what the made-up names got may have been an exception, and then all
// there is would stand apart from it. So two more are asked at the first
// address that does, at the second, the fourth and so on; the others wait for
// that. It says whether they get something else now.
func (r *Run) renew(s *sibling, was *Answer, made func() *Answer) bool {
	s.check.Lock()
	defer s.check.Unlock()
	if now, _ := s.two(); now != was {
		return true
	}
	if s.apart++; s.apart&(s.apart-1) != 0 {
		return false
	}
	x, y := made(), made()
	if refuses(x) || x.Status != y.Status || x.goes() != y.goes() || x.Status == was.Status && x.goes() == was.goes() {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.a, s.b, s.drift = x, y, apart(x, y)
	s.a.slim()
	s.b.slim()
	return true
}

// asMadeUp: an answer is what made-up names get.
func (r *Run) asMadeUp(ctx context.Context, a *Answer, s *sibling, made func() *Answer) bool {
	if s.like(a) {
		return true
	}
	one, two := s.two()
	if a.Status != one.Status || a.goes() != one.goes() || a.bin || one.bin {
		return false
	}
	if a.fails(one) || a.fails(two) {
		return true
	}
	// A number that is new in each answer is at times a word. What sets a page
	// apart is there when it is asked for again.
	again := r.Client.Get(ctx, a.URL)
	if steady(a, again, one, two) == 0 {
		return true
	}
	// Where each answer is another one, words stand apart by chance. Each time
	// the page and a made-up name are asked again, some of these fall away.
	times := tells
	if a.sum == again.sum || apart(a, again) == 0 {
		if times = 2; one.sum == two.sum || apart(one, two) == 0 {
			return false
		}
	}
	names := strings.ToLower(a.URL.Path)
	both := func(a, b, not, nor *Answer) map[string]bool {
		out := map[string]bool{}
		for w := range a.words() {
			if b.words()[w] && !not.words()[w] && !nor.words()[w] && !strings.Contains(names, w) {
				out[w] = true
			}
		}
		return out
	}
	own, lacks := both(a, again, one, two), both(one, two, a, again)
	for i := 0; i < times && ctx.Err() == nil; i++ {
		x, y := made(), r.Client.Get(ctx, a.URL)
		if x.Status != one.Status || x.bin || y.Status != a.Status {
			continue
		}
		s.mu.Lock()
		s.drift = max(s.drift, apart(x, one), apart(x, two))
		s.mu.Unlock()
		maps.DeleteFunc(own, func(w string, _ bool) bool { return x.words()[w] || !y.words()[w] })
		maps.DeleteFunc(lacks, func(w string, _ bool) bool { return !x.words()[w] || y.words()[w] })
		if len(own)+len(lacks) == 0 || s.like(a) {
			return true
		}
	}
	return false
}

func letters(n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte('a' + rand.IntN(26))
	}
	return string(b)
}

// address is one spelling of an address, for asking it once.
var seed = maphash.MakeSeed()

func mark(u *url.URL) uint64 { return maphash.String(seed, address(u)) }

func address(u *url.URL) string {
	q := u.Query().Encode()
	if u.RawQuery != "" {
		q = "?" + q
	}
	return hostPort(u) + u.EscapedPath() + q
}

// Route names a route: host, port and path, without a trailing slash.
func Route(u *url.URL) string {
	p := u.Path
	for strings.Contains(p, "//") {
		p = strings.ReplaceAll(p, "//", "/")
	}
	if p = strings.TrimSuffix(p, "/"); p == "" {
		p = "/"
	}
	return hostPort(u) + p
}

func hostPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443"}[u.Scheme]
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func shape(u *url.URL) string {
	var names []string
	for k := range u.Query() {
		names = append(names, k)
	}
	sort.Strings(names)
	return hostPort(u) + reNumber.ReplaceAllString(u.Path, "N") + "?" + strings.Join(names, "&")
}

// exactly is where an address is, with the slash at its end: /a may be there
// and /a/ not.
func exactly(u *url.URL) string { return hostPort(u) + u.Path }
