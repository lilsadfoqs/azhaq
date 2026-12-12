// Package subcol finds subdomains of a domain through passive sources:
// certificate transparency, search engines, archives and DNS datasets.
// Most sources are subfinder's (MIT), run in-process with Azhaq's limiter
// and keys from a local provider file.
package subcol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/lilsadfoqs/azhaq/internal/guard"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/subfinder/v2/pkg/subscraping"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/limit"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/timing"
	"github.com/lilsadfoqs/azhaq/types"
)

const Name = "azhaq-subdomains"

// NotCheckedKey is the field of a source's row that says how many of its
// names no lookup checked and the row's error is about; UncheckedWhyKey, in
// the payload, says why those names (unverified) were not checked.
const (
	NotCheckedKey   = "not_checked"
	UncheckedWhyKey = "unverified_why"
	// HistoryKey is the payload's account of the name history: the file, how
	// many names were read from it and how many were written.
	HistoryKey = "history"
	// NotLookedUp is the reason UncheckedWhyKey gives for guesses a run was
	// told not to look up (-live -guesses=false).
	NotLookedUp = "not looked up: -guesses=false"
)

// fanoutTimeout bounds each source for a domain derived from a URL: the
// run is about the application, and crt.sh alone can take 35 s.
var fanoutTimeout = 15 * time.Second

const (
	// DefaultMaxNames is how many names a domain keeps (-max-names): the
	// name history's cap, so what the history holds is never cut by it.
	DefaultMaxNames = 200000
	// DefaultSourceTimeout bounds each passive source apart from the run's
	// -timeout (-source-timeout): a slow one (crt.sh) is abandoned and
	// listed, retryable and non-fatal while the others answered. It is
	// subfinder's per-request limit.
	DefaultSourceTimeout = 30 * time.Second
	// DefaultExtraWait is how long the sources azhaq adds to subfinder's
	// default set (-extra-wait) may go on after every source of that set has
	// answered. The ones that answer did so in 1 to 3 s (rapiddns, thc and
	// hudsonrock, 2026-11-04); the slow ones (sitedossier pages at 8 a
	// minute, waybackarchive waits out 429s) would hold the run to the
	// full -source-timeout.
	DefaultExtraWait = 5 * time.Second
	// lateGrace is how long after a source's deadline Run still waits for
	// it: some sources ignore the context (subfinder's crt.sh tries a
	// Postgres connection first).
	lateGrace = 2 * time.Second
	// emitGrace is how long before the run's deadline Run stops waiting on
	// sources: the engine drops what a task emits once its context has
	// ended, so what the sources gave by then is emitted while the run is
	// live, as a partial result, not thrown away.
	emitGrace      = 5 * time.Second
	defaultMaxBody = 32 << 20
)

func init() {
	// subfinder's sources log through gologger; Azhaq reports per source.
	gologger.DefaultLogger.SetMaxLevel(levels.LevelSilent)
}

// Options choose sources and supply keys.
type Options struct {
	Client  *http.Client        // for sources; default: 60 s timeout, proxy from env
	Keys    map[string][]string // per source, from the provider file
	Only    []string            // run only these sources
	Exclude []string            // never run these
	All     bool                // also run sources outside the default set
	// NoHistory neither reads nor writes the name history (-no-history).
	NoHistory bool
	// DataDir is the directory whose names/ folder holds the name history
	// (-history-dir). Empty: $AZHAQ_DATA_DIR; with neither, no history is
	// read or written.
	DataDir string
	// SourceTimeout bounds each source (-source-timeout; default
	// DefaultSourceTimeout). It is not the run's -timeout: a source past it
	// is abandoned and listed as failed, and the others' names are kept.
	SourceTimeout time.Duration
	// ExtraWait is how long the sources outside subfinder's default set
	// (commoncrawl, hudsonrock, rapiddns, sitedossier, thc, waybackarchive)
	// may go on once every source of that set has answered (-extra-wait;
	// default DefaultExtraWait). A source named with -sources is not
	// bounded by it. Negative: no bound but -source-timeout.
	ExtraWait time.Duration
	// Verify returns the names that resolve, not to a wildcard of domain
	// (what is kept of the names only a padding source gave or the history
	// holds), and the ones it could not check (the resolvers failed). Nil
	// checks nothing.
	Verify func(ctx context.Context, domain string, names []string) (live, failed []string)
	// WildLog is where Verify notes the names only a wildcard answered, so
	// that they are counted apart from the ones that did not resolve.
	WildLog *WildLog
	// NoCheck sends no DNS query for those names, whatever Verify is: they
	// are listed unverified (subs without -live).
	NoCheck bool
	// SourceRate caps each source's requests per second (-source-rate); a
	// source's own default, if lower, stays. SourceRates sets single
	// sources (-source-rates name=N/unit) and wins over both.
	SourceRate  float64
	SourceRates map[string]float64
	// MaxResults caps the names a paging source gives (-max-results).
	MaxResults int
	// MaxTime bounds the wait on all sources of a domain (-max-time).
	MaxTime time.Duration
	// MaxBody caps a source's response body in bytes (-max-body).
	MaxBody int64
	// MaxNames caps the names kept per domain (-max-names).
	MaxNames int
	// GuessSamples is how many samples of a sampled source's guesses are
	// taken at most, while each finds a new name that resolves, with no time
	// budget (-guess-samples). 0: the first sample, then more inside
	// sampleBudget, up to sampleRounds.
	GuessSamples int
	// Recursive runs only the sources that handle subdomains of a subdomain.
	Recursive bool
	// NoGuessCheck leaves the names only a padding source guessed unlooked-up
	// (-live -guesses=false): the names of the other sources and of the name
	// history are checked as ever.
	NoGuessCheck bool
	// Proxy sends every source request through this URL (-proxy).
	Proxy string
}

type Collector struct {
	opts    Options
	sources []source
	limiter *limit.Limiter
}

func New(o Options) *Collector {
	if o.Client == nil {
		var pu *url.URL
		if p, err := url.Parse(o.Proxy); err == nil && o.Proxy != "" {
			pu = p
		}
		o.Client = egress.SourceClient(egress.SourceOptions{Timeout: 60 * time.Second, Proxy: pu})
	}
	// Every source's request goes through the transport that waits out a 429,
	// and the controls of a source (the kill file, the ledger) under it.
	cl := *egress.SourceFrom(o.Client)
	if _, ok := cl.Transport.(*retryTransport); !ok {
		cl.Transport = &retryTransport{next: cl.Transport}
	}
	o.Client = &cl
	if o.SourceTimeout <= 0 {
		o.SourceTimeout = DefaultSourceTimeout
	}
	if o.ExtraWait == 0 {
		o.ExtraWait = DefaultExtraWait
	}
	if o.MaxNames <= 0 {
		o.MaxNames = DefaultMaxNames
	}
	if o.MaxBody <= 0 {
		o.MaxBody = defaultMaxBody
	}
	all := allSources()
	if fake := testSourcesInUse(); fake != nil {
		all = fake
	}
	l := limit.New(0, 1)
	for _, s := range all {
		rate := s.perSec
		if o.SourceRate > 0 && (rate <= 0 || o.SourceRate < rate) {
			rate = o.SourceRate
		}
		if r, ok := o.SourceRates[s.name]; ok {
			rate = r
		}
		if rate > 0 {
			l.Set(s.name, rate)
		}
	}
	return &Collector{opts: o, sources: all, limiter: l}
}

func Register(cat *catalog.Catalog, o Options) {
	cat.MustRegister(New(o))
}

func (c *Collector) Name() string { return Name }

// Info: this collector only asks third parties or DNS resolvers.
func (c *Collector) Info() catalog.Info { return catalog.Info{Kind: catalog.Passive} }

func (c *Collector) Inputs() []types.SeedType { return []types.SeedType{types.TypeDomain} }

func (c *Collector) Outputs() []string { return []string{"subdomains"} }

// Asks names the third-party sources a run asks about a domain; the name
// history is a local file.
func (c *Collector) Asks(seed types.Seed) []string {
	domain := normalize.Hostname(seed.Keys["domain"])
	if domain == "" || normalize.Undelegated(domain) {
		return nil
	}
	run, _ := c.plan()
	out := make([]string, 0, len(run))
	for _, s := range run {
		if s.name != historyName {
			out = append(out, s.name)
		}
	}
	return out
}

// plan picks the sources for a run and says why the others are left out.
func (c *Collector) plan() (run []source, skipped map[string]string) {
	only := set(c.opts.Only)
	exclude := set(c.opts.Exclude)
	skipped = map[string]string{}
	for _, s := range c.sources {
		switch {
		case exclude[s.name], s.name == historyName && c.opts.NoHistory:
			continue
		case len(only) > 0 && !only[s.name]:
			continue
		case len(only) == 0 && !c.opts.All && !s.deflt:
			continue
		case c.opts.Recursive && !s.recurse && s.name != historyName:
			skipped[s.name] = "does not look for subdomains of subdomains (-recursive)"
			continue
		case s.need == requiredKey && len(c.opts.Keys[s.name]) == 0:
			skipped[s.name] = "needs a key"
			continue
		}
		run = append(run, s)
	}
	return run, skipped
}

type outcome struct {
	names []string
	err   error
	took  time.Duration
}

func (c *Collector) Run(ctx context.Context, seed types.Seed, emit func(types.Observation) error) (types.RunMeta, error) {
	domain := normalize.Hostname(seed.Keys["domain"])
	if domain == "" {
		return types.RunMeta{Status: types.StatusError, Error: "empty domain"}, nil
	}
	if normalize.SpecialUse(domain) {
		payload, _ := json.Marshal(map[string]any{"domain": domain, "count": 0, "skipped": "reserved"})
		return types.RunMeta{Status: types.StatusOK, EmitCount: 1}, emit(types.Observation{
			Collector: Name, Source: "subdomains", Kind: "subdomains", Payload: payload, ObservedAt: time.Now().UTC(),
		})
	}
	run, skipped := c.plan()
	if normalize.Undelegated(domain) {
		// The root zone does not delegate its TLD (azqlab.lan, corp.internal)
		// or it is under home.arpa: no public source can hold its names, so
		// only the local history is asked.
		kept := run[:0]
		for _, s := range run {
			if s.name == historyName {
				kept = append(kept, s)
				continue
			}
			skipped[s.name] = "not a public domain: third-party sources only know public names"
		}
		run = kept
	}
	ext, err := subscraping.NewSubdomainExtractor(domain)
	if err != nil {
		return types.RunMeta{Status: types.StatusError, Error: err.Error()}, err
	}
	timeout := c.opts.SourceTimeout
	if seed.Derived() && timeout > fanoutTimeout {
		timeout = fanoutTimeout
	}
	// What a source still running is marked with when Run stops waiting.
	errSource := fmt.Errorf("no answer in %s (-source-timeout)", timeout)
	// wait is how long Run waits on the sources: their bound plus a grace
	// for the ones that ignore the context, but never past the run's
	// deadline, less the time to emit what was gathered.
	wait := timeout + lateGrace
	errLate := errSource
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl)
		grace := min(emitGrace, left/4)
		if left-grace < wait {
			wait = max(left-grace, 0)
			errLate = errors.New(types.CutShort)
		}
	}
	if mt := c.opts.MaxTime; mt > 0 && mt < wait {
		wait = mt
		errLate = fmt.Errorf("no answer in %s (-max-time)", mt)
	}
	results := make([]outcome, len(run))
	calls := make([]atomic.Int32, len(run))
	rounds := make([]roundLog, len(run))
	throttles := make([]throttle, len(run))
	partials := make([]partialNames, len(run))
	notes := make([]rowNote, len(run))
	answers := make([]answerLog, len(run))
	statusLogs := make([]statusLog, len(run))
	h := newHinter(ctx, domain, c.opts.MaxNames)
	// A padding source's guesses are resolved as its rounds arrive; that
	// needs resolvers and a reason: a source that guesses, or the history.
	var chk *checker
	if c.opts.Verify != nil && !c.opts.NoCheck {
		chk = newChecker(ctx, domain, c.opts.Verify, h.pass)
	}
	cancels := make([]context.CancelFunc, len(run))
	var wgFetch, wgSample sync.WaitGroup
	var mu sync.Mutex // results, reported
	reported := make([]bool, len(run))
	stoppedRun := make([]bool, len(run)) // still running, or cut by the run's stop
	closed := false
	startedAt := time.Now()
	hold := &holdState{}
	hold.pending.Store(int32(len(run)))
	for _, s := range run {
		if !s.sampler {
			hold.others.Add(1)
		}
	}
	if hold.others.Load() > 0 {
		hold.othersDone = make(chan struct{})
	}
	// The sources azhaq adds to subfinder's set are waited for until that
	// set has answered, and ExtraWait after: a slow extra does not hold the
	// run. extrasEnd is closed when that wait ends with some still running.
	extra := make([]bool, len(run))
	extraCut := make([]atomic.Bool, len(run))
	coreLeft := atomic.Int32{}
	named0 := set(c.opts.Only)
	for i, s := range run {
		extra[i] = s.extra && !named0[s.name] && c.opts.ExtraWait > 0
		if !extra[i] && !s.sampler {
			coreLeft.Add(1)
		}
	}
	nExtra := 0
	for _, e := range extra {
		if e {
			nExtra++
		}
	}
	extrasEnd := make(chan struct{})
	launched := make(chan struct{})
	errExtra := fmt.Errorf("no answer %s after the other sources had answered (-extra-wait)", c.opts.ExtraWait)
	endExtras := func() {
		<-launched
		mu.Lock()
		cutSome := false
		for i := range run {
			if extra[i] && !reported[i] {
				extraCut[i].Store(true)
				cancels[i]()
				cutSome = true
			}
		}
		mu.Unlock()
		if cutSome {
			close(extrasEnd)
		}
	}
	// rowFor is a source's row of the summary: what it gave, its requests and
	// its end. A source the run's stop caught asking is marked running.
	rowFor := func(i int, s source, r outcome, n int, running bool) map[string]any {
		row := map[string]any{"count": n, "seconds": round(r.took.Seconds())}
		if !s.deflt && !named0[s.name] {
			row["default"] = false // run by -all-sources: its failure is not the run's
		}
		if c := calls[i].Load(); c > 1 {
			row["calls"] = c
		}
		if est, ok := schnabel(rounds[i].snapshot()); ok {
			row["population_estimate"] = int(est + 0.5)
		}
		if st := rounds[i].statSnapshot(); len(st) > 0 {
			row["rounds"] = st
		}
		if s.sampler && len(rounds[i].statSnapshot()) > 0 {
			row["sample_ceiling"] = sampleCeiling(c.opts.GuessSamples)
		}
		if why := rounds[i].stopped(); why != "" {
			row["sampling_stopped"] = why
			if boundedStop(why) {
				row["sampling_bounded"] = true
			}
		}
		throttles[i].fields(row)
		if n := notes[i].get(); n != "" {
			row["partial"] = n
		}
		if r.err != nil {
			row["error"] = shorten(r.err.Error())
		}
		if running {
			row["running"] = true
		}
		return row
	}
	// The rows as they stand, for a caller whose summary was lost to the
	// stop (see Live): a source not back yet is running.
	setLive(domain, func() map[string]any {
		mu.Lock()
		defer mu.Unlock()
		rows := map[string]any{}
		for i, s := range run {
			r, running := results[i], stoppedRun[i]
			if !closed && !reported[i] {
				r, running = outcome{names: partials[i].snapshot(), err: errRunning, took: time.Since(startedAt)}, true
			}
			seen := map[string]bool{}
			for _, raw := range r.names {
				if name := clean(raw, domain); name != "" {
					seen[name] = true
				}
			}
			rows[s.name] = rowFor(i, s, r, len(seen), running)
		}
		for name, why := range skipped {
			rows[name] = map[string]any{"skipped": why}
		}
		return rows
	})
	for i, s := range run {
		var sctx context.Context
		var cancel context.CancelFunc
		wg := &wgFetch
		if s.sampler {
			// It asks its source within its own time and resolves what it
			// gets on the run's: the DNS check is paced by -dns-rate.
			sctx, cancel = context.WithCancel(ctx)
			wg = &wgSample
		} else {
			sctx, cancel = context.WithTimeout(ctx, timeout)
		}
		cancels[i] = cancel
		sctx = context.WithValue(sctx, callsKey{}, &calls[i])
		sctx = context.WithValue(sctx, roundsKey{}, &rounds[i])
		sctx = context.WithValue(sctx, partialKey{}, &partials[i])
		sctx = withThrottle(sctx, &throttles[i])
		sctx = context.WithValue(sctx, noteKey{}, &notes[i])
		sctx = context.WithValue(sctx, answerKey{}, &answers[i])
		sctx = context.WithValue(sctx, statusKey{}, &statusLogs[i])
		sctx = context.WithValue(sctx, holdKey{}, hold)
		sctx = context.WithValue(sctx, samplesKey{}, c.opts.GuessSamples)
		sctx = context.WithValue(sctx, timeoutKey{}, timeout)
		if chk != nil && !c.opts.NoGuessCheck {
			sctx = context.WithValue(sctx, checkerKey{}, chk) // its rounds are looked up as they come
		}
		wg.Add(1)
		go func(i int, s source, sctx context.Context, wg *sync.WaitGroup) {
			defer guard.Recover(ctx)
			defer wg.Done()
			sess := &subscraping.Session{
				Extractor:           ext,
				Client:              c.opts.Client,
				RequestLimiter:      c.limiter,
				Timeout:             int((timeout + time.Second - 1) / time.Second), // whole seconds, never 0 (0 reads as no limit)
				MaxResponseBodySize: c.opts.MaxBody,
				MaxResults:          c.opts.MaxResults,
			}
			done := timing.Start(ctx, "source."+s.name)
			t0 := time.Now()
			answered := begin(s.name, domain)
			names, err := s.collect(context.WithValue(sctx, dataDirKey{}, c.opts.dataDir()), domain, c.opts.Keys[s.name], sess)
			answered()
			done()
			if !s.sampler && sctx.Err() != nil && ctx.Err() == nil && (err == nil || contextEnded(err)) {
				err = errSource // the names it gave by then are kept
				if extraCut[i].Load() {
					err = errExtra
				}
			}
			mu.Lock()
			if !closed {
				results[i] = outcome{names: names, err: err, took: time.Since(t0)}
				reported[i] = true
			}
			mu.Unlock()
			if err == nil && len(names) > 0 {
				hold.gave.Add(1)
			}
			hold.pending.Add(-1)
			if !s.sampler {
				hold.otherEnded()
			}
			if nExtra > 0 && !extra[i] && !s.sampler && coreLeft.Add(-1) == 0 {
				time.AfterFunc(c.opts.ExtraWait, endExtras)
			}
			if !s.verify {
				chk.know(cleaned(names, domain))
				h.pass(names) // a padding source's names wait for their check
			}
		}(i, s, sctx, wg)
	}
	close(launched)
	fetched := make(chan struct{})
	go func() { wgFetch.Wait(); close(fetched) }()
	sampled := make(chan struct{})
	go func() { wgSample.Wait(); close(sampled) }()
	t0 := time.Now()
	timer := time.NewTimer(wait)
	defer timer.Stop()
	// late is what the sources still running are marked with; cut says the
	// run, not a source's bound, stopped the wait: the result is partial.
	late, cut := errSource, false
	cutWhy := types.CutShort // what stopped the wait, for the names left unchecked
	maxTime := fmt.Sprintf("stopped by -max-time %s", c.opts.MaxTime)
	select {
	case <-fetched:
	case <-extrasEnd:
		// The cut sources return what they had; one that ignores the context is left.
		select {
		case <-fetched:
		case <-time.After(lateGrace):
		case <-ctx.Done():
		}
	case <-ctx.Done():
	case <-timer.C:
		late, cut = errLate, errLate != errSource
		if cut && c.opts.MaxTime > 0 && c.opts.MaxTime == wait {
			cutWhy = maxTime
		}
	}
	// The sources that resolve their guesses are waited for until the run
	// must stop, less the time to emit what was gathered.
	sampleLate := errors.New(types.CutShort)
	if ctx.Err() == nil {
		var stop, maxStop <-chan time.Time
		if dl, ok := ctx.Deadline(); ok {
			left := time.Until(dl)
			t := time.NewTimer(max(left-min(emitGrace, left/4), 0))
			defer t.Stop()
			stop = t.C
		}
		// -max-time ends this wait too: a sampled source's rounds and the
		// DNS checks of its guesses run on, paced by -dns-rate, past any
		// bound but the user's.
		if mt := c.opts.MaxTime; mt > 0 {
			t := time.NewTimer(max(mt-time.Since(t0), 0))
			defer t.Stop()
			maxStop = t.C
		}
		select {
		case <-sampled:
		case <-ctx.Done():
		case <-stop:
			cut = true
		case <-maxStop:
			cut, cutWhy = true, maxTime
			sampleLate = fmt.Errorf("no answer in %s (-max-time)", c.opts.MaxTime)
		}
	}
	if ctx.Err() != nil {
		// Ctrl-C, or the deadline came first: the sources that gave up
		// with the run are not failures of their own.
		late, cut = fmt.Errorf("stopped with the run (%v)", ctx.Err()), true
		sampleLate = late
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			late = errors.New(types.CutShort)
			sampleLate = late
		}
	}
	// The names gathered so far are emitted whatever stopped the wait: a
	// recon tool never throws away work it already did.
	mu.Lock()
	closed = true
	partial := false
	for i, s := range run {
		stopped := late
		if s.sampler {
			stopped = sampleLate
		}
		switch {
		case !reported[i] && extraCut[i].Load() && ctx.Err() == nil:
			// Cut on purpose, with the others answered: not the run's cut.
			results[i] = outcome{names: partials[i].snapshot(), err: errExtra, took: time.Since(t0)}
		case !reported[i]:
			results[i] = outcome{names: partials[i].snapshot(), err: stopped, took: time.Since(t0)}
			partial = partial || cut
			stoppedRun[i] = cut || ctx.Err() != nil // else its own bound ended it: a failure of the source
		case ctx.Err() != nil && contextEnded(results[i].err):
			results[i].err = stopped
			partial = true
			stoppedRun[i] = true
		}
	}
	mu.Unlock()
	h.stop()
	if chk != nil {
		chk.close()
		chk.drain(lateGrace)
	}
	for _, cancel := range cancels {
		cancel() // a source still checking stops asking
	}

	seen := map[string]bool{}
	var names []string
	cutNames := 0
	cutSeen := map[string]bool{}
	foundBy := map[string][]string{} // name → the sources that gave it
	wildcard := map[string]bool{}    // names a certificate gave as *.name
	status := map[string]any{}
	var failed []string
	for i, s := range run {
		r := results[i]
		n := 0
		mine := map[string]bool{}
		for _, raw := range r.names {
			name := clean(raw, domain)
			if name != "" && strings.HasPrefix(strings.TrimSpace(raw), "*.") {
				wildcard[name] = true
			}
			if name == "" || mine[name] {
				continue
			}
			mine[name] = true
			n++
			if !seen[name] {
				if len(names) >= c.opts.MaxNames {
					if !cutSeen[name] { // a name two sources gave is one name cut
						cutSeen[name] = true
						cutNames++
					}
					continue
				}
				seen[name] = true
				names = append(names, name)
			}
			foundBy[name] = append(foundBy[name], s.name)
		}
		row := rowFor(i, s, r, n, stoppedRun[i])
		if r.err != nil {
			failed = append(failed, s.name)
		}
		status[s.name] = row
	}
	for name, why := range skipped {
		status[name] = map[string]any{"skipped": why}
	}
	union := len(names) + cutNames // every name the sources gave, the ones cut included
	names, foundBy, st := c.settle(ctx, domain, run, names, foundBy, status, cut, cutWhy, chk)
	sort.Strings(names)
	for _, by := range foundBy {
		sort.Strings(by)
		// The history is a memory, not an answer: a name a source also gave
		// shows that source first, and "history" first means nothing else gave it.
		sort.SliceStable(by, func(i, j int) bool { return by[i] != historyName && by[j] == historyName })
	}
	payload := map[string]any{"domain": domain, "names": names, "count": len(names), "sources": status, "found_by": foundBy}
	payload["from_sources"] = union
	if st.dropped > 0 {
		payload["dropped"] = st.dropped
	}
	if len(st.wild.by) > 0 {
		payload[WildcardsKey] = st.wild.list()
	}
	if len(st.unverified) > 0 {
		sort.Strings(st.unverified)
		payload["unverified"] = st.unverified
		payload[UncheckedWhyKey] = st.why
	}
	if all := append(slices.Clone(st.guesses), st.liveGuess...); len(all) > 0 {
		// Every guess kept, the unverified ones and the ones the check saw
		// resolve: a stopped run may have no DNS row for the second kind yet.
		sort.Strings(all)
		payload["guesses"] = all
	}
	if st.asked > 0 {
		payload["checked"] = st.asked
	}
	if len(wildcard) > 0 {
		var ws []string
		for n := range wildcard {
			ws = append(ws, n)
		}
		sort.Strings(ws)
		payload["wildcard_certificate"] = ws
	}
	if cutNames > 0 {
		payload["cut"] = true
		payload["names_cut"] = cutNames
	}
	dep := map[string]bool{historyName: true}
	for _, s := range run {
		if s.verify {
			dep[s.name] = true
		}
	}
	if cov := coverage(foundBy, dep); cov != nil {
		payload["coverage"] = cov
	}
	if !c.opts.NoHistory {
		stored, err := remember(c.opts.dataDir(), domain, names, foundBy, st.skip)
		if err != nil {
			payload["history_error"] = shorten(err.Error())
		}
		if path := historyPath(c.opts.dataDir(), domain); path != "" {
			read := 0
			if row, ok := status[historyName].(map[string]any); ok {
				read, _ = row["count"].(int)
			}
			if read > 0 || stored > 0 {
				payload[HistoryKey] = map[string]any{"path": path, "read": read, "stored": stored}
			}
		}
	}
	meta := types.RunMeta{Status: types.StatusOK, EmitCount: 1}
	if len(failed) > 0 {
		sort.Strings(failed)
		payload["warning"] = "failed: " + strings.Join(failed, ", ")
		if len(names) == 0 || partial {
			// Nothing found and something broke: not an honest zero. Or
			// the run stopped the wait: what is here is what the sources
			// gave by then, not the whole answer.
			payload["degraded"] = true
			meta.Status = types.StatusDegraded
		}
	}
	if partial {
		payload["partial"] = true
	}
	raw, _ := json.Marshal(payload)
	if err := emit(types.Observation{
		Collector: Name, Source: "subdomains", Kind: "subdomains",
		Payload: raw, Confidence: 0.8, ObservedAt: time.Now().UTC(),
	}); err != nil {
		if ctx.Err() != nil {
			// The engine takes nothing from a task whose run has ended.
			return types.RunMeta{Status: types.StatusCancelled}, ctx.Err()
		}
		return meta, err
	}
	unlooked := map[string]bool{} // guesses a run was told not to look up are not asked later either
	if c.opts.NoGuessCheck && chk != nil {
		for _, n := range st.guesses {
			unlooked[n] = true
		}
	}
	for _, n := range names {
		if !h.was(n) && !unlooked[n] {
			meta.NextHints = append(meta.NextHints, types.Seed{Type: types.TypeHostname, Keys: map[string]string{"fqdn": n}})
		}
	}
	return meta, nil
}

// settled is what became of the names a padding source or the history gave.
type settled struct {
	dropped    int             // did not resolve: left out
	wild       wildCount       // left out too, but only a wildcard answered them
	unverified []string        // not checked: listed, flagged
	guesses    []string        // of those, the names only a padding source gave: no source asserted them
	liveGuess  []string        // guesses the check saw resolve: kept, not unverified, and DNS may not have recorded them yet
	asked      int             // names sent to the resolvers, in all
	skip       map[string]bool // not stored in the history: never seen to resolve
	why        string          // why the unverified names were not checked
}

// settle drops the names only padding sources gave (source.verify) that do
// not resolve, lists the ones it could not check, and notes in each such
// source's status how many it kept. Names a source's rounds already had
// checked are not asked again.
func (c *Collector) settle(ctx context.Context, domain string, run []source, names []string, foundBy map[string][]string, status map[string]any, cut bool, cutWhy string, chk *checker) ([]string, map[string][]string, settled) {
	st := settled{skip: map[string]bool{}}
	padding := map[string]bool{}
	for _, s := range run {
		if s.verify {
			padding[s.name] = true
		}
	}
	if chk != nil {
		st.asked, _ = chk.totals()
	}
	if len(padding) == 0 {
		return names, foundBy, st
	}
	var check []string
	for _, n := range names {
		only := true
		for _, by := range foundBy[n] {
			if !padding[by] {
				only = false
				break
			}
		}
		if only {
			check = append(check, n)
		}
	}
	if len(check) == 0 {
		return names, foundBy, st
	}
	why := ""
	took := time.Duration(0)
	if chk != nil {
		_, took = chk.totals()
		var more []string // not asked by the rounds, or the resolvers failed
		for _, n := range check {
			if c.opts.NoGuessCheck && !slices.Contains(foundBy[n], historyName) {
				continue // a guess, left unlooked-up on purpose
			}
			if v := chk.verdict(n); v == 0 || v == nameUnchecked {
				more = append(more, n)
			}
		}
		// Near the -timeout there is no room for a DNS pass over hundreds of
		// names without blowing the deadline and losing the whole result:
		// list them unverified, emit the rest, resume later.
		vctx, skip := ctx, cut
		if dl, ok := ctx.Deadline(); ok {
			if left := time.Until(dl); left < emitGrace {
				skip = true
			} else {
				var cancel context.CancelFunc
				vctx, cancel = context.WithTimeout(ctx, left-emitGrace)
				defer cancel()
			}
		}
		if len(more) > 0 && !skip {
			chk.mu.Lock()
			for _, n := range more {
				delete(chk.state, n)
			}
			chk.mu.Unlock()
			start := time.Now()
			chk.checkWith(vctx, more, true)
			took += time.Since(start)
			st.asked, _ = chk.totals()
			if vctx.Err() != nil {
				// The limit ended the pass: the names it did not reach are
				// not a failure of the lookups.
				why = cutWhy
				if !cut {
					why = types.CutShort
				}
			}
		} else if len(more) > 0 {
			why = cutWhy
			if !cut {
				why = types.CutShort // the deadline came near
			}
		}
	} else {
		why = "not asked: no -live"
	}
	drop := map[string]bool{}
	for _, n := range check {
		v := int8(0)
		if chk != nil {
			v = chk.verdict(n)
		}
		switch v {
		case nameLive, nameHeld:
			if !slices.Contains(foundBy[n], historyName) {
				st.liveGuess = append(st.liveGuess, n)
			}
		case nameDead:
			drop[n] = true
			delete(foundBy, n)
			if zone, answer, ok := c.opts.WildLog.Get(n); ok {
				st.wild.add(zone, answer)
			}
		default:
			st.unverified = append(st.unverified, n)
			st.skip[n] = true
			if !slices.Contains(foundBy[n], historyName) {
				// The history only holds names a source gave or DNS confirmed.
				st.guesses = append(st.guesses, n)
			}
		}
	}
	st.dropped = len(drop) - st.wild.total
	// The guesses a run was told not to look up are not a failure to look
	// them up: only the other names left unchecked are.
	failedToCheck := len(st.unverified)
	if c.opts.NoGuessCheck && chk != nil {
		failedToCheck -= len(st.guesses)
	}
	if len(st.unverified) > 0 {
		st.why = why
		if why == "" {
			st.why = "the DNS lookups failed"
		}
		if failedToCheck == 0 {
			st.why = NotLookedUp
		}
	}
	kept := names[:0]
	for _, n := range names {
		if !drop[n] {
			kept = append(kept, n)
		}
	}
	for name := range padding {
		if row, ok := status[name].(map[string]any); ok {
			row["kept"] = len(check) - len(drop) - len(st.unverified)
			row["dropped_unresolved"] = len(drop) - st.wild.total
			if len(st.unverified) > 0 {
				row["unverified"] = len(st.unverified)
			}
			if chk != nil {
				row["checked_seconds"] = round(took.Seconds()) // all the guesses at once, shared
			}
			if why != "" && chk != nil && failedToCheck > 0 {
				// Said, not silent: these may hold a real name. azhaq resume
				// checks them.
				row["error"] = fmt.Sprintf("%d of its names not checked: %s; azhaq resume checks them", failedToCheck, why)
				row[NotCheckedKey] = failedToCheck
			} else if chk != nil && failedToCheck > 0 {
				row["error"] = fmt.Sprintf("%d of its names not checked: the DNS lookups failed; azhaq resume checks them", failedToCheck)
				row[NotCheckedKey] = failedToCheck
			}
		}
	}
	return kept, foundBy, st
}

// cleaned is the names in canonical form under domain.
func cleaned(names []string, domain string) []string {
	out := make([]string, 0, len(names))
	for _, raw := range names {
		if n := clean(raw, domain); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// clean returns name in canonical form if it is domain or under it.
func clean(name, domain string) string {
	n := normalize.Hostname(strings.TrimPrefix(strings.TrimSpace(name), "*."))
	if n == "" || strings.ContainsAny(n, " /:@*") {
		return ""
	}
	if n != domain && !strings.HasSuffix(n, "."+domain) {
		return ""
	}
	return n
}

func set(xs []string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		if x = strings.ToLower(strings.TrimSpace(x)); x != "" {
			m[x] = true
		}
	}
	return m
}

func round(f float64) float64 { return float64(int(f*10+0.5)) / 10 }

// contextEnded reports whether err is a context's end, not the source's
// own failure. subfinder's sources join their errors as text.
func contextEnded(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "context canceled") || strings.Contains(s, "context deadline exceeded")
}

func shorten(s string) string {
	s = keyParam.ReplaceAllString(s, "${1}…")
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// keyParam is a credential in a URL's query: sources that take their key
// there (Shodan's ?key=, hackertarget's &apikey=) name the URL in an error,
// and the error goes to the summary and the workspace.
var keyParam = lazyre.New(`(?i)([?&](?:api[_-]?key|apikey|key|token|access_token|auth|password|secret)=)[^&\s"')]+`)

// WildcardsKey is the payload's names a wildcard answered: a list of
// {zone, answer, count}, one for each wildcard. The guesses of -w and
// -permute use the same key.
const WildcardsKey = "wildcards"

// WildLog remembers which wildcard answered each name, from Verify to settle.
type WildLog struct {
	mu sync.Mutex
	m  map[string][2]string // name → zone, answer
}

// Add notes that the wildcard of zone, with answer, answered name.
func (w *WildLog) Add(name, zone, answer string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.m == nil {
		w.m = map[string][2]string{}
	}
	w.m[name] = [2]string{zone, answer}
}

// Get is the wildcard that answered name, if one did.
func (w *WildLog) Get(name string) (zone, answer string, ok bool) {
	if w == nil {
		return "", "", false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	v, ok := w.m[name]
	return v[0], v[1], ok
}

// wildCount counts the names each wildcard answered.
type wildCount struct {
	total int
	by    map[[2]string]int
}

func (w *wildCount) add(zone, answer string) {
	if w.by == nil {
		w.by = map[[2]string]int{}
	}
	w.total++
	w.by[[2]string{zone, answer}]++
}

func (w *wildCount) list() []map[string]any {
	var out []map[string]any
	for _, k := range slices.SortedFunc(maps.Keys(w.by), func(a, b [2]string) int { return strings.Compare(a[0]+"\x00"+a[1], b[0]+"\x00"+b[1]) }) {
		out = append(out, map[string]any{"zone": k[0], "answer": k[1], "count": w.by[k]})
	}
	return out
}
