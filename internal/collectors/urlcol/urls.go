// Package urlcol lists the URLs archives and scanners have seen for a
// domain and its subdomains: the Wayback Machine, Common Crawl, AlienVault
// OTX, urlscan.io and arquivo.pt. Every URL can go to a file (-urls); the
// graph gets one URL per template, the most telling first.
package urlcol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/guard"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/timing"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

const Name = "azhaq-urls"

const (
	maxEmit  = 200    // template rows in the graph per domain
	maxHints = 40     // of which fetched when the run is not passive
	maxURLs  = 500000 // kept per domain
)

// Options configure the sources.
type Options struct {
	Client   *http.Client
	Keys     map[string][]string // urlscan's key, from the provider file
	Out      string              // write every URL here, one per line
	OutFrom  bool                // and the source that gave it first, after a tab
	Timeout  time.Duration       // per source; default 3 minutes
	MaxPages int                 // per source; default none, as gau reads every page
	MaxURLs  int                 // kept per domain; default 500,000

	Apex bool // the domain's own host only, not its subdomains
	// Hosts says whether the archives are asked for a host the run's scope
	// names when it does not hold the host's domain (-allow www.example.org):
	// the host alone, as with Apex. Nil asks for domains only.
	Hosts     func(host string) bool
	Only      []string          // ask only these sources; default all
	Filters   Filters           // sent to the archives that can apply them
	Blacklist []string          // drop URLs whose path ends in one of these extensions
	FirstPath bool              // keep one URL for each host and path
	Archive   string            // the workspace's list of every URL read (ArchivePath); "" keeps none
	RunID     string            // the run its lines belong to
	Retries   *int              // per request, on 429, 503 and network errors; default: a 429 or 503 until the source's time is spent, a network error 3 times
	Pause     *time.Duration    // between a source's requests; default none, as gau asks
	Proxy     string            // http, https or socks5 address, when no Client is given
	Bases     map[string]string // replaces a source's address (a mirror, a test server)

	// OnURL gets each URL the first time it is seen, as the pages arrive.
	// With Raw it gets every row on the domain exactly as the archive gave
	// it: no normalising, junk filter or deduplication.
	OnURL func(url, source string)
	// OnRow is OnURL with the whole row: when it is set, OnURL is not called.
	OnRow func(Row)
	Raw   bool
	// AsGiven lists a URL once for each string the archives gave it as,
	// where it would be one normalised line. Rows keep the normalised URL
	// and carry the archive's string in RawURL; the junk filter still applies.
	AsGiven bool
	// KeepJunk lists the URLs left out as junk too, each labelled with its
	// class and reason, instead of only counting them.
	KeepJunk bool
}

// Row is one URL as the run lists it.
type Row struct {
	URL        string `json:"url"`                  // normalised; with Raw, as the archive gave it
	Normalized string `json:"normalized,omitempty"` // the normalised form, when the archive's differs or Raw
	RawURL     string `json:"raw_url,omitempty"`    // as the archive gave it, when URL is not
	Source     string `json:"source"`               // the archive that gave it first
	Archived   string `json:"archived,omitempty"`   // when the archive captured it, RFC 3339 UTC, as the archive states it
	Junk       string `json:"junk,omitempty"`       // why it looks like noise: a class (see JunkClasses) or "asset"
	Reason     string `json:"junk_reason,omitempty"`
}

// AsGiven is the row printed with AsGiven: url is the archive's string and
// normalized the identity the run keeps.
func (r Row) AsGiven() Row {
	r.Normalized = r.URL
	if r.RawURL != "" {
		r.URL, r.RawURL = r.RawURL, ""
	}
	return r
}

type Collector struct {
	opts    Options
	sources []source
	pauses  map[string]time.Duration
	outMu   sync.Mutex
}

func New(o Options) *Collector {
	if o.Client == nil {
		// A Wayback page of a large domain is tens of MB and takes minutes.
		var pu *url.URL
		if u, err := ParseProxy(o.Proxy); err == nil && o.Proxy != "" {
			pu = u
		}
		o.Client = egress.SourceClient(egress.SourceOptions{Timeout: 5 * time.Minute, Proxy: pu})
	}
	if o.Timeout <= 0 {
		o.Timeout = 3 * time.Minute
	}
	if o.MaxPages <= 0 {
		o.MaxPages = math.MaxInt32
	}
	if o.MaxURLs <= 0 {
		o.MaxURLs = maxURLs
	}
	// No pause unless the user sets one: an archive that wants the requests
	// slower says so with a 429 or 503, which is waited out.
	pauses := map[string]time.Duration{}
	if o.Pause != nil {
		for _, s := range allSources() {
			pauses[s.name] = *o.Pause
		}
	}
	c := &Collector{opts: o, pauses: pauses}
	for _, s := range allSources() {
		if len(o.Only) == 0 || slices.Contains(o.Only, s.name) {
			c.sources = append(c.sources, s)
		}
	}
	return c
}

func (c *Collector) Name() string { return Name }

// Info: this collector only asks third parties.
func (c *Collector) Info() catalog.Info { return catalog.Info{Kind: catalog.Passive} }

func (c *Collector) Inputs() []types.SeedType {
	if c.opts.Hosts == nil {
		return []types.SeedType{types.TypeDomain}
	}
	return []types.SeedType{types.TypeDomain, types.TypeHostname}
}

// target is what the archives are asked for: a domain, or the host of a
// scope that names the host and not its domain (see Options.Hosts). Other
// hostnames are not asked: their domain is, when the scope holds it.
func (c *Collector) target(seed types.Seed) (name string, host, ok bool) {
	if seed.Type != types.TypeHostname {
		return normalize.Hostname(seed.Keys["domain"]), false, true
	}
	name = normalize.Hostname(seed.Keys["fqdn"])
	ok = c.opts.Hosts != nil && name != "" && seed.Keys["from"] != "prefix" && c.opts.Hosts(name)
	return name, true, ok
}

// Skip: a hostname the scope does not name alone has no archive to ask.
func (c *Collector) Skip(seed types.Seed) bool {
	_, _, ok := c.target(seed)
	return !ok
}

func (c *Collector) Outputs() []string { return []string{"url"} }

// Asks names the archives a run asks about a domain: every one, keyed or
// not. A filter an archive cannot apply does not leave it out (see
// unfiltered).
func (c *Collector) Asks(seed types.Seed) []string {
	domain, _, ok := c.target(seed)
	if !ok || domain == "" || normalize.Undelegated(domain) {
		return nil
	}
	out := make([]string, 0, len(c.sources))
	for _, s := range c.sources {
		out = append(out, s.name)
	}
	return out
}

// unfiltered says what a filter that was given reaches in an archive that
// holds none of it: what the archive lacks ("status or type") and the flags
// that were given for it ("-mc, -ft"), both "" when it applies every filter.
// It is asked all the same and its URLs are kept unfiltered, as gau keeps
// them: dropping the archive would lose URLs the filter never judged.
func (c *Collector) unfiltered(s source) (what, flags string) {
	lack := c.opts.Filters.needs() &^ s.can
	if lack == 0 {
		return "", ""
	}
	var kinds []string
	for _, k := range []struct {
		bit  int
		name string
	}{{byStatus, "status"}, {byMime, "type"}, {byDate, "date"}} {
		if lack&k.bit != 0 {
			kinds = append(kinds, k.name)
		}
	}
	what = kinds[0]
	if n := len(kinds); n > 1 {
		what = strings.Join(kinds[:n-1], ", ") + " or " + kinds[n-1]
	}
	return what, strings.Join(c.opts.Filters.flagsFor(lack), ", ")
}

// byArchive names the flags the archive applies in its own query: it gives
// only what passed them, so the rows they left out are not counted.
func (c *Collector) byArchive(s source) string {
	if !s.server {
		return ""
	}
	return strings.Join(c.opts.Filters.flagsFor(c.opts.Filters.needs()&s.can), ", ")
}

type outcome struct {
	count, pages     int
	read, kept       int // records read; new URLs kept
	repeats, junk    int // records of a URL already kept; junk records
	outside          int // records off the domain, or left out by a filter
	err              error
	took             time.Duration
	capped           bool
	tries, retried   int // requests sent, and sent again
	waited           time.Duration
	out              map[string]int // rows the filters left out, by flag
	noStatus, noType int            // rows with no status or type for a filter to judge
}

// cutGrace is how long before the run's deadline the sources stop, so
// what they found can still be recorded.
const cutGrace = 3 * time.Second

func (c *Collector) Run(ctx context.Context, seed types.Seed, emit func(types.Observation) error) (types.RunMeta, error) {
	domain, hostSeed, ok := c.target(seed)
	if !ok {
		return types.RunMeta{Status: types.StatusOK}, nil
	}
	// A host is asked for alone, whatever -urls-subs says.
	apexRun := c.opts.Apex || hostSeed
	if domain == "" {
		return types.RunMeta{Status: types.StatusError, Error: "empty domain"}, nil
	}
	if normalize.Undelegated(domain) {
		why := "reserved"
		if !normalize.SpecialUse(domain) {
			why = "not a public domain: the archives only hold names under public TLDs"
		}
		payload, _ := json.Marshal(map[string]any{"domain": domain, "count": 0, "skipped": why})
		return types.RunMeta{Status: types.StatusOK, EmitCount: 1}, emit(types.Observation{
			Collector: Name, Source: "archives", Kind: "urls", Payload: payload, ObservedAt: time.Now().UTC(),
		})
	}

	// A domain derived from a URL gets 15 s per source: the run is about the
	// application. A host the scope names is the target: it gets them all.
	timeout := c.opts.Timeout
	derived := seed.Derived() && !hostSeed
	if derived && timeout > 15*time.Second {
		timeout = 15 * time.Second
	}
	// The sources stop a little before the run's -timeout, so the summary
	// can still be recorded with what they had read.
	var cutoff time.Time
	if dl, ok := ctx.Deadline(); ok {
		left := time.Until(dl)
		cutoff = dl.Add(-min(cutGrace, left/4))
	}

	out := newOutFilter(c.opts.Blacklist, c.opts.FirstPath)
	deferFirst := c.opts.FirstPath && c.opts.OnURL == nil && c.opts.OnRow == nil // sorted output keeps the first in order, not of arrival
	if deferFirst {
		out.first = false
	}
	var mu sync.Mutex
	seen := map[string]bool{}
	from := map[string]Row{}    // URL → the row of the source that gave it first
	var junkRows []Row          // with KeepJunk: the URLs left out as junk
	junked := map[string]bool{} // URLs on the domain left out as junk
	asGiven := c.opts.AsGiven && !c.opts.Raw
	shown := map[string]bool{} // with asGiven: the strings listed
	var forms []Row            // with asGiven: later strings of a URL already kept
	byReason := map[string]int{}
	var all []string
	var archiveErr error
	// A URL kept for its path is known only when the sources are done.
	streamArchive := c.archiveOn() && !deferFirst
	dropped := 0 // URLs past the cap
	results := make([]outcome, len(c.sources))
	var wg sync.WaitGroup
	for i, s := range c.sources {
		wg.Add(1)
		go func(i int, s source) {
			defer guard.Recover(ctx)
			defer wg.Done()
			// A source read by pages gets its time for each page, so a large
			// domain is read whole; a derived domain's 15 s covers the source.
			paged := s.byPage && !derived
			var sctx context.Context
			var cancel context.CancelFunc
			if paged {
				sctx, cancel = context.WithCancel(ctx)
			} else {
				sctx, cancel = context.WithTimeout(ctx, timeout)
			}
			defer cancel()
			byRun := false
			if !cutoff.IsZero() && (paged || time.Until(cutoff) < timeout) {
				cancel()
				sctx, cancel = context.WithDeadline(ctx, cutoff)
				defer cancel()
				byRun = true
			}
			g := &getter{client: c.opts.Client, pause: c.pauses[s.name], maxPages: c.opts.MaxPages, retries: -1,
				apex: apexRun, filters: c.opts.Filters, base: c.opts.Bases[s.name], raw: c.opts.Raw}
			if paged {
				g.pageTimeout = timeout
			}
			if c.opts.Retries != nil {
				g.retries = *c.opts.Retries
			}
			key := ""
			if ks := c.opts.Keys[s.name]; len(ks) > 0 {
				key = ks[0]
			}
			count := 0
			// Every record read is counted once: kept, a repeat of a URL already
			// kept, junk, or left out (off the domain, or by a filter).
			var read, kept, repeats, junkN, outside int
			// The host alone is how wayback, Common Crawl and arquivo are
			// asked; otx and urlscan answer for the domain with its
			// subdomains, and gau prints those too.
			apex := apexRun && s.name != "otx" && s.name != "urlscan"
			add := func(urls []rec) {
				mu.Lock()
				defer mu.Unlock()
				var batch bytes.Buffer
				defer func() {
					// Per page, so a run that is stopped keeps what it read.
					if err := c.appendArchive(batch.Bytes()); err != nil && archiveErr == nil {
						archiveErr = err
					}
				}()
				owned := false // urls is the source's slice until a glued URL is added
				for k := 0; k < len(urls); k++ {
					r := urls[k]
					raw := r.url
					read++
					u, junk, ok := cleanWhy(raw, domain, apex)
					// The URL glued into a broken record is listed on its
					// own, under the same source and date, if it is in scope.
					if inner := webextract.GluedURL(strings.TrimSpace(raw)); junk != "" && inner != "" && !c.opts.Raw {
						if !owned {
							urls, owned = slices.Clone(urls), true
						}
						urls = append(urls, rec{url: inner, at: r.at})
					}
					row := Row{Source: s.name, Archived: r.at}
					if c.opts.Raw && (c.opts.OnURL != nil || c.opts.OnRow != nil) && onDomain(raw, domain, apex) && !out.blocked(raw) && !out.repeat(raw) {
						row.URL = raw
						if n, err := normalize.URL(raw); err == nil {
							row.Normalized = n
						}
						row.Junk, row.Reason = label(junk, row.Normalized)
						c.emitRow(row)
					}
					if junk != "" && !junked[raw] {
						junked[raw] = true
						byReason[junk]++
						if c.opts.KeepJunk && !c.opts.Raw {
							jr := Row{URL: raw, Source: s.name, Archived: r.at, Junk: junkClass(junk), Reason: junk}
							if n, err := normalize.URL(raw); err == nil {
								jr.URL = n
								if n != raw {
									jr.RawURL = raw
								}
							}
							junkRows = append(junkRows, jr)
							c.emitRow(jr)
						}
					}
					if junk != "" {
						junkN++
					}
					if !ok || out.blocked(u) {
						if junk == "" {
							outside++
						}
						continue
					}
					count++
					form := strings.TrimSpace(raw)
					// A later string of a kept URL is listed too, but not
					// stored again, and -fp keeps one for each host and path.
					more := seen[u] && asGiven && !c.opts.FirstPath && !shown[form]
					if (seen[u] && !more) || (!c.opts.Raw && out.repeat(u)) {
						repeats++
						continue
					}
					if !seen[u] && len(all) >= c.opts.MaxURLs {
						dropped++
						continue
					}
					shown[form] = true
					row = Row{URL: u, Source: s.name, Archived: r.at}
					if u != raw {
						row.RawURL = raw
					}
					if asGiven {
						row.RawURL = ""
						if u != form {
							row.RawURL = form
						}
					}
					row.Junk, row.Reason = label("", u)
					if more {
						forms = append(forms, row)
						if streamArchive {
							c.archiveLine(&batch, u, row.RawURL, s.name, r.at)
						}
						c.emitRow(row)
						continue
					}
					seen[u] = true
					kept++
					from[u] = row
					all = append(all, u)
					if streamArchive {
						c.archiveLine(&batch, u, row.RawURL, s.name, r.at)
					}
					if !c.opts.Raw {
						c.emitRow(row)
					}
				}
			}
			done := timing.Start(ctx, "urls."+s.name)
			t0 := time.Now()
			pages, err := s.fetch(sctx, g, domain, key, add)
			done()
			if sctx.Err() != nil && ctx.Err() == nil {
				// The run's limit, or this source's own.
				if byRun && time.Now().After(cutoff.Add(-time.Second)) {
					err = errors.New(types.CutShort)
				} else if err == nil {
					err = sctx.Err()
				}
			}
			mu.Lock()
			results[i] = outcome{count: count, read: read, kept: kept, repeats: repeats, junk: junkN, outside: outside,
				pages: pages, err: err, took: time.Since(t0), capped: g.capped && err == nil,
				tries: g.tries, retried: g.retried, waited: g.waited,
				out: g.out, noStatus: g.noStatus, noType: g.noType}
			mu.Unlock()
		}(i, s)
	}
	wg.Wait()
	sort.Strings(all)
	if deferFirst {
		all = firstPerPath(all)
		if c.archiveOn() {
			var batch bytes.Buffer
			for _, u := range all {
				c.archiveLine(&batch, u, from[u].RawURL, from[u].Source, from[u].Archived)
			}
			if err := c.appendArchive(batch.Bytes()); err != nil && archiveErr == nil {
				archiveErr = err
			}
		}
	}
	if archiveErr != nil {
		return types.RunMeta{Status: types.StatusError, Error: "the URL list of the workspace: " + archiveErr.Error()}, archiveErr
	}
	// What was found is kept whatever stopped the run: a recon tool never
	// throws away work it already did.
	if err := c.write(all, from, append(forms, junkRows...)); err != nil {
		return types.RunMeta{Status: types.StatusError, Error: err.Error()}, err
	}
	if ctx.Err() != nil {
		return types.RunMeta{Status: types.StatusCancelled}, ctx.Err()
	}

	status := map[string]any{}
	var failed, capped []string
	for i, s := range c.sources {
		r := results[i]
		row := map[string]any{"asked": c.askedOf(s, domain, apexRun), "count": r.count, "pages": r.pages, "seconds": float64(r.took.Milliseconds()/100) / 10,
			// read = kept + duplicates + junk + outside + over_cap
			"read": r.read, "kept": r.kept, "duplicates": r.repeats, "junk": r.junk, "outside": r.outside}
		if over := r.count - r.kept - r.repeats; over > 0 {
			row["over_cap"] = over // past -urls-max
		}
		if what, flags := c.unfiltered(s); what != "" {
			row["unfiltered"], row["unfiltered_by"] = what, flags
		}
		if len(r.out) > 0 {
			row["left_out"] = r.out
		}
		if r.noStatus > 0 {
			row["no_status"], row["no_status_by"] = r.noStatus, strings.Join(c.opts.Filters.flagsFor(byStatus), ", ")
		}
		if r.noType > 0 {
			row["no_type"], row["no_type_by"] = r.noType, strings.Join(c.opts.Filters.flagsFor(byMime), ", ")
		}
		if by := c.byArchive(s); by != "" {
			row["filtered_by_archive"] = by
		}
		if r.tries > 0 {
			row["requests"] = r.tries
		}
		if r.retried > 0 {
			row["retried"] = r.retried
			row["waited_seconds"] = float64(r.waited.Milliseconds()/100) / 10
		}
		if r.err != nil {
			row["error"] = shorten(r.err.Error())
			failed = append(failed, s.name)
			if r.count > 0 {
				// What it gave before it failed is in the set; the rest is not.
				row["partial"] = true
			}
		}
		if r.capped {
			row["capped"] = true
			capped = append(capped, s.name)
		}
		status[s.name] = row
	}
	tmpl, assets := templates(all)
	nAssets := 0
	for _, t := range assets {
		nAssets += t.count
	}
	payload := map[string]any{"domain": domain, "count": len(all), "templates": len(tmpl), "assets": nAssets, "sources": status}
	if len(capped) > 0 {
		sort.Strings(capped)
		payload["capped"] = capped
	}
	if dropped > 0 {
		payload["truncated"] = dropped
	}
	if len(byReason) > 0 {
		payload["junk"] = byReason
	}
	if c.opts.Out != "" {
		payload["file"] = c.opts.Out
	}
	meta := types.RunMeta{Status: types.StatusOK, EmitCount: 1}
	if len(failed) > 0 {
		sort.Strings(failed)
		payload["warning"] = "failed: " + strings.Join(failed, ", ")
		// A refused archive may hold URLs the others lack.
		payload["degraded"] = true
		meta.Status = types.StatusDegraded
	}
	raw, _ := json.Marshal(payload)
	if err := emit(types.Observation{
		Collector: Name, Source: "archives", Kind: "urls", Payload: raw, Confidence: 0.7, ObservedAt: time.Now().UTC(),
	}); err != nil {
		return meta, err
	}
	// Pages first; the static assets an archive holds are listed after
	// them, as hints only: an image or a font is never worth a request.
	for i, t := range append(rank(tmpl), rank(assets)...) {
		if i >= maxEmit {
			break
		}
		row := map[string]any{"url": t.example, "via": "archive", "count": t.count}
		if t.count > 1 {
			row["template"] = t.key
		}
		if t.asset {
			row["asset"] = true
		}
		raw, _ := json.Marshal(row)
		if err := emit(types.Observation{
			Collector: Name, Source: "archives", Kind: "url", Payload: raw, Confidence: 0.6, ObservedAt: time.Now().UTC(),
		}); err != nil {
			return meta, err
		}
		meta.EmitCount++
		if !t.asset && len(meta.NextHints) < maxHints && webextract.Hintable(t.example) {
			meta.NextHints = append(meta.NextHints, types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": t.example, types.ViaKey: types.ViaArchive}})
		}
	}
	return meta, nil
}

// askedOf says what the archive was asked for: the host pattern of a CDX
// archive, OTX's indicator, urlscan.io's search.
func (c *Collector) askedOf(s source, domain string, apex bool) string {
	switch s.name {
	case "otx":
		category, name := otxTarget(domain, apex)
		return category + " " + name
	case "urlscan":
		return urlscanQuery(domain, c.opts.Filters)
	}
	g := &getter{apex: apex}
	return g.pattern(domain)
}

// clean keeps http(s) URLs on domain (and its subdomains, unless apex),
// normalized.
func clean(raw, domain string, apex bool) (string, bool) {
	u, _, ok := cleanWhy(raw, domain, apex)
	return u, ok
}

// cleanWhy is clean that also says, for a URL on the domain that was left
// out as junk, why (webextract.Junk*).
func cleanWhy(raw, domain string, apex bool) (u, junk string, ok bool) {
	raw = strings.TrimSpace(raw)
	if l := strings.ToLower(raw[:min(len(raw), 8)]); !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
		return "", "", false
	}
	u, err := normalize.URL(raw)
	if err != nil {
		return "", "", false
	}
	if !hostOn(normalize.HostFromURL(u), domain, apex) {
		return "", "", false
	}
	if why := webextract.JunkReason(u); why != "" {
		return "", why, false
	}
	return u, "", true
}

// hostOn: www. is the domain itself, as the Wayback Machine's index has it
// (asked for example.com/*, it gives www.example.com's captures too).
func hostOn(host, domain string, apex bool) bool {
	return host == domain || host == "www."+domain || (!apex && strings.HasSuffix(host, "."+domain))
}

// onDomain is hostOn for a URL as an archive gave it.
func onDomain(raw, domain string, apex bool) bool {
	u, err := url.Parse(raw)
	return err == nil && hostOn(strings.ToLower(u.Hostname()), domain, apex)
}

// firstPerPath keeps the first of each host and path in urls, which are sorted.
func firstPerPath(urls []string) []string {
	f := newOutFilter(nil, true)
	out := urls[:0]
	for _, u := range urls {
		if !f.repeat(u) {
			out = append(out, u)
		}
	}
	return out
}

type template struct {
	key, example string
	count        int
	score        int
	asset        bool // a static file: listed, never requested
}

// templates groups URLs that differ only by an ID or a value: pages, and
// the static assets apart.
func templates(urls []string) (pages, assets []template) {
	idx := map[string]int{}
	var out []template
	for _, u := range urls {
		k := webextract.Template(u)
		if i, ok := idx[k]; ok {
			out[i].count++
			continue
		}
		idx[k] = len(out)
		out = append(out, template{key: k, example: u, count: 1, score: score(u), asset: static(u)})
	}
	for _, t := range out {
		if t.asset {
			assets = append(assets, t)
		} else {
			pages = append(pages, t)
		}
	}
	return pages, assets
}

// mediaHosts are the words in a hostname that say it serves files, not
// pages: an archive's URLs on such a host are images and the like.
var mediaHosts = map[string]bool{
	"img": true, "image": true, "images": true, "photo": true, "photos": true, "static": true,
	"assets": true, "media": true, "font": true, "fonts": true, "cdn": true, "thumb": true,
	"thumbs": true, "thumbnails": true, "avatar": true, "avatars": true,
}

// mediaExt are the extensions of files that are never a route, where they
// end a segment that is not the last (an image served under a variant
// path: /x_original.png/<hash>).
var mediaExt = []string{
	".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp", ".avif",
	".woff", ".woff2", ".ttf", ".otf", ".eot", ".css", ".mp4", ".webm", ".mp3", ".ogg",
}

// static says whether an archived URL is a file no route sits behind: an
// asset by its extension, one whose extension sits on an earlier path
// segment, one an archive cut short of its extension (a segment ending in
// a bare dot), or any URL on a host whose name says it serves media.
func static(raw string) bool {
	if webextract.ClassifyURL(raw) == "asset" {
		return true
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	segs := strings.Split(strings.ToLower(u.Path), "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if i == len(segs)-1 && strings.HasSuffix(seg, ".") {
			return true
		}
		for _, ext := range mediaExt {
			if i < len(segs)-1 && strings.HasSuffix(seg, ext) {
				return true
			}
		}
	}
	// A media-named host (img.*, cdn-photos.*) mostly serves files, but a
	// page or an API on it (/login, /api/users, ?q=…) is a route and is
	// asked; only a URL ending in an opaque id (a hash, a numbered variant)
	// with no extension is taken for an asset.
	if u.RawQuery == "" && webextract.ClassifyURL(raw) != "api" && mediaHost(u.Hostname()) && opaqueID(lastSeg(u.Path)) {
		return true
	}
	return false
}

// mediaHost says a hostname's first label names a file store (img, cdn,
// media, cdn-photos).
func mediaHost(host string) bool {
	first, _, _ := strings.Cut(strings.ToLower(host), ".")
	for _, word := range strings.Split(first, "-") {
		if mediaHosts[word] {
			return true
		}
	}
	return false
}

func lastSeg(p string) string {
	p = strings.Trim(p, "/")
	if i := strings.LastIndex(p, "/"); i >= 0 {
		return p[i+1:]
	}
	return p
}

// opaqueID is a path segment that names nothing a reader would type: eight
// or more characters of hex digits, digits, dashes and underscores, with a
// digit among them (a UUID, a content hash, an image variant id). A word
// like "login" or "dashboard" is not one.
func opaqueID(seg string) bool {
	if len(seg) < 8 {
		return false
	}
	digit := false
	for _, r := range seg {
		switch {
		case r >= '0' && r <= '9':
			digit = true
		case r >= 'a' && r <= 'f', r == '-', r == '_':
		default:
			return false
		}
	}
	return digit
}

// score ranks what is worth a look: parameters, APIs and server-side
// pages before plain pages.
func score(u string) int {
	s := 0
	if strings.Contains(u, "?") {
		s += 2
	}
	if webextract.ClassifyURL(u) == "api" {
		s += 2
	}
	p := strings.ToLower(strings.SplitN(u, "?", 2)[0])
	for _, ext := range []string{".php", ".asp", ".aspx", ".jsp", ".do", ".action", ".cgi", ".json", ".xml"} {
		if strings.HasSuffix(p, ext) {
			s++
			break
		}
	}
	return s
}

func rank(ts []template) []template {
	out := append([]template(nil), ts...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].score != out[j].score {
			return out[i].score > out[j].score
		}
		if out[i].count != out[j].count {
			return out[i].count > out[j].count
		}
		return out[i].key < out[j].key
	})
	return out
}

// write appends urls to the -urls file, each with its source when asked: the
// URL, the archive, the time of the capture, the junk class, its reason and
// the URL as the archive gave it when that differs, separated by tabs. The other strings of a URL (AsGiven) and the URLs left out as junk (KeepJunk) follow.
func (c *Collector) write(urls []string, from map[string]Row, junk []Row) error {
	if c.opts.Out == "" || len(urls)+len(junk) == 0 {
		return nil
	}
	c.outMu.Lock()
	defer c.outMu.Unlock()
	f, err := os.OpenFile(c.opts.Out, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	line := func(r Row) error {
		fields := []string{r.URL}
		if c.opts.OutFrom {
			fields = append(fields, r.Source, r.Archived, r.Junk, r.Reason, r.RawURL)
		}
		_, err := w.WriteString(strings.Join(fields, "\t") + "\n")
		return err
	}
	for _, u := range urls {
		r := from[u]
		r.URL = u
		if err = line(r); err != nil {
			break
		}
	}
	if err == nil {
		for _, r := range junk {
			if err = line(r); err != nil {
				break
			}
		}
	}
	if err == nil {
		err = w.Flush()
	}
	if err != nil {
		return errors.Join(err, f.Close())
	}
	return f.Close()
}

// emitRow gives a row to the run's callback.
func (c *Collector) emitRow(r Row) {
	switch {
	case c.opts.OnRow != nil:
		c.opts.OnRow(r)
	case c.opts.OnURL != nil:
		c.opts.OnURL(r.URL, r.Source)
	}
}

// Classes of URLs that look like noise, by the rule that found them.
var junkClasses = map[string]string{
	webextract.JunkPayload:     "scanner-payload",
	webextract.JunkScanner:     "scanner-probe",
	webextract.JunkListing:     "listing-sort",
	webextract.JunkPlaceholder: "placeholder",
	webextract.JunkDot:         "dot-segment",
	webextract.JunkMalformed:   "malformed",
	webextract.JunkSentence:    "cut-link",
	webextract.JunkNotURL:      "not-url",
	webextract.JunkTemplate:    "fuzzing",
	webextract.JunkGlued:       "glued-url",
}

// JunkClasses are the values of a row's junk, besides "asset".
func JunkClasses() []string {
	out := make([]string, 0, len(junkClasses))
	for _, c := range junkClasses {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

func junkClass(reason string) string {
	if c, ok := junkClasses[reason]; ok {
		return c
	}
	return "junk"
}

// assetReason is why a static file is labelled: no route sits behind it.
const assetReason = "static file (by extension or media host): no route sits behind it"

// label is the class and reason a row carries: the junk rule that fired, or
// "asset" for a static file; "" for a URL that looks like a page or an API.
func label(junk, normalized string) (class, reason string) {
	switch {
	case junk != "":
		return junkClass(junk), junk
	case normalized != "" && static(normalized):
		return "asset", assetReason
	}
	return "", ""
}

func shorten(s string) string {
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// Held says what a workspace's graph keeps of the archived URLs a run read:
// one example of each URL shape (up to maxEmit per domain), not every URL.
// It is "" when the graph holds them all or the run read no archive. listed
// says the workspace also keeps the list of them all (ArchivePath).
func Held(obs []types.StoredObservation, listed bool) string {
	examples, total := 0, 0
	for _, o := range obs {
		if o.Collector != Name {
			continue
		}
		switch o.Kind {
		case "url":
			examples++
		case "urls":
			var p struct {
				Count int `json:"count"`
			}
			if json.Unmarshal(o.Payload, &p) == nil {
				total += p.Count
			}
		}
	}
	if total <= examples {
		return ""
	}
	if listed {
		return fmt.Sprintf("the graph holds %d template examples of the %d archived URLs the run read (one URL stands for every URL of its shape): query lists the graph's rows, `azhaq export -format urls -coverage all` all of them", examples, total)
	}
	return fmt.Sprintf("the workspace holds %d template examples of the %d archived URLs the run read, and no list of the rest (it was made by an older azhaq); `azhaq urls -o FILE` writes them all", examples, total)
}
