package pathscol

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/lilsadfoqs/azhaq/internal/guard"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/crawlscope"
	"github.com/lilsadfoqs/azhaq/internal/detect"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/httprow"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/statechange"
	"github.com/lilsadfoqs/azhaq/internal/webextract"
	"github.com/lilsadfoqs/azhaq/types"
)

const Name = "azhaq-paths"

// SweepKind is the observation that says what became of the checks of an origin's sweep.
const SweepKind = "sweep"

// GuardKind is the observation that says what the wildcard guard did in a sweep: its controls and the answers it dropped.
const GuardKind = "guard"

const parallel = 6

// sweepParallel is how many checks of a sweep are in flight: 25 beside the
// host's other requests, as nuclei keeps 25 templates asking; -host-parallel
// when it is given, for both; 6 when -delay asks for slower or a session is
// watched, since the checks in flight when a session ends are sent after it.
// At the host's 10, a sweep of 1,900 checks was most of a run's time (#972).
func sweepParallel() int {
	switch {
	case slowSweep():
		return parallel
	case fetch.SweepParallel > 0:
		return max(parallel, fetch.SweepParallel)
	}
	return max(parallel, fetch.HostParallel)
}

func slowSweep() bool { return fetch.Delay > 0 || fetch.Guarded() }

// DefaultWordlist is a short recon list, not an exploit pack.
var DefaultWordlist = []string{
	"robots.txt",
	"sitemap.xml",
	"sitemap_index.xml",
	".well-known/security.txt",
	".well-known/openid-configuration",
	"login",
	"admin",
	"dashboard",
	"register",
	"signup",
	"api",
	"api/v1",
	"api/status",
	"rest",
	"graphql",
	"graphiql",
	"api/graphql",
	"v1/graphql",
	"gql",
	"playground",
	"swagger",
	"swagger.json",
	"swagger.yaml",
	"openapi.json",
	"openapi.yaml",
	"api-docs",
	"v2/api-docs",
	"v3/api-docs",
	"swagger/v1/swagger.json",
	"api/swagger.json",
	"api/openapi.json",
	"v3/api-docs.yaml",
	"swagger/v2/swagger.json",
	"swagger/doc.json",
	"api-json",
	"documentation/json",
	"api/schema",
	"apispec_1.json",
	"api-docs/v1/swagger.json",
	"docs/api-docs.json",
	"api/v1/openapi.json",
	"api/v1/swagger.json",
	"swagger-ui.html",
	"swagger-ui/index.html",
	"redoc",
	"docs",
	"health",
	"internal",
	"backup",
	".git/HEAD",
	"favicon.ico",
}

type Collector struct {
	Client   *http.Client
	Wordlist []string
	// Known, set by -known-files, makes the sweep ask only the files it
	// names (robots.txt, sitemaps), read every entry of them, and not sweep
	// under API bases.
	Known bool
	// ProductChecks makes a root sweep also ask the paths the detection
	// templates ask (ProductWords), only to name the product: their
	// answers are matched, not mapped.
	ProductChecks bool
	// ExposureChecks makes a root sweep also ask the paths of the exposure
	// pack (ExposureWords): a file is a hit only when its template's own
	// words or patterns hold for the answer.
	ExposureChecks bool
	probed         sync.Map // scheme://host (or scheme://host/api/v2/) → the URL whose task sweeps it; one sweep each
	planned        sync.Map // the same, claimed while no workspace is bound: a plan's, or a run's with none
	baseCount      sync.Map // scheme://host → API bases swept
}

func New(client *http.Client) *Collector {
	return &Collector{Client: fetch.Client(client), Wordlist: DefaultWordlist, ProductChecks: true, ExposureChecks: true}
}

func Register(cat *catalog.Catalog, client *http.Client) {
	cat.MustRegister(New(client))
}

func (c *Collector) Name() string { return Name }

// Info: this collector sends requests to the target.
func (c *Collector) Info() catalog.Info {
	return catalog.Info{Kind: catalog.Touch, After: "azhaq-http", Stage: true}
}

func (c *Collector) Inputs() []types.SeedType { return []types.SeedType{types.TypeURL} }

func (c *Collector) Outputs() []string { return []string{"url"} }

// Skip declines every URL on an origin but the one whose task sweeps it
// (the first one asked, in this process or before azhaq resume), and the
// first one under each API base it has not swept.
func (c *Collector) Skip(seed types.Seed) bool {
	raw, err := normalize.URL(seed.Keys["url"])
	if err != nil {
		return false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	origin := u.Scheme + "://" + u.Host
	if c.owner(origin, raw) == raw {
		return false
	}
	if c.Known {
		return true
	}
	b := apiBase(u.Path)
	// The root sweep asks /api/swagger.json and /api/openapi.json.
	return b == "" || b == "/api/" || c.owner(origin+b, raw) != raw
}

// specWords are where an API's description sits under its base
// (/identity/api/v2/openapi.json): servers that mount several APIs serve
// each one's there, not at the site's root.
var specWords = []string{"openapi.json", "openapi.yaml", "swagger.json", "swagger.yaml", "api-docs", "v3/api-docs",
	"v2/api-docs", "v3/api-docs/swagger-config", "swagger-resources", "swagger/v1/swagger.json"}

// maxBases bounds the API bases swept per origin.
const maxBases = 8

// BaseGuesses is how many guesses of an API description the sweep of one API
// base asks, and the most bases it sweeps on an origin: what the pages' API
// prefixes can add to the sweep of the root.
func BaseGuesses() (perBase, bases int) { return len(specWords), maxBases }

var versionSeg = lazyre.New(`^v\d+(\.\d+)?$`)

// apiBase is the base of the API a path is under (/api/, /api/v2/,
// /identity/api/v2/), or "" for a path under none, or under the root.
func apiBase(p string) string {
	segs := strings.Split(strings.Trim(p, "/"), "/")
	end := -1
	for i, seg := range segs[:min(len(segs), 5)] {
		low := strings.ToLower(seg)
		switch {
		case low == "api" || low == "rest" || low == "apis":
			end = i
		case versionSeg.MatchString(low) && (end == i-1 || i == 0):
			end = i
		}
	}
	if end < 0 {
		return ""
	}
	return "/" + strings.Join(segs[:end+1], "/") + "/"
}

// bases counts the API bases of origin swept so far, this one included.
func (c *Collector) bases(origin string) int {
	v, _ := c.baseCount.LoadOrStore(origin, new(atomic.Int32))
	return int(v.(*atomic.Int32).Add(1))
}

// owner is the URL whose task sweeps origin, claiming it for raw when
// nobody has.
//
// A claim made while none is bound (azhaq plan, or the estimate a run makes
// before it sends) is not the run's: it stays apart, so that the run's first
// claim lands in its workspace and a resume gives the sweep to the same task.
func (c *Collector) owner(origin, raw string) string {
	if catalog.Claim == nil {
		v, _ := c.planned.LoadOrStore(origin, raw)
		return v.(string)
	}
	if v, ok := c.probed.Load(origin); ok {
		return v.(string)
	}
	v, _ := c.probed.LoadOrStore(origin, catalog.Claim(Name+" "+origin, raw))
	return v.(string)
}

func (c *Collector) Run(ctx context.Context, seed types.Seed, emit func(types.Observation) error) (types.RunMeta, error) {
	raw, err := normalize.URL(seed.Keys["url"])
	if err != nil {
		return types.RunMeta{Status: types.StatusError, Error: err.Error()}, err
	}
	base, err := url.Parse(raw)
	if err != nil {
		return types.RunMeta{Status: types.StatusError, Error: err.Error()}, err
	}
	prefix := probePrefix(base.Path)
	origin := base.Scheme + "://" + base.Host
	var list []string
	var only map[string]bool // the root sweep's words asked only to name a product
	var exposure []string    // the root sweep's words of the exposure pack, in the order they are asked
	exposed := map[string]bool{}
	root := false // the sweep of the origin's built-in checks, not of an API base
	switch b := apiBase(base.Path); {
	case c.owner(origin, raw) == raw:
		root = true
		list = c.Wordlist
		if len(list) == 0 {
			list = DefaultWordlist
		}
		if c.ExposureChecks {
			for _, w := range ExposureWords() {
				if !slices.Contains(list, w) {
					exposure = append(exposure, w)
					exposed[w] = true
				}
			}
		}
		if c.ProductChecks {
			only = map[string]bool{}
			for _, w := range ProductWords() {
				if !slices.Contains(list, w) {
					only[w] = true
				}
			}
		}
	case !c.Known && b != "" && b != "/api/" && c.owner(origin+b, raw) == raw && c.bases(origin) <= maxBases:
		// The root sweep asks /api/swagger.json and /api/openapi.json.
		prefix, list = b, specWords
	default:
		return types.RunMeta{Status: types.StatusOK}, nil
	}
	if !root {
		ctx = egress.WithoutSweepShare(ctx) // the guesses under a base are not the root sweep
	}
	meta := types.RunMeta{Status: types.StatusOK}
	var mu sync.Mutex
	sem := make(chan struct{}, sweepParallel())
	client := c.sweepClient(cap(sem))
	sweep := ctx // the checks' own requests: the guard's controls are the host's other requests
	if !slowSweep() {
		sweep = fetch.InSweep(ctx)
	}
	defer func() {
		if client != c.Client {
			client.CloseIdleConnections() // the sweep's own pool, not the run's
		}
	}()
	var wg sync.WaitGroup
	var skipped atomic.Int32
	// What became of each check of the sweep: asked, answered by a request
	// sent before, or refused by the run's limits (and why).
	var sent, answered, products, exposureSent atomic.Int32
	refused := map[string]int{}
	exposureRefused := map[string]int{}
	dropped := map[string]int{} // answers the guard judged to say nothing of their path, by reason
	g := &wildcard{origin: origin}
	tally := func(cached bool, err error) {
		switch {
		case err == nil || !stoppedBefore(err):
			if cached {
				answered.Add(1)
			} else {
				sent.Add(1)
			}
		case errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
		default:
			mu.Lock()
			refused[refusal(err)]++
			mu.Unlock()
		}
	}
	// probe asks one location and emits what it finds; it says whether the
	// answer was an API description.
	probe := func(target, path string) bool {
		purpose := ledger.PurposePathChecks
		switch {
		case only[path]:
			purpose = ledger.PurposeProductChecks
		case exposed[path]:
			purpose = ledger.PurposeExposure
		case isDescLoc(path) || isGraphQLLoc(path):
			purpose = ledger.PurposeDescriptions
		}
		res, cached, err := fetch.Do(ledger.WithPurpose(sweep, purpose), client, target)
		switch {
		case exposed[path]:
			// The pack has its own count: not a path check, and a refusal is named.
			switch {
			case err == nil:
				if !cached {
					exposureSent.Add(1)
				}
			case !stoppedBefore(err) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded):
			default:
				mu.Lock()
				exposureRefused[refusal(err)]++
				mu.Unlock()
			}
			if err == nil && root {
				c.exposureHit(ctx, client, g, path, target, raw, res, &mu, dropped, &meta, emit)
			}
			return false
		case only[path]:
			if err == nil && !cached {
				products.Add(1) // not a path check: the sweep's record counts them apart
			}
		default:
			tally(cached, err)
		}
		wanted := err == nil && (interesting(res.Status) || isGraphQLLoc(path) && refusesGET(res.Status))
		if err == nil && root && c.ProductChecks {
			if rows := detect.Rows(detect.Match(answer("/"+path, res))); len(rows) > 0 {
				// A host that answers every path the same way names no product by it: the guard's
				// reference, shared with the path checks, judges the answer before it is a name.
				if why := g.drop(ctx, client, res); why != "" {
					if only[path] || !wanted { // a path check's own drop counts the rest
						mu.Lock()
						dropped[ProductDrop(why)]++
						mu.Unlock()
					}
					rows = nil
				}
				if len(rows) > 0 {
					httprow.MarkViaProxy(rows, answer("/"+path, res).Header, func(h http.Header) []map[string]string {
						a := answer("/"+path, res)
						a.Header = h
						return detect.Rows(detect.Match(a))
					})
					payload, _ := json.Marshal(map[string]any{"url": raw, "path": "/" + path, "status": res.Status, "detected": rows})
					mu.Lock()
					if emit(types.Observation{Collector: Name, Source: raw, Kind: DetectedKind, Payload: payload, Confidence: 0.9, ObservedAt: time.Now().UTC(), Keep: g.settled(ctx, client, res)}) == nil {
						meta.EmitCount++
					}
					mu.Unlock()
				}
			}
		}
		if only[path] {
			return false // asked to name a product, not a page of the map
		}
		if !wanted {
			return false
		}
		if why := g.drop(ctx, client, res); why != "" {
			mu.Lock()
			dropped[why]++
			mu.Unlock()
			return false
		}
		known := isDescLoc(path) && res.Status < 400 && describes(res.Body) || isGraphQLLoc(path)
		reqURL := target
		if n, err := normalize.URL(target); err == nil {
			reqURL = n
		}
		final := res.URL
		if n, err := normalize.URL(res.URL); err == nil {
			final = n
		}
		row := map[string]any{
			"url":       reqURL,
			"via":       "paths",
			"status":    res.Status,
			"path":      "/" + path,
			"final_url": final,
			"hops":      res.Hops,
		}
		if pc := fetch.PrefixControl(ctx, client, res); pc != nil {
			row["prefix_catchall"] = pc // also the answer of a name under its path: listed, labelled
		}
		own := res.Own() // the row is the answer of this URL; a redirect's target is its own row
		fetch.AddEvidence(row, own, 0)
		// What the answer holds, for the path checks' judgement: nothing is asked again.
		var ct string
		if res.Header != nil {
			ct = res.Header.Get("Content-Type")
			if loc := res.Header.Get("Location"); loc != "" {
				row["answer_location"] = loc
			}
		}
		for k, v := range proof.Fields("/"+path, ct, own.Body) {
			row[k] = v
		}
		if proof.Wants("/" + path) {
			// What the answer differs from, for the path checks: the guard asked it.
			if made := fetch.Compared(ctx, client, res); made != nil {
				row["answer_control"] = made
			}
		}
		if known {
			row[types.ExposedByKey] = raw
		}
		payload, _ := json.Marshal(row)
		named := c.namedBy(reqURL, own)
		// Judged by every control, the answer is kept when a limit stops the task: a
		// resume does not ask it again, and the rows are there for the map.
		keep := g.settled(ctx, client, res)
		mu.Lock()
		defer mu.Unlock()
		if err := emit(types.Observation{
			Collector:  Name,
			Source:     raw,
			Kind:       "url",
			Payload:    payload,
			Confidence: 0.75,
			ObservedAt: time.Now().UTC(),
			Keep:       keep,
		}); err != nil {
			return false
		}
		meta.EmitCount++
		if named != nil {
			// The page the guard kept, read by the rules a page of azhaq-http gets: no request.
			np, _ := json.Marshal(named)
			if emit(types.Observation{Collector: Name, Source: raw, Kind: DetectedKind, Payload: np, Confidence: 0.9, ObservedAt: time.Now().UTC(), Keep: keep}) == nil {
				meta.EmitCount++
			}
		}
		if res.Status == 200 && (strings.HasSuffix(path, "sitemap.xml") || path == "sitemap_index.xml") {
			for _, loc := range sitemapLocs(res.Body, c.Known) {
				c.hintURL(raw, loc, &meta, emit)
			}
		}
		if path == "robots.txt" && res.Status == 200 {
			refs, skipped := robotsRefs(res.Body, base, c.Known)
			for _, loc := range refs {
				c.hintURL(raw, loc, &meta, emit)
			}
			for _, x := range skipped {
				rej := webextract.RejectedObs(Name, target, x, webextract.ReasonWildcard, "robots", "")
				rej.Keep = keep
				if emit(rej) == nil {
					meta.EmitCount++
				}
			}
		}
		for _, u := range []string{reqURL, final} {
			if u == "" || !webextract.Hintable(u) {
				continue
			}
			low := strings.ToLower(u)
			if strings.HasSuffix(low, ".txt") || strings.HasSuffix(low, ".xml") || strings.HasSuffix(low, ".ico") {
				continue
			}
			keys := map[string]string{"url": u}
			if known {
				// A guess about the origin itself: read at any -depth.
				keys[types.KnownLocationKey], keys[types.ExposedByKey] = "1", raw
			}
			hint := types.Seed{Type: types.TypeURL, Keys: keys}
			// A description is handed over at once: under a budget the task may
			// end refused, and its hints are lost with it.
			if known && isDescLoc(path) && catalog.Hint(ctx, hint) {
				continue
			}
			meta.NextHints = append(meta.NextHints, hint)
		}
		return isDescLoc(path) && res.Status < 400 && describes(res.Body)
	}
	locs, descs := sweepWords(list)
	targetOf := func(path string) string {
		return locationOf(base, prefix, path)
	}
	planned := 0 // the checks of the sweep: its own URL is the page, not one of them
	for _, path := range append(slices.Clone(locs), descs...) {
		if targetOf(path) != raw {
			planned++
		}
	}
	if egress.MaxRequests() > 0 && planned > 0 {
		// Under a cap the checks in flight can spend what is left before the first
		// answer asks for its controls, and no answer is then judged, or kept.
		g.calibrate(ctx, client)
	}
	var descWG sync.WaitGroup // the guesses of a description: one at a time, they stop at the first found
	if len(descs) > 0 {
		descWG.Add(1)
		go func() {
			defer guard.Recover(ctx)
			defer descWG.Done()
			for _, path := range descs {
				target := targetOf(path)
				if target == raw || ctx.Err() != nil {
					continue
				}
				if fetch.Described(origin) {
					skipped.Add(1)
					continue
				}
				select {
				case <-ctx.Done():
					return
				case sem <- struct{}{}:
				}
				found := probe(target, path)
				<-sem
				if found {
					fetch.MarkDescribed(origin)
				}
			}
		}()
	}
	// The path checks first, then the product checks: a limit on guesses
	// (-host-guesses) is spent on the map before the product's name. A
	// worker takes the next path as it frees, so a sweep of 1,300 checks is
	// not 1,300 goroutines, each growing its own stack.
	ask := func(paths []string) {
		var next atomic.Int32
		for range min(len(paths), cap(sem)) {
			wg.Add(1)
			go func() {
				defer guard.Recover(ctx)
				defer wg.Done()
				for ctx.Err() == nil {
					i := int(next.Add(1)) - 1
					if i >= len(paths) {
						return
					}
					target := targetOf(paths[i])
					if target == raw {
						continue
					}
					select {
					case <-ctx.Done():
						return
					case sem <- struct{}{}:
					}
					func() {
						defer func() { <-sem }()
						probe(target, paths[i])
					}()
				}
			}()
		}
	}
	if egress.MaxRequests() > 0 {
		// The guesses of a description come before the other checks: they stop
		// at the first found, and a budget is not spent before they are asked.
		descWG.Wait()
	}
	ask(locs)
	wg.Wait()
	if egress.MaxRequests() > 0 || egress.HostGuesses() > 0 {
		// A limit is spent on the map first. With none, the 26 guesses of a
		// description go on beside the rest: waited for, they were 26 round
		// trips in which the sweep asked nothing else (#972).
		descWG.Wait()
	}
	// The pack before the product checks: a file that holds a secret says
	// more than a product's name, and a capped run spends its requests on it.
	if len(exposure) > 0 {
		ask(exposure)
		wg.Wait()
	}
	if len(only) > 0 {
		ask(slices.Sorted(maps.Keys(only)))
		wg.Wait()
	}
	descWG.Wait()
	if n := skipped.Load(); n > 0 {
		payload, _ := json.Marshal(map[string]any{"skipped_checks": n, "origin": origin})
		if err := emit(types.Observation{Collector: Name, Source: raw, Kind: "note", Payload: payload, Confidence: 1, ObservedAt: time.Now().UTC()}); err == nil {
			meta.EmitCount++
		}
	}
	mu.Lock()
	if n := g.sent.Load(); len(dropped) > 0 || n > 0 {
		// What the guard did: the control requests it sent, and each answer it dropped, by reason.
		// Counts only, so it is kept when a limit stops the task; a resume's row replaces it.
		payload, _ := json.Marshal(map[string]any{"origin": origin, "controls": n, "dropped": dropped})
		if err := emit(types.Observation{Collector: Name, Source: raw, Kind: GuardKind, Payload: payload, Confidence: 1, ObservedAt: time.Now().UTC(), Keep: true}); err == nil {
			meta.EmitCount++
		}
	}
	mu.Unlock()
	if root {
		// What became of each check of the origin's sweep: the summary's path_checks.
		done := map[string]any{"origin": origin, "planned": planned, "sent": sent.Load(), "answered": answered.Load(), "described": skipped.Load()}
		if len(only) > 0 {
			done["product_checks"] = map[string]any{"listed": len(only), "sent": products.Load()}
		}
		if len(exposure) > 0 {
			pack := map[string]any{"listed": len(exposure), "sent": exposureSent.Load()}
			if len(exposureRefused) > 0 {
				pack["refused"] = exposureRefused
			}
			done["exposure_checks"] = pack
		}
		if len(refused) > 0 {
			done["refused"] = refused
		}
		payload, _ := json.Marshal(done)
		// Written at once: a limit that stops the task leaves how far the sweep got
		// (the checks refused are in refused), and a resume's own record replaces it.
		if err := emit(types.Observation{Collector: Name, Source: raw, Kind: SweepKind, Payload: payload, Confidence: 1, ObservedAt: time.Now().UTC(), Keep: true}); err == nil {
			meta.EmitCount++
		}
	}
	return meta, ctx.Err()
}

// sweepClient is the client a sweep asks with: it keeps a connection for
// each check in flight, as -dirs does. The default keeps two idle, and a
// sweep of 1,300 checks opened a connection (on https, a handshake) for
// most of them (#505). A client that is not the run's own (a test's) is
// used as it is.
func (c *Collector) sweepClient(n int) *http.Client {
	if c.Client == nil {
		return nil // fetch makes the run's own
	}
	return egress.Tweak(c.Client, func(tr *http.Transport) {
		tr.MaxIdleConnsPerHost = max(n, 2)
		tr.MaxIdleConns = 2 * max(n, 2)
	})
}

// refusal is why a request was refused, without the URL the error wraps.
func refusal(err error) string {
	var d *neterr.Denied
	var k *neterr.Killed
	switch {
	case errors.As(err, &d):
		return strings.TrimPrefix(d.Error(), "not requested: ")
	case errors.As(err, &k):
		return k.Error()
	case errors.Is(err, neterr.ErrGuessCap):
		return "-host-guesses reached for this host"
	case errors.Is(err, neterr.ErrSweepShare):
		return "the sweep's share of the request budget is spent"
	case errors.Is(err, neterr.ErrBudget):
		return "the request budget is spent"
	case errors.Is(err, neterr.ErrOutOfTargetPort):
		return neterr.OutOfTargetPortReason
	case errors.Is(err, neterr.ErrOutOfPort):
		return neterr.OutOfPortReason
	case errors.Is(err, neterr.ErrOutOfScope):
		return "outside the scope"
	case errors.Is(err, neterr.ErrNotRepeated):
		return "sent before the run was killed, and not sent again"
	case errors.Is(err, neterr.ErrOriginDown):
		return "the origin stopped answering"
	}
	return err.Error()
}

// stoppedBefore says a request was refused before it left: the scope, a
// -deny-path rule, the budget, the kill file or an origin that stopped
// answering, or the run was interrupted.
func stoppedBefore(err error) bool {
	return errors.Is(err, neterr.ErrDenied) || errors.Is(err, neterr.ErrOutOfScope) || errors.Is(err, neterr.ErrBudget) ||
		errors.Is(err, neterr.ErrNotRepeated) || errors.Is(err, neterr.ErrOriginDown) ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

// sweepWords splits a wordlist into the locations asked in any order and the
// guesses of an API description, which go one at a time, likeliest first.
func sweepWords(list []string) (locs, descs []string) {
	for _, path := range list {
		path = strings.TrimPrefix(path, "/")
		if path == "" {
			continue
		}
		if isDescLoc(path) {
			descs = append(descs, path)
		} else {
			locs = append(locs, path)
		}
	}
	slices.SortStableFunc(descs, func(a, b string) int { return descRank(a) - descRank(b) })
	return locs, descs
}

// HeldWords is how many words of list name a state change by their own path
// or query: the run holds those GETs back unless -send-state-changing is given.
func HeldWords(list []string) int {
	n := 0
	for _, w := range list {
		if w = strings.TrimPrefix(w, "/"); w == "" {
			continue
		}
		if word, _ := statechange.OfTarget("/" + w); word != "" {
			n++
		}
	}
	return n
}

// locationOf is the URL a word of the sweep asks, under prefix.
func locationOf(base *url.URL, prefix, path string) string {
	target := base.Scheme + "://" + base.Host + prefix + path
	if u, err := normalize.URL(target); err == nil {
		target = u
	}
	return target
}

// Sweep is what the sweep of the origin of raw asks of list, as URLs: the
// locations every sweep asks, and the guesses of an API description, which
// stop at the first that is one. The URL itself is not among them.
func Sweep(raw string, list []string) (locs, descs []string) {
	raw, err := normalize.URL(raw)
	if err != nil {
		return nil, nil
	}
	base, err := url.Parse(raw)
	if err != nil {
		return nil, nil
	}
	words, guesses := sweepWords(list)
	prefix := probePrefix(base.Path)
	for _, w := range words {
		if t := locationOf(base, prefix, w); t != raw {
			locs = append(locs, t)
		}
	}
	for _, w := range guesses {
		if t := locationOf(base, prefix, w); t != raw {
			descs = append(descs, t)
		}
	}
	return locs, descs
}

var locRE = lazyre.New(`(?i)<loc>\s*([^<\s]+)\s*</loc>`)

func sitemapLocs(body []byte, all bool) []string {
	var out []string
	n := 64
	if all {
		n = -1
	}
	for _, m := range locRE.FindAllSubmatch(body, n) {
		if len(m) != 2 {
			continue
		}
		u, err := normalize.URL(string(m[1]))
		if err != nil {
			continue
		}
		out = append(out, u)
	}
	return out
}

func (c *Collector) hintURL(raw, loc string, meta *types.RunMeta, emit func(types.Observation) error) {
	if !crawlscope.Within(raw, loc) {
		if c.Known && crawlscope.Wide() {
			p, _ := json.Marshal(map[string]string{"url": loc, "via": "paths"})
			if emit(types.Observation{Collector: Name, Source: raw, Kind: "offsite", Payload: p, Confidence: 0.75, ObservedAt: time.Now().UTC()}) == nil {
				meta.EmitCount++
			}
		}
		return
	}
	if !webextract.Hintable(loc) {
		return
	}
	meta.NextHints = append(meta.NextHints, types.Seed{
		Type: types.TypeURL, Keys: map[string]string{"url": loc},
	})
}

// robotsRefs are the paths a robots.txt names, and the entries that are
// patterns, not paths. all lifts the 32 it stops at otherwise.
func robotsRefs(body []byte, base *url.URL, all bool) (out, patterns []string) {
	if base == nil {
		return nil, nil
	}
	seen := map[string]bool{}
	add := func(ref string) {
		ref = strings.TrimSpace(ref)
		if ref == "" || ref == "/" {
			return
		}
		if strings.Contains(ref, "*") || strings.HasSuffix(ref, "$") {
			patterns = append(patterns, ref)
			return
		}
		u, err := base.Parse(ref)
		if err != nil {
			return
		}
		n, err := normalize.URL(u.String())
		if err != nil || seen[n] {
			return
		}
		seen[n] = true
		out = append(out, n)
	}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "sitemap":
			add(strings.TrimSpace(val))
		case "allow", "disallow":
			add(strings.TrimSpace(val))
		}
		if len(out) >= 32 && !all {
			break
		}
	}
	return out, patterns
}

// probePrefix is the directory under which the wordlist is joined.
// /app/sub → /app/sub/; /app/page.html → /app/; / → /.
func probePrefix(p string) string {
	if p == "" || p == "/" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if strings.HasSuffix(p, "/") {
		return p
	}
	i := strings.LastIndex(p, "/")
	last := p[i+1:]
	if strings.Contains(last, ".") {
		if i <= 0 {
			return "/"
		}
		return p[:i+1]
	}
	return p + "/"
}

// refusesGET: a GraphQL endpoint's answer to a GET with no query, or to one
// it does not take.
func refusesGET(status int) bool {
	switch status {
	case 400, 405, 415, 422, 500:
		return true
	}
	return false
}

func interesting(status int) bool {
	switch status {
	case 200, 201, 204, 301, 302, 303, 307, 308, 401, 403:
		return true
	default:
		return false
	}
}

// KnownFiles is the sweep -known-files asks for: robots.txt, sitemaps, or both.
func KnownFiles(which string) []string {
	switch strings.ToLower(which) {
	case "robotstxt", "robots":
		return []string{"robots.txt"}
	case "sitemapxml", "sitemap":
		return []string{"sitemap.xml", "sitemap_index.xml"}
	}
	return []string{"robots.txt", "sitemap.xml", "sitemap_index.xml"}
}
