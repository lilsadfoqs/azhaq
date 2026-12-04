// Package collectors registers Azhaq's built-in collectors in a catalog.
package collectors

import (
	"context"
	"net/http"
	"sync"

	"github.com/lilsadfoqs/azhaq/catalog"
	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/collectors/apicol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/asncol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/brutecol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/crawlcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/dirscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/dnscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/gqlcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/httpcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/jscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/paramcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/rdapcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/rendercol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/searchcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/shotcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/subcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/tlscol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/urlcol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/vhostcol"
	"github.com/lilsadfoqs/azhaq/internal/dnsr"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// Options configure the built-in collectors for one run.
type Options struct {
	Client          *http.Client // target requests; nil for the shared default
	Paths           []string     // extra wordlist entries for azhaq-paths
	DNS             *dnsr.Pool   // resolver pool; nil for the default resolvers
	Subdomains      subcol.Options
	BruteWords      []string         // wordlist for azhaq-dns-brute (runs only with -dns-brute)
	GuessBudget     *brutecol.Budget // the most names -dns-brute and -permute ask together; nil: every one
	URLs            urlcol.Options
	WebPorts        []int            // ports azhaq-http tries on each hostname; nil for 443 then 80
	NoTakeover      bool             // azhaq-dns skips the takeover check (no question about a CNAME target's domain)
	NoTech          bool             // skip technology fingerprints
	Probe           bool             // azhaq-http answers like httpx: no catch-all check
	NoFavicon       bool             // azhaq-http does not hash favicons
	NoProductReads  bool             // azhaq-http does not read a product an icon names (azhaq-paths is off)
	Ports           []int            // azhaq-ports: ports to scan (runs only with -ports)
	UDPPorts        []int            // azhaq-ports: UDP ports to ask (with -ports-udp)
	PortRate        float64          // azhaq-ports: connection attempts per second
	PortConfig      portcol.Config   // azhaq-ports: timeouts, retries, order and the rest
	Dirs            dirscol.Options  // azhaq-dirs: wordlist sweep (runs only with -dirs)
	Params          paramcol.Options // azhaq-params: parameter names (runs only with -params)
	MaxIPs          int              // azhaq-prefix: addresses expanded from prefixes for the run
	Shots           string           // azhaq-shots: screenshot directory (runs only when set)
	ShotHTML        bool             // azhaq-shots: keep each rendered page beside its picture
	WebScheme       string           // "http" or "https": the only scheme tried on a name or an address
	Browser         *browser.Browser // the run's Chrome, started on first use
	Render          bool             // azhaq-render: load pages in Chrome (-browser)
	NoMapGuess      bool             // azhaq-js does not ask for main.js.map next to a bundle that names no map
	MaxScripts      int              // azhaq-js: scripts read from one page (0: 256); its other caps scale with it
	FillForms       bool             // azhaq-crawl asks the action of GET forms with neutral values
	PathClimb       bool             // azhaq-crawl lists the parent directories of its links
	SubmitForms     bool             // azhaq-crawl submits POST forms (changes data)
	KnownFiles      string           // azhaq-paths: ask only robots.txt and sitemaps (all, robotstxt, sitemapxml)
	HTTP            *httpcol.Spec    // azhaq probe's httpx flags; nil outside probe
	AskedOnly       bool             // azhaq-http asks the targets as given: not the name of a URL on 443 and 80
	GraphQLWordlist []string         // -graphql-wordlist: extra probe words for a schema recovered without introspection
}

func RegisterAll(cat *catalog.Catalog, client *http.Client) {
	Register(cat, Options{Client: client})
}

func Register(cat *catalog.Catalog, o Options) {
	client := o.Client
	hc := httpcol.New(client)
	hc.Ports = o.WebPorts
	hc.Only = o.WebScheme
	hc.NoTech = o.NoTech
	hc.Probe = o.Probe
	hc.NoFavicon = o.NoFavicon
	hc.NoProductReads = o.NoProductReads
	hc.Spec = o.HTTP
	hc.AskedOnly = o.AskedOnly
	cat.MustRegister(hc)
	cc := crawlcol.New(client)
	cc.FillForms, cc.SubmitForms, cc.Climb = o.FillForms, o.SubmitForms, o.PathClimb
	cat.MustRegister(cc)
	cat.MustRegister(&vhostcol.Collector{Client: fetch.Client(client), Ports: o.WebPorts, Scanned: o.Ports})
	jc := jscol.New(client)
	jc.NoMapGuess = o.NoMapGuess
	jc.MaxScripts = o.MaxScripts
	cat.MustRegister(jc)
	apicol.Register(cat, client)
	cat.MustRegister(gqlcol.New(client))
	gs := gqlcol.NewSchema(client)
	gs.Wordlist = o.GraphQLWordlist
	cat.MustRegister(gs)
	if o.KnownFiles != "" {
		cat.MustRegister(&pathscol.Collector{Client: client, Wordlist: pathscol.KnownFiles(o.KnownFiles), Known: true})
	} else if len(o.Paths) > 0 {
		list := append(append([]string{}, pathscol.DefaultWordlist...), o.Paths...)
		cat.MustRegister(&pathscol.Collector{Client: client, Wordlist: list, ProductChecks: !o.NoTech, ExposureChecks: true})
	} else {
		pc := pathscol.New(client)
		pc.ProductChecks = !o.NoTech // -no-tech names no product: nothing is asked to
		cat.MustRegister(pc)
	}
	pool := o.DNS
	if pool == nil {
		pool = dnsr.New(dnsr.Options{})
	}
	dnsc := dnscol.New(pool)
	dnsc.KeepWild, dnsc.NoHints, dnsc.NoTakeover = o.HTTP != nil, o.HTTP != nil, o.NoTakeover
	cat.MustRegister(dnsc)
	cat.MustRegister(&brutecol.Brute{Pool: pool, Wild: dnsc.Wild, Words: o.BruteWords, Budget: o.GuessBudget})
	cat.MustRegister(&brutecol.Permute{Pool: pool, Wild: dnsc.Wild, Budget: o.GuessBudget})
	pc := portcol.New(pool, o.Ports, o.PortRate)
	pc.UDPPorts = o.UDPPorts
	pc.Apply(o.PortConfig)
	cat.MustRegister(pc)
	cat.MustRegister(dirscol.New(client, o.Dirs))
	cat.MustRegister(paramcol.New(client, o.Params))
	cat.MustRegister(asncol.NewASN(nil))
	cat.MustRegister(searchcol.New(o.Subdomains.Keys))
	shots := &shotcol.Collector{Dir: o.Shots, Browser: o.Browser, Only: o.WebScheme, Ports: o.WebPorts, NoTech: o.NoTech, HTML: o.ShotHTML}
	shots.Begin()
	cat.MustRegister(shots)
	render := &rendercol.Collector{}
	if o.Render {
		render.Browser = o.Browser
	}
	cat.MustRegister(render)
	// A scan of the ports of a prefix asks its addresses itself, and the
	// ones that answer go on; without one, the prefix is expanded.
	cat.MustRegister(&asncol.Prefix{MaxIPs: o.MaxIPs, Scanned: len(o.Ports)+len(o.UDPPorts) > 0})
	cat.MustRegister(&asncol.PTR{Pool: pool})
	tlscol.Register(cat)
	sub := o.Subdomains
	sub.WildLog = &subcol.WildLog{}
	sub.Verify = func(ctx context.Context, apex string, names []string) (live, failed []string) {
		var ask []string
		for _, n := range names {
			if egress.Allows(n) { // outside the scope: not even resolved
				ask = append(ask, n)
			}
		}
		// Mostly made-up names: one resolver's NXDOMAIN is enough, as in brute.
		// A live answer is judged against a wildcard as it arrives, while the
		// run is live: a run that stops mid-batch keeps what it had answered.
		var mu sync.Mutex
		judged := map[string]bool{}                                                // name → resolves, not to a wildcard
		exists := func(a dnsr.Answer) bool { return a.Live() || len(a.CNAME) > 0 } // a CNAME-only name exists too (dnsx -a -cname lists it)
		each := func(a dnsr.Answer) {
			if a.Status == dnsr.StatusFailed || !exists(a) || ctx.Err() != nil {
				return
			}
			zone, answer, wild := dnsc.Wild.Which(ctx, a.Name, apex, a)
			v := !wild
			if wild {
				sub.WildLog.Add(a.Name, zone, answer)
			}
			mu.Lock()
			judged[a.Name] = v
			mu.Unlock()
		}
		for _, a := range pool.ResolveMany(dnsr.WithEach(dnsr.Bulk(ctx), each), ask, pool.Window(128)) {
			switch {
			case a.Status == dnsr.StatusFailed:
				failed = append(failed, a.Name)
			case !exists(a):
			case judged[a.Name]:
				live = append(live, a.Name)
			default:
				if _, ok := judged[a.Name]; !ok {
					failed = append(failed, a.Name) // answered, but the run ended before a wildcard could be ruled out
				}
			}
		}
		return live, failed
	}
	subcol.Register(cat, sub)
	cat.MustRegister(urlcol.New(o.URLs))
	rdapcol.Register(cat, client)
}
