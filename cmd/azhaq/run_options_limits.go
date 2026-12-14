package main

import (
	"flag"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"os"
	"time"
)

type runLimitsOptions struct {
	passive      *bool
	depth        *int
	maxItems     *int
	catchAfter   *int
	noCatchAll   *bool
	allRows      *bool
	perTmpl      *int
	maxRequests  *int64
	rateFlag     *float64
	ledgerFlag   *string
	killFile     *string
	sealTo       *string
	resumeRun    *string
	retryRun     *string
	retryFailed  *bool
	probeOpts    *string
	serve        *string
	workerToken  *string
	workerOf     *string
	daily        *int64
	maxNames     *int
	parallel     *int
	delay        *time.Duration
	noFollow     *bool
	hostParallel *int
	retryFlag    *int
	backoff      *bool
	cookieJar    *bool
	hostRate     *float64
	hostGuesses  *int64
	maxHostReq   *int64
	reqTimeout   *time.Duration
	maxResp      *int
	maxScripts   *int
	noMapGuess   *bool
	fillForms    *bool
	pathClimb    *bool
	sendState    *bool
	submitForms  *bool
}

func (o *runLimitsOptions) register(fs *flag.FlagSet) {
	o.passive = fs.Bool("passive", false, "skip HTTP/crawl/JS/paths/TLS (no handshake to the target)")
	o.depth = fs.Int("depth", 4, "max fan-out waves (0 = seed wave only, not unlimited)")
	o.maxItems = fs.Int("max-items", 0, "most collector tasks (a name, a URL, an address each, per collector) this run starts (default: no cap, katana's and httpx's); the work left is for azhaq resume, which starts as many more")
	o.catchAfter = fs.Int("catchall-after", fetch.CatchAllStop, "stop asking the paths scripts name in a directory once this many of them have answered with the page every unknown path gets, before as many have answered anything else; they stay in the map as skipped (0: ask them all)")
	o.noCatchAll = fs.Bool("no-catchall", false, "leave out URLs that answer with the page every unknown path gets (client-side routes of a single-page app) from the rows printed")
	o.allRows = fs.Bool("all-rows", false, "list every row, as run printed before: by default the rows that answer as the control request for a path that cannot exist does, the 404s, the assets no request asked for, the hints only scripts name and the UDP ports that answered nothing are counted in one line of their class each (-json lists every row with its fold class)")
	o.perTmpl = fs.Int("per-template", 0, "URLs of one template (/product?id={n}) to request; the rest are listed (default: all)")
	o.maxRequests = fs.Int64("max-requests", 0, "requests to targets this run may send (0: no cap); the work left over is for azhaq resume")
	o.rateFlag = fs.Float64("rate", 0, "requests, port connects, UDP datagrams and DNS queries to the targets' name servers per second, over all hosts (0: no pace)")
	o.ledgerFlag = fs.String("ledger", "", ledgerHelp)
	o.killFile = fs.String("kill-file", "", killFileHelp)
	o.sealTo = fs.String("seal-to", "", sealToHelp)
	o.resumeRun = fs.String("resume-run", "", "internal: continue this run of -db (azhaq resume sets it)")
	o.retryRun = fs.String("retry-run", "", "with -retry-failed: the run to ask again, by the run_id of its summary (default: the newest run of the workspace)")
	o.retryFailed = fs.Bool("retry-failed", false, "with azhaq resume: ask again the failed targets the summary marks retryable (a timeout, a closed connection, a 429 or 5xx); only those run again")
	o.probeOpts = fs.String("probe-opts", "", "internal: azhaq probe's httpx options, as JSON")
	o.serve = fs.String("serve", "", "let azhaq worker processes take this run's work, at this address (127.0.0.1:7777)")
	o.workerToken = fs.String("worker-token", os.Getenv("AZHAQ_WORKER_TOKEN"), "the token workers give (default $AZHAQ_WORKER_TOKEN, else a new one)")
	o.workerOf = fs.String("worker-of", "", "internal: run as a worker of the run at this address (azhaq worker sets it)")
	o.daily = fs.Int64("daily-requests", 0, "requests a day to the program's targets (-program, else this run's targets), counted over the runs in -db")
	o.maxNames = fs.Int("max-names", 0, "most hostnames this run resolves (default 200000, as many as subs keeps for a domain); the names left are for azhaq resume. A value you give also caps the names -dns-brute and -permute ask, together: the guesses past it are not asked, the run exits 4 and says how many, and azhaq resume asks them")
	o.parallel = fs.Int("parallel", 0, "work items in flight (default 16)")
	o.delay = fs.Duration("delay", 0, "pause before each uncached fetch")
	o.noFollow = fs.Bool("no-follow", false, "do not follow redirects: each URL is asked once and its redirect recorded with the Location (httpx's default)")
	o.hostParallel = fs.Int("host-parallel", 0, "requests in flight per host (default 10, as katana, and 25 more for a sweep's checks, as nuclei)")
	o.retryFlag = fs.Int("retry", 1, "ask again this many times (default 1; 0 turns it off) when a host that answered before gives no answer (a timeout, a reset); a request that may change data (a method other than GET, HEAD, OPTIONS) is asked again only when you give -retry")
	o.backoff = fs.Bool("backoff", false, "when a host answers 429 or 503, wait (1 s doubling to 30 s, or its Retry-After) and ask again, up to 3 times; the summary says which hosts did")
	o.cookieJar = fs.Bool("cookie-jar", false, "carry the cookies targets set (Set-Cookie) on the requests that follow, as a browser does; -cookie and -header values go first")
	o.hostRate = fs.Float64("host-rate", 0, "requests per second to each host, besides -rate over all (0: none)")
	o.hostGuesses = fs.Int64("host-guesses", 0, "most guesses one host is sent (0: no cap): requests for the built-in paths, a directory or parameter wordlist or GraphQL field names; the rest are not asked and the summary lists them, the run exits 4 and azhaq resume asks them with a larger value")
	o.maxHostReq = fs.Int64("max-host-requests", 0, "requests one host may be sent (0: no cap); the rest of its work is left for azhaq resume")
	o.reqTimeout = fs.Duration("request-timeout", 0, "time one request gets, headers and body (default: 10 s for headers, 30 s in all; not -timeout, the run's bound)")
	o.maxResp = fs.Int("max-response-size", 0, "bytes read of a page or document (default 2097152; scripts and JSON get 16 MiB)")
	o.maxScripts = fs.Int("max-scripts", 0, "most scripts read from one page, chunks included (default 256); the routes (4096), source maps (8) and build manifests (8) of a page scale with it; what a page holds beyond it is left unread and a note says how much (-fail-on-capped exits 4)")
	o.noMapGuess = fs.Bool("no-map-guess", false, "do not ask for main.js.map next to a script that names no source map (a map a script or a header names is still read)")
	o.fillForms = fs.Bool("fill-forms", false, "ask the action of each GET form with neutral values in its fields (a search box gets a word): one GET request per form, except one held back as a state change (-send-state-changing sends it); -deny-path keeps its action out; a form that posts is not sent unless -submit-forms; crawl does this by default (crawl's -no-form-fill turns it off)")
	o.pathClimb = fs.Bool("path-climb", false, "also list and ask the parent directories of each link a page names (/a/b/c: /a/b/ and /a/)")
	o.sendState = fs.Bool("send-state-changing", false, "send the GETs that are held back because their own name declares a state change; azhaq docs concepts says which (State-changing requests)")
	o.submitForms = fs.Bool("submit-forms", false, "also submit POST forms with neutral values (crawl): CHANGES DATA on the target, each submission counts as a request and is in the ledger, the summary says how many; held to -allow, -deny and the crawl's scope")
}
