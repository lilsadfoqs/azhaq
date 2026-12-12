package fetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"hash/maphash"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/lilsadfoqs/azhaq/internal/certfacts"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/internal/timing"
)

func init() {
	egress.SessionTick = sessionTick
	egress.SessionWire = sessionWire
	egress.Noter = Note
}

type Hop struct {
	URL      string `json:"url"`
	Status   int    `json:"status"`
	Location string `json:"location,omitempty"`
	// Body and Line are what that hop answered (the body read, the status
	// line); the row of the URL a hop asked is that answer, not the chain's end.
	Body []byte `json:"-"`
	Line string `json:"-"`
}

// UserAgent goes on every request to a target: a current browser's, as
// httpx and katana send, because CDN bot managers hold requests from
// anything else open without an answer (Akamai does, for curl and for a
// tool's name). -header 'User-Agent: …' replaces it.
var UserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36"

// ToolAgent names Azhaq to the third-party services it asks (archives,
// RDAP, RIPEstat, search APIs); the CLI sets the version.
var ToolAgent = "azhaq (+https://github.com/lilsadfoqs/azhaq)"

// MaxBody caps HTML and other documents (-max-response-size).
var MaxBody = 2 << 20

const (
	// MaxScriptBody caps JavaScript, JSON and source maps: bundles of
	// several MB are normal and their routes sit anywhere in the file.
	MaxScriptBody = 16 << 20
)

type Result struct {
	RequestURL string
	Status     int // first hop: the requested URL's own status
	URL        string
	Header     http.Header // first hop headers
	Body       []byte      // final body (for title / forms); the URL's own is OwnBody
	StatusLine string
	Hops       []Hop
	Truncated  bool
	// FinalHeader is the last hop's headers (equal to Header without redirects).
	FinalHeader http.Header
	// IP is the address the first request connected to; empty through a proxy.
	IP string
	// Elapsed covers every hop, headers and body.
	Elapsed time.Duration
	// At is when the request was sent.
	At time.Time
	// Method is the request's, empty for a GET.
	Method string
	// Raw is the request and the last response as they went over the wire,
	// kept when KeepRaw is set.
	Raw *Raw
	// Cert is the first hop's certificate, read from the handshake that hop made
	// (nil over plain http); judged for the name the handshake asked.
	Cert *certfacts.Facts

	cut bool // the chain stopped before its end: the budget, a failure or an interrupt
}

// Extra is copied onto every GET. Cookie values stay on the wire, not in Extra's docs.
var Extra http.Header

// denied is nil for a URL no -deny-path rule keeps out: the run's policy
// (internal/egress) holds the rules and tells who listens.
func denied(raw string) error { return egress.CheckDenied(raw) }

var (
	cacheMu  sync.Mutex
	cache    = map[string]cacheEnt{}
	inflight = map[string]chan struct{}{}
	hostSem  = map[string]chan struct{}{}
	sweepSem = map[string]chan struct{}{} // a host's sweep checks, when they have their own cap
)

// Keeper keeps the answers of a run in its workspace, so that azhaq
// resume does not ask again what the run already asked.
type Keeper interface {
	// Load is the kept answer for raw, if any.
	Load(raw string) (Result, bool)
	// Keep records an answer.
	Keep(raw string, res Result)
}

// Keep, when set, is where answers are kept and looked up before a GET.
var Keep Keeper

// Tap, when set, sees every answer a target gave (not one served from the
// cache): crawl -sr writes them out as they come.
var Tap func(raw string, res Result)

// Memo is a small record kept the same way, for requests that do not go
// through Do (a path guess keeps only its status and sizes).
type Memo interface {
	Recall(key string) ([]byte, bool)
	Remember(key string, v []byte)
}

// Memos, when set, keeps such records for azhaq resume.
var Memos Memo

// HostParallel caps in-flight uncached GETs per host (-host-parallel).
var HostParallel = 10

// SweepParallel caps a host's sweep checks in flight (InSweep), beside
// HostParallel for its other requests: nuclei keeps 25 templates asking
// (-c). 0, as a given -host-parallel sets it, is one cap for both.
var SweepParallel = 25

type sweepKey struct{}

// InSweep marks ctx's requests as checks of a sweep: one GET for each of a
// long list of guessed paths.
func InSweep(ctx context.Context) context.Context {
	return context.WithValue(ctx, sweepKey{}, true)
}

// Delay is a pause before each uncached GET.
var Delay time.Duration

// NoFollow keeps each GET to the URL asked (-no-follow): a redirect is
// recorded with its Location, as httpx does by default.
var NoFollow bool

// TLSMin is the lowest TLS version spoken: 1.2, or 1.0 for probe, as httpx
// accepts it.
var TLSMin uint16 = tls.VersionTLS12

// SNI, when set, is the server name every TLS handshake asks for (-sni).
var SNI string

// RespectHSTS upgrades a followed redirect to https when the answer sent
// Strict-Transport-Security (probe -rhsts).
var RespectHSTS bool

// AutoReferer sends each request with its own URL as Referer (probe).
var AutoReferer bool

// RandomAgent picks a browser's User-Agent for each request (probe).
var RandomAgent bool

// ReadLimit, when above zero, is the most bytes read of any answer (probe
// -rstr); the defaults hold 2 MiB for a page, 16 MiB for a script.
var ReadLimit int

// NoReuse opens a connection for every request and asks the server to close
// it (probe, as httpx: the headers a server answers with are then the ones
// httpx sees).
var NoReuse bool

// NoAccept sends no Accept header unless one is given (probe, as httpx):
// a server that picks its answer by Accept then answers as it does to httpx.
var NoAccept bool

// MaxRedirects is how many redirects a GET follows (-maxr); NoFollow
// turns following off.
var MaxRedirects = 5

// SameHostOnly keeps redirects to the host asked (-fhr), not its site.
var SameHostOnly bool

// KeepRaw keeps each request and response head in Result.Raw (probe's
// matchers, raw output and certificate data read them).
var KeepRaw bool

// Retries is how many more times a request that got no answer is sent
// (-retries); each counts as a request.
var Retries int

// OriginTrips is how many connects or timeouts in a row, with no answer
// between them, stop an origin for the rest of the run: its remaining
// requests are refused with neterr.ErrOriginDown, and the work waits for
// azhaq resume. A dead host would otherwise take every request the run
// has for it, each a timeout long.
var OriginTrips = 5

// OriginTripsForTests, when above zero, is what Reset restores OriginTrips
// to instead of 5. Only tests set it: a run against a loopback service under
// load must not take a slow answer for a dead origin.
var OriginTripsForTests int

var (
	originMu sync.Mutex
	origins  = map[string]*origin{} // scheme://host:port → how it has been answering
)

type origin struct {
	silent int  // unanswered requests in a row
	down   bool // stopped: OriginTrips reached
}

// Reset clears the process GET cache and host gates. Tests and bench call this.
func Reset() {
	cacheMu.Lock()
	cache = map[string]cacheEnt{}
	inflight = map[string]chan struct{}{}
	hostSem = map[string]chan struct{}{}
	sweepSem = map[string]chan struct{}{}
	bodyMu.Lock()
	bodies, bodyBytes = map[uint64][][]byte{}, 0
	bodyMu.Unlock()
	Extra = nil
	egress.Reset()
	resetSession()
	Keep = nil
	Memos = nil
	Delay = 0
	SweepParallel = 25
	NoFollow = false
	MaxRedirects = 5
	SameHostOnly = false
	KeepRaw = false
	NoAccept = false
	NoReuse = false
	RespectHSTS = false
	AutoReferer = false
	RandomAgent = false
	ReadLimit = 0
	OriginTrips = 5
	if OriginTripsForTests > 0 {
		OriginTrips = OriginTripsForTests
	}
	Retries = 0
	TLSMin = tls.VersionTLS12
	SNI = ""
	RequestTimeout = 0
	cacheMu.Unlock()
	originMu.Lock()
	origins = map[string]*origin{}
	originMu.Unlock()
	resetProbes()
	resetLearned()
	resetDescribed()
	resetNotes()
	resetPolite()
	Tap = nil
	MaxBody = 2 << 20
}

// originOf is the origin raw is requested from: scheme://host:port.
func originOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return strings.ToLower(u.Scheme) + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// originRefused is the refusal for raw when its origin has stopped
// answering, else nil. It is noted on ctx (Stopped) so the task that
// asked ends capped rather than failed.
func originRefused(ctx context.Context, raw string) error {
	o := originOf(raw)
	if o == "" {
		return nil
	}
	originMu.Lock()
	st := origins[o]
	down := st != nil && st.down
	originMu.Unlock()
	if !down {
		return nil
	}
	err := &neterr.OriginDown{Origin: o, Failures: OriginTrips}
	markStopped(ctx, err)
	return err
}

// markStopped notes on ctx that a request got the origin-stopped refusal,
// whether it was about to send one or took the refusal another request on
// the same URL had already cached: either way its task is not done, and
// azhaq resume runs it again. Harmless for any other error.
func markStopped(ctx context.Context, err error) {
	if !errors.Is(err, neterr.ErrOriginDown) {
		return
	}
	egress.MarkStopped(ctx, err)
}

// noteOrigin counts how raw's origin answered: an answer of any kind
// starts its count over; a connect or a timeout, with the run still
// going, brings it closer to being stopped.
func noteOrigin(ctx context.Context, raw string, err error) {
	o := originOf(raw)
	if o == "" {
		return
	}
	originMu.Lock()
	defer originMu.Unlock()
	st := origins[o]
	if st == nil {
		st = &origin{}
		origins[o] = st
	}
	switch {
	case err == nil:
		st.silent = 0
	case ctx.Err() == nil && neterr.Unanswered(err):
		st.silent++
		if OriginTrips > 0 && st.silent >= OriginTrips {
			st.down = true
		}
	}
}

// OriginsDown lists the origins the run stopped sending to, sorted.
func OriginsDown() []string {
	originMu.Lock()
	defer originMu.Unlock()
	var out []string
	for o, st := range origins {
		if st.down {
			out = append(out, o)
		}
	}
	sort.Strings(out)
	return out
}

type cacheEnt struct {
	res Result
	err error
}

// Cached is the answer the process cache holds for raw, without sending
// anything: azhaq roles keeps the bodies a role's run got.
func Cached(raw string) (Result, bool) {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	e, ok := cache[canonical(raw)]
	return e.res, ok && e.err == nil
}

// maxCachedOriginBodies bounds how many of an origin's cached bodies a
// caller reads back, so a page with hundreds of scripts cached does not
// make every reader of CachedOrigin slow.
const maxCachedOriginBodies = 64

// CachedOrigin is the body of every page and script already fetched from
// raw's origin, in the process cache, without a request of its own: what
// the map already has of an origin's HTML and JavaScript.
func CachedOrigin(raw string) [][]byte {
	origin := originOf(raw)
	if origin == "" {
		return nil
	}
	cacheMu.Lock()
	defer cacheMu.Unlock()
	var out [][]byte
	for u, e := range cache {
		if e.err != nil || len(e.res.Body) == 0 || originOf(u) != origin {
			continue
		}
		out = append(out, e.res.Body)
		if len(out) >= maxCachedOriginBodies {
			break
		}
	}
	return out
}

func Client(c *http.Client) *http.Client {
	if c != nil {
		return recorded(c)
	}
	header, total := 10*time.Second, 30*time.Second
	if RequestTimeout > 0 {
		header, total = RequestTimeout, RequestTimeout
	}
	return Patient(header, total)
}

// Patient is Client(nil) with its own waits: header for the first byte of
// the answer, total for the whole request. A page that answers slowly (an
// -params -T of 15 s) needs both longer than the run's default.
func Patient(header, total time.Duration) *http.Client {
	// InsecureSkipVerify: we are observing whatever cert is presented (same as azhaq-tls).
	// Headers within 10 s, like httpx: CDN edges and bot managers often
	// answer slowly. The body gets longer: a 1 MB bundle on a slow link
	// is not a dead host.
	handshake := 5 * time.Second
	if RequestTimeout > 0 {
		handshake = min(handshake, RequestTimeout)
	}
	return egress.TargetClient(egress.TargetOptions{
		Timeout:          total,
		HeaderTimeout:    header,
		HandshakeTimeout: handshake,
		NoReuse:          NoReuse,
		TLS:              &tls.Config{InsecureSkipVerify: true, MinVersion: TLSMin, ServerName: SNI},
	})
}

// agents are the browsers' User-Agents RandomAgent picks among.
var agents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
	"Mozilla/5.0 (X11; Ubuntu; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0",
}

// recorded is c with its requests held to the run's controls and entered
// in its ledger: c itself when it already is, else a copy.
func recorded(c *http.Client) *http.Client { return egress.TargetFrom(c) }

func GET(ctx context.Context, c *http.Client, raw string) (*http.Response, []byte, error) {
	res, _, err := Do(ctx, c, raw)
	if err != nil {
		return nil, nil, err
	}
	final := res.URL
	if final == "" {
		final = res.RequestURL
	}
	resp := &http.Response{
		StatusCode: res.Status,
		Status:     res.StatusLine,
		Header:     res.Header.Clone(),
		Request:    &http.Request{URL: mustURL(final)},
	}
	return resp, res.Body, nil
}

// respelled is res, an answer kept under another spelling of raw, as asked
// for raw.
func respelled(res Result, raw string) Result {
	if res.RequestURL != raw && res.RequestURL != "" && canonical(res.RequestURL) == canonical(raw) {
		res.RequestURL = raw
	}
	return res
}

func Do(ctx context.Context, c *http.Client, raw string) (Result, bool, error) {
	return DoReq(ctx, c, raw, nil)
}

// DoReq is Do for a request that is not a plain GET (a method, a body, headers
// for this request only): its answer is kept apart from the GET's.
func DoReq(ctx context.Context, c *http.Client, raw string, rq *Req) (Result, bool, error) {
	key := rq.Key(raw)
	if err := scopeErr(raw); err != nil {
		return Result{}, false, err
	}
	if err := denied(raw); err != nil {
		return Result{}, false, err
	}
	if err := egress.CheckHeld(ctx, rq.method(), raw); err != nil {
		return Result{}, false, err
	}
	cacheMu.Lock()
	if e, ok := cache[key]; ok {
		cacheMu.Unlock()
		markStopped(ctx, e.err)
		return respelled(e.res, raw), true, e.err
	}
	if wait, ok := inflight[key]; ok {
		cacheMu.Unlock()
		done := timing.Start(ctx, "fetch.wait", raw)
		select {
		case <-ctx.Done():
			done()
			return Result{}, true, ctx.Err()
		case <-wait:
		}
		done()
		cacheMu.Lock()
		e := cache[key]
		cacheMu.Unlock()
		markStopped(ctx, e.err)
		return respelled(e.res, raw), true, e.err
	}
	if err := originRefused(ctx, raw); err != nil {
		cacheMu.Unlock()
		return Result{}, false, err // not cached: the origin may answer again in a later run
	}
	wait := make(chan struct{})
	inflight[key] = wait
	cacheMu.Unlock()

	if _, again := redoKeys.LoadAndDelete(key); Keep != nil && !again {
		if res, ok := Keep.Load(key); ok {
			// Asked before this run was stopped: not sent, not counted.
			cacheMu.Lock()
			cache[key] = cacheEnt{res: res}
			if rq.Plain() {
				cacheHopsLocked(res)
			}
			delete(inflight, key)
			close(wait)
			cacheMu.Unlock()
			return res, false, nil
		}
	}
	release, err := acquireHost(ctx, raw)
	if err != nil {
		cacheMu.Lock()
		cache[key] = cacheEnt{err: err}
		delete(inflight, key)
		close(wait)
		cacheMu.Unlock()
		return Result{}, false, err
	}
	if err := originRefused(ctx, raw); err != nil {
		// The origin was stopped while this request waited for its turn
		// on the host: whoever waits on this URL gets the refusal too.
		release()
		cacheMu.Lock()
		cache[key] = cacheEnt{err: err}
		delete(inflight, key)
		close(wait)
		cacheMu.Unlock()
		return Result{}, false, err
	}
	if Delay > 0 {
		t := time.NewTimer(Delay)
		select {
		case <-ctx.Done():
			t.Stop()
			release()
			cacheMu.Lock()
			cache[key] = cacheEnt{err: ctx.Err()}
			delete(inflight, key)
			close(wait)
			cacheMu.Unlock()
			return Result{}, false, ctx.Err()
		case <-t.C:
		}
	}
	done := timing.Start(ctx, "fetch", raw)
	res, err := do(ctx, c, raw, rq)
	done()
	noteOrigin(ctx, raw, err) // before the slot frees: a waiter must meet the count this request made
	release()
	cacheMu.Lock()
	cache[key] = cacheEnt{res: res, err: err}
	var hops []Result
	if err == nil && rq.Plain() {
		hops = cacheHopsLocked(res)
	}
	delete(inflight, key)
	close(wait)
	cacheMu.Unlock()
	if err == nil {
		sessionSaw(ctx, raw, res)
	}
	if err == nil && Tap != nil {
		Tap(raw, res.Own())
		for _, hop := range hops {
			Tap(hop.RequestURL, hop.Own())
		}
	}
	if err == nil && !res.cut && ctx.Err() == nil && Keep != nil {
		Keep.Keep(key, res)
		for _, hop := range hops {
			Keep.Keep(canonical(hop.RequestURL), hop)
		}
	}
	return res, false, err
}

var (
	bodyMu    sync.Mutex
	bodies    = map[uint64][][]byte{}
	bodyBytes int
	bodySeed  = maphash.MakeSeed()
)

const (
	sharedMin = 1 << 10  // smaller bodies are not worth the lookup
	sharedMax = 32 << 20 // bytes the table holds at most; beyond it, bodies are kept as read
)

// shareCopy is shared for a buffer the caller keeps and reuses: the copy the
// process holds of an equal body, else a copy of b it now holds, so a body
// is hashed once and a page the site gives every path is copied once.
func shareCopy(b []byte) []byte {
	h := maphash.Bytes(bodySeed, b)
	bodyMu.Lock()
	defer bodyMu.Unlock()
	for _, c := range bodies[h] {
		if bytes.Equal(c, b) {
			return c
		}
	}
	c := bytes.Clone(b)
	if bodyBytes+len(c) <= sharedMax {
		c = c[:len(c):len(c)]
		bodies[h] = append(bodies[h], c)
		bodyBytes += len(c)
	}
	return c
}

// shared returns the copy of b the process already holds when an equal body
// was read before: a site that answers every path with its application page
// costs one copy of the page, not one per path. The copy is read-only (as
// every cached body is), and its capacity is cut so an append cannot reach it.
func shared(b []byte) []byte {
	if len(b) < sharedMin {
		return b
	}
	h := maphash.Bytes(bodySeed, b)
	bodyMu.Lock()
	defer bodyMu.Unlock()
	for _, c := range bodies[h] {
		if bytes.Equal(c, b) {
			return c
		}
	}
	if bodyBytes+len(b) <= sharedMax {
		b = b[:len(b):len(b)]
		bodies[h] = append(bodies[h], b)
		bodyBytes += len(b)
	}
	return b
}

// Own is the answer of the requested URL itself: after a followed redirect,
// the first hop's status, headers and body, with no later hop's. A row of the
// URL holds this; the chain's end is the row of the URL it ends at.
func (r Result) Own() Result {
	if len(r.Hops) < 2 {
		return r
	}
	o := r
	o.Body, o.Truncated = r.Hops[0].Body, false
	o.FinalHeader, o.URL, o.Raw = r.Header, r.RequestURL, nil
	o.Hops = r.Hops[:1:1]
	return o
}

// cacheHopsLocked records each hop URL so a redirect partner is not walked
// again, and returns the ones it added: a URL asked for itself keeps its
// own answer.
func cacheHopsLocked(res Result) []Result {
	var added []Result
	for _, hop := range hopResults(res) {
		if _, ok := cache[canonical(hop.RequestURL)]; !ok {
			cache[canonical(hop.RequestURL)] = cacheEnt{res: hop}
			added = append(added, hop)
		}
	}
	return added
}

// hopResults is the answer each later hop of a redirect chain stands for:
// asking for it would walk the rest of the chain.
func hopResults(res Result) []Result {
	var out []Result
	for i, hop := range res.Hops {
		if hop.URL == "" || hop.URL == res.RequestURL {
			continue
		}
		rest := res.Hops[i:]
		// Only the first and the last hop's headers are known: a hop in
		// between has its Location.
		header := http.Header{}
		if hop.Location != "" {
			header.Set("Location", hop.Location)
		}
		switch {
		case i == 0:
			header = res.Header
		case i == len(res.Hops)-1:
			header = res.FinalHeader
		}
		body := res.Body
		if len(rest) > 1 {
			body = hop.Body // a hop before the end answered with its own body
		}
		out = append(out, Result{
			RequestURL: hop.URL,
			Status:     rest[0].Status,
			StatusLine: hop.Line,
			URL:        res.URL,
			Header:     header,
			Body:       body,
			Hops:       rest,
			Truncated:  res.Truncated,
			At:         res.At,

			FinalHeader: res.FinalHeader,
		})
	}
	return out
}

func do(ctx context.Context, c *http.Client, raw string, rq *Req) (Result, error) {
	c = noFollow(c)
	if rq != nil && rq.IP != "" {
		c = pinned(c, rq.IP)
	}
	method := rq.method()
	body := rq.body()
	current := raw
	var hops []Hop
	var firstHeader http.Header
	var firstLine string
	var lastBody []byte
	var lastURL string
	var lastTrunc bool
	var lastHeader http.Header
	var remoteIP string
	var cut bool
	var kept *Raw
	var cert *certfacts.Facts
	if KeepRaw {
		kept = &Raw{}
	}
	start := time.Now()
	for i := 0; i <= MaxRedirects; i++ {
		rctx := ctx
		if i == 0 {
			rctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(ci httptrace.GotConnInfo) {
				if ci.Conn != nil && remoteIP == "" {
					if host, _, err := net.SplitHostPort(ci.Conn.RemoteAddr().String()); err == nil {
						remoteIP = host
					}
				}
			}})
		}
		var prep func(*http.Request)
		if i == 0 {
			prep = rq.apply
		} else {
			rctx = context.WithValue(rctx, laterHopKey{}, true)
		}
		resp, rbody, truncated, reqDump, err := attempt(ctx, rctx, c, method, current, body, prep, kept != nil)
		if kept != nil && i == 0 {
			kept.Request = reqDump
		}
		if err != nil {
			if i > 0 {
				cut = true
				break // the redirect answered; where it points did not
			}
			return Result{}, neterr.TLSHint(raw, err)
		}
		if kept != nil {
			var head string
			if d, err := httputil.DumpResponse(resp, false); err == nil {
				head = string(d)
			}
			kept.Head, kept.Proto = head, resp.Proto
			kept.TLS = tlsInfo(resp.TLS)
			kept.Chain = append(kept.Chain, RawHop{Request: string(reqDump), Response: head})
		}
		if i == 0 {
			cert = certOf(resp)
		}
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		reqURL := current
		if resp.Request != nil && resp.Request.URL != nil {
			reqURL = resp.Request.URL.String()
		}
		hops = append(hops, Hop{URL: reqURL, Status: resp.StatusCode, Location: loc, Body: rbody, Line: resp.Status})
		if firstHeader == nil {
			firstHeader = resp.Header.Clone()
			firstLine = resp.Status
		}
		lastBody = rbody
		lastTrunc = truncated
		lastHeader = resp.Header
		lastURL = reqURL
		if !isRedirect(resp.StatusCode) || loc == "" || NoFollow {
			break
		}
		next, err := resp.Request.URL.Parse(loc)
		if err != nil || egress.CheckHop(next.String()) != nil || !inScope(next.String()) || !followable(raw, next.String()) || denied(next.String()) != nil || egress.CheckHeld(ctx, method, next.String()) != nil {
			break // the hop is recorded with its Location; the target is not requested
		}
		if RespectHSTS && next.Scheme == "http" && resp.Header.Get("Strict-Transport-Security") != "" {
			next.Scheme = "https"
		}
		if resp.StatusCode != 307 && resp.StatusCode != 308 {
			method, body = http.MethodGet, nil // as a browser: a redirect after a write is read
		}
		current = next.String()
	}
	status := 0
	if len(hops) > 0 {
		status = hops[0].Status
	}
	m := rq.method()
	if m == http.MethodGet {
		m = ""
	}
	return Result{
		RequestURL: raw,
		Status:     status,
		StatusLine: firstLine,
		URL:        lastURL,
		Header:     firstHeader,
		Body:       lastBody,
		Hops:       hops,
		Truncated:  lastTrunc,

		FinalHeader: lastHeader,
		IP:          viaProxy(c, raw, remoteIP),
		Elapsed:     time.Since(start),
		At:          start,
		Method:      m,
		Raw:         kept,
		Cert:        cert,
		cut:         cut,
	}, nil
}

// certOf is the leaf certificate of resp's own handshake, judged for the name
// that handshake asked (the URL's host when it sent no server name).
func certOf(resp *http.Response) *certfacts.Facts {
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return nil
	}
	asked := resp.TLS.ServerName
	if asked == "" && resp.Request != nil && resp.Request.URL != nil {
		asked = resp.Request.URL.Hostname()
	}
	f := certfacts.Of(resp.TLS.PeerCertificates[0], asked, time.Now())
	return &f
}

// viaProxy drops ip when the request went through a proxy: the address
// is the proxy's, not the target's.
func viaProxy(c *http.Client, raw, ip string) string {
	req, err := http.NewRequest(http.MethodGet, raw, nil)
	if err != nil {
		return ip
	}
	if u, err := egress.ProxyOf(c, req); err == nil && u != nil {
		return ""
	}
	return ip
}

// ErrorPage: the final answer is a "not found" or a server error, whose
// relative links point under a path that does not exist.
func ErrorPage(res Result) bool {
	st := res.Status
	if n := len(res.Hops); n > 0 {
		st = res.Hops[n-1].Status
	}
	return st == 400 || st == 404 || st == 410 || st >= 500
}

// ApplyHeaders adds -cookie/-header values and the default User-Agent.
func ApplyHeaders(req *http.Request) {
	applyHeaders(req, !NoAccept)
}

// ApplySweepHeaders is ApplyHeaders for a wordlist sweep (dirs, fuzz): no
// Accept unless one is given, as ffuf sends none, so a server that picks
// its answer by Accept answers with the body ffuf counts.
func ApplySweepHeaders(req *http.Request) {
	applyHeaders(req, false)
}

func applyHeaders(req *http.Request, defaultAccept bool) {
	extraMu.RLock()
	for k, vs := range Extra {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	extraMu.RUnlock()
	// Go sends req.Host, not a Host header: -H 'Host: x' sets it.
	if h := req.Header.Get("Host"); h != "" {
		req.Host = h
		req.Header.Del("Host")
	}
	if req.Header.Get("User-Agent") == "" {
		ua := UserAgent
		if RandomAgent {
			ua = agents[rand.IntN(len(agents))]
		}
		req.Header.Set("User-Agent", ua)
	}
	if AutoReferer && req.Header.Get("Referer") == "" {
		req.Header.Set("Referer", req.URL.String())
	}
	if req.Header.Get("Accept") == "" && defaultAccept {
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	}
}

func readBody(r io.Reader, limit int) ([]byte, bool, error) {
	body, trunc, err := readBodyKeep(r, limit, false)
	if err != nil {
		return nil, false, err
	}
	return body, trunc, nil
}

// readBodyKeep is readBody that hands back what came before an error. With
// share, a body equal to one the process holds is that copy, not a new one.
func readBodyKeep(r io.Reader, limit int, share bool) ([]byte, bool, error) {
	body, err := readAllShared(io.LimitReader(r, int64(limit)+1), share)
	if err != nil {
		return body, false, err
	}
	if len(body) > limit {
		return body[:limit], true, nil
	}
	return body, false, nil
}

var readBufs = sync.Pool{New: func() any { return new(bytes.Buffer) }}

// maxPooledBuf is the largest read buffer kept for the next read.
const maxPooledBuf = 1 << 20

// readAllPooled is io.ReadAll that grows a reused buffer, not a new slice
// per read (a page of 50 KB cost 200 KB of garbage), and returns a copy of
// exactly what was read. Like io.ReadAll it hands back the bytes read before
// an error, and a non-nil empty slice for an empty body.
func readAllPooled(r io.Reader) ([]byte, error) { return readAllShared(r, false) }

// readAllShared is readAllPooled that, with share, returns the copy the
// process holds of an equal body (see shared), not a new one: a site that
// answers every path with one page made a garbage copy of it per path.
func readAllShared(r io.Reader, share bool) ([]byte, error) {
	buf := readBufs.Get().(*bytes.Buffer)
	buf.Reset()
	_, err := buf.ReadFrom(r)
	var out []byte
	if share && err == nil && buf.Len() >= sharedMin {
		out = shareCopy(buf.Bytes())
	} else {
		out = make([]byte, buf.Len())
		copy(out, buf.Bytes())
	}
	if buf.Cap() <= maxPooledBuf {
		readBufs.Put(buf)
	}
	return out, err
}

// A stream that never ends (server-sent events, multipart/x-mixed-replace)
// answers with its status, headers and a first part of its body; reading it
// to the end would hold the request until its timeout.
const (
	streamWindow = 2 * time.Second
	streamLimit  = 64 << 10
)

func endless(resp *http.Response) bool {
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	return strings.Contains(ct, "text/event-stream") || strings.Contains(ct, "multipart/x-mixed-replace")
}

// Bound makes resp.Body of a stream that never ends stop after streamLimit
// bytes or streamWindow, whichever comes first, as an ordinary end of body;
// cut then says it was cut. Any other answer is left as it is (cut stays
// false). Every command that reads an answer uses it, or readResponse.
func Bound(resp *http.Response) (cut func() bool) {
	if !endless(resp) {
		return func() bool { return false }
	}
	b := &boundBody{rc: resp.Body}
	b.timer = time.AfterFunc(streamWindow, func() {
		b.cut.Store(true)
		_ = b.rc.Close()
	})
	resp.Body = b
	return b.cut.Load
}

type boundBody struct {
	rc    io.ReadCloser
	timer *time.Timer
	cut   atomic.Bool
	n     int
}

func (b *boundBody) Read(p []byte) (int, error) {
	if b.n >= streamLimit {
		// At the limit: the stream is cut if it has one byte more.
		var one [1]byte
		if k, _ := b.rc.Read(one[:]); k > 0 {
			b.cut.Store(true)
		}
		return 0, io.EOF
	}
	if len(p) > streamLimit-b.n {
		p = p[:streamLimit-b.n]
	}
	n, err := b.rc.Read(p)
	b.n += n
	if err != nil && err != io.EOF && b.cut.Load() {
		err = io.EOF // the window closed the body: what came is the answer
	}
	return n, err
}

func (b *boundBody) Close() error {
	b.timer.Stop()
	return b.rc.Close()
}

// BoundNote is Bound for a reader that reads resp.Body itself: a stream that
// never ends is cut at streamLimit bytes or streamWindow, and the run's
// summary says so, naming what, when the body is closed.
func BoundNote(resp *http.Response, what string) {
	cut := Bound(resp)
	resp.Body = &notedBody{ReadCloser: resp.Body, cut: cut, what: what}
}

type notedBody struct {
	io.ReadCloser
	cut  func() bool
	what string
}

func (n *notedBody) Close() error {
	err := n.ReadCloser.Close()
	if n.cut() {
		Note(n.what + ": the answer is a stream that never ends: read for 64 KiB or 2 s and cut, so only what came was used")
	}
	return err
}

// readResponse reads resp's body up to limit, or, of a stream that never
// ends, the first streamLimit bytes it sends within streamWindow; the body
// is then marked truncated. It does not close the body.
func readResponse(resp *http.Response, limit int) ([]byte, bool, error) {
	body, trunc, err := readResponseKeep(resp, limit, false)
	if err != nil {
		body = nil
	}
	return body, trunc, err
}

// readResponseKeep is readResponse that hands back what came before an error.
func readResponseKeep(resp *http.Response, limit int, share bool) ([]byte, bool, error) {
	cut := Bound(resp)
	body, trunc, err := readBodyKeep(resp.Body, limit, share)
	return body, trunc || cut(), err
}

// CutBody is an answer whose connection closed before the body its headers
// promised was complete. The status, the headers and the bytes that came are
// kept for whoever lists the failure.
type CutBody struct {
	Status      int
	ContentType string // the media type alone
	Header      http.Header
	Body        []byte
	Want        int64 // Content-Length, -1 when the answer named none
	// Times is how many tries ended at this same length (0 and 1: one). A
	// body cut at one length more than once is cut there every time.
	Times int
}

// Same says whether o is the same cut: as many bytes came, of as many promised.
func (e *CutBody) Same(o *CutBody) bool {
	return len(e.Body) == len(o.Body) && e.Want == o.Want
}

// Repeats is how many tries ended at this length, at least one.
func (e *CutBody) Repeats() int { return max(e.Times, 1) }

func (e *CutBody) Error() string {
	why := "HTTP " + strconv.Itoa(e.Status)
	if e.ContentType != "" {
		why += ", " + e.ContentType
	}
	if n := e.Repeats(); n > 1 {
		// Said apart from "closed after": asking again gives the same bytes.
		got := "cut at " + strconv.Itoa(len(e.Body))
		if e.Want >= 0 {
			got += " of " + strconv.FormatInt(e.Want, 10)
		}
		times := strconv.Itoa(n) + " times"
		if n == 2 {
			times = "twice"
		}
		return got + " bytes, " + times + " (" + why + ")"
	}
	got := "closed after " + strconv.Itoa(len(e.Body))
	if e.Want >= 0 {
		got += " of " + strconv.FormatInt(e.Want, 10)
	}
	return got + " bytes (" + why + ")"
}

// Partial is what the failure's row keeps of the answer.
func (e *CutBody) Partial() map[string]any {
	m := map[string]any{"status": e.Status, "cut": true, "received": len(e.Body)}
	if e.Want >= 0 {
		m["length"] = e.Want
	}
	if n := e.Repeats(); n > 1 {
		m["cut_times"] = n
	}
	if e.ContentType != "" {
		m["content_type"] = e.ContentType
	}
	if len(e.Header) > 0 {
		hs := make(map[string]string, len(e.Header))
		for k, v := range e.Header {
			hs[k] = strings.Join(v, ", ")
		}
		m["headers"] = hs
	}
	if len(e.Body) > 0 {
		b := e.Body[:min(len(e.Body), cutKeep)]
		if utf8.Valid(b) {
			m["body"] = string(b)
		} else {
			m["body_base64"] = b
		}
	}
	return m
}

// cutKeep caps the body a failure's row holds.
const cutKeep = 64 << 10

// cutBody is the failure of resp's body ending early, nil for any other error.
func cutBody(resp *http.Response, body []byte, err error) error {
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		return err
	}
	ct, _, _ := strings.Cut(resp.Header.Get("Content-Type"), ";")
	return &CutBody{Status: resp.StatusCode, ContentType: strings.TrimSpace(ct), Header: resp.Header, Body: body, Want: resp.ContentLength}
}

// ReadAnswer is for a command that reads its own answers: the body up to
// limit bytes, or, of a stream that never ends, its first streamLimit bytes
// within streamWindow, and whether the body was cut (at limit, or as a
// stream). It does not close the body.
func ReadAnswer(resp *http.Response, limit int) ([]byte, bool, error) {
	return readResponse(resp, limit)
}

func bodyLimit(resp *http.Response) int {
	if ReadLimit > 0 {
		return ReadLimit
	}
	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "javascript") || strings.Contains(ct, "ecmascript") || strings.Contains(ct, "json") {
		return MaxScriptBody
	}
	if resp.Request != nil && resp.Request.URL != nil {
		p := strings.ToLower(resp.Request.URL.Path)
		for _, ext := range []string{".js", ".mjs", ".cjs", ".json", ".map"} {
			if strings.HasSuffix(p, ext) {
				return MaxScriptBody
			}
		}
	}
	return MaxBody
}

// pinned is c with every connection going to ip, not one pooled for the name.
func pinned(c *http.Client, ip string) *http.Client { return egress.Pinned(c, ip) }

func noFollow(c *http.Client) *http.Client {
	if c == nil {
		c = Client(nil)
	}
	cp := *recorded(c)
	cp.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &cp
}

func isRedirect(status int) bool {
	switch status {
	case 301, 302, 303, 307, 308:
		return true
	default:
		return false
	}
}

func acquireHost(ctx context.Context, raw string) (func(), error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" {
		return func() {}, nil
	}
	n, sems := HostParallel, hostSem
	if n <= 0 {
		n = 4
	}
	if SweepParallel > 0 && ctx.Value(sweepKey{}) != nil {
		n, sems = SweepParallel, sweepSem
	}
	host := strings.ToLower(u.Hostname())
	cacheMu.Lock()
	sem, ok := sems[host]
	if !ok {
		sem = make(chan struct{}, n)
		sems[host] = sem
	}
	cacheMu.Unlock()
	select {
	case <-ctx.Done():
		return func() {}, ctx.Err()
	case sem <- struct{}{}:
		return func() { <-sem }, nil
	}
}

func mustURL(raw string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil {
		return &url.URL{}
	}
	return u
}

// followable says whether a redirect from raw to next is followed: when
// next is on raw's site. A redirect to a third party (an asset host, an
// identity provider) is recorded with its Location, and that party's
// page is never reported as the target's.
func followable(raw, next string) bool {
	if SameHostOnly {
		return hostOf(raw) == hostOf(next)
	}
	return SameSite(raw, next)
}

// SameSite says whether other belongs to the site of page, the way
// redirects are followed: with a scope, when the scope allows other's
// host; without one, when both hosts share a Site (an address is only
// itself). A bundle on cdn.example.com and an API on api.example.com
// belong to www.example.com; a library on a third-party CDN does not.
func SameSite(page, other string) bool {
	if !egress.HasScope() && !egress.AllowsURL(other) {
		egress.NotePortSkip(other) // the targets hold its host to another port
		return false
	}
	if egress.HasScope() {
		if !inScope(other) {
			egress.NotePortSkip(other)
			return false
		}
		return true
	}
	a, b := hostOf(page), hostOf(other)
	if a == "" || b == "" {
		return true
	}
	return Site(a) == Site(b)
}

// Site is what a run without a scope keeps to from a host: its
// registrable domain, or the host itself (an address, a name without one).
// Chrome is held to the sites of the pages it is pointed at the same way.
func Site(host string) string {
	host = strings.ToLower(host)
	if d := normalize.RegistrableDomain(host); d != "" {
		return d
	}
	return host
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

func inScope(raw string) bool {
	return !egress.HasScope() || egress.AllowsURL(raw)
}

// scopeErr is nil for a URL the scope allows, else why it is not requested:
// its host is outside, or in scope on another port only (-allow HOST:PORT).
func scopeErr(raw string) error {
	if inScope(raw) {
		return nil
	}
	if u, err := url.Parse(raw); err == nil && egress.Allows(u.Hostname()) {
		return neterr.ErrOutOfPort
	}
	return neterr.ErrOutOfScope
}

// HasSession says whether the run sends a session: a cookie, an
// Authorization header, or a header whose name says it carries a token
// or a key.
func HasSession() bool {
	extraMu.RLock()
	defer extraMu.RUnlock()
	for k, vs := range Extra {
		if len(vs) > 0 && SessionHeader(k, vs[0]) {
			return true
		}
	}
	return false
}

// SessionHeader says a header with this value carries a session: a cookie,
// an authorization, a token.
func SessionHeader(k, v string) bool {
	if v == "" {
		return false
	}
	k = strings.ToLower(k)
	for _, w := range []string{"cookie", "auth", "token", "session", "key", "secret", "csrf", "xsrf"} {
		if strings.Contains(k, w) {
			return true
		}
	}
	return false
}
