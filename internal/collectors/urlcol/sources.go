package urlcol

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/answer"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
)

// source lists the archived URLs of a domain and its subdomains, page by
// page. add receives each page as it comes, so a source that fails half
// way keeps what it got.
type source struct {
	name   string
	needs  string // provider key name; "" when none is needed
	can    int    // the filters it applies (by*); the others are not applied to its URLs
	server bool   // it applies them in its own query, so its answer holds only what passed
	fetch  func(ctx context.Context, g *getter, domain string, key string, add func([]rec)) (pages int, err error)
	byPage bool // its time (-urls-timeout) is for each page, not for the whole source
}

// rec is one URL an archive gave, with the time of its capture as the
// archive states it ("" when the archive gives none).
type rec struct {
	url, at string
}

// recs is urls with no capture time.
func recs(urls []string) []rec {
	out := make([]rec, len(urls))
	for i, u := range urls {
		out[i] = rec{url: u}
	}
	return out
}

// captureTime reads an archive's time of capture: a CDX timestamp
// (YYYYMMDDhhmmss, or a prefix of it) or an ISO 8601 time, as RFC 3339 in
// UTC; "" for what is neither.
func captureTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	if len(s) >= 8 && len(s) <= 14 && strings.Trim(s, "0123456789") == "" {
		layout := "20060102150405"[:len(s)]
		if len(s) == 9 || len(s) == 11 || len(s) == 13 {
			return ""
		}
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
		return ""
	}
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999", "2006-01-02 15:04:05", "2006-01-02"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339)
		}
	}
	return ""
}

func allSources() []source {
	return []source{
		{name: "wayback", can: byStatus | byMime | byDate, server: true, byPage: true, fetch: wayback},
		{name: "commoncrawl", can: byStatus | byMime | byDate, server: true, fetch: commonCrawl},
		{name: "otx", can: byStatus, fetch: otx},
		{name: "urlscan", can: byStatus | byMime | byDate, fetch: urlscan},
		{name: "arquivo", can: byStatus | byMime | byDate, server: true, fetch: arquivo},
	}
}

// getter sends the requests of one source: a pause between requests,
// backoff on 429 and 503, and a cap on pages.
type getter struct {
	client   *http.Client
	pause    time.Duration
	maxPages int
	retries  int // asked again after a refusal or a network error; -1: a 429 or 503 until the time is spent, a network error 3 times
	last     time.Time
	// What the requests cost, for the source's row.
	tries   int           // requests sent, retries included
	retried int           // sent again
	waited  time.Duration // spent waiting between tries
	header  http.Header
	apex    bool    // the domain's own host only, not its subdomains
	filters Filters // sent to the archive
	base    string  // replaces the source's address
	capped  bool    // the source stopped at its page cap with more to read
	// pageTimeout is the time of each page; 0: the source's time covers all.
	pageTimeout time.Duration
	raw         bool // only what gau would print: urlscan's page URLs, not its task URLs
	// What the filters did to the rows, for the source's row: the rows left
	// out by flag, and the rows with no status or type to judge.
	out              map[string]int
	noStatus, noType int
}

// at is the source's address: the override, or def.
func (g *getter) at(def string) string {
	if g.base != "" {
		return g.base
	}
	return def
}

// pageCtx is the context of one page's requests.
func (g *getter) pageCtx(ctx context.Context) (context.Context, context.CancelFunc) {
	if g.pageTimeout > 0 {
		return context.WithTimeout(ctx, g.pageTimeout)
	}
	return ctx, func() {}
}

// pattern is the CDX url parameter: the host alone, or with its subdomains.
func (g *getter) pattern(domain string) string {
	if g.apex {
		return domain + "/*"
	}
	return "*." + domain + "/*"
}

// errStatus is an answer other than 200, 429 or 503.
type errStatus struct {
	host string
	code int
}

func (e errStatus) Error() string { return fmt.Sprintf("%s answered %d", e.host, e.code) }

// errAnswer is a 200 whose body is an error (a quota page, a JSON error),
// not data: the archive has not answered.
type errAnswer struct {
	host, why string
}

func (e errAnswer) Error() string {
	return fmt.Sprintf("%s answered 200 with an error, not URLs: %s", e.host, e.why)
}

// errTried is a request that kept failing: what it was told, how many
// tries it took, and why it stopped.
type errTried struct {
	tries  int
	why    string        // "429 Too Many Requests", "connection refused"
	waited time.Duration // spent waiting between the tries
	short  string        // why it stopped before its tries were spent
	pages  int           // read before it
}

func (e errTried) Error() string {
	try := "tries"
	if e.tries == 1 {
		try = "try"
	}
	s := fmt.Sprintf("failed after %d %s, %s", e.tries, try, e.why)
	if e.waited >= time.Second/2 {
		s += fmt.Sprintf(" (waited %s)", e.waited.Round(time.Second))
	}
	if e.short != "" {
		s += "; " + e.short
	}
	if e.pages > 0 {
		s += fmt.Sprintf("; %d pages were read before", e.pages)
	}
	return s
}

// backoff is the wait before each retry when the server names none; past
// the table the last wait repeats.
var backoff = []time.Duration{2 * time.Second, 5 * time.Second, 10 * time.Second, 20 * time.Second, 30 * time.Second}

// netTries is how many times a network error is retried when -retries is
// not given.
const netTries = 3

// waitFor is the wait before retry number attempt.
func waitFor(attempt int) time.Duration { return backoff[min(attempt, len(backoff)-1)] }

func (g *getter) get(ctx context.Context, raw string) ([]byte, error) {
	body, err := g.open(ctx, raw)
	if err != nil {
		return nil, err
	}
	defer body.Close() //nolint:errcheck // Response cleanup after the read.
	return io.ReadAll(io.LimitReader(body, 64<<20))
}

// open sends the request and returns the body of a 200 answer for the
// caller to read and close. A 429 or 503 is asked again after the
// Retry-After it names (seconds or a date, however long) or after 2, 5, 10,
// 20 and then 30 s, for as long as the time of the source and of the run
// allows (-retries N makes it N times); a network error is asked again 3
// times (or N). A wait that is longer than the time left ends the request
// at once, with the reason, and not at the deadline with none.
func (g *getter) open(ctx context.Context, raw string) (io.ReadCloser, error) {
	var waited time.Duration
	// retry says whether another try may follow the one numbered attempt,
	// and if so after what wait; short says why not, when time is the reason.
	retry := func(attempt int, limited bool, hinted time.Duration, why string) (wait time.Duration, err error) {
		allowed := g.retries
		if g.retries < 0 {
			allowed = netTries
			if limited {
				allowed = math.MaxInt
			}
		}
		if attempt >= allowed {
			return 0, errTried{tries: attempt + 1, why: why, waited: waited}
		}
		wait = waitFor(attempt)
		if hinted > 0 {
			wait = hinted
		}
		if dl, ok := ctx.Deadline(); ok && time.Until(dl) <= wait {
			return 0, errTried{tries: attempt + 1, why: why, waited: waited, short: fmt.Sprintf("the %s to wait is more than the %s left (-urls-timeout or -timeout)", wait.Round(time.Second), max(time.Until(dl), 0).Round(time.Second))}
		}
		return wait, nil
	}
	pause := func(d time.Duration, attempt int, why string) error {
		if err := sleep(ctx, d); err != nil {
			return errTried{tries: attempt + 1, why: why, waited: waited, short: "the time (-urls-timeout or -timeout) ran out while waiting"}
		}
		waited += d
		g.waited += d
		g.retried++
		return nil
	}
	for attempt := 0; ; attempt++ {
		if wait := g.pause - time.Since(g.last); wait > 0 {
			if err := sleep(ctx, wait); err != nil {
				return nil, err
			}
		}
		g.last = time.Now()
		req, err := http.NewRequestWithContext(ledger.WithAttempt(ctx, attempt+1), http.MethodGet, raw, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", fetch.ToolAgent)
		req.Header.Set("Accept", "application/json")
		for k, vs := range g.header {
			req.Header[k] = vs
		}
		g.tries++
		resp, err := g.client.Do(req)
		if err != nil {
			// An archive that refuses or drops connections for a while
			// (after a large query) is asked again, as a 503 would be.
			if ctx.Err() != nil {
				return nil, err
			}
			why := netReason(err)
			wait, stop := retry(attempt, false, 0, why)
			if stop != nil {
				return nil, stop
			}
			if err := pause(wait, attempt, why); err != nil {
				return nil, err
			}
			continue
		}
		fetch.BoundNote(resp, "archive "+hostOf(raw)) // a stream that never ends is cut, and the run says so
		if resp.StatusCode == http.StatusOK {
			body, why := answer.Screen(resp.Body)
			if why != "" {
				body.Close() //nolint:errcheck // Response cleanup after the read.
				return nil, errAnswer{host: hostOf(raw), why: why}
			}
			return body, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close() //nolint:errcheck // Response cleanup after the read.
		switch resp.StatusCode {
		case http.StatusTooManyRequests, http.StatusServiceUnavailable:
			why := statusReason(resp)
			hinted := retryAfter(resp.Header.Get("Retry-After"))
			if hinted > 0 {
				why += fmt.Sprintf(", Retry-After %s", hinted.Round(time.Second))
			}
			wait, stop := retry(attempt, true, hinted, why)
			if stop != nil {
				return nil, stop
			}
			if err := pause(wait, attempt, why); err != nil {
				return nil, err
			}
		default:
			return nil, errStatus{host: hostOf(raw), code: resp.StatusCode}
		}
	}
}

// statusReason is "429 Too Many Requests".
func statusReason(resp *http.Response) string {
	if resp.Status != "" {
		return resp.Status
	}
	return fmt.Sprintf("%d %s", resp.StatusCode, http.StatusText(resp.StatusCode))
}

// netReason is a network error without the URL it names.
func netReason(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		err = ue.Err
	}
	return err.Error()
}

// retryAfter reads a Retry-After header: seconds, or an HTTP date; 0 when
// there is none.
func retryAfter(h string) time.Duration {
	h = strings.TrimSpace(h)
	if n, err := strconv.Atoi(h); err == nil && n > 0 {
		return time.Duration(n) * time.Second
	}
	if at, err := http.ParseTime(h); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// limited marks how many pages a source had read before a request failed.
func limited(err error, pages int) error {
	if l, ok := err.(errTried); ok {
		l.pages = pages
		return l
	}
	return err
}

// Wayback Machine CDX API, page by page as gau reads it. showNumPages tells
// how many pages there are, and the pages are read in order, each a short
// request: a page of a large domain at the server's default size is tens of
// MB and takes minutes, and no answer should be cut for it. A page with no
// rows is skipped. A page that fails after its retries is left and the next
// one tried; three in a row, or one past the time of a page (-urls-timeout),
// end the reading, and the error says how many pages were read of how many.
// Where the archive gives no page count the pages are read until it says 400
// or sends no body. Each page is read row by row, so what arrived before
// the time ran out counts.
var waybackBase = "https://web.archive.org/cdx/search/cdx"

// waybackPageSize is the index blocks of a page (up to 3,000 rows each); the
// archive's default is 50.
var waybackPageSize = 10

func wayback(ctx context.Context, g *getter, domain, _ string, add func([]rec)) (int, error) {
	q := url.Values{"url": {g.pattern(domain)}, "output": {"json"}, "collapse": {"urlkey"}, "fl": {"timestamp,original"}, "pageSize": {strconv.Itoa(waybackPageSize)}}
	g.filters.params(q, cdxWayback)
	total, err := waybackPages(ctx, g, q)
	if err != nil {
		return 0, limited(err, 0)
	}
	last := g.maxPages
	if total > 0 {
		last = min(total, g.maxPages)
	}
	read, failed, streak := 0, 0, 0
	var first error
	firstAt := 0
	for page := 0; page < last; page++ {
		if ctx.Err() != nil {
			return read, waybackFailed(read, total, firstAt, first, ctx.Err())
		}
		q.Set("page", strconv.Itoa(page))
		n, err := waybackPage(ctx, g, q, add)
		if err == nil {
			read++
			streak = 0
			if n == 0 && total == 0 {
				return read, nil
			}
			continue
		}
		var st errStatus
		if total == 0 {
			if page > 0 && errors.As(err, &st) && st.code == http.StatusBadRequest {
				return read, nil
			}
			return read, waybackFailed(read, total, page, nil, err)
		}
		if first == nil {
			first, firstAt = err, page
		}
		failed++
		streak++
		if streak == 3 || errors.Is(err, errPageTime) || ctx.Err() != nil {
			break
		}
	}
	if failed > 0 {
		return read, waybackFailed(read, total, firstAt, first, nil)
	}
	g.capped = total == 0 || total > g.maxPages // no count: the loop ended at the cap
	return read, nil
}

// errPageTime marks a page that took more than a page's time.
var errPageTime = errors.New("took more than -urls-timeout")

// waybackFailed words how far the reading got: pages read of the total
// (when the archive gave one), and the first page that failed.
func waybackFailed(read, total, at int, why, run error) error {
	of := strconv.Itoa(read)
	if total > 0 {
		of = fmt.Sprintf("%d of %d", read, total)
	}
	switch {
	case why != nil:
		return fmt.Errorf("%s pages read; page %d failed: %w", of, at, why)
	case run != nil:
		return fmt.Errorf("%s pages read: %w", of, run)
	}
	return fmt.Errorf("%s pages read", of)
}

// waybackPages asks how many pages the query has: 0 when the archive does
// not say. A refusal (429, 503, a network error) is an error, as for any
// request; any other answer is only no count.
func waybackPages(ctx context.Context, g *getter, q url.Values) (int, error) {
	c := url.Values{}
	for k, v := range q {
		if k != "output" && k != "fl" && k != "collapse" {
			c[k] = v
		}
	}
	c.Set("showNumPages", "true")
	pctx, cancel := g.pageCtx(ctx)
	defer cancel()
	body, err := g.get(pctx, g.at(waybackBase)+"?"+c.Encode())
	if err != nil {
		var tried errTried
		if errors.As(err, &tried) {
			return 0, err
		}
		return 0, nil
	}
	n, err := strconv.Atoi(strings.Trim(strings.TrimSpace(string(body)), `[]"`))
	if err != nil || n < 1 {
		return 0, nil
	}
	return n, nil
}

// waybackPage reads one page; n is its bytes, 0 for an empty answer.
func waybackPage(ctx context.Context, g *getter, q url.Values, add func([]rec)) (n int, err error) {
	pctx, cancel := g.pageCtx(ctx)
	defer cancel()
	defer func() {
		if err != nil && ctx.Err() == nil && pctx.Err() != nil {
			err = fmt.Errorf("%w (%s)", errPageTime, g.pageTimeout)
		}
	}()
	body, err := g.open(pctx, g.at(waybackBase)+"?"+q.Encode())
	if err != nil {
		return 0, err
	}
	defer body.Close() //nolint:errcheck // Response cleanup after the read.
	cb := &countReader{r: body}
	if _, err := cdxRows(cb, add); err != nil {
		return cb.n, err
	}
	return cb.n, nil
}

// countReader counts the bytes read through it.
type countReader struct {
	r io.Reader
	n int
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += n
	return n, err
}

// cdxRows reads a CDX JSON answer ([["timestamp","original"], ["2024…",
// "http://…"], …]) as it arrives and adds the URLs in batches; it returns how
// many it read. The first row names the columns; an answer without it is
// one column of URLs.
func cdxRows(body io.Reader, add func([]rec)) (int, error) {
	dec := json.NewDecoder(body)
	if tok, err := dec.Token(); err == io.EOF {
		return 0, nil
	} else if err != nil {
		return 0, err
	} else if d, ok := tok.(json.Delim); !ok || d != '[' {
		return 0, fmt.Errorf("not a JSON array")
	}
	n := 0
	urlAt, timeAt := 0, -1
	var batch []rec
	defer func() {
		if len(batch) > 0 {
			add(batch)
		}
	}()
	for dec.More() {
		var row []string
		if err := dec.Decode(&row); err != nil {
			return n, err
		}
		if len(row) == 0 {
			continue
		}
		if i := slices.Index(row, "original"); i >= 0 {
			urlAt, timeAt = i, slices.Index(row, "timestamp")
			continue
		}
		if urlAt >= len(row) || row[urlAt] == "" {
			continue
		}
		r := rec{url: row[urlAt]}
		if timeAt >= 0 && timeAt < len(row) {
			r.at = captureTime(row[timeAt])
		}
		batch = append(batch, r)
		n++
		if len(batch) == 1000 {
			add(batch)
			batch = nil
		}
	}
	return n, nil
}

// Common Crawl: the newest index from collinfo.json, paged.
var commonCrawlInfo = "https://index.commoncrawl.org/collinfo.json"

func commonCrawl(ctx context.Context, g *getter, domain, _ string, add func([]rec)) (int, error) {
	body, err := g.get(ctx, g.at(commonCrawlInfo))
	if err != nil {
		return 0, limited(err, 0)
	}
	var indexes []struct {
		CDXAPI string `json:"cdx-api"`
	}
	if err := json.Unmarshal(body, &indexes); err != nil || len(indexes) == 0 || indexes[0].CDXAPI == "" {
		return 0, fmt.Errorf("no Common Crawl index listed")
	}
	api := indexes[0].CDXAPI
	q := url.Values{"url": {g.pattern(domain)}, "output": {"json"}, "fl": {"url,timestamp"}}
	g.filters.params(q, cdxPywb)
	n := 1
	if body, err := g.get(ctx, api+"?"+q.Encode()+"&showNumPages=true"); err == nil {
		var p struct {
			Pages int `json:"pages"`
		}
		if json.Unmarshal(body, &p) == nil && p.Pages > 0 {
			n = p.Pages
		}
	} else if noCaptures(err) {
		return 0, nil
	} else {
		return 0, limited(err, 0)
	}
	for page := 0; page < n && page < g.maxPages; page++ {
		q.Set("page", strconv.Itoa(page))
		body, err := g.get(ctx, api+"?"+q.Encode())
		if noCaptures(err) {
			return page, nil
		}
		if err != nil {
			return page, limited(err, page)
		}
		add(pywbRows(body))
	}
	g.capped = n > g.maxPages
	return min(n, g.maxPages), nil
}

// noCaptures: Common Crawl answers 404 for a name its index holds nothing
// under, which is an empty answer, not a failure.
func noCaptures(err error) bool {
	var st errStatus
	return errors.As(err, &st) && st.code == http.StatusNotFound
}

// AlienVault OTX URL list: 500 per page until has_next is false. A name
// with a subdomain is asked as a hostname (that host alone), or, when its
// subdomains are wanted, as its registered domain, as gau does.
var otxBase = "https://otx.alienvault.com/api/v1/indicators"

func otxTarget(domain string, apex bool) (category, name string) {
	reg := normalize.RegistrableDomain(domain)
	switch {
	case reg == "" || reg == domain:
		return "domain", domain
	case apex:
		return "hostname", domain
	}
	return "domain", reg
}

func otx(ctx context.Context, g *getter, domain, _ string, add func([]rec)) (int, error) {
	category, name := otxTarget(domain, g.apex)
	for page := 1; page <= g.maxPages; page++ {
		body, err := g.get(ctx, fmt.Sprintf("%s/%s/%s/url_list?limit=500&page=%d", g.at(otxBase), category, url.PathEscape(name), page))
		if err != nil {
			return page - 1, limited(err, page-1)
		}
		var r struct {
			HasNext  bool `json:"has_next"`
			FullSize int  `json:"full_size"`
			URLList  []struct {
				URL      string `json:"url"`
				Date     string `json:"date"`
				HTTPCode int    `json:"httpcode"` // 0 when OTX has none
			} `json:"url_list"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return page - 1, fmt.Errorf("page %d: %w", page, err)
		}
		var urls []rec
		for _, u := range r.URLList {
			code := ""
			if u.HTTPCode > 0 {
				code = strconv.Itoa(u.HTTPCode)
			}
			if g.judge(code, "", byStatus) {
				urls = append(urls, rec{url: u.URL, at: captureTime(u.Date)})
			}
		}
		add(urls)
		// has_next is sometimes false while full_size says more remain.
		if len(r.URLList) == 0 || (!r.HasNext && r.FullSize <= page*500) {
			return page, nil
		}
	}
	g.capped = true
	return g.maxPages, nil
}

// urlscan.io search: page and task URLs of public scans, 100 per page
// without a key, paged with search_after.
var urlscanBase = "https://urlscan.io/api/v1/search/"

func urlscan(ctx context.Context, g *getter, domain, key string, add func([]rec)) (int, error) {
	if key != "" {
		g.header = http.Header{"Api-Key": {key}}
	}
	after := ""
	for page := 1; page <= g.maxPages; page++ {
		q := url.Values{"q": {urlscanQuery(domain, g.filters)}, "size": {"100"}}
		if after != "" {
			q.Set("search_after", after)
		}
		body, err := g.get(ctx, g.at(urlscanBase)+"?"+q.Encode())
		if err != nil {
			return page - 1, limited(err, page-1)
		}
		var r struct {
			Results []struct {
				Page struct {
					URL      string `json:"url"`
					Status   string `json:"status"`
					MimeType string `json:"mimeType"`
				} `json:"page"`
				Task struct {
					URL  string `json:"url"`
					Time string `json:"time"`
				} `json:"task"`
				Sort []json.RawMessage `json:"sort"`
			} `json:"results"`
			HasMore bool `json:"has_more"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			return page - 1, fmt.Errorf("page %d: %w", page, err)
		}
		var urls []rec
		for _, x := range r.Results {
			at := captureTime(x.Task.Time)
			// The scan's status and type are those of its page, and of the
			// URL that was submitted for it.
			if g.judge(x.Page.Status, x.Page.MimeType, byStatus|byMime) {
				urls = append(urls, rec{url: x.Page.URL, at: at})
				if !g.raw {
					urls = append(urls, rec{url: x.Task.URL, at: at})
				}
			}
		}
		add(urls)
		if !r.HasMore || len(r.Results) == 0 {
			return page, nil
		}
		var parts []string
		for _, v := range r.Results[len(r.Results)-1].Sort {
			parts = append(parts, strings.Trim(string(v), `"`))
		}
		after = strings.Join(parts, ",")
	}
	g.capped = true
	return g.maxPages, nil
}

// urlscanQuery is the search for a domain, within the dates when given.
func urlscanQuery(domain string, f Filters) string {
	q := "domain:" + domain
	if f.From != "" {
		q += " AND date:>=" + dateBound(f.From, false)
	}
	if f.To != "" {
		q += " AND date:<=" + dateBound(f.To, true)
	}
	return q
}

// dateBound is the first (or last) day a YYYY, YYYYMM, YYYYMMDD or
// YYYYMMDDhhmmss value stands for, as 2006-01-02.
func dateBound(d string, last bool) string {
	d = d[:min(len(d), 8)]
	for len(d) < 8 {
		switch len(d) {
		case 4:
			d += "01"
			if last {
				d = d[:4] + "12"
			}
		case 6:
			d += "01"
			if last {
				t, _ := time.Parse("200601", d[:6])
				d = t.AddDate(0, 1, -1).Format("20060102")
			}
		}
	}
	return d[:4] + "-" + d[4:6] + "-" + d[6:8]
}

// pywbRows reads a pywb CDX answer: one JSON object per line, the URL in
// "url" and the time of the capture in "timestamp".
func pywbRows(body []byte) []rec {
	var out []rec
	for _, line := range strings.Split(string(body), "\n") {
		var o struct {
			URL       string `json:"url"`
			Timestamp string `json:"timestamp"`
		}
		if json.Unmarshal([]byte(line), &o) == nil && o.URL != "" {
			out = append(out, rec{url: o.URL, at: captureTime(o.Timestamp)})
		}
	}
	return out
}

// arquivo.pt (Portuguese web archive, pywb): one request, one JSON object
// per line. It often holds what the Wayback Machine refuses to serve.
var arquivoBase = "https://arquivo.pt/wayback/cdx"

func arquivo(ctx context.Context, g *getter, domain, _ string, add func([]rec)) (int, error) {
	q := url.Values{"url": {g.pattern(domain)}, "output": {"json"}, "collapse": {"urlkey"}, "limit": {strconv.Itoa(arquivoLimit)}}
	g.filters.params(q, cdxPywb)
	body, err := g.get(ctx, g.at(arquivoBase)+"?"+q.Encode())
	if err != nil {
		return 0, limited(err, 0)
	}
	rows := pywbRows(body)
	add(rows)
	g.capped = len(rows) >= arquivoLimit
	return 1, nil
}

// arquivoLimit is how many rows the one request asks for.
const arquivoLimit = 10000
