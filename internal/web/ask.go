package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

const maxBody = 5 << 20 // a choice

// An Answer is what came back for one GET; redirects are not followed.
type Answer struct {
	URL      *url.URL
	Status   int // 0: no answer
	Header   http.Header
	Body     []byte
	Type     string
	Location string

	took time.Duration
	sum  [32]byte
	size int
	bin  bool
	once sync.Once
	set  map[string]bool
}

// slim lets go of the body of an answer that is only compared with others:
// there may be thousands of them.
func (a *Answer) slim() {
	a.words()
	a.Body, a.Header = nil, nil
}

// Client asks at a pace, and slows down when the target says so.
type Client struct {
	HTTP   *http.Client
	Header http.Header
	Rate   float64 // requests a second, 0 for no limit

	*pace
}

// A pace is kept by all who ask one target.
type pace struct {
	mu    sync.Mutex
	next  time.Time
	gates map[string]*gate
	conns int // at most, to one server

	Asked  int
	Failed map[string]int // requests without an answer, by why

	flying map[*Answer]string // asked and not answered yet
	cut    []string           // those that were when one was cut off
	cutAt  time.Time
	fine   bool // an answer came since then
}

// atCut gives what was being asked when an answer was cut off a moment ago.
func (p *pace) atCut() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if time.Since(p.cutAt) > time.Minute {
		return nil
	}
	return p.cut
}

func NewClient(conns int, rate float64, h http.Header) *Client {
	t := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: conns,
		MaxConnsPerHost:     conns,
		IdleConnTimeout:     30 * time.Second,
	}
	return &Client{pace: &pace{conns: conns}, Rate: rate, Header: h, HTTP: &http.Client{
		Transport:     t,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// sentKey is where a context holds the count of the requests made with it.
type sentKey struct{}

// count is of one ask, and of all of a run: some asks take minutes.
type count struct {
	atomic.Int64
	all *atomic.Int64
}

func (c *Client) turn(ctx context.Context) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if n, ok := ctx.Value(sentKey{}).(*count); ok {
		n.Add(1)
		n.all.Add(1)
	}
	c.mu.Lock()
	now := time.Now()
	at := now
	if c.next.After(at) {
		at = c.next
	}
	if c.Rate > 0 {
		c.next = at.Add(time.Duration(float64(time.Second) / c.Rate))
	}
	c.Asked++
	c.mu.Unlock()
	if d := at.Sub(now); d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return ctx.Err()
}

func (c *Client) hold(d time.Duration) {
	c.mu.Lock()
	if t := time.Now().Add(d); t.After(c.next) {
		c.next = t
	}
	c.mu.Unlock()
}

func (c *Client) Get(ctx context.Context, u *url.URL) *Answer { return c.Ask(ctx, "GET", u, "") }

// Ask asks once, and again after a failure or a request to slow down.
func (c *Client) Ask(ctx context.Context, method string, u *url.URL, body string) *Answer {
	return c.tries(ctx, u, func() *Answer { return c.get(ctx, method, u, body, nil) })
}

// Step sends one step of a probe as it is written.
func (c *Client) Step(ctx context.Context, base *url.URL, s prints.Step, jar http.CookieJar) *Answer {
	u := exact(base, s.Path)
	return c.tries(ctx, u, func() *Answer {
		return c.get(ctx, s.Method, u, s.Body, func(q *http.Request) {
			for k, v := range s.Header {
				if q.Header.Set(k, v); k == "Host" {
					q.Host = v
				}
			}
			for _, k := range jar.Cookies(base) {
				q.AddCookie(k)
			}
			q.URL = u
		}, func(p *http.Response) { jar.SetCookies(base, p.Cookies()) })
	})
}

func (c *Client) tries(ctx context.Context, u *url.URL, one func() *Answer) *Answer {
	var a *Answer
	for try := 0; try < 3; try++ {
		if c.turn(ctx) != nil {
			return &Answer{URL: u}
		}
		a = one()
		switch {
		case a.Status == 429 || a.Status == 503 && a.Header.Get("Retry-After") != "":
			wait := time.Duration(1<<try) * time.Second
			if s, err := strconv.Atoi(a.Header.Get("Retry-After")); err == nil && s > 0 && s <= 60 {
				wait = time.Duration(s) * time.Second
			}
			c.hold(wait)
		case a.Status != 0:
			return a
		}
	}
	return a
}

func (c *Client) get(ctx context.Context, method string, u *url.URL, body string, change func(*http.Request), then ...func(*http.Response)) *Answer {
	a := &Answer{URL: u, Header: http.Header{}}
	at := u.String()
	if u.Opaque != "" {
		at = u.Scheme + "://" + u.Host
	}
	req, err := http.NewRequestWithContext(ctx, method, at, strings.NewReader(body))
	if err != nil {
		return a
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if h := c.Header.Get("Host"); h != "" {
		req.Host = h
	}
	if change != nil {
		req.Header = req.Header.Clone()
		change(req)
	}
	g := c.gateOf(u.Host)
	g.enter()
	c.mu.Lock()
	if c.flying == nil {
		c.flying = map[*Answer]string{}
	}
	c.flying[a] = method + " " + at
	if body != "" {
		c.flying[a] += " " + body[:min(len(body), 300)]
	}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.flying, a)
		c.mu.Unlock()
	}()
	begin := time.Now()
	defer func() { g.leave(a.Status != 0, ctx.Err() == nil && time.Since(begin) > c.HTTP.Timeout/5) }() // a choice
	resp, err := c.HTTP.Do(req)
	if err != nil {
		c.failed(ctx, err)
		return a
	}
	defer resp.Body.Close()
	c.mu.Lock()
	c.fine = true
	c.mu.Unlock()
	for _, f := range then {
		f(resp)
	}
	a.Body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBody))
	a.took = time.Since(begin)
	a.Status, a.Header, a.Location = resp.StatusCode, resp.Header, resp.Header.Get("Location")
	a.Type, _, _ = strings.Cut(strings.ToLower(resp.Header.Get("Content-Type")), ";")
	a.sum, a.size, a.bin = sha256.Sum256(a.Body), len(a.Body), bytes.IndexByte(a.Body[:min(len(a.Body), 512)], 0) >= 0
	return a
}

// name is what was asked for last in the path.
func (a *Answer) name() string {
	p := strings.TrimSuffix(a.URL.Path, "/")
	return p[strings.LastIndexByte(p, '/')+1:]
}

var reWord = regexp.MustCompile(`[A-Za-z0-9_]{2,}`)

// eachWord gives the words of a text. What has a digit in it is none: keys and
// addresses in memory differ between two processes of one server.
func eachWord(b []byte, f func(string)) {
	for _, w := range reWord.FindAll(b, -1) {
		if !bytes.ContainsAny(w, "0123456789") {
			f(strings.ToLower(string(w)))
		}
	}
}

// words is the set of words of an answer.
func (a *Answer) words() map[string]bool {
	a.once.Do(func() {
		a.set = map[string]bool{}
		eachWord(a.Body[:min(len(a.Body), 1<<18)], func(w string) { a.set[w] = true })
	})
	return a.set
}

// goes says where an answer sends, without the directory, the name and the
// query asked for.
func (a *Answer) goes() string {
	loc := a.Location
	for range 2 { // it may be repeated in an escaped form, even twice
		if x, err := url.PathUnescape(loc); err == nil {
			loc = x
		}
	}
	if q, err := url.PathUnescape(a.URL.RawQuery); err == nil && q != "" {
		loc = strings.ReplaceAll(loc, "?"+q, "")
	}
	if dir := a.URL.Path[:strings.LastIndexByte(strings.TrimSuffix(a.URL.Path, "/"), '/')+1]; len(dir) > 1 {
		loc = strings.ReplaceAll(loc, dir, "/")
	}
	// The address of the server itself has names in it too: 127, 8080, http.
	loc = strings.ReplaceAll(loc, a.URL.Scheme+"://"+a.URL.Host, "")
	// Some servers leave odd characters at the end of a name out: /a! sends
	// on to /a.
	name := a.name()
	return without(without(loc, name), reOddEnd.ReplaceAllString(name, ""))
}

var reOddEnd = regexp.MustCompile(`[^\w.~-]+$`)

// without takes a name out of an address; a short one only where it stands by
// itself: a "t" is in most of them.
func without(s, name string) string {
	if name == "" {
		return s
	}
	if len(name) >= 6 {
		return strings.ReplaceAll(s, name, "")
	}
	alnum := func(c byte) bool { return c >= '0' && c <= '9' || c|32 >= 'a' && c|32 <= 'z' }
	var out strings.Builder
	for {
		i := strings.Index(s, name)
		if i < 0 {
			return out.String() + s
		}
		end := i + len(name)
		if i > 0 && alnum(s[i-1]) || end < len(s) && alnum(s[end]) {
			out.WriteString(s[:i+1])
			s = s[i+1:]
			continue
		}
		out.WriteString(s[:i])
		s = s[end:]
	}
}

// apart counts the words that one of two answers has and the other has not.
// Many pages repeat the address asked for, so the words of both addresses
// count in neither.
func apart(a, b *Answer) (n int) {
	names := strings.ToLower(a.URL.Path + " " + b.URL.Path)
	for _, x := range [][2]map[string]bool{{a.words(), b.words()}, {b.words(), a.words()}} {
		for w := range x[0] {
			if !x[1][w] && !strings.Contains(names, w) {
				n++
			}
		}
	}
	return n
}

// steady counts the words that two answers of one address have and two of
// others have not, and the other way round. A page that shows other words each
// time has some by chance: then other pairs of the four have as many, and it is
// 0 unless there are three times more (a choice).
func steady(a, again, x, y *Answer) int {
	n := pairs(a, again, x, y)
	if n > 0 && n <= 3*max(pairs(a, x, again, y), pairs(a, y, again, x)) {
		return 0
	}
	return n
}

func pairs(a, again, x, y *Answer) (n int) {
	names := strings.ToLower(a.URL.Path + " " + again.URL.Path + " " + x.URL.Path + " " + y.URL.Path)
	for _, p := range [][4]map[string]bool{{a.words(), again.words(), x.words(), y.words()}, {x.words(), y.words(), a.words(), again.words()}} {
		for w := range p[0] {
			if p[1][w] && !p[2][w] && !p[3][w] && !strings.Contains(names, w) {
				n++
			}
		}
	}
	return n
}

// fails: both are errors of the server that share nine words in ten, a choice.
// Such a page often says a little about what was asked for.
func (a *Answer) fails(b *Answer) bool {
	n := apart(a, b)
	return a.Status >= 500 && a.Status == b.Status && !a.bin && !b.bin && 20*n <= len(a.words())+len(b.words())+n
}

// like says whether two answers are one page, given how many words differ
// between two answers that are known to be one.
func (a *Answer) like(b *Answer, drift int) bool {
	if a.Status != b.Status || a.goes() != b.goes() && a.Location != b.Location {
		return false
	}
	if a.sum == b.sum {
		return true
	}
	if a.bin || b.bin {
		return a.bin == b.bin && a.size == b.size
	}
	// One word in twenty may differ by chance, but no more than two: a choice.
	// Two short pages differ by a word or not at all.
	slack := min(2, (len(a.words())+len(b.words()))/40)
	return apart(a, b) <= 2*drift+slack
}
