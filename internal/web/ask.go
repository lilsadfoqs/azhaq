package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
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

	sum  [32]byte // of the body
	size int      // of the body without the name asked for
	bare [32]byte // of the same
	loc  string   // Location without the name asked for
}

// Client asks at a pace, and slows down when the target says so.
type Client struct {
	HTTP   *http.Client
	Header http.Header
	Rate   float64 // requests a second, 0 for no limit

	mu    sync.Mutex
	next  time.Time
	Asked int
}

func NewClient(conns int, rate float64, h http.Header) *Client {
	t := &http.Transport{
		Proxy:               http.ProxyFromEnvironment,
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
		MaxIdleConnsPerHost: conns,
		MaxConnsPerHost:     conns,
		IdleConnTimeout:     30 * time.Second,
	}
	return &Client{Rate: rate, Header: h, HTTP: &http.Client{
		Transport:     t,
		Timeout:       20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (c *Client) turn(ctx context.Context) error {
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

// Get asks once, and again after a failure or a request to slow down.
func (c *Client) Get(ctx context.Context, u *url.URL) *Answer {
	var a *Answer
	for try := 0; try < 3; try++ {
		if c.turn(ctx) != nil {
			return &Answer{URL: u}
		}
		a = c.get(ctx, u)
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

func (c *Client) get(ctx context.Context, u *url.URL) *Answer {
	a := &Answer{URL: u, Header: http.Header{}}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return a
	}
	for k, v := range c.Header {
		req.Header[k] = v
	}
	if h := c.Header.Get("Host"); h != "" {
		req.Host = h
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return a
	}
	defer resp.Body.Close()
	a.Body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBody))
	a.Status, a.Header, a.Location = resp.StatusCode, resp.Header, resp.Header.Get("Location")
	a.Type, _, _ = strings.Cut(strings.ToLower(resp.Header.Get("Content-Type")), ";")
	a.measure()
	return a
}

// measure takes the name asked for out of the answer, so that a page that
// repeats it looks the same for every name.
func (a *Answer) measure() {
	body, loc := a.Body, a.Location
	p := strings.TrimSuffix(a.URL.Path, "/")
	name := p[strings.LastIndexByte(p, '/')+1:]
	for _, n := range []string{name, url.PathEscape(name)} {
		if n != "" {
			body, loc = bytes.ReplaceAll(body, []byte(n), nil), strings.ReplaceAll(loc, n, "")
		}
	}
	a.sum, a.size, a.bare, a.loc = sha256.Sum256(a.Body), len(body), sha256.Sum256(body), loc
}

// like says whether two answers are one page: the same status and Location,
// and the same text or nearly the same length. Both are looked at with and
// without the name asked for: a name as short as "e" is all over any page, and
// taking it out would make one page look like another.
func (a *Answer) like(b *Answer) bool {
	if a.Status != b.Status || a.loc != b.loc && a.Location != b.Location {
		return false
	}
	near := func(m, n int) bool { return max(m-n, n-m) <= max(16, max(m, n)/50) }
	return a.sum == b.sum || a.bare == b.bare || near(len(a.Body), len(b.Body)) || near(a.size, b.size)
}
