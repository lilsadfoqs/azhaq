package web

import (
	"context"
	"encoding/hex"
	"io"
	"net/url"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/prints"
)

// Sites looks at the front page of each name, https first, and writes what
// answers there and what it runs. It gives the sites.
func Sites(ctx context.Context, c *Client, names []string, threads int, w io.Writer) (all []Site) {
	var wg sync.WaitGroup
	var mu sync.Mutex
	next := make(chan string)
	for range max(1, threads) {
		wg.Go(func() {
			for name := range next {
				if u, a := front(ctx, c, name, w); u != nil {
					k := face(a)
					mu.Lock()
					all = append(all, Site{u, hex.EncodeToString(k[:])})
					mu.Unlock()
				}
			}
		})
	}
	for _, name := range names {
		if ctx.Err() != nil {
			break
		}
		next <- name
	}
	close(next)
	wg.Wait()
	return all
}

// A Site is where a name answers. Two with one face show the same page.
type Site struct {
	URL  *url.URL
	Face string
}

// front gives the first address of a name that answers, and its page: the one
// it leads to when that is its own.
func front(ctx context.Context, c *Client, name string, w io.Writer) (at *url.URL, page *Answer) {
	for _, scheme := range []string{"https", "http"} {
		u := &url.URL{Scheme: scheme, Host: name, Path: "/"}
		a := c.once(ctx, u)
		if a.Status == 0 {
			continue
		}
		to, _ := u.Parse(a.Location)
		if scheme == "http" && at != nil && to != nil && to.Scheme == "https" && to.Hostname() == name {
			continue // it only leads to the one above
		}
		if at == nil {
			at, page = u, a
		}
		_, title := read(a)
		r := &Run{Client: c, Sink: NewSink(w), Prints: prints.Load(), known: map[string]string{}}
		r.Sink.Add("/", Fact{Kind: "site", URL: u.String(), Status: a.Status, Length: len(a.Body), Type: a.Type, Title: title, Location: a.Location, Rule: "front page", Check: "curl -ski '" + u.String() + "'"})
		r.products(a, "/")
		// Many front pages only lead to the page that shows what it is.
		if a.Status/100 == 3 && to != nil && strings.EqualFold(to.Hostname(), name) && to.Scheme == scheme {
			if b := c.once(ctx, to); b.Status != 0 {
				if at == u {
					page = b
				}
				r.products(b, to.RequestURI())
				if _, title := read(b); title != "" {
					r.Sink.Add(to.Path, Fact{Kind: "site", URL: to.String(), Status: b.Status, Length: len(b.Body), Type: b.Type, Title: title, Rule: "front page", From: u.String(), Check: "curl -ski '" + to.String() + "'"})
				}
			}
		}
	}
	return at, page
}

// once asks once more only when the target wants it slower: most names that do
// not answer have no site at all.
func (c *Client) once(ctx context.Context, u *url.URL) *Answer {
	if c.turn(ctx) != nil {
		return &Answer{URL: u}
	}
	if a := c.get(ctx, "GET", u, "", nil); a.Status != 429 {
		return a
	}
	return c.Get(ctx, u)
}
