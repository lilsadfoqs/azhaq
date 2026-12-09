package browser

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/cdproto/network"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// A request azhaq refuses is blocked from the moment it is refused, in
// either order of Chrome's events, and is not one that did not load.
func TestRefusedRequestIsBlockedWhateverTheOrder(t *testing.T) {
	sent := func(id string) *network.EventRequestWillBeSent {
		return &network.EventRequestWillBeSent{RequestID: network.RequestID(id), Type: network.ResourceTypeImage, Request: &network.Request{Method: "GET", URL: "https://cdn.example/" + id}}
	}
	for _, refusedFirst := range []bool{false, true} {
		l := newPageLog("main", nil)
		if refusedFirst {
			l.refused("a", "net::ERR_BLOCKED_BY_CLIENT")
			l.requestSent(sent("a"))
		} else {
			l.requestSent(sent("a"))
			l.refused("a", "net::ERR_BLOCKED_BY_CLIENT")
		}
		l.requestSent(sent("b")) // still on its way
		rec, unloaded, total := l.snapshot()
		if unloaded != 1 || total != 1 || l.unloaded() != 1 || l.inflight() != 1 {
			t.Errorf("refused first %v: unloaded %d of %d (%d, %d in flight), want 1 of 1", refusedFirst, unloaded, total, l.unloaded(), l.inflight())
		}
		if e := rec.Network[0]; !e.blocked || !e.done || e.Error != "net::ERR_BLOCKED_BY_CLIENT" {
			t.Errorf("refused first %v: entry %+v", refusedFirst, e)
		}
		// Chrome's own report of it changes nothing.
		l.failed(&network.EventLoadingFailed{RequestID: "a", ErrorText: "net::ERR_BLOCKED_BY_CLIENT"})
		if _, unloaded, _ := l.snapshot(); unloaded != 1 {
			t.Errorf("refused first %v: after Chrome's report, unloaded %d", refusedFirst, unloaded)
		}
	}
}

// Chrome's report of a refusal reaches the page's log late (held here until
// the page is read): the picture is still not partial, and the wait for the
// page's assets does not wait for the refused ones. Without the mark made as
// the request is refused, the wait runs out and they count as not loaded.
func TestRefusedAssetsAreNotUnloadedBeforeChromeReportsThem(t *testing.T) {
	b := startChrome(t)
	b.Wait = -1
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	b.failedHook = func(ctx context.Context, ev *network.EventLoadingFailed) {
		if strings.HasPrefix(ev.ErrorText, "net::ERR_BLOCKED_BY_CLIENT") {
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}
	cdn := newRecorder(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "x") })
	defer cdn.Close()
	cu, _ := url.Parse(cdn.URL)
	o := "http://localhost:" + cu.Port()
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<html><body><link rel=stylesheet href="%s/a.css"><script src="%s/a.js"></script><img src="%s/a.png"></body></html>`, o, o, o)
	}))
	defer site.Close()
	fetch.Reset()
	egress.SetScope(func(h string) bool { return h == "127.0.0.1" })
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	start := time.Now()
	p, err := b.Load(ctx, site.URL+"/", true)
	if err != nil {
		t.Fatal(err)
	}
	if p.Unloaded != 0 || p.Partial {
		t.Errorf("unloaded %d of %d, partial %v: assets refused for the scope are not assets that did not load", p.Unloaded, p.Resources, p.Partial)
	}
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("the page waited %v for requests it had refused", d)
	}
	blocked := 0
	for _, e := range p.Record.Network {
		if strings.HasPrefix(e.URL, o) && e.blocked {
			blocked++
		}
	}
	if blocked != 3 {
		t.Errorf("%d of the 3 refused assets are blocked in the record: %+v", blocked, p.Record.Network)
	}
	if got := cdn.got(); len(got) != 0 {
		t.Errorf("a host outside the scope was asked for %q", got)
	}
}
