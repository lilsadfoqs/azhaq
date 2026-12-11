package dirscol

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// echoFormsApp answers the shell for the root, and a 500 page for everything
// under each prefix below. Each prefix's page writes the path asked the way one
// framework does: as it came, HTML-escaped (slashes as &#x2F;), URL-encoded
// (lower-case %2f), JSON-escaped (\/), and, for /repeat, more than once. /boom
// is a route with a page of its own; /extra answers its prefix's page with one
// more word; /admin has "admin" in its navigation text and another page of its
// own for itself.
func echoFormsApp(t *testing.T) (*httptest.Server, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var log []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		log = append(log, r.URL.Path)
		mu.Unlock()
		p := r.URL.Path
		first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
		page := func(path string) string {
			switch first {
			case "raw":
				return "<h1>Unexpected path: " + path + "</h1>"
			case "html":
				return "<h1>Cannot GET " + strings.ReplaceAll(path, "/", "&#x2F;") + "</h1>"
			case "url":
				return `<a href="/login?next=` + strings.ReplaceAll(url.QueryEscape(path), "%2F", "%2f") + `">sign in</a>`
			case "json":
				return `{"error":"no route","path":"` + strings.ReplaceAll(path, "/", `\/`) + `"}`
			case "repeat":
				return "<title>" + path + "</title><h1>" + path + "</h1><p>" + path + `</p><i>{"path":"` + strings.ReplaceAll(path, "/", `\/`) + `"}</i>`
			case "extra", "admin":
				return "<nav>home admin help</nav><h1>Unexpected path: " + path + "</h1>"
			}
			return ""
		}
		switch {
		case p == "/boom":
			w.WriteHeader(500)
			fmt.Fprint(w, "<h1>the database is down at "+p+"</h1>")
		case p == "/extra":
			w.WriteHeader(500)
			fmt.Fprint(w, page(p)+" try later")
		case p == "/admin":
			w.WriteHeader(500)
			fmt.Fprint(w, "<nav>home admin help</nav><h1>Admin console crashed at "+p+"</h1>")
		case page(p) != "":
			w.WriteHeader(500)
			fmt.Fprint(w, page(p))
		default:
			fmt.Fprint(w, "<html><title>App</title><body>the same shell for every route</body></html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() []string { mu.Lock(); defer mu.Unlock(); return append([]string(nil), log...) }
}

// An error page that echoes the path asked is its prefix's catch-all whichever
// way the application writes the path: all four forms, and a path that appears
// more than once, are labelled (listed, ranked last), and the control stays one
// request for each prefix. A route that answers 500 with a page of its own, the
// page of a route that differs from its control by one more word, and a page
// whose navigation says "admin" like the path does, stay unlabelled.
func TestSweepLabelsAnErrorPageThatEchoesItsPathInEveryForm(t *testing.T) {
	fetch.Reset()
	srv, asked := echoFormsApp(t)
	words := []string{"raw", "html", "url", "json", "repeat", "boom", "extra", "admin"}
	c := New(srv.Client(), Options{Words: words, Rate: 1000, Set: allStatuses()})
	rows, summary := sweepRows(t, c, srv.URL+"/")

	for _, w := range words {
		row := rows["/"+w]
		if row == nil {
			t.Errorf("/%s is not listed: no hit goes", w)
			continue
		}
		wantLabel := w == "raw" || w == "html" || w == "url" || w == "json" || w == "repeat"
		ctl, _ := row["prefix_catchall"].(map[string]any)
		switch {
		case wantLabel && ctl == nil:
			t.Errorf("/%s: an error page that only echoes its path is its prefix's catch-all, got no label (%v)", w, row)
		case wantLabel && !strings.HasPrefix(ctl["url"].(string), srv.URL+"/"+w+"/"):
			t.Errorf("/%s: control %v, want one under /%s/", w, ctl["url"], w)
		case !wantLabel && ctl != nil:
			t.Errorf("/%s: a page of its own is labelled: %v", w, row)
		}
		if row["catchall"] != nil {
			t.Errorf("/%s: listed and folded", w)
		}
	}

	// 8 words, 4 calibration names, one control for each of the 8 prefixes.
	controls := map[string]int{}
	for _, p := range asked() {
		if seg := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 2); len(seg) == 2 {
			controls[seg[0]]++
		}
	}
	for _, w := range words {
		if controls[w] != 1 {
			t.Errorf("/%s/: %d controls asked, want 1", w, controls[w])
		}
	}
	if n := len(asked()); n != len(words)+4+len(words) || n > len(words)+4+MaxPrefixControls {
		t.Errorf("%d requests, want %d (at most %d)", n, len(words)+4+len(words), len(words)+4+MaxPrefixControls)
	}
	if summary["controls"] != 8.0 || summary["prefix_catchall"] != 5.0 || summary["folded"] != 0.0 {
		t.Errorf("summary %v", summary)
	}
}
