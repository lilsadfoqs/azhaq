package pathscol

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/types"
)

// sweepNamed sweeps the stand-in's root and gives what its path checks named:
// each detected row's path with the technologies and title it carries, and
// every observation as the stored ones the advisory reads.
func sweepNamed(t *testing.T, h http.HandlerFunc, words ...string) (named map[string]string, stored []types.StoredObservation, requests int) {
	t.Helper()
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	var n atomic.Int64 // the sweep asks paths in parallel
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h(w, r)
	}))
	t.Cleanup(srv.Close)
	col := &Collector{Client: srv.Client(), Wordlist: words, ProductChecks: true}
	named = map[string]string{}
	_, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(o types.Observation) error {
		stored = append(stored, types.StoredObservation{Observation: o})
		if o.Kind != DetectedKind {
			return nil
		}
		var p struct {
			Path  string   `json:"path"`
			Tech  []string `json:"tech"`
			Title string   `json:"title"`
		}
		_ = json.Unmarshal(o.Payload, &p)
		if len(p.Tech) > 0 || p.Title != "" {
			named[p.Path] = strings.Join(p.Tech, ",") + "|" + p.Title
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return named, stored, int(n.Load())
}

// A path check's answer is read by the rules a page of azhaq-http gets: a
// header on /login names the product, as does a title, and the row says the
// page (#655). Nothing is asked for it.
func TestPathCheckAnswersNameTheirProduct(t *testing.T) {
	named, stored, asked := sweepNamed(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Welcome</title></html>"))
		case "/login":
			w.Header().Set("X-Powered-By", "Next.js/15.2.2")
			_, _ = w.Write([]byte("<html><title>Sign in</title></html>"))
		case "/admin":
			_, _ = w.Write([]byte("<html><head><title>ownCloud</title></head></html>"))
		default:
			http.NotFound(w, r)
		}
	}, "login", "admin")
	if !strings.Contains(named["/login"], "Next.js") || !strings.HasPrefix(named["/admin"], "|ownCloud") {
		t.Fatalf("named %v", named)
	}
	var sent int
	for _, o := range stored {
		if o.Kind == "url" {
			sent++
		}
	}
	if sent != 2 || asked > len(ProductWords())+2+MaxControls+4 {
		t.Errorf("%d rows, %d requests: naming is no request of its own", sent, asked)
	}
	// The advisory reads them as the name's applications, with the page.
	by := map[string]advisory.Service{}
	for _, s := range advisory.ServicesAnyVersion(stored) {
		by[s.Product] = s
	}
	if s := by["Next.js"]; s.Version != "15.2.2" || !strings.HasSuffix(s.From, "/login") {
		t.Errorf("Next.js %+v", s)
	}
	if s := by["ownCloud"]; s.Source != advisory.SourceTitle || !strings.HasSuffix(s.From, "/admin") {
		t.Errorf("ownCloud %+v", s)
	}
}

// A page that only mentions a product name in its text names none: the rules'
// own matchers decide, not a word search.
func TestAPageThatMentionsAProductNamesNone(t *testing.T) {
	named, stored, _ := sweepNamed(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte("<html><title>Welcome</title></html>"))
		case "/login":
			_, _ = w.Write([]byte("<html><head><title>Moving from ownCloud to Nextcloud</title></head><body><p>We ran ownCloud and Next.js and Jenkins and WordPress 6.4.2 before.</p></body></html>"))
		default:
			http.NotFound(w, r)
		}
	}, "login")
	if len(named) != 0 {
		t.Errorf("named %v from prose", named)
	}
	if svcs := advisory.ServicesAnyVersion(stored); len(svcs) != 0 {
		t.Errorf("services %+v from prose", svcs)
	}
}

// A host that answers every path with a product's page names it from no other
// page: the guard drops the echoes, and the root's name stays one entry.
func TestCatchAllHostNamesItsProductFromTheRootOnly(t *testing.T) {
	const page = `<html><head><title>ownCloud</title></head><body>Next.js app</body></html>`
	named, stored, _ := sweepNamed(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Next.js/15.2.2")
		_, _ = w.Write([]byte(page))
	}, "login", "admin", "dashboard")
	if len(named) != 0 {
		t.Errorf("echoes named %v", named)
	}
	root, _ := json.Marshal(map[string]any{"url": "http://127.0.0.1:1/", "status": 200, "title": "ownCloud", "tech": []string{"Next.js:15.2.2"}})
	stored = append(stored, types.StoredObservation{Observation: types.Observation{Collector: "azhaq-http", Kind: "http", Payload: root}})
	count := map[string]int{}
	for _, s := range advisory.ServicesAnyVersion(stored) {
		count[s.Product]++
	}
	if count["ownCloud"] != 1 || count["Next.js"] != 1 || len(count) != 2 {
		t.Errorf("entries %v, want ownCloud and Next.js once, from the root", count)
	}
}
