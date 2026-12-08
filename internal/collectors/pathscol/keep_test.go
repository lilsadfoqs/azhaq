package pathscol

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/types"
)

// sweepRows runs a sweep of words on srv, with the requests deny names refused
// by a -deny-path rule, and returns what the collector emitted.
func sweepRows(t *testing.T, srv *httptest.Server, words []string, deny func(raw string) bool) []types.Observation {
	t.Helper()
	fetch.Reset()
	egress.Reset()
	t.Cleanup(fetch.Reset)
	t.Cleanup(egress.Reset)
	if deny != nil {
		egress.SetDenyPath(func(raw string) string {
			if deny(raw) {
				return "test"
			}
			return ""
		})
	}
	var mu sync.Mutex
	var rows []types.Observation
	col := &Collector{Client: fetch.Client(http.DefaultClient), Wordlist: words}
	_, err := col.Run(ledger.WithCollector(context.Background(), Name), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": srv.URL + "/"}}, func(o types.Observation) error {
		mu.Lock()
		rows = append(rows, o)
		mu.Unlock()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func keptOf(rows []types.Observation, kind string) (n, kept int) {
	for _, o := range rows {
		if o.Kind == kind {
			n++
			if o.Keep {
				kept++
			}
		}
	}
	return n, kept
}

// An answer is written at once, so that a cap that stops the sweep keeps it,
// when the guard judged it with its controls; the sweep's own record always is.
func TestSweepKeepsTheAnswersItJudgedAndItsRecord(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			_, _ = w.Write([]byte("<html><title>sign in</title><body>a form</body></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	rows := sweepRows(t, srv, []string{"login"}, nil)
	if n, kept := keptOf(rows, "url"); n != 1 || kept != 1 {
		t.Errorf("%d url rows, %d kept: want the judged answer kept", n, kept)
	}
	if n, kept := keptOf(rows, SweepKind); n != 1 || kept != 1 {
		t.Errorf("%d sweep records, %d kept", n, kept)
	}
}

// A control a rule or the budget refused leaves an answer that may be the host's
// catch-all page: the row is not kept, and azhaq resume asks again.
func TestSweepDoesNotKeepAnAnswerItCouldNotJudge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte("<html><title>home</title><body>the front page</body></html>"))
			return
		}
		_, _ = w.Write([]byte("<html><title>app</title><body>the same page for every other path</body></html>"))
	}))
	t.Cleanup(srv.Close)
	rows := sweepRows(t, srv, []string{"login"}, func(raw string) bool { return strings.HasSuffix(raw, "/"+fetch.ProbeToken()) })
	if n, kept := keptOf(rows, "url"); n != 1 || kept != 0 {
		t.Errorf("%d url rows, %d kept: a catch-all answer no control judged must not be kept", n, kept)
	}
	if n, kept := keptOf(rows, SweepKind); n != 1 || kept != 1 {
		t.Errorf("%d sweep records, %d kept: the record of how far it got is kept", n, kept)
	}
}

// A root page the guard could not ask for leaves an answer that may be the
// root page itself (a single-page app's shell): the row is listed, not kept.
func TestSweepDoesNotKeepAnAnswerWhenItsRootControlWasRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" || r.URL.Path == "/admin" {
			_, _ = w.Write([]byte("<html><title>app</title><body>the shell of the app</body></html>"))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	// With the root asked, /admin is the root page again: no hit.
	if n, _ := keptOf(sweepRows(t, srv, []string{"admin"}, nil), "url"); n != 0 {
		t.Fatalf("%d url rows: an answer that is the root page is a hit", n)
	}
	rows := sweepRows(t, srv, []string{"admin"}, func(raw string) bool { return raw == srv.URL+"/" })
	if n, kept := keptOf(rows, "url"); n != 1 || kept != 0 {
		t.Errorf("%d url rows, %d kept: with the root control refused the answer must not be kept", n, kept)
	}
}

// The directory control of a nested path that was refused leaves its answer
// unjudged too: the reference at the root says nothing of what /api/v1/ answers.
func TestSweepDoesNotKeepANestedAnswerWhenItsDirectoryControlWasRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/users" {
			_, _ = w.Write([]byte(`{"users":[]}`))
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	words := []string{"api/v1/users"}
	if n, kept := keptOf(sweepRows(t, srv, words, nil), "url"); n != 1 || kept != 1 {
		t.Fatalf("%d url rows, %d kept: the judged answer is kept", n, kept)
	}
	rows := sweepRows(t, srv, words, func(raw string) bool { return strings.HasSuffix(raw, "/api/v1/"+fetch.ProbeToken()) })
	if n, kept := keptOf(rows, "url"); n != 1 || kept != 0 {
		t.Errorf("%d url rows, %d kept: with the directory control refused the answer must not be kept", n, kept)
	}
}
