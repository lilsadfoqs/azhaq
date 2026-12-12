package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/types"
)

// provenanceSite: the root (given, answered), a page it links (answered),
// a link that page holds and the crawl does not ask at -d 1 (linked), and a
// script that names a route it calls with POST (named by the script).
func provenanceSite(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><script src="/app.js"></script></head><body><a href="/about">about</a></body></html>`)
		case "/about":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body>about <a href="/beyond">beyond</a></body></html>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `fetch("/api/orders", {method: "POST", body: "x"});`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func provenanceCrawl(t *testing.T, srv *httptest.Server, args ...string) (string, string) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error {
		return cmdCrawl(append([]string{"-u", srv.URL + "/", "-allow", "127.0.0.1", "-db", filepath.Join(t.TempDir(), "w.db"), "-d", "1"}, args...))
	})
	if err != nil && exitCode(err) != exitPartial {
		t.Fatal(err)
	}
	return out, errOut
}

type provRow struct {
	URL, Class, Provenance string
	ProvenanceFrom         []string `json:"provenance_from"`
	EvidenceFrom           []string `json:"evidence_from"`
}

// Every row names where its URL comes from, in -json whether or not -hints
// is given, and the summary counts the rows by that word: the counts add up
// to stored. class and evidence_from stay as they were.
func TestCrawlEveryRowSaysWhereItsURLCameFrom(t *testing.T) {
	srv := provenanceSite(t)
	want := map[string]string{
		"/": "given", "/about": "answered", "/app.js": "answered", "/beyond": "linked", "/api/orders": "named-by-script",
	}
	for _, args := range [][]string{{"-json"}, {"-json", "-hints"}} {
		out, errOut := provenanceCrawl(t, srv, args...)
		got := map[string]provRow{}
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			var r provRow
			if json.Unmarshal([]byte(l), &r) != nil || r.URL == "" {
				continue
			}
			if r.Provenance == "" || r.Class == "" || len(r.EvidenceFrom) == 0 {
				t.Errorf("%v: a row lacks its word, its class or evidence_from: %s", args, l)
			}
			got[strings.TrimPrefix(r.URL, srv.URL)] = r
		}
		for path, word := range want {
			r, ok := got[path]
			switch {
			case !ok && slices.Contains(args, "-hints"):
				t.Errorf("%v: %s is not listed", args, path)
			case ok && r.Provenance != word:
				t.Errorf("%v: %s is %q, want %q", args, path, r.Provenance, word)
			}
		}
		if _, ok := got["/api/orders"]; ok == !slices.Contains(args, "-hints") {
			t.Errorf("%v: the script route is listed: %v, the hints are held back without -hints", args, ok)
		}
		if r := got["/api/orders"]; slices.Contains(args, "-hints") && (len(r.ProvenanceFrom) != 1 || r.ProvenanceFrom[0] != srv.URL+"/app.js" || r.Class != "hint") {
			t.Errorf("a script's route does not name the script: %+v", r)
		}
		sum := sumMap(t, errOut)
		counts, _ := sum["counts"].(map[string]any)
		total := 0.0
		for _, k := range []string{"from_given", "from_answered", "from_linked", "from_script", "from_archive", "from_none"} {
			n, _ := counts[k].(float64)
			total += n
		}
		if _, ok := counts["from_none"]; ok || total != 5 || sum["stored"] != float64(5) ||
			counts["from_given"] != float64(1) || counts["from_answered"] != float64(2) || counts["from_linked"] != float64(1) || counts["from_script"] != float64(1) {
			t.Errorf("%v: the counts by provenance do not add up to stored %v: %v", args, sum["stored"], counts)
		}
	}
}

// A route only an API description names is named-by-script, and the row says
// which description: the one that names it, not a script.
func TestCrawlProvenanceNamesTheDescriptionOfARoute(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><body><a href="/openapi.json">spec</a></body></html>`)
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.1","info":{"title":"t","version":"1"},"paths":{"/spec/search":{"get":{"parameters":[{"name":"q","in":"query","required":true}]}}}}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	out, errOut := provenanceCrawl(t, srv, "-json", "-hints")
	var got provRow
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var r provRow
		if json.Unmarshal([]byte(l), &r) == nil && r.URL == srv.URL+"/spec/search" {
			got = r
		}
	}
	if got.Provenance != "named-by-script" || !slices.Equal(got.ProvenanceFrom, []string{srv.URL + "/openapi.json"}) {
		t.Errorf("a route of a description: %+v\n%s", got, out)
	}
	if counts, _ := sumMap(t, errOut)["counts"].(map[string]any); counts["from_script"] != float64(1) {
		t.Errorf("counts: %v", counts)
	}
}

// The user's URL is given even though it answered, an answered URL a page
// links is answered, a linked one nobody asked is linked.
func TestCrawlProvenanceStrongestWins(t *testing.T) {
	const h = "https://example.com"
	row := func(key, evidence string, from ...string) engine.MapEntry {
		return engine.MapEntry{Entity: types.Entity{Type: types.TypeURL, Key: h + key}, Evidence: evidence, EvidenceFrom: from}
	}
	given := map[string]bool{h + "/": true}
	for _, c := range []struct {
		r    engine.MapEntry
		want string
	}{
		{row("/", engine.EvAnswered, "azhaq-http", "azhaq-crawl"), "given"},
		{row("/a", engine.EvAnswered, "azhaq-http", "azhaq-crawl", "azhaq-js", "azhaq-urls"), "answered"},
		{row("/b", engine.EvLinked, "azhaq-crawl", "azhaq-js", "azhaq-urls"), "linked"},
		{row("/c", engine.EvCalled, "azhaq-js", "azhaq-urls"), "named-by-script"},
		{row("/d", engine.EvArchived, "azhaq-urls"), "archived"},
		{row("/e", engine.EvGuessed, "azhaq-paths"), ""},
	} {
		f := crawlFact{}
		if c.want == "archived" {
			f.archives = []string{"wayback"}
		}
		if got, _ := crawlProvenance(c.r, given, f); got != c.want {
			t.Errorf("%s: %q, want %q", c.r.Entity.Key, got, c.want)
		}
	}
}

// An archive's URL says which archive holds it. crawl asks no archive, so
// the row is built from the observations an archive source stores.
func TestCrawlProvenanceNamesTheArchive(t *testing.T) {
	const h = "http://example.com"
	obs := []types.StoredObservation{
		{EntityID: "u", Observation: types.Observation{Collector: "azhaq-urls", Kind: "url", Payload: json.RawMessage(`{"url":"` + h + `/old","source":"wayback"}`)}},
		{EntityID: "u", Observation: types.Observation{Collector: "azhaq-urls", Kind: "url", Payload: json.RawMessage(`{"url":"` + h + `/old","source":"commoncrawl"}`)}},
	}
	ents := []types.Entity{{ID: "u", Type: types.TypeURL, Key: h + "/old"}}
	seeds := []types.Seed{{Type: types.TypeURL, Keys: map[string]string{"url": h + "/"}}}
	rows := engine.BuildMap(ents, seeds, obs, nil, false)
	facts, _, _ := crawlFacts(obs)
	var found bool
	for _, r := range rows {
		if r.Entity.Key != h+"/old" {
			continue
		}
		found = true
		word, from := crawlProvenance(r, nil, facts[r.Entity.Key])
		if word != "archived" || !slices.Equal(from, []string{"commoncrawl", "wayback"}) {
			t.Errorf("archive row: %q from %v", word, from)
		}
	}
	if !found {
		t.Fatal("the archive row is not in the map")
	}
}

// On a terminal the text list has the word after each URL, hints included;
// piped, with -silent, -f or -ot it is one bare URL a line, as katana prints
// it.
func TestCrawlTextViewHasTheWordAndAPipeStaysBare(t *testing.T) {
	srv := provenanceSite(t)
	old := crawlStdoutTerminal
	defer func() { crawlStdoutTerminal = old }()

	crawlStdoutTerminal = func() bool { return false }
	piped, _ := provenanceCrawl(t, srv, "-hints")
	for _, l := range strings.Fields(piped) {
		if !strings.HasPrefix(l, srv.URL) {
			t.Errorf("a pipe gets more than a URL: %q", piped)
		}
	}
	if n := len(strings.Split(strings.TrimSpace(piped), "\n")); n != 5 {
		t.Errorf("a pipe gets %d lines, want 5:\n%s", n, piped)
	}

	crawlStdoutTerminal = func() bool { return true }
	wantLines := []string{
		srv.URL + "/\tgiven", srv.URL + "/about\tanswered", srv.URL + "/beyond\tlinked",
		srv.URL + "/api/orders\tnamed-by-script\t" + srv.URL + "/app.js",
	}
	for _, args := range [][]string{{"-hints"}, {"-hints", "-all-rows"}} {
		out, _ := provenanceCrawl(t, srv, args...)
		lines := strings.Split(strings.TrimSpace(out), "\n")
		for _, w := range wantLines {
			if !slices.Contains(lines, w) {
				t.Errorf("%v: the text list lacks %q:\n%s", args, w, out)
			}
		}
		for _, l := range lines {
			if !strings.Contains(l, "\t") {
				t.Errorf("%v: a row has no word: %q", args, l)
			}
		}
	}
	if out, _ := provenanceCrawl(t, srv); strings.Contains(out, "api/orders") {
		t.Errorf("the default list holds the script route:\n%s", out)
	}
	for _, args := range [][]string{{"-silent", "-hints"}, {"-f", "url", "-hints"}, {"-ot", "{{url}}", "-hints"}} {
		out, _ := provenanceCrawl(t, srv, args...)
		if strings.Contains(out, "\t") || strings.Contains(out, "given") {
			t.Errorf("%v on a terminal is not one bare URL a line:\n%s", args, out)
		}
	}
}
