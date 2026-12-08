package main

import (
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// gaveAway are the paths whose own name declares a state change, with the
// word that says so. Every page of the fixture below points at each.
var gaveAway = map[string]string{
	"/createdb":        "createdb",
	"/logout":          "logout",
	"/users/delete":    "delete",
	"/reset-password":  "reset",
	"/change-password": "change_password",
}

// regressApp lists the gaveAway paths as links, GET forms and a script's
// routes, and counts the requests by path, whatever the method.
type regressApp struct {
	srv *httptest.Server
	mu  sync.Mutex
	got []string
}

// gavePaths are the gaveAway paths, sorted.
func gavePaths() []string { return slices.Sorted(maps.Keys(gaveAway)) }

func newRegressApp(t *testing.T) *regressApp {
	t.Helper()
	a := &regressApp{}
	var links, forms, calls strings.Builder
	for _, p := range gavePaths() {
		fmt.Fprintf(&links, `<a href="%s">x</a>`, p)
		fmt.Fprintf(&forms, `<form action="%s" method="get"><input name="q" type="text"></form>`, p)
		fmt.Fprintf(&calls, `fetch(%q);`, p)
	}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		a.got = append(a.got, r.URL.Path)
		a.mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<title>app</title><a href="/about">about</a>`+links.String()+forms.String()+`<script src="/app.js"></script>`)
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, calls.String())
		default:
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<title>"+r.URL.Path+"</title>ok")
		}
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *regressApp) hits(path string) int {
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for _, g := range a.got {
		if g == path {
			n++
		}
	}
	return n
}

// noHits says the app saw none of the gaveAway paths, and the one it should
// have (a page that declares nothing) was sent, so the command did run.
func (a *regressApp) noHits(t *testing.T, sent string) {
	t.Helper()
	for p := range gaveAway {
		if n := a.hits(p); n != 0 {
			t.Errorf("%s was sent %d times", p, n)
		}
	}
	if sent != "" && a.hits(sent) == 0 {
		t.Errorf("%s declares nothing and was not sent: the command did not run (%v)", sent, a.got)
	}
}

// listedSkipped says every gaveAway path is under skipped with the flag that
// sends it and its word, and in state_changing as held back.
func listedSkipped(t *testing.T, base string, rep report, wantHeld int) {
	t.Helper()
	for p, word := range gaveAway {
		listed := false
		for _, s := range rep.Skipped {
			listed = listed || strings.HasSuffix(s.Target, p) && strings.Contains(s.Reason, neterr.SendFlag) && strings.Contains(s.Reason, `"`+word+`"`)
		}
		if !listed {
			t.Errorf("%s is not listed under skipped with %q and the flag: %+v", p, word, rep.Skipped)
		}
		held := false
		for _, e := range rep.StateChanging {
			held = held || e.URL == base+p && e.Status == stateHeld && e.Word == word
		}
		if !held {
			t.Errorf("%s is not in state_changing as held back with %q: %+v", p, word, rep.StateChanging)
		}
	}
	if rep.StateChangingHeld != wantHeld {
		t.Errorf("state_changing_held %d, want %d", rep.StateChangingHeld, wantHeld)
	}
}

// A GET whose own path declares a state change is held back by every command
// that finds or is given a list of them: the app logs no hit on any, and each
// is listed under skipped. A page that declares nothing is sent, so the
// command did run.
func TestNoStateChangingGETLeavesFromAnyCommand(t *testing.T) {
	words := gavePaths()
	for i := range words {
		words[i] = strings.TrimPrefix(words[i], "/")
	}
	for _, c := range []struct {
		name string
		sent string // a path the command sends that declares nothing
		held int    // GETs held back: a link and a GET form with its query are two URLs
		do   func(t *testing.T, a *regressApp, db string) error
	}{
		{"run -url", "/about", 2 * len(gaveAway), func(t *testing.T, a *regressApp, db string) error {
			return run([]string{"run", "-url", a.srv.URL + "/", "-sources", "none", "-quiet", "-json", "-no-paths", "-no-favicon", "-depth", "3", "-fill-forms", "-max-requests", "80", "-db", db, "-ledger", "off"})
		}},
		{"crawl", "/about", 2 * len(gaveAway), func(t *testing.T, a *regressApp, db string) error {
			return cmdCrawl([]string{"-u", a.srv.URL + "/", "-allow", "127.0.0.1", "-silent", "-json", "-max-requests", "80", "-db", db, "-ledger", "off"})
		}},
		{"run -paths", "/about", len(gaveAway), func(t *testing.T, a *regressApp, db string) error {
			return run([]string{"run", "-url", a.srv.URL + "/", "-sources", "none", "-quiet", "-json", "-no-favicon", "-depth", "0", "-paths", wlist(t, append(words, "about")...), "-max-requests", "0", "-db", db, "-ledger", "off"})
		}},
		{"run -dirs", "/about", len(gaveAway), func(t *testing.T, a *regressApp, db string) error {
			return run([]string{"run", "-url", a.srv.URL + "/", "-sources", "none", "-quiet", "-json", "-no-paths", "-no-favicon", "-depth", "0", "-dirs", wlist(t, append(words, "about")...), "-max-requests", "40", "-db", db, "-ledger", "off"})
		}},
		{"dirs -w", "/about", len(gaveAway), func(t *testing.T, a *regressApp, db string) error {
			return cmdDirs([]string{"-u", a.srv.URL + "/", "-w", wlist(t, append(words, "about")...), "-ac=false", "-json", "-db", db, "-ledger", "off"})
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := newRegressApp(t)
			egress.Reset()
			t.Cleanup(egress.Reset)
			_, errOut, err := captureBoth(t, func() error { return c.do(t, a, filepath.Join(t.TempDir(), "w.db")) })
			if err != nil && exitCode(err) != exitPartial {
				t.Fatalf("%v\n%s", err, errOut)
			}
			a.noHits(t, c.sent)
			listedSkipped(t, a.srv.URL, lastReport(t, errOut), c.held)
		})
	}
}

// The URLs an archive gave are checked against the live site by urls -live:
// the live site (a proxy here, as the other tests of it do) is asked for none
// of them, and each is counted as not asked.
func TestURLsLiveSendsNoStateChangingGET(t *testing.T) {
	var mu sync.Mutex
	var live []string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Host != "" { // the run's own ask of the proxy has no host
			mu.Lock()
			live = append(live, r.URL.Path)
			mu.Unlock()
		}
		fmt.Fprint(w, "ok")
	}))
	t.Cleanup(proxy.Close)
	var archived []string
	for _, p := range gavePaths() {
		archived = append(archived, "http://example.org"+p)
	}
	archived = append(archived, "http://example.org/about")
	flags := archivesOf(t, map[string][]string{"wayback": archived})
	args := append([]string{"urls", "-d", "example.org", "-providers", "wayback", "-urls-pause", "0", "-json", "-live", "-live-proxy", proxy.URL}, flags...)
	t.Chdir(t.TempDir())
	egress.Reset()
	t.Cleanup(egress.Reset)
	_, errOut, err := captureBoth(t, func() error { return run(args) })
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(live, "/about") {
		t.Errorf("/about declares nothing and was not asked: the live check did not run (%v)", live)
	}
	for p := range gaveAway {
		if slices.Contains(live, p) {
			t.Errorf("the live check asked %s", p)
		}
	}
	if rep := lastReport(t, errOut); rep.Counts["not asked (state-changing)"] != len(gaveAway) {
		t.Errorf("counts %v, want %d not asked (state-changing)", rep.Counts, len(gaveAway))
	}
}

// The same URL, given with -url on the command line, is the user's: it is
// sent whatever its name says (#564), the plan names it under state_changing
// before any request, and the run names it as sent.
func TestGivenURLOfEachStateChangingPathIsSent(t *testing.T) {
	for p, word := range gaveAway {
		t.Run(strings.TrimPrefix(p, "/"), func(t *testing.T) {
			a := newRegressApp(t)
			egress.Reset()
			t.Cleanup(egress.Reset)
			plan := planJSON(t, "-url", a.srv.URL+p, "-sources", "none", "-depth", "0")
			if n := a.hits(p); n != 0 {
				t.Fatalf("a plan sent %d requests", n)
			}
			if len(plan.StateChanging) != 1 || plan.StateChanging[0].URL != a.srv.URL+p || plan.StateChanging[0].Word != word {
				t.Errorf("the plan's state_changing: %+v", plan.StateChanging)
			}
			_, errOut, err := captureBoth(t, func() error {
				return run([]string{"run", "-url", a.srv.URL + p, "-sources", "none", "-depth", "0", "-no-paths", "-no-favicon", "-quiet", "-json", "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", "off"})
			})
			if err != nil {
				t.Fatalf("%v\n%s", err, errOut)
			}
			if a.hits(p) == 0 {
				t.Errorf("a URL given with -url was held back: %v", a.got)
			}
			rep := lastReport(t, errOut)
			if len(rep.StateChanging) != 1 || rep.StateChanging[0].Status == stateHeld || rep.StateChangingHeld != 0 {
				t.Errorf("the run's state_changing %+v, held %d", rep.StateChanging, rep.StateChangingHeld)
			}
		})
	}
}

// crawl sends a URL given with -u as well.
func TestCrawlSendsAGivenChangePassword(t *testing.T) {
	a := newRegressApp(t)
	egress.Reset()
	t.Cleanup(egress.Reset)
	_, errOut, err := captureBoth(t, func() error {
		return cmdCrawl([]string{"-u", a.srv.URL + "/change-password", "-allow", "127.0.0.1", "-silent", "-json", "-max-requests", "20", "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", "off"})
	})
	if err != nil && exitCode(err) != exitPartial {
		t.Fatalf("%v\n%s", err, errOut)
	}
	if a.hits("/change-password") == 0 {
		t.Errorf("crawl held back a URL given with -u: %v", a.got)
	}
}

// probe cannot hold a URL of its list back: every line of a list is a target
// the user gave, and a given target is sent whatever its name says (#564), as
// httpx sends its list. The summary names each as sent, with the rule that
// would keep it out, so this pins the exception instead of a hold-back.
func TestProbeSendsAListedStateChangingURLAndSaysSo(t *testing.T) {
	a := newRegressApp(t)
	var list []string
	for _, p := range gavePaths() {
		list = append(list, a.srv.URL+p)
	}
	egress.Reset()
	t.Cleanup(egress.Reset)
	_, errOut, err := captureBoth(t, func() error {
		return run([]string{"probe", "-l", wlist(t, list...), "-json", "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", "off"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	rep := lastReport(t, errOut)
	notes := strings.Join(rep.Notes, "\n")
	for p, word := range gaveAway {
		if n := a.hits(p); n != 1 {
			t.Errorf("%s was sent %d times, want 1: it is a target the user listed", p, n)
		}
		if !strings.Contains(notes, fmt.Sprintf("GET %s%s may change state (the word %q in its path); it is a target you gave, so it is sent", a.srv.URL, p, word)) {
			t.Errorf("no note says %s is sent: %v", p, rep.Notes)
		}
	}
	if rep.StateChangingHeld != 0 || len(rep.Skipped) != 0 {
		t.Errorf("probe held %d and skipped %v", rep.StateChangingHeld, rep.Skipped)
	}
}

// /.well-known/change-password is the standard URL that only redirects to
// the change page: a word of a path list that names it is sent, and the page
// its redirect names is held as any other.
func TestWellKnownChangePasswordIsSentAndItsRedirectTargetIsChecked(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.URL.Path)
		mu.Unlock()
		if r.URL.Path == "/.well-known/change-password" {
			http.Redirect(w, r, "/change-password", http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<title>"+r.URL.Path+"</title>ok")
	}))
	t.Cleanup(srv.Close)
	egress.Reset()
	t.Cleanup(egress.Reset)
	_, errOut, err := captureBoth(t, func() error {
		return run([]string{"run", "-url", srv.URL + "/", "-sources", "none", "-quiet", "-json", "-no-favicon", "-depth", "0", "-paths", wlist(t, ".well-known/change-password", "about"), "-max-requests", "0", "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", "off"})
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, errOut)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(got, "/.well-known/change-password") {
		t.Errorf("the well-known URL was held back: %v", got)
	}
	if slices.Contains(got, "/change-password") {
		t.Errorf("the page its redirect names was sent: %v", got)
	}
	rep := lastReport(t, errOut)
	if len(rep.Skipped) != 1 || !strings.HasSuffix(rep.Skipped[0].Target, "/change-password") || rep.StateChangingHeld != 1 {
		t.Errorf("the redirect's page is not the one held back: skipped %+v, held %d", rep.Skipped, rep.StateChangingHeld)
	}
	for _, e := range rep.StateChanging {
		if strings.HasSuffix(e.URL, "/.well-known/change-password") {
			t.Errorf("the well-known URL is named as a state change: %+v", e)
		}
	}
}
