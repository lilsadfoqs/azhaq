package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// capSite is an app with an API description and some pages; it records the
// paths asked.
type capSite struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newCapSite(t *testing.T) *capSite {
	s := &capSite{hits: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		s.mu.Unlock()
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>shop</title><body>hi</body></html>`)
		case "/openapi.json":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"openapi":"3.0.0","info":{"title":"shop","version":"1"},"paths":{"/orders":{"get":{"responses":{"200":{"description":"ok"}}}}}}`)
		case "/admin", "/login", "/health", "/robots.txt", "/docs", "/register", "/signup", "/dashboard", "/internal", "/backup":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>page "+r.URL.Path+"</title><body>"+r.URL.Path+" lives here</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *capSite) asked() map[string]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]int{}
	for k, v := range s.hits {
		out[k] = v
	}
	return out
}

func (s *capSite) paths() []string {
	var out []string
	for k := range s.asked() {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// rowsOf is the map rows of a run's output, with the site's address taken out.
func (s *capSite) rowsOf(t *testing.T, out string) []string {
	var rows []string
	for _, k := range rowKeys(t, out) {
		rows = append(rows, strings.ReplaceAll(k, s.URL, "BASE"))
	}
	return rows
}

// A cap that falls inside the path sweep keeps the answers the sweep had got
// and says how far it went: the run is not left with a sweep that "left no
// record".
func TestCapInsideThePathSweepKeepsItsAnswers(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newCapSite(t)
	t.Chdir(t.TempDir())
	out, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "20", "-db", "c.db")
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q, want the cap (exit %d)", code, rep.Stopped, exitLimit)
	}
	if rep.Requests > 20 {
		t.Errorf("%d requests were sent under -max-requests 20", rep.Requests)
	}
	// Every page of the fixture the sweep asked before the cap is a row.
	pages := map[string]bool{"/admin": true, "/login": true, "/health": true, "/robots.txt": true, "/register": true,
		"/signup": true, "/dashboard": true, "/internal": true, "/backup": true}
	rows := strings.Join(s.rowsOf(t, out), "\n")
	found := 0
	for p := range s.asked() {
		if pages[p] {
			found++
			if !strings.Contains(rows, "BASE"+p) {
				t.Errorf("%s was asked and answered, and is not a row:\n%s", p, rows)
			}
		}
	}
	if found == 0 {
		t.Fatalf("the fixture's pages were not asked before the cap: %v", s.paths())
	}
	notes := strings.Join(rep.Notes, "\n")
	if strings.Contains(notes, "left no record") {
		t.Errorf("a sweep that answered says it left no record:\n%s", notes)
	}
	if len(rep.PathChecks) != 1 || rep.PathChecks[0].Sent == nil {
		t.Fatalf("path_checks %+v: want the sweep on record", rep.PathChecks)
	}
	pc := rep.PathChecks[0]
	if *pc.Sent == 0 || pc.Skipped == 0 || !strings.Contains(pc.Reason, "the request budget is spent") {
		t.Errorf("the sweep's record says sent %d, not sent %d, %q: want how far it got and why it stopped", *pc.Sent, pc.Skipped, pc.Reason)
	}
}

// A resume of a sweep a cap stopped goes on from there: it asks the paths not
// yet asked, once each, and the rows end as an uncapped run's.
func TestResumeOfACappedPathSweepAsksOnlyWhatWasNotAsked(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	t.Chdir(t.TempDir())
	whole := newCapSite(t)
	wout, _, code := runContract(t, "run", "-url", whole.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-db", "full.db")
	if code != exitOK {
		t.Fatalf("uncapped run: exit %d", code)
	}
	s := newCapSite(t)
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "20", "-db", "c.db")
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q", code, rep.Stopped)
	}
	first := s.asked()
	out, rep, code := runContract(t, "resume", "-db", "c.db", "-max-requests", "5000")
	if code != exitOK {
		t.Fatalf("resume: exit %d, stopped %q, failed %+v", code, rep.Stopped, rep.Failed)
	}
	// The paths the resume asked are those the uncapped run asked and the first run had not.
	want := map[string]bool{}
	for _, p := range whole.paths() {
		if first[p] == 0 {
			want[p] = true
		}
	}
	got := map[string]bool{}
	for p, n := range s.asked() {
		// Another stage asks some paths too (a page a row names): no more than an uncapped run did.
		if max := whole.asked()[p]; n > max {
			t.Errorf("%s was asked %d times across the run and its resume, %d in an uncapped run", p, n, max)
		}
		if first[p] == 0 {
			got[p] = true
		}
	}
	for p := range want {
		if !got[p] {
			t.Errorf("%s was never asked by the resume", p)
		}
	}
	for p := range got {
		if !want[p] {
			t.Errorf("%s was asked by the resume and not by an uncapped run", p)
		}
	}
	if len(want) == 0 {
		t.Fatal("the cap left nothing for the resume to ask")
	}
	if g, w := s.rowsOf(t, out), whole.rowsOf(t, wout); strings.Join(g, "\n") != strings.Join(w, "\n") {
		t.Errorf("rows after the resume\n%v\nrows of an uncapped run\n%v", g, w)
	}
	if len(rep.PathChecks) != 1 || rep.PathChecks[0].Sent == nil {
		t.Errorf("path_checks %+v: want the finished sweep on record", rep.PathChecks)
	}
}

// A resume that is itself capped inside the sweep stores what it answered too,
// and the next one goes on from there.
func TestRepeatedCappedResumesStoreWhatEachAnswered(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	t.Chdir(t.TempDir())
	whole := newCapSite(t)
	if _, _, code := runContract(t, "run", "-url", whole.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-db", "full.db"); code != exitOK {
		t.Fatalf("uncapped run: exit %d", code)
	}
	s := newCapSite(t)
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "20", "-db", "c.db")
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q", code, rep.Stopped)
	}
	var out string
	for i := 0; code != exitOK; i++ {
		if i == 200 {
			t.Fatalf("still stopped after %d resumes", i)
		}
		out, rep, code = runContract(t, "resume", "-db", "c.db", "-max-requests", "250")
		if code != exitOK && code != exitLimit {
			t.Fatalf("resume %d: exit %d: %+v", i, code, rep)
		}
		if strings.Contains(strings.Join(rep.Notes, "\n"), "left no record") {
			t.Errorf("resume %d: a sweep says it left no record: %v", i, rep.Notes)
		}
	}
	for p, n := range s.asked() {
		if max := whole.asked()[p]; n > max {
			t.Errorf("%s was asked %d times across the resumes, %d in an uncapped run", p, n, max)
		}
	}
	if rows := strings.Join(s.rowsOf(t, out), "\n"); !strings.Contains(rows, "BASE/admin") || !strings.Contains(rows, "BASE/orders") {
		t.Errorf("the rows after the last resume lack the pages and the described route:\n%s", rows)
	}
}

// controlLines is how many requests for a path that cannot exist the ledger holds.
func controlLines(t *testing.T, path string) int {
	t.Helper()
	n := 0
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if e.IsTarget() && e.Purpose == ledger.PurposeControls {
			n++
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// The guard's count survives a cap, and a resume's own count replaces it
// instead of adding to it.
func TestCappedSweepCountsItsControlsAndAResumeDoesNotDoubleThem(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newCapSite(t)
	t.Chdir(t.TempDir())
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "20", "-db", "c.db")
	if code != exitLimit || len(rep.PathChecks) != 1 {
		t.Fatalf("exit %d, path_checks %+v", code, rep.PathChecks)
	}
	asked := controlLines(t, "c.db.ledger.jsonl")
	if asked == 0 || rep.PathChecks[0].Controls != asked {
		t.Errorf("a capped run: path_checks says %d controls, the ledger holds %d", rep.PathChecks[0].Controls, asked)
	}
	_, rep, code = runContract(t, "resume", "-db", "c.db", "-max-requests", "5000")
	if code != exitOK || len(rep.PathChecks) != 1 {
		t.Fatalf("resume: exit %d, path_checks %+v", code, rep.PathChecks)
	}
	// The resume's own count replaces the capped run's: the guard sends at most MaxControls
	// for a service, and the first run's are not added to the resume's.
	if got := rep.PathChecks[0].Controls; got == 0 || got > pathscol.MaxControls {
		t.Errorf("after the resume path_checks says %d controls, at most %d are asked: the first run's are counted twice", got, pathscol.MaxControls)
	}
}
