package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

var capFlags = []string{"-no-paths", "-no-favicon", "-no-tech", "-sources", "none"}

// A run has no default cap on its tasks: a site with hundreds of templated
// URLs is mapped whole in one run, not stopped at a number the user never gave.
func TestRunStartsNoCapOnTasksByDefault(t *testing.T) {
	t.Chdir(t.TempDir())
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	srv := pageSite(t, 3, 700)
	_, rep, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "w.db", "-depth", "3"}, capFlags...)...)
	if code != exitOK {
		t.Fatalf("exit %d, stopped %q, failed %+v", code, rep.Stopped, rep.Failed)
	}
	if rep.Requests < 700 {
		t.Errorf("%d requests were sent, want the 700 items and the pages", rep.Requests)
	}
}

// -max-items names itself when it stops a run, a resume given the same cap
// goes on from where the run was, and the rows end as an uncapped run's.
func TestMaxItemsStopsNamedAndResumeAtTheSameCapFinishes(t *testing.T) {
	t.Chdir(t.TempDir())
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	srv := pageSite(t, 6, 0)
	full, _, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "full.db", "-depth", "8"}, capFlags...)...)
	if code != exitOK {
		t.Fatalf("uncapped run: exit %d", code)
	}
	_, rep, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "cap.db", "-depth", "8", "-max-items", "6"}, capFlags...)...)
	if code != exitLimit || !strings.Contains(rep.Stopped, "-max-items 6 reached") {
		t.Fatalf("exit %d, stopped %q", code, rep.Stopped)
	}
	var last string
	for i := 0; code != exitOK; i++ {
		if i == 20 {
			t.Fatalf("still stopped after %d resumes: %+v", i, rep)
		}
		last, rep, code = runContract(t, "resume", "-db", "cap.db", "-max-items", "6")
		if code != exitOK && code != exitLimit {
			t.Fatalf("resume: exit %d: %+v", code, rep)
		}
	}
	if got, want := rowKeys(t, last), rowKeys(t, full); !reflect.DeepEqual(got, want) {
		t.Errorf("rows after the resumes\n%v\nrows of an uncapped run\n%v", got, want)
	}
}

// What -depth leaves unasked is named with its flag and its count, and a
// resume with a larger -depth asks it: the rows end as a deep run's.
func TestDepthCapIsNamedAndResumeWithALargerDepthAsksIt(t *testing.T) {
	t.Chdir(t.TempDir())
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	srv := pageSite(t, 6, 0)
	deep, _, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "deep.db", "-depth", "9"}, capFlags...)...)
	if code != exitOK {
		t.Fatalf("deep run: exit %d", code)
	}
	_, rep, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "shallow.db", "-depth", "2"}, capFlags...)...)
	if code != exitOK {
		t.Fatalf("shallow run: exit %d, failed %+v", code, rep.Failed)
	}
	if n := strings.Join(rep.Notes, "\n"); !strings.Contains(n, "-depth 2: ") || !strings.Contains(n, "found past it were not asked") {
		t.Errorf("notes %q do not name -depth", rep.Notes)
	}
	out, rep, code := runContract(t, "resume", "-db", "shallow.db", "-depth", "9")
	if code != exitOK {
		t.Fatalf("resume -depth 9: exit %d: %+v", code, rep)
	}
	if got, want := rowKeys(t, out), rowKeys(t, deep); !reflect.DeepEqual(got, want) {
		t.Errorf("rows after the resume\n%v\nrows of the deep run\n%v", got, want)
	}
}

// A request budget the port sweep alone could spend still maps the web
// service the sweep found: the sweep leaves what plan says one service takes
// (53 here), and the summary says how the budget went by stage.
func TestBudgetBetweenTheSweepAndTheWebStage(t *testing.T) {
	var mu sync.Mutex
	paths := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<title>lab</title>")
	}))
	t.Cleanup(srv.Close)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	first, _ := strconv.Atoi(port)
	t.Chdir(t.TempDir())
	_, rep, code := runContract(t, "run", "-cidr", "127.0.0.1/32", "-allow", "127.0.0.1", "-ports", port+","+closedPortList(t, first+1, 400),
		"-port-order", "asc", "-port-rate", "400", "-rate", "50", "-max-requests", "130", "-sources", "none", "-no-takeover", "-db", "b.db")
	if code != exitLimit {
		t.Fatalf("exit %d: stopped %q failed %+v", code, rep.Stopped, rep.Failed)
	}
	mu.Lock()
	n := len(paths)
	mu.Unlock()
	if n < 40 {
		t.Errorf("the web service the sweep found was asked %d paths: the sweep spent its budget", n)
	}
	notes := strings.Join(rep.Notes, "\n")
	if !strings.Contains(notes, "request budget 130, spent by stage: ") || !strings.Contains(notes, "ports ") || !strings.Contains(notes, "TCP connections") {
		t.Errorf("notes do not say how the budget was spent: %q", rep.Notes)
	}
}

// depthNoteOf is the count the -depth note gives, 0 when it has no such note.
func depthNoteOf(rep report) (n int, offersResume bool) {
	for _, note := range rep.Notes {
		if !strings.HasPrefix(note, "-depth ") || !strings.Contains(note, "found past it were not asked") {
			continue
		}
		fmt.Sscanf(note[strings.Index(note, ": ")+2:], "%d URLs", &n)
		return n, strings.Contains(note, "asks them")
	}
	return 0, false
}

// The depth note counts the URLs whose rows query -coverage capped lists,
// not a URL another route (a -dirs hit) already asked, and under -probe,
// which fixes the depth, it offers no resume that cannot ask them.
func TestDepthNoteCountsTheCappedRowsAndProbeOffersNoResume(t *testing.T) {
	t.Chdir(t.TempDir())
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/admin", "/backup":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>t</title></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	if err := os.WriteFile("words.txt", []byte("admin\nbackup\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, rep, code := runContract(t, "run", "-url", srv.URL+"/", "-no-follow", "-dirs", "words.txt", "-probe", "-no-paths", "-no-favicon", "-no-tech", "-depth", "1", "-db", "p.db")
	if code != exitOK {
		t.Fatalf("exit %d: %+v", code, rep.Failed)
	}
	out, _, _ := runContract(t, "query", "-db", "p.db", "-coverage", "capped")
	capped := len(lines(out))
	if n, offers := depthNoteOf(rep); n != capped || offers {
		t.Errorf("notes %q: %d URLs, resume offered %v; query -coverage capped has %d rows and -probe fixes the depth", rep.Notes, n, offers, capped)
	}
	// Nothing is left for a larger -depth to ask: the resume says so, with no run.
	_, errOut, code := cli(t, "resume", "-db", "p.db", "-depth", "2")
	if code == exitOK || !strings.Contains(errOut, "nothing to resume") {
		t.Errorf("resume -depth 2: exit %d, %s", code, errOut)
	}
}

// Without -probe the note's count is the capped rows, and resume -depth N+1
// requests exactly those URLs.
func TestDepthNoteResumeAsksTheCappedURLs(t *testing.T) {
	t.Chdir(t.TempDir())
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	inner := pageSite(t, 6, 0).Config.Handler
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		inner.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	_, rep, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "d.db", "-depth", "2"}, capFlags...)...)
	if code != exitOK {
		t.Fatalf("exit %d: %+v", code, rep.Failed)
	}
	out, _, _ := runContract(t, "query", "-db", "d.db", "-coverage", "capped")
	keys := rowKeys(t, out)
	n, offers := depthNoteOf(rep)
	if n == 0 || n != len(keys) || !offers {
		t.Fatalf("notes %q: %d URLs, resume offered %v; query -coverage capped has %d rows", rep.Notes, n, offers, len(keys))
	}
	mu.Lock()
	for _, k := range keys {
		if asked[strings.TrimPrefix(k, srv.URL)] != 0 {
			t.Errorf("%s was asked before the resume", k)
		}
	}
	mu.Unlock()
	_, rep, code = runContract(t, "resume", "-db", "d.db", "-depth", "3")
	if code != exitOK {
		t.Fatalf("resume -depth 3: exit %d: %+v", code, rep)
	}
	mu.Lock()
	defer mu.Unlock()
	if asked[strings.TrimPrefix(keys[0], srv.URL)] == 0 {
		t.Errorf("resume -depth 3 did not ask %s: requests %v", keys[0], asked)
	}
}

// depthSite serves a root that links the given paths;
// asked counts the requests by path.
func depthSite(t *testing.T, links ...string) (*httptest.Server, func() map[string]int) {
	t.Helper()
	var mu sync.Mutex
	asked := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		asked[r.URL.Path]++
		mu.Unlock()
		switch r.URL.Path {
		case "/", "/admin", "/extra", "/more":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<html><title>t</title><body>")
			if r.URL.Path == "/" {
				for _, l := range links {
					fmt.Fprintf(w, `<a href="%s">x</a>`, l)
				}
			}
			fmt.Fprint(w, "</body></html>")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, func() map[string]int {
		mu.Lock()
		defer mu.Unlock()
		out := map[string]int{}
		for k, v := range asked {
			out[k] = v
		}
		return out
	}
}

// A URL a -dirs sweep asked is not left past -depth: the note counts what
// query -coverage capped lists, and resume -depth 2 asks exactly those URLs.
func TestDepthNoteLeavesOutAURLDirsAsked(t *testing.T) {
	t.Chdir(t.TempDir())
	srv, asked := depthSite(t, "/admin", "/extra")
	if err := os.WriteFile("words.txt", []byte("admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	flags := []string{"-no-follow", "-dirs", "words.txt", "-no-paths", "-no-favicon", "-no-tech", "-sources", "none", "-depth", "1"}
	_, rep, code := runContract(t, append([]string{"run", "-url", srv.URL + "/", "-db", "d.db"}, flags...)...)
	if code != exitOK {
		t.Fatalf("exit %d: %+v", code, rep.Failed)
	}
	out, _, _ := runContract(t, "query", "-db", "d.db", "-coverage", "capped")
	keys := rowKeys(t, out)
	n, offers := depthNoteOf(rep)
	if n != len(keys) || n != 1 || !offers || keys[0] != srv.URL+"/extra" {
		t.Fatalf("notes %q: %d URLs, resume offered %v; query -coverage capped lists %v", rep.Notes, n, offers, keys)
	}
	if asked()["/extra"] != 0 {
		t.Fatalf("/extra was asked before the resume: %v", asked())
	}
	adminBefore := asked()["/admin"]
	_, rep, code = runContract(t, "resume", "-db", "d.db", "-depth", "2")
	if code != exitOK {
		t.Fatalf("resume -depth 2: exit %d: %+v", code, rep)
	}
	after := asked()
	if after["/extra"] == 0 || after["/admin"] != adminBefore {
		t.Errorf("resume -depth 2 must ask /extra only: /admin asked %d times before and %d after, requests %v", adminBefore, after["/admin"], after)
	}
}

// An origin whose only URL past -depth was asked by -dirs has nothing left
// for azhaq resume, so its path-check reason does not offer the resume.
func TestPathCheckReasonOffersNoResumeForAnOriginDirsAsked(t *testing.T) {
	t.Chdir(t.TempDir())
	srv, _ := depthSite(t, "/admin")
	if err := os.WriteFile("words.txt", []byte("admin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, rep, code := runContract(t, "run", "-url", srv.URL+"/", "-no-follow", "-dirs", "words.txt", "-no-paths", "-no-favicon", "-no-tech", "-sources", "none", "-depth", "1", "-db", "o.db")
	if code != exitOK {
		t.Fatalf("exit %d: %+v", code, rep.Failed)
	}
	if n, _ := depthNoteOf(rep); n != 0 {
		t.Errorf("notes %q: the one URL past -depth was asked by -dirs", rep.Notes)
	}
	st, err := store.Open("o.db")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	left, _ := st.LoadLeftover()
	origins := leftOrigins(left)
	if len(origins) != 0 {
		t.Fatalf("leftover %v names origins %v: azhaq resume has nothing to sweep there", left, origins)
	}
	obs := []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-http", Kind: "application", Payload: []byte(`{"url":"` + srv.URL + `/"}`)}}}
	cs := pathChecks(obs, []string{"/.git/HEAD"}, nil, origins)
	if len(cs) != 1 || strings.Contains(cs[0].Reason, "azhaq resume") {
		t.Errorf("path_checks %+v: the reason offers a resume that sweeps nothing", cs)
	}
}
