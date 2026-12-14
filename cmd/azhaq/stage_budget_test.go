package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/collectors/pathscol"
	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// specSite is an app whose OpenAPI file lists one operation, /orders; it
// counts what it was asked, by path.
type specSite struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
}

func newSpecSite(t *testing.T) *specSite {
	s := &specSite{hits: map[string]int{}}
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
		case "/orders":
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `[]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// readSpec says the map holds /orders as the description names it: the
// description was found and read.
func (s *specSite) readSpec(out string) bool {
	for _, l := range lines(out) {
		var row struct {
			Key string                    `json:"key"`
			Ops []struct{ Source string } `json:"ops"`
		}
		if json.Unmarshal([]byte(l), &row) == nil && row.Key == s.URL+"/orders" {
			for _, o := range row.Ops {
				if o.Source == "openapi" {
					return true
				}
			}
		}
	}
	return false
}

// A capped run reaches the API description its path checks found: the
// sweep's long list of exposure and product checks does not take every
// request before the description is read (#748). Before the change this
// fixture sent, at -max-requests 60: exposure checks 32, path checks 18,
// description checks 7, pages 1, assets 1, controls 1, and the description
// was found but never read.
func TestCappedSweepStillReadsTheAPIDescription(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newSpecSite(t)
	t.Chdir(t.TempDir())
	out, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "60", "-db", "c.db")
	t.Logf("exit %d, %d requests, by purpose %v", code, rep.Requests, rep.RequestsBy)
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q: the sweep is far larger than the cap, want exit %d", code, rep.Stopped, exitLimit)
	}
	if !s.readSpec(out) {
		t.Errorf("the description was not read: no /orders row from openapi\n%s", out)
	}
	if rep.Requests > 60 {
		t.Errorf("%d requests under -max-requests 60", rep.Requests)
	}
	// The sweep's share is the cap less a quarter held for the pages and the
	// links; the exposure checks come last and take what the others left.
	sweep := 0
	for _, p := range []string{"description checks", "path checks", "exposure checks", "product checks", "controls"} {
		sweep += rep.RequestsBy[p]
	}
	if sweep > 45 {
		t.Errorf("the sweep sent %d requests, its share of -max-requests 60 is 45: %v", sweep, rep.RequestsBy)
	}
	if rep.RequestsBy["description checks"] == 0 {
		t.Errorf("no API description guess was sent: %v", rep.RequestsBy)
	}
}

// -max-requests is shared by stage: the plan prints what each stage may send,
// and the numbers add up to the cap.
func TestPlanPrintsTheShareOfEachStage(t *testing.T) {
	d := pathscol.DescriptionChecks(pathscol.DefaultWordlist)
	p := len(pathscol.DefaultWordlist) - d
	c := 75 - d - p // what the sweep's three quarters leave for the exposure and product checks
	out, _, err := captureBoth(t, func() error {
		return run([]string{"plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "100"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"shared budget: 100 across stages (-max-requests), shared by stage as below.",
		"pages and links: 25 held first",
		fmt.Sprintf("API description guesses: %d of at most %d", d, d),
		fmt.Sprintf("path checks: %d of at most %d", p, p),
		fmt.Sprintf("exposure and product checks: %d of at most", c),
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the plan lacks %q:\n%s", want, out)
		}
	}
	jsonOut, _, err := captureBoth(t, func() error {
		return run([]string{"plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "100", "-json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	var plan struct {
		Requests struct {
			Stages struct {
				Cap    int64 `json:"cap"`
				Sweep  int64 `json:"sweep"`
				Stages []struct {
					Stage string `json:"stage"`
					Share int64  `json:"share"`
				} `json:"stages"`
			} `json:"budget_stages"`
		} `json:"requests"`
	}
	if err := json.Unmarshal([]byte(strings.TrimSpace(jsonOut)), &plan); err != nil {
		t.Fatalf("plan -json: %v\n%s", err, jsonOut)
	}
	var sum int64
	for _, st := range plan.Requests.Stages.Stages {
		sum += st.Share
	}
	if plan.Requests.Stages.Cap != 100 || sum != 100 {
		t.Errorf("the stages hold %d of the cap %d: %+v", sum, plan.Requests.Stages.Cap, plan.Requests.Stages)
	}
}

// A cap that leaves 0 for a stage ends the run with exit 4 and names it: the
// stage is not skipped silently (#748).
func TestCapThatLeavesAStageNothingNamesIt(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newSpecSite(t)
	t.Chdir(t.TempDir())
	// 2 requests are the page and the favicon: nothing is left for the sweep.
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "2", "-db", filepath.Join(t.TempDir(), "z.db"))
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q, want %d", code, rep.Stopped, exitLimit)
	}
	notes := strings.Join(rep.Notes, "\n")
	if !strings.Contains(rep.Stopped+notes, "leaves 0 for the stages API description guesses, path checks and exposure and product checks") {
		t.Errorf("the summary does not name the stage that got nothing:\nstopped: %s\nnotes: %s", rep.Stopped, notes)
	}
}

// The summary says how each stage spent its share.
func TestSummaryTellsHowEachStageSpentItsShare(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newSpecSite(t)
	t.Chdir(t.TempDir())
	_, rep, _ := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "100", "-db", "c.db")
	notes := strings.Join(rep.Notes, "\n")
	for _, want := range []string{"request budget 100, spent by stage: ", "shared by stage: sweep 75 of 75 (API description guesses ", "path checks ", "exposure and product checks ", "pages and links "} {
		if !strings.Contains(notes, want) {
			t.Errorf("the notes lack %q:\n%s", want, notes)
		}
	}
}

// A sweep that spent its share says so in `stopped`, and names the stage it
// was in; the rest of the budget is held for the pages and links.
func TestSweepShareSpentNamesTheStage(t *testing.T) {
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newSpecSite(t)
	t.Chdir(t.TempDir())
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "60", "-db", "c.db")
	if code != exitLimit {
		t.Fatalf("exit %d, stopped %q", code, rep.Stopped)
	}
	want := "the sweep's share of the request budget (45 of 60) is spent, reached in the exposure and product checks stage"
	if !strings.Contains(rep.Stopped, want) {
		t.Errorf("stopped %q lacks %q", rep.Stopped, want)
	}
}

func TestPlanNamesTheStageACapLeavesNothing(t *testing.T) {
	out, _, err := captureBoth(t, func() error {
		return run([]string{"plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "3"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "-max-requests 3 leaves 0 for the stages path checks and exposure and product checks if no API description is found early: a stage that sends nothing ends the run with exit 4 and is named"; !strings.Contains(out, want) {
		t.Errorf("the plan lacks %q:\n%s", want, out)
	}
}

// A cap that holds the whole sweep shares nothing: each stage gets what it
// asks, and the plan says so.
func TestCapThatHoldsTheWholeSweepHoldsNothingBack(t *testing.T) {
	out, _, err := captureBoth(t, func() error {
		return run([]string{"plan", "-url", "http://127.0.0.1:9/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "5000"})
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "shared budget: 5000 across stages (-max-requests): it holds the pages and the whole sweep of 1 web service"; !strings.Contains(out, want) {
		t.Errorf("the plan lacks %q:\n%s", want, out)
	}
	defer fetch.SetProbeToken(fetch.ProbeToken())
	fetch.SetProbeToken("p3n0thodzmue")
	s := newSpecSite(t)
	t.Chdir(t.TempDir())
	_, rep, code := runContract(t, "run", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "5000", "-db", "c.db")
	if code != exitOK || rep.Stopped != "" {
		t.Errorf("exit %d, stopped %q: a cap that holds the sweep finishes the run", code, rep.Stopped)
	}
	for _, n := range rep.Notes {
		if strings.Contains(n, "shared by stage") {
			t.Errorf("a note says the budget was shared: %s", n)
		}
	}
}
