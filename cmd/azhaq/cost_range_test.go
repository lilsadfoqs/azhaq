package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// fits says sent is inside the range.
func (r *expectedRange) fits(sent int64) bool { return sent >= r.Low && sent <= r.High }

// withoutParts is the range as it would be if no answer cost more than the
// floor: the test must fail on it.
func (r *expectedRange) withoutParts() *expectedRange {
	floor := r.Low
	for _, p := range r.Parts {
		floor -= p.Low
	}
	return &expectedRange{Low: floor, High: floor}
}

func sentOf(st costStage) int64 {
	if st.Actual == nil {
		return 0
	}
	return st.Actual.Requests + st.Actual.Connects + st.Actual.Datagrams
}

func stageNamed(stages []costStage, name string) *costStage {
	for i := range stages {
		if stages[i].Stage == name {
			return &stages[i]
		}
	}
	return nil
}

// The requests a run sends fall inside the expected range of each stage that
// has no ceiling, on the Juice Shop-, VAmPI- and DVWA-shaped fixtures, with
// Chrome (-screenshots, -browser), -verify and a session; the plan says the
// same range as the run's summary, and a range that counted nothing beyond
// the floor would not hold what was sent.
func TestExpectedRangeHoldsWhatTheFixturesSend(t *testing.T) {
	var hits atomic.Int64
	juice, vampi, dvwa := juiceShaped(&hits), vampiShaped(&hits), dvwaShaped(&hits)
	defer juice.Close()
	defer vampi.Close()
	defer dvwa.Close()
	harbor := newLoginFixture(t, "Harbor/2.9.0", func(n int, w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("<html><title>Harbor</title>front page</html>"))
	})
	_, noChrome := browser.Find()
	cases := []struct {
		name   string
		chrome bool
		args   []string
		stages []string
	}{
		{"Juice Shop", false, []string{"-url", juice.URL + "/"}, []string{"web"}},
		{"VAmPI", false, []string{"-url", vampi.URL + "/books/v1"}, []string{"web"}},
		{"DVWA", false, []string{"-url", dvwa.URL + "/"}, []string{"web"}},
		{"Juice Shop -screenshots", true, []string{"-url", juice.URL + "/", "-screenshots", "SHOTS"}, []string{"web", "shots"}},
		{"DVWA -screenshots", true, []string{"-url", dvwa.URL + "/", "-screenshots", "SHOTS"}, []string{"web", "shots"}},
		{"VAmPI -screenshots", true, []string{"-url", vampi.URL + "/books/v1", "-screenshots", "SHOTS"}, []string{"web", "shots"}},
		{"Juice Shop -browser", true, []string{"-url", juice.URL + "/", "-browser"}, []string{"web"}},
		{"DVWA -browser", true, []string{"-url", dvwa.URL + "/", "-browser"}, []string{"web"}},
		{"Harbor -verify-logins", false, []string{"-url", harbor.URL + "/", "-verify", "-verify-logins"}, []string{"web", "verify"}},
		{"Juice Shop with a session", false, []string{"-url", juice.URL + "/", "-header", "Cookie: sid=1"}, []string{"web", "other"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if c.chrome && noChrome != nil {
				t.Skip(noChrome)
			}
			args := append([]string{"-allow", "127.0.0.1", "-sources", "none"}, c.args...)
			for i, a := range args {
				if a == "SHOTS" {
					args[i] = t.TempDir()
				}
			}
			plan := planJSON(t, args...)
			led := filepath.Join(t.TempDir(), "led.jsonl")
			_, errOut, _ := cli(t, append(append([]string{"run"}, args...), "-db", filepath.Join(t.TempDir(), "w.db"), "-ledger", led, "-json")...)
			rep := lastReport(t, errOut)
			for _, want := range c.stages {
				ran, planned := stageNamed(rep.Cost.Stages, want), stageNamed(plan.Estimate.Stages, want)
				if ran == nil || ran.Expected == nil || planned == nil || planned.Expected == nil {
					t.Fatalf("%s: no expected range in the summary (%v) or the plan (%v): %+v", want, ran, planned, rep.Cost.Stages)
				}
				if got, was := *ran.Expected, *planned.Expected; got.Low != was.Low || got.High != was.High {
					t.Errorf("%s: the summary says %d to %d, the plan said %d to %d", want, got.Low, got.High, was.Low, was.High)
				}
				sent := sentOf(*ran)
				if !ran.Expected.fits(sent) {
					t.Errorf("%s: sent %d, outside the expected range %d to %d", want, sent, ran.Expected.Low, ran.Expected.High)
				}
				// With no per-answer cost the range is the floor, and what was sent is not in it.
				if floor := ran.Estimate.contacts(); sent > floor && ran.Expected.withoutParts().fits(sent) {
					t.Errorf("%s: sent %d is in a range with no per-answer cost", want, sent)
				}
				// A range sets no ceiling.
				if ran.AtMost != nil || ran.NoCeiling == "" {
					t.Errorf("%s: the stage has a ceiling %v / %q beside the range", want, ran.AtMost, ran.NoCeiling)
				}
			}
			// Nothing was sent again: a retry is not in a range, and a run that has none by default sends none.
			retries := 0
			_ = ledger.Read(led, func(e ledger.Entry) error {
				if e.Attempt > 1 {
					retries++
				}
				return nil
			})
			if retries != 0 {
				t.Errorf("%d requests were sent again by default", retries)
			}
		})
	}
}

// The range shows what the stage would send; it never holds a run back:
// -max-requests is the ceiling, and a stage under it keeps its range.
func TestExpectedRangeSetsNoCeiling(t *testing.T) {
	plan := planJSON(t, "-url", "http://127.0.0.1:3001/", "-sources", "none", "-max-requests", "500")
	web := stageNamed(plan.Estimate.Stages, "web")
	if web == nil || web.Expected == nil {
		t.Fatalf("no web range: %+v", plan.Estimate.Stages)
	}
	if web.AtMost == nil || *web.AtMost != 500 || web.AtMostBy != "-max-requests" {
		t.Errorf("the ceiling is %v by %q, want 500 by -max-requests", web.AtMost, web.AtMostBy)
	}
	if web.Expected.High <= 500 {
		t.Errorf("the range was cut to the cap: %d to %d", web.Expected.Low, web.Expected.High)
	}
	var hits atomic.Int64
	srv := juiceShaped(&hits)
	defer srv.Close()
	sum := runJSON(t, "run", "-url", srv.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-max-requests", "300", "-db", filepath.Join(t.TempDir(), "w.db"))
	// The cap is smaller than the sweep, so the sweep sends its share (three
	// quarters) and the rest is held for the pages and links.
	if got := sentIn(stagesOf(t, sum)["web"]); got < 225 || got > 300 {
		t.Errorf("-max-requests 300: the web stage sent %v, want its 225 to 300", got)
	}
}

// Each range says what its numbers come from, and the text prints it.
func TestExpectedRangeSaysWhereItComesFrom(t *testing.T) {
	plan := planJSON(t, "-url", "http://127.0.0.1:3001/", "-sources", "none", "-screenshots", t.TempDir(), "-verify", "-header", "Cookie: sid=1")
	for _, name := range []string{"web", "shots", "verify", "other"} {
		st := stageNamed(plan.Estimate.Stages, name)
		if st == nil || st.Expected == nil || len(st.Expected.Parts) == 0 {
			t.Errorf("%s: no range with parts: %+v", name, st)
			continue
		}
		for _, p := range st.Expected.Parts {
			if !strings.HasPrefix(p.Source, "code:") && !strings.HasPrefix(p.Source, "measured:") {
				t.Errorf("%s: %q does not say where it comes from: %q", name, p.What, p.Source)
			}
			if p.High < p.Low {
				t.Errorf("%s: %q has a high %d under its low %d", name, p.What, p.High, p.Low)
			}
		}
		if got := st.Expected.Low; got < st.Estimate.contacts() {
			t.Errorf("%s: the range starts at %d, under the floor %d", name, got, st.Estimate.contacts())
		}
	}
	text, _, _ := cli(t, "plan", "-url", "http://127.0.0.1:3001/", "-sources", "none")
	if !strings.Contains(text, fmt.Sprintf("expected %s to %s", commas(stageNamed(plan.Estimate.Stages, "web").Expected.Low), commas(stageNamed(plan.Estimate.Stages, "web").Expected.High))) {
		t.Errorf("the text plan does not print the range:\n%s", text)
	}
}

// The numbers the fixtures cannot give the code are measured: this measures
// them again, so a fixture or a crawl that changes says so here.
func TestExpectedRangeMeasuredNumbersAreWhatTheFixturesShow(t *testing.T) {
	var hits atomic.Int64
	juice, vampi, dvwa := juiceShaped(&hits), vampiShaped(&hits), dvwaShaped(&hits)
	defer juice.Close()
	defer vampi.Close()
	defer dvwa.Close()
	crawl := func(srv *httptest.Server, path string) int {
		sum := runJSON(t, "run", "-url", srv.URL+path, "-allow", "127.0.0.1", "-sources", "none", "-db", filepath.Join(t.TempDir(), "w.db"))
		by, _ := sum["requests_by_purpose"].(map[string]any)
		n := func(k string) int { v, _ := by[k].(float64); return int(v) }
		return n("pages") - 1 + n("scripts")
	}
	got := []int{crawl(juice, "/"), crawl(vampi, "/books/v1"), crawl(dvwa, "/")}
	most := 0
	for _, g := range got {
		most = max(most, g)
	}
	if most != crawlHigh {
		t.Errorf("the crawl read %v beyond the front page on the fixtures: crawlHigh is %d, want the largest", got, crawlHigh)
	}
	if _, err := browser.Find(); err != nil {
		t.Skip(err)
	}
	chrome := func(srv *httptest.Server, path string) int {
		sum := runJSON(t, "run", "-url", srv.URL+path, "-allow", "127.0.0.1", "-sources", "none", "-screenshots", t.TempDir(), "-db", filepath.Join(t.TempDir(), "w.db"))
		return int(sentIn(stagesOf(t, sum)["shots"]))
	}
	got = []int{chrome(juice, "/"), chrome(vampi, "/books/v1"), chrome(dvwa, "/")}
	most = 0
	for _, g := range got {
		most = max(most, g)
	}
	if most != chromeHigh {
		t.Errorf("Chrome sent %v for a front page on the fixtures: chromeHigh is %d, want the largest", got, chromeHigh)
	}
}

// A name is counted as its page by the floor; the range adds the sweep of
// the web service it answers with, as much as a URL's sweep asks.
func TestExpectedRangeAddsTheSweepOfAName(t *testing.T) {
	list := filepath.Join(t.TempDir(), "names.txt")
	if err := os.WriteFile(list, []byte("app.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	byName := stageNamed(planJSON(t, "-list", list, "-sources", "none", "-allow", "example.com").Estimate.Stages, "web")
	byURL := stageNamed(planJSON(t, "-url", "https://app.example.com/", "-sources", "none", "-allow", "example.com").Estimate.Stages, "web")
	if byName == nil || byName.Expected == nil || byURL == nil {
		t.Fatalf("no web stage: %+v / %+v", byName, byURL)
	}
	sweep := byURL.Estimate.Requests - 1 // the URL's page, and the checks it asks beside it
	var got int64
	for _, p := range byName.Expected.Parts {
		if strings.HasPrefix(p.What, "the path sweep") {
			got = p.High
		}
	}
	if got != sweep || got < 1000 {
		t.Errorf("the sweep of a name is %d in the range, the sweep of a URL is %d", got, sweep)
	}
}
