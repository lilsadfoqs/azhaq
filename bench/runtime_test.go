package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"text/tabwriter"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

func TestRunStagesCountEachCollectorsRequestsAndSpan(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	got := runStages([]ledger.Entry{
		{Kind: "http", Method: "GET", Collector: "http", Time: at(0)},
		{Kind: "http", Method: "GET", Collector: "paths", Time: at(500)},
		{Kind: "http", Method: "GET", Collector: "http", Time: at(1500)},
		{Kind: "http", Method: "GET", Collector: "paths", Time: at(4500)},
		{Kind: "http", Method: "GET", Collector: "paths", Time: at(2500)},
	})
	want := []runStage{{"http", 2, 1.5}, {"paths", 3, 4}}
	if len(got) != len(want) {
		t.Fatalf("stages %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("stage %d is %+v, want %+v", i, got[i], want[i])
		}
	}
}

func TestReplayGETsLeavesOutWhatIsNotAGETToTheTarget(t *testing.T) {
	got := replayGETs([]ledger.Entry{
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/a"},
		{Kind: "http", Method: "POST", Target: "http://127.0.0.1:1/b"},
		{Kind: "tcp", Target: "127.0.0.1:1"},
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/c", NotSent: true},
		{Kind: "http", Method: "GET", Target: "http://archive.example.com/d", Class: ledger.ClassSource},
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/a"}, // asked twice by the run: twice again
	})
	if len(got) != 2 || got[0] != "http://127.0.0.1:1/a" || got[1] != "http://127.0.0.1:1/a" {
		t.Errorf("replayed %q, want /a twice", got)
	}
}

func TestReplayAsksEveryURLAndNoMoreAtOnceThanItsFlight(t *testing.T) {
	var asked, now, most atomic.Int64
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		n := now.Add(1)
		mu.Lock()
		if n > most.Load() {
			most.Store(n)
		}
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		now.Add(-1)
		if r.URL.Path == "/moved" {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
			return
		}
		w.Write(make([]byte, 4096))
	}))
	defer srv.Close()
	urls := []string{srv.URL + "/moved"}
	for i := 0; i < 59; i++ {
		urls = append(urls, srv.URL+"/p")
	}
	r := replayApp(urls, 5)
	if r.Requests != 60 || r.Answered != 60 || r.Flight != 5 || r.Seconds <= 0 {
		t.Errorf("replay %+v, want 60 requests, all answered, 5 in flight", r)
	}
	if asked.Load() != 60 {
		t.Errorf("the app was asked %d times, want 60 (a redirect is not followed)", asked.Load())
	}
	if m := most.Load(); m > 5 || m < 2 {
		t.Errorf("most in flight %d, want 2 to 5", m)
	}
}

// The record keeps the run's stages and the app's own time, and the report prints them beside the run's.
func TestRunRowKeepsItsStagesAndTheAppsOwnTime(t *testing.T) {
	row := &runCPU{Target: "http://127.0.0.1:3101/", Runs: 5, AzhaqWall: 25.9, Requests: 2063,
		Stages: []runStage{{"http", 73, 2.5}, {"paths", 1990, 21}},
		Replay: []appReplay{{Flight: 25, Requests: 2060, Answered: 2059, Seconds: 19.5}}}
	raw, _ := json.Marshal(row)
	for _, want := range []string{`"azhaq_requests":2063`, `"stages":[{"collector":"http","requests":73,"seconds":2.5}`, `"replay":[{"in_flight":25,"requests":2060,"answered":2059,"seconds":19.5}]`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("record lacks %s: %s", want, raw)
		}
	}
	var b bytes.Buffer
	w := tabwriter.NewWriter(&b, 0, 4, 2, ' ', 0)
	printSet(w, "default", &profileSet{Apps: []appResult{{Name: "juice-shop", RunCPU: row}}})
	w.Flush()
	for _, want := range []string{"run, where the time goes (juice-shop)", "azhaq, the whole run", "2063", "25.9s", "azhaq, paths (first to last)", "1990", "21.0s", "the app alone, the run's GETs 25 at a time", "2059", "19.5s"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, b.String())
		}
	}
	// A record from before has neither, and prints no such table.
	b.Reset()
	printSet(w, "default", &profileSet{Apps: []appResult{{Name: "juice-shop", RunCPU: &runCPU{Runs: 5, AzhaqWall: 25.9}}}})
	w.Flush()
	if strings.Contains(b.String(), "where the time goes") {
		t.Errorf("an older record prints the table:\n%s", b.String())
	}
}

// A run's JSON summary gives the requests, the results and the three tiers.
func TestSummaryPartReadsRequestsResultsAndTiers(t *testing.T) {
	stderr := "progress\n" + `{"type":"summary","command":"run","requests":2092,"results":734,"tiers":{"findings":3,"identifications":12,"leads":40}}` + "\n"
	got := summaryPart("-no-tech", stderr, 12.5)
	want := runPart{Flags: "-no-tech", Requests: 2092, Seconds: 12.5, Results: 734, Findings: 3, Identifications: 12, Leads: 40}
	if got != want {
		t.Errorf("got %+v, want %+v", got, want)
	}
	// No summary: the time alone, nothing invented.
	if got := summaryPart("", "no json", 3); got != (runPart{Seconds: 3}) {
		t.Errorf("no summary: %+v", got)
	}
	if partName(runPart{}) != "azhaq run" || !strings.Contains(partName(runPart{Flags: "-no-paths"}), "no path, product or exposure checks") ||
		partName(runPart{Ref: "v0.29.0"}) != "azhaq at v0.29.0 run" {
		t.Errorf("names: %q, %q, %q", partName(runPart{}), partName(runPart{Flags: "-no-paths"}), partName(runPart{Ref: "v0.29.0"}))
	}
	// An earlier release's run is read the same way; a binary that cannot start gives no numbers.
	if stderr, _ := runStderr(t.TempDir(), time.Second, "/nonexistent/azhaq", "run"); summaryPart("", stderr, 0) != (runPart{}) {
		t.Errorf("a binary that is not there: %q", stderr)
	}
}
