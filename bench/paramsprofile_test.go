package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// The timeline says when each request went, how long its URL was and which try it was.
func TestLedgerTimelineSaysWhenEachRequestWentAndItsSize(t *testing.T) {
	t0 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	at := func(ms int) time.Time { return t0.Add(time.Duration(ms) * time.Millisecond) }
	es := []ledger.Entry{
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/s", Time: at(0)},
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/s?" + strings.Repeat("a=1&", 500), Time: at(120)},
		{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/s?" + strings.Repeat("a=1&", 500), Time: at(10120), Attempt: 2},
		{Kind: "http", Method: "POST", Target: "http://127.0.0.1:1/s", Time: at(20500)},
	}
	got := ledgerTimeline(es, time.Duration(25)*time.Second, 10)
	want := "4 requests: +0.0s GET 20 chars; +0.1s GET 2021 chars; +10.1s GET 2021 chars (try 2); +20.5s POST 20 chars; the run ended at +25.0s"
	if got != want {
		t.Errorf("timeline\n got %s\nwant %s", got, want)
	}
	// A long ledger keeps its first and last requests and says how many are between.
	var many []ledger.Entry
	for i := 0; i < 40; i++ {
		many = append(many, ledger.Entry{Kind: "http", Method: "GET", Target: "http://127.0.0.1:1/s", Time: at(i * 1000)})
	}
	got = ledgerTimeline(many, 40*time.Second, 6)
	if !strings.HasPrefix(got, "40 requests: +0.0s GET 20 chars; +1.0s GET 20 chars; +2.0s GET 20 chars; … 34 more …; +37.0s") || !strings.HasSuffix(got, "the run ended at +40.0s") {
		t.Errorf("a long timeline: %s", got)
	}
	if ledgerTimeline(nil, time.Second, 6) != "no request in the ledger" {
		t.Errorf("an empty ledger: %s", ledgerTimeline(nil, time.Second, 6))
	}
}

// The summary's own words on what failed are kept, clipped.
func TestSummaryFailuresAreRead(t *testing.T) {
	stderr := "a line\n" + `{"type":"summary","command":"params","exit":3,"requests":6,"seconds":35.1,"stopped":"","failed":[{"collector":"azhaq-params","source":"http://127.0.0.1:1/s","error":"Get \"http://127.0.0.1:1/s\": context deadline exceeded"}],"notes":["nothing the run was given answered"]}` + "\n"
	got := summaryFailures(stderr)
	for _, want := range []string{"exit 3", "6 requests", "35.1 s", "context deadline exceeded", "nothing the run was given answered"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is not in %s", want, got)
		}
	}
	if summaryFailures("no json here") != "no JSON summary on stderr" {
		t.Errorf("no summary: %s", summaryFailures("no json here"))
	}
}

// A replay names the request the app itself is slow on.
func TestReplayNamesTheRequestTheAppIsSlowOn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(r.URL.RawQuery) > 100 {
			time.Sleep(300 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	long := srv.URL + "/s?" + strings.Repeat("a=1&", 50)
	as := replayEach([]string{srv.URL + "/s?x=1", long, srv.URL + "/s?y=1"})
	if len(as) != 3 || as[1].seconds < 0.3 || as[0].seconds > 0.2 || as[2].seconds > 0.2 || !as[1].answered {
		t.Fatalf("replay: %+v", as)
	}
	got := slowestAnswers(as, 1)
	if !strings.HasPrefix(got, "its 3 GETs asked again one at a time with no tool between: ") || !strings.Contains(got, "0 not answered") ||
		!strings.Contains(got, fmt.Sprintf("s for request 2 (%d chars)", len(long))) {
		t.Errorf("slowest: %s", got)
	}
	// Nothing listening: said, not a number.
	srv.Close()
	if got := slowestAnswers(replayEach([]string{srv.URL + "/s"}), 3); !strings.Contains(got, "1 not answered") || !strings.Contains(got, "not answered") {
		t.Errorf("a replay nobody answers: %s", got)
	}
	if slowestAnswers(nil, 3) != "nothing to replay" {
		t.Errorf("an empty replay: %s", slowestAnswers(nil, 3))
	}
}

// An app still busy with the run before is waited for: the wait ends once it
// answers five times in a row within a second, and is the seconds until then.
func TestAppSettledWaitsForAnAppThatAnswersAtOnce(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// The first answer is slow, the second quick, the third slow again:
		// one quick answer between two slow ones is not settled.
		if i := n.Add(1); i == 1 || i == 3 {
			time.Sleep(1200 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	waited, ok := appSettled(srv.URL, 30*time.Second)
	if !ok || waited < 2.4 || waited > 6 || n.Load() != 8 {
		t.Errorf("waited %.1fs (ok %v) over %d requests, want about 2.8s over 8", waited, ok, n.Load())
	}
	if got := settledNote("ffuf", waited, ok); !strings.HasPrefix(got, "the app settled in ") || !strings.HasSuffix(got, "s before ffuf's run") {
		t.Errorf("note: %s", got)
	}
	// An app that answers at once costs no wait.
	if waited, ok := appSettled(srv.URL, 30*time.Second); !ok || waited > 0.5 {
		t.Errorf("a settled app: waited %.1fs (ok %v)", waited, ok)
	}
	// One that never answers at once is said so when the limit passes.
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(1100 * time.Millisecond) }))
	defer slow.Close()
	waited, ok = appSettled(slow.URL, 3*time.Second)
	if ok || waited < 3 {
		t.Errorf("an app that stays slow: waited %.1fs (ok %v)", waited, ok)
	}
	if got := settledNote("azhaq", waited, ok); !strings.HasPrefix(got, "the app had not settled ") {
		t.Errorf("note: %s", got)
	}
}
