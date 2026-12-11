package main

import (
	"strings"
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
