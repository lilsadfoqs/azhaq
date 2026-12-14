package main

import (
	"encoding/json"
	"testing"
)

// The sources line reads the summary subs prints: how many sources answered,
// the three that gave most names, and the guess source's calls, names, time
// and why it was not asked again.
func TestSubdomainSummaryReadsTheSourceCountsOfTheSummary(t *testing.T) {
	const summary = `{"type":"summary","command":"subs","results":3,"failures":0,
"sources":{"asked":4,"answered":3,"failed":1,
"names":{"crtsh":40,"subdomaincenter":900,"hackertarget":12,"anubis":7},
"requests":{"crtsh":1,"subdomaincenter":5,"hackertarget":1},
"seconds":{"crtsh":2.5,"subdomaincenter":38.25},
"failed_sources":{"rapiddns":"HTTP 503"}},
"notes":["example.com: subdomaincenter was asked for 5 samples of its guesses (the first is what subfinder | dnsx checks) and not again: the service refused the call; -guess-samples N takes more"]}`
	var p map[string]any
	if err := json.Unmarshal([]byte(summary), &p); err != nil {
		t.Fatal(err)
	}
	want := "3 of 4 answered (subdomaincenter 900, crtsh 40, hackertarget 12), 1 failed; subdomaincenter: 5 calls, 900 names, 38.2s, stopped: the service refused the call"
	if got := subdomainSummary(p); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	if !explained(p) {
		t.Error("a run with results is explained")
	}
}

// An empty result is explained when every source asked answered or a failure
// is named, and not when a source neither answered nor failed.
func TestAnEmptyResultIsExplainedByItsSources(t *testing.T) {
	for _, c := range []struct {
		summary string
		want    bool
	}{
		{`{"results":0,"failures":0,"sources":{"asked":7,"answered":7,"failed":0}}`, true},
		{`{"results":0,"failures":1,"sources":{"asked":7,"answered":6,"failed":1}}`, true},
		{`{"results":0,"failures":0,"degraded":true,"sources":{"asked":7,"answered":6}}`, true},
		{`{"results":0,"failures":0,"sources":{"asked":7,"answered":6,"failed":0}}`, false},
		{`{"results":0,"failures":0}`, false},
	} {
		var p map[string]any
		if err := json.Unmarshal([]byte(c.summary), &p); err != nil {
			t.Fatal(err)
		}
		if got := explained(p); got != c.want {
			t.Errorf("%s: explained %v, want %v", c.summary, got, c.want)
		}
	}
}
