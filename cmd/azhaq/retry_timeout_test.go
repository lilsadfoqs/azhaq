package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// lateSite is an app whose /api/late does not answer a request within the
// run's -request-timeout while late > 0 (late counts down; -1 is every
// request), and whose other pages answer at once.
type lateSite struct {
	*httptest.Server
	mu   sync.Mutex
	hits map[string]int
	late int
}

func newLateSite(t *testing.T, late int) *lateSite {
	t.Helper()
	s := &lateSite{hits: map[string]int{}, late: late}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.hits[r.URL.Path]++
		hold := r.URL.Path == "/api/late" && (s.late < 0 || s.hits[r.URL.Path] <= s.late)
		s.mu.Unlock()
		if hold {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
			return
		}
		switch r.URL.Path {
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><a href="/api/late">late</a> <a href="/api/ok">ok</a></html>`)
		default:
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"data":[1,2]}`)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *lateSite) n(path string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hits[path]
}

// runLate runs the app with a short -request-timeout and returns the
// summary, the exit code, the ledger's lines of /api/late by attempt and its map row.
func runLate(t *testing.T, s *lateSite, extra ...string) (map[string]any, int, map[string]int, map[string]any) {
	t.Helper()
	db := filepath.Join(t.TempDir(), "w.db")
	args := append([]string{"run", "-url", s.URL + "/", "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-no-tech", "-no-favicon",
		"-request-timeout", "300ms", "-strict-exit", "-db", db, "-ledger", db + ".ledger.jsonl"}, extra...)
	out, errOut, code := cli(t, append(args, "-json")...)
	sum := sumMap(t, errOut)
	row := urlRows(t, out)[s.URL+"/api/late"]
	_, ents := purposesOfLedger(t, db+".ledger.jsonl")
	lines := map[string]int{}
	for _, e := range ents {
		if strings.HasSuffix(e.Target, "/api/late") {
			lines[fmt.Sprint(max(e.Attempt, 1))]++
		}
	}
	return sum, code, lines, row
}

// With the default -retry, one late answer is asked once more: the page's
// own answer is the row and the run has no failure. The ledger lists the
// second try, and the summary counts exactly the requests the server saw.
func TestRunAsksALateAnswerOnceMoreByDefault(t *testing.T) {
	s := newLateSite(t, 1)
	sum, code, lines, lateRow := runLate(t, s)
	if code != 0 {
		t.Errorf("exit %d, want 0: %v", code, sum["failed"])
	}
	if lateRow["status"] != float64(200) || lateRow["error"] != nil {
		t.Errorf("the row of /api/late is not the answer: %v", lateRow)
	}
	if f, _ := sum["failed"].([]any); len(f) != 0 {
		t.Errorf("failures %v", f)
	}
	if n := s.n("/api/late"); n != 2 {
		t.Errorf("/api/late was asked %d times, want 2", n)
	}
	if lines["1"] != 1 || lines["2"] != 1 {
		t.Errorf("ledger lines of /api/late by attempt: %v, want one first try and one second", lines)
	}
	s.mu.Lock()
	served := 0
	for _, n := range s.hits {
		served += n
	}
	s.mu.Unlock()
	if got := int(sum["requests"].(float64)); got != served {
		t.Errorf("the summary says %d requests, the server saw %d", got, served)
	}
	by, _ := sum["requests_by_purpose"].(map[string]any)
	total := 0
	for _, n := range by {
		total += int(n.(float64))
	}
	if total != served {
		t.Errorf("requests_by_purpose adds up to %d, the server saw %d", total, served)
	}
}

// -retry 0 is the old behaviour: the late answer is the failure.
func TestRunRetryZeroLeavesALateAnswerAsTheFailure(t *testing.T) {
	s := newLateSite(t, 1)
	sum, code, lines, _ := runLate(t, s, "-retry", "0")
	if code != exitPartial {
		t.Errorf("exit %d, want %d", code, exitPartial)
	}
	if f, _ := sum["failed"].([]any); len(f) != 1 || !strings.Contains(fmt.Sprint(f[0]), "/api/late") {
		t.Errorf("failures %v", sum["failed"])
	}
	if s.n("/api/late") != 1 || lines["2"] != 0 {
		t.Errorf("/api/late asked %d times, ledger %v", s.n("/api/late"), lines)
	}
}

// A URL that never answers is asked twice and is then the failure: a
// second timeout is not hidden.
func TestRunSecondTimeoutIsTheFailure(t *testing.T) {
	s := newLateSite(t, -1)
	sum, code, lines, _ := runLate(t, s)
	if code != exitPartial {
		t.Errorf("exit %d, want %d", code, exitPartial)
	}
	if f, _ := sum["failed"].([]any); len(f) != 1 || !strings.Contains(fmt.Sprint(f[0]), "/api/late") {
		t.Errorf("failures %v", sum["failed"])
	}
	if s.n("/api/late") != 2 || lines["1"] != 1 || lines["2"] != 1 {
		t.Errorf("/api/late asked %d times, ledger %v, want two tries", s.n("/api/late"), lines)
	}
}

// -retry N asks N more times.
func TestRunRetryTwoAsksTwiceMore(t *testing.T) {
	s := newLateSite(t, 2)
	_, code, lines, _ := runLate(t, s, "-retry", "2")
	if code != 0 || s.n("/api/late") != 3 || lines["3"] != 1 {
		t.Errorf("exit %d, asked %d times, ledger %v", code, s.n("/api/late"), lines)
	}
}

// plan names what a default run may send again, with its bound, among what
// its range leaves out.
func TestPlanNamesTheRetriesTheRangeLeavesOut(t *testing.T) {
	s := newLateSite(t, 0)
	out, errOut, _ := cli(t, "plan", "-url", s.URL+"/", "-allow", "127.0.0.1", "-sources", "none", "-json")
	out += errOut
	if !strings.Contains(out, "at most one for each request that got no answer from a host that had answered (-retry 1") {
		t.Errorf("the plan's not_in_range does not name the default retry:\n%s", out)
	}
}

// crawl shares run's -retry and its default: a late answer is asked once
// more, and -retry 0 leaves it as the failure.
func TestCrawlAsksALateAnswerOnceMoreByDefault(t *testing.T) {
	for _, c := range []struct {
		args []string
		asks int
	}{{nil, 2}, {[]string{"-retry", "0"}, 1}} {
		s := newLateSite(t, 1)
		crawlOut(t, s.Server, append([]string{"-request-timeout", "300ms", "-json"}, c.args...)...)
		if n := s.n("/api/late"); n != c.asks {
			t.Errorf("crawl %v: /api/late asked %d times, want %d", c.args, n, c.asks)
		}
	}
}

// probe keeps its own -retries (0): the default of 1 is run's and crawl's,
// so a late answer on a host that answered is asked once.
func TestProbeKeepsItsOwnRetriesNotRunsDefault(t *testing.T) {
	s := newLateSite(t, 1)
	cli(t, "probe", "-u", s.URL+"/", "-u", s.URL+"/api/late", "-t", "1", "-req-timeout", "300ms", "-allow", "127.0.0.1", "-silent", "-db", filepath.Join(t.TempDir(), "w.db"))
	if s.n("/") != 1 || s.n("/api/late") != 1 {
		t.Errorf("probe asked / %d times and /api/late %d times, want once each", s.n("/"), s.n("/api/late"))
	}
}

// -retry given reaches writes too; the default does not. The commands built
// on run ask once whatever run's default is, and only crawl takes -retry.
func TestRetryGivenIsWhatLetsWritesBeAskedAgain(t *testing.T) {
	s := newLateSite(t, 0)
	base := []string{"-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-no-tech", "-no-favicon"}
	for _, c := range []struct {
		args       []string
		retry      int
		retryWrite bool
	}{
		{[]string{"run", "-url", s.URL + "/"}, 1, false},
		{[]string{"run", "-url", s.URL + "/", "-retry", "1"}, 1, true},
		{[]string{"run", "-url", s.URL + "/", "-retry", "0"}, 0, true},
		{[]string{"crawl", "-u", s.URL + "/", "-retry", "2"}, 2, true},
		{[]string{"crawl", "-u", s.URL + "/"}, 1, false},
	} {
		extra := base
		if c.args[0] == "crawl" {
			extra = base[:2]
		}
		if _, _, code := cli(t, append(append(c.args[:1:1], extra...), append(c.args[1:], "-db", filepath.Join(t.TempDir(), "w.db"))...)...); code == 2 {
			t.Fatalf("%v: usage error", c.args)
		}
		if fetch.Retry != c.retry || fetch.RetryWrites != c.retryWrite {
			t.Errorf("%v: Retry %d RetryWrites %v, want %d %v", c.args, fetch.Retry, fetch.RetryWrites, c.retry, c.retryWrite)
		}
	}
	cli(t, "probe", "-u", s.URL+"/", "-allow", "127.0.0.1", "-silent", "-db", filepath.Join(t.TempDir(), "w.db"))
	if fetch.Retry != 0 || fetch.RetryWrites {
		t.Errorf("probe: Retry %d RetryWrites %v, want 0 false", fetch.Retry, fetch.RetryWrites)
	}
	// Only crawl among them takes -retry: a probe with it is a usage error.
	if _, _, code := cli(t, "probe", "-u", s.URL+"/", "-retry", "2"); code != 2 {
		t.Errorf("probe -retry: exit %d, want 2", code)
	}
}
