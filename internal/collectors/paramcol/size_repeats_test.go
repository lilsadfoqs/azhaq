package paramcol

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// sizeWords is a word list of one name that matters and n that do not.
func sizeWords(real string, n int) []string {
	words := []string{real}
	for i := 0; i < n; i++ {
		words = append(words, fmt.Sprintf("field%d", i))
	}
	return words
}

// reqs runs the search on a server and returns what it found and how many
// requests the server saw.
func reqs(t *testing.T, h http.HandlerFunc, path string, words []string) (map[string]any, int64) {
	t.Helper()
	return reqsOn(t, h, path, words, 1)
}

// reqsOn is reqs with that many groups in flight.
func reqsOn(t *testing.T, h http.HandlerFunc, path string, words []string, threads int) (map[string]any, int64) {
	t.Helper()
	return reqsChunk(t, h, path, words, threads, 50)
}

// reqsChunk is reqsOn with groups of at most chunk names.
func reqsChunk(t *testing.T, h http.HandlerFunc, path string, words []string, threads, chunk int) (map[string]any, int64) {
	t.Helper()
	fetch.Reset()
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		h(w, r)
	}))
	defer srv.Close()
	c := New(srv.Client(), Options{Words: words, Chunk: chunk, Rate: 10000, Threads: threads})
	got := runOn(t, c, srv.URL+path)
	why, _ := got["why"].(map[string]any)
	return why, n.Load()
}

// stableNames are the names the stable page reads, each adding its own
// number of rows.
var stableNames = []string{"q", "sort", "limit", "page", "lang", "cat", "min", "max"}

func stableSearch(w http.ResponseWriter, r *http.Request) {
	rows := 30
	for i, n := range stableNames {
		if r.URL.Query().Get(n) != "" {
			rows += 7 * (i + 1)
		}
	}
	fmt.Fprint(w, `{"status":"success","data":[`+strings.Repeat(`{"id":1,"name":"juice"},`, rows)+`{}]}`)
}

// A stable search page (a JSON list, as Juice Shop's) with eight names
// that change its size: the first is asked again with fresh values, and
// the page stays calm, so the others get one more ask, the third. The count
// is that of the search with no repeats at all, plus the four of the first
// name and one for each of the seven after it.
func TestStableSearchPageIsAskedAgainOnlyOnce(t *testing.T) {
	why, n := reqs(t, stableSearch, "/rest/products/search", append(slices.Clone(stableNames), sizeWords("x", 41)[1:]...))
	if len(why) != len(stableNames) {
		t.Fatalf("found %v, want the %d names", why, len(stableNames))
	}
	t.Logf("stable page, %d names: %d requests", len(stableNames), n)
	if n > stableSearchMax {
		t.Errorf("%d requests on a stable page, want at most %d", n, stableSearchMax)
	}
}

// The eight names of a stable page sit in eight groups that run side by
// side (a polite run at 5 a second does too): they all reach the first
// check together, and only one of them makes it. The count is the one of
// the same search with one group at a time, not four repeats for each name.
func TestNamesOfSeparateGroupsShareTheFirstCheck(t *testing.T) {
	words := sizeWords("x", 8*50)[1:]
	for i, n := range stableNames {
		words[i*50+7] = n
	}
	_, alone := reqsOn(t, stableSearch, "/rest/products/search", slices.Clone(words), 1)
	for run := 0; run < 5; run++ {
		why, n := reqsOn(t, stableSearch, "/rest/products/search", slices.Clone(words), 5)
		if len(why) != len(stableNames) {
			t.Fatalf("found %v, want the %d names", why, len(stableNames))
		}
		t.Logf("5 groups at a time: %d requests, one at a time: %d", n, alone)
		if n > alone {
			t.Errorf("%d requests with groups side by side, %d one at a time", n, alone)
		}
	}
}

// stableSearchMax is set from a run with sizeRepeats = 0 (the requests of
// the calibration, the groups, the confirmations and the controls), plus
// the 4 of one name's repeats, plus the third ask each later name gets.
const stableSearchMax = 85

// A page whose size steps through three values from the first request:
// the repeats are asked, and only the parameter that adds to the page is
// found. The steps stay under what calibration takes for a page that
// changes by itself (half its size and 64 bytes between two identical
// requests, which ends the search on purpose), whatever the order the
// concurrent first requests arrive in.
func TestJitteryPageStillGetsSizeRepeats(t *testing.T) {
	var seen atomic.Int64
	h := func(w http.ResponseWriter, r *http.Request) {
		wobble := 20 * int(seen.Add(1)%3)
		body := "<html><body>profile" + strings.Repeat(".", wobble)
		if r.URL.Query().Get("limit") != "" {
			body += strings.Repeat(" <li>row</li>", 40)
		}
		fmt.Fprint(w, body+"</body></html>")
	}
	why, n := reqs(t, h, "/profile", sizeWords("limit", 49))
	t.Logf("jitter page: %d requests, found %v", n, why)
	if len(why) != 1 || !strings.HasPrefix(fmt.Sprint(why["limit"]), "size, on ") {
		t.Fatalf("found %v, want limit alone", why)
	}
}

// The 404 page of #481: two big answers in a row every period requests,
// at every phase. No size-only name is listed, and the page's variation
// shows in the search before a name is believed.
func TestSteppingPageAtEveryPhaseListsNoSizeName(t *testing.T) {
	total := int64(0)
	runs := 0
	for _, period := range []int{6, 7, 9} {
		for phase := 0; phase < period; phase++ {
			var mu sync.Mutex
			k := 0
			h := func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				k++
				big := k > 3 && (k+phase)%period < 2
				mu.Unlock()
				w.WriteHeader(http.StatusNotFound)
				body := "<html><body>Not found "
				if big {
					body += strings.Repeat(".", 90)
				}
				if v := r.URL.Query().Get("q"); v != "" {
					body += " you searched " + v
				}
				fmt.Fprint(w, body+"</body></html>")
			}
			why, n := reqs(t, h, "/search/", append([]string{"q", "max"}, sizeWords("x", 47)[1:]...))
			total += n
			runs++
			if len(why) != 1 || why["q"] != "reflected" {
				t.Errorf("period %d phase %d: found %v, want q alone", period, phase, why)
			}
		}
	}
	t.Logf("stepping page: %d runs, %.1f requests on average", runs, float64(total)/float64(runs))
}

// A page that is calm while its first name is checked and starts to
// wander after it: the names that follow are asked again, as the page
// has shown it varies.
func TestPageThatStartsToWanderIsAskedAgain(t *testing.T) {
	var seen atomic.Int64
	h := func(w http.ResponseWriter, r *http.Request) {
		wobble := 0
		if k := seen.Add(1); k > 40 {
			wobble = 3 * int(k%3)
		}
		rows := 30 + wobble
		for i, name := range stableNames {
			if r.URL.Query().Get(name) != "" {
				rows += 40 * (i + 1)
			}
		}
		fmt.Fprint(w, `{"data":[`+strings.Repeat(`{"id":1,"name":"juice"},`, rows)+`{}]}`)
	}
	why, got := reqs(t, h, "/rest/products/search", append(slices.Clone(stableNames), sizeWords("x", 41)[1:]...))
	t.Logf("wandering page: %d requests, found %v", got, why)
	if got <= stableSearchMax {
		t.Errorf("%d requests, want more than the stable page's %d", got, stableSearchMax)
	}
	for k := range why {
		if !slices.Contains(stableNames, k) {
			t.Errorf("%s is no name of the page", k)
		}
	}
}

// layoutWords is a list of n names with the page's names put at the given
// positions.
func layoutWords(n int, at map[string]int) []string {
	words := make([]string, n)
	for i := range words {
		words[i] = fmt.Sprintf("field%d", i)
	}
	for name, i := range at {
		words[i] = name
	}
	return words
}

// A few names in a long list, as on a real page: a first half that
// changes the answer does not make its second half be asked at every
// level on the way down, only once with the ones the levels left, and
// every name is still found wherever it sits in its group.
func TestSparseNamesAreFoundWithoutAskingEachLevelsOtherHalf(t *testing.T) {
	// 1,000 names in the default groups (a bench page's depth), the names
	// at the front, the back and the middle of theirs, and two in a group.
	// max is the count of the same search with every second half asked as
	// the first is narrowed (98, 91, 93 and 83), less what is saved, plus the asks each name after the first gets on its
	// own to make three.
	layouts := []struct {
		name string
		at   map[string]int
		max  int64
	}{
		{"front", map[string]int{"q": 3, "sort": 120, "page": 330, "limit": 480, "lang": 700}, 92},
		{"back", map[string]int{"q": 380, "sort": 384, "page": 600, "limit": 760, "lang": 999}, 88},
		{"middle", map[string]int{"q": 190, "sort": 570, "page": 337, "limit": 475, "lang": 874}, 91},
		{"pairs", map[string]int{"q": 10, "sort": 11, "page": 400, "limit": 401, "lang": 800}, 77},
	}
	for _, l := range layouts {
		t.Run(l.name, func(t *testing.T) {
			why, n := reqsChunk(t, stableSearch, "/rest/products/search", layoutWords(1000, l.at), 1, 500)
			for k := range l.at {
				if why[k] == nil {
					t.Errorf("%s was not found: %v", k, why)
				}
			}
			if len(why) != len(l.at) {
				t.Errorf("found %v, want %d names", why, len(l.at))
			}
			t.Logf("%s: %d requests", l.name, n)
			if n > l.max {
				t.Errorf("%d requests, want at most %d", n, l.max)
			}
		})
	}
}
