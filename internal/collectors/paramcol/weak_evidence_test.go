package paramcol

import (
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// runRow runs the search and gives the whole row: params, why, note.
func runRow(t *testing.T, h http.HandlerFunc, path string, words []string) map[string]any {
	t.Helper()
	fetch.Reset()
	srv := httptest.NewServer(h)
	defer srv.Close()
	return runOn(t, New(srv.Client(), Options{Words: words, Chunk: 50, Rate: 10000, Threads: 1}), srv.URL+path)
}

func whyOf(row map[string]any) map[string]any {
	why, _ := row["why"].(map[string]any)
	return why
}

// A name that shows its change on the two asks that found it and not on a
// third is not listed, even on a page that stayed calm for the names before
// it: the first name's check leaves the page unvaried, and the next ones
// get one more ask, the third. The name is counted in the row's note.
func TestAChangeThatDoesNotShowOnTheThirdAskIsNotListedOnACalmPage(t *testing.T) {
	var alone atomic.Int64
	h := func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		rows := 30
		for i, n := range stableNames {
			if q.Get(n) != "" {
				rows += 7 * (i + 1)
			}
		}
		if q.Has("lone") && (len(q) > 1 || alone.Add(1) <= 2) {
			rows += 90
		}
		fmt.Fprint(w, `{"data":[`+strings.Repeat(`{"id":1,"name":"juice"},`, rows)+`{}]}`)
	}
	words := append(append([]string{}, stableNames...), sizeWords("lone", 70)...)
	words = append(words[:len(stableNames)+70], "lone")
	row := runRow(t, h, "/rest/products/search", words)
	why := whyOf(row)
	if len(why) != len(stableNames) || why["lone"] != nil {
		t.Errorf("found %v, want the %d names the page reads and not lone", row["params"], len(stableNames))
	}
	if note, _ := row["note"].(string); !strings.Contains(note, "1 name changed the answer's size, lines or body but not on every ask") {
		t.Errorf("note %q does not count the name left out", note)
	}
}

// A real name costs, on a page that stayed calm, three asks on its own and
// four controls; the first name of a page, which has not shown the page
// calm, costs three or four asks and six controls. The requests are counted by what
// they carry: one name that is the candidate's, or one no page reads as long.
func TestARealNameCostsThreeAsksAndFourControlsOnACalmPage(t *testing.T) {
	var mu sync.Mutex
	var raws []string
	h := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		raws = append(raws, r.URL.RawQuery)
		mu.Unlock()
		q := r.URL.Query()
		rows := 30
		if q.Has("limit") {
			rows += 40
		}
		if q.Has("offset") {
			rows += 80
		}
		fmt.Fprint(w, `{"data":[`+strings.Repeat(`{"id":1,"name":"juice"},`, rows)+`{}]}`)
	}
	// limit, then offset: names of different lengths, so their controls are told apart.
	row := runRow(t, h, "/rest/list", append([]string{"limit", "offset"}, sizeWords("x", 30)[1:]...))
	why := whyOf(row)
	if len(why) != 2 {
		t.Fatalf("found %v", row)
	}
	count := func(name string) (asks, controls int) {
		for _, raw := range raws {
			if strings.Contains(raw, "&") {
				continue
			}
			n, _, _ := strings.Cut(raw, "=")
			switch {
			case n == name:
				asks++
			case strings.HasPrefix(n, "~") && len(n) == len(name):
				controls++
			}
		}
		return
	}
	mu.Lock()
	defer mu.Unlock()
	// The first name judged is the one that checks the page; the other is judged after it.
	first, second := "limit", "offset"
	if countOf(raws, "offset") > countOf(raws, "limit") {
		first, second = "offset", "limit"
	}
	if a, c := count(first); a < 3 || c != 6 {
		t.Errorf("%s, judged first: %d asks alone and %d controls, want at least 3 and 6", first, a, c)
	}
	if a, c := count(second); a != 3 || c != 4 {
		t.Errorf("%s, judged on a calm page: %d asks alone and %d controls, want 3 and 4", second, a, c)
	}
}

func countOf(raws []string, name string) int {
	n := 0
	for _, raw := range raws {
		if strings.HasPrefix(raw, name+"=") && !strings.Contains(raw, "&") {
			n++
		}
	}
	return n
}

// A page that answers 500 to a value longer than 4 characters, whatever the
// name, and reads debug: the random values of the list all fail the same, so
// the switches, asked with the short values 1, true, yes and on, are judged
// against names no page reads that carry the same value. Only debug is
// listed, with its value.
func TestAPageThatFailsOnLongValuesListsOnlyTheSwitchItReads(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		for _, vs := range q {
			for _, v := range vs {
				if len(v) > 4 {
					w.WriteHeader(http.StatusInternalServerError)
					fmt.Fprint(w, "<html><body>server error</body></html>")
					return
				}
			}
		}
		rows := 3
		if q.Get("debug") == "1" {
			rows += 40
		}
		fmt.Fprint(w, "<html><body>profile"+strings.Repeat(" <li>row</li>", rows)+"</body></html>")
	}
	row := runRow(t, h, "/profile", sizeWords("limit", 40))
	why := whyOf(row)
	if len(why) != 1 || !strings.HasPrefix(fmt.Sprint(why["debug"]), "size, on ") {
		t.Fatalf("found %v", row)
	}
	if vals, _ := row["values"].(map[string]any); vals["debug"] != "1" {
		t.Errorf("values %v", row["values"])
	}
}

// A name with stronger evidence keeps its reason as it is, with no change in
// size to repeat: its status, a value or name printed back, a header, a
// redirect.
func TestANameWithStrongerEvidenceKeepsItsReason(t *testing.T) {
	h := func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case q.Has("admin"):
			w.WriteHeader(http.StatusForbidden)
		case q.Has("trace"):
			w.Header().Set("X-Trace-Id", "1")
		case q.Has("next"):
			w.Header().Set("Location", "/login")
			w.WriteHeader(http.StatusFound)
		}
		body := "<html><body>profile"
		if v := q.Get("q"); v != "" {
			body += " you searched " + v
		}
		fmt.Fprint(w, body+"</body></html>")
	}
	row := runRow(t, h, "/profile", append([]string{"admin", "trace", "next", "q"}, sizeWords("x", 40)[1:]...))
	want := map[string]string{"admin": "status", "trace": "headers", "next": "status", "q": "reflected"}
	why := whyOf(row)
	if len(why) != len(want) {
		t.Fatalf("found %v", row)
	}
	for n, w := range want {
		if why[n] != w {
			t.Errorf("%s: why %q, want %q", n, why[n], w)
		}
	}
}

// A page with a nonce of 0 to 40 bytes in its body lists no name, and the
// first look at a group still leaves the page half as much again and 16
// bytes beyond what two identical requests showed: without that margin the
// same 30 pages cost 1,227 requests, with it 444. (The evidence for a name
// has no margin: it is the spread of its controls.)
func TestANoncePageListsNoNameAndCostsFewRequests(t *testing.T) {
	total, listed := int64(0), 0
	for seed := int64(0); seed < 30; seed++ {
		rng := rand.New(rand.NewSource(seed))
		var mu sync.Mutex
		h := func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			k := rng.Intn(41)
			mu.Unlock()
			fmt.Fprint(w, "<html><body>profile "+strings.Repeat("x", k)+"</body></html>")
		}
		why, n := reqs(t, h, "/profile", sizeWords("x", 200))
		total += n
		listed += len(why)
	}
	if listed != 0 || total > 600 {
		t.Errorf("30 nonce pages: %d names listed, %d requests, want none and at most 600", listed, total)
	}
}
