package paramcol

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
)

// juiceWords is a list as long as the bench's (6453 names, 8 characters on
// average), with the names the stand-in reads placed in it.
func juiceWords(reads ...string) []string {
	rnd := rand.New(rand.NewSource(7))
	words := make([]string, 6453)
	for i := range words {
		b := make([]byte, 3+rnd.Intn(11))
		for j := range b {
			b[j] = "abcdefghijklmnopqrstuvwxyz"[rnd.Intn(26)]
		}
		words[i] = string(b) + fmt.Sprint(i%7)
	}
	for i, n := range reads {
		words[1800+i*1700] = n
	}
	return words
}

// juiceStandIn answers like OWASP Juice Shop's product search: a JSON list
// of products filtered by q and the same on every other request. limit and
// sort also change it. Like node it refuses a request line past 16 KiB.
func juiceStandIn(t *testing.T, reads map[string]bool, count *atomic.Int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if len(r.RequestURI) > 16000 {
			w.WriteHeader(http.StatusRequestHeaderFieldsTooLarge)
			return
		}
		q := r.URL.Query()
		var rows []map[string]any
		for i := 0; i < 40; i++ {
			name := fmt.Sprintf("Product %d juice", i)
			if !strings.Contains(strings.ToLower(name), strings.ToLower(q.Get("q"))) {
				continue
			}
			rows = append(rows, map[string]any{"id": i + 1, "name": name, "description": strings.Repeat("A tasty product. ", 20), "price": 1.99 + float64(i)})
		}
		if reads["limit"] && q.Get("limit") != "" && len(rows) > 5 {
			rows = rows[:5]
		}
		if reads["sort"] && q.Get("sort") != "" && len(rows) > 1 {
			rows = rows[:len(rows)-1]
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		json.NewEncoder(w).Encode(map[string]any{"status": "success", "data": rows})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// arjunRequests is what arjun's method sends for names of which k change
// the answer: 3 to get a reference, a request for every 250 names, then
// for each name found two requests a level down a group of 250 (8 levels)
// and two to confirm it.
func arjunRequests(names, k int) int {
	return 3 + (names+249)/250 + k*(2*8+2)
}

// At default flags the product search of a stand-in for Juice Shop gives
// the names it reads, and takes no more requests than arjun's method.
func TestJuiceSearchAtDefaultFlags(t *testing.T) {
	for _, reads := range [][]string{{"q"}, {"q", "limit", "sort"}} {
		t.Run(fmt.Sprint(reads), func(t *testing.T) {
			fetch.Reset()
			var count atomic.Int64
			set := map[string]bool{}
			for _, n := range reads {
				set[n] = true
			}
			srv := juiceStandIn(t, set, &count)
			words := juiceWords(reads...)
			// The default pace and threads: nothing but the answers'.
			c := New(srv.Client(), Options{Words: words})
			got := runOn(t, c, srv.URL+"/rest/products/search")
			var found []string
			for _, p := range got["params"].([]any) {
				found = append(found, p.(string))
			}
			slices.Sort(found)
			want := slices.Clone(reads)
			slices.Sort(want)
			if !slices.Equal(found, want) {
				t.Fatalf("found %v, want %v", found, want)
			}
			bound := arjunRequests(len(words), len(reads))
			t.Logf("%d requests for %d names, %d found (arjun's method: %d)", count.Load(), len(words), len(reads), bound)
			if int(count.Load()) > bound {
				t.Errorf("%d requests, more than arjun's method (%d)", count.Load(), bound)
			}
		})
	}
}

// A name narrowed out of a group costs one request a level, not two: the
// half it did not take is not asked when the group's change is known to
// be in it. Three names in different groups cost three times one.
func TestJuiceNarrowingAsksOneHalfPerLevel(t *testing.T) {
	fetch.Reset()
	var one, three atomic.Int64
	run := func(reads []string, count *atomic.Int64) {
		set := map[string]bool{}
		for _, n := range reads {
			set[n] = true
		}
		srv := juiceStandIn(t, set, count)
		c := New(srv.Client(), Options{Words: juiceWords(reads...)})
		runOn(t, c, srv.URL+"/rest/products/search")
		fetch.Reset()
	}
	run([]string{"q"}, &one)
	run([]string{"q", "limit", "sort"}, &three)
	// A group of 400 names takes 9 halvings; with both halves asked each name
	// cost 15 requests to narrow, and with one 9 or 10.
	if per := (three.Load() - one.Load()) / 2; per > 16 {
		t.Errorf("each further name cost %d requests", per)
	}
}
