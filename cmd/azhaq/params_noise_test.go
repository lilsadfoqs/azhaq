package main

import (
	"fmt"
	"math/rand"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// noisePage is one page of the fixture: how it answers a request.
type noisePage struct {
	name string
	// real is the one name the page reads, "" when it reads none.
	real string
	// serve answers one request; n counts the page's requests from 1.
	serve func(w http.ResponseWriter, r *http.Request, n int)
}

func noisePages(t *testing.T, phase int) []noisePage {
	t.Helper()
	var mu sync.Mutex
	rng := rand.New(rand.NewSource(11))
	body := func(w http.ResponseWriter, extra string) {
		fmt.Fprint(w, "<html><body>profile page "+extra+"</body></html>")
	}
	block := strings.Repeat(" <li>debug row</li>", 12)
	var flakyN, bannerN int
	return []noisePage{
		{"nonce", "", func(w http.ResponseWriter, r *http.Request, n int) {
			mu.Lock()
			k := 1 + rng.Intn(14)
			mu.Unlock()
			body(w, "token "+strings.Repeat("x", k))
		}},
		{"echo", "", func(w http.ResponseWriter, r *http.Request, n int) {
			body(w, "you asked "+r.URL.RawQuery)
		}},
		{"length", "", func(w http.ResponseWriter, r *http.Request, n int) {
			// Its size follows the query's length; it prints nothing of it.
			body(w, strings.Repeat(".", len(r.URL.RawQuery)/3))
		}},
		{"longvalue", "", func(w http.ResponseWriter, r *http.Request, n int) {
			for _, vs := range r.URL.Query() {
				for _, v := range vs {
					if len(v) > 4 {
						w.WriteHeader(http.StatusInternalServerError)
						fmt.Fprint(w, "<html><body>server error</body></html>")
						return
					}
				}
			}
			body(w, "")
		}},
		{"real", "debug", func(w http.ResponseWriter, r *http.Request, n int) {
			if r.URL.Query().Get("debug") != "" {
				body(w, block)
				return
			}
			body(w, "")
		}},
		{"flaky", "", func(w http.ResponseWriter, r *http.Request, n int) {
			if r.URL.Query().Has("flaky") {
				mu.Lock()
				flakyN++
				on := (flakyN+phase)%3 == 0
				mu.Unlock()
				if on {
					body(w, block)
					return
				}
			}
			body(w, "")
		}},
		{"banner", "", func(w http.ResponseWriter, r *http.Request, n int) {
			if r.URL.Query().Has("banner") {
				mu.Lock()
				bannerN++
				on := bannerN == 1+phase
				mu.Unlock()
				if on {
					body(w, block)
					return
				}
			}
			body(w, "")
		}},
	}
}

// Seven pages, one real name among them: a page whose body holds a nonce, one
// that prints the query, one whose size follows the query's length, one that
// fails on any long value, the page that reads debug, one whose effect shows
// one ask in three and one whose size differs once for one name. Only debug
// on its page is listed, and its why says which evidence held.
func TestParamsListsOnlyTheNameThePageReads(t *testing.T) {
	for phase := 0; phase < 3; phase++ {
		t.Run(fmt.Sprint("phase", phase), func(t *testing.T) {
			t.Chdir(t.TempDir())
			words := []string{"debug", "flaky", "banner"}
			for i := 0; i < 40; i++ {
				words = append(words, fmt.Sprintf("field%d", i))
			}
			list := wlist(t, words...)
			for _, pg := range noisePages(t, phase) {
				var mu sync.Mutex
				n := 0
				srv := newParamServer(t, func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					n++
					k := n
					mu.Unlock()
					pg.serve(w, r, k)
				})
				out, rep, code := runContract(t, "params", "-u", srv.URL+"/"+pg.name, "-w", list, "-rate", "10000", "-t", "1", "-allow", "127.0.0.1")
				rows := paramRows(t, out)
				if code != exitOK || len(rows) > 1 {
					t.Fatalf("%s: exit %d: %s", pg.name, code, out)
				}
				var got []string
				var why map[string]any
				if len(rows) == 1 {
					for _, p := range rows[0]["params"].([]any) {
						got = append(got, p.(string))
					}
					why, _ = rows[0]["why"].(map[string]any)
				}
				want := []string(nil)
				if pg.real != "" {
					want = []string{pg.real}
				}
				if fmt.Sprint(got) != fmt.Sprint(want) {
					t.Errorf("%s: listed %v, want %v (%s)", pg.name, got, want, out)
				}
				if pg.real != "" {
					got, _ := why[pg.real].(string)
					if !strings.HasPrefix(got, "size, on 3 asks, beyond ") && !strings.HasPrefix(got, "size, on 4 asks, beyond ") {
						t.Errorf("%s: why %q does not say which evidence held", pg.name, got)
					}
				}
				mu.Lock()
				if int64(n) != rep.Requests {
					t.Errorf("%s: the summary counts %d requests, the page was asked %d", pg.name, rep.Requests, n)
				}
				mu.Unlock()
				if rep.Requests > 40 {
					t.Errorf("%s: %d requests for %d names", pg.name, rep.Requests, len(words))
				}
			}
		})
	}
}
