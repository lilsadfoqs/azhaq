package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/browser"
)

// dropApp is a form sign-in whose session cookie stops being accepted after
// dropAt pages under /app, with no logout and no cookie cleared: a page then
// answers 302 to the sign-in page by a relative Location ("../../login.php"
// from three folders down). scoped: the home page goes on answering 200 and
// only the pages under /app do not. stays: the sessions after the first are
// not accepted either.
type dropApp struct {
	mu      sync.Mutex
	dropAt  int
	scoped  bool
	stays   bool
	next    int
	served  map[string]int // pages under /app each session was served
	dropped map[string]bool
	refused map[string]int // answers as a visitor's, per session that stopped
	posts   int
}

func newDropApp(dropAt int, scoped, stays bool) *dropApp {
	return &dropApp{dropAt: dropAt, scoped: scoped, stays: stays, served: map[string]int{}, dropped: map[string]bool{}, refused: map[string]int{}}
}

func (d *dropApp) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		const icon = `<link rel="icon" href="data:,">`
		switch {
		case r.URL.Path == "/favicon.ico":
			http.NotFound(w, r)
			return
		case r.URL.Path == "/login.php" && r.Method == http.MethodPost:
			d.posts++
			d.next++
			tok := fmt.Sprintf("sess-%d", d.next)
			d.served[tok] = 0
			d.dropped[tok] = d.stays && d.next > 1
			http.SetCookie(w, &http.Cookie{Name: "PHPSESSID", Value: tok, Path: "/"})
			w.Header().Set("Location", "index.php")
			w.WriteHeader(http.StatusFound)
			return
		case r.URL.Path == "/login.php":
			fmt.Fprint(w, `<html><head>`+icon+`</head><body><form action="login.php" method=post><input name=username><input type=password name=password><input type=submit name=Login value=Login></form></body></html>`)
			return
		}
		tok := ""
		if c, _ := r.Cookie("PHPSESSID"); c != nil {
			tok = c.Value
		}
		under := strings.HasPrefix(r.URL.Path, "/app/")
		if _, known := d.served[tok]; known && tok == "sess-1" && !d.dropped[tok] && d.served[tok] >= d.dropAt {
			d.dropped[tok] = true
		}
		if _, known := d.served[tok]; !known || d.dropped[tok] && (under || !d.scoped) {
			if known {
				d.refused[tok]++
			}
			w.Header().Set("Location", strings.Repeat("../", strings.Count(r.URL.Path, "/")-1)+"login.php")
			w.WriteHeader(http.StatusFound)
			return
		}
		if under {
			d.served[tok]++
		}
		var links strings.Builder
		for i := 0; i < 6; i++ {
			fmt.Fprintf(&links, `<a href="/app/s%d/p/%d-%d.php">x</a> `, i, d.served[tok], i)
		}
		fmt.Fprintf(w, `<html><head>%s</head><body>page %s %s</body></html>`, icon, r.URL.Path, links.String())
	})
}

// A session that stops being accepted with no word, and no cookie cleared,
// is signed in again (a second sign-in POST) or stops the run with the
// session failure, within 2 requests of the drop: with a check before every
// request and at the default cadence, whether the home page stops answering
// too or only the pages below it do. The summary does not give the run as
// complete when the session was lost.
func TestRunSessionDroppedMidRunSignsInAgainOrStops(t *testing.T) {
	if _, err := browser.Find(); err != nil {
		t.Skip(err)
	}
	for _, tc := range []struct {
		name          string
		scoped, stays bool
	}{
		{"home and pages stop, sign-in works", false, false},
		{"only pages below stop, sign-in works", true, false},
		{"only pages below stop, sign-in does not help", true, true},
	} {
		for _, every := range []string{"1", "50"} {
			t.Run(tc.name+", -session-every "+every, func(t *testing.T) {
				app := newDropApp(4, tc.scoped, tc.stays)
				srv := httptest.NewServer(app.handler())
				defer srv.Close()
				out, errOut, code := cli(t, "run", "-url", srv.URL+"/index.php", "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-browser",
					"-login", srv.URL+"/login.php", "-login-user", "admin", "-login-pass", "password", "-cookie-jar", "-session-every", every,
					"-parallel", "1", "-all-rows", "-db", filepath.Join(t.TempDir(), "s.db"), "-json")
				sum := sumMap(t, errOut)
				app.mu.Lock()
				defer app.mu.Unlock()
				for tok, n := range app.refused {
					if n > 2 {
						t.Errorf("session %s was answered as a visitor's %d times after it stopped, want at most 2: %v", tok, n, app.refused)
					}
				}
				redirects := 0
				for _, l := range strings.Split(out, "\n") {
					var row struct {
						Type, Proof string
						Status      int
					}
					if json.Unmarshal([]byte(l), &row) != nil || row.Type != "URL" || row.Status != http.StatusFound {
						continue
					}
					redirects++
					if strings.Contains(row.Proof, "auth=cookie") {
						t.Errorf("a row answered 302 to the sign-in page says the session was accepted: %s", l)
					}
				}
				if tc.stays && redirects == 0 {
					t.Errorf("no row answered 302: the check on the rows shows nothing")
				}
				if app.refused["sess-1"] == 0 {
					t.Fatalf("the session never stopped: the test shows nothing (served %v)", app.served)
				}
				if !tc.stays {
					if code != exitOK || app.posts != 2 || sum["session_lost"] != nil || !strings.Contains(fmt.Sprint(sum["notes"]), "signed in again") {
						t.Errorf("exit %d, %d sign-ins, session_lost %v: want a second sign-in and no failure\nnotes %v", code, app.posts, sum["session_lost"], sum["notes"])
					}
					return
				}
				if code != exitPartial || sum["session_lost"] == nil || sum["complete"] != false {
					t.Errorf("exit %d, complete %v, session_lost %v: want exit 3, not complete, with the session failure", code, sum["complete"], sum["session_lost"])
				}
			})
		}
	}
}
