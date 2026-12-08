package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/browser"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
)

// One -role-cmd fetches an in-scope URL and an out-of-scope one: the first
// has a ledger line with its class and the rule that allowed it, the second
// is answered 403, never reaches its site, has no line, and the summary
// counts the run that made it.
func TestRoleCmdInScopeIsLedgeredAndOutOfScopeIsRefusedAndCounted(t *testing.T) {
	var hitsA, hitsB atomic.Int64
	var paths []string
	a := countingSite(&hitsA, &paths)
	defer a.Close()
	b := countingSite(&hitsB, nil)
	defer b.Close()
	rule := "127.0.0.1:" + cmdPortOf(t, a.URL)
	r := runRolesCmd(t, helperCmd("get", a.URL+"/in?x=1", b.URL+"/out"), nil, "-url", a.URL+"/", "-allow", rule, "-no-paths")
	if hitsB.Load() != 0 {
		t.Fatalf("the site outside the scope saw %d requests", hitsB.Load())
	}
	var in *ledger.Entry
	for i, e := range r.entries {
		if strings.Contains(e.Target, "/in?x=1") {
			in = &r.entries[i]
		}
		if strings.Contains(e.Target, "/out") {
			t.Errorf("the refused request has a ledger line: %+v", e)
		}
	}
	if in == nil || in.Class != ledger.ClassTarget || in.Rule != rule || in.Collector != "role-cmd:bob" {
		t.Fatalf("the in-scope request's ledger line (want class target, rule %s): %+v\n%s", rule, in, r.errOut)
	}
	if !strings.Contains(r.errOut, "/out status 403") || !strings.Contains(r.errOut, "azhaq refused GET "+b.URL+"/out") {
		t.Errorf("the out-of-scope request was not answered 403 with the rule:\n%s", r.errOut)
	}
	if !strings.Contains(r.notes(), "1 run had a request refused") {
		t.Errorf("the summary does not count the refused request: %q", r.rep.Notes)
	}
	if r.counted() != r.rep.Requests {
		t.Errorf("the ledger counts %d requests, the summary %d", r.counted(), r.rep.Requests)
	}
}

// -role-cmd-direct says in plan, in -json plan and in the summary that the
// command's traffic is outside the ledger and the scope.
func TestRoleCmdDirectPlanAndSummarySayTheTrafficIsOutside(t *testing.T) {
	const plan = "its own requests are not counted, held to the scope or listed in the ledger"
	args := []string{"-role", "anon", "-role-cmd", "bob=echo tok", "-role-cmd-direct", "--", "-url", "http://127.0.0.1:1/"}
	out, errOut, err := captureBoth(t, func() error { return cmdRoles(append([]string{"-plan"}, args...)) })
	if err != nil || !strings.Contains(out, "with -role-cmd-direct, with no proxy: "+plan) {
		t.Errorf("plan: %v\n%s\n%s", err, out, errOut)
	}
	var hits atomic.Int64
	a := countingSite(&hits, nil)
	defer a.Close()
	r := runRolesCmd(t, "echo 'Authorization: Bearer tok'", []string{"-role-cmd-direct"}, "-url", a.URL+"/", "-no-paths")
	if r.err != nil {
		t.Fatalf("%v\n%s", r.err, r.errOut)
	}
	if !strings.Contains(r.notes(), "with no proxy: its own requests are not in the ledger and not held to the scope, the budget or the pace") {
		t.Errorf("the summary does not say the traffic is outside the ledger and the scope: %q", r.rep.Notes)
	}
}

// chromeApp is a page with a sign-in form whose home page sends Chrome to its
// own API and to a second host the scope does not name, as an image, a script
// and a fetch.
type chromeApp struct {
	mu   sync.Mutex
	seen []string // METHOD path?query, as the stand-in answered them
	away string   // URL of the host outside the scope
}

func (c *chromeApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.seen = append(c.seen, r.Method+" "+r.URL.RequestURI())
	c.mu.Unlock()
	switch r.URL.Path {
	case "/login.php":
		if r.Method == http.MethodPost {
			http.SetCookie(w, &http.Cookie{Name: "SID", Value: "s1", Path: "/"})
			http.Redirect(w, r, "/", http.StatusFound)
			return
		}
		fmt.Fprint(w, `<html><head><link rel="icon" href="data:,"></head><body><form action="login.php" method=post><input name=username><input type=password name=password><input type=submit value=Login></form></body></html>`)
	case "/":
		fmt.Fprintf(w, `<html><head><link rel="icon" href="data:,"><script>fetch('/api/ok?n=1'); fetch('%[1]s/beacon').catch(function(){})</script></head><body><img src="%[1]s/pixel.png"><script src="/app.js"></script><a href="/page2">p2</a></body></html>`, c.away)
	case "/app.js":
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprint(w, `fetch('/api/ok?n=2')`)
	case "/page2":
		fmt.Fprint(w, `<html><head><link rel="icon" href="data:,"></head><body>two</body></html>`)
	default:
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"ok":true}`)
	}
}

// With -browser or -login, every request Chrome sent to the stand-in has a
// ledger line (the method and the path the site saw), and no request, line
// or answer went to the host outside the scope; the summary counts what
// Chrome was held back from. Needs Chrome: skipped where none is found.
func TestChromeRequestsAreAllInTheLedgerAndNoneLeaveTheScope(t *testing.T) {
	if _, err := browser.Find(); err != nil {
		t.Skip(err)
	}
	for _, mode := range []string{"-browser", "-login"} {
		t.Run(mode, func(t *testing.T) {
			var awayHits atomic.Int64
			away := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { awayHits.Add(1) }))
			if l, err := net.Listen("tcp", "127.0.0.2:0"); err != nil {
				t.Skip("no 127.0.0.2 here:", err)
			} else {
				away.Listener = l
			}
			away.Start()
			defer away.Close()
			app := &chromeApp{away: away.URL}
			site := httptest.NewServer(app)
			defer site.Close()
			t.Chdir(t.TempDir())
			args := []string{"run", "-url", site.URL + "/", "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-no-tech", "-depth", "2", "-db", "c.db", "-json"}
			if mode == "-browser" {
				args = append(args, "-browser")
			} else {
				args = append(args, "-login", site.URL+"/login.php", "-login-user", "admin", "-login-pass", "password")
			}
			_, errOut, code := cli(t, args...)
			if code != exitOK {
				if strings.Contains(errOut, "sandbox") {
					t.Skip("Chrome cannot run here")
				}
				t.Fatalf("exit %d\n%s", code, errOut)
			}
			ledgered := map[string]int{}
			chrome, away2 := 0, 0
			if err := ledger.Read("c.db.ledger.jsonl", func(e ledger.Entry) error {
				u, perr := url.Parse(e.Target)
				if e.Kind == "chrome" {
					chrome++
				}
				if e.Kind == "chrome" || e.Kind == "http" {
					if strings.Contains(e.Target, "127.0.0.2") {
						away2++
					}
					if perr == nil && u.Host == strings.TrimPrefix(site.URL, "http://") {
						ledgered[e.Method+" "+u.RequestURI()]++
					}
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if chrome == 0 {
				t.Fatalf("the ledger has no Chrome line:\n%s", errOut)
			}
			app.mu.Lock()
			defer app.mu.Unlock()
			seen := map[string]int{}
			for _, s := range app.seen {
				seen[s]++
			}
			for req, n := range seen {
				if ledgered[req] < n {
					t.Errorf("the site answered %d x %q, the ledger lists %d", n, req, ledgered[req])
				}
			}
			if seen["GET /app.js"] == 0 || seen["GET /api/ok?n=2"] == 0 {
				t.Errorf("Chrome did not load the page's script and what it fetches: %v", app.seen)
			}
			if mode == "-login" && seen["POST /login.php"] == 0 {
				t.Errorf("Chrome did not sign in: %v", app.seen)
			}
			if awayHits.Load() != 0 || away2 != 0 {
				t.Errorf("the host outside the scope saw %d requests and has %d ledger lines", awayHits.Load(), away2)
			}
			b, _ := sumMap(t, errOut)["browser_requests"].(map[string]any)
			if blocked, _ := b["blocked"].(float64); blocked < 1 {
				t.Errorf("the summary does not count what Chrome was held back from: %v", b)
			}
		})
	}
}
