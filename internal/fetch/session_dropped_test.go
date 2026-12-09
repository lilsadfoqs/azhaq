package fetch

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

// dropSite stops accepting the session cookie after dropAt protected pages,
// with no logout and no cookie cleared: pages answer 302 to the sign-in page
// by a relative Location, as deep pages of a PHP app do. scoped: the home page
// goes on answering 200, only the pages below /app do not.
type dropSite struct {
	mu      sync.Mutex
	dropAt  int
	scoped  bool
	pages   int
	dropped bool
	counts  map[string]int // requests per path
	refused int            // answers a visitor gets, with the cookie of the session that stopped
	srv     *httptest.Server
}

func newDropSite(t *testing.T, dropAt int, scoped bool) *dropSite {
	d := &dropSite{dropAt: dropAt, scoped: scoped, counts: map[string]int{}}
	d.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		d.counts[r.URL.Path]++
		if r.URL.Path == "/login.php" {
			_, _ = w.Write([]byte(`<form><input type="password" name=p></form>`))
			return
		}
		c, _ := r.Cookie("sid")
		under := strings.HasPrefix(r.URL.Path, "/app/")
		stale := c != nil && c.Value == "first" && d.dropped
		if c != nil && c.Value == "first" && !d.dropped && d.pages >= d.dropAt {
			d.dropped, stale = true, true
		}
		if c == nil || stale && (under || !d.scoped) {
			if stale {
				d.refused++
			}
			w.Header().Set("Location", strings.Repeat("../", strings.Count(r.URL.Path, "/")-1)+"login.php")
			w.WriteHeader(http.StatusFound)
			return
		}
		d.pages++
		_, _ = w.Write([]byte("<title>" + r.URL.Path + "</title>"))
	}))
	t.Cleanup(d.srv.Close)
	return d
}

func (d *dropSite) get(p string) error {
	_, _, err := Do(context.Background(), d.srv.Client(), d.srv.URL+p)
	return err
}

func (d *dropSite) sent(p string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.counts[p]
}

func (d *dropSite) refusedNow() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.refused
}

// A session that stops being accepted with no word (the pages answer a
// redirect to the sign-in page, by a relative Location) is signed in again,
// or the run stops with the session failure, within 2 requests of the drop,
// whether the check runs every request or at the default cadence, and
// whether the check page stops answering too or only the pages below it do.
func TestASessionThatStopsBeingAcceptedIsRenewedOrStopsTheRun(t *testing.T) {
	for _, every := range []int{1, 50} {
		for _, scoped := range []bool{false, true} {
			for _, back := range []bool{true, false} {
				name := fmt.Sprintf("every %d, scoped %v, sign-in works %v", every, scoped, back)
				t.Run(name, func(t *testing.T) {
					d := newDropSite(t, 5, scoped)
					Reset()
					t.Cleanup(Reset)
					Extra = http.Header{"Cookie": {"sid=first"}}
					signIns := 0
					renew := func(context.Context) error {
						signIns++
						if !back {
							return errors.New("the sign-in form is still there")
						}
						SetExtra(http.Header{"Cookie": {"sid=second"}})
						return nil
					}
					WatchSession(Session{
						Check: d.srv.URL + "/index.php", Want: Print{Status: 200}, SignIn: d.srv.URL + "/login.php",
						Every: every, Renew: renew, Why: "given with -cookie",
					})
					var lost error
					for i := 0; i < 40 && lost == nil; i++ {
						p := fmt.Sprintf("/app/x/y/%d", i)
						if i == 0 {
							p = "/index.php"
						}
						lost = d.get(p)
					}
					if refused := d.refusedNow(); refused > 2 {
						t.Errorf("the target answered %d requests as a visitor's after the drop, want at most 2", refused)
					}
					if back {
						if lost != nil || signIns != 1 {
							t.Errorf("signed in %d times, error %v: want one new sign-in and no failure", signIns, lost)
						}
						return
					}
					if !errors.Is(lost, neterr.ErrSessionLost) {
						t.Errorf("the run was not stopped by the session failure: %v", lost)
					}
				})
			}
		}
	}
}

// healthySite keeps its session for good. /app pages answer 200, but /app/waf
// answers 403 from its second request on; /priv pages send the visitor to the
// sign-in page for a role the session lacks (a relative Location); counts is
// how many times each path was sent.
type healthySite struct {
	mu     sync.Mutex
	counts map[string]int
	srv    *httptest.Server
}

func newHealthySite(t *testing.T) *healthySite {
	h := &healthySite{counts: map[string]int{}}
	h.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.counts[r.URL.Path]++
		n := h.counts[r.URL.Path]
		h.mu.Unlock()
		w.Header().Set("Content-Type", "text/html")
		switch {
		case r.URL.Path == "/login.php":
			_, _ = w.Write([]byte(`<form><input type="password" name=p></form>`))
		case r.URL.Path == "/app/waf" && n > 1:
			w.WriteHeader(http.StatusForbidden)
		case strings.HasPrefix(r.URL.Path, "/priv/"):
			w.Header().Set("Location", "../login.php")
			w.WriteHeader(http.StatusFound)
		default:
			_, _ = w.Write([]byte("<title>" + r.URL.Path + "</title>"))
		}
	}))
	t.Cleanup(h.srv.Close)
	return h
}

func (h *healthySite) sent(p string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.counts[p]
}

func watchHealthy(t *testing.T, h *healthySite, every int, signIns *int) {
	Reset()
	t.Cleanup(Reset)
	Extra = http.Header{"Cookie": {"sid=first"}}
	WatchSession(Session{
		Check: h.srv.URL + "/index.php", Want: Print{Status: 200}, SignIn: h.srv.URL + "/login.php", Every: every,
		Renew: func(context.Context) error { *signIns++; return nil }, Why: "given with -cookie",
	})
}

// A page that turns away for its own reasons (a 403 on repeat, as a WAF
// does) is not the end of the session: when the check page holds and a page
// redirects to the sign-in page for a role, the run does not sign in again
// and does not stop.
func TestAKeptPageThatAnswers403OnRepeatDoesNotEndAHealthySession(t *testing.T) {
	for _, every := range []int{1, 50} {
		t.Run(fmt.Sprint("every ", every), func(t *testing.T) {
			h := newHealthySite(t)
			signIns := 0
			watchHealthy(t, h, every, &signIns)
			paths := []string{"/index.php", "/app/waf", "/app/a", "/priv/x", "/app/waf", "/priv/y", "/app/b", "/priv/z"}
			for _, p := range paths {
				if _, _, err := Do(context.Background(), h.srv.Client(), h.srv.URL+p); err != nil {
					t.Fatalf("%s: %v", p, err)
				}
			}
			if signIns != 0 || SessionLost() != nil {
				t.Errorf("signed in %d times, lost %v: a 403 from one page is not the end of the session", signIns, SessionLost())
			}
		})
	}
}

// With 100 pages that send the visitor to sign in for a role while the session
// holds, the kept pages are asked again a few times, not once per answer.
func TestManyRedirectsToSignInDoNotCostARoundEach(t *testing.T) {
	for _, every := range []int{1, 50} {
		t.Run(fmt.Sprint("every ", every), func(t *testing.T) {
			h := newHealthySite(t)
			signIns := 0
			watchHealthy(t, h, every, &signIns)
			for _, p := range []string{"/index.php", "/app/a", "/app/b", "/app/c"} {
				if _, _, err := Do(context.Background(), h.srv.Client(), h.srv.URL+p); err != nil {
					t.Fatal(err)
				}
			}
			for i := 0; i < 100; i++ {
				if _, _, err := Do(context.Background(), h.srv.Client(), h.srv.URL+fmt.Sprintf("/priv/%d", i)); err != nil {
					t.Fatal(err)
				}
			}
			again := h.sent("/app/a") + h.sent("/app/b") + h.sent("/app/c") - 3
			if again > 3*maxGoodProbes*8 {
				t.Errorf("the kept pages were asked again %d times for 100 redirects, want a few", again)
			}
			if signIns != 0 {
				t.Errorf("signed in %d times on a healthy session", signIns)
			}
			t.Logf("kept pages asked again %d times, check page %d times", again, h.sent("/index.php"))
		})
	}
}

// A page whose URL declares a state change (a delete, a logout) is never kept
// to be asked again by a check, found or given, with the holdback off.
func TestAStateChangingPageIsNeverAskedAgainByACheck(t *testing.T) {
	d := newDropSite(t, 100, true)
	Reset()
	t.Cleanup(Reset)
	egress.SetStateWords(func(raw string) string {
		for _, w := range []string{"delete", "logout"} {
			if strings.Contains(raw, "/"+w) {
				return w
			}
		}
		return ""
	}, nil, false)
	Extra = http.Header{"Cookie": {"sid=first"}}
	WatchSession(Session{Check: d.srv.URL + "/index.php", Want: Print{Status: 200}, SignIn: d.srv.URL + "/login.php", Every: 1,
		Renew: func(context.Context) error { SetExtra(http.Header{"Cookie": {"sid=second"}}); return nil }, Why: "given with -cookie"})
	pages := []string{"/index.php", "/app/x/1", "/app/y/1", "/app/item/delete?id=5", "/app/logout"}
	for _, p := range pages {
		if err := d.get(p); err != nil {
			t.Fatal(err)
		}
	}
	d.mu.Lock()
	d.pages = 1000 // the session stops now
	d.mu.Unlock()
	for i := 0; i < 6; i++ {
		_ = d.get(fmt.Sprintf("/app/z/%d", i))
	}
	for _, p := range []string{"/app/item/delete", "/app/logout"} {
		if n := d.sent(p); n != 1 {
			t.Errorf("%s was sent %d times, want once", p, n)
		}
	}
}
