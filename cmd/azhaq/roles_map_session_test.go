package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// mapApp answers its pages the same to everyone; only /me tells a session.
func mapApp() *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/me" {
			if r.Header.Get("Authorization") == "" {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(401)
				io.WriteString(w, `{"error":"no token"}`)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"user":"u","id":7}`)
			return
		}
		var b strings.Builder
		for i := 1; i <= 60; i++ {
			fmt.Fprintf(&b, "<a href='/p%d'>p%d</a>", i, i)
		}
		fmt.Fprintf(w, "<html><head><title>%s</title></head><body>%s</body></html>", r.URL.Path, b.String())
	}))
}

// tokenProxy is a stand-in forward proxy that passes a bearer token to the
// app on the first request carrying it, then strips it; keep(token) says a
// token that is never stripped (a renewed one).
type tokenProxy struct {
	*httptest.Server
	mu       sync.Mutex
	seen     map[string]int // token → requests that carried it
	stripped map[string]int // token → requests sent on without it
}

func newTokenProxy(keep func(token string) bool) *tokenProxy {
	p := &tokenProxy{seen: map[string]int{}, stripped: map[string]int{}}
	tr := &http.Transport{Proxy: nil}
	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		out := r.Clone(r.Context())
		out.RequestURI = ""
		if tok := r.Header.Get("Authorization"); tok != "" {
			p.mu.Lock()
			p.seen[tok]++
			first := p.seen[tok] == 1
			if !first && (keep == nil || !keep(tok)) {
				p.stripped[tok]++
				out.Header.Del("Authorization")
			}
			p.mu.Unlock()
		}
		resp, err := tr.RoundTrip(out)
		if err != nil {
			http.Error(w, err.Error(), 502)
			return
		}
		defer resp.Body.Close()
		for k, v := range resp.Header {
			w.Header()[k] = v
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}))
	return p
}

func (p *tokenProxy) seenFor(tok string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.seen[tok]
}

func (p *tokenProxy) strippedFor(tok string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.stripped[tok]
}

// A proxy strips each role's token after the first request, and the app
// answers its pages alike with and without it: the -canary URL is the
// role's check page too, so each role's map run stops within the bound of
// docs/CONCEPTS.md instead of mapping anonymously to the budget.
func TestRoleMapStopsWhenTheProxyStripsTheToken(t *testing.T) {
	t.Chdir(t.TempDir())
	app := mapApp()
	defer app.Close()
	px := newTokenProxy(nil)
	defer px.Close()
	me := app.URL + "/me"
	r := runRolesArgs(t, []string{
		"-role-cmd", "a=echo 'Authorization: Bearer ta'", "-role-cmd", "z=echo 'Authorization: Bearer tz'",
		"-canary", "a:" + me, "-canary", "z:" + me, "-canary-every", "1",
	}, "-url", app.URL+"/", "-allow", "127.0.0.1", "-skip", "paths", "-max-requests", "80",
		"-host-parallel", fmt.Sprint(hostParallel), "-proxy", px.URL)
	if r.rep.Exit != exitPartial {
		t.Fatalf("exit %d, want 3:\n%s", r.rep.Exit, r.errOut)
	}
	for _, tok := range []string{"Bearer ta", "Bearer tz"} {
		if n := px.strippedFor(tok); n > afterEndBound {
			t.Errorf("%s: %d requests went out after the session ended, want at most %d", tok, n, afterEndBound)
		}
	}
	if r.rep.SessionLost == nil || r.rep.SessionLost.Role != "a" {
		t.Errorf("session_lost %+v, want the first role's", r.rep.SessionLost)
	}
	for _, name := range []string{"a", "z"} {
		if !strings.Contains(r.notes(), "session_lost: role "+name+"'s session ended") {
			t.Errorf("no note names role %s:\n%s", name, r.notes())
		}
	}
	if strings.Contains(r.rep.Stopped, "request budget") {
		t.Errorf("stopped on the budget: %s", r.rep.Stopped)
	}
}

// A role with a -role-cmd gets a new token from it, and its map run goes on.
func TestRoleMapRenewsThroughItsRoleCmd(t *testing.T) {
	t.Chdir(t.TempDir())
	app := mapApp()
	defer app.Close()
	px := newTokenProxy(func(tok string) bool { return tok != "Bearer t1" })
	defer px.Close()
	n := t.TempDir() + "/n"
	cmd := fmt.Sprintf("c=$(cat %[1]s 2>/dev/null || echo 0); c=$((c+1)); echo $c > %[1]s; echo \"Authorization: Bearer t$c\"", n)
	r := runRolesArgs(t, []string{"-role", "anon", "-role-cmd", "a=" + cmd, "-canary", "a:" + app.URL + "/me", "-canary-every", "5", "-replay=false"},
		"-url", app.URL+"/", "-allow", "127.0.0.1", "-skip", "paths", "-max-requests", "400", "-proxy", px.URL)
	if r.rep.SessionLost != nil || r.rep.Exit == exitPartial {
		t.Fatalf("exit %d, session_lost %+v: the -role-cmd gave a new token:\n%s", r.rep.Exit, r.rep.SessionLost, r.errOut)
	}
	if !strings.Contains(r.notes(), "signed in again") {
		t.Errorf("no note says the session was renewed:\n%s", r.notes())
	}
	if px.strippedFor("Bearer t1") == 0 {
		t.Errorf("the proxy never stripped the first token")
	}
	if px.seenFor("Bearer t2") < 10 {
		t.Errorf("the run sent %d requests with the new token, want it to go on", px.seenFor("Bearer t2"))
	}
}
