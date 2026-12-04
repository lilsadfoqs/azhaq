package pathscol

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/fetch"
	"github.com/lilsadfoqs/azhaq/types"
)

// pack901 is a list the size of the exposure packs: 901 paths in 41
// directories, the way their templates spread over a site.
func pack901() []string {
	var out []string
	for d := 0; len(out) < 901; d++ {
		for f := 0; f < 22 && len(out) < 901; f++ {
			out = append(out, fmt.Sprintf("pack%02d/file%02d.json", d, f))
		}
	}
	return out
}

const realFile = "pack07/file03.json"

type tally struct {
	mu      sync.Mutex
	inPack  int
	outside []string // requests for any other path
}

// wildcardApp answers per its rule for every path of the pack, a 404 for any
// other path unless other is set, and the home page at /.
func wildcardApp(t *testing.T, pack []string, answer func(w http.ResponseWriter, r *http.Request), other func(w http.ResponseWriter, r *http.Request)) (string, *tally) {
	t.Helper()
	in := map[string]bool{}
	for _, p := range pack {
		in["/"+p] = true
	}
	tl := &tally{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			_, _ = w.Write([]byte(`<html><title>Acme home</title><body>welcome to acme, sign in below</body></html>`))
			tl.mu.Lock()
			tl.outside = append(tl.outside, r.URL.Path)
			tl.mu.Unlock()
		case in[r.URL.Path]:
			tl.mu.Lock()
			tl.inPack++
			tl.mu.Unlock()
			if r.URL.Path == "/"+realFile {
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(`{"db_password":"hunter2","db_user":"acme"}`))
				return
			}
			answer(w, r)
		default:
			tl.mu.Lock()
			tl.outside = append(tl.outside, r.URL.Path)
			tl.mu.Unlock()
			other(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, tl
}

type sweepResult struct {
	hits      []string
	dropped   map[string]int
	controls  int
	droppedN  int
	guardSeen bool
}

func sweep(t *testing.T, base string, pack []string) sweepResult {
	t.Helper()
	fetch.Reset()
	t.Cleanup(fetch.Reset)
	var r sweepResult
	col := &Collector{Client: http.DefaultClient, Wordlist: pack}
	_, err := col.Run(context.Background(), types.Seed{Type: types.TypeURL, Keys: map[string]string{"url": base + "/"}}, func(o types.Observation) error {
		switch o.Kind {
		case "url":
			var p struct {
				URL string `json:"url"`
			}
			_ = json.Unmarshal(o.Payload, &p)
			r.hits = append(r.hits, p.URL)
		case GuardKind:
			var p struct {
				Controls int            `json:"controls"`
				Dropped  map[string]int `json:"dropped"`
			}
			_ = json.Unmarshal(o.Payload, &p)
			r.guardSeen, r.controls, r.dropped = true, p.Controls, p.Dropped
			for _, n := range p.Dropped {
				r.droppedN += n
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

var (
	sameForAll = func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Acme</title><body>this page answers every path</body></html>`))
	}
	echoNotFound = func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><title>Not Found</title><body>The page %s was not found on this server.</body></html>`, r.URL.Path)
	}
	echoLogin = func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `<html><title>Sign in</title><form action="/session?next=%s"><input type="password" name="p"></form></html>`, r.URL.Path)
	}
	notFound = func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) }
)

// A host that answers every path the same way gives no hit, and every one
// of the 901 answers is counted under a reason; a real file is the one hit.
func TestWildcardHostGivesNoHitFromAPackOf901Paths(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request){
		"same page for every path":       sameForAll,
		"not-found page naming the path": echoNotFound,
		"login page naming the path":     echoLogin,
	} {
		t.Run(name, func(t *testing.T) {
			pack := pack901()
			base, tl := wildcardApp(t, pack, answer, answer)
			got := sweep(t, base, pack)
			// the real file answers itself, so the other 900 are the wildcard's
			if len(got.hits) != 1 || !strings.HasSuffix(got.hits[0], "/"+realFile) {
				t.Fatalf("hits %v, want only %s", got.hits, realFile)
			}
			if got.droppedN != 900 {
				t.Fatalf("dropped %d (%v), want 900, each under a reason", got.droppedN, got.dropped)
			}
			if tl.inPack != 901 {
				t.Fatalf("%d of 901 paths asked", tl.inPack)
			}
		})
	}
}

func TestWildcardHostWithNoRealFileGivesZeroHits(t *testing.T) {
	for name, answer := range map[string]func(http.ResponseWriter, *http.Request){"same": sameForAll, "echo": echoNotFound} {
		t.Run(name, func(t *testing.T) {
			pack := pack901()
			var without []string
			for _, p := range pack {
				if p != realFile {
					without = append(without, p)
				}
			}
			base, _ := wildcardApp(t, without, answer, answer)
			got := sweep(t, base, without)
			if len(got.hits) != 0 || got.droppedN != 900 {
				t.Fatalf("hits %v, dropped %d (%v), want none and 900", got.hits, got.droppedN, got.dropped)
			}
		})
	}
}

// The guard's requests are a small bound whatever the number of paths, and
// they are counted: the reference and the root page, then the directory
// references fetch.CatchAll keeps (24 an origin at most).
func TestGuardCostIsBoundedAndCounted(t *testing.T) {
	pack := pack901()
	base, tl := wildcardApp(t, pack, echoNotFound, echoNotFound)
	got := sweep(t, base, pack)
	if got.controls != MaxControls {
		t.Fatalf("controls counted %d, want %d", got.controls, MaxControls)
	}
	// "/" is the root page the guard read; every other request outside the pack is a control for a name that cannot exist.
	refs := 0
	for _, p := range tl.outside {
		if p != "/" {
			refs++
		}
	}
	if refs < 1 || refs > 1+24 {
		t.Fatalf("%d requests for names that cannot exist (%v), want 1 reference and at most 24 directory references", refs, tl.outside)
	}
	root := len(tl.outside) - refs
	if root != 1 {
		t.Fatalf("the root page was asked %d times, want 1", root)
	}
}

// Where the reference is a 404, the page every path gets is still caught:
// by its likeness to the root page, or by being a login or not-found page
// that names the path asked.
func TestGuardDropsRootCopyAndEchoPagesWhereTheReferenceIs404(t *testing.T) {
	root := func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<html><title>Acme home</title><body>welcome to acme, sign in below</body></html>`))
	}
	for name, c := range map[string]struct {
		answer func(http.ResponseWriter, *http.Request)
		why    string
	}{
		"copy of the root page": {root, DropRoot},
		"not found page":        {echoNotFound, DropEcho},
		"login page":            {echoLogin, DropEcho},
	} {
		t.Run(name, func(t *testing.T) {
			pack := []string{"conf/a.json", "conf/b.json", "conf/c.json"}
			base, _ := wildcardApp(t, pack, c.answer, notFound)
			got := sweep(t, base, pack)
			if len(got.hits) != 0 || got.dropped[c.why] != 3 {
				t.Fatalf("hits %v, dropped %v, want 3 under %q", got.hits, got.dropped, c.why)
			}
		})
	}
}

func TestGuardKeepsAHostThatAnswers404ToWhatIsNotThere(t *testing.T) {
	pack := []string{"conf/a.json", "conf/b.json"}
	base, _ := wildcardApp(t, pack, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"secret":"x"}`))
	}, notFound)
	got := sweep(t, base, pack)
	if len(got.hits) != 2 || got.droppedN != 0 {
		t.Fatalf("hits %v dropped %v", got.hits, got.dropped)
	}
}

// gatedApp refuses every path with status, the same body and challenge
// (the root and a path that cannot exist too), but serves the real file.
func gatedApp(t *testing.T, status int, pack []string) (string, *tally) {
	t.Helper()
	in := map[string]bool{}
	for _, p := range pack {
		in["/"+p] = true
	}
	tl := &tally{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if in[r.URL.Path] {
			tl.mu.Lock()
			tl.inPack++
			tl.mu.Unlock()
		}
		if r.URL.Path == "/"+realFile {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"db_password":"hunter2","db_user":"acme"}`))
			return
		}
		if status == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="acme"`)
		}
		w.WriteHeader(status)
		fmt.Fprintf(w, "access to %s needs credentials", r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	return srv.URL, tl
}

// A host that gates every path gives no hit for the pack: the refusal is
// the reference answer. A real file on it is still the one hit.
func TestGatedHostGivesNoHitFromAPackOf901Paths(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			pack := pack901()
			base, tl := gatedApp(t, status, pack)
			got := sweep(t, base, pack)
			if len(got.hits) != 1 || !strings.HasSuffix(got.hits[0], "/"+realFile) {
				t.Fatalf("hits %v, want only %s", got.hits, realFile)
			}
			if got.dropped[DropReference] != 900 || got.droppedN != 900 {
				t.Fatalf("dropped %v, want 900 under %q", got.dropped, DropReference)
			}
			if tl.inPack != 901 {
				t.Fatalf("%d of 901 paths asked", tl.inPack)
			}
			without := slicesWithout(pack, realFile)
			base, _ = gatedApp(t, status, without)
			if got := sweep(t, base, without); len(got.hits) != 0 || got.droppedN != 900 {
				t.Fatalf("no real file: hits %v, dropped %v", got.hits, got.dropped)
			}
		})
	}
}

func slicesWithout(xs []string, x string) []string {
	var out []string
	for _, v := range xs {
		if v != x {
			out = append(out, v)
		}
	}
	return out
}

// A 401 that differs from the reference (another challenge or body) is
// kept, as is a 401 on a host whose reference is a 404.
func TestGuardKeepsARefusalThatIsNotTheReference(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/conf/realm.json":
			w.Header().Set("WWW-Authenticate", `Basic realm="admin"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "access to %s needs credentials", r.URL.Path)
		case "/conf/body.json":
			w.Header().Set("WWW-Authenticate", `Basic realm="acme"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprint(w, `{"error":"unauthorized","code":401,"hint":"send a token in the Authorization header"}`)
		case "/conf/same.json":
			w.Header().Set("WWW-Authenticate", `Basic realm="acme"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "access to %s needs credentials", r.URL.Path)
		default:
			w.Header().Set("WWW-Authenticate", `Basic realm="acme"`)
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "access to %s needs credentials", r.URL.Path)
		}
	}))
	t.Cleanup(srv.Close)
	got := sweep(t, srv.URL, []string{"conf/realm.json", "conf/body.json", "conf/same.json"})
	if len(got.hits) != 2 || got.dropped[DropReference] != 1 {
		t.Fatalf("hits %v dropped %v, want the other realm and the other body kept, the same one dropped", got.hits, got.dropped)
	}
}

func TestGuardKeepsA401OnAHostWhoseReferenceIs404(t *testing.T) {
	base, _ := wildcardApp(t, []string{"admin/"}, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("WWW-Authenticate", `Basic realm="acme"`)
		w.WriteHeader(http.StatusUnauthorized)
	}, notFound)
	got := sweep(t, base, []string{"admin/"})
	if len(got.hits) != 1 || got.droppedN != 0 {
		t.Fatalf("hits %v dropped %v, want the 401 kept", got.hits, got.dropped)
	}
}
