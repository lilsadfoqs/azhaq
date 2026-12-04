package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestReferenceIsOneRequestPerOriginAndMatchesWhatEveryPathGets(t *testing.T) {
	Reset()
	var asked atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`<html><title>Home</title>home page</html>`))
			return
		}
		asked.Add(1)
		fmt.Fprintf(w, `<html><title>Oops</title><p>%s is not here</p></html>`, r.URL.Path)
	})
	mux.HandleFunc("/real.json", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"a":1}`)) })
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	ctx := context.Background()

	ctl, sent := Reference(ctx, srv.Client(), srv.URL)
	if ctl == nil || !sent || ctl.Status != 200 || ctl.Title != "Oops" {
		t.Fatalf("reference %+v, sent %v", ctl, sent)
	}
	if _, sent := Reference(ctx, srv.Client(), srv.URL); sent {
		t.Error("the reference was asked twice")
	}
	for _, p := range []string{"/a/b/c.env", "/x"} {
		res, _, err := Do(ctx, srv.Client(), srv.URL+p)
		if err != nil {
			t.Fatal(err)
		}
		if same, _ := MatchesReference(ctx, srv.Client(), res); !same {
			t.Errorf("%s: want the reference answer", p)
		}
	}
	res, _, _ := Do(ctx, srv.Client(), srv.URL+"/real.json")
	if same, _ := MatchesReference(ctx, srv.Client(), res); same {
		t.Error("a file the host serves was taken for its reference answer")
	}
	root, _, _ := Do(ctx, srv.Client(), srv.URL+"/")
	if same, _ := MatchesReference(ctx, srv.Client(), root); same {
		t.Error("the root is never the reference answer")
	}
	if n := asked.Load(); n < 3 { // the reference, and the two paths
		t.Errorf("%d non-root requests", n)
	}
}

func TestMatchesReferenceNeverTakesARefusalOrA404WhenTheReferenceIs404(t *testing.T) {
	Reset()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	for _, p := range []string{"/denied", "/gone"} {
		res, _, _ := Do(context.Background(), srv.Client(), srv.URL+p)
		if same, _ := MatchesReference(context.Background(), srv.Client(), res); same {
			t.Errorf("%s answered %d and was taken for the reference", p, res.Status)
		}
	}
}

func TestSameAsRootNeedsTheSameBytesOfAShortPage(t *testing.T) {
	mk := func(url, body string) Result {
		return Result{RequestURL: url, Status: 200, Body: []byte(body)}
	}
	root := mk("http://h/", "home")
	if SameAsRoot(root, mk("http://h/login", "page")) {
		t.Error("two short pages of the same shape were taken for one")
	}
	if !SameAsRoot(root, mk("http://h/x", "home")) {
		t.Error("the same bytes were not")
	}
	long := "<title>Acme</title>" + "one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen twenty"
	if !SameAsRoot(mk("http://h/", long+" token-a"), mk("http://h/y", long+" token-b")) {
		t.Error("a long page that differs by a token was not the root's")
	}
}

func TestMatchesReferenceTakesARefusalOnlyFromAHostThatRefusesEveryPath(t *testing.T) {
	Reset()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		realm := `Basic realm="site"`
		if r.URL.Path == "/other" {
			realm = `Basic realm="admin"`
		}
		w.Header().Set("WWW-Authenticate", realm)
		w.WriteHeader(http.StatusUnauthorized)
		if r.URL.Path == "/shape" {
			fmt.Fprint(w, `{"error":"x","code":401,"detail":"a different shape of body"}`)
			return
		}
		fmt.Fprintf(w, "authentication needed for %s", r.URL.Path)
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()
	for p, want := range map[string]bool{"/a/b.env": true, "/x": true, "/other": false, "/shape": false} {
		res, _, _ := Do(ctx, srv.Client(), srv.URL+p)
		if got, _ := MatchesReference(ctx, srv.Client(), res); got != want {
			t.Errorf("%s: reference answer %v, want %v", p, got, want)
		}
		// the directory rule is unchanged: a refusal is never the catch-all page
		if CatchAll(ctx, srv.Client(), res) {
			t.Errorf("%s: CatchAll took a refusal for the catch-all page", p)
		}
	}
}
