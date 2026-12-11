package fetch

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// writers are the ways an application writes the path it was asked for into
// an error page.
var writers = []struct {
	name string
	to   func(path string) string
}{
	{"raw", func(p string) string { return p }},
	{"html-escaped", func(p string) string {
		return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#x27;", "/", "&#x2F;").Replace(p)
	}},
	{"html-numeric", func(p string) string { return strings.ReplaceAll(p, "/", "&#47;") }},
	{"html-go", func(p string) string { return strings.NewReplacer("&", "&amp;", `"`, "&#34;", "'", "&#39;").Replace(p) }},
	{"url-upper", func(p string) string { return url.QueryEscape(p) }},
	{"url-lower", func(p string) string {
		return strings.NewReplacer("%2F", "%2f", "%26", "%26", "%20", "%20").Replace(url.QueryEscape(p))
	}},
	{"url-component", func(p string) string { return strings.ReplaceAll(url.QueryEscape(p), "+", "%20") }},
	{"json-slash", func(p string) string { return strings.ReplaceAll(p, "/", `\/`) }},
	{"json-unicode", func(p string) string {
		return strings.NewReplacer("/", `\/`, "&", `&`, "<", `<`, `"`, `\"`).Replace(p)
	}},
}

// Two answers for two paths of one prefix are the same page once the path is
// taken out, in every form it is written, whatever other words repeat it.
func TestEchoFreeTakesThePathOutInEveryForm(t *testing.T) {
	for _, w := range writers {
		for _, paths := range [][2]string{
			{"/api", "/api/kx3zq"},
			{"/api/v1", "/api/v1/kx3zq"},
			{"/api/a&b", "/api/a&b/kx3zq"},
			{"/rest/user/login", "/rest/user/login/kx3zq"},
			{"/a%20b", "/a%20b/kx3zq"},
		} {
			page := func(p string) string {
				x := w.to(p)
				return "<nav>home admin api rest</nav><p>Unexpected path: " + x + "</p><i>" + x + "</i> " + x
			}
			a, b := page(paths[0]), page(paths[1])
			ea, eb := EchoFree("http://127.0.0.1:1"+paths[0], a), EchoFree("http://127.0.0.1:1"+paths[1], b)
			if ea != eb {
				t.Errorf("%s %s: %q and %q differ once the path is taken out", w.name, paths[0], ea, eb)
			}
			if ea == a {
				t.Errorf("%s %s: the path was not taken out of %q", w.name, paths[0], a)
			}
		}
	}
}

// Only the path is taken out: a word of it that is elsewhere in the page, and
// a page that is not the same page, stay different.
func TestEchoFreeKeepsEverythingElse(t *testing.T) {
	const origin = "http://127.0.0.1:1"
	nav := "<nav>home admin help</nav>"
	a := EchoFree(origin+"/admin", nav+"<h1>Unexpected path: /admin</h1>")
	if want := nav + "<h1>Unexpected path: \x00</h1>"; a != want {
		t.Errorf("got %q, want %q", a, want)
	}
	if b := EchoFree(origin+"/admin", nav+"<h1>Unexpected path: /admin</h1> try later"); b == a {
		t.Error("one more word is another page")
	}
	if b := EchoFree(origin+"/admin", nav+"<h1>Admin console crashed at /admin</h1>"); b == a {
		t.Error("a page of its own is another page")
	}
	if b := EchoFree(origin+"/admin", "<nav>home admin help</nav>"); strings.Contains(b, "\x00") {
		t.Error("a word of the path, with no slash, is not the path")
	}
}

// PrefixControl labels an error page in every one of the four forms, with
// one control for each prefix, and not a route whose page is its own.
func TestPrefixControlLabelsEveryFormOfTheEchoedPath(t *testing.T) {
	Reset()
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		first, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		for _, wr := range writers {
			if wr.name == first {
				w.WriteHeader(500)
				fmt.Fprint(w, "<p>no route: "+wr.to(r.URL.Path)+" ("+wr.to(r.URL.Path)+")</p>")
				return
			}
		}
		fmt.Fprint(w, "<html><title>App</title><body>shell</body></html>")
	}))
	t.Cleanup(srv.Close)
	for _, wr := range writers {
		res, _, err := Do(context.Background(), srv.Client(), srv.URL+"/"+wr.name)
		if err != nil {
			t.Fatal(err)
		}
		if ctl := PrefixControl(context.Background(), srv.Client(), res); ctl == nil || !ctl.Exact {
			t.Errorf("/%s: not labelled, or not by the same bytes: %v", wr.name, ctl)
		}
	}
	controls := 0
	for _, p := range asked {
		if strings.Count(p, "/") == 2 {
			controls++
		}
	}
	if controls != len(writers) {
		t.Errorf("%d controls for %d prefixes: %v", controls, len(writers), asked)
	}
}

// A body that cannot hold the path is left alone after one search, and the
// search does not miss a path that was asked with an escape in it.
func TestMayEchoIsTrueForEveryFormAndFalseWithoutThePath(t *testing.T) {
	for _, target := range []string{"/api/v1/users", "/a b/c&d", "/%41dmin/panel", "/x"} {
		for _, f := range echoForms("http://127.0.0.1:8080", target) {
			if !mayEcho("<p>not found: "+f+"</p>", target) {
				t.Errorf("%s: the form %q is not seen", target, f)
			}
		}
	}
	if mayEcho("<h1>Internal Server Error</h1>", "/api/v1/users") {
		t.Error("a body without the path may echo it")
	}
	if got := plainRun("/a%2Fb/long-name_1.php?x=1"); got != "long-name_1.php" {
		t.Errorf("plainRun %q", got)
	}
}
