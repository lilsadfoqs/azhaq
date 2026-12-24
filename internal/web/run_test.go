package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// site answers like the ones people meet: a page for every name under /app/, a
// calendar without end, a directory that only a script names, an API that only
// its description names.
func site() http.Handler {
	pages := map[string]string{
		"/":                      `<title>Shop</title><a href="docs/guide.html">g</a><script src=/static/js/main.js></script><!-- <a href="/old/login.php"> --><form action=/search><input name=q></form><form method=post action="/basket"><input name=id></form><a href="/cal/2026/1">c</a><a href="/app/home">a</a>`,
		"/robots.txt":            "User-agent: *\nDisallow: /private/\n",
		"/docs/":                 "index of docs",
		"/docs/guide.html":       `<base href="/docs/v2/"><a href="intro.html">i</a>`,
		"/docs/v2/intro.html":    "intro",
		"/static/js/main.js":     "fetch(\"/api/v1/users/\" + id); const t='text/html'; axios.get(`/api/v1/orders/${id}/lines`)",
		"/api/v1/users/":         `{"error":"no id"}`,
		"/api/v1/orders/1/lines": `[]`,
		"/swagger.json":          `{"swagger":"2.0","basePath":"/api/v1","paths":{"/health/{part}":{"get":{"parameters":[{"name":"deep","in":"query"}]}}}}`,
		"/api/v1/health/1":       "ok",
		"/old/login.php":         "<form method=post action=''><input name=user><input name=pass></form>",
		"/search":                "results",
		"/admin":                 "", // 401 below
		"/docs/changelog":        "words find this one",
	}
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p := q.URL.Path
		if n := 0; strings.HasPrefix(p, "/cal/") {
			if _, err := fmt.Sscanf(p, "/cal/2026/%d", &n); err != nil {
				w.WriteHeader(404)
				return
			}
			fmt.Fprintf(w, `<a href="/cal/2026/%d">next</a> day %d %s`, n+1, n, strings.Repeat("x", n%97))
			return
		}
		switch b, ok := pages[p]; {
		case strings.HasPrefix(p, "/app/"):
			fmt.Fprint(w, "<div id=root></div>")
		case p == "/admin":
			w.WriteHeader(401)
		case p == "/private/":
			w.WriteHeader(403)
		case p == "/basket" && q.Method == "GET":
			w.WriteHeader(405)
		case p == "/docs":
			http.Redirect(w, q, "/docs/", 301)
		case ok:
			if strings.HasPrefix(b, "{") || strings.HasPrefix(b, "[") {
				w.Header().Set("Content-Type", "application/json")
			}
			fmt.Fprint(w, b)
		default:
			w.WriteHeader(404)
			fmt.Fprintf(w, "%s is not here", p)
		}
	})
}

func facts(t *testing.T, h http.Handler, words []string) (map[string][]string, map[string]tally, int) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	c := NewClient(8, 0, http.Header{})
	r := &Run{Client: c, Sink: NewSink(&out), Words: words, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	rules := r.Do(ctx, u)
	if ctx.Err() != nil {
		t.Fatal("the run did not end by itself")
	}
	got := map[string][]string{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var f Fact
		if err := json.Unmarshal([]byte(l), &f); err != nil {
			t.Fatal(err)
		}
		got[f.Kind] = append(got[f.Kind], strings.TrimPrefix(f.URL, srv.URL))
	}
	for _, v := range got {
		sort.Strings(v)
	}
	return got, rules, c.Asked
}

func TestRunFindsWhatTheSiteHolds(t *testing.T) {
	got, rules, asked := facts(t, site(), []string{"nothing", "swagger.json", "admin", "changelog"})
	has := map[string]bool{}
	cal := 0
	for _, u := range got["route"] {
		if strings.HasPrefix(u, "/cal/") {
			cal++
			continue
		}
		has[u] = true
	}
	want := []string{"/", "/robots.txt", "/docs/guide.html", "/docs/v2/intro.html", "/old/login.php", "/search", "/basket", "/private/", "/api/v1/users/", "/api/v1/orders/1/lines", "/swagger.json", "/api/v1/health/1", "/admin", "/docs/changelog", "/docs", "/app/"}
	for _, w := range want {
		if !has[w] {
			t.Errorf("missed %s", w)
		}
		delete(has, w)
	}
	for u := range has {
		t.Errorf("reported %s, which is not there", u)
	}
	if fmt.Sprint(got["client-route"]) != "[/app/home]" {
		t.Errorf("client routes: %v", got["client-route"])
	}
	if cal < 100 || cal > dryLimit+20 {
		t.Errorf("%d days of the calendar", cal)
	}
	if fmt.Sprint(got["param"]) != "[/api/v1/health/1 /basket /old/login.php /search]" {
		t.Errorf("params: %v", got["param"])
	}
	t.Logf("%d requests; %v", asked, rules)
}

// Every name answers 200 with the same page that repeats the name: nothing but
// the start is a route, whatever the words are.
func TestRunSitesThatAnswerEveryName(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"page":     func(w http.ResponseWriter, q *http.Request) { fmt.Fprintf(w, "<h1>%s</h1> welcome", q.URL.Path) },
		"redirect": func(w http.ResponseWriter, q *http.Request) { http.Redirect(w, q, "/?from="+q.URL.Path, 302) },
		"denied":   func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(403) },
	} {
		got, _, _ := facts(t, h, []string{"admin", ".env", "a.php", "x/", "backup.sql"})
		if fmt.Sprint(got["route"]) != "[/]" {
			t.Errorf("%s: %v", name, got["route"])
		}
	}
}

func TestResolve(t *testing.T) {
	page, _ := url.Parse("http://example.com/a/b.html")
	for ref, want := range map[string]string{
		"c.php": "http://example.com/a/c.php", "../x/": "http://example.com/x/", "?p=1": "http://example.com/a/b.html?p=1",
		"mailto:a@example.com": "", "javascript:void(0)": "", "//other.example.com/z": "http://other.example.com/z",
		"/u/${id}/f": "http://example.com/u/1/f", "/u/:id": "http://example.com/u/1", "/u/{id}": "http://example.com/u/1",
		"#top": "http://example.com/a/b.html", "https://example.com:8443/q#f": "https://example.com:8443/q",
	} {
		got := ""
		if u := resolve(page, Lead{Ref: ref}); u != nil {
			got = u.String()
		}
		if got != want {
			t.Errorf("%s: %q, want %q", ref, got, want)
		}
	}
}
