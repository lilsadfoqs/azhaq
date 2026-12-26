package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"math"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/prints"
	"gopkg.in/yaml.v3"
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

func facts(t *testing.T, h http.Handler, words []string) (map[string][]string, map[string]Tally, int) {
	t.Helper()
	return factsOf(t, h, map[string][]string{"word": words})
}

func factsOf(t *testing.T, h http.Handler, guesses map[string][]string) (map[string][]string, map[string]Tally, int) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	c := NewClient(8, 0, http.Header{})
	r := &Run{Client: c, Sink: NewSink(&out), Guesses: guesses, Threads: 8, Pause: 5 * time.Millisecond, In: func(x *url.URL) bool { return x.Host == u.Host }}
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

// Every name gets one answer: nothing but the start is a route, whatever the
// names are. The start has no link, and they are tried all the same.
func TestRunSitesThatAnswerEveryName(t *testing.T) {
	for name, h := range map[string]http.HandlerFunc{
		"page":     func(w http.ResponseWriter, q *http.Request) { fmt.Fprintf(w, "<h1>%s</h1> welcome", q.URL.Path) },
		"redirect": func(w http.ResponseWriter, q *http.Request) { http.Redirect(w, q, "/?from="+q.URL.Path, 302) },
		"app": func(w http.ResponseWriter, q *http.Request) {
			fmt.Fprint(w, "<div id=root></div><!-- "+strings.Repeat("the same page for every name there is ", 60)+"-->")
		},
		"denied": func(w http.ResponseWriter, q *http.Request) { w.WriteHeader(403) },
	} {
		got, rules, _ := facts(t, h, []string{"admin", ".env", "a.php", "x/", "backup.sql", "e", "a", "th", "page"})
		if rules["word"].Asked != 9 {
			t.Errorf("%s: %d names tried, not 9", name, rules["word"].Asked)
		}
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

// The root's names come before those of a directory. Beside pictures nothing
// was ever found: names are not tried there, and they are counted as left. A
// directory that also holds a page is not one of those. The rate is set: a
// target that answers faster is asked for more.
func TestGuessesStartWhereTheyPay(t *testing.T) {
	var asked []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked = append(asked, q.URL.Path)
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<img src=/img/a.png><img src=/doc/b.png><a href=/doc/c.html>c</a>`)
		case "/img/a.png", "/doc/b.png", "/doc/c.html":
			fmt.Fprint(w, "here is "+q.URL.Path+" and nothing like the page of a name that is not there")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	r := &Run{Client: NewClient(1, 500, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"word": {"w1", "w2"}, "known": {"k1"}}, Threads: 1, Full: 1, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	at := func(p string) int {
		for i, x := range asked {
			if x == p {
				return i
			}
		}
		t.Fatalf("%s was not asked: %v", p, asked)
		return 0
	}
	if !(at("/k1") < at("/w1") && at("/w2") < at("/doc/k1") && at("/doc/k1") < at("/doc/w1")) {
		t.Errorf("order: %v", asked)
	}
	if slices.Contains(asked, "/img/w1") || rules["word in directory"].Asked != 3 || rules["word beside static"] != (Tally{Left: 3}) {
		t.Errorf("rules: %v", rules)
	}
}

// One page under every name, with links relative to it: they are followed from
// the first place only.
func TestTheSamePageDoesNotBreed(t *testing.T) {
	got, _, asked := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		fmt.Fprint(w, `<a href="a/b">x</a><a href="c/d/">y</a>`)
	}), nil)
	if len(got["client-route"]) > 8 || asked > 60 { // read three times, and once more at the end
		t.Errorf("%d requests, %v", asked, got["client-route"])
	}
}

func refs(l []Lead) string {
	var s []string
	for _, x := range l {
		s = append(s, x.Ref)
	}
	return strings.Join(s, " ")
}

func TestReadScriptMissesNoString(t *testing.T) {
	b := `x={name:"OpenAPI 3.0 JSON",path:"/api-json",subs:[{name:"it's here",path:'/docs'}]},h=/["']/.test(a),y("a",{href:"/api/secrets",children:"x"}),fetch("\/v1\/users"),"text/html","a//b"`
	if got := refs(readScript([]byte(b))); got != "/api-json /docs /api/secrets /v1/users" {
		t.Errorf("%s", got)
	}
}

func TestReadScriptFillsNamesIn(t *testing.T) {
	b := "(e=>{e.Users=\"/api/users\",e.Two=\"/a\"})(k),k.Two='/b';get(`${k.Users}/ldap?query=${q}`);get(`${k.Two}/c`);get(`${window.location.origin}/api/list`);get(`${host}/x`);get(`${host}${base}/y?q=${z}`);get(`${name}.js`);get(`${a}-b/c`)"
	if got := refs(readScript([]byte(b))); got != "/api/users /a /b /api/users/ldap?query=${q} /b/c /api/list /x /y?q=${z}" {
		t.Errorf("%s", got)
	}
}

// An address may be put together from what a class was given at its start and
// what each of its methods adds. Two classes use one name for two paths.
func TestReadScriptPutsAddressesTogether(t *testing.T) {
	b := "class A{hostServer=env.hostServer;host=this.hostServer+\"/rest/admin\";v(){return this.http.get(this.host+\"/version\")}}" +
		"class B{host=this.hostServer+\"/rest/basket\";find(e){return this.http.get(`${this.host}/${e}`)}out(e,t){return this.http.post(this.host + '/' + e + \"/order\"+t)}}" +
		"class C{base='/api';users=this.base+'/users';one(e){return get(this.users+\"/find?name=\"+e)}}get(other+\"/alone\")"
	got := strings.Fields(refs(readScript([]byte(b))))
	for _, w := range []string{"/rest/admin/version", "/rest/basket/${e}", "/rest/basket/${e}/order", "/api/users", "/api/users/find?name=${e}", "/alone"} {
		if !slices.Contains(got, w) {
			t.Errorf("no %s in %v", w, got)
		}
	}
	if slices.Contains(got, "/rest/admin/${e}") || slices.Contains(got, "/rest/basket/version") {
		t.Errorf("the path of another class: %v", got)
	}
	t.Log(got)
}

func TestMentions(t *testing.T) {
	got := refs(mentions("Copy `./config/config.inc.php.dist` to config/app.php, open /hackable/uploads/ and/or index.php. See e.g. version 1.2 at 10:30, https://example.com/a or http://127.0.0.1:8080/feed/atom/, //127.0.0.1:81/x/y"))
	if got != "./config/config.inc.php.dist config/app.php /hackable/uploads/ and/or index.php" {
		t.Errorf("%s", got)
	}
}

// Pages that are one page however they look, and pages that are two although
// they are as long as each other.
func TestOnePageOrTwo(t *testing.T) {
	var asked atomic.Int64
	h := func(w http.ResponseWriter, q *http.Request) {
		n := asked.Add(1)
		name := strings.Trim(q.URL.Path, "/")
		switch {
		case name == "same-length":
			fmt.Fprint(w, "<h1>manual</h1> of every call this server takes in its second version")
		case strings.HasPrefix(name, "json/"):
			w.Header().Set("Content-Type", "application/json")
			if name == "json/real" {
				fmt.Fprint(w, `{"message":"id is required"}`)
				return
			}
			fmt.Fprint(w, `{"message":"no such call"}`)
		default:
			fmt.Fprintf(w, "<h1>%s</h1> welcome, it is %d:%02d and your token is %x%x: nothing was found here today", strings.ToUpper(q.URL.Path), n, n, n*7919, n*104729)
		}
	}
	got, _, _ := facts(t, http.HandlerFunc(h), []string{"same-length", "admin", "e", "welcome", "json/real", "json/other", "plugins/add-to-any-page/add-to-any-page.php"})
	if fmt.Sprint(got["route"]) != "[/ /json/real /same-length]" {
		t.Errorf("%v", got["route"])
	}
}

// A server that looks at the end of the path only, and one that refuses odd
// characters: neither answer is a route.
func TestAnswersThatFollowTheShapeOfAName(t *testing.T) {
	h := func(w http.ResponseWriter, q *http.Request) {
		switch p := q.URL.Path; {
		case p == "/" || p == "/admin/panel.jsp":
			fmt.Fprint(w, "this one is here")
		case strings.ContainsAny(p, "[]$"):
			w.WriteHeader(400)
		case strings.HasSuffix(p, "/login.jsp"):
			http.Redirect(w, q, strings.TrimSuffix(p, "login.jsp")+"setup/index.jsp", 302)
		default:
			w.WriteHeader(404)
		}
	}
	got, _, _ := facts(t, http.HandlerFunc(h), []string{"x[1]", "a]", "$b", "admin/login.jsp", "tmui/login.jsp", "admin/panel.jsp", "login.jsp"})
	if fmt.Sprint(got["route"]) != "[/ /admin/panel.jsp /login.jsp]" {
		t.Errorf("%v", got["route"])
	}
}

// A program that shows its page under any address below it, with links
// relative to it and a fresh key in each, must not lead to ever deeper
// addresses, nor to names tried in directories that are not there.
func TestAPageUnderAnyAddressBelowIt(t *testing.T) {
	var n atomic.Int64
	got, rules, asked := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p := q.URL.Path
		switch {
		case n.Add(1) > 5000:
			w.WriteHeader(404)
		case p == "/":
			fmt.Fprint(w, `<a href="index.php/start">in</a>`)
		case strings.HasPrefix(p, "/index.php"):
			fmt.Fprintf(w, `<title>Sign in</title><form action="%s"><input name=user></form>key %s
				<a href="js/one/x?key=%s">one</a> <a href="view/two/?key=%s">two</a> <a href="help/three">three</a>`, p, letters(20), letters(20), letters(20))
		default:
			w.WriteHeader(404)
		}
	}), []string{"w1", "w2", "w3", "w4", "w5"})
	if asked > 150 { // each set of links is read three times, and once more at the end
		t.Errorf("%d asked: %v", asked, rules)
	}
	for _, u := range got["route"] {
		if strings.Count(u, "/") > 2 {
			t.Errorf("%s is not there", u)
		}
	}
}

// A server that breaks, or starts to refuse, half way gives every name the
// same answer: none of them is a route, and what was asked then is asked again.
func TestATargetThatIsUnwellForAWhile(t *testing.T) {
	var n atomic.Int64
	var ill atomic.Bool
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if n.Add(1) == 40 {
			ill.Store(true)
			time.AfterFunc(100*time.Millisecond, func() { ill.Store(false) })
		}
		switch {
		case ill.Load():
			w.WriteHeader(502)
			fmt.Fprint(w, "bad gateway")
		case q.URL.Path == "/" || q.URL.Path == "/w30" || q.URL.Path == "/w31" || q.URL.Path == "/w59":
			fmt.Fprint(w, "here is ", q.URL.Path)
		default:
			w.WriteHeader(404)
		}
	}), func() (w []string) {
		for i := range 60 {
			w = append(w, fmt.Sprintf("w%d", i))
		}
		return
	}())
	if want := []string{"/", "/w30", "/w31", "/w59"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
}

func TestATargetThatShutsItsDoor(t *testing.T) {
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if n.Add(1) > 20 {
			w.WriteHeader(403)
		} else if q.URL.Path != "/" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"word": strings.Fields(strings.Repeat("w ", 200))}, Threads: 4, Pause: time.Millisecond, In: func(*url.URL) bool { return true }}
	r.Do(context.Background(), u)
	if r.Stopped != "the target stopped answering, or refuses every name" {
		t.Errorf("%q", r.Stopped)
	}
}

// Products are told by the front page, by an address some product answers at,
// and by the page of a name that is not there; each once for a version.
func TestProducts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		switch q.URL.Path {
		case "/":
			w.Header().Set("X-Powered-By", "PHP/7.2.1")
			fmt.Fprint(w, `<a href="/two">two</a>`)
		case "/two":
			w.Header().Set("X-Powered-By", "PHP/7.2.1")
			fmt.Fprint(w, `<meta name="generator" content="WordPress 4.6">`)
		case "/\\":
			w.WriteHeader(400)
			fmt.Fprint(w, "<h3>Apache Tomcat/8.0.43</h3>")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&out), Prints: prints.Load(), Guesses: map[string][]string{"product": prints.Load().Paths()}, Threads: 4, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	n := map[string]int{}
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var f Fact
		json.Unmarshal([]byte(l), &f)
		if f.Kind == "product" {
			n[f.Product+" "+f.Version]++
		}
	}
	for _, want := range []string{"PHP 7.2.1", "WordPress 4.6", "Tomcat 8.0.43"} {
		if n[want] != 1 {
			t.Errorf("%s: %d times in %v", want, n[want], n)
		}
	}
}

// A directory that does not show itself still holds what it holds.
func TestADirectoryThatHidesItself(t *testing.T) {
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, "front")
		case "/pub":
			http.Redirect(w, q, "/pub/", 301)
		case "/pub/img":
			http.Redirect(w, q, "/pub/img/", 301)
		case "/pub/img/logo":
			fmt.Fprint(w, "a logo")
		default:
			w.WriteHeader(404)
		}
	}), []string{"img", "logo", "pub"})
	if want := []string{"/", "/pub", "/pub/img", "/pub/img/logo"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
}

// Names with a question or with escapes in them are asked as they are written.
func TestNamesAreAskedAsWritten(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		mu.Lock()
		asked[q.RequestURI] = true
		mu.Unlock()
		http.NotFound(w, q)
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	names := []string{"/a?b=c&d", "/x%2fy", "/plain"}
	r := &Run{Client: NewClient(2, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"product": names}, Threads: 2, In: func(*url.URL) bool { return true }}
	r.Do(context.Background(), u)
	for _, n := range names {
		if !asked[n] {
			t.Errorf("%s was not asked as written", n)
		}
	}
}

// A server that sends every X/login to one place and repeats the address there,
// escaped, has one such page, not one in every directory.
func TestAnAddressRepeatedEscaped(t *testing.T) {
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch p := q.URL.Path; {
		case p == "/":
			fmt.Fprint(w, `<a href="/one/page">1</a>`)
		case p == "/one/page":
			fmt.Fprint(w, "a page")
		case p == "/login":
			fmt.Fprint(w, "who are you")
		case strings.HasSuffix(p, "/login"):
			w.Header().Set("Location", "/login?url="+url.QueryEscape(q.URL.RequestURI()))
			w.WriteHeader(302)
		default:
			w.WriteHeader(404)
		}
	}), []string{"login", "two/login", "three/login?a=b"})
	if want := []string{"/", "/login", "/one/page"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
}

// Two processes serve the target, and each writes its own key in its errors.
func TestErrorsWithAKey(t *testing.T) {
	var n atomic.Int64
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch name, in := strings.CutPrefix(q.URL.Path, "/post/"); {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/post/1">1</a>`)
		case name == "1":
			fmt.Fprint(w, "the first post")
		case in && name != "":
			key := []string{"kQz7RtpWmxBv3YhnLc", "Jw5DgsUeXoAf9TiKqb", "Zr2NvyHdMuCj6PaGlE"}[n.Add(1)/7%3]
			w.WriteHeader(500)
			fmt.Fprintf(w, "no such column: %s SECRET = %q; at 0x7f%08xab in run", name, key, n.Load())
		default:
			w.WriteHeader(404)
		}
	}), []string{"alpha", "beta", "gamma", "delta", "travel", "news", "about", "admin", "index", "agenda", "aff", "blog"})
	if want := []string{"/", "/post/1"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
}

// Two short pages that differ by a word are two pages.
func TestShortPages(t *testing.T) {
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/one.html">1</a><a href="/two.html">2</a>`)
		case "/one.html":
			fmt.Fprint(w, "<p>the menu</p>")
		case "/two.html":
			fmt.Fprint(w, "<p>the header</p>")
		default:
			fmt.Fprint(w, "<p>the start</p>")
		}
	}), nil)
	if want := []string{"/", "/one.html", "/two.html"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
}

// The long list is for directories where the short one found something.
func TestLongList(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	got, rules, _ := factsOf(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		d, name, _ := strings.Cut(strings.TrimPrefix(q.URL.Path, "/"), "/")
		mu.Lock()
		if strings.HasPrefix(name, "far") {
			asked[d]++
		}
		mu.Unlock()
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/full/a.html">1</a><a href="/bare/b.html">2</a>`)
		case "/full/a.html", "/bare/b.html", "/full/near", "/full/far7":
			fmt.Fprint(w, "a page of its own at ", q.URL.Path)
		default:
			http.NotFound(w, q)
		}
	}), map[string][]string{"word": {"near", "other"}, "long": {"far1", "far2", "far7"}})
	if !slices.Contains(got["route"], "/full/far7") || asked["full"] < 3 || asked["bare"] != 0 || rules["long in directory"].Left != 3 {
		t.Errorf("%v; asked %v; %v", got["route"], asked, rules)
	}
}

// A page is first met under a wrong address, where its links lead nowhere, and
// then under its own; and one page starts with a lot of blank lines.
func TestLinksOfAMisplacedPage(t *testing.T) {
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch p := q.URL.Path; {
		case p == "/":
			fmt.Fprint(w, `<a href="/shop.jsp/old/">shop</a><p>the start of it all</p>`)
		case strings.HasPrefix(p, "/shop.jsp"):
			fmt.Fprint(w, `<a href="cart.jsp">cart</a><a href="blank.jsp">blank</a><p>what we sell here</p>`)
		case p == "/cart.jsp":
			fmt.Fprint(w, "<p>nothing in your cart yet</p>")
		case p == "/blank.jsp":
			fmt.Fprint(w, strings.Repeat("\r\n", 3000), `<a href="deep.jsp">on</a><p>many empty lines before me</p>`)
		case p == "/deep.jsp":
			fmt.Fprint(w, "<p>found in the end</p>")
		default:
			http.NotFound(w, q)
		}
	}), nil)
	for _, want := range []string{"/cart.jsp", "/blank.jsp", "/deep.jsp"} {
		if !slices.Contains(got["route"], want) {
			t.Errorf("no %s in %v; %v", want, got, rules)
		}
	}
}

// What stands open is told by its content, in any directory; a page that says
// the same words to every name is not it.
func TestOpen(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/app/">app</a>`)
		case "/app/":
			fmt.Fprint(w, `<a href="/app/.git/config">do not look</a>`)
		case "/.git/config", "/app/.git/config":
			fmt.Fprint(w, "[core]\n\trepositoryformatversion = 0\n\tbare = false\n")
		default:
			http.NotFound(w, q)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Prints: prints.Load(), Guesses: ByPrints(), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	for _, want := range []string{srv.URL + "/.git/config", srv.URL + "/app/.git/config"} {
		if !strings.Contains(out.String(), `"kind":"open","url":"`+want+`"`) {
			t.Errorf("%s is not told to stand open:\n%s", want, out.String())
		}
	}
	if n := strings.Count(out.String(), `"kind":"open"`); n > 4 {
		t.Errorf("%d stand open:\n%s", n, out.String())
	}
}

// An application that is still starting shows another page a little later.
func TestSecondLook(t *testing.T) {
	var asked atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		ready := asked.Add(1) > 40
		switch p := q.URL.Path; {
		case p == "/" && !ready:
			fmt.Fprint(w, "<p>please wait while we start</p>")
		case p == "/":
			fmt.Fprint(w, `<a href="shop.jsp">come in</a><p>open now</p>`)
		case p == "/shop.jsp" && ready:
			fmt.Fprint(w, `<a href="cart.jsp">your cart</a><p>all we sell</p>`)
		case p == "/cart.jsp" && ready:
			fmt.Fprint(w, "<p>nothing in it yet</p>")
		default:
			http.NotFound(w, q)
		}
	})
	words := make([]string, 60)
	for i := range words {
		words[i] = "w" + letters(6)
	}
	got, rules, n := facts(t, h, words)
	if want := []string{"/", "/cart.jsp", "/shop.jsp"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, want %v; %v", got["route"], want, rules)
	}
	if n > 120 {
		t.Errorf("%d asks", n)
	}
}

// A version tells its known holes, once.
func TestHole(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		w.Header().Set("Server", "Apache/2.4.49 (Unix)")
		if q.URL.Path != "/" {
			http.NotFound(w, q)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Prints: prints.Load(), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	var f Fact
	for _, l := range strings.Split(out.String(), "\n") {
		if strings.Contains(l, `"kind":"hole"`) {
			if f.Kind != "" {
				t.Errorf("told twice: %s", l)
			}
			_ = json.Unmarshal([]byte(l), &f)
		}
	}
	if f.Product != "Apache HTTP Server" || f.Version != "2.4.49" || !slices.Contains(f.CVE, "CVE-2021-41773") || !slices.Contains(f.Used, "CVE-2021-41773") {
		t.Errorf("%+v in\n%s", f, out.String())
	}
}

// Pages of one design each have the form that sends to themselves.
func TestTheSameFormOnEachPage(t *testing.T) {
	const pages = 9
	got, _, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		name := strings.Trim(q.URL.Path, "/")
		if len(name) == 3 && name[0] == name[1] && name[0] < 'a'+pages || name == "" {
			for i := range pages {
				if name == "" {
					fmt.Fprintf(w, "<a href='/%s'>x</a>", strings.Repeat(string(rune('a'+i)), 3))
				}
			}
			fmt.Fprintf(w, "<a href='/'>home</a><h1>%s %s</h1><form method=post><input name=note></form>", name, letters(9))
			return
		}
		w.WriteHeader(404)
	}), nil)
	if len(got["param"]) != pages+1 {
		t.Errorf("%d of %d forms: %v", len(got["param"]), pages+1, got["param"])
	}
}

// A server that refuses every name that starts with ".ht" does not have them.
func TestRefusedByItsStart(t *testing.T) {
	got, rules, _ := factsOf(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		_, name := path.Split(q.URL.Path)
		switch {
		case strings.HasPrefix(name, ".ht") && !strings.HasPrefix(q.URL.Path, "/a") || q.URL.Path == "/docs/.git":
			w.WriteHeader(403)
		case q.URL.Path == "/":
			fmt.Fprint(w, "<a href='/docs/one.php'>x</a>")
		case q.URL.Path == "/docs/one.php":
			fmt.Fprint(w, "one")
		default:
			w.WriteHeader(404)
		}
	}), map[string][]string{"word": {".hta", ".htaccess", ".git"}, "long": {"x1", "x2", "x3"}})
	if want := []string{"/", "/docs/.git", "/docs/one.php"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, not %v: %v", got["route"], want, rules)
	}
}

// What an API description says of its parameters, by where they go.
func TestAPIDescription(t *testing.T) {
	v3 := `{"openapi":"3.0.1","servers":[{"url":"http://localhost:8080/v2/"}],"paths":{"/pets/{id}":{"parameters":[{"$ref":"#/components/parameters/Page"},{"name":"id","in":"path"}],
		"get":{"parameters":[{"name":"X-Trace","in":"header"},{"name":"sort","in":"query"}]},
		"post":{"requestBody":{"$ref":"#/components/requestBodies/Pet"}}}},
		"components":{"parameters":{"Page":{"name":"page","in":"query"}},"requestBodies":{"Pet":{"content":{"application/json":{"schema":{"allOf":[{"$ref":"#/components/schemas/Pet"},{"properties":{"owner":{}}}]}}}}},"schemas":{"Pet":{"properties":{"name":{},"friends":{"items":{"$ref":"#/components/schemas/Pet"}}}}}}}`
	v2 := `{"swagger":"2.0","basePath":"/v1","paths":{"/login":{"post":{"parameters":[{"name":"user","in":"formData"},{"name":"order","in":"body","schema":{"type":"array","items":{"$ref":"#/definitions/Order"}}}]}}},"definitions":{"Order":{"properties":{"count":{}}}}}`
	at, _ := url.Parse("http://example.com/x/api.json")
	inYAML := func(doc string) string {
		var v any
		if err := json.Unmarshal([]byte(doc), &v); err != nil {
			t.Fatal(err)
		}
		b, _ := yaml.Marshal(v)
		return "# our API\n" + string(b)
	}
	want := []string{"GET /v2/pets/1  page,sort", "POST /v1/login  ", "POST /v1/login  user", "POST /v1/login json count", "POST /v2/pets/1  page", "POST /v2/pets/1 json friends,name,owner"}
	for _, docs := range [][]string{{v3, v2}, {inYAML(v3), inYAML(v2)}} {
		var got []string
		for _, doc := range docs {
			leads, _ := read(&Answer{URL: at, Status: 200, Body: []byte(doc)})
			for _, l := range leads {
				if u := resolve(at, l); u != nil && u.Host == "example.com" {
					got = append(got, l.Method+" "+u.Path+" "+l.In+" "+strings.Join(l.Params, ","))
				}
			}
		}
		sort.Strings(got)
		if !slices.Equal(got, want) {
			t.Errorf("got  %q\nwant %q", got, want)
		}
	}
}

// A refusal with a number of its own, that is at times a word, is the same
// refusal for every address.
func TestRefusalsWithANumber(t *testing.T) {
	got, rules, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/" {
			for i := range 26 {
				fmt.Fprintf(w, "<a href='/api/%s'>x</a>", strings.Repeat(string(rune('a'+i)), 4))
			}
			return
		}
		id := "4f3a9c"
		if rand.IntN(3) == 0 {
			id = letters(6)
		}
		w.WriteHeader(401)
		if q.URL.Path == "/api/cccc" {
			fmt.Fprintf(w, `{"error":"a key of an owner is wanted","path":"%s","id":"%s"}`, q.URL.Path, id)
			return
		}
		fmt.Fprintf(w, `{"error":"unauthorized","path":"%s","id":"%s"}`, q.URL.Path, id)
	}), nil)
	if want := []string{"/", "/api/cccc"}; !slices.Equal(got["route"], want) {
		t.Errorf("%v, not %v: %v", got["route"], want, rules)
	}
}

// Neither a site without end nor one with large pages fills the memory.
func TestWhatARunHolds(t *testing.T) {
	r := &Run{}
	r.cond = sync.NewCond(&r.mu)
	r.groups, r.rules, r.seen, r.beside = map[string]*group{}, map[string]*Tally{}, map[uint64]bool{}, map[string]*sibling{}
	for i := range 3 * room {
		u, _ := url.Parse(fmt.Sprintf("http://example.com/a/b/c/%s", letters(8)))
		r.push(ask{u: u, rule: "link"})
		if g := r.order[len(r.order)-1]; i%2 == 0 && len(g.asks) > 0 {
			r.take(g)
		}
	}
	if r.waiting > room || len(r.order) > 2*room+10_000 || r.rules["link"].Left == 0 {
		t.Errorf("%d wait, %d groups, %d left", r.waiting, len(r.order), r.rules["link"].Left)
	}
	for i := range 40 {
		body := []byte(strings.Repeat("x", i+2))
		for range 40_000 {
			body = append(body, ' ')
			body = append(body, letters(5)...)
		}
		s := &sibling{a: &Answer{Body: body}, b: &Answer{Body: body}}
		r.beside[fmt.Sprint(i)] = s
		r.keep(fmt.Sprint(i), s)
	}
	if n := len(r.beside); r.words > wordsKept || n < 5 || n > 20 || r.beside["39"] == nil {
		t.Errorf("%d words of %d answers are held", r.words, n)
	}
}

// The parameters a link names are told when its address is there.
func TestParametersOfAnAddressThatIsNotThere(t *testing.T) {
	got, _, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/list?sort=up">x</a><script>get("/gone.php?id=" + 1); get("/list?page=2")</script><form action="/send" method="post"><input name="note"></form>`)
		case "/list":
			fmt.Fprint(w, "the list ", q.URL.RawQuery)
		default:
			w.WriteHeader(404)
		}
	}), nil)
	if want := []string{"/list", "/list", "/send"}; !slices.Equal(got["param"], want) {
		t.Errorf("%v, not %v", got["param"], want)
	}
}

// A known hole is told when it shows twice and only where it belongs.
func TestProbes(t *testing.T) {
	var raw atomic.Value
	page := func(w http.ResponseWriter, q *http.Request) {
		switch {
		case strings.HasPrefix(q.RequestURI, "/cgi-bin/.%2e/"):
			raw.Store(q.RequestURI)
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash")
		case q.URL.Path == "/":
			fmt.Fprint(w, "hello")
		default:
			w.WriteHeader(404)
		}
	}
	probes := []*prints.Probe{}
	for _, p := range prints.Probes() {
		if p.ID == "CVE-2021-41773" || len(probes) < 30 && !p.Post {
			probes = append(probes, p)
		}
	}
	find := func(h http.HandlerFunc) (out []Fact) {
		s := httptest.NewServer(h)
		defer s.Close()
		u, _ := url.Parse(s.URL + "/")
		var b bytes.Buffer
		r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Probes: probes, In: func(x *url.URL) bool { return x.Host == u.Host }}
		r.Do(context.Background(), u)
		for d := json.NewDecoder(&b); ; {
			var f Fact
			if d.Decode(&f) != nil {
				return out
			}
			if f.Kind == "hole" {
				out = append(out, f)
			}
		}
	}
	got := find(page)
	t.Logf("%+v, sent %v", got, raw.Load())
	if len(got) == 0 || got[0].CVE == nil || got[0].Anywhere || !strings.Contains(got[0].Check, "--path-as-is") {
		t.Errorf("%+v", got)
	}
	if got = find(func(w http.ResponseWriter, q *http.Request) {
		fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash ", q.RequestURI)
	}); len(got) > 0 {
		t.Errorf("%d holes of a server that says so to all", len(got))
	}
	got = find(func(w http.ResponseWriter, q *http.Request) {
		if strings.Contains(q.RequestURI, "/.%2e/") {
			fmt.Fprint(w, "root:x:0:0:root:/root:/bin/bash")
		} else {
			w.WriteHeader(404)
		}
	})
	if len(got) == 0 || len(got) > 5 {
		t.Errorf("%d holes of a server with a way out of every directory", len(got))
	}
	for _, f := range got {
		if !f.Anywhere || f.CVE != nil {
			t.Errorf("%+v", f)
		}
	}
}

func TestExact(t *testing.T) {
	base, _ := url.Parse("http://example.com/")
	for in, want := range map[string]string{
		"/a/..%2f..%2fetc":        "/a/..%2f..%2fetc",
		"/a/../../etc/passwd":     "/a/../../etc/passwd",
		"/%%32%65/x?a=<b> c":      "/%%32%65/x?a=%3Cb%3E%20c",
		"/a<b>%2f":                "/a%3Cb%3E%2f",
		"/x;y=1/%c0%ae/?q=a#gone": "/x;y=1/%c0%ae/?q=a",
	} {
		if got := exact(base, in).RequestURI(); got != want {
			t.Errorf("%s is sent as %s, not %s", in, got, want)
		}
	}
	if got := exact(base, "//etc/passwd").RequestURI(); got != "http://example.com//etc/passwd" {
		t.Error(got)
	}
}

// A name that is only heard beside another is told with it.
func TestListenBesideAnotherName(t *testing.T) {
	got := listening(t, func(w http.ResponseWriter, q *http.Request) {
		switch v := q.URL.Query(); {
		case q.URL.Path != "/":
			w.WriteHeader(404)
		case v.Get("page") == "":
			fmt.Fprint(w, `<title>start</title><a href="/?page=list">list</a>`)
		case v.Get("debug") != "":
			fmt.Fprint(w, "<title>list</title> with a trace of all that was done")
		default:
			fmt.Fprint(w, "<title>list</title> of things")
		}
	}, "debug")
	if !strings.Contains(got, `/?page=list","method":"GET","params":["debug"]`) {
		t.Error(got)
	}
}

// listening is what a run with these names writes.
func listening(t *testing.T, h http.HandlerFunc, names ...string) string {
	t.Helper()
	s := httptest.NewServer(h)
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: append(madeUpNames(300), names...), In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	return b.String()
}

// A page may hold what looks like the question, asked or not.
func TestListenToAPageWithPairsOfItsOwn(t *testing.T) {
	got := listening(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprint(w, `<meta name="viewport" content="width=device-width, initial-scale=1"><a href="/?1">a</a><a href="/?17364">b</a>`)
	}, "scale", "le", "e")
	if strings.Contains(got, `"param"`) {
		t.Error(got)
	}
}

// On a page that is never the same twice a name is still heard, and no other of
// thousands.
func TestListenToAPageThatChanges(t *testing.T) {
	said := make([]string, 400)
	for i := range said {
		said[i] = letters(6)
	}
	names := []string{"debug"}
	for range 3000 {
		names = append(names, letters(5))
	}
	more := 0
	for range 3 {
		got := listening(t, func(w http.ResponseWriter, q *http.Request) {
			if q.URL.Path != "/" {
				w.WriteHeader(404)
				return
			}
			fmt.Fprint(w, "<title>quote of the day</title>")
			for range rand.IntN(4) * rand.IntN(4) {
				fmt.Fprint(w, " ", said[rand.IntN(len(said))])
			}
			if q.URL.Query().Has("debug") {
				for i := range 60 {
					fmt.Fprint(w, " trace", said[i])
				}
			}
		}, names...)
		n := strings.Count(got, `"param"`)
		if more += n - 1; !strings.Contains(got, `["debug"]`) || more > 1 { // one in 9,000 fits by chance now and then
			t.Fatalf("%d names, not debug alone:\n%s", n, got)
		}
	}
}

// A server may refuse a long address the way a page refuses a wrong question.
func TestListenWhereLongAddressesAreRefused(t *testing.T) {
	for _, usual := range []int{200, 400} {
		got := listening(t, func(w http.ResponseWriter, q *http.Request) {
			switch {
			case len(q.RequestURI) > 1500:
				w.WriteHeader(400)
				fmt.Fprint(w, "<h1>Bad Request</h1> the request line is too large, more than the limit of this server")
			case q.URL.Path != "/":
				w.WriteHeader(404)
			default:
				w.WriteHeader(usual)
				fmt.Fprint(w, "<title>report</title> say what the report is about ", q.URL.Query().Get("subject"))
			}
		}, append([]string{"subject"}, madeUpNames(300)...)...) // in a full set of names
		if strings.Count(got, `"param"`) != 1 || !strings.Contains(got, `["subject"]`) {
			t.Errorf("%d: %s", usual, got)
		}
	}
}

// Some servers write a new session into each link; and one login page may
// stand at every depth.
func TestSessionsInLinks(t *testing.T) {
	got, _, asked := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p, _, _ := strings.Cut(q.URL.Path, ";")
		switch id := ";jsessionid=" + strings.ToUpper(letters(32)); {
		case p == "/":
			fmt.Fprintf(w, `<a href="/shop/index.jsp%s">shop</a>`, id)
		case strings.HasPrefix(p, "/shop/"):
			fmt.Fprintf(w, `<title>Sign in</title><form method="post" action="and/check%s"><input name="user"></form><a href="and/index.jsp%s?again=1">again</a>`, id, id)
		default:
			w.WriteHeader(404)
		}
	}), []string{"admin", "shop"})
	for _, l := range got {
		for _, u := range l {
			if strings.Contains(u, "jsessionid") {
				t.Fatalf("a session is part of %s", u)
			}
		}
	}
	if asked > 150 {
		t.Errorf("%d requests for a site of two pages: %v", asked, got)
	}
}

// A factory password is one only where nobody's does not open the door as
// well, and a wait shows something only where the same without it is quick.
func TestProbeControls(t *testing.T) {
	var probes []*prints.Probe
	for _, p := range prints.Probes() {
		if p.ID == "CVE-2020-11530" || p.ID == "activemq-default-login" {
			probes = append(probes, p)
		}
	}
	if len(probes) != 2 {
		t.Fatalf("%d probes", len(probes))
	}
	holes := func(door func(user, pass string) bool, wait func(query string) time.Duration) (out []string) {
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			user, pass, _ := q.BasicAuth()
			switch {
			case q.URL.Path == "/":
				fmt.Fprint(w, "hello")
			case q.URL.Path == "/admin/" && door(user, pass):
				fmt.Fprint(w, "Welcome to the Apache ActiveMQ Console of <b>x</b><h2>Broker</h2>")
			case q.URL.Path == "/wp-content/plugins/chopslider/get_script/index.php":
				time.Sleep(wait(q.URL.RawQuery))
				w.Header().Set("Content-Type", "application/javascript")
				fmt.Fprint(w, "$(document).ready(function()")
			default:
				w.WriteHeader(404)
			}
		}))
		defer s.Close()
		u, _ := url.Parse(s.URL + "/")
		var b bytes.Buffer
		r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Probes: probes, In: func(x *url.URL) bool { return x.Host == u.Host }}
		r.Do(context.Background(), u)
		for d := json.NewDecoder(&b); ; {
			var f Fact
			if d.Decode(&f) != nil {
				slices.Sort(out)
				return out
			}
			if f.Kind == "hole" {
				out = append(out, f.Rule)
			}
		}
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		got := holes(func(user, pass string) bool { return user == "admin" && pass == "admin" }, func(q string) time.Duration {
			if strings.Contains(q, "SLEEP(6)") {
				return 6 * time.Second
			}
			return 0
		})
		if want := []string{"CVE-2020-11530", "activemq-default-login"}; !slices.Equal(got, want) {
			t.Errorf("%v, not %v", got, want)
		}
	})
	wg.Go(func() {
		if got := holes(func(string, string) bool { return true }, func(string) time.Duration { return 6100 * time.Millisecond }); len(got) > 0 {
			t.Errorf("%v of a server that is slow and lets anybody in", got)
		}
	})
	wg.Wait()
}

// Many servers refuse a request line with < in it, wherever it leads.
func TestOddAddresses(t *testing.T) {
	got, _, _ := facts(t, http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case strings.ContainsAny(q.RequestURI, "<>\"{}|^` "):
			w.WriteHeader(400)
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/find?q=a <b>">x</a>`)
		case q.URL.Path == "/find" && q.URL.Query().Get("q") == "a <b>":
			fmt.Fprint(w, "found")
		default:
			w.WriteHeader(404)
		}
	}), []string{"/login.do?title=<style><b>x</b></style>"})
	if want := []string{"/", "/find"}; len(got["route"]) != 2 {
		t.Errorf("%v, not %v", got["route"], want)
	}
}

// Listening takes many requests an ask, so a page that may take a name waits
// for the likely addresses, and one that gave some goes first.
func TestScoreCountsRequests(t *testing.T) {
	u, _ := url.Parse("http://example.com/")
	listen, word := &group{rule: "listen more", asks: make([]ask, 9)}, &group{rule: "word", dir: u, names: []string{"a"}}
	r := &Run{rules: map[string]*Tally{"listen more": {}, "word": {}}}
	if l, w := r.score(listen), r.score(word); l >= w {
		t.Errorf("before anything is known: %f and %f", l, w)
	}
	r.rules["listen more"] = &Tally{Asked: 60, Paid: 30, Sent: 10 * 200, done: 10} // fifty are on their way
	listen.asked, listen.paid = 60, 30
	r.rules["word"] = &Tally{Asked: 4000, Sent: 4000, done: 4000}
	word.asked = 4000
	if l, w := r.score(listen), r.score(word); l <= w {
		t.Errorf("a rule that pays: %f and %f", l, w)
	}
	listen.paid, r.rules["listen more"].Paid = 0, 0
	r.rules["word"], word.asked = &Tally{}, 0
	if l, w := r.score(listen), r.score(word); l >= w {
		t.Errorf("a rule that does not: %f and %f", l, w)
	}
}

// What the time did not reach is left, not asked.
func TestTimeOver(t *testing.T) {
	var asked atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		time.Sleep(2 * time.Millisecond)
		if q.URL.Path != "/" {
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	names := make([]string, 300_000)
	for i := range names {
		names[i] = "n" + strconv.Itoa(i)
	}
	ctx, stop := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer stop()
	c := NewClient(16, 0, http.Header{})
	r := &Run{Client: c, Sink: NewSink(io.Discard), Threads: 16, Guesses: map[string][]string{"word": names}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	w := r.Do(ctx, u)["word"]
	if n := int(asked.Load()); w.Asked > n || c.Asked > n+16 {
		t.Errorf("%d requests came, %d names and %d requests are told as asked", n, w.Asked, c.Asked)
	}
	if w.Asked+w.Left != len(names) {
		t.Errorf("%d asked and %d left of %d", w.Asked, w.Left, len(names))
	}
}

// A target that is dead when the run starts has no usual answer: nothing was
// asked of it, and that is told.
func TestDeadFromTheStart(t *testing.T) {
	s := httptest.NewServer(http.NotFoundHandler())
	u, _ := url.Parse(s.URL + "/")
	s.Close()
	names := strings.Fields(strings.Repeat("w ", 200))
	for i := range names {
		names[i] += letters(8)
	}
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"word": names}, Threads: 4, Pause: time.Millisecond, In: func(*url.URL) bool { return true }}
	left := 0
	for _, n := range r.Do(context.Background(), u) {
		left += n.Left
	}
	if r.Stopped == "" || left < len(names) {
		t.Errorf("stopped %q, %d left", r.Stopped, left)
	}
}

// What never got an answer from a target that is well counts as not asked.
func TestNeverAnswered(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if strings.HasPrefix(q.URL.Path, "/mute") {
			panic(http.ErrAbortHandler)
		}
		if q.URL.Path != "/" {
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"word": {"mute1", "mute2", "other"}}, Threads: 4, Pause: time.Millisecond, In: func(*url.URL) bool { return true }}
	if got := r.Do(context.Background(), u); got["word"].Left != 2 || r.Stopped != "" {
		t.Errorf("%+v, stopped %q", got, r.Stopped)
	}
}

// Where a rate leaves few requests, names of parameters that pay well do not
// keep the common names at the root from being asked.
func TestCommonNamesHaveTheirShare(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/":
			for i := range 60 {
				fmt.Fprintf(w, `<a href="/shop%c%c">s</a>`, 'a'+i%26, 'a'+i/26)
			}
		case strings.HasPrefix(q.URL.Path, "/shop"):
			about := strings.Repeat(q.URL.Path[5:], 3) // each is a page of its own
			fmt.Fprintf(w, "<title>%s</title> you look for %s", about, html.EscapeString(q.URL.Query().Get("query")))
		case q.URL.Path == "/zlast":
			fmt.Fprint(w, "here it is")
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	words, names := make([]string, 1000), make([]string, 3000)
	for i := range words {
		words[i] = letters(9)
	}
	words[len(words)-1] = "zlast"
	for i := range names {
		names[i] = letters(8)
	}
	names[7] = "query"
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 400, http.Header{}), Sink: NewSink(&b), Guesses: map[string][]string{"word": words}, Names: names, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	got := r.Do(ctx, u)
	t.Logf("%+v", got)
	if got["word"].Left > 0 || !strings.Contains(b.String(), "/zlast") || got["listen"].Paid == 0 {
		t.Errorf("%d common names left, %d pages with parameters", got["word"].Left, got["listen"].Paid)
	}
}

func TestActs(t *testing.T) {
	for at, want := range map[string]bool{
		"/?action=stopall": true, "/index.html?action=restartall": true, "/index.html?processname=a&action=restart": true, "/admin/reboot": true, "/?do=delete&id=3": true, "/cache?op=clear_all": true, "/logout": true,
		"/?start=20": false, "/start": false, "/list?start=20&stop=40": false, "/docs/restarting": false, "/?action=refresh": false, "/shop?page=2": false, "/stopwords": false,
	} {
		u, _ := url.Parse("http://192.0.2.1" + at)
		if got := acts(u); got != want {
			t.Errorf("%s: %v", at, got)
		}
	}
}

// An address that makes the target do something is asked as a visitor asks it,
// and not once for each lot of names.
func TestListenNotWhereItActs(t *testing.T) {
	var stops atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Query().Get("action") == "stopall" {
			stops.Add(1)
		}
		if q.URL.Path != "/" {
			w.WriteHeader(404)
			return
		}
		fmt.Fprintf(w, `<a href="/?action=stopall">stop</a> you look for %s`, html.EscapeString(q.URL.Query().Get("query")))
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	names := make([]string, 2000)
	for i := range names {
		names[i] = letters(8)
	}
	names[7] = "query"
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Names: names, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	got := r.Do(context.Background(), u)
	if n := stops.Load(); n > 5 || got["listen"].Left == 0 || !strings.Contains(b.String(), `"query"`) {
		t.Errorf("stopped %d times, %+v", n, got)
	}
}

// Where pages are slow and what is not there is quick, the names go first:
// what counts is the time an ask takes, not the number of requests.
func TestSlowPagesWait(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/":
			for i := range 60 {
				fmt.Fprintf(w, `<a href="/shop%c%c">s</a>`, 'a'+i%26, 'a'+i/26)
			}
		case strings.HasPrefix(q.URL.Path, "/shop"):
			time.Sleep(60 * time.Millisecond)
			fmt.Fprintf(w, "<title>%s</title> you look for %s", strings.Repeat(q.URL.Path[5:], 3), html.EscapeString(q.URL.Query().Get("query")))
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	rare, names := make([]string, 3000), make([]string, 3000)
	for i := range rare {
		rare[i], names[i] = letters(9), letters(8)
	}
	names[7] = "query"
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Guesses: map[string][]string{"rare": rare}, Names: names, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	if got := r.Do(ctx, u); got["rare"].Left > 500 || got["listen"].Paid == 0 { // 2,995 when requests are what counts
		t.Errorf("%+v", got)
	}
}

// reads runs over a server and gives the paths of what it reports.
func reads(t *testing.T, r *Run, s *httptest.Server) (paths []string, rules map[string]Tally) {
	t.Helper()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r.Client, r.Sink, r.Threads, r.In = NewClient(8, 0, http.Header{}), NewSink(&b), 8, func(x *url.URL) bool { return x.Host == u.Host }
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	rules = r.Do(ctx, u)
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			return paths, rules
		}
		if f.Kind == "route" || f.Kind == "file" {
			paths = append(paths, strings.TrimPrefix(f.URL, s.URL))
		}
	}
}

// A page below /app/ is shown for any address there, and what it writes
// without a slash leads one deeper each time, till the address is too long.
func TestAddressesThatRepeat(t *testing.T) {
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		switch {
		case len(q.URL.Path) > 200:
			w.WriteHeader(431)
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/app/">the application</a>`)
		case strings.HasPrefix(q.URL.Path, "/app/"):
			fmt.Fprintf(w, `<title>%s</title> %s <a href="lib/tool/%s">more</a>`, letters(5), q.URL.Path, letters(6))
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	r := &Run{Guesses: map[string][]string{"word": {"admin", "test", "lib"}}}
	paths, rules := reads(t, r, s)
	for _, p := range paths {
		if strings.Count(p, "/lib/") > again {
			t.Errorf("reported %s", p)
		}
	}
	if n := asked.Load(); n > 3000 {
		t.Errorf("%d asked, %+v", n, rules)
	}
	t.Logf("%d asked, %d reported", asked.Load(), len(paths))
}

// An address that takes any number is one address, and one number that is
// there where others are not is one as well.
func TestNumbersAreOneAddress(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		name, chart := strings.CutPrefix(q.URL.Path, "/chart/")
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/chart/">charts</a> <a href="/year/">years</a>`)
		case chart && digits.MatchString(name):
			w.WriteHeader(401)
			fmt.Fprint(w, `{"message":"who are you"}`)
		case q.URL.Path == "/chart/", q.URL.Path == "/year/":
			fmt.Fprint(w, "a list of "+q.URL.Path)
		case q.URL.Path == "/year/2024":
			fmt.Fprint(w, "what happened then")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	paths, _ := reads(t, &Run{Guesses: map[string][]string{"word": {"2024", "1996", "23", "0", "7", "admin"}}}, s)
	n := 0
	for _, p := range paths {
		if digits.MatchString(strings.TrimPrefix(p, "/chart/")) {
			n++
		}
	}
	if n != 1 || !slices.Contains(paths, "/year/2024") {
		t.Error(paths)
	}
}

// What gives nothing is not asked to the end, but for the names at the root.
func TestStopsWhenNothingPays(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/" {
			for i := range 15000 {
				fmt.Fprintf(w, `<a href="/%s/%s%d">x</a>`, letters(8), letters(4), i)
			}
			return
		}
		time.Sleep(4 * time.Millisecond)
		http.NotFound(w, q)
	}))
	defer s.Close()
	words := make([]string, 2000)
	for i := range words {
		words[i] = letters(9)
	}
	begin, was := time.Now(), minute
	minute = 1
	defer func() { minute = was }()
	_, rules := reads(t, &Run{Full: time.Second, Guesses: map[string][]string{"word": words}}, s)
	if took := time.Since(begin); rules["word"].Left > 0 || rules["link"].Left == 0 || took > 15*time.Second {
		t.Errorf("%s %+v", took, rules)
	}
}

func BenchmarkReadScript(b *testing.B) {
	one := `class A{host=this.base+"/rest/admin";v(e){return this.http.get(this.host+"/version/"+e+"/x")}};t("some words here","a",'b',"c/d");`
	js := []byte(strings.Repeat(one, 20000))
	b.SetBytes(int64(len(js)))
	for b.Loop() {
		readScript(js)
	}
}

// A target that goes away for good may have been killed by what was asked.
func TestWhatWasAskedWhenItFell(t *testing.T) {
	var dead atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/boom" {
			dead.Store(true)
		}
		if dead.Load() {
			panic(http.ErrAbortHandler)
		}
		if q.URL.Path != "/" {
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	r := &Run{Guesses: map[string][]string{"word": append(strings.Fields(strings.Repeat("some ", 30)), "boom", "more", "words")}, Pause: time.Millisecond}
	reads(t, r, s)
	if len(r.Fell) != 1 || !slices.ContainsFunc(r.Fell[0], func(x string) bool { return strings.HasSuffix(x, "/boom") }) || r.Stopped == "" {
		t.Errorf("%v, stopped %q", r.Fell, r.Stopped)
	}
}

// Where an answer sends is read without the name asked for, and a short name
// is in the address of the server as well.
func TestGoesWithoutTheName(t *testing.T) {
	at := func(name, to string) string {
		u, _ := url.Parse("http://127.0.0.1:8080/board/" + name)
		return (&Answer{URL: u, Status: 308, Location: to}).goes()
	}
	usual := at("abcdefghijkl", "http://127.0.0.1:8080/board/abcdefghijkl/")
	for _, n := range []string{"t", "tt", "http", "127", "0", "8080", "p", "login"} {
		if got := at(n, "http://127.0.0.1:8080/board/"+n+"/"); got != usual {
			t.Errorf("%s: %q, usually %q", n, got, usual)
		}
	}
	if at("login", "http://127.0.0.1:8080/board/start") == usual {
		t.Error("another place is not told")
	}
	// A server may leave an odd character at the end out.
	if a, b := at("conf.php%21", "http://127.0.0.1:8080/board/conf.php"), at("abcdefghijkl.php%21", "http://127.0.0.1:8080/board/abcdefghijkl.php"); a != b {
		t.Errorf("%q, and a made-up name %q", a, b)
	}
}

// Any address below /say/ gives a greeting or a passage of a book, by chance.
// Where the two made-up names got the greeting, a passage is no page of its own.
func TestPagesByChance(t *testing.T) {
	book := make([]string, 120)
	for i := range book {
		book[i] = letters(6)
	}
	common := strings.Join(book[:20], " ")
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/":
			for range 12 {
				fmt.Fprintf(w, `<a href="/say/%s/a">s</a> `, letters(5))
			}
			fmt.Fprint(w, `<a href="/real">real</a>`)
		case q.URL.Path == "/real":
			fmt.Fprint(w, "a page of its own that is always so")
		case strings.HasPrefix(q.URL.Path, "/say/") && rand.IntN(2) == 0:
			fmt.Fprint(w, "good day")
		case strings.HasPrefix(q.URL.Path, "/say/"):
			fmt.Fprint(w, common)
			for _, i := range rand.Perm(100)[:40] {
				fmt.Fprint(w, " ", book[20+i])
			}
			fmt.Fprintf(w, " %s/%s", q.URL.Path, book[rand.IntN(120)])
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	paths, rules := reads(t, &Run{}, s)
	n := 0
	for _, p := range paths {
		if strings.HasPrefix(p, "/say/") {
			n++
		}
	}
	if n > 4 || !slices.Contains(paths, "/real") {
		t.Errorf("%d pages by chance, %+v", n, rules)
	}
	t.Logf("%d pages by chance", n)
}

// A list of 20,000 addresses, of which only the first are there. What they gave
// does not keep the rest alive.
func TestStopsWhenAListHasDriedUp(t *testing.T) {
	var list strings.Builder
	is := map[string]bool{}
	for i := range 20000 {
		n := "/" + letters(10)
		is[n] = i < 60
		fmt.Fprintf(&list, `<a href="%s">x</a>`, n)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/" {
			fmt.Fprint(w, list.String())
			return
		}
		time.Sleep(2 * time.Millisecond)
		if is[q.URL.Path] {
			fmt.Fprint(w, "one of the pages that are there")
			return
		}
		http.NotFound(w, q)
	}))
	defer s.Close()
	was := minute
	minute = 0.4
	defer func() { minute = was }()
	u, _ := url.Parse(s.URL + "/")
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&bytes.Buffer{}), Threads: 8, Full: 2500 * time.Millisecond, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	if l := rules["link"]; l.Paid < 50 || l.Left < 5000 {
		t.Errorf("%+v", rules)
	}
	t.Logf("%+v", rules["link"])
}

// The form of the last page has a name that is in no list, and the first page
// takes it too.
func TestListenToWhatFormsHave(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `the front <a href="/a">a</a>`)
		case "/a":
			fmt.Fprint(w, `the middle <a href="/b">b</a>`)
		case "/b":
			time.Sleep(50 * time.Millisecond)
			fmt.Fprint(w, `the end <form action="/b"><input name="zorkmid"></form>`)
		default:
			http.NotFound(w, q)
			return
		}
		if q.URL.Query().Has("zorkmid") {
			fmt.Fprint(w, " in gold")
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: madeUpNames(300), In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	for _, at := range []string{"/", "/a"} {
		if !strings.Contains(b.String(), `"kind":"param","url":"`+s.URL+at+`","method":"GET","params":["zorkmid"]`) {
			t.Errorf("not heard at %s", at)
		}
	}
}

// Any address below /say/ shows a passage of a book, long or short and another
// one each time, and among its words what looks like a path from there.
func TestPagesOfOtherWords(t *testing.T) {
	book, says := make([]string, 200), make([]string, 25)
	for i := range book {
		book[i] = letters(6)
	}
	for i := range says {
		for _, k := range rand.Perm(len(book))[:10+rand.IntN(90)] {
			says[i] += book[k] + " "
		}
		says[i] += book[rand.IntN(200)] + "/" + book[rand.IntN(200)]
	}
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/say/hello">say</a> <a href="/real">real</a>`)
		case q.URL.Path == "/real":
			fmt.Fprint(w, "a page of its own that is always so")
		case strings.HasPrefix(q.URL.Path, "/say/"):
			fmt.Fprint(w, says[rand.IntN(len(says))])
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	paths, rules := reads(t, &Run{Guesses: map[string][]string{"word": {"admin", "test", "lib", "user"}}}, s)
	if len(paths) > 12 || asked.Load() > 400 || !slices.Contains(paths, "/real") {
		t.Errorf("%d reported after %d asked, %+v", len(paths), asked.Load(), rules)
	}
	t.Logf("%d reported after %d asked", len(paths), asked.Load())
}

// Forty pages take one name. The first of them get all the names; when these
// give no other one, the rest get the names that were heard, and it is heard
// at each.
func TestListenShort(t *testing.T) {
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		if q.URL.Path == "/" {
			for i := range 40 {
				fmt.Fprintf(w, `<a href="/shop%c%c">s</a>`, 'a'+i%26, 'a'+i/26)
			}
			return
		}
		if !strings.HasPrefix(q.URL.Path, "/shop") {
			http.NotFound(w, q)
			return
		}
		time.Sleep(5 * time.Millisecond)
		fmt.Fprint(w, "<title>", q.URL.Path, "</title> words of ", strings.Repeat(q.URL.Path[5:]+" ", 3))
		if q.URL.Query().Has("lang") {
			fmt.Fprint(w, " in another tongue")
		}
	}))
	defer s.Close()
	names := make([]string, 6000)
	for i := range names {
		names[i] = letters(8)
	}
	names[70] = "lang"
	u, _ := url.Parse(s.URL + "/")
	c, page := NewClient(8, 0, http.Header{}), *u
	page.Path = "/shopaa"
	var wg sync.WaitGroup
	begin := time.Now()
	for range 8 {
		wg.Go(func() {
			for range 20 {
				c.Get(context.Background(), &page).words()
			}
		})
	}
	wg.Wait()
	was := minute
	minute = 90 * time.Since(begin).Seconds() / 20 // a minute of a machine as fast as this one
	defer func() { minute = was }()
	asked.Store(0)
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: names, Full: 300 * time.Millisecond, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	at := map[string]bool{}
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			break
		}
		if f.Kind == "param" && slices.Equal(f.Params, []string{"lang"}) {
			at[strings.TrimPrefix(f.URL, s.URL)] = true
		}
	}
	if len(at) < 40 || asked.Load() > 2400 {
		t.Errorf("heard at %d pages with %d requests, %+v", len(at), asked.Load(), rules)
	}
	t.Logf("heard at %d pages with %d requests, %+v", len(at), asked.Load(), rules)
}

// One address takes the target down for a while. It is found out and not asked
// again and again, and nothing else is lost, not even the name a page was asked
// for at that moment.
func TestWhatTakesItDown(t *testing.T) {
	var said string
	for range 3 { // on a machine that is busy the target may be down for longer than it says
		if said = takenDown(); said == "" {
			return
		}
	}
	t.Error(said)
}

func takenDown() string {
	var until, booms atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		up := time.Now().UnixNano() >= until.Load() // the transport asks again by itself, of a server that is down
		if up && q.URL.Path == "/boom" {
			booms.Add(1)
			until.Store(time.Now().Add(100 * time.Millisecond).UnixNano())
		}
		if !up || q.URL.Path == "/boom" {
			panic(http.ErrAbortHandler)
		}
		time.Sleep(2 * time.Millisecond)
		switch {
		case q.URL.Path == "/":
			for i := range 40 {
				fmt.Fprintf(w, `<a href="/page%c%c">p</a>`, 'a'+i%26, 'a'+i/26)
				if i == 20 {
					fmt.Fprint(w, `<a href="/boom">b</a>`)
				}
			}
		case strings.HasPrefix(q.URL.Path, "/page"):
			fmt.Fprint(w, "the page ", q.URL.Path)
			if q.URL.Query().Has("lang") {
				fmt.Fprint(w, " in another tongue")
			}
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(16, 0, http.Header{}), Sink: NewSink(&b), Threads: 16, Pause: 20 * time.Millisecond, Names: append(madeUpNames(600), "lang"), In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	pages, params := strings.Count(b.String(), `"kind":"route"`), strings.Count(b.String(), `"params":["lang"]`)
	if booms.Load() > 3 || len(r.Deadly) != 1 || !strings.HasSuffix(r.Deadly[0], "/boom") || pages != 41 || params != 40 || r.Stopped != "" {
		return fmt.Sprintf("asked %d times, %v, %d pages, %d with the name, stopped %q, %+v", booms.Load(), r.Deadly, pages, params, r.Stopped, rules)
	}
	return ""
}

// One page takes long for every answer and has nothing to tell. The run does
// not wait for it when all else is done.
func TestEndsWhenNothingNewComes(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/slow">s</a> <a href="/quick">q</a>`)
		case "/slow":
			select {
			case <-time.After(400 * time.Millisecond):
			case <-q.Context().Done():
			}
			fmt.Fprint(w, "a page that takes long")
		case "/quick":
			fmt.Fprint(w, "a page that does not")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	was := minute
	minute = 1
	defer func() { minute = was }()
	begin := time.Now()
	paths, rules := reads(t, &Run{Names: madeUpNames(8000), Full: 500 * time.Millisecond}, s)
	if took := time.Since(begin); took > 5*time.Second || len(paths) != 3 {
		t.Errorf("%v, %v, %+v", took, paths, rules)
	}
}

// Every page below /tale/ names three others that lie deeper, and these are
// there, each with a page of its own.
func TestWordsLeadDeeperWithoutEnd(t *testing.T) {
	name := func() string {
		for {
			n, sum := letters(8), 0
			for _, c := range n {
				sum += int(c)
			}
			if sum%50 == 0 {
				return n
			}
		}
	}
	is := func(n string) bool {
		sum := 0
		for _, c := range n {
			sum += int(c)
		}
		return sum%50 == 0
	}
	first := name()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p := strings.TrimSuffix(q.URL.Path, "/")
		switch {
		case p == "":
			fmt.Fprintf(w, `<a href="/tale/%s">t</a>`, first)
		case strings.HasPrefix(p, "/tale/") && is(path.Base(p)):
			fmt.Fprintf(w, "of %s: see %s/%s, %s/%s and %s/%s", path.Base(p), p, name(), p, name(), p, name())
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	ctx, stop := context.WithTimeout(context.Background(), 3*time.Second)
	defer stop()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(ctx, u)
	if n := strings.Count(b.String(), `"kind":"route"`); n < 4 || n > 400 {
		t.Errorf("%d pages, %+v", n, rules)
	}
}

// Ten pages take the same twenty names. Each is found once at each page: what
// is known there is not found again in the whole list.
func TestListenOnceForEachName(t *testing.T) {
	names := make([]string, 5000)
	for i := range names {
		names[i] = letters(8)
	}
	takes := names[3000:3020]
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		if q.URL.Path == "/" {
			for i := range 10 {
				fmt.Fprintf(w, `<a href="/shop%c">s</a>`, 'a'+i)
			}
			return
		}
		if !strings.HasPrefix(q.URL.Path, "/shop") {
			http.NotFound(w, q)
			return
		}
		fmt.Fprint(w, "words of ", q.URL.Path[5:], " and so on ", strings.Repeat(q.URL.Path[5:]+q.URL.Path[5:], 3))
		for i, n := range takes {
			if q.URL.Query().Has(n) {
				fmt.Fprintf(w, " part%c%c", 'a'+i, 'a'+i)
			}
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(2, 0, http.Header{}), Sink: NewSink(&b), Threads: 2, Names: names, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	n := strings.Count(b.String(), `"kind":"param"`)
	t.Logf("%d names heard, %d asked", n, asked.Load())
	if n != 200 || asked.Load() > 3200 {
		t.Errorf("%+v", rules)
	}
}

// Two forms that ask for a page, one of which is gone, and one that sends to an
// address which only takes that.
func TestFormsOfPagesThatAreGone(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<form action="/find"><input name="words"></form><form action="/gone"><input name="old"></form><form action="/save" method="post"><input name="text"></form>`)
		case "/find":
			fmt.Fprint(w, "what was found")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	for n, want := range map[string]bool{"words": true, "old": false, "text": true} {
		if strings.Contains(b.String(), `"params":["`+n+`"]`) != want {
			t.Errorf("%s: not %v", n, want)
		}
	}
}

// The description of an API lies beside the files of the pages about it, and
// no page has a link to it.
func TestDescriptionInADirectory(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<link href="/files/main.css"> a page`)
		case "/files/main.css":
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprint(w, "body { margin: 0 }")
		case "/files/openapi.yaml":
			fmt.Fprint(w, "openapi: 3.0.1\npaths:\n  /v1/orders/{id}/parts:\n    get:\n      summary: x\n")
		case "/v1/orders/1/parts":
			fmt.Fprint(w, "[]")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	paths, rules := reads(t, &Run{Guesses: map[string][]string{"known": {"robots.txt"}, "word": {"about"}}}, s)
	if !slices.Contains(paths, "/v1/orders/1/parts") {
		t.Errorf("%v, %+v", paths, rules)
	}
}

// An application that ends for good when it is asked for many names at once.
// What the short list finds in its directories is found before that, and the
// run waits for it once, not once more for each page.
func TestWordsBeforeListening(t *testing.T) {
	var gone atomic.Bool
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if gone.Load() || strings.Count(q.URL.RawQuery, "&") > 20 {
			gone.Store(true)
			panic(http.ErrAbortHandler)
		}
		switch p := q.URL.Path; {
		case p == "/":
			fmt.Fprint(w, `<a href="/shop/list">s</a> <a href="/post/list">p</a> <a href="/user/list">u</a>`)
		case len(p) > 6 && strings.Contains("/shop/ /post/ /user/", p[:6]) && (p[6:] == "list" || p[6:] == "orders"):
			fmt.Fprint(w, "words of ", p)
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	words := append(madeUpNames(3000), "orders")
	ctx, stop := context.WithTimeout(context.Background(), 20*time.Second)
	defer stop()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 2, Pause: 5 * time.Millisecond, Names: madeUpNames(2000), Guesses: map[string][]string{"word": words}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	begin := time.Now()
	rules := r.Do(ctx, u)
	if took := time.Since(begin); r.Stopped == "" || took > 10*time.Second { // it waits for 1.5 s; without an end it took 20
		t.Errorf("%v, %q", took, r.Stopped)
	}
	if n := strings.Count(b.String(), "/orders\""); n != 3 {
		t.Errorf("%d of 3, %+v", n, rules)
	}
}

// In the directories of a server any name gets a page. In some the first few
// asks get another answer than all that follow. The page has other words each
// time.
func TestAnyNameGetsAPage(t *testing.T) {
	var mu sync.Mutex
	asks := map[string]int{}
	some := make([]string, 14)
	for i := range some {
		some[i] = letters(6)
	}
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		p := q.URL.Path
		dir, name := path.Split(p)
		mu.Lock()
		asks[dir]++
		n := asks[dir]
		mu.Unlock()
		switch {
		case p == "/":
			for i := range 20 {
				fmt.Fprintf(w, `<a href="/late%c/index">l</a> <a href="/word%c/index">w</a> `, 'a'+i, 'a'+i)
			}
		case strings.HasPrefix(p, "/late") && name == "index", strings.HasPrefix(p, "/word") && name == "index":
			fmt.Fprint(w, "this is where it all begins, for ", dir)
		case strings.HasPrefix(p, "/late") && n < 12:
			w.WriteHeader(http.StatusNotFound)
		case dir != "/" && (strings.HasPrefix(p, "/late") || strings.HasPrefix(p, "/word")):
			fmt.Fprint(w, "welcome to our site, have a look around, there is much to see and more to come every day of the week")
			for _, x := range some {
				if rand.IntN(4) == 0 {
					fmt.Fprint(w, " ", x)
				}
			}
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	paths, _ := reads(t, &Run{Guesses: map[string][]string{"word": madeUpNames(300)}}, s)
	there, late, word := 0, 0, 0
	for _, p := range paths {
		switch {
		case strings.HasSuffix(p, "/index"):
			there++
		case strings.HasPrefix(p, "/late") && len(p) > 7:
			late++
		case strings.HasPrefix(p, "/word") && len(p) > 7:
			word++
		}
	}
	t.Logf("%d of 40 pages; false: %d where the first asks got another answer, %d where words change", there, late, word)
	if there != 40 || late > 10 || word > 10 {
		t.Error("too many false pages, or some that are there were not found")
	}
}

// A hundred pages take some of fifty names, a few of which most pages take, as
// the pages of one application do. Every other page has other words each time.
func TestListenToWhatManyPagesTake(t *testing.T) {
	names := madeUpNames(8000)
	share := map[string]float64{}
	for i := range 50 {
		share[names[150*i+70]] = 0.9 / float64(i+1)
	}
	takes := func(page, name string) bool {
		h := sha256.Sum256([]byte(page + " " + name))
		return float64(h[0])/256 < share[name]
	}
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		p := q.URL.Path
		if p == "/" {
			for i := range 100 {
				fmt.Fprintf(w, `<a href="/shop%c%c">s</a> `, 'a'+i/10, 'a'+i%10)
			}
			return
		}
		if !strings.HasPrefix(p, "/shop") {
			http.NotFound(w, q)
			return
		}
		fmt.Fprint(w, "words of ", p[5:], " and so on ", strings.Repeat(p[5:]+p[5:], 3))
		for n := range q.URL.Query() {
			if takes(p, n) {
				fmt.Fprint(w, " part", n, " is what it brings here every time")
			}
		}
		if p[6]%2 == 0 {
			fmt.Fprint(w, " ", letters(6))
		}
	}))
	defer s.Close()
	all := 0
	for i := range 100 {
		for n := range share {
			if takes(fmt.Sprintf("/shop%c%c", 'a'+i/10, 'a'+i%10), n) {
				all++
			}
		}
	}
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: names, In: func(x *url.URL) bool { return x.Host == u.Host }}
	rules := r.Do(context.Background(), u)
	n := strings.Count(b.String(), `"kind":"param"`)
	each := float64(r.Listening["halves"]+r.Listening["one name"]) / float64(n)
	t.Logf("%d of %d heard, %d asked, %.1f for each that was heard, %v", n, all, asked.Load(), each, r.Listening)
	if n < all*95/100 || n > all+5 || each > 20 { // it was 23 when the names that many take went with all others
		t.Errorf("%+v", rules)
	}
}

// Forms that send a body, one to an address that takes it and one to an address
// that is gone. Where a body may be sent that is tried.
func TestFormsThatSendToWhatIsGone(t *testing.T) {
	gone := true
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<form action="/save" method="post"><input name="text"></form><form action="/gone" method="post"><input name="old"></form>`)
		case q.URL.Path == "/save" && q.Method == "POST":
			fmt.Fprint(w, "it is saved")
		case q.Method == "POST" && !gone:
			fmt.Fprint(w, "this is over ", letters(8), letters(8), " ", letters(8), " ", letters(8), " ", letters(8))
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	for i, post := range []bool{false, true, true} {
		gone = i < 2 // then any address gets a page that is never the same
		var b bytes.Buffer
		r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Post: post, In: func(x *url.URL) bool { return x.Host == u.Host }}
		r.Do(context.Background(), u)
		if strings.Count(b.String(), `"params":["text"]`) != 1 || strings.Contains(b.String(), `"params":["old"]`) == post {
			t.Errorf("post %v: %s", post, b.String())
		}
	}
}

// Pages that refuse any name they do not know, with hundreds of words in them
// that are no names. What they take is far up in the list.
func TestStrictPagesGoByTheList(t *testing.T) {
	names := madeUpNames(3000)
	words := make([]string, 400)
	for i := range words {
		words[i] = letters(7)
	}
	var asked, last atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		n := asked.Add(1)
		p := q.URL.Path
		if p == "/" {
			for i := range 5 {
				fmt.Fprintf(w, `<a href="/shop%c">s</a> `, 'a'+i)
			}
			return
		}
		if len(p) != 6 || !strings.HasPrefix(p, "/shop") {
			http.NotFound(w, q)
			return
		}
		takes := names[100+10*int(p[5]-'a')]
		for x := range q.URL.Query() {
			if x != takes {
				http.Redirect(w, q, "/", http.StatusFound)
				return
			}
			last.Store(n)
		}
		fmt.Fprint(w, "words of ", p[5:], " <script>")
		for _, x := range words {
			fmt.Fprintf(w, "var %s = 1;", x)
		}
		fmt.Fprint(w, "</script>")
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&b), Threads: 4, Names: names, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	n := strings.Count(b.String(), `"kind":"param"`)
	t.Logf("%d of 5 heard, the last after %d of %d asked", n, last.Load(), asked.Load())
	if n != 5 || last.Load() > 9000 { // it was 11,000 and more
		t.Error("the words of the pages went before the list")
	}
}

// The words in the directories are asked to the end when that takes little
// time, however little they give.
func TestWordsInDirectoriesToTheEnd(t *testing.T) {
	r := &Run{Full: full, rules: map[string]*Tally{"word in directory": {Asked: 80_000, done: 80_000, dry: 80_000, Seconds: 80}}, floor: 1, spent: 100, sent: 100_000}
	u, _ := url.Parse("http://example.com/a/")
	g := &group{rule: "word in directory", dir: u, names: []string{"a", "b"}}
	if r.score(g) >= 0 {
		t.Error("it is asked though it takes long")
	}
	if r.near = true; r.score(g) < 0 {
		t.Error("it is not asked")
	}
}

// Strict pages of which a few take many names, anywhere in the list, and most
// take none: what is found at a page says where to go on.
func TestStrictPagesThatTakeMany(t *testing.T) {
	const pages, some, each = 40, 6, 20
	names := Names()
	takes := make([]map[string]bool, pages)
	for i := range takes {
		if takes[i] = map[string]bool{}; i%(pages/some) == 0 {
			for len(takes[i]) < each {
				takes[i][names[int(100*(math.Pow(float64(len(names))/100, rand.Float64())-1))]] = true
			}
		}
	}
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		time.Sleep(time.Millisecond)
		if q.URL.Path == "/" {
			for i := range pages {
				fmt.Fprintf(w, `<a href="/list%s">s</a> `, strings.Repeat(string(rune('a'+i%26)), 1+i/26))
			}
			return
		}
		for i := range pages {
			if q.URL.Path != "/list"+strings.Repeat(string(rune('a'+i%26)), 1+i/26) {
				continue
			}
			for x := range q.URL.Query() {
				if !takes[i][x] {
					http.Redirect(w, q, "/", http.StatusFound)
					return
				}
			}
			to := (i + 1 + i%7) % pages // no two lead to the same
			fmt.Fprintf(w, `the things of %s and <a href="/list%s">what</a> they are`, q.URL.Path[5:], strings.Repeat(string(rune('a'+to%26)), 1+to/26))
			return
		}
		http.NotFound(w, q)
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: names, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() {
		for asked.Load() < 20_000 && ctx.Err() == nil {
			time.Sleep(time.Millisecond)
		}
		stop()
	}()
	r.Do(ctx, u)
	n := strings.Count(b.String(), `"kind":"param"`)
	if n < 35 { // it was 0 to 55, 26 on average, and is 50 to 84
		t.Errorf("%d of %d heard, %d asked", n, 7*each, asked.Load())
	}
}

// A server that breaks: from then on any name in a directory gets an error,
// which is not what made-up names got before.
func TestWhatFailsForAnyName(t *testing.T) {
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/shop/a">a</a> <a href="/shop/b">b</a>`)
		case strings.HasPrefix(q.URL.Path, "/shop/") && asked.Add(1) > 40:
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, "no more room, this is error ", letters(9))
		case q.URL.Path == "/shop/a", q.URL.Path == "/shop/b":
			fmt.Fprint(w, "the shop of ", q.URL.Path[6:])
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	words := make([]string, 200)
	for i := range words {
		words[i] = letters(6)
	}
	var b bytes.Buffer
	r := &Run{Client: NewClient(1, 0, http.Header{}), Sink: NewSink(&b), Threads: 1, Guesses: map[string][]string{"word in directory": words, "word": words}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if n := strings.Count(b.String(), `"status":500`); n > 0 || !strings.Contains(b.String(), "/shop/a") {
		t.Errorf("%d told: %.600s", n, b.String())
	}
	if asked.Load() < 100 {
		t.Error("asked", asked.Load())
	}
}

// The names stand by how many sites use them.
func TestNamesByUse(t *testing.T) {
	first := Names()[:100]
	for _, n := range []string{"page", "id", "q", "lang", "type", "category"} {
		if !slices.Contains(first, n) {
			t.Error(n, "is far down")
		}
	}
}

// A directory that takes any name of up to nine letters, and shows it.
func TestAnyShortNameGetsAPage(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		name, in := strings.CutPrefix(q.URL.Path, "/by/")
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/by/week">a week</a>`)
		case in && name == "year":
			fmt.Fprint(w, "a year has more than all others")
		case in && name != "" && len(name) < 10:
			fmt.Fprint(w, "what there was in one ", name, " of this place")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	words := []string{"year"}
	for range 300 {
		words = append(words, letters(4+rand.IntN(5)))
	}
	var b bytes.Buffer
	r := &Run{Client: NewClient(4, 0, http.Header{}), Sink: NewSink(&b), Threads: 4, Guesses: map[string][]string{"word": words}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if n := strings.Count(b.String(), `/by/`); !strings.Contains(b.String(), "/by/year") || n > 12 {
		t.Errorf("%d told: %.900s", n, b.String())
	}
}

// A form that sends to /blog/ where only /blog is there.
func TestFormsWithASlashTooMany(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/blog">blog</a> <form action="/blog/"><input name="find"></form> <form action="/blog"><input name="search"></form>`)
		case "/blog":
			fmt.Fprint(w, "what was written here")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(1, 0, http.Header{}), Sink: NewSink(&b), Threads: 1, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if strings.Contains(b.String(), `["find"]`) || !strings.Contains(b.String(), `["search"]`) {
		t.Error(b.String())
	}
}

// Any name gets an error that says a little about it, one for a word and
// another for a number.
func TestErrorsThatSayWhatWasAsked(t *testing.T) {
	long := strings.Repeat("something went wrong while your request was worked on and nobody knows what so please come back later when all of it works again ", 1)
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		name, in := strings.CutPrefix(q.URL.Path, "/item/")
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<a href="/item/list">all</a> <a href="/part/list">parts</a>`)
		case q.URL.Path == "/item/list":
			fmt.Fprint(w, "a chair and a table")
		case in && digits.MatchString(name):
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, long, "missing")
		case in && name != "":
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprint(w, long, "invalid")
		case strings.HasPrefix(q.URL.Path, "/part/") && strings.ContainsAny(q.URL.Path, "0123456789"):
			w.WriteHeader(http.StatusInternalServerError)
			fmt.Fprintf(w, `{"cannot read": "%s"}`, q.URL.Path[6:])
		case q.URL.Path == "/part/list":
			fmt.Fprint(w, "a leg and a top")
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(2, 0, http.Header{}), Sink: NewSink(&b), Threads: 2, Guesses: map[string][]string{"word": {"1", "12", "2024", "some", "p2p", "web2", "a1b2c3"}}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if strings.Contains(b.String(), `"status":500`) || !strings.Contains(b.String(), "/item/list") {
		t.Error(b.String())
	}
}

// The first answers were slow, those since are not: the long list is worth it.
func TestWhatAGuessCosts(t *testing.T) {
	r := &Run{Full: full, rules: map[string]*Tally{"word in directory": {Asked: 400_000, done: 400_000, Paid: 80, Seconds: 1600}, "long in directory": {}},
		floor: 1.0 / 60 / 1500, spent: 8000, sent: 500_000, guessing: 1600, guesses: 400_000}
	r.first.a, r.first.b = &Answer{took: 400 * time.Millisecond}, &Answer{took: 300 * time.Millisecond}
	u, _ := url.Parse("http://example.com/a/")
	g := &group{rule: "long in directory", dir: u, names: []string{"a", "b"}, after: &group{paid: 1}}
	if r.score(g) < 0 {
		t.Error("it is not asked")
	}
}

// A server that sends on whatever ends in a number, in any directory: what a
// script asks for that way says nothing.
func TestNumbersOfAScriptThatGoAnywhere(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch name := path.Base(q.URL.Path); {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<script>fetch("/shop/12"); fetch("/shop/list")</script>`)
		case q.URL.Path == "/shop/list":
			fmt.Fprint(w, "all there is")
		case strings.Trim(name, "0123456789") == "":
			w.Header().Set("Location", "/enter")
			w.WriteHeader(http.StatusFound)
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if strings.Contains(b.String(), "/shop/12\"") || !strings.Contains(b.String(), "/shop/list\"") {
		t.Error(b.String())
	}
}
