package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestListen(t *testing.T) {
	names := Names()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		q.ParseForm()
		v := q.Form
		w.Header().Set("Content-Type", "text/html")
		switch q.URL.Path {
		case "/":
			fmt.Fprint(w, `<a href="/find">a</a><a href="/echo">b</a><a href="/two">c</a><a href="/busy">d</a><a href="/short">e</a><a href="/body">f</a><a href="/own">g</a>`)
		case "/find": // shows what it is given, and a number of its own
			fmt.Fprintf(w, "<p>results for %s</p> %d", v.Get("search"), rand.Int())
		case "/echo": // repeats all it is asked, and listens to nothing
			fmt.Fprintf(w, "<p>echo page</p> you asked %s %s", q.URL.RawQuery, v.Encode())
		case "/two": // two names, one of which hides the other
			switch {
			case v.Get("admin") != "":
				w.WriteHeader(403)
			case v.Get("debug") == "1":
				fmt.Fprint(w, "<p>second page</p> trace")
			default:
				fmt.Fprint(w, "<p>second page</p>")
			}
		case "/busy": // changes by itself
			fmt.Fprintf(w, "<p>busy page</p> %s", []string{"red", "green", "blue"}[rand.IntN(3)])
			if v.Has("lang") {
				fmt.Fprint(w, " bonjour tout le monde encore une fois ici")
			}
		case "/short":
			if len(q.URL.RawQuery) > 900 {
				w.WriteHeader(414)
				return
			}
			fmt.Fprint(w, "<p>short page</p> ", v.Get("page"))
		case "/body":
			fmt.Fprint(w, "<p>body page</p> ", q.PostForm.Get("comment"))
		case "/own":
			fmt.Fprint(w, `<p>own page</p> <script>var zorgToken = 1</script>`, v.Get("zorgToken"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Names: names, Post: true, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 60*time.Second)
	defer stop()
	r.Do(ctx, u)
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var f Fact
		json.Unmarshal([]byte(l), &f)
		if f.Kind == "param" {
			p, _ := url.Parse(f.URL)
			got = append(got, f.Method+" "+p.Path+" "+strings.Join(f.Params, ","))
		}
	}
	slices.Sort(got)
	want := []string{"GET /busy lang", "GET /find search", "GET /own zorgToken", "GET /short page", "GET /two admin", "GET /two debug",
		"POST /body comment", "POST /busy lang", "POST /find search", "POST /own zorgToken", "POST /short page", "POST /two admin", "POST /two debug"}
	if !slices.Equal(got, want) || len(r.Unheard) > 0 {
		t.Errorf("got  %v\nwant %v; unheard %v; %d requests", got, want, r.Unheard, r.Client.Asked)
	}
	t.Logf("%d requests", r.Client.Asked)
}

// Many addresses of an interface give one and the same error; each may listen
// to other names.
func TestListenBehindOneError(t *testing.T) {
	const pages = 12
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path == "/" {
			for i := range pages {
				fmt.Fprintf(w, "<a href='/api/%s'>x</a>", strings.Repeat(string(rune('a'+i)), 3))
			}
			return
		}
		name, ok := strings.CutPrefix(q.URL.Path, "/api/")
		if !ok || len(name) != 3 || name[0] != name[1] || name[0] >= 'a'+pages {
			http.NotFound(w, q)
			return
		}
		if v := q.URL.Query().Get("key" + name); v != "" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, "something is missing")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	names := Names()[:500]
	for i := range pages {
		names = append(names, "key"+strings.Repeat(string(rune('a'+i)), 3))
	}
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Names: names, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if n := strings.Count(out.String(), `"rule":"listen"`); n != pages {
		t.Errorf("%d of %d names heard\n%s", n, pages, out.String())
	}
}

// A busy server fails now and then, whoever asks; that is not what it answers
// to names it does not know.
func TestListenToABusyServer(t *testing.T) {
	names := Names()
	real := map[string]bool{}
	for i := 100; i < 6000; i += 150 {
		real[names[i]] = true
	}
	var n atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		if n.Add(1)%40 == 0 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		for k, v := range q.URL.Query() {
			if _, err := strconv.Atoi(v[0]); real[k] && err != nil {
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
		}
		fmt.Fprint(w, "<h1>welcome</h1>")
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Names: names, Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	got := strings.Count(out.String(), `"rule":"listen"`)
	t.Logf("%d of %d names heard, %d asked", got, len(real), n.Load())
	if got < len(real)*9/10 {
		t.Errorf("%d of %d names heard", got, len(real))
	}
}

// A page with keys that change at each ask still shows what a name was given.
func TestListenShowsTheValue(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		if q.URL.Query().Has("return_to") {
			w.Header().Set("Location", "/?next="+q.URL.Query().Get("return_to"))
		}
		fmt.Fprintf(w, "<form method=post><input name=csrf value='%s-%s-%s'><input name=who value='%s'></form>", letters(8), letters(8), letters(8), q.URL.Query().Get("username"))
	}))
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&out), Names: Names(), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	if n := strings.Count(out.String(), `"rule":"listen"`); n != 2 || !strings.Contains(out.String(), `"username"`) || !strings.Contains(out.String(), `"return_to"`) {
		t.Errorf("%d names heard, not the 2 it shows\n%s", n, out.String())
	}
}

func listenTo(t *testing.T, h http.HandlerFunc) (heard []string, asked int) {
	t.Helper()
	srv := httptest.NewServer(h)
	defer srv.Close()
	u, _ := url.Parse(srv.URL + "/")
	var out bytes.Buffer
	c := NewClient(8, 0, http.Header{})
	r := &Run{Client: c, Sink: NewSink(&out), Names: Names(), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	for _, l := range strings.Split(out.String(), "\n") {
		var f Fact
		if json.Unmarshal([]byte(l), &f) == nil && strings.HasPrefix(f.Rule, "listen") {
			heard = append(heard, f.Params...)
		}
	}
	slices.Sort(heard)
	return heard, c.Asked
}

// A page that sends away whoever asks with a name it does not know.
func TestListenToAStrictPage(t *testing.T) {
	knows := map[string]bool{"sort": true, "filter": true, "username": true}
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		for n := range q.URL.Query() {
			if !knows[n] {
				http.Redirect(w, q, "/", http.StatusFound)
				return
			}
		}
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		fmt.Fprint(w, "<h1>list</h1>")
	})
	if !slices.Equal(heard, []string{"filter", "sort", "username"}) {
		t.Errorf("heard %q, %d asked", heard, asked)
	}
}

// A page that shows the address it was asked by, and a number.
func TestListenToAPageThatShowsItsAddress(t *testing.T) {
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		n := 120
		if q.URL.Query().Has("category") {
			n = 0
		}
		fmt.Fprintf(w, "<a href=\"%s\">again</a> %d results", html.EscapeString(q.URL.RequestURI()), n)
	})
	if !slices.Equal(heard, []string{"category"}) {
		t.Errorf("heard %q, %d asked", heard, asked)
	}
}

// A page that is never the same to the byte, where a name changes a number.
func TestListenToANumber(t *testing.T) {
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		n := 120
		if q.URL.Query().Has("category") {
			n = 0
		}
		fmt.Fprintf(w, "<input name=key value=%s%d> %d results", letters(8), rand.IntN(1e6), n)
		for k := range q.URL.Query() {
			fmt.Fprintf(w, "<input type=hidden name='%s'>", html.EscapeString(k))
		}
	})
	if !slices.Equal(heard, []string{"category"}) {
		t.Errorf("heard %q, %d asked", heard, asked)
	}
}

// A front page that sends everybody on, and listens before it does.
func TestListenToARedirect(t *testing.T) {
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		switch v := q.URL.Query(); {
		case q.URL.Path == "/web/":
			fmt.Fprint(w, "the application")
		case q.URL.Path == "/web":
			http.Redirect(w, q, "/web/", 301)
		case q.URL.Path != "/":
			http.NotFound(w, q)
		case v.Has("module"):
			fmt.Fprint(w, "no such module")
		case v.Has("action"):
			w.WriteHeader(500)
		default:
			w.Header().Set("Location", "./web/")
			w.WriteHeader(302)
		}
	})
	if want := []string{"action", "module"}; !slices.Equal(heard, want) {
		t.Errorf("heard %v, not %v", heard, want)
	}
	t.Logf("%d asked", asked)
}

// An application may take the method from a name before it looks at anything
// else; its pages take no POST otherwise.
func TestListenWhereNoPostIsTaken(t *testing.T) {
	pages := []string{"/", "/a", "/b", "/c", "/d"}
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if !slices.Contains(pages, q.URL.Path) {
			http.NotFound(w, q)
			return
		}
		if q.Method != "POST" {
			fmt.Fprintf(w, "<title>%s</title>the page %s of the application <a href=/a>1</a> <a href=/b>2</a> <a href=/c>3</a> <a href=/d>4</a>", q.URL.Path, strings.Repeat(q.URL.Path+" word"+q.URL.Path[1:], 3))
			return
		}
		asked.Add(1)
		if q.URL.Path == "/" { // a file: the web server says no, not the application
			w.WriteHeader(405)
			fmt.Fprint(w, "<h1>405 Not Allowed</h1><hr>server")
			return
		}
		if q.ParseForm(); q.Form.Has("_method") {
			http.NotFound(w, q)
			return
		}
		w.WriteHeader(405)
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: Names(), Post: true, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	heard := map[string]bool{}
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			break
		}
		if f.Kind == "param" && f.Method == "POST" {
			heard[strings.TrimPrefix(f.URL, s.URL)+" "+strings.Join(f.Params, ",")] = true
		}
	}
	for _, p := range pages[1:] {
		if !heard[p+" _method"] {
			t.Errorf("not heard at %s: %v", p, heard)
		}
	}
	if len(heard) != len(pages)-1 {
		t.Error(heard)
	}
	if n := asked.Load(); n > 600 {
		t.Errorf("%d asked", n)
	} else {
		t.Logf("%d asked", n)
	}
}

// Some servers write a.b as a_b and send on to that address: that is no name
// the page listens to.
func TestListenOddNames(t *testing.T) {
	var asked atomic.Int64
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		for n := range q.URL.Query() {
			if strings.Contains(n, ".") {
				http.Redirect(w, q, "/?"+strings.ReplaceAll(q.URL.RawQuery, ".", "_"), 301)
				return
			}
		}
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		fmt.Fprint(w, "<title>a page</title> of some words")
		if q.URL.Query().Has("query") {
			fmt.Fprint(w, " and what was found")
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	names := []string{"query", "user.name"}
	for range 40 {
		names = append(names, letters(5)+"."+letters(4), letters(8))
	}
	var b bytes.Buffer
	r := &Run{Client: NewClient(8, 0, http.Header{}), Sink: NewSink(&b), Threads: 8, Names: names, In: func(x *url.URL) bool { return x.Host == u.Host }}
	r.Do(context.Background(), u)
	var heard []string
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			break
		}
		if f.Kind == "param" {
			heard = append(heard, f.Params...)
		}
	}
	if !slices.Equal(heard, []string{"query"}) || asked.Load() > 200 {
		t.Errorf("%d asked, heard %v, not heard %v", asked.Load(), heard, r.Unheard)
	}
	t.Logf("%d asked, %v", asked.Load(), r.Unheard)
}

// A page that shows its address only where that is short: many names at once
// do not show that it repeats the value of any.
func TestListenToAPageThatShowsAShortAddress(t *testing.T) {
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/" {
			http.NotFound(w, q)
			return
		}
		at := q.URL.RequestURI()
		if len(at) > 4096 {
			at = "/"
		}
		fmt.Fprintf(w, "<h1>a list</h1><a href=\"%s\">again</a><input value='%s'>", html.EscapeString(at), html.EscapeString(q.URL.Query().Get("username")))
	})
	if !slices.Equal(heard, []string{"username"}) {
		t.Errorf("%d names heard, not the one it shows, %d asked", len(heard), asked)
	}
}

// Names of one application stand together in the list, and one may undo what
// another does: an empty archive is not found, but that of a category is.
func TestListenToNamesThatUndoOthers(t *testing.T) {
	heard, asked := listenTo(t, func(w http.ResponseWriter, q *http.Request) {
		v := q.URL.Query()
		switch {
		case q.URL.Path != "/", v.Get("cat") != "1" && (v.Get("day") == "1" || v.Get("w") == "1" || v.Get("year") == "1"):
			http.NotFound(w, q)
		default:
			fmt.Fprint(w, "<h1>posts</h1>")
		}
	})
	if !slices.Equal(heard, []string{"day", "w", "year"}) {
		t.Errorf("heard %q, %d asked", heard, asked)
	}
}

func TestGroups(t *testing.T) {
	names, share := make([]string, 1000), map[string]float64{}
	for i := range names {
		names[i] = "n" + strconv.Itoa(i)
	}
	for i, n := range names[:12] {
		share[n] = 0.05 + float64(i)/20
	}
	in := map[string][]int{}
	all := groups(names, share, 250)
	for i, g := range all {
		if len(g) > 250 || len(g) == 0 {
			t.Errorf("%d names in one group", len(g))
		}
		for _, n := range g {
			in[n] = append(in[n], i)
		}
	}
	if len(in) != 1000 || len(all) > 18 {
		t.Errorf("%d names in %d groups", len(in), len(all))
	}
	for i, a := range names[:12] { // no two are together each time
		for _, b := range names[:i] {
			if slices.Equal(in[a], in[b]) {
				t.Errorf("two names are only asked together: %v", in[a])
			}
		}
	}
}
