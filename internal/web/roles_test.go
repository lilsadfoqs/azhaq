package web

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// A shop with an administrator and a customer. The report of the first is not
// locked for the second.
func shop(over *atomic.Bool, asked *atomic.Value) http.Handler {
	var other, turn atomic.Int64
	return http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		who := ""
		if q.URL.Path != "/shaky" {
			other.Store(time.Now().UnixNano())
		} else { // it fails now and then as long as other pages are asked for
			if turn.Add(1)%2 == 0 && time.Since(time.Unix(0, other.Load())) < 100*time.Millisecond {
				w.WriteHeader(500)
			}
			fmt.Fprint(w, "one page for all")
			return
		}
		if c, err := q.Cookie("s"); err == nil && !over.Load() {
			who = c.Value
		}
		w.Header().Set("Content-Type", "text/html")
		if who != "" && q.URL.Path != "/" { // each page greets
			w = &greeting{w, fmt.Sprintf("Good day %s, your key is %x%s. ", who, who, map[string]string{"admin": " Settings"}[who])}
		}
		switch p := q.URL.Path; {
		case p == "/logout" || p == "/users/delete" || q.URL.Query().Has("logout"):
			if who != "" {
				over.Store(true)
				asked.Store(q.URL.String())
			}
		case p == "/" && who == "admin":
			fmt.Fprint(w, `Good day admin <a href="/admin/users">u</a> <a href="/admin/report">r</a> <a href="/profile">p</a> <a href="/shaky">s</a> <a href="/profile?tab=1">t</a> <a href="/logout">out</a> <a href="/users/delete?id=3">x</a> <a href="/main?view=users&amp;csrf=1">m</a> <a href="/main?view=export">e</a> <a href="/main?view=item&amp;id=1">1</a> <a href="/main?view=item&amp;id=2">2</a> <a href="/main?view=item&amp;id=3">3</a> <a href="/main?view=item&amp;id=4">4</a>`)
		case p == "/" && who == "customer":
			fmt.Fprint(w, `Good day customer <a href="/profile">p</a> <a href="/logout">out</a>`)
		case p == "/":
			fmt.Fprint(w, `Please <a href="/login">sign in</a>`)
		case p == "/x": // nothing leads here
			fmt.Fprint(w, `<a href="/x/list">the list of everything there is</a>`)
		case p == "/x/list":
			fmt.Fprint(w, "one and two and three")
		case p == "/login":
			fmt.Fprint(w, `<form method="post"><input name="user"></form>`)
		case p == "/main" && q.URL.Query().Get("view") == "users" && who != "admin":
			w.WriteHeader(403)
		case p == "/main":
			fmt.Fprintf(w, "the view %s", q.URL.Query().Get("view"))
		case p != "/admin/users" && p != "/admin/report" && p != "/profile":
			w.WriteHeader(404)
		case who == "":
			http.Redirect(w, q, "/login", 302)
		case p == "/profile":
			fmt.Fprintf(w, "you owe us %d", len(who)*7)
		case p == "/admin/users" && who != "admin":
			w.WriteHeader(403)
		default:
			fmt.Fprintf(w, "the page %s", strings.Trim(p, "/"))
		}
	})
}

type greeting struct {
	http.ResponseWriter
	text string
}

func (g *greeting) Write(b []byte) (int, error) {
	n, err := g.ResponseWriter.Write(append([]byte(g.text), b...))
	return min(n, len(b)), err
}

func TestRoles(t *testing.T) {
	run := func(end bool) (got map[string]Fact, notes []string, over *atomic.Bool, asked atomic.Value) {
		over = &atomic.Bool{}
		h, n := shop(over, &asked), atomic.Int32{}
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			if end && strings.Contains(q.Header.Get("Cookie"), "admin") && n.Add(1) == 8 {
				over.Store(true)
			}
			h.ServeHTTP(w, q)
		}))
		defer s.Close()
		u, _ := url.Parse(s.URL + "/")
		c := NewClient(8, 0, http.Header{})
		var b bytes.Buffer
		r := &Run{Client: c, Sink: NewSink(&b), Threads: 8, Guesses: map[string][]string{"word": {"logout", "signout", "x"}}, Names: []string{"logout", "page"}, In: func(x *url.URL) bool { return x.Host == u.Host }}
		all := []*Role{{Name: "admin", Client: c.As(http.Header{"Cookie": {"s=admin"}})}, {Name: "customer", Client: c.As(http.Header{"Cookie": {"s=customer"}})}}
		_, notes = Roles(context.Background(), r, all, u)
		got = map[string]Fact{}
		for d := json.NewDecoder(&b); ; {
			var f Fact
			if d.Decode(&f) != nil {
				return
			}
			if f.Kind == "access" {
				got[f.URL[len(s.URL):]] = f
			}
		}
	}
	got, notes, over, asked := run(false)
	if over.Load() || len(notes) != 1 || !strings.HasPrefix(notes[0], "1 addresses differ") {
		t.Fatalf("the run ended its own session with %v; %v", asked.Load(), notes)
	}
	for at, want := range map[string]string{"/admin/users": "refused to some", "/admin/report": "given without a link", "/profile": "a page of one's own", "/": "a page of one's own", "/login": "the same for all", "/main?view=users&csrf=1": "refused to some", "/main?view=export": "given without a link", "/x": "the same for all", "/x/list": "the same for all"} {
		if got[at].Rule != want {
			t.Errorf("%s: %+v, not %q", at, got[at], want)
		}
	}
	if f, ok := got["/profile?tab=1"]; ok || !slices.Equal(got["/profile"].Also, []string{"?tab=1"}) {
		t.Errorf("a query that changes nothing: %+v, %+v", f, got["/profile"])
	}
	if f := got["/shaky"]; f.As["customer"] != "200" || len(f.Same) != 1 {
		t.Errorf("a page that is steady when asked alone: %+v", f)
	}
	items := 0
	for at, f := range got {
		if strings.HasPrefix(at, "/main?view=item") && f.Rule == "given without a link" {
			items++
		}
	}
	if items != alikeNumbers {
		t.Errorf("%d of 4 addresses that differ in a number were compared, not %d", items, alikeNumbers)
	}
	if f := got["/admin/report"]; !slices.Equal(f.Linked, []string{"admin"}) || len(f.Same) != 2 || !slices.Equal(f.Same[0], []string{"admin", "customer"}) || f.As[Nobody] != "302 /login" {
		t.Errorf("%+v", f)
	}
	if _, notes, _, _ = run(true); len(notes) == 0 || !strings.Contains(notes[0], "admin") {
		t.Errorf("a session that ended was not noticed: %v", notes)
	}
}

// An application that a script draws: its first page is the same for all, and
// only what the script asks for tells who is there.
func TestRolesWhereTheStartTellsNothing(t *testing.T) {
	run := func(ends bool) (notes []string) {
		var asked atomic.Int64
		s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
			in := q.Header.Get("Authorization") == "Bearer a"
			switch p := q.URL.Path; {
			case p == "/":
				fmt.Fprint(w, `<html><div id="app"></div><script src="/app.js"></script>`)
			case p == "/app.js":
				w.Header().Set("Content-Type", "text/javascript")
				fmt.Fprint(w, `get("/api/news");get("/api/me");get("/api/orders")`)
			case p == "/api/news":
				fmt.Fprint(w, `{"news":["we are open"]}`)
			case p != "/api/me" && p != "/api/orders":
				w.WriteHeader(404)
			case !in || ends && asked.Add(1) > 12:
				w.WriteHeader(401)
			default:
				fmt.Fprintf(w, `{"at":%q,"name":"ada"}`, p)
			}
		}))
		defer s.Close()
		u, _ := url.Parse(s.URL + "/")
		c := NewClient(8, 0, http.Header{})
		r := &Run{Client: c, Sink: NewSink(&bytes.Buffer{}), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
		_, notes = Roles(context.Background(), r, []*Role{{Name: "ada", Client: c.As(http.Header{"Authorization": {"Bearer a"}})}}, u)
		return notes
	}
	if notes := run(false); len(notes) > 0 {
		t.Errorf("%v", notes)
	}
	if notes := run(true); len(notes) == 0 || notes[0] != "the session of ada ended" {
		t.Errorf("%v", notes)
	}
}

// More names to guess than there is time for: what links lead to is compared
// all the same.
func TestRolesInTime(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		time.Sleep(10 * time.Millisecond)
		switch in := q.Header.Get("Cookie") != ""; {
		case q.URL.Path == "/" && in:
			fmt.Fprint(w, `Hello ada <a href="/orders">o</a> <a href="/news">n</a>`)
		case q.URL.Path == "/" || q.URL.Path == "/news":
			fmt.Fprintf(w, `the shop at %s <a href="/news">n</a>`, q.URL.Path)
		case q.URL.Path == "/orders" && in:
			fmt.Fprint(w, "one book")
		case q.URL.Path == "/orders":
			w.WriteHeader(401)
		default:
			w.WriteHeader(404)
		}
	}))
	defer s.Close()
	names := make([]string, 100_000)
	for i := range names {
		names[i] = "n" + letters(8)
	}
	u, _ := url.Parse(s.URL + "/")
	c := NewClient(8, 0, http.Header{})
	var b bytes.Buffer
	r := &Run{Client: c, Sink: NewSink(&b), Threads: 8, Guesses: map[string][]string{"word": names}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 4*time.Second)
	defer stop()
	_, notes := Roles(ctx, r, []*Role{{Name: "ada", Client: c.As(http.Header{"Cookie": {"s=1"}})}}, u)
	if len(notes) > 0 {
		t.Errorf("%v", notes)
	}
	for _, want := range []string{`/orders","as":{"ada":"200","nobody":"401"}`, `/news","as":{"ada":"200","nobody":"200"}`} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("no %s", want)
		}
	}
}

// A big section where the owner has buttons on every page, and four small
// ones. The menu that the owner has everywhere is the frame; the buttons of
// the big section are not, and data has none.
func TestFrameIsWhatAllSectionsHave(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		owner, p := q.Header.Get("Cookie") == "s=owner", q.URL.Path
		dir, name, _ := strings.Cut(p[1:], "/")
		if p != "/" && len(name) != 1 && !(len(name) == 2 && strings.ContainsRune("pd", rune(name[0]))) {
			w.WriteHeader(404)
			return
		}
		if strings.HasPrefix(p, "/data/") {
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprintf(w, `{"at":%q`, p)
			if owner {
				fmt.Fprint(w, `,"secret":"kept from others"`)
			}
			fmt.Fprint(w, "}")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		if owner {
			fmt.Fprint(w, "<nav>Good day olga: dashboard settings</nav>")
		}
		switch {
		case p == "/":
			for i := range 12 {
				fmt.Fprintf(w, `<a href="/shop/p%c">x</a> <a href="/data/d%c">x</a>`, 'a'+i, 'a'+i)
			}
			fmt.Fprint(w, `<a href="/news/a">n</a> <a href="/help/a">h</a> <a href="/about/a">a</a> <a href="/terms/a">t</a>`)
		case dir == "shop":
			fmt.Fprintf(w, "article %s", name)
			if owner {
				fmt.Fprint(w, " <button>erase</button> <button>rename</button>")
			}
		case dir == "news" || dir == "help" || dir == "about" || dir == "terms":
			fmt.Fprintf(w, "all about %s", dir)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	c := NewClient(8, 0, http.Header{})
	var b bytes.Buffer
	r := &Run{Client: c, Sink: NewSink(&b), Threads: 8, In: func(x *url.URL) bool { return x.Host == u.Host }}
	Roles(context.Background(), r, []*Role{{Name: "owner", Client: c.As(http.Header{"Cookie": {"s=owner"}})}, {Name: "guest", Client: c.As(http.Header{"Cookie": {"s=guest"}})}}, u)
	rules := map[string]string{}
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			break
		}
		if f.Kind == "access" {
			rules[f.URL[len(s.URL):]] = f.Rule
		}
	}
	for at, want := range map[string]string{"/shop/pa": "a page of one's own", "/shop/pl": "a page of one's own", "/data/da": "a page of one's own", "/news/a": "the same for all", "/terms/a": "the same for all"} {
		if rules[at] != want {
			t.Errorf("%s: %q, not %q", at, rules[at], want)
		}
	}
}

// Pictures that any name gets, but not everybody: pages lead to them.
func TestRolesWhereAnyNameGetsAPicture(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		who := q.Header.Get("Cookie")
		switch {
		case q.URL.Path == "/":
			fmt.Fprint(w, `<img src="/icon/files"> welcome `, who)
		case strings.HasPrefix(q.URL.Path, "/icon/") && who != "":
			w.Header().Set("Content-Type", "image/svg+xml")
			fmt.Fprint(w, "<svg>round and blue</svg>")
		case strings.HasPrefix(q.URL.Path, "/icon/"):
			w.WriteHeader(http.StatusForbidden)
		default:
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	u, _ := url.Parse(s.URL + "/")
	c := NewClient(4, 0, http.Header{})
	var b bytes.Buffer
	r := &Run{Client: c, Sink: NewSink(&b), Threads: 4, In: func(x *url.URL) bool { return x.Host == u.Host }}
	Roles(context.Background(), r, []*Role{{Name: "admin", Client: c.As(http.Header{"Cookie": {"s=admin"}})}}, u)
	for d := json.NewDecoder(&b); ; {
		var f Fact
		if d.Decode(&f) != nil {
			t.Fatal("not compared")
		}
		if f.Kind == "access" && strings.HasSuffix(f.URL, "/icon/files") {
			if f.Rule != "refused to some" {
				t.Errorf("%+v", f)
			}
			return
		}
	}
}

// A target that goes away before the run is over: what was found until then
// was compared by then.
func TestRolesBeforeTheTargetGoes(t *testing.T) {
	was := between
	between = 200 * time.Millisecond
	defer func() { between = was }()
	begin := time.Now()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		who := q.Header.Get("Cookie")
		switch {
		case time.Since(begin) > 2*time.Second:
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close()
		case q.URL.Path == "/":
			fmt.Fprint(w, "welcome ", who)
		case q.URL.Path == "/report" && who != "":
			fmt.Fprint(w, "what was sold")
		case q.URL.Path == "/report":
			w.WriteHeader(http.StatusForbidden)
		default:
			time.Sleep(time.Millisecond)
			http.NotFound(w, q)
		}
	}))
	defer s.Close()
	names := madeUpNames(100_000)
	names[50] = "report"
	u, _ := url.Parse(s.URL + "/")
	c := NewClient(4, 0, http.Header{})
	var b bytes.Buffer
	r := &Run{Client: c, Sink: NewSink(&b), Threads: 4, Guesses: map[string][]string{"word": names}, In: func(x *url.URL) bool { return x.Host == u.Host }}
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	_, notes := Roles(ctx, r, []*Role{{Name: "admin", Client: c.As(http.Header{"Cookie": {"s=admin"}})}}, u)
	if !strings.Contains(b.String(), `/report","as":{"admin":"200","nobody":"403"}`) {
		t.Errorf("%v %.900s", notes, b.String())
	}
}
