package webextract

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// A pattern read by runs finds what the pattern finds on the whole text, the
// first n of them too: on code with strings in it, on markup, and on random
// runs of the bytes the patterns know and of the ones they do not (a
// multi-byte letter, a quote, a space).
func TestRunsFindWhatThePatternFinds(t *testing.T) {
	pieces := []string{"/", "./", "../", "http://", "https://", "example.com", "a", "Z", "9", "-", "_", ".", "?", "&", "@", "=", "%", "\\", ":", "~", "#", "+", "[", "]",
		"js", "mjs", ".js", ".mjs", "json", "php", "css", "html", "'/", "\"/", "`/", "'./a.js'", "\"x/y.mjs\"",
		"\"", "'", "`", " ", "\n", "(", ")", "{", "}", ",", ";", "é", "\x00", "\xff", "x/y.js", "/a/b.php?c=d", "../z.css", "a.b/c.pdf"}
	pats := map[string]*lazyRegexp{"katanaBody": katanaBody, "relURL": relURL, "scriptRef": scriptRef}
	r := rand.New(rand.NewSource(7))
	check := func(name string, l *lazyRegexp, s string) {
		for _, n := range []int{-1, 1, 3} {
			want := l.get().FindAllStringSubmatchIndex(s, n)
			got := l.findAll(s, n)
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("%s, n=%d, %q: the pattern finds %v, findAll %v", name, n, s, want, got)
			}
		}
	}
	matched := map[string]int{}
	for n := 0; n < 6000; n++ {
		var b strings.Builder
		for i := r.Intn(60); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		for name, l := range pats {
			check(name, l, s)
			if l.get().MatchString(s) {
				matched[name]++
			}
		}
	}
	for name := range pats {
		if matched[name] < 200 {
			t.Errorf("%s: only %d of the random texts hold a match; the test says too little", name, matched[name])
		}
	}
	for _, s := range []string{"", "/", "a", `<a href="/x/y.js">x</a><script src=//cdn.example.com/a.js></script>`,
		`fetch("/api/Users/").then(e=>e.json());var u="https://example.com:8080/a/b.json?x=1&y=2";import("./chunk-AB12.js")`} {
		for name, l := range pats {
			check(name, l, s)
		}
	}
}

// scriptMatches is the pattern's own on code, on strings with a query tail,
// and on random runs of the bytes it reads and of the ones it does not.
func TestScriptMatchesAreThePatternsOwn(t *testing.T) {
	pieces := []string{"\"", "'", "`", " ", "\n", "\t", "\f", "\v", "\r", "/", "./", "../", "http://", "https://", "example.com", ":80", "a", "Z", "9", "-", "_", ".", "%", "\\", "x/y", "abc/", "/abc/def",
		"a.js", "b.json", "c.jsp", "d.html", "e.php", "f.php5", "g.aspx", "h.asp", "i.action", "j.do", ".js", "?q=1", "?", "#frag", "|", "?a b/c d", " y/z/ ", "é", "\x00", "\xff", "(", ")", "{", ";", ",", "=", "&", "+", "<", ">", "[", "]"}
	r := rand.New(rand.NewSource(5))
	matched := 0
	for n := 0; n < 20000; n++ {
		var b strings.Builder
		for i := r.Intn(30); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		want := katanaScript.get().FindAllStringSubmatchIndex(s, -1)
		if len(want) > 0 {
			matched++
		}
		if got := scriptMatches(s); !reflect.DeepEqual(want, got) {
			t.Fatalf("%q: the pattern finds %v, scriptMatches %v", s, want, got)
		}
	}
	if matched < 4000 {
		t.Errorf("only %d of the random texts hold a match; the test says too little", matched)
	}
}

// ioCalls finds the calls ioName finds, the first n of them too, on
// random code made of the pieces of the pattern and its near misses.
func TestIOCallsAreThePatternsOwn(t *testing.T) {
	pieces := []string{"io", "io(", "io.connect(", "io .connect (", "io\n.\tconnect\f(", "io.connect", "io.conn(", "socketIOClient(", "socketIOClient (", "socketIO", "audio(", "$io(", "_io(", ".io(", "0io(", "r.io)(",
		"(", ")", ".", "connect", " ", "\n", "\v", "a", "Z", "9", "$", "_", "é", "\xff", "\"", ";", ",", "=", "{"}
	r := rand.New(rand.NewSource(17))
	found := 0
	for n := 0; n < 40000; n++ {
		var b strings.Builder
		for i := r.Intn(14); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		for _, k := range []int{-1, 1, 2} {
			want := ioName.get().FindAllStringSubmatchIndex(s, k)
			got := ioName.findAll(s, k)
			if !reflect.DeepEqual(want, got) {
				t.Fatalf("%q, n=%d: the pattern finds %v, ioCalls %v", s, k, want, got)
			}
			if k < 0 && len(want) > 0 {
				found++
			}
		}
	}
	if found < 3000 {
		t.Errorf("only %d of the random texts hold a call; the test says too little", found)
	}
}
