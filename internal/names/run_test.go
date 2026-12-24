package names

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// serve answers DNS from a function: addresses, a CNAME, notes, or nothing.
func serve(t *testing.T, f func(name string, kind dnsmessage.Type) (code dnsmessage.RCode, rr []string)) string {
	c, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, from, err := c.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil {
				continue
			}
			q := m.Questions[0]
			code, rr := f(clean(q.Name.String()), q.Type)
			m.Response, m.RCode = true, code
			for _, x := range rr {
				h := dnsmessage.ResourceHeader{Name: q.Name, Class: dnsmessage.ClassINET}
				if a, err := netip.ParseAddr(x); err == nil {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.AResource{A: a.As4()}})
				} else if q.Type == dnsmessage.TypeTXT {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.TXTResource{TXT: []string{x}}})
				} else if q.Type == dnsmessage.TypePTR {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.PTRResource{PTR: dnsmessage.MustNewName(x + ".")}})
				} else {
					m.Answers = append(m.Answers, dnsmessage.Resource{Header: h, Body: &dnsmessage.CNAMEResource{CNAME: dnsmessage.MustNewName(x + ".")}})
				}
			}
			out, _ := m.Pack()
			c.WriteTo(out, from)
		}
	}()
	return c.LocalAddr().String()
}

func find(t *testing.T, a *Asker, words []string, servers ...string) (map[string]Fact, map[string]Tally, *Run) {
	d, err := NewDNS(servers)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.Timeout = 80 * time.Millisecond
	var mu sync.Mutex
	got := map[string]Fact{}
	r := &Run{DNS: d, Asker: a, Domain: "example.com", Words: words, Sources: 5 * time.Second, Emit: func(f Fact) {
		mu.Lock()
		defer mu.Unlock()
		if _, twice := got[f.Name]; twice {
			t.Errorf("%s twice", f.Name)
		}
		got[f.Name] = f
	}}
	return got, r.Do(context.Background()), r
}

func kinds(m map[string]Fact) []string {
	var out []string
	for n, f := range m {
		out = append(out, f.Kind+" "+n)
	}
	slices.Sort(out)
	return out
}

func TestNames(t *testing.T) {
	zone := map[string][]string{
		"www.example.com": {"192.0.2.1"}, "a.b.example.com": {"198.51.100.7"}, "b.example.com": {"198.51.100.8"},
		"gone.example.com": {"no.where.test"}, "to.example.com": {"edge.example.com", "203.0.113.9"}, "edge.example.com": {"203.0.113.9"},
		"own.any.example.com": {"198.51.100.20"}, "own.pool.example.com": {"192.0.2.250"},
	}
	n, shy := 0, 0
	var mu sync.Mutex
	good := serve(t, func(name string, kind dnsmessage.Type) (dnsmessage.RCode, []string) {
		switch {
		case kind == dnsmessage.TypeTXT && name == "example.com":
			return 0, []string{"v=spf1 include:mail.example.com ~all"}
		case kind == dnsmessage.TypePTR && name == "7.100.51.198.in-addr.arpa":
			return 0, []string{"host7.example.com"}
		case kind == dnsmessage.TypePTR && name == "9.100.51.198.in-addr.arpa":
			return 0, []string{"host9.example.com"}
		case name == "mail.example.com" || name == "host7.example.com" || name == "host9.example.com":
			if kind == dnsmessage.TypeA {
				return 0, []string{"192.0.2.77"}
			}
			return 0, nil
		case zone[name] != nil:
			if name == "gone.example.com" {
				return dnsmessage.RCodeNameError, zone[name]
			}
			if kind == dnsmessage.TypeA {
				return 0, zone[name]
			}
			return 0, nil
		case name == "mute.example.com":
			return dnsmessage.RCodeServerFailure, nil
		case strings.HasSuffix(name, ".shy.example.com") && kind == dnsmessage.TypeA:
			mu.Lock()
			defer mu.Unlock()
			// Says nothing about made-up names at first, then answers them all.
			if name != "x.shy.example.com" {
				if shy++; shy <= 14 {
					return dnsmessage.RCodeServerFailure, nil
				}
			}
			return 0, []string{"198.51.100.11"}
		case strings.HasSuffix(name, ".any.example.com") && kind == dnsmessage.TypeA:
			return 0, []string{"198.51.100.10"}
		case strings.HasSuffix(name, ".pool.example.com") && kind == dnsmessage.TypeA:
			mu.Lock()
			defer mu.Unlock()
			n++
			return 0, []string{fmt.Sprintf("203.0.113.%d", 10+n%90)}
		}
		return dnsmessage.RCodeNameError, nil
	})
	broken := serve(t, func(string, dnsmessage.Type) (dnsmessage.RCode, []string) { return dnsmessage.RCodeServerFailure, nil })
	silent, _ := net.ListenPacket("udp", "127.0.0.1:0")
	defer silent.Close()

	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		switch q.URL.Path {
		case "/json":
			io.WriteString(w, `{"name":"a.b.example.com\nnews.example.com","u":"https:\/\/to.example.com%2Fx","x":"www.example.com.evil.test notexample.com www.example.community"}`)
		case "/pages":
			if q.FormValue("page") == "1" {
				io.WriteString(w, `gone.example.com <a href="?page=2">`)
			} else {
				io.WriteString(w, `*.any.example.com x.any.example.com own.any.example.com x.pool.example.com own.pool.example.com x.shy.example.com mute.example.com`)
			}
		case "/post":
			b, _ := io.ReadAll(q.Body)
			if strings.Contains(string(b), "second") {
				io.WriteString(w, `{"d":"edge.example.com"}`)
			} else {
				io.WriteString(w, `{"next_page_state":"second"}`)
			}
		default:
			w.WriteHeader(403)
		}
	}))
	defer web.Close()
	post := sources[0]
	post.url = web.URL + "/post"
	list := []source{{name: "json", url: web.URL + "/json"}, {name: "refuses", url: web.URL + "/no"}, post}
	for _, s := range sources {
		if s.name == "rapiddns" {
			s.url = web.URL + "/pages?page=1"
			list = append(list, s)
		}
	}
	a := &Asker{HTTP: web.Client(), List: list, Wait: time.Millisecond}
	got, rules, r := find(t, a, []string{"www", "nothing"}, good, broken, silent.LocalAddr().String())
	want := []string{"lead x.any.example.com", "lead x.pool.example.com", "lead x.shy.example.com", "name a.b.example.com", "name b.example.com", "name edge.example.com",
		"name gone.example.com", "name host7.example.com", "name host9.example.com", "name mail.example.com", "name own.any.example.com",
		"name own.pool.example.com", "name to.example.com", "name www.example.com"}
	if k := kinds(got); !slices.Equal(k, want) {
		t.Errorf("got  %v\nwant %v", k, want)
	}
	if f := got["gone.example.com"]; f.Rule != "rapiddns" || f.Check != "dig +short gone.example.com" || !slices.Equal(f.Alias, []string{"no.where.test"}) {
		t.Errorf("%+v", f)
	}
	if rules["word"] != (Tally{Gave: 2, There: 1, Alone: 1}) || rules["reverse beside"].Alone != 1 {
		t.Errorf("rules: %v", rules)
	}
	if r.Silent != 1 {
		t.Errorf("%d names without an answer: %v", r.Silent, r.quiet)
	}
	if len(r.Bad) != 1 || r.Bad["refuses"] != "status 403" {
		t.Errorf("not finished: %v", r.Bad)
	}
}

// Names that no source and no list has are put together from the pieces of
// those that are there.
func TestPieces(t *testing.T) {
	there := []string{"origin-shop", "origin-pay", "api", "api-stg", "pay-stg", "web05", "eu.shop", "us.shop", "pay.shop",
		"origin-api", "shop-stg", "web06", "api.shop", "origin-shop-stg"} // the last five are told by nobody
	has := map[string]bool{}
	for _, n := range there {
		has[n+".example.com"] = true
	}
	good := serve(t, func(name string, kind dnsmessage.Type) (dnsmessage.RCode, []string) {
		if has[name] && kind == dnsmessage.TypeA {
			return 0, []string{"192.0.2.9"}
		}
		if has[name] || name == "shop.example.com" {
			return 0, nil
		}
		return dnsmessage.RCodeNameError, nil
	})
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		for _, n := range there[:9] {
			fmt.Fprintln(w, n+".example.com")
		}
	}))
	defer web.Close()
	a := &Asker{HTTP: web.Client(), Wait: time.Millisecond, List: []source{{name: "x", url: web.URL}}}
	got, rules, _ := find(t, a, []string{"www"}, good)
	var want []string
	for _, n := range there {
		want = append(want, "name "+n+".example.com")
	}
	slices.Sort(want)
	if k := kinds(got); !slices.Equal(k, want) || rules["piece"].Alone != 5 {
		t.Errorf("got  %v\nwant %v; %v", k, want, rules)
	}
}

// A source that draws at random is asked until it has almost nothing new; one
// that gives all it has is asked twice.
func TestDraws(t *testing.T) {
	asked := map[string]int{}
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		asked[q.URL.Path]++
		var list []string
		for i := range 200 {
			if q.URL.Path == "/all" || rand.IntN(4) == 0 {
				list = append(list, fmt.Sprintf("n%d.example.com", i))
			}
		}
		json.NewEncoder(w).Encode(list)
	}))
	defer web.Close()
	for path, least := range map[string]int{"/all": 200, "/some": 170} {
		got := map[string]bool{}
		a := &Asker{HTTP: web.Client(), Wait: time.Millisecond, List: []source{{name: "x", url: web.URL + path, draws: true}}}
		bad := a.All(context.Background(), "example.com", func(_, text string) {
			var list []string
			json.Unmarshal([]byte(text), &list)
			for _, x := range list {
				got[x] = true
			}
		})
		if len(got) < least || len(bad) != 0 {
			t.Errorf("%s: %d names after %d asks; %v", path, len(got), asked[path], bad)
		}
	}
	if asked["/all"] != 2 || asked["/some"] < 5 || asked["/some"] > 40 {
		t.Errorf("asked %v", asked)
	}
}

// Certificates come over the PostgreSQL protocol.
func TestCertificates(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	msg := func(k byte, b string) []byte {
		return append(binary.BigEndian.AppendUint32([]byte{k}, uint32(len(b)+4)), b...)
	}
	asked := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var n uint32
		binary.Read(c, binary.BigEndian, &n)
		io.ReadFull(c, make([]byte, n-4))
		c.Write(slices.Concat(msg('R', "\x00\x00\x00\x00"), msg('S', "a\x00b\x00"), msg('Z', "I")))
		k := make([]byte, 5)
		io.ReadFull(c, k)
		q := make([]byte, binary.BigEndian.Uint32(k[1:])-4)
		io.ReadFull(c, q)
		asked <- string(q)
		c.Write(slices.Concat(msg('D', "\x00\x01\x00\x00\x00\x11www.example.com\n1"), msg('C', "SELECT 1\x00"), msg('Z', "I")))
	}()
	var got []string
	if err := crtsh(context.Background(), l.Addr().String(), "example.com", func(s string) { got = append(got, s) }); err != nil {
		t.Fatal(err)
	}
	if q := <-asked; !strings.Contains(q, "'%.example.com'") || !slices.Equal(got, []string{"www.example.com\n1"}) {
		t.Errorf("asked %q, got %q", q, got)
	}
}

func TestBackwards(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.13": "13.2.0.192.in-addr.arpa", "2001:db8::1": "1." + strings.Repeat("0.", 23) + "8.b.d.0.1.0.0.2.ip6.arpa"} {
		if got := backwards(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
