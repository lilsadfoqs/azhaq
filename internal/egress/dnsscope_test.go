package egress

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/scope"
)

// Every DNS question is held to the scope where it is sent: a name or an
// address outside it never reaches the resolver and is counted by its kind;
// the resolver's own address is not judged; a line that was sent names the
// rule that allowed it.
func TestDNSQuestionsAreHeldToTheScopeWhereTheyAreSent(t *testing.T) {
	Reset()
	defer Reset()
	rules := scope.Rules{Allow: []string{"example.com", "192.0.2.0/24"}}.Compile()
	SetScope(rules.Allows)
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Match = rules.Match
	ledger.Use(l)
	defer ledger.Use(nil)
	addr, got := fakeDNS(t) // 127.0.0.1: outside the scope, and not a target
	x := NewDNSExchanger(time.Second, "")
	srv := DNSServer{Key: addr, Net: DNSUDP, Addr: addr}
	ask := func(ctx context.Context, name string, qtype uint16) error {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), qtype)
		_, err := x.Exchange(ctx, q, srv)
		return err
	}
	bg := context.Background()
	for _, c := range []struct {
		ctx   context.Context
		name  string
		qtype uint16
		sent  bool
	}{
		{bg, "www.example.com", dns.TypeA, true},
		{bg, "ns1.other.test", dns.TypeA, false},
		{bg, "9.2.0.192.in-addr.arpa", dns.TypePTR, true},
		{bg, "9.113.0.203.in-addr.arpa", dns.TypePTR, false},
		{Asking(bg, "", "www.example.com"), "9.2.0.192.origin.asn.cymru.com", dns.TypeTXT, true},
		{Asking(bg, "", "app.other.test"), "9.2.0.192.origin.asn.cymru.com", dns.TypeTXT, false},
		{Asking(bg, HeldTarget, ""), "gone-co.com", dns.TypeSOA, false},
	} {
		before := got.Load()
		err := ask(c.ctx, c.name, c.qtype)
		switch {
		case c.sent && err != nil, !c.sent && !errors.Is(err, neterr.ErrOutOfScope):
			t.Errorf("%s %s: sent %v, err %v", dns.TypeToString[c.qtype], c.name, c.sent, err)
		case c.sent && got.Load() != before+1, !c.sent && got.Load() != before:
			t.Errorf("%s %s: the resolver got %d questions, sent %v", dns.TypeToString[c.qtype], c.name, got.Load()-before, c.sent)
		}
	}
	// The system's resolver is held the same way, before it is asked.
	if _, err := SystemLookup(bg, "ns1.other.test"); !errors.Is(err, neterr.ErrOutOfScope) {
		t.Errorf("SystemLookup outside the scope: %v", err)
	}
	if _, err := SystemReverse(bg, "203.0.113.9"); !errors.Is(err, neterr.ErrOutOfScope) {
		t.Errorf("SystemReverse outside the scope: %v", err)
	}
	counts, samples := Held()
	want := map[string]int{HeldName: 3, HeldReverse: 2, HeldTarget: 1}
	for kind, n := range want {
		if counts[kind] != n {
			t.Errorf("held %s: %d, want %d (%v)", kind, counts[kind], n, counts)
		}
	}
	if len(samples[HeldReverse]) != 1 || samples[HeldReverse][0] != "203.0.113.9" || samples[HeldTarget][0] != "gone-co.com" {
		t.Errorf("samples: %v", samples)
	}
	l.Close()
	rules2 := map[string]string{}
	_ = ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == "dns" {
			rules2[e.Host] = e.Rule
		}
		return nil
	})
	wantRule := map[string]string{"www.example.com": "example.com", "9.2.0.192.in-addr.arpa": "192.0.2.0/24", "9.2.0.192.origin.asn.cymru.com": "example.com"}
	if len(rules2) != len(wantRule) {
		t.Errorf("the ledger holds dns lines for %v, want only %v: a question held is not listed", rules2, wantRule)
	}
	for host, rule := range wantRule {
		if rules2[host] != rule {
			t.Errorf("%s: rule %q, want %q", host, rules2[host], rule)
		}
	}
	Reset()
	if c, _ := Held(); len(c) != 0 {
		t.Errorf("Reset leaves %v", c)
	}
}

// Without a scope nothing is held.
func TestDNSQuestionsAreNotHeldWithoutAScope(t *testing.T) {
	Reset()
	defer Reset()
	addr, got := fakeDNS(t)
	x := NewDNSExchanger(time.Second, "")
	q := new(dns.Msg)
	q.SetQuestion("ns1.other.test.", dns.TypeA)
	if _, err := x.Exchange(context.Background(), q, DNSServer{Key: addr, Net: DNSUDP, Addr: addr}); err != nil || got.Load() != 1 {
		t.Fatalf("%v, the resolver got %d", err, got.Load())
	}
	if c, _ := Held(); len(c) != 0 {
		t.Errorf("held %v with no scope", c)
	}
}

// A redirect hop is checked against the scope before it is sent: a hop to a
// host outside it is refused and counted, a hop inside it is sent and listed
// with its rule.
func TestRedirectHopsAreHeldToTheScope(t *testing.T) {
	Reset()
	defer Reset()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/in":
			http.Redirect(w, r, "/landed", http.StatusFound)
		case "/out":
			http.Redirect(w, r, "http://away.other.test:1/", http.StatusFound)
		}
	}))
	defer srv.Close()
	rules := scope.Rules{Allow: []string{"127.0.0.1"}}.Compile()
	SetScope(rules.Allows)
	path := filepath.Join(t.TempDir(), "l.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Match = rules.Match
	ledger.Use(l)
	defer ledger.Use(nil)
	c := TargetClient(TargetOptions{Follow: true})
	for _, p := range []string{"/in", "/out"} {
		resp, err := c.Get(srv.URL + p)
		if err == nil {
			resp.Body.Close()
		}
		if (p == "/in") != (err == nil) {
			t.Errorf("GET %s: %v", p, err)
		}
		if p == "/out" && !errors.Is(err, neterr.ErrOutOfScope) {
			t.Errorf("the hop outside the scope: %v", err)
		}
	}
	if counts, samples := Held(); counts[HeldRedirect] != 1 || samples[HeldRedirect][0] != "away.other.test" {
		t.Errorf("held %v %v", counts, samples)
	}
	if err := CheckHop("http://away.other.test/x"); !errors.Is(err, neterr.ErrOutOfScope) {
		t.Errorf("CheckHop outside: %v", err)
	}
	if err := CheckHop("http://127.0.0.1:1/x"); err != nil {
		t.Errorf("CheckHop inside: %v", err)
	}
	l.Close()
	var hops, ruled int
	_ = ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == "http" {
			hops++
			if e.Rule == "127.0.0.1" {
				ruled++
			}
		}
		return nil
	})
	if hops != 3 || ruled != hops {
		t.Errorf("%d http lines, %d with the rule: want the 3 sent (/in, /landed, /out), each with its rule", hops, ruled)
	}
}

// The name of a connection is not judged again: a target's host was held to
// the scope when its request was checked, and the user's own proxy is not a
// target. A name looked up for a dial goes through even when the scope does
// not hold it, and the line says why for a proxy.
func TestAConnectionsNameIsNotJudgedAgain(t *testing.T) {
	Reset()
	defer Reset()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	SetScope(func(h string) bool { return h == "127.0.0.1" })
	path := filepath.Join(t.TempDir(), "p.jsonl")
	l, err := ledger.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger.Use(l)
	defer ledger.Use(nil)
	var judgedErr error
	var asked atomic.Int32
	SetResolver(func(ctx context.Context, host string) []string {
		asked.Add(1)
		judgedErr = CheckDNS(ctx, host, dns.TypeA)
		_ = ledger.DNS(ctx, host, "A", "127.0.0.1:53") // the line the lookup would leave
		return []string{"127.0.0.1"}
	})
	c, err := DialProxy(context.Background(), "tcp", "proxy.other.test:"+port)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if asked.Load() != 1 || judgedErr != nil {
		t.Errorf("the resolver was asked %d times, and the scope judged the proxy's name: %v", asked.Load(), judgedErr)
	}
	l.Close()
	var rule string
	_ = ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == "dns" && e.Host == "proxy.other.test" {
			rule = e.Rule
		}
		return nil
	})
	if rule != "-proxy" {
		t.Errorf("the proxy's name was looked up under rule %q, want -proxy", rule)
	}
	// A name asked outside a dial is judged.
	if err := CheckDNS(context.Background(), "proxy.other.test", dns.TypeA); !errors.Is(err, neterr.ErrOutOfScope) {
		t.Errorf("CheckDNS outside a dial: %v", err)
	}
}
