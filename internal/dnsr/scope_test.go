package dnsr

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
)

func inScope(names ...string) func(string) bool {
	return func(h string) bool {
		for _, n := range names {
			if h == n || strings.HasSuffix(h, "."+n) {
				return true
			}
		}
		return false
	}
}

// Every question the pool asks goes through the scope first: a name outside
// it is answered "held" without a question, the reverse name of an address
// outside it is not asked, and what is inside is.
func TestPoolAsksNothingOutsideTheScope(t *testing.T) {
	var asked []string
	var mu sync.Mutex
	p := spyPool(&asked, &mu)
	egress.Reset()
	defer egress.Reset()
	egress.SetScope(func(h string) bool {
		return h == "example.com" || h == "192.0.2.7" || strings.HasSuffix(h, ".example.com")
	})
	ctx := context.Background()
	if a := p.Resolve(ctx, "ns1.other.test"); a.Status != StatusHeld {
		t.Errorf("a name outside the scope: %+v", a)
	}
	if _, err := p.Query(ctx, "9.113.0.203.in-addr.arpa", dns.TypePTR); !errors.Is(err, neterr.ErrOutOfScope) {
		t.Errorf("the reverse name of an address outside the scope: %v", err)
	}
	if d := p.Lookup(ctx, "other.test", LookupOptions{Types: []uint16{dns.TypeMX, dns.TypeNS}}); d.Answered() || len(d.Failures) != 2 {
		t.Errorf("a lookup of a name outside the scope: %+v", d)
	}
	if len(asked) != 0 {
		t.Fatalf("questions went out outside the scope: %v", asked)
	}
	for _, n := range []string{"www.example.com", "7.2.0.192.in-addr.arpa"} {
		p.Query(ctx, n, map[bool]uint16{true: dns.TypePTR, false: dns.TypeA}[strings.HasSuffix(n, "arpa")])
	}
	if len(asked) != 2 {
		t.Errorf("questions inside the scope: %v", asked)
	}
	counts, _ := egress.Held()
	if counts[egress.HeldName] != 3 || counts[egress.HeldReverse] != 1 {
		t.Errorf("held %v: want 3 names (the Resolve and the two of the Lookup) and 1 reverse name", counts)
	}
}

// -trace follows a CNAME the root gave only inside the scope: the name it
// points to, outside, is not asked of any server.
func TestTraceDoesNotFollowACNAMEOutsideTheScope(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	root := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		asked = append(asked, r.Question[0].Name)
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("www.t.test. 60 IN CNAME www.gone-co.com.")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	egress.Reset()
	defer egress.Reset()
	egress.SetScope(inScope("t.test"))
	p := New(Options{Resolvers: []string{"127.0.0.1:1"}, PerSecond: -1, Timeout: time.Second})
	p.TraceRoots = []string{root}
	_, port, _ := net.SplitHostPort(root)
	p.TracePort = port
	c := p.Trace(context.Background(), "www.t.test", dns.TypeA, 8)
	if len(c.Data) != 1 {
		t.Errorf("chain %d steps: %+v", len(c.Data), c)
	}
	mu.Lock()
	got := append([]string(nil), asked...)
	mu.Unlock()
	if len(got) != 1 || got[0] != "www.t.test." {
		t.Errorf("the servers were asked %v: only the name in the scope", got)
	}
	if counts, samples := egress.Held(); counts[egress.HeldName] != 1 || samples[egress.HeldName][0] != "www.gone-co.com" {
		t.Errorf("held %v %v", counts, samples)
	}
}

// A referral with no glue names an out-of-bailiwick server: its name serves
// the zone traced, which the scope allows, so it is asked and the trace goes on.
func TestTraceAsksTheNameOfAServerOfAZoneInScope(t *testing.T) {
	leaf := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("www.t.test. 60 IN A 192.0.2.7")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, leafPort, _ := net.SplitHostPort(leaf)
	res := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		if strings.HasPrefix(r.Question[0].Name, "ns1.dnshost.net") {
			rr, _ := dns.NewRR("ns1.dnshost.net. 60 IN A 127.0.0.1")
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	})
	root := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		ns, _ := dns.NewRR("t.test. 60 IN NS ns1.dnshost.net.")
		m.Ns = append(m.Ns, ns)
		_ = w.WriteMsg(m)
	})
	egress.Reset()
	defer egress.Reset()
	egress.SetScope(inScope("t.test"))
	p := New(Options{Resolvers: []string{res}, PerSecond: -1, Timeout: time.Second})
	p.TraceRoots = []string{root}
	p.TracePort = leafPort
	c := p.Trace(context.Background(), "www.t.test", dns.TypeA, 8)
	if len(c.Data) != 2 || len(c.Data[1].A) != 1 || c.Data[1].A[0] != "192.0.2.7" {
		t.Errorf("the trace took %d steps and did not reach the answer", len(c.Data))
	}
	if counts, _ := egress.Held(); counts[egress.HeldName] != 0 {
		t.Errorf("a name was held: %v", counts)
	}
}

// A trace asks the servers each delegation names, by name and address, about
// the traced name only: they are the zone's own, not targets, so the scope
// does not hold their address. A server outside the scope gets one question,
// the traced name's, and its answer is the trace's.
func TestTraceAsksAServerTheDelegationNamesOutsideTheScope(t *testing.T) {
	var mu sync.Mutex
	var asked []string
	leaf := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		mu.Lock()
		asked = append(asked, dns.TypeToString[r.Question[0].Qtype]+" "+r.Question[0].Name)
		mu.Unlock()
		m := new(dns.Msg)
		m.SetReply(r)
		rr, _ := dns.NewRR("www.t.test. 60 IN A 192.0.2.7")
		m.Answer = append(m.Answer, rr)
		_ = w.WriteMsg(m)
	})
	_, leafPort, _ := net.SplitHostPort(leaf)
	root := serve(t, func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		ns, _ := dns.NewRR("t.test. 60 IN NS ns1.dnshost.net.")
		glue, _ := dns.NewRR("ns1.dnshost.net. 60 IN A 127.0.0.1")
		m.Ns = append(m.Ns, ns)
		m.Extra = append(m.Extra, glue)
		_ = w.WriteMsg(m)
	})
	egress.Reset()
	defer egress.Reset()
	egress.SetScope(inScope("t.test")) // neither dnshost.net nor 127.0.0.1 is in it
	p := New(Options{Resolvers: []string{root}, PerSecond: -1, Timeout: time.Second})
	p.TraceRoots = []string{root}
	p.TracePort = leafPort
	c := p.Trace(context.Background(), "www.t.test", dns.TypeA, 8)
	if len(c.Data) != 2 || len(c.Data[1].A) != 1 || c.Data[1].A[0] != "192.0.2.7" {
		t.Fatalf("the trace took %d steps and did not reach the answer", len(c.Data))
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0] != "A www.t.test." {
		t.Errorf("the server a delegation names was asked %v: want the traced name only", asked)
	}
}
