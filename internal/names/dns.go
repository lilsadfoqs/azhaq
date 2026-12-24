// Package names finds the names under a domain: from what others have already
// written down, from DNS itself, and by trying likely ones.
package names

import (
	"context"
	"math/rand/v2"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Resolvers that answer without a filter of their own.
var Resolvers = []string{"1.1.1.1:53", "1.0.0.1:53", "8.8.8.8:53", "8.8.4.4:53", "9.9.9.10:53", "149.112.112.10:53"}

// Reply is what DNS says about one name.
type Reply struct {
	OK    bool // a server answered: the name is there, or it is not
	There bool
	Addr  []netip.Addr
	Alias []string // where CNAMEs lead, in order
	Names []string // from PTR, MX, NS and TXT
}

type server struct {
	conn    net.Conn
	mu      sync.Mutex
	waiting map[uint16]chan []byte
	// room is how many questions may be open: more while it answers, half
	// when it does not.
	room, open float64
	// Lost questions had no answer in time; failed ones had one that says nothing.
	asked, lost, failed int
	free                *sync.Cond
}

// DNS asks several servers, each as fast as it answers.
type DNS struct {
	servers []*server
	Timeout time.Duration
	mu      sync.Mutex
	Asked   int
}

func NewDNS(addrs []string) (*DNS, error) {
	d := &DNS{Timeout: 2 * time.Second}
	for _, a := range addrs {
		c, err := net.Dial("udp", a)
		if err != nil {
			continue
		}
		s := &server{conn: c, waiting: map[uint16]chan []byte{}, room: 50}
		s.free = sync.NewCond(&s.mu)
		go s.read()
		d.servers = append(d.servers, s)
	}
	if len(d.servers) == 0 {
		return nil, net.ErrClosed
	}
	return d, nil
}

func (d *DNS) Close() {
	for _, s := range d.servers {
		s.conn.Close()
	}
}

func (s *server) read() {
	b := make([]byte, 65535)
	for {
		n, err := s.conn.Read(b)
		if err != nil {
			if strings.Contains(err.Error(), "refused") {
				continue
			}
			return
		}
		if n < 12 {
			continue
		}
		id := uint16(b[0])<<8 | uint16(b[1])
		s.mu.Lock()
		if c := s.waiting[id]; c != nil {
			delete(s.waiting, id)
			c <- append([]byte(nil), b[:n]...)
		}
		s.mu.Unlock()
	}
}

func (s *server) ask(ctx context.Context, q dnsmessage.Question, wait time.Duration) []byte {
	s.mu.Lock()
	for s.open >= s.room {
		s.free.Wait()
	}
	s.open++
	id := uint16(rand.Uint32())
	for s.waiting[id] != nil {
		id++
	}
	c := make(chan []byte, 1)
	s.waiting[id] = c
	s.mu.Unlock()
	m := dnsmessage.Message{Header: dnsmessage.Header{ID: id, RecursionDesired: true}, Questions: []dnsmessage.Question{q}}
	var got []byte
	if b, err := m.Pack(); err == nil {
		s.conn.Write(b)
		t := time.NewTimer(wait)
		select {
		case got = <-c:
		case <-t.C:
		case <-ctx.Done():
		}
		t.Stop()
	}
	s.mu.Lock()
	delete(s.waiting, id)
	s.open--
	if got != nil {
		s.room = min(s.room+1/s.room, 1000)
	} else if ctx.Err() == nil {
		s.room = max(s.room*0.98, 10)
		s.lost++
	}
	s.asked++
	s.free.Broadcast()
	s.mu.Unlock()
	return got
}

// Ask gives the first answer that says whether the name is there. Servers
// that fail or refuse are passed over; when all did, they get a rest.
func (d *DNS) Ask(ctx context.Context, name string, kind dnsmessage.Type) Reply {
	n, err := dnsmessage.NewName(name + ".")
	if err != nil {
		return Reply{}
	}
	at := d.freest()
	for try := range 3 * len(d.servers) {
		if try > 0 && try%len(d.servers) == 0 {
			select {
			case <-ctx.Done():
			case <-time.After(d.Timeout / 8 << (2 * (try / len(d.servers)))):
			}
		}
		if ctx.Err() != nil {
			break
		}
		d.mu.Lock()
		d.Asked++
		d.mu.Unlock()
		s := d.servers[(at+try)%len(d.servers)]
		b := s.ask(ctx, dnsmessage.Question{Name: n, Type: kind, Class: dnsmessage.ClassINET}, d.Timeout)
		if r := parse(b); r.OK {
			return r
		}
		if b != nil {
			s.mu.Lock()
			s.failed++
			s.mu.Unlock()
		}
	}
	return Reply{}
}

// Load says how each server did.
func (d *DNS) Load() map[string]map[string]int {
	out := map[string]map[string]int{}
	for _, s := range d.servers {
		s.mu.Lock()
		out[s.conn.RemoteAddr().String()] = map[string]int{"asked": s.asked, "lost": s.lost, "failed": s.failed}
		s.mu.Unlock()
	}
	return out
}

func (d *DNS) freest() int {
	best, most := 0, -1.0
	for i, k := rand.IntN(len(d.servers)), 0; k < len(d.servers); i, k = (i+1)%len(d.servers), k+1 {
		s := d.servers[i]
		s.mu.Lock()
		if left := s.room - s.open; left > most || k == 0 {
			best, most = i, left
		}
		s.mu.Unlock()
	}
	return best
}

// Look asks for the addresses of a name, old kind and new.
func (d *DNS) Look(ctx context.Context, name string) Reply {
	r := d.Ask(ctx, name, dnsmessage.TypeA)
	if r.There && len(r.Addr) == 0 {
		six := d.Ask(ctx, name, dnsmessage.TypeAAAA)
		r.Addr = six.Addr
		if len(r.Alias) == 0 {
			r.Alias = six.Alias
		}
	}
	return r
}

func parse(b []byte) Reply {
	var p dnsmessage.Parser
	h, err := p.Start(b)
	if err != nil || h.RCode != dnsmessage.RCodeSuccess && h.RCode != dnsmessage.RCodeNameError {
		return Reply{}
	}
	// A name whose CNAME leads nowhere is there too: Alias says so.
	r := Reply{OK: true, There: h.RCode == dnsmessage.RCodeSuccess}
	p.SkipAllQuestions()
	for {
		rr, err := p.Answer()
		if err != nil {
			break
		}
		switch x := rr.Body.(type) {
		case *dnsmessage.AResource:
			r.Addr = append(r.Addr, netip.AddrFrom4(x.A))
		case *dnsmessage.AAAAResource:
			r.Addr = append(r.Addr, netip.AddrFrom16(x.AAAA))
		case *dnsmessage.CNAMEResource:
			r.Alias = append(r.Alias, clean(x.CNAME.String()))
		case *dnsmessage.PTRResource:
			r.Names = append(r.Names, clean(x.PTR.String()))
		case *dnsmessage.MXResource:
			r.Names = append(r.Names, clean(x.MX.String()))
		case *dnsmessage.NSResource:
			r.Names = append(r.Names, clean(x.NS.String()))
		case *dnsmessage.SOAResource:
			r.Names = append(r.Names, clean(x.NS.String()))
		case *dnsmessage.SRVResource:
			r.Names = append(r.Names, clean(x.Target.String()))
		case *dnsmessage.TXTResource:
			r.Names = append(r.Names, strings.Join(x.TXT, ""))
		}
	}
	sort.Slice(r.Addr, func(i, j int) bool { return r.Addr[i].Less(r.Addr[j]) })
	return r
}

func clean(s string) string { return strings.ToLower(strings.TrimSuffix(s, ".")) }

// backwards is the name under which the owner of an address is written down.
func backwards(a netip.Addr) string {
	const hex = "0123456789abcdef"
	var b strings.Builder
	x := a.AsSlice()
	if a.Is4() {
		for i := 3; i >= 0; i-- {
			b.WriteString(netip.AddrFrom4([4]byte{0, 0, 0, x[i]}).String()[6:] + ".")
		}
		return b.String() + "in-addr.arpa"
	}
	for i := len(x) - 1; i >= 0; i-- {
		b.Write([]byte{hex[x[i]&15], '.', hex[x[i]>>4], '.'})
	}
	return b.String() + "ip6.arpa"
}
