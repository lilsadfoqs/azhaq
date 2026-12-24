package hosts

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"sync"
	"time"
)

// Fact is an open port, the product behind one, or its known holes.
type Fact struct {
	Kind    string   `json:"kind"` // port, product, hole
	Host    string   `json:"host"`
	Port    int      `json:"port"`
	Service string   `json:"service,omitempty"`
	TLS     bool     `json:"tls,omitempty"`
	Names   []string `json:"names,omitempty"` // in its certificate
	Said    string   `json:"said,omitempty"`
	Product string   `json:"product,omitempty"`
	Version string   `json:"version,omitempty"`
	CVE     []string `json:"cve,omitempty"`
	Used    []string `json:"exploited,omitempty"`
	Rule    string   `json:"rule"`
	Check   string   `json:"check"`
}

// Run finds the machines, their ports and what runs there.
type Run struct {
	Scan   *Scan
	Teller *Teller
	Emit   func(Fact)
	Web    func(ctx context.Context, u *url.URL)              // called for each web server; nil: nothing more
	Holes  func(product, version string) (all, used []string) // nil: do not say
	Webs   int                                                // of those, at the same time
	Pause  time.Duration                                      // before a port that said nothing is asked again

	webs chan struct{}
}

// Sum says what was done.
type Sum struct {
	Machines int // that showed themselves
	Quiet    int // that did not
	Ports    int // open
	Calls    int
	NotAsked int // ports not called before the time was over
}

// Do looks at the addresses.
func (r *Run) Do(ctx context.Context, all []netip.Addr) (sum Sum) {
	alive := all
	if len(all) > 1 {
		// Of a range, only the machines that show themselves are called on
		// every port; the others are counted.
		alive = nil
		var mu sync.Mutex
		var wg sync.WaitGroup
		room := make(chan struct{}, 256)
		for _, a := range all {
			room <- struct{}{}
			wg.Go(func() {
				defer func() { <-room }()
				if r.Scan.Alive(ctx, a) {
					mu.Lock()
					alive = append(alive, a)
					mu.Unlock()
				}
			})
		}
		wg.Wait()
	}
	sum.Machines, sum.Quiet = len(alive), len(all)-len(alive)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var mute []netip.AddrPort // open, and nothing was said
	r.webs = make(chan struct{}, max(1, r.Webs))
	begin := time.Now()
	sum.NotAsked = r.Scan.Ports(ctx, alive, func(at netip.AddrPort) {
		mu.Lock()
		sum.Ports++
		mu.Unlock()
		wg.Go(func() {
			if s := r.Teller.Tell(ctx, at); s.Name != "" {
				r.tell(ctx, at, s)
			} else {
				mu.Lock()
				mute = append(mute, at)
				mu.Unlock()
			}
		})
	})
	wg.Wait()
	// A service that has just started, or was busy with all the calls, says
	// more when it is asked again.
	if d := r.Pause - time.Since(begin); len(mute) > 0 && d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
		}
	}
	for _, at := range mute {
		wg.Go(func() { r.tell(ctx, at, r.Teller.Tell(ctx, at)) })
	}
	wg.Wait()
	sum.Calls = r.Scan.Calls
	return sum
}

// tell writes what a port said, and has a web server read.
func (r *Run) tell(ctx context.Context, at netip.AddrPort, s Service) {
	name, port := at.Addr().String(), int(at.Port())
	check := fmt.Sprintf("nc -zv %s %d", name, port)
	r.Emit(Fact{Kind: "port", Host: name, Port: port, Service: s.Name, TLS: s.TLS, Names: s.Names, Said: s.Said, Rule: "scan", Check: check})
	if s.Product != "" {
		r.Emit(Fact{Kind: "product", Host: name, Port: port, Product: s.Product, Version: s.Version, Rule: "says " + s.Name, Check: check})
		if r.Holes != nil {
			if all, used := r.Holes(s.Product, s.Version); len(all) > 0 {
				r.Emit(Fact{Kind: "hole", Host: name, Port: port, Product: s.Product, Version: s.Version, CVE: all, Used: used, Rule: "version", Check: check})
			}
		}
	}
	if s.Name == "http" && r.Web != nil {
		u := &url.URL{Scheme: "http", Host: net.JoinHostPort(name, strconv.Itoa(port)), Path: "/"}
		if s.TLS {
			u.Scheme = "https"
		}
		r.webs <- struct{}{}
		defer func() { <-r.webs }()
		r.Web(ctx, u)
	}
}

// Addresses reads an address or a range.
func Addresses(s string) (all []netip.Addr, err error) {
	if a, err := netip.ParseAddr(s); err == nil {
		return []netip.Addr{a}, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return nil, err
	}
	p = p.Masked()
	if n := p.Addr().BitLen() - p.Bits(); n > 16 {
		return nil, fmt.Errorf("%s holds more than 65,536 addresses: name a smaller range", s)
	}
	for a := p.Addr(); p.Contains(a); a = a.Next() {
		all = append(all, a)
	}
	if p.Addr().Is4() && p.Bits() < 31 { // the first and the last are nobody's
		all = all[1 : len(all)-1]
	}
	return all, nil
}
