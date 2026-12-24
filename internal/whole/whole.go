// Package whole goes from a domain to all that is under it: the names, what
// their front pages show, the ports of their machines, and each site that is
// not the same as another.
package whole

import (
	"cmp"
	"context"
	_ "embed"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
)

//go:embed edges.txt
var edgeList string

type edge struct {
	of  string
	net netip.Prefix
}

var edges = sync.OnceValue(func() (all []edge) {
	for _, l := range strings.Split(strings.TrimSpace(edgeList), "\n") {
		of, p, _ := strings.Cut(l, " ")
		all = append(all, edge{of, netip.MustParsePrefix(p)})
	}
	return all
})

// Edge says which content network an address belongs to, "" for none known.
func Edge(a netip.Addr) string {
	a = a.Unmap()
	for _, e := range edges() {
		if e.net.Contains(a) {
			return e.of
		}
	}
	return ""
}

// A Name is one that is there, and where it points.
type Name struct {
	Name string
	Addr []netip.Addr
}

// A Site is a web server under a name. Two with one face show the same page.
type Site struct {
	URL  *url.URL
	Face string
}

// Steps are what the run is made of.
type Steps struct {
	Names  func(ctx context.Context) []Name
	Fronts func(ctx context.Context, names []string) []Site
	// Ports calls the machines and gives the web servers that are not at the
	// usual ports, by address.
	Ports func(ctx context.Context, all []netip.Addr) []Site
	Read  func(ctx context.Context, s Site)
	// Skipped is told of what is left out, and why.
	Skipped func(name, why string)
	// Private lets names count that point into a private network: that is not
	// the target's when seen from here.
	Private bool
	AtOnce  int // sites read at the same time
}

// Of the time there is, so much may be over when a part ends, and a site is
// read for so long at least. What a part does not use the later ones have. All
// are choices.
const (
	tillNames  = 0.25
	tillFronts = 0.35
	tillPorts  = 0.5
	leastRead  = time.Minute
)

// Sum says what was done.
type Sum struct {
	Names    int            `json:"names"`
	Machines int            `json:"machines"`
	Edges    map[string]int `json:"edges,omitempty"` // machines of content networks: not called
	Sites    int            `json:"sites"`
	Alike    int            `json:"alike"` // sites that show the page of another: not read
	Read     int            `json:"read"`
	Unread   []string       `json:"unread,omitempty"` // for want of time
}

// Do goes through the steps.
func (s *Steps) Do(ctx context.Context) (sum Sum) {
	begin := time.Now()
	end, limited := ctx.Deadline()
	part := func(share float64, f func(ctx context.Context)) {
		if ctx.Err() != nil {
			return
		}
		part, stop := context.WithCancel(ctx)
		if limited {
			part, stop = context.WithDeadline(ctx, begin.Add(time.Duration(share*float64(end.Sub(begin)))))
		}
		defer stop()
		f(part)
	}
	var names []Name
	part(tillNames, func(ctx context.Context) { names = s.Names(ctx) })
	sum.Names, sum.Edges = len(names), map[string]int{}
	var ask []string
	at := map[netip.Addr]string{} // the name to call a machine by
	of := map[string]bool{}
	for _, n := range names {
		public := len(n.Addr) == 0
		for _, a := range n.Addr {
			if !s.Private && (a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified()) {
				continue
			}
			public = true
			if e := Edge(a); e != "" {
				if !of[a.String()] {
					of[a.String()] = true
					sum.Edges[e]++
				}
			} else if old, ok := at[a]; !ok || len(n.Name) < len(old) {
				at[a] = n.Name
			}
		}
		if public {
			ask = append(ask, n.Name)
		} else {
			s.Skipped(n.Name, "it points into a private network")
		}
	}
	var sites []Site
	part(tillFronts, func(ctx context.Context) { sites = s.Fronts(ctx, ask) })
	all := make([]netip.Addr, 0, len(at))
	for a := range at {
		all = append(all, a)
	}
	slices.SortFunc(all, netip.Addr.Compare)
	sum.Machines = len(all)
	part(tillPorts, func(ctx context.Context) {
		for _, x := range s.Ports(ctx, all) {
			if a, err := netip.ParseAddr(x.URL.Hostname()); err == nil && at[a] != "" {
				u := *x.URL
				u.Host = at[a] + ":" + x.URL.Port()
				x.URL = &u
			}
			sites = append(sites, x)
		}
	})
	s.read(ctx, sites, &sum)
	return sum
}

// read reads one site of each face, those with short names first: they are
// more often what the others are copies of.
func (s *Steps) read(ctx context.Context, sites []Site, sum *Sum) {
	sum.Sites = len(sites)
	slices.SortStableFunc(sites, func(a, b Site) int {
		return cmp.Or(cmp.Compare(len(a.URL.Host), len(b.URL.Host)), cmp.Compare(a.URL.String(), b.URL.String()))
	})
	seen := map[string]bool{}
	sites = slices.DeleteFunc(sites, func(x Site) bool {
		if x.Face != "" && seen[x.Face] {
			sum.Alike++
			s.Skipped(x.URL.String(), "it shows the page of another site")
			return true
		}
		seen[x.Face] = true
		return false
	})
	var mu sync.Mutex
	var wg sync.WaitGroup
	next, width := 0, max(1, s.AtOnce)
	for range width {
		wg.Go(func() {
			for {
				mu.Lock()
				if next == len(sites) {
					mu.Unlock()
					return
				}
				x, left := sites[next], len(sites)-next
				next++
				one, stop := context.WithCancel(ctx)
				if end, ok := ctx.Deadline(); ok {
					rounds := (left + width - 1) / width
					one, stop = context.WithTimeout(ctx, max(leastRead, time.Until(end)/time.Duration(rounds)))
				}
				if ctx.Err() != nil {
					sum.Unread = append(sum.Unread, x.URL.String())
					mu.Unlock()
					stop()
					continue
				}
				sum.Read++
				mu.Unlock()
				s.Read(one, x)
				stop()
			}
		})
	}
	wg.Wait()
}
