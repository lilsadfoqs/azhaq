package portcol

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/types"
)

// The default scan has two passes: the ports of portscan.DefaultPorts on every
// address, then every other TCP port of each address that answered, which is one
// with an open port. An address that answered nothing is not asked again.

var fullPorts = sync.OnceValue(func() []int {
	all := make([]int, 65535)
	for i := range all {
		all[i] = i + 1
	}
	return all
})

// passOf is n when the scan has two passes, else 0 (no pass is named).
func (c *Collector) passOf(n int) int {
	if c.Escalate {
		return n
	}
	return 0
}

// escalates says whether an address goes on to the second pass: the scan has one,
// the address answered (an open port in this run's first pass, or in the stopped
// run's one), and was not held to ports of its own, to the web ports of a CDN or
// to a threshold of open ports. key is the name its ports are looked up under.
func (c *Collector) escalates(key string, edge bool, s *scan, prior Prior) bool {
	if !c.Escalate || !s.up || s.capped || c.Discover == DiscoverOnly || edge && c.ExcludeCDN {
		return false
	}
	if _, own := c.PortsFor[key]; own {
		return false
	}
	return len(s.open) > 0 || len(prior.Open) > 0
}

// rest are the ports the second pass asks of an address: every one that the first
// pass (all) and a stopped run (prior) did not, the scope allows and -ep leaves in.
func (c *Collector) rest(host, ip string, all []int, prior Prior) []int {
	out := without(without(fullPorts(), all), prior.Asked)
	if len(c.NoPorts) > 0 {
		out = slices.DeleteFunc(out, func(p int) bool { return c.NoPorts[p] })
	}
	out, _ = inScope(host, ip, out)
	return out
}

// second is the second pass of an address that answered: it asks the ports rest
// gives and adds what answers to s. A limit that stops it is s's error, and s
// says how far it went (asked2). The ports the first pass asked (ports) are
// kept in the row it leaves, so that a resume asks the rest and no more.
func (c *Collector) second(ctx context.Context, emit func(types.Observation) error, host, ip string, all, ports []int, prior Prior, resumed bool, s *scan, name string, edge bool, prefix string, found func(portscan.Open)) {
	s.pass2 = true
	s.rest = c.rest(host, ip, all, prior)
	if len(s.rest) == 0 {
		return
	}
	prior2 := afterFirst(ports, prior, resumed, s)
	// The first pass is kept now: what answered, and that the second has not begun.
	cp := c.checkpoint(emit, host, ip, s.rest, prior2, true, name, edge, prefix, 2)
	cp(portscan.Progress{})
	r, err := c.Scanner.ScanEachFn(portscan.WithProgress(ctx, cp), host, ip, s.rest, found)
	s.open = append(s.open, r.Open...)
	sort.Slice(s.open, func(i, j int) bool { return s.open[i].Port < s.open[j].Port })
	s.silent = append(s.silent, r.Silent...)
	s.unprobed += r.Unprobed
	s.capped = s.capped || r.Threshold
	s.asked2, s.err = r.Asked, err
}

// afterFirst is what an address has asked and found once its first pass is done.
func afterFirst(ports []int, prior Prior, resumed bool, s *scan) Prior {
	p := Prior{Asked: append(slices.Clone(prior.Asked), ports...), Open: slices.Clone(s.open)}
	if resumed {
		p.Open = append(slices.Clone(prior.Open), s.open...)
	}
	return p
}

// keepFirst keeps, for an address whose second pass a stop came before, that
// its first pass was asked whole: a resume goes on to the second and does not
// ask the first again.
func (c *Collector) keepFirst(emit func(types.Observation) error, host, ip string, all, ports []int, prior Prior, resumed bool, s *scan, name string, edge bool, prefix string) {
	rest := c.rest(host, ip, all, prior)
	if len(rest) == 0 {
		return
	}
	c.checkpoint(emit, host, ip, rest, afterFirst(ports, prior, resumed, s), true, name, edge, prefix, 2)(portscan.Progress{})
}

// all is every port an address was asked when it went on to the second pass.
func (c *Collector) allAsked(host, ip string, all []int) []int {
	return slices.Concat(all, c.rest(host, ip, all, Prior{}))
}

// Left is what a limit left of a scan, by the pass it cut (index 0 is a scan with
// no second pass): the part-asked addresses and their ports, and the addresses
// of a stopped block that were never reached. Ports counts both, an address
// never reached having every one of the first ports left. CutNote and NotAsked
// both read it, so the summary's two accounts of a stop are one count.
type Left struct {
	Addrs, Unreached, Ports [3]int
}

// leftOf reads Left from the stored rows of the scans a limit stopped. A
// part-asked address is the latest partial row of it (a whole scan after it
// leaves none), unless its block lists it as finished. Of a stopped block, the
// addresses with neither a place among the finished nor a row are not reached.
func leftOf(obs []types.StoredObservation, first int) Left {
	type held struct {
		prefix      string
		pass, ports int
	}
	type block struct {
		pass, of int
		done     map[int]bool // the places the block lists as finished
		seen     map[int]bool // the places of the addresses that have a row
	}
	byIP := map[string]held{}
	blocks := map[string]*block{}
	at := func(prefix string) *block {
		if blocks[prefix] == nil {
			blocks[prefix] = &block{seen: map[int]bool{}}
		}
		return blocks[prefix]
	}
	for _, o := range obs {
		if o.Collector != Name || o.Kind != "ports" {
			continue
		}
		row, err := portscan.ParseRow(o.Payload)
		if err != nil {
			continue
		}
		switch {
		case row.Range:
			if !row.Stopped {
				delete(blocks, row.Prefix) // the block ended whole
				continue
			}
			b := at(row.Prefix)
			if done, err := places(row.Swept); err == nil {
				b.done = make(map[int]bool, len(done))
				for _, n := range done {
					b.done[n] = true
				}
			}
			if row.AddressesOf > 0 {
				b.of, b.pass = row.AddressesOf, min(row.Pass, 2)
			}
		case row.IP == "":
		case row.Partial:
			n := row.PortsLeft
			if row.Pass == 0 {
				done, _ := places(row.Asked)
				n = max(first-len(done), 0)
			}
			byIP[row.IP] = held{row.Prefix, min(row.Pass, 2), n}
			if n, ok := placeOf(row.Prefix, row.IP); ok {
				at(row.Prefix).seen[n] = true
			}
		default:
			delete(byIP, row.IP) // a whole scan came after it
			if n, ok := placeOf(row.Prefix, row.IP); ok {
				at(row.Prefix).seen[n] = true
			}
		}
	}
	var l Left
	for ip, h := range byIP {
		if b := blocks[h.prefix]; h.ports == 0 || b != nil && finishedIn(b.done, h.prefix, ip) {
			continue
		}
		l.Addrs[h.pass]++
		l.Ports[h.pass] += h.ports
	}
	for _, b := range blocks {
		if b.of == 0 {
			continue
		}
		reached := maps.Clone(b.done)
		if reached == nil {
			reached = map[int]bool{}
		}
		maps.Copy(reached, b.seen)
		n := max(b.of-len(reached), 0)
		l.Unreached[b.pass] += n
		l.Ports[b.pass] += n * first
	}
	return l
}

// CutNote says what a limit left of the default scan's passes, from the rows of
// the scans it stopped: the addresses of the pass it cut and its ports, as
// NotAsked counts them. first is the ports of the first pass of each address.
// "" when no row names a pass.
func CutNote(obs []types.StoredObservation, first int) string {
	l := leftOf(obs, first)
	var parts []string
	total := 0
	if l.Addrs[1] > 0 || l.Unreached[1] > 0 {
		var what []string
		if l.Addrs[1] > 0 {
			what = append(what, nOf(l.Addrs[1], "address", "addresses")+" with ports left")
		}
		if l.Unreached[1] > 0 {
			what = append(what, nOf(l.Unreached[1], "address", "addresses")+" of the range not reached")
		}
		parts = append(parts, fmt.Sprintf("pass 1 of 2 (%d ports of each address) was cut: %s (%s not asked); pass 2, every port of each address that answers, had not begun there", len(portscan.DefaultPorts()), strings.Join(what, " and "), nOf(l.Ports[1], "port", "ports")))
		total += l.Ports[1]
	}
	if l.Addrs[2] > 0 || l.Unreached[2] > 0 {
		parts = append(parts, fmt.Sprintf("pass 2 of 2 (every port of the addresses that answered pass 1) was cut: %s with ports left (%s not asked)", nOf(l.Addrs[2]+l.Unreached[2], "address", "addresses"), nOf(l.Ports[2], "port", "ports")))
		total += l.Ports[2]
	}
	if len(parts) == 2 {
		parts = append(parts, nOf(total, "port", "ports")+" not asked in all")
	}
	return strings.Join(parts, "; ")
}

func nOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// NotAsked counts, from the rows of the scans a limit stopped, the addresses
// that still have ports not asked and those ports: the addresses a stopped scan
// left part-asked (a row says how many ports it had left, or which it asked of
// the first ports ports), and those of a stopped block it never reached, which
// have all of the first ports left. An address its block lists as finished has
// none left, whatever its last checkpoint said.
func NotAsked(obs []types.StoredObservation, first int) (addrs, ports int) {
	l := leftOf(obs, first)
	for i := range l.Ports {
		addrs += l.Addrs[i] + l.Unreached[i]
		ports += l.Ports[i]
	}
	return addrs, ports
}

// placeOf is the place (from 1) of ip in the block prefix, as a block lists the
// addresses it finished; false when ip is not in it.
func placeOf(prefix, ip string) (int, bool) {
	pf, err := netip.ParsePrefix(prefix)
	a, err2 := netip.ParseAddr(ip)
	if err != nil || err2 != nil || !pf.Contains(a) {
		return 0, false
	}
	base, at := pf.Masked().Addr().AsSlice(), a.AsSlice()
	if n := len(at) - 8; n > 0 && !slices.Equal(at[:n], base[:n]) {
		return 0, false // further into the block than a place can say
	}
	return int(low64(at)-low64(base)) + 1, true
}

// low64 is the last eight bytes of an address as a number.
func low64(b []byte) uint64 {
	if len(b) > 8 {
		b = b[len(b)-8:]
	}
	var n uint64
	for _, x := range b {
		n = n<<8 | uint64(x)
	}
	return n
}

// finishedIn says whether the block prefix lists ip, by its place in it, as finished.
func finishedIn(set map[int]bool, prefix, ip string) bool {
	n, ok := placeOf(prefix, ip)
	return ok && set[n]
}
