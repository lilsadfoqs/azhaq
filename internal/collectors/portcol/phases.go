package portcol

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/types"
)

// A name's addresses are scanned in two phases, so that under a request cap
// every address is asked its first pass before any is asked a second: the first
// pass of each address, then the second pass of each that answered. An address
// that goes on to a second pass keeps its claim (claimHold) between the phases,
// so that no other task asks it the same ports meanwhile.
//
// Nothing waits for another task while it holds a claim, so no cycle can form:
//   - in the first phase an address another task is still scanning is not
//     waited for (errBusy): it is left for after the second phase, when this
//     task holds nothing;
//   - in the second phase a task waits only for the first passes of the others
//     (beforePass2), none of which waits for a claim: a task in its first phase
//     never waits, and one that waits for a claim has let go of its count.
//
// A claim is ended by whoever holds it: by the second pass, or by abandon.

var errTaskEnded = errors.New("the task holding this address ended before it was asked")

// claimHold is a claim kept between an address's first pass and its second.
type claimHold struct {
	c    *Collector
	ip   string
	s    *scan // the claim, which other tasks wait on
	r    *scan // what the first pass found; the second adds to it
	end  func()
	over bool
}

// finish ends the claim with what r holds now, after the second pass.
func (h *claimHold) finish() (*scan, error) {
	h.over = true
	h.s.fill(h.r)
	close(h.s.done)
	if h.s.err == nil {
		h.c.settle(h.s)
	}
	h.end()
	return h.s, h.s.err
}

// abandon ends a claim whose second pass will not be run, with err: the tasks
// waiting for it get err, and a later run asks the address again.
func (h *claimHold) abandon(err error) {
	if h.over {
		return
	}
	h.over = true
	h.r.err = err
	h.s.fill(h.r)
	close(h.s.done)
	h.c.forget(h.ip)
	h.end()
}

// addrScan is one address of a name between its phases.
type addrScan struct {
	ip         string
	found      func(portscan.Open)
	all, ports []int // the first pass's ports, and those a stopped run left of them
	outScope   int
	prior      Prior
	resumed    bool
	s          *scan
	h          *claimHold // non-nil: the second pass is to come
}

// nameScan is the scan of the addresses of one name.
type nameScan struct {
	c        *Collector
	host     string
	name     string // the CDN or WAF the name is behind, if any
	edge     bool
	unrouted []string
	emit     func(types.Observation) error
	found    func(portscan.Open)
	sent     *handed
	meta     types.RunMeta
	later    []*addrScan // first pass done, second to come, claim held
	todo     int         // addresses of the name whose row is still to be written
}

func (n *nameScan) run(ctx context.Context, ips []string) (types.RunMeta, error) {
	n.todo = len(ips)
	// The task counts as asking its first pass until its last address has had it.
	hold := n.c.enterPass1(ctx)
	defer hold()
	defer func() {
		for _, a := range n.later {
			a.h.abandon(cmp.Or(ctx.Err(), errTaskEnded))
		}
	}()
	var busy []string
	for _, ip := range ips {
		a, err := n.first(ctx, ip, false)
		switch {
		case errors.Is(err, errBusy):
			busy = append(busy, ip)
		case err != nil:
			return n.fail(ctx, a, err)
		case a.h != nil:
			n.later = append(n.later, a)
		default:
			if over, meta, err := n.row(ctx, a); over {
				return meta, err
			}
		}
	}
	hold()
	for _, a := range n.later {
		n.c.beforePass2(ctx)
		n.c.second(ctx, n.emit, n.host, a.ip, a.all, a.ports, a.prior, a.resumed, a.h.r, n.name, n.edge, "", a.found)
		var err error
		if a.s, err = a.h.finish(); err != nil {
			return n.fail(ctx, a, err)
		}
		if over, meta, err := n.row(ctx, a); over {
			return meta, err
		}
	}
	n.later = nil
	// The addresses another task held are waited for now that this task holds none.
	for _, ip := range busy {
		a, err := n.first(ctx, ip, true)
		if err == nil && a.h != nil {
			n.later = []*addrScan{a}
			n.c.beforePass2(ctx)
			n.c.second(ctx, n.emit, n.host, a.ip, a.all, a.ports, a.prior, a.resumed, a.h.r, n.name, n.edge, "", a.found)
			a.s, err = a.h.finish()
		}
		if err != nil {
			return n.fail(ctx, a, err)
		}
		if over, meta, err := n.row(ctx, a); over {
			return meta, err
		}
	}
	return n.meta, nil
}

// first is an address's first pass, up to the claim being kept for the second.
func (n *nameScan) first(ctx context.Context, ip string, wait bool) (*addrScan, error) {
	c, host := n.c, n.host
	a := &addrScan{ip: ip}
	a.found = func(o portscan.Open) {
		c.reserveWeb(host, ip, o)
		n.found(o)
	}
	ports := c.portsOf(host)
	if n.edge && c.ExcludeCDN {
		ports = cdnPorts
	}
	ports, a.outScope = inScope(host, ip, ports)
	// A scan an earlier run stopped asks only the ports it had not.
	a.all = ports
	a.prior, a.resumed = c.priorOf(ip)
	if a.resumed {
		ports = without(ports, a.prior.Asked)
	}
	a.ports = ports
	sctx := portscan.WithProgress(ctx, c.checkpoint(n.emit, host, ip, a.all, a.prior, a.resumed, n.name, n.edge, "", c.passOf(1)))
	// The second pass of the default scan: every other port of an address that answered.
	more := func(sc *scan) bool { return c.escalates(host, n.edge, sc, a.prior) }
	var err error
	switch {
	case len(ports) == 0:
		// Every port is outside the scope, or a stopped run asked them all: nothing
		// to ask in the first pass, and the second goes on from what it found.
		// Through the claim: a range holding the address goes on to its second
		// pass too, and two scans of it would ask the same ports twice.
		a.s, a.h, err = c.secondOnce(ctx, host, ip, a.all, a.found, more, wait)
	case c.Discover == DiscoverOff || a.outScope > 0:
		// A host held to some ports is asked those, with no discovery
		// of its own: its 80 and 443 may be outside the scope.
		a.s, a.h, err = c.scanOnce(sctx, host, ip, ports, a.found, more, wait)
	default:
		a.s, a.h, err = c.discoverOnce(sctx, host, ip, ports, a.found, more, wait)
	}
	if a.h != nil {
		a.s = nil // not shared yet
	}
	return a, err
}

// fail ends the task for a scan that did not finish: err is what a is left
// with. The addresses still held between the phases are given up with a row of
// what they have, which a resume goes on from.
func (n *nameScan) fail(ctx context.Context, a *addrScan, err error) (types.RunMeta, error) {
	c := n.c
	n.park(err)
	if ctx.Err() != nil {
		return types.RunMeta{Status: types.StatusCancelled}, err
	}
	c.forget(a.ip)
	if stopped(err) {
		// Stopped by -max-requests or the kill file: what it found is
		// kept, with the ports it asked, and azhaq resume asks the rest.
		if row := c.partialRow(n.host, a.ip, a.all, a.ports, a.s, a.prior, a.resumed, n.name, n.edge); row != nil {
			n.keep(row)
		}
		return types.RunMeta{Status: types.StatusCapped}, err
	}
	// A scan that failed (a proxy that cannot be reached) has no ports to
	// call closed.
	return types.RunMeta{Status: types.StatusError, Error: err.Error()}, err
}

// park gives up the claims held between the phases, as a scan stopped in its
// second pass before it asked a port: the first pass is kept, whole.
func (n *nameScan) park(err error) {
	c := n.c
	for _, a := range n.later {
		if a.h.over {
			continue
		}
		r := a.h.r
		r.pass2, r.rest = true, c.rest(n.host, a.ip, a.all, a.prior)
		a.h.abandon(err)
		// With no port left for the second pass, the first pass's own checkpoint says
		// all there is, as keepFirst leaves it.
		if len(r.rest) == 0 {
			continue
		}
		if row := c.partialRow(n.host, a.ip, a.all, a.ports, r, a.prior, a.resumed, n.name, n.edge); row != nil {
			n.keep(row)
		}
	}
}

func (n *nameScan) keep(row map[string]any) {
	raw, _ := json.Marshal(row)
	_ = n.emit(types.Observation{Collector: Name, Source: "tcp", Kind: "ports", Payload: raw, Confidence: 0.95, ObservedAt: time.Now().UTC(), Keep: true})
}

// row finishes an address: its UDP ports, its row and the hints its open ports
// give. over says the task ends here, with meta and err.
func (n *nameScan) row(ctx context.Context, a *addrScan) (over bool, meta types.RunMeta, err error) {
	c, host, ip := n.c, n.host, a.ip
	s, ports := a.s, a.ports
	if a.resumed {
		s, ports = withPrior(s, a.prior), a.all
	}
	if s.pass2 {
		ports = c.allAsked(host, ip, a.all)
	}
	var udp portscan.UDPReport
	if len(c.UDPPorts) > 0 && !n.edge && s.up && c.Discover != DiscoverOnly {
		var uerr error
		if udp, uerr = c.scanUDPOnce(ctx, host, ip); uerr != nil {
			// A deadline or a signal keeps what the scan held, as a limit does.
			cut := ctx.Err() != nil
			if !cut && stopped(uerr) || cut && udpHeld(udp) {
				// What the UDP scan found and asked is kept; azhaq resume asks the rest.
				c.forget(ip)
				n.park(uerr)
				row := c.row(host, ip, ports, s, n.name, n.edge)
				c.udpRow(row, udp, len(c.UDPPorts))
				c.markPartial(row, ports)
				n.keep(row)
				status := types.StatusCapped
				if cut {
					status = types.StatusCancelled
				}
				return true, types.RunMeta{Status: status}, uerr
			}
			if cut {
				n.park(uerr)
				return true, types.RunMeta{Status: types.StatusCancelled}, uerr
			}
		}
	}
	row := c.row(host, ip, ports, s, n.name, n.edge)
	if len(c.UDPPorts) > 0 && !n.edge && s.up && c.Discover != DiscoverOnly {
		c.udpRow(row, udp, len(c.UDPPorts))
	}
	c.quietNote(row, ports)
	if s.unprobed > 0 {
		row["unprobed"] = s.unprobed
	}
	if a.outScope > 0 {
		row[outScopeKey] = a.outScope
	}
	if len(n.unrouted) > 0 {
		row[unroutedKey] = n.unrouted
	}
	if n.todo--; n.todo > 0 {
		// A later address may stop the task, which drops the rows it holds but the
		// kept ones: this one keeps that it asked every port, so azhaq resume does
		// not ask them again.
		done := maps.Clone(row)
		c.markPartial(done, ports)
		done[CheckpointKey] = true
		n.keep(done)
	}
	raw, _ := json.Marshal(row)
	if err := n.emit(types.Observation{
		Collector: Name, Source: "tcp", Kind: "ports", Payload: raw, Confidence: 0.95, ObservedAt: time.Now().UTC(),
	}); err != nil {
		return true, n.meta, err
	}
	n.meta.EmitCount++
	n.meta.NextHints = append(n.meta.NextHints, n.sent.hand(ctx, hintsOf(host, s.open))...)
	return false, n.meta, nil
}
