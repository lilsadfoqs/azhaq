package web

import (
	"context"
	"errors"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A gate lets so many requests to one server be under way at a time. A server
// that does one thing after another answers no more when more are asked at once:
// each only waits longer, in the end for longer than anybody waits. So when
// answers get slow half as many are let in, and it stays so if the server gives
// about as many answers a second as before.
type gate struct {
	mu        sync.Mutex
	free      sync.Cond
	most      int
	limit, in int
	least     int // the lowest limit there was

	skip    int // of those that end, the first so many began under another limit
	n, slow int
	ok      int  // of n, those with an answer
	full    bool // it kept somebody waiting
	since   time.Time

	tried bool    // the limit was lowered just now
	was   float64 // answers a second before that
	rest  int     // windows before it is lowered again
}

// These are choices.
const (
	window  = 8   // answers at least that are looked at together
	keepsUp = 0.7 // of the answers a second is about as many
	patient = 20  // windows
)

func newGate(most int) *gate {
	g := &gate{most: most, limit: most, least: most, since: time.Now()}
	g.free.L = &g.mu
	return g
}

func (g *gate) enter() {
	g.mu.Lock()
	for g.in >= g.limit {
		g.full = true
		g.free.Wait()
	}
	g.in++
	g.mu.Unlock()
}

func (g *gate) leave(ok, slow bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.in--
	defer g.free.Broadcast()
	if g.skip > 0 {
		if g.skip--; g.skip == 0 {
			g.begin()
		}
		return
	}
	if g.n++; slow {
		g.slow++
	}
	if ok {
		g.ok++
	}
	if g.n < max(window, g.limit) {
		return
	}
	speed, old := float64(g.ok)/max(time.Since(g.since).Seconds(), 1e-6), g.limit
	lost := g.slow*2 >= g.n && g.ok*2 < g.n // most waited in vain
	switch {
	case g.tried && g.full && !lost && speed < keepsUp*g.was: // it only takes long by itself
		g.limit, g.tried, g.rest = min(g.most, g.limit*2), false, patient
	case g.slow*2 >= g.n && g.limit > 1 && (lost || g.rest == 0):
		g.limit, g.tried, g.was = g.limit/2, true, speed
		g.least = min(g.least, g.limit)
	case g.slow == 0 && g.limit < g.most:
		g.limit, g.tried = min(g.most, g.limit+max(1, g.limit/4)), false
	default:
		g.tried = false
	}
	g.rest = max(0, g.rest-1)
	if g.limit != old {
		g.skip = g.in
	}
	g.begin()
}

func (g *gate) begin() { g.n, g.ok, g.slow, g.full, g.since = 0, 0, 0, false, time.Now() }

// gateOf is the gate of a server.
func (c *Client) gateOf(host string) *gate {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gates[host] == nil {
		if c.gates == nil {
			c.gates = map[string]*gate{}
		}
		c.gates[host] = newGate(max(1, c.conns))
	}
	return c.gates[host]
}

// AtOnce is how few requests at a time a server was given when it was slow; 0:
// it never was.
func (c *Client) AtOnce(host string) int {
	if g := c.gateOf(host); g.least < g.most {
		return g.least
	}
	return 0
}

// failed counts why there was no answer.
func (c *Client) failed(ctx context.Context, err error) {
	if ctx.Err() != nil {
		return
	}
	var timed net.Error
	why := "another reason"
	switch {
	case errors.As(err, &timed) && timed.Timeout() || errors.Is(err, os.ErrDeadlineExceeded):
		why = "too slow"
	case errors.Is(err, syscall.ECONNREFUSED):
		why = "refused"
	case errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || strings.HasSuffix(err.Error(), "EOF"):
		why = "cut off"
	case strings.Contains(err.Error(), "malformed") || strings.Contains(err.Error(), "invalid"):
		why = "not http"
	}
	c.mu.Lock()
	if c.Failed == nil {
		c.Failed = map[string]int{}
	}
	if c.Failed[why]++; why == "cut off" && c.fine {
		c.fine, c.cutAt, c.cut = false, time.Now(), slices.Sorted(maps.Values(c.flying))
	}
	c.mu.Unlock()
}
