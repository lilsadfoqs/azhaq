package portcol

import (
	"maps"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/types"
)

// A sweep the budget stopped for the reserve it held for web services may be
// run again in the same run, once the reserve is given back (the engine's
// regain). It goes on from the row it kept, as azhaq resume does, so the rows
// a run writes are learnt here as they are emitted: what resume reads from the
// workspace (Priors, Swept) is in memory before the task is run again.

// learn notes a row the scan writes. A partial row is what a stopped scan
// asked and found; a whole one ends it. A checkpoint is a scan still going
// and says nothing about the next.
func (c *Collector) learn(o types.Observation) {
	if o.Collector != Name || o.Kind != "ports" {
		return
	}
	if !o.Keep {
		// A whole row ends a prior or a swept block; with none, it ends nothing.
		c.mu.Lock()
		none := len(c.Prior) == 0 && len(c.Swept) == 0
		c.mu.Unlock()
		if none {
			return
		}
	}
	row, err := portscan.ParseRow(o.Payload)
	if err != nil || row.Checkpoint {
		return
	}
	one := []types.StoredObservation{{Observation: o}}
	c.mu.Lock()
	defer c.mu.Unlock()
	if row.Range {
		if row.Prefix == "" {
			return
		}
		sw, ok := Swept(one, time.Time{})[row.Prefix]
		if _, had := c.Swept[row.Prefix]; !ok && !had {
			return
		}
		if !c.ownSwept { // the map Apply was given is the caller's: copy it once
			c.Swept, c.ownSwept = maps.Clone(c.Swept), true
			if c.Swept == nil {
				c.Swept = map[string]Sweep{}
			}
		}
		if ok {
			c.Swept[row.Prefix] = sw
		} else {
			delete(c.Swept, row.Prefix)
		}
		c.sweptIP = sweptAddrs(c.Swept)
		return
	}
	if row.IP == "" {
		return
	}
	p, ok := Priors(one)[row.IP]
	if _, had := c.Prior[row.IP]; !ok && !had {
		return
	}
	if !c.ownPrior {
		c.Prior, c.ownPrior = maps.Clone(c.Prior), true
		if c.Prior == nil {
			c.Prior = map[string]Prior{}
		}
	}
	if ok {
		c.Prior[row.IP] = p
	} else {
		delete(c.Prior, row.IP)
	}
}

// priorOf is what a scan a limit stopped found and asked of ip.
func (c *Collector) priorOf(ip string) (Prior, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.Prior[ip]
	return p, ok
}

// sweptOf is what a stopped scan of the block prefix had finished.
func (c *Collector) sweptOf(prefix string) Sweep {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.Swept[prefix]
}

func (c *Collector) priorUDP(ip string) portscan.UDPPrior {
	p, _ := c.priorOf(ip)
	return p.UDP
}
