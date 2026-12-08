package portcol

import (
	"net"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// Config holds the knobs of a port scan that the zero value leaves at the
// scanner's defaults.
type Config struct {
	Timeout          time.Duration // per connect
	Retries          int           // portscan.Scanner.Retries
	Workers          int           // connects in flight
	MinRate          float64       // the pace is at least this, and never lowers the default or -rate
	Order            portscan.Order
	Seed             int64
	Threshold        int
	Unnamed          int // see portscan.Scanner.Unnamed
	Detect           portscan.Detect
	SourceIP         net.IP
	Payload          []byte
	Proxy, ProxyAuth string

	ExcludeCDN                 bool
	Discover                   Discovery
	IPv4Only, IPv6Only, AllIPs bool
	PortsFor                   map[string][]int
	Prior                      map[string]Prior // azhaq resume: scans a limit stopped
	WebCost                    int              // requests the budget keeps for mapping each web service found open
	Swept                      map[string]Sweep // azhaq resume: blocks a limit stopped
	Escalate                   bool             // after the first pass, every port of each address that answered it (-ports default)
	NoPorts                    []int            // ports never asked (-port-skip)
	PortsFlag                  string           // the option notes name the ports by: -p of the ports command
	Also                       map[string][]int // ports the first pass asks of an address besides the list: those of its URL targets
}

// Apply sets c's knobs from cfg.
func (c *Collector) Apply(cfg Config) {
	c.Prior, c.ownPrior = cfg.Prior, false
	c.WebCost = cfg.WebCost
	c.Swept, c.sweptIP, c.ownSwept = cfg.Swept, sweptAddrs(cfg.Swept), false
	s := c.Scanner
	s.Timeout, s.Retries, s.Workers = cfg.Timeout, cfg.Retries, cfg.Workers
	s.Order, s.Seed, s.Threshold, s.Detect, s.Unnamed = cfg.Order, cfg.Seed, cfg.Threshold, cfg.Detect, cfg.Unnamed
	s.SourceIP, s.Payload = cfg.SourceIP, cfg.Payload
	s.Proxy, s.ProxyAuth = cfg.Proxy, cfg.ProxyAuth
	// A floor under the pace the scan would have anyway: -rate, or the default
	// (which leaves this machine's loopback unpaced), never lower than it. Above
	// the default's start it is the pace; at or under it, the least the adaptive
	// pace backs off to.
	if base := s.Rate; cfg.MinRate > 0 && cfg.MinRate > base && (base > 0 || cfg.MinRate > portscan.DefaultRate) {
		s.Rate = cfg.MinRate
	} else if base == 0 {
		s.MinRate = cfg.MinRate // the default pace backs off no lower
	}
	c.ExcludeCDN, c.Discover = cfg.ExcludeCDN, cfg.Discover
	c.IPv4Only, c.IPv6Only, c.AllIPs = cfg.IPv4Only, cfg.IPv6Only, cfg.AllIPs
	c.PortsFor = cfg.PortsFor
	c.Escalate, c.Also, c.PortsFlag = cfg.Escalate, cfg.Also, cfg.PortsFlag
	c.NoPorts = nil
	for _, p := range cfg.NoPorts {
		if c.NoPorts == nil {
			c.NoPorts = map[int]bool{}
		}
		c.NoPorts[p] = true
	}
}
