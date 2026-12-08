package ledger

import (
	"context"
	"net"
)

// UDP records a datagram about to be sent to addr (ip:port), as TCP does
// a connect.
func UDP(ctx context.Context, host, addr string) error {
	spend(ClassTarget, "udp", collectorOf(ctx), purposeFor(ctx, "udp", "", nil), 1)
	l := Active()
	if l == nil {
		return nil
	}
	ip, _, err := net.SplitHostPort(addr)
	if err != nil {
		ip = addr
	}
	name := host
	if name == "" {
		name = ip
	}
	rule := l.rule(name)
	if rule == "" && name != ip {
		rule = l.rule(ip)
	}
	l.Record(Entry{Kind: "udp", Class: ClassTarget, Target: addr, Host: host, Rule: rule, Collector: collectorOf(ctx), Purpose: purposeFor(ctx, "udp", "", nil)})
	return l.refusal()
}
