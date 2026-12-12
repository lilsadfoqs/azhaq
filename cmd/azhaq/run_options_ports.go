package main

import (
	"flag"
	"time"
)

type runPortsOptions struct {
	portsSpec      *string
	portsUDP       *string
	portRate       *float64
	portMinRate    *float64
	portTimeout    *time.Duration
	portRetries    *int
	portWorkers    *int
	portOrder      *string
	portSeed       *int64
	portSkip       *string
	portThreshold  *int
	portUnnamed    *int
	portDetect     *string
	portCDNFull    *bool
	portExcludeCDN *bool
	portDiscover   *string
	portIP         *string
	portAllIPs     *bool
	portSource     *string
	portProxy      *string
	portProxyAuth  *string
	portPayload    *string
	portsOn        stringsFlag
}

func (o *runPortsOptions) register(fs *flag.FlagSet) {
	o.portsSpec = fs.String("ports", "", "scan TCP ports: default (the top 1000 and the usual ports of the services azhaq names and checks, then every TCP port of each address that answered; what a range or an address among the targets gets when no -ports is given), top-100, top-1000, full or a list of ports, ranges and these names, such as 22,80,8000-8100 or top-100,8888; top-100 and top-1000 leave out the service ports that default adds, and the summary names them (active; the targets given are the scope unless -allow)")
	o.portsUDP = fs.String("ports-udp", "", "ask UDP ports (active): top (about 25 common ones), full or a list of ports, ranges and these names, such as 53,123,161,1-1024 or top,5354; a reply is open, an ICMP unreachable closed, neither open|filtered (-ports none: UDP only)")
	o.portRate = fs.Float64("port-rate", 0, "port connection attempts per second, a fixed ceiling (0: adaptive from 1500 up to 20000 as the answers allow, and 127.0.0.1 unpaced)")
	o.portMinRate = fs.Float64("port-min-rate", 0, "port connection attempts per second at least, as nmap's --min-rate: raises the pace to this when the pace (-port-rate, or the default's start of 1500) is lower, and never lowers it; at or under 1500 it is the least the default's adaptive pace backs off to")
	o.portTimeout = fs.Duration("port-timeout", 0, "wait this long for one port to accept or refuse a connect (0: 1.5s)")
	fs.Var((*msDuration)(o.portTimeout), "connect-timeout", "wait this long for one port to accept or refuse a connect, as ports -connect-timeout does: 1500, 1500ms or 2s (default: up to 1.5s, less once an address's answers show its round trip; one given is waited in full; same as -port-timeout; -timeout is the run's limit)")
	o.portRetries = fs.Int("port-retries", -1, "more passes over the ports that neither accepted nor refused: n passes over all of them, 0 none (default: one, when few did not answer)")
	o.portWorkers = fs.Int("port-workers", 0, "port connects in flight at once, over all hosts (0: as many as the rate allows, up to 20000)")
	o.portOrder = fs.String("port-order", "random", "the order a host's ports are asked in: random (the likeliest ports first, each tier shuffled) or asc")
	o.portSeed = fs.Int64("port-seed", 0, "make the random port order repeat (0: a new one each run)")
	o.portSkip = fs.String("port-skip", "", "TCP ports never asked, in any pass: a list as -ports reads it, such as 25,9000-9010 (what ports -ep passes)")
	o.portThreshold = fs.Int("port-threshold", 0, "stop asking a host after this many open ports: it answers every port (0: no limit)")
	o.portUnnamed = fs.Int("port-unnamed", 0, "after this many open ports of an address that no protocol probe could name, ask its other silent ports their banner only (0: 6; -1: no limit; each probe is a connect)")
	o.portDetect = fs.String("port-detect", "all", "what is asked of an open port: all (its banner, then HTTP and TLS, then one request of each protocol that waits to be asked, each on its own connection, several at once while the scan has workers free: at most 25 connects after the first), banner (what it says on the one connection; nothing is sent, so a bare 220 stays ftp-or-smtp) or none (connect and close). UDP ports: all and banner ask every request a port's protocol has (4 datagrams to a silent port); none asks one")
	o.portCDNFull = fs.Bool("port-cdn-full", false, "accepted: CDN and WAF addresses are scanned in full by default")
	o.portExcludeCDN = fs.Bool("port-exclude-cdn", false, "ask a CDN or WAF address only ports 80, 443, 8080 and 8443 (naabu -ec asks 80 and 443; this adds 8080 and 8443)")
	o.portDiscover = fs.String("port-discover", "", "ask first whether an address is up, by a connect to 80 and 443: first (scan the ones that answer) or only (list them, scan nothing)")
	o.portIP = fs.String("port-ip", "", "the address families of a name to scan: 4 or 6 (default both)")
	o.portAllIPs = fs.Bool("port-all-ips", false, "scan every address of a name, not the first two of each family")
	o.portSource = fs.String("port-source-ip", "", "connect from this local address, one of this machine's (any other is refused)")
	o.portProxy = fs.String("port-proxy", "", "connect to TCP ports through this SOCKS5 proxy (host:port); a port is then asked its banner only, and UDP is not sent")
	o.portProxyAuth = fs.String("port-proxy-auth", "", "user:password for -port-proxy")
	o.portPayload = fs.String("port-payload", "", "send this to each open TCP port before reading what it says (\\r and \\n are CR and LF)")
	fs.Var(&o.portsOn, "ports-on", "scan only these ports on a host: HOST=22,80 (repeatable)")
}
