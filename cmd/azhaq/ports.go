package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/collectors/asncol"
	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/lazyre"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// msDuration is a time given as a Go duration (1500ms, 2s) or as a bare
// number of milliseconds, as naabu takes its timeouts.
type msDuration time.Duration

func (d *msDuration) String() string { return time.Duration(*d).String() }

func (d *msDuration) Set(s string) error {
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		*d = msDuration(time.Duration(n) * time.Millisecond)
		return nil
	}
	v, err := time.ParseDuration(strings.TrimSpace(s))
	if err != nil {
		return err
	}
	*d = msDuration(v)
	return nil
}

// timingTemplates is what -T0..-T5 sets, where the flag was not given: nmap's names,
// naabu's numbers. T3 is what a scan does without it.
var timingTemplates = map[int]struct {
	rate    float64
	timeout time.Duration
	retries int // more passes over the silent ports; -1 is the default policy
}{
	0: {10, 5 * time.Second, 0},
	1: {100, 4 * time.Second, 0},
	2: {400, 3 * time.Second, 1},
	3: {0, 0, -1},
	4: {10000, 700 * time.Millisecond, 1},
	5: {30000, 500 * time.Millisecond, 0},
}

var timingArg = lazyre.New(`^--?T([0-5])$`)

// cmdPorts is naabu (connect scan): host:port per open port, as each host
// is scanned. The hosts given are the scope.
func cmdPorts(args []string) error {
	// nmap's -T4, and a bare number for -timeout, which is the run's limit.
	args = slices.Clone(args)
	for i, a := range args {
		if m := timingArg.FindStringSubmatch(a); m != nil {
			args[i] = "-T=" + m[1]
		}
		if a == "-timeout" || a == "--timeout" || strings.HasPrefix(a, "-timeout=") || strings.HasPrefix(a, "--timeout=") {
			v := strings.TrimPrefix(strings.TrimPrefix(a, "-"), "-")
			v = strings.TrimPrefix(v, "timeout")
			v = strings.TrimPrefix(v, "=")
			if v == "" && i+1 < len(args) {
				v = args[i+1]
			}
			if _, err := strconv.Atoi(v); err == nil {
				return usagef("-timeout is how long the run may take (90s, 5m); the wait for one connect is -connect-timeout (%s is %s ms there)", v, v)
			}
		}
	}
	fs := newFlags("ports")
	var c common
	c.register(fs)
	var advFlags advisoryFlags
	advFlags.register(fs)
	var verifyFl verifyFlags
	verifyFl.register(fs)
	var verifyLoginsFl verifyLoginsFlags
	verifyLoginsFl.register(fs)
	fs.BoolVar(&c.json, "j", false, "same as -json")
	var hosts stringsFlag
	fs.Var(&hosts, "host", "hosts, addresses, CIDR ranges, AS numbers or host:port, comma-separated and repeatable")
	list := onceString(fs, "l", "file of targets (- for stdin)")
	noStdin := fs.Bool("no-stdin", false, "do not read targets from stdin when none is given")
	spec := fs.String("p", portscan.DefaultName, "ports: default (the top 1000 and the usual ports of the services azhaq names and checks, then every TCP port of each host that answered), top-100, top-1000, full, - (all), none, or a list of ports, ranges and these names, such as 22,80,8000-8100 or top-100,8888; u:53 is a UDP port; top-100 and top-1000 leave out the service ports that default adds, and the summary names them")
	topPorts := fs.String("tp", "", "the most common TCP ports: 100, 1000 or full (added to -p)")
	portsFile := fs.String("pf", "", "file of ports, one spec a line (added to -p)")
	exclPorts := fs.String("ep", "", "ports not to scan: a list or a file")
	udp := fs.Bool("udp", false, "also ask the common UDP ports (25: dns, ntp, snmp, ssdp, mdns, ...)")
	udpSpec := fs.String("pu", "", "UDP ports to ask: top, full or a list of ports, ranges and these names, such as 53,123,1-1024 or top,5354 (implies -udp; without -p, -tp or -pf no TCP port is asked)")
	sweep := fs.Bool("sweep", false, "scan the whole scope: every IPv4 address -allow and -scope hold, not only the targets given (without it a note says how much of a range the targets leave); -eh, -deny, -rate, -max-requests and the kill file hold as for any target")
	exclHosts := fs.String("eh", "", "hosts, addresses or ranges not to scan, comma-separated (same as -deny)")
	exclFile := fs.String("ef", "", "file of hosts, addresses and ranges not to scan")
	resolvers := fs.String("resolvers", "", "DNS resolvers: a list such as 1.1.1.1,8.8.8.8:53 or a file, one a line (default: public resolvers); named ones answer every name, and the system resolver is never asked")
	fs.StringVar(resolvers, "r", "", "same as -resolvers")
	ipv := fs.String("iv", "", "the address families of a name to scan: 4 or 6 (default both)")
	allIPs := fs.Bool("sa", false, "scan every address of a name, not the first two of each family")
	var connect msDuration
	fs.Var(&connect, "connect-timeout", "wait this long for one port to accept or refuse a connect: 1500, 1500ms or 2s (default: up to 1.5s, less once an address's answers show its round trip; one given is waited in full; -timeout is the run's limit)")
	retries := fs.Int("retries", -1, "more passes over the ports that neither accepted nor refused: n passes over all of them, 0 none (default: one, when few did not answer)")
	fs.IntVar(retries, "max-retries", -1, "same as -retries")
	workers := fs.Int("workers", 0, "connects in flight at once, over all hosts (default: as many as the rate allows, up to 20000)")
	fs.IntVar(workers, "c", 0, "same as -workers")
	minRate := fs.Float64("min-rate", 0, "connects per second at least, as nmap's --min-rate: raises the pace to this when the pace (-rate, or the default's start of 1500) is lower, and never lowers it; at or under 1500 it is the least the default's adaptive pace backs off to")
	tmpl := fs.Int("T", -1, "timing template, 0 (paranoid) to 5 (insane); sets -rate, -connect-timeout and -retries where they are not given; 3 is the default")
	order := fs.String("order", "random", "the order a host's ports are asked in: random (the likeliest ports first, each tier shuffled) or asc")
	seed := fs.Int64("seed", 0, "make the random port order repeat (default: a new one each run)")
	threshold := fs.Int("pts", 0, "stop asking a host after this many open ports: it answers every port (default: no limit)")
	unnamed := fs.Int("unnamed", 0, "after this many open ports of an address that no protocol probe could name, ask its other silent ports their banner only (0: 6, a guard against hosts that accept every connect; -1: no limit)")
	detect := fs.String("detect", "all", "what is asked of an open port: all (its banner, then HTTP and TLS, then one request of each protocol that waits to be asked, each on its own connection, several at once while the scan has workers free: at most 25 connects after the first), banner (what it says on the one connection; nothing is sent, so a bare 220 stays ftp-or-smtp) or none (connect and close, as naabu does by default). UDP ports: all and banner ask every request a port's protocol has (4 datagrams to a silent port); none asks one")
	cdnFull := fs.Bool("cdn-full", false, "accepted: CDN and WAF addresses are scanned in full by default")
	excludeCDN := fs.Bool("exclude-cdn", false, "ask a CDN or WAF address only ports 80, 443, 8080 and 8443 (naabu's two ports plus 8080 and 8443; the default is the full list)")
	fs.BoolVar(excludeCDN, "ec", false, "same as -exclude-cdn")
	sn := fs.Bool("sn", false, "list the addresses that are up (a connect to 80 or 443 is accepted or refused) and scan nothing")
	wn := fs.Bool("wn", false, "scan only the addresses that are up (by -sn's test); the default scans every address")
	fs.Bool("Pn", false, "accepted: addresses are scanned without asking whether they are up, which is the default")
	fs.Bool("cdn", false, "accepted: a CDN address is marked in the output, always")
	source := fs.String("source-ip", "", "connect from this local address, one of this machine's (any other is refused)")
	payload := fs.String("cp", "", "send this to each open TCP port before reading what it says (\\r and \\n are CR and LF)")
	proxyFlag := fs.String("proxy", "", "connect to TCP ports through this SOCKS5 proxy (host:port); a port is then asked its banner only, and UDP is not sent")
	proxyAuth := fs.String("proxy-auth", "", "user:password for -proxy")
	fs.Bool("nc", false, "accepted: no colours are printed")
	oX := fs.String("oX", "", "write nmap XML to this file (- for stdout)")
	oG := fs.String("oG", "", "write nmap greppable output to this file (- for stdout)")
	oA := fs.String("oA", "", "write JSON lines, XML and greppable output to BASE.json, BASE.xml and BASE.gnmap")
	asCSV := fs.Bool("csv", false, "CSV output, a header line first")
	udpRows := fs.Bool("udp-rows", false, "list each UDP port that stayed silent (open|filtered) as a row of its own; by default an address has one row for them, with their count, how many ports were asked and how many were refused (the nmap files and the workspace list them one by one either way)")
	eof := fs.String("eof", "", "leave these fields out of -json, -csv and -oA's JSON, comma-separated")
	lof := fs.Bool("lof", false, "list the fields of -json and -csv, and stop")
	given := inherit(fs, "rate=port-rate", "max-requests", "dns-rate", "timeout", "v", "scope", "program", "allow", "deny", "ledger", "kill-file", "seal-to")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := advFlags.check(); err != nil {
		return err
	}
	if *lof {
		fmt.Println(strings.Join(portFields, "\n"))
		return nil
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })

	tokens := append([]string(nil), hosts...)
	tokens = append(tokens, fs.Args()...)
	// -sweep alone is a target: the scope's ranges (stdin is not waited for).
	scopeOnly := *sweep && *list == "" && len(tokens) == 0
	if *noStdin && *list == "" && len(tokens) == 0 && !scopeOnly {
		return usagef("give -host HOST, -l FILE or targets as arguments (-no-stdin is set)")
	}
	var err error
	if !scopeOnly {
		if tokens, err = inputs(tokens, *list); err != nil {
			return err
		}
		if len(tokens) == 0 {
			return usagef("give -host HOST, -l FILE or hosts on stdin")
		}
	}
	tg, err := parseTargets(tokens)
	if err != nil {
		return err
	}
	rep := newReport("ports")
	rep.what = "open ports"
	for _, as := range tg.asns {
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		prefixes, holder, err := asncol.NewASN(nil).Prefixes(ctx, as)
		cancel()
		if err != nil {
			return fmt.Errorf("%s: %w", as, err)
		}
		if len(prefixes) == 0 {
			rep.Notes = append(rep.Notes, as+" announces no prefix (RIPEstat)")
		}
		before := tg.addresses()
		for _, p := range prefixes {
			if _, err := tg.addPrefixString(p); err != nil {
				return err
			}
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s (%s): %d prefixes, %s addresses to scan (RIPEstat)", as, holder, len(prefixes), humanCount(tg.addresses()-before)))
	}

	if *sweep {
		allow := flagStrings(fs, "allow")
		if spec := fs.Lookup("scope").Value.String(); spec != "" {
			sc, err := loadScope(spec, fs.Lookup("program").Value.String())
			if err != nil {
				return err
			}
			allow = append(allow, sc.Allow...)
		}
		v4, v6 := allowedAddrs(allow)
		if len(v4) == 0 {
			return usagef("-sweep scans the IPv4 ranges and addresses -allow and -scope hold, and they hold none: give -allow 192.0.2.0/24")
		}
		tg.v4 = append(tg.v4, v4...)
		for _, pf := range v6 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("-sweep leaves the IPv6 range %s alone: name it as a target to scan it", pf))
		}
	}

	// The ports: -p, -tp and -pf together, less -ep; a port on a target
	// stands for -p when none of them was given.
	var tcpSpec, udpPart []string
	own := visited["p"] || visited["tp"] || visited["pf"]
	add := func(s string) {
		for _, part := range strings.Split(s, ",") {
			part = strings.TrimSpace(part)
			if rest, ok := strings.CutPrefix(strings.ToLower(part), "u:"); ok {
				udpPart = append(udpPart, rest)
			} else if part != "" {
				tcpSpec = append(tcpSpec, part)
			}
		}
	}
	// -pu without a TCP list asks only those UDP ports, as nmap -sU does: the
	// default set would be paced ahead of them and, at a low -rate under
	// -timeout, use up the run before the first datagram.
	if visited["p"] || (!visited["tp"] && !visited["pf"]) {
		if visited["p"] || *udpSpec == "" {
			add(*spec)
		} else {
			add("none")
		}
	}
	switch strings.ToLower(*topPorts) {
	case "":
	case "100", "1000":
		add("top-" + *topPorts)
	case "full":
		add("full")
	default:
		return usagef("-tp wants 100, 1000 or full, got %q", *topPorts)
	}
	if *portsFile != "" {
		lines, err := loadLines(*portsFile)
		if err != nil {
			return err
		}
		add(strings.Join(lines, ","))
	}
	ports, err := portscan.Ports(strings.Join(tcpSpec, ","))
	if err != nil {
		return usagef("-p: %v", err)
	}
	udps := strings.Join(udpPart, ",")
	if *udpSpec != "" {
		udps = strings.Trim(udps+","+*udpSpec, ",")
	} else if *udp && udps == "" {
		udps = "top"
	}
	var udpPorts []int
	if udps != "" {
		if udpPorts, err = portscan.UDPPorts(udps); err != nil {
			return usagef("-pu: %v", err)
		}
	}
	exSpec := ""
	if *exclPorts != "" {
		ex := *exclPorts
		if _, err := os.Stat(ex); err == nil {
			lines, err := loadLines(ex)
			if err != nil {
				return err
			}
			ex = strings.Join(lines, ",")
		}
		exSpec = ex
		if ports, err = portscan.Exclude(ports, ex); err != nil {
			return usagef("-ep: %v", err)
		}
		if udpPorts, err = portscan.Exclude(udpPorts, ex); err != nil {
			return usagef("-ep: %v", err)
		}
	}
	if len(ports) == 0 && len(udpPorts) == 0 && !*sn {
		return usagef("no ports to scan: -p, -tp and -pf with -ep left none")
	}
	if left := leftOutOf(strings.Join(tcpSpec, ","), ports, exSpec); left != nil {
		rep.PortsLeftOut = left
		rep.Notes = append(rep.Notes, left.line("-p", strings.Join(tcpSpec, ",")))
	}

	// A scope that keeps every host:port out is refused before anything is
	// sent, as for a host outside it; one that keeps some out holds them back.
	portsHeld := false
	if !*sn && (len(flagStrings(fs, "allow")) > 0 || fs.Lookup("scope").Value.String() != "") {
		rules, err := flagScope(fs)
		if err != nil {
			return err
		}
		reach, held, left := tg.scopeReach(rules, ports, udpPorts, own)
		portsHeld = held
		if !reach && len(left) > 0 {
			return outsideScope(left, " (an -allow entry lists the host with other ports only: HOST:PORT allows that port, HOST alone every port)")
		}
	}

	lines, allow, err := tg.listLines()
	if err != nil {
		return err
	}
	path, rm, err := tempList(lines)
	if err != nil {
		return err
	}
	defer rm()

	tcp := "none"
	if len(ports) > 0 {
		tcp = portscan.Spec(ports)
	} else if len(udpPorts) == 0 || *sn {
		tcp = "top-100"
	}
	// A list with the name default goes on, past its first pass, to every port of each
	// address that answered: run is given the list as written, and what -ep leaves out.
	escalating := len(ports) > 0 && portscan.Escalates(strings.Join(tcpSpec, ","))
	if escalating {
		tcp = strings.Join(tcpSpec, ",")
	}
	run := []string{"-list", path, "-passive", "-depth", "0", "-skip", skipAllBut("azhaq-ports"), "-ports", tcp}
	if exSpec != "" {
		run = append(run, "-port-skip", exSpec) // the notes of a quiet host leave out what -ep kept out
	}
	if !advFlags.on {
		run = append(run, "-advisories=false")
	} else {
		if advFlags.source != "" {
			run = append(run, "-advisory-source="+advFlags.source)
		}
		if advFlags.confirm {
			run = append(run, "-advisories-confirm")
		}
	}
	if verifyFl.on {
		run = append(run, "-verify")
	}
	if verifyLoginsFl.on {
		run = append(run, "-verify-logins")
	}
	if len(udpPorts) > 0 {
		run = append(run, "-ports-udp", portscan.Spec(udpPorts))
	}
	if !own || len(ports) > 0 {
		on := tg.portsOn(ports, own)
		hs := make([]string, 0, len(on))
		for h := range on {
			hs = append(hs, h)
		}
		sort.Strings(hs)
		for _, h := range hs {
			run = append(run, portsOnFlag(h, on[h])...)
		}
	}

	// Timing: a template under the flags given.
	rate, ct, retr := 0.0, time.Duration(connect), *retries
	if *tmpl >= 0 {
		t, ok := timingTemplates[*tmpl]
		if !ok {
			return usagef("-T wants 0 to 5, got %d", *tmpl)
		}
		if !visited["rate"] && t.rate > 0 {
			rate = t.rate
		}
		if !visited["connect-timeout"] {
			ct = t.timeout
		}
		if !visited["retries"] && !visited["max-retries"] {
			retr = t.retries
		}
	}
	if rate > 0 {
		run = append(run, "-port-rate", strconv.FormatFloat(rate, 'f', -1, 64))
	}
	if visited["rate"] {
		rate, _ = strconv.ParseFloat(fs.Lookup("rate").Value.String(), 64)
	}
	if *minRate == 0 && os.Getenv("GOMAXPROCS") == "" {
		runtime.GOMAXPROCS(scanProcs(rate, runtime.NumCPU()))
	}
	if ct > 0 {
		run = append(run, "-port-timeout", ct.String())
	}
	if retr >= 0 {
		run = append(run, "-port-retries", strconv.Itoa(retr))
	}
	if *workers > 0 {
		run = append(run, "-port-workers", strconv.Itoa(*workers))
	}
	if *minRate > 0 {
		run = append(run, "-port-min-rate", strconv.FormatFloat(*minRate, 'f', -1, 64))
	}
	run = append(run, "-port-order", *order, "-port-detect", *detect)
	if *seed != 0 {
		run = append(run, "-port-seed", strconv.FormatInt(*seed, 10))
	}
	if *unnamed != 0 {
		run = append(run, "-port-unnamed", strconv.Itoa(*unnamed))
	}
	if *threshold > 0 {
		run = append(run, "-port-threshold", strconv.Itoa(*threshold))
	}
	if *excludeCDN && *cdnFull {
		return usagef("-exclude-cdn and -cdn-full contradict: drop -cdn-full, as CDN and WAF addresses are scanned in full by default")
	}
	if *excludeCDN {
		run = append(run, "-port-exclude-cdn")
	}
	switch {
	case *sn:
		run = append(run, "-port-discover", "only")
	case *wn:
		run = append(run, "-port-discover", "first")
	}
	if *ipv != "" {
		run = append(run, "-port-ip", *ipv)
	}
	if *allIPs {
		run = append(run, "-port-all-ips")
	}
	if *source != "" {
		run = append(run, "-port-source-ip", *source)
	}
	if *proxyFlag != "" {
		if len(udpPorts) > 0 {
			return usagef("-proxy carries TCP only: leave out -udp and -pu")
		}
		run = append(run, "-port-proxy", *proxyFlag)
		if *proxyAuth != "" {
			run = append(run, "-port-proxy-auth", *proxyAuth)
		}
		if *detect == "all" {
			rep.Notes = append(rep.Notes, "-proxy: each port is asked its banner only (-detect banner): the service probes beyond the first connection do not go through a proxy")
		}
	}
	if *source != "" && *detect == "all" {
		rep.Notes = append(rep.Notes, "-source-ip: each port is asked its banner only (-detect banner): the service probes beyond the first connection connect from the system's address")
	}
	if *payload != "" {
		run = append(run, "-port-payload", *payload)
	}
	if *resolvers != "" {
		rf, err := resolverArg(*resolvers)
		if err != nil {
			return err
		}
		run = append(run, "-resolvers", rf)
	}
	exFile, err := exclusions(*exclFile)
	if err != nil {
		return err
	}
	for _, d := range append(strings.Split(*exclHosts, ","), exFile...) {
		if d = strings.TrimSpace(d); d != "" {
			run = append(run, "-deny", d)
		}
	}
	extra := given()
	if !hasFlag(extra, "allow", "scope") {
		// The hosts given are the scope.
		for _, a := range allow {
			run = append(run, "-allow", a)
		}
	}

	// Results.
	out := &portOut{exclude: map[string]bool{}, csv: *asCSV, udpRows: *udpRows, udpCols: len(udpPorts) > 0}
	for _, f := range strings.Split(*eof, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out.exclude[f] = true
		}
	}
	if *oA != "" {
		out.xmlPath, out.gnmapOut, out.jsonPath = *oA+".xml", *oA+".gnmap", *oA+".json"
	}
	if *oX != "" {
		out.xmlPath = *oX
	}
	if *oG != "" {
		out.gnmapOut = *oG
	}
	out.keep = out.xmlPath != "" || out.gnmapOut != "" || out.jsonPath != ""
	out.quiet = out.xmlPath == "-" || out.gnmapOut == "-"
	w, err := newWriter(&c)
	if err != nil {
		return err
	}
	out.w = w
	sink := newPortsSink(out)
	start := time.Now()
	if *wn && *sn {
		return usagef("-sn lists the addresses that are up, -wn scans them: give one")
	}
	st, done, err := runPreset(&c, append(run, extra...), rep, sink.see)
	if err != nil {
		return err
	}
	defer done()
	if err := out.finish(args, start, time.Now()); err != nil {
		return err
	}
	sink.settle(rep, *sn)
	if stdin := *list == "" && len(hosts)+len(fs.Args()) == 0 && !scopeOnly; !*sn && !stdin && rep.Stopped == "" {
		if !verifyFl.on {
			obs, _ := st.Observations()
			if why, _ := verifyPass(obs); why != "" {
				rep.nextPass(verifyPassCommand(args, rep.DB), why)
			}
		}
		// Ports the scope holds out were not asked, and a wider pass would
		// be refused the same way: no count or suggestion for them.
		left := catalogLeft(ports, exSpec)
		if why, _ := catalogPass(left, int(sink.scanned)); why != "" && !portsHeld {
			rep.nextPass(catalogPassCommand(args, rep.DB, left), why)
		}
		// With a second pass, the addresses that answered have had every port: the rest is the others'.
		unanswered, firstPass := int(sink.scanned), len(ports)
		if escalating {
			obs, _ := st.Observations()
			_, answered := portAddresses(obs)
			unanswered = max(unanswered-answered, 0)
		}
		if why, _ := portsPass(firstPass, unanswered, sink.open); why != "" && !portsHeld {
			if unanswered == int(sink.scanned) {
				rep.nextPass(portsPassCommand(args, rep.DB, ports), why)
			} else if obs, _ := st.Observations(); len(quietAddrs(obs, 256)) == unanswered {
				// A second pass gave the others every port: the rest is these ones'.
				cmd := "azhaq ports -host " + hostsOf(quietAddrs(obs, 256)) + " -p full -ep " + portscan.Compact(ports)
				if rep.DB != "" {
					cmd += " -db " + rep.DB
				}
				rep.nextPass(cmd, why)
			}
		}
	}
	if advFlags.on {
		// The leads the run stored: one line a service after the port rows
		// in text, counted apart from the open ports in the summary's advisory
		// counts, never as ports. With -json they are not rows of the stream
		// (results are the rows printed): the summary's advisories hold them.
		obs, _ := st.Observations()
		leads := advisoryLeadsOf(obs)
		for _, lead := range leads {
			if !c.json {
				w.line(lead.Line())
			}
		}
		if rep.Counts == nil {
			rep.Counts = map[string]int{}
		}
		rep.Counts["advisory leads"] = len(leads)
	}
	if verifyFl.on || verifyLoginsFl.on {
		obs, _ := st.Observations()
		results := verifyResultsOf(obs)
		for _, r := range results {
			if c.json {
				w.obj(verifyRow(r))
			} else {
				w.line(r.Line())
			}
		}
		if rep.Counts == nil {
			rep.Counts = map[string]int{}
		}
		rep.Counts["verify results"] = len(results)
		if n := verifyDeclinedOf(obs); n > 0 {
			rep.Counts["declined"] = n
		}
	}
	if err := w.close(); err != nil {
		return err
	}
	return rep.finish(c.json, c.silent)
}

// connectsPerCore is how many connects a second one core carries in a scan:
// one core did a full range of loopback, ledger and all, in a second, 65,000 a
// second, so 50,000 fit.
const connectsPerCore = 50000

// maxScanProcs is the most cores a scan takes. Loopback, where a connect costs
// the least, ran a full range in 0.9 CPU-seconds on 2 cores, 1.3 on 4, 2.1 on
// 8 and 2.2 on 20, and the wall time did not fall past 4: the kernel's tables
// of sockets are shared, so cores added only wait on each other. 50,000
// connects a second on four cores is more than the network of any scan
// carries.
const maxScanProcs = 4

// defaultScanProcs is the cores of a scan that sets no -rate: its connects go
// out at the default rate (more on loopback, which is not paced): a /28 of
// loopback ran in 0.3 s on two cores and 0.18 s on four, a full range in 0.7 s
// and 0.5 s.
const defaultScanProcs = 4

// scanProcs is the cores a scan at rate connects a second needs (rate 0: the
// scan sets none). Goroutines spread over more cores than that wake each
// other across threads for every connect, and the scan spends several times
// the CPU nmap does for the same rate: a full-range scan at -rate 10000 took
// 11 CPU-seconds on 20 cores and 3 on one. The user's rate is the ceiling, so
// what it needs it gets, up to maxScanProcs; the rest of the cores stay idle
// (GOMAXPROCS in the environment overrides this).
func scanProcs(rate float64, ncpu int) int {
	n := defaultScanProcs
	if rate > 0 {
		n = min(max(int(math.Ceil(rate/connectsPerCore)), 1), maxScanProcs)
	}
	return min(n, max(ncpu, 1))
}

// portsSink prints the rows of a ports run as its tasks report them, each
// port once, and keeps the counts its summary needs.
type portsSink struct {
	out        *portOut
	mu         sync.Mutex
	seen       map[string]bool
	scanned    float64 // addresses asked
	unresolved int
	silentUDP  bool // a row is open|filtered: the rows are not all open ports
	open       int  // rows in the open state
	filtered   int  // rows in the open|filtered state
	printed    int  // rows handed to the output, whatever their state
}

func newPortsSink(out *portOut) *portsSink {
	return &portsSink{out: out, seen: map[string]bool{}}
}

func (k *portsSink) see(_ types.Entity, o types.Observation) { k.visit(o, true) }

// replay marks the ports an earlier run of the scan found as printed, so a
// resumed run prints only what it finds itself.
func (k *portsSink) replay(obs []types.StoredObservation) {
	for _, o := range obs {
		k.visit(o.Observation, false)
	}
}

// settle puts the sink's counts in the summary, after the rows are written.
func (k *portsSink) settle(rep *report, sn bool) {
	rep.Results = k.out.w.count()
	k.mu.Lock()
	rep.holds("results, against the rows handed to the output", rep.Results, k.printed)
	k.mu.Unlock()
	rep.Counts = map[string]int{"addresses": int(k.scanned)}
	if k.unresolved > 0 {
		rep.Counts["did not resolve"] = k.unresolved
	}
	if k.silentUDP {
		rep.what = "ports"
		rep.Counts["open"], rep.Counts["open|filtered"] = k.open, k.filtered
	}
	if sn {
		rep.what = "addresses up"
	}
}

// visit is see; with print false it only notes what the observation holds.
func (k *portsSink) visit(o types.Observation, print bool) {
	if o.Collector != "azhaq-ports" {
		return
	}
	out, w := k.out, k.out.w
	add := func(r portRow) {
		if print {
			out.add(r)
			k.mu.Lock()
			k.printed++
			switch r.State {
			case "open":
				k.open++
			case "open|filtered":
				if r.Silent != nil {
					k.filtered += r.Silent.N
				} else {
					k.filtered++
				}
			}
			k.mu.Unlock()
		}
	}
	row, _ := portscan.ParseRow(o.Payload) // a row that does not fit is read as far as it goes, as it was
	host, ip, cdn := row.Host, row.IP, row.CDN
	if print {
		k.mu.Lock()
		switch {
		case row.Range:
			if !row.Checkpoint { // a checkpoint is a block under way
				k.scanned += float64(row.Addresses)
			}
		case row.Unresolved != "":
			k.unresolved++
		case row.Prefix == "" && !row.Checkpoint: // a checkpoint is a scan under way, not one more address
			k.scanned++
		}
		k.mu.Unlock()
	}
	if row.Up != nil && *row.Up && row.Scanned == 0 && ip != "" {
		if once(&k.mu, k.seen, "up "+ip) {
			add(portRow{Host: host, IP: ip, State: "up", At: time.Now()})
		}
		return
	}
	for _, svc := range row.Services {
		port := strconv.Itoa(svc.Port)
		key := host + ":" + port
		if w.json || out.csv || out.keep {
			key = ip + " " + key // a row per address, as naabu prints
		}
		if !once(&k.mu, k.seen, key) {
			continue
		}
		r := portRow{Host: host, IP: ip, Port: svc.Port, Proto: "tcp", State: "open", TLS: svc.TLS, CDN: cdn, At: time.Now(),
			Fields: storedFields(svc, "service", "product", "version", "version_range", "version_range_basis", "extrainfo", "title", "banner", "tls_version", "cipher", "subject_cn", "subject_an", "certificate", "honeypot")}
		add(r)
	}
	var undecided map[int]bool // ports a stopped scan asked only some requests: the resume prints their final state
	if !print && row.Partial {
		undecided = portcol.UDPUnfinished(row)
	}
	var silent []int // the ports no UDP request was answered on
	for _, svc := range row.UDPServices {
		port, n := strconv.Itoa(svc.Port), svc.Port
		if svc.State != "open" && undecided[n] {
			continue
		}
		if svc.State != "open" {
			silent = append(silent, n)
			continue
		}
		if !once(&k.mu, k.seen, ip+" "+host+":"+port+"/udp") {
			continue
		}
		add(portRow{Host: host, IP: ip, Port: n, Proto: "udp", State: svc.State, At: time.Now(),
			Fields: storedFields(svc, "service", "product", "version", "banner")})
	}
	// A row's own list has every silent port, past the few a row lists one by one.
	if row.UDPOpenFiltered != nil && (len(silent) > 0 || row.UDPSilentOnly) {
		silent = silent[:0]
		for _, n := range row.UDPOpenFiltered {
			if !undecided[n] {
				silent = append(silent, n)
			}
		}
	}
	if len(silent) == 0 {
		return
	}
	silentOnly := row.UDPSilentOnly
	if silentOnly && !out.udpRows {
		return // a range's address that answered nothing: the summary counts it
	}
	sort.Ints(silent)
	if out.udpRows {
		for _, n := range silent {
			if !once(&k.mu, k.seen, ip+" "+host+":"+strconv.Itoa(n)+"/udp") {
				continue
			}
			k.markSilent(print)
			add(portRow{Host: host, IP: ip, Port: n, Proto: "udp", State: "open|filtered", At: time.Now(), Fields: map[string]any{}})
		}
		return
	}
	if !once(&k.mu, k.seen, ip+" "+host+"/udp open|filtered") {
		return
	}
	k.markSilent(print)
	agg := portRow{Host: host, IP: ip, Proto: "udp", State: "open|filtered", At: time.Now(),
		Silent: &silentUDP{Ports: portscan.Compact(silent), N: len(silent), Asked: row.UDPScanned, Refused: row.UDPClosed}}
	if print {
		for _, n := range silent {
			out.note(portRow{Host: host, IP: ip, Port: n, Proto: "udp", State: "open|filtered", At: agg.At, Fields: map[string]any{}})
		}
	}
	add(agg)
}

// storedFields are the keys of a stored service that a port row prints, with the
// values as the row holds them (a certificate as an object).
func storedFields(svc any, keys ...string) map[string]any {
	raw, _ := json.Marshal(svc)
	var all map[string]any
	_ = json.Unmarshal(raw, &all)
	out := map[string]any{}
	for _, k := range keys {
		if v, ok := all[k]; ok {
			out[k] = v
		}
	}
	return out
}

// markSilent notes that a row is open|filtered: the results are not all open ports.
func (k *portsSink) markSilent(print bool) {
	if print {
		k.mu.Lock()
		k.silentUDP = true
		k.mu.Unlock()
	}
}

// resumePorts continues a ports run a limit stopped, as azhaq resume does
// every run, and prints what ports prints: the open ports this run finds
// (-json for rows as objects, -quiet for the summary only), with the
// summary of a ports run. The ports the earlier runs found are in the
// workspace and are not printed again.
func resumePorts(db, id string, runArgs, rest []string) error {
	c := common{json: wantsJSON(rest), db: db}
	rep := newReport("ports")
	rep.what = "open ports"
	w, err := newWriter(&c)
	if err != nil {
		return err
	}
	out := &portOut{w: w, exclude: map[string]bool{}, quiet: hasFlag(rest, "quiet"), udpRows: hasFlag(rest, "udp-rows"), udpCols: hasFlag(runArgs, "ports-udp")}
	sink := newPortsSink(out)
	st, err := store.OpenExisting(db)
	if err != nil {
		return err
	}
	st.UseRun(id)
	obs, err := st.Observations()
	st.Close() //nolint:errcheck // Release the database handle after the operation.
	if err != nil {
		return err
	}
	sink.replay(obs)
	var args []string
	for _, a := range rest {
		if k, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "="); !strings.HasPrefix(a, "-") || (k != "json" && k != "jsonl") {
			args = append(args, a)
		}
	}
	args = append(append(slices.Clone(runArgs), args...), "-resume-run", id)
	_, done, err := runPreset(&c, args, rep, sink.see)
	if err != nil {
		return err
	}
	defer done()
	if err := w.close(); err != nil {
		return err
	}
	sink.settle(rep, discoversOnly(runArgs))
	return rep.finish(c.json, false)
}

// discoversOnly says whether a stored ports run was -sn: it lists the
// addresses that are up and scans nothing.
func discoversOnly(runArgs []string) bool {
	for i, a := range runArgs {
		if a == "-port-discover" && i+1 < len(runArgs) {
			return runArgs[i+1] == "only"
		}
	}
	return false
}

// once says whether key is new, and notes it.
func once(mu *sync.Mutex, seen map[string]bool, key string) bool {
	mu.Lock()
	defer mu.Unlock()
	if seen[key] {
		return false
	}
	seen[key] = true
	return true
}

// resolverArg is the -resolvers value run takes: a file as it is, a list on
// the command line as the list itself, checked and without its blanks. It is
// not written to a temporary file: the run's stored arguments keep it, so that
// azhaq resume asks the same resolvers.
func resolverArg(v string) (string, error) {
	if _, err := os.Stat(v); err == nil {
		return v, nil
	}
	var rs []string
	for _, r := range strings.Split(v, ",") {
		if r = strings.TrimSpace(r); r != "" {
			if strings.ContainsAny(r, "/\\") {
				return "", usagef("-resolvers %q is neither a file nor a list of resolvers", v)
			}
			rs = append(rs, r)
		}
	}
	if len(rs) == 0 {
		return "", usagef("-resolvers is empty")
	}
	return strings.Join(rs, ","), nil
}

// exclusions are the lines of -ef.
func exclusions(file string) ([]string, error) {
	if file == "" {
		return nil, nil
	}
	return loadLines(file)
}

func humanCount(n float64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f billion", n/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f million", n/1e6)
	}
	return fmt.Sprintf("%.0f", n)
}

func jsonLine(v any) ([]byte, error) {
	raw, err := json.Marshal(v)
	return append(raw, '\n'), err
}
