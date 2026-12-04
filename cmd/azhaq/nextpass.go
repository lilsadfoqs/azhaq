package main

import (
	"fmt"
	"slices"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/portscan"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/types"
)

// A next pass is a wider pass than the one a finished command made, which it
// leaves to the user: the rest of the port range, the lookup of names the
// sources only listed, the writes a history holds. It is a labelled line in the
// summary's next, a command to copy with what it would send, counted as plan
// counts it. Nothing is run for it.

// allTCPPorts is every TCP port.
const allTCPPorts = 65535

// nextPass adds a next-pass line to the summary: the command, and why it is
// worth asking and what it costs.
func (r *report) nextPass(command, why string) {
	line := command + "   (next pass, not run: " + why + ")"
	if !slices.Contains(r.Next, line) {
		r.Next = append(r.Next, line)
	}
}

// moreOf is n with its unit, for a cost line: 64535 connects.
func moreOf(a amount) string { return a.String() }

// portsPass says, after a TCP scan that did not ask every port, what the rest
// of the range would ask and how many connects that is. asked is the ports
// each address was asked, addresses how many were scanned, open how many open
// ports the scan found. "" when every port was asked.
func portsPass(asked, addresses, open int) (why string, cost amount) {
	if asked <= 0 || asked >= allTCPPorts || addresses <= 0 {
		return "", amount{}
	}
	rest := allTCPPorts - asked
	cost = amount{Connects: int64(rest) * int64(addresses)}
	found := "no open port was found"
	if open > 0 {
		found = plural(open, "open port") + " found"
	}
	return fmt.Sprintf("the other %d of the %d TCP ports were not asked on %s: %s; %s in the %d asked",
		rest, allTCPPorts, nOf(addresses, "address", "addresses"), moreOf(cost), found, asked), cost
}

// catalogLeft is the ports of the usual set (portscan.UsualPorts: the top
// 100 and portscan.CatalogPorts, the usual ports of the services azhaq names
// and checks) that a scan of asked did not ask, less excluded (an -ep list
// the user gave, which stays out). nil when asked is empty, since a scan of no
// TCP port was no choice of a list.
func catalogLeft(asked []int, excluded string) []int {
	if len(asked) == 0 {
		return nil
	}
	have := make(map[int]bool, len(asked))
	for _, p := range asked {
		have[p] = true
	}
	var left []int
	for _, p := range portscan.UsualPorts() {
		if !have[p] {
			left = append(left, p)
		}
	}
	if excluded != "" {
		if rest, err := portscan.Exclude(left, excluded); err == nil {
			left = rest
		}
	}
	return left
}

// catalogPass says, after a TCP scan of a list that left out ports of the
// usual set, what asking them would cost: the connects are the ports left
// out times the addresses scanned. "" when it left none out.
func catalogPass(left []int, addresses int) (why string, cost amount) {
	if len(left) == 0 || addresses <= 0 {
		return "", amount{}
	}
	cost = amount{Connects: int64(len(left)) * int64(addresses)}
	return fmt.Sprintf("%s of the usual set (the top 100 and the usual ports of the services azhaq names and checks) were not asked on %s: %s",
		plural(len(left), "port"), nOf(addresses, "address", "addresses"), moreOf(cost)), cost
}

// catalogPassCommand is the ports command line that asks the ports left out and
// nothing else: -p of them, in place of the list asked, so it sends what the
// count says.
func catalogPassCommand(args []string, db string, left []int) string {
	rest := args
	for _, f := range []string{"p", "tp", "pf"} {
		rest = withoutFlag(rest, f)
	}
	rest = append(slices.Clone(rest), "-p", portscan.Compact(left))
	if db != "" && !hasFlag(rest, "db") {
		rest = append(rest, "-db", db)
	}
	return "azhaq ports " + shellJoin(rest)
}

// portsLeftOut is what a named set narrower than default leaves out of the
// service ports default asks: the count and the first few, by port and service.
type portsLeftOut struct {
	Count int          `json:"count"`
	Ports []leftOutRow `json:"ports"`
	list  string       // the first few, as text
}

type leftOutRow struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

// leftOutOf is the gap of a named set (spec as -p or -ports gave it) that
// asked is the ports of, less skip. nil for an explicit list, a set that
// reaches default, or one that leaves nothing out.
func leftOutOf(spec string, asked []int, skip string) *portsLeftOut {
	if !portscan.NarrowName(spec) {
		return nil
	}
	var kept []int
	if skip != "" {
		kept, _ = portscan.Ports(skip)
	}
	gap := portscan.ServiceGap(asked, kept)
	if len(gap) == 0 {
		return nil
	}
	l := &portsLeftOut{Count: len(gap), list: portscan.GapList(gap)}
	for _, p := range gap[:min(len(gap), 8)] {
		l.Ports = append(l.Ports, leftOutRow{Port: p, Service: portscan.ServiceName(p)})
	}
	return l
}

// line says it for the summary and the plan: flag is -p or -ports.
func (l *portsLeftOut) line(flag, spec string) string {
	return fmt.Sprintf("%s %s leaves out %s that %s default asks (%s); none is added unasked", flag, spec, plural(l.Count, "service port"), flag, l.list)
}

// plainReadsOf counts what verifyStage's plain GETs would ask of obs: the web
// services whose product the catalog lists (each origin and read once), and
// the reads of them, one GET each.
func plainReadsOf(obs []types.StoredObservation) (services, reads int, products []string) {
	done := map[string]bool{}
	named := map[string]bool{}
	for _, svc := range loginWebServices(obs) {
		rs := verify.ReadsForProduct(svc.Product)
		if len(rs) == 0 || svc.Origin == "" {
			continue
		}
		fresh := 0
		for _, u := range rs {
			if key := svc.Origin + "\x00" + u.ID; !done[key] {
				done[key] = true
				fresh++
			}
		}
		if fresh == 0 {
			continue
		}
		services++
		reads += fresh
		if k := loginsKey(svc.Product); !named[k] {
			named[k] = true
			products = append(products, svc.Product)
		}
	}
	return services, reads, products
}

// verifyPass says, after a run that named services and did not give -verify,
// which of them a read-only check reads, what each check sends (and no
// credential), and what the reads cost: one connect a service, each read being
// one connection with one request on it, and one GET for each plain read of a
// web product the catalog lists. "" when no service found has a check.
func verifyPass(obs []types.StoredObservation) (why string, cost amount) {
	n := 0
	var sends []string
	seen := map[string]bool{}
	for _, rd := range verify.Reads(advisory.ServicesAnyVersion(obs), advisory.NameAddrs(obs)) {
		c := rd.Check
		n++
		if !seen[c.ID] {
			seen[c.ID] = true
			sends = append(sends, c.Request+" to "+c.Service)
		}
	}
	webs, reads, products := plainReadsOf(obs)
	if n == 0 && reads == 0 {
		return "", amount{}
	}
	cost = amount{Connects: int64(n), Requests: int64(reads)}
	if reads > 0 {
		sends = append(sends, plural(reads, "GET")+" of a page or API call its docs say anyone may read, to "+clipList(products, 4))
	}
	return fmt.Sprintf("%s found with a read-only check; -verify sends %s, no credential, one connect or GET a service: %s more",
		plural(n+webs, "service"), strings.Join(sends, "; "), moreOf(cost)), cost
}

// verifyPassCommand is the ports command line with -verify.
func verifyPassCommand(args []string, db string) string {
	rest := append(slices.Clone(args), "-verify")
	if db != "" && !hasFlag(rest, "db") {
		rest = append(rest, "-db", db)
	}
	return "azhaq ports " + shellJoin(rest)
}

// portsPassCommand is the command that asks the rest of the port range of the
// targets of args, a ports command line: the same flags with -p full and the
// ports already asked in -ep, so it sends what the count says.
func portsPassCommand(args []string, db string, asked []int) string {
	rest := args
	for _, f := range []string{"p", "tp", "pf"} {
		rest = withoutFlag(rest, f)
	}
	ex := portscan.Compact(asked)
	if v, ok := flagValue(args, "ep"); ok && v != "" {
		rest, ex = withoutFlag(rest, "ep"), v+","+ex
	}
	rest = append(slices.Clone(rest), "-p", "full", "-ep", ex)
	if db != "" && !hasFlag(rest, "db") {
		rest = append(rest, "-db", db)
	}
	return "azhaq ports " + shellJoin(rest)
}

// portsRangeAsked is how many TCP ports each address is asked by a ports spec
// (as -ports and -p take it), 0 when it asks none.
func portsRangeAsked(spec string) int {
	ports, err := portscan.Ports(spec)
	if err != nil {
		return 0
	}
	return len(ports)
}

// livePass says, after a subs run that looked nothing up, what -live would
// ask: about two DNS queries (A and AAAA) for each name listed.
func livePass(names int) (why string, cost amount) {
	if names <= 0 {
		return "", amount{}
	}
	cost = amount{DNS: 2 * int64(names)}
	return fmt.Sprintf("%s listed by the sources were not looked up, so some may not exist; -live asks about %s", plural(names, "name"), moreOf(cost)), cost
}

// livePassCommand is the subs command line with -live.
func livePassCommand(args []string) string {
	return "azhaq subs " + shellJoin(append(slices.Clone(args), "-live"))
}

// hostsOf joins hosts for a ports command's -host.
func hostsOf(hosts []string) string { return strings.Join(hosts, ",") }

// writesPass says, after a roles run that replayed no write, what replaying
// the writes the histories hold would send: at least each write once with
// every other role's session. The reads of the owner's object around it are
// not counted: how many a write gets depends on the answers. "" when they
// hold none.
func writesPass(in rolesCostIn, own map[string]bool) (why string, cost amount) {
	in.methods = map[string]bool{"POST": true, "PUT": true, "PATCH": true}
	writes := 0
	for _, h := range in.hist {
		writes += len(historyWrites(h, in.sc, in.methods, own))
	}
	if writes == 0 || len(in.roles) < 2 {
		return "", amount{}
	}
	est := estimateRoles(in)
	for _, st := range est.Stages {
		if st.Stage == stageWrites {
			cost.add(*st.Estimate)
		}
	}
	return fmt.Sprintf("%s in the histories were not replayed with the other roles' sessions: at least %s more (one for each write and other role, a floor: the reads that check them come on top), and each changes data on the target", plural(writes, "write"), moreOf(cost)), cost
}

// writesPassCommand is the roles command line with -replay-writes, before
// the run options.
func writesPassCommand(args []string) string {
	i := slices.Index(args, "--")
	if i < 0 {
		i = len(args)
	}
	out := append(slices.Clone(args[:i]), "-replay-writes", "post,put,patch")
	return "azhaq roles " + shellJoin(append(out, args[i:]...))
}

// loginsPass says, after a run that identified products the default-login
// catalog (internal/verify's logins catalog, the one -verify-logins reads)
// names, and did not give -verify-logins, what that flag would send: for each
// product on each web service, one sign-in attempt per published default pair
// (the catalog holds one for each product it lists). It counts what loginsStage
// would ask of the same observations. "" when no product named is in the catalog.
func loginsPass(obs []types.StoredObservation) (why string, services int) {
	done := map[string]bool{}
	named := map[string]bool{}
	var products []string
	attempts := 0
	for _, svc := range loginWebServices(obs) {
		pairs := verify.LoginsForProduct(svc.Product)
		if len(pairs) == 0 || svc.Origin == "" {
			continue
		}
		key := svc.Origin + "\x00" + loginsKey(svc.Product)
		if done[key] {
			continue
		}
		done[key] = true
		services++
		attempts += len(pairs)
		if k := loginsKey(svc.Product); !named[k] {
			named[k] = true
			products = append(products, svc.Product)
		}
	}
	if services == 0 {
		return "", 0
	}
	sends := plural(attempts, "sign-in attempt") + ", one for each product on each service, with its published default credential pair after two control requests (no credential, a wrong one: up to " + plural(attempts*3, "request") + " in all), stopping at the first success, a lockout sign or a captcha"
	return fmt.Sprintf("%s found with a product in the default-login catalog (%s); -verify-logins sends %s; each sign-in attempt is a write the flag asks for, and every request is a line of the ledger",
		plural(services, "service"), clipList(products, 4), sends), services
}

// loginsPassCommand is the run command line with -verify-logins.
func loginsPassCommand(args []string, db string) string {
	rest := append(slices.Clone(args), "-verify-logins")
	if db != "" && !hasFlag(rest, "db") {
		rest = append(rest, "-db", db)
	}
	return "azhaq run " + shellJoin(rest)
}
