package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/collectors/portcol"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/neterr"
	"github.com/lilsadfoqs/azhaq/scope"
	"github.com/lilsadfoqs/azhaq/store"
)

const (
	ledgerHelp   = "write every request, connection and DNS query the run sends (to targets, third-party sources and resolvers) to this file, a chain of hashes that azhaq ledger -verify checks (default DB.ledger.jsonl next to the workspace; off: none; with a temporary database, only when given)"
	killFileHelp = "stop all sending when this file exists, so that no request starts after it, and exit 4; azhaq resume works once it is removed (default DB.stop)"
	sealToHelp   = "when the run ends, append the ledger's seal as one JSON line ({\"time\",\"ledger\",\"seal\",\"entries\"}) to this file, or POST it to this URL: kept where the run's own files are not, so azhaq ledger -verify -seal can tell the ledger from one with lines removed and the rest re-chained to look intact"
)

// runLedger is what a run keeps for the evidence of what it sent: its
// ledger, the watch for the kill file, and where to send the seal when it
// ends (-seal-to), apart from the run's own files.
type runLedger struct {
	l        *ledger.Ledger
	owned    bool  // the run opened it, so the run closes it
	from     int64 // lines the file held before this run's
	stopKill func()
	halted   bool // close found the ledger failed while the run was sending
	sealTo   string
	dnsFrom  int64          // egress.DNSTotal when the ledger was opened, valid when dnsSet
	dnsSet   bool           // dnsFrom was taken: the DNS queries sent since can be checked against the lines
	writes   []ledger.Entry // writes of a killed run that a resume does not send again
	stages   string         // what this run's requests to targets went to, by collector
	// Of this run's lines to targets: the tcp, udp and probe ones (what recorded counted).
	conns, datagrams, probes int
	httpConns                int         // of the http lines to targets, those that opened a connection (conn new)
	rate                     ledger.Rate // the port scan's connects per one-second window, from the same lines
}

// unsentKey holds, in a workspace, the writes a killed run sent whose
// answers it never stored, until the run has nothing left to resume: a
// second resume, after the first stopped, must not send them either.
func unsentKey(run string) string { return "sent-unanswered:" + run }

// holdWrites is the resume's half of a crash: the ledger has a request
// before it is sent, so the requests after its last seal were sent, or
// were about to be, when the run was killed. A read whose answer was lost
// is asked again; a write is never sent a second time.
func (r *runLedger) holdWrites(st *store.Store, run string) {
	if r == nil || r.l == nil || !r.owned {
		return
	}
	var kept []ledger.Entry
	if raw := st.GetMeta(unsentKey(run)); raw != "" {
		_ = json.Unmarshal([]byte(raw), &kept)
	}
	r.writes = r.l.Guard(kept)
	if len(r.writes) > len(kept) {
		if raw, err := json.Marshal(r.writes); err == nil {
			_ = st.SetMeta(unsentKey(run), string(raw))
		}
	}
}

// maxUnsentListed is how many held writes the summary names one by one.
const maxUnsentListed = 20

// noteResume says in rep what the resume did about the killed run's
// requests.
func (r *runLedger) noteResume(rep *report) {
	if n := len(r.writes); n > 0 {
		for i, e := range r.writes {
			if i == maxUnsentListed {
				rep.Skipped = append(rep.Skipped, engine.Skip{Target: fmt.Sprintf("%d more writes", n-i), Reason: "sent before the run was killed, their answers were not stored: not sent again"})
				break
			}
			rep.Skipped = append(rep.Skipped, engine.Skip{Target: e.Target, Reason: fmt.Sprintf("sent before the run was killed, its answer was not stored: not sent again (%s %s)", e.Method, e.Target)})
		}
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s sent before the run was killed, with no answer stored: not sent again (the work they belonged to continues without them)", nOf(n, "write was", "writes were")))
	}
	if n := r.l.Again(); n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s sent before the run was killed had no stored answer and %s asked again", nOf(n, "request", "requests"), map[bool]string{true: "was", false: "were"}[n == 1]))
	}
	if n := r.l.AgainConns(); n > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("%s made before the run was killed had no stored answer (the scan had kept the ports it finished before them) and %s asked again", nOf(n, "connect", "connects"), map[bool]string{true: "was", false: "were"}[n == 1]))
	}
}

func nOf(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// startLedger opens the run's ledger and starts watching for its kill file.
// db is the run's workspace; scratch says it is temporary, so nothing is
// kept next to it unless a flag names a file. A ledger already in use
// (roles opens one for all its runs) is the run's too.
func startLedger(ledgerFlag, killFlag, db string, scratch bool, rules scope.Rules, sealTo string) (*runLedger, error) {
	r := &runLedger{stopKill: func() {}, sealTo: sealTo}
	kill := killFlag
	if kill == "" && !scratch {
		kill = db + ".stop"
	}
	r.stopKill = egress.SetKill(kill)
	if l := ledger.Active(); l != nil {
		r.l = l
		if !rules.Empty() {
			l.Match = rules.Match
		}
		return r, nil
	}
	path := ledgerFlag
	if path == "" && !scratch {
		path = db + ".ledger.jsonl"
	}
	if path == "" || path == "off" {
		return r, nil
	}
	l, err := ledger.Open(path)
	if err != nil {
		r.stopKill()
		return nil, exitErr{code: exitPartial, msg: "nothing was sent through this ledger: " + err.Error()} // before the first request
	}
	l.Match = rules.Match
	haltOnFail(l, path)
	ledger.Use(l)
	r.l, r.owned, r.from = l, true, l.Count()
	r.dnsFrom, r.dnsSet = egress.DNSTotal(), true
	return r, nil
}

// startSideLedger opens the ledger for what a command sends outside a run:
// a watch's notifications go to the workspace's, after the run's seal, and
// notify's to the file -ledger names. ledgerFlag "off", or neither a flag nor
// a workspace, is no ledger (nil, which close and the rest take).
func startSideLedger(ledgerFlag, db string) (*runLedger, error) {
	path := ledgerFlag
	if path == "" && db != "" {
		path = db + ".ledger.jsonl"
	}
	if path == "" || path == "off" || ledger.Active() != nil {
		return nil, nil
	}
	l, err := ledger.Open(path)
	if err != nil {
		return nil, exitErr{code: exitPartial, msg: "nothing was sent through this ledger: " + err.Error()}
	}
	haltOnFail(l, path)
	ledger.Use(l)
	return &runLedger{stopKill: func() {}, l: l, owned: true, from: l.Count()}, nil
}

// haltOnFail stops every send, as the kill file does, once l cannot record:
// a request that is not in the ledger is not to be sent.
func haltOnFail(l *ledger.Ledger, path string) {
	l.OnFail = func(err error) {
		egress.Halt(ledger.FailReason(path, err))
	}
}

// rolesLedger opens one ledger, path, for everything azhaq roles sends: the
// run of each role, which finds it in use, and the requests between them.
// dir holds the kill file.
// It returns the func that closes it, and rearm, which watches roles.stop
// again after a role's run ended its own watch: the replay stops at it too.
// A ledger that cannot be opened is an error, as for run: nothing is sent.
// closeIt says whether the ledger failed while roles was sending.
func rolesLedger(dir, path string, rep *report) (closeIt func() bool, rearm func(), err error) {
	kill := filepath.Join(dir, "roles.stop")
	r := &runLedger{stopKill: egress.SetKill(kill)}
	rearm = func() { r.stopKill = egress.SetKill(kill) }
	l, err := ledger.Open(path)
	if err != nil {
		// Before the first request; the kill watch started above ends with it.
		r.stopKill()
		return nil, nil, exitErr{code: exitPartial, msg: "nothing was sent through this ledger: " + err.Error()}
	}
	haltOnFail(l, path) // a line the ledger cannot take stops every later send
	ledger.Use(l)
	r.l, r.owned, r.from = l, true, l.Count()
	r.dnsFrom, r.dnsSet = egress.DNSTotal(), true
	closed := false // closed before the summary, and again by the defer on a return that skips it
	return func() bool {
		if !closed {
			closed = true
			r.close(rep)
		}
		return r.halted
	}, rearm, nil
}

// killStopped is the run's `stopped` when the kill file ended it.
func killStopped(left int) string {
	var k *neterr.Killed
	errors.As(egress.Killed(), &k)
	if k.Reason != "" {
		return fmt.Sprintf("%s, %d tasks known and not done", k.Reason, left)
	}
	return fmt.Sprintf("the kill switch: kill file %s exists, %d tasks known and not done (remove it, then azhaq resume)", k.Path, left)
}

// close ends the ledger and the kill watch and, in rep, says what was recorded.
func (r *runLedger) close(rep *report) {
	if r == nil {
		return
	}
	if r.l == nil || !r.owned {
		r.stopKill()
		return
	}
	r.noteResume(rep)
	ledger.Use(nil)
	path := r.l.Path()
	// Halted before the close: the ledger failed while the run was sending. A
	// failure found by the seal alone halts nothing that was still to be sent.
	// roles' runs each start a kill watch, which forgets a Halt: the ledger
	// still knows it failed.
	halt := egress.Halted() != nil || r.l.Failed() != nil
	r.halted = halt
	err := r.l.Close()
	// stopKill comes after the close: until then a Halt still refuses what a
	// straggler would send.
	r.stopKill()
	egress.ClearHalt()
	if err != nil {
		fmt.Fprintf(os.Stderr, "azhaq: ledger %s: %v\n", path, err)
		rep.Notes = append(rep.Notes, fmt.Sprintf("ledger %s could not be written (%v): what the run sent may be missing from it", path, err))
		rep.warned = true
		rep.Failed = append(rep.Failed, engine.Failure{Collector: "azhaq-ledger", Error: fmt.Sprintf("ledger %s could not be written: %v", path, err), Count: 1})
		if halt {
			// Exit 3, not the 4 of a stop: a resume would append to the same file.
			if rep.Stopped != "" {
				rep.Notes = append(rep.Notes, "the run had stopped: "+rep.Stopped)
			}
			rep.Stopped = ""
			rep.Notes = append(rep.Notes, fmt.Sprintf("the run stopped sending when ledger %s failed: no request, connection or query that the ledger could not record was sent after it, except those already in flight, a Chrome request and a stream already open", path))
		}
		return
	}
	rep.wrote(path)
	seal := r.l.Last()
	what, targets, dnsLines := r.recorded(path)
	rep.Connections, rep.Datagrams, rep.Probes = int64(r.conns), int64(r.datagrams), int64(r.probes)
	rep.HTTPConns = int64(r.httpConns)
	rep.setConnectRate(r.rate)
	rep.Notes = append(rep.Notes, fmt.Sprintf("ledger: %s, sealed %s (azhaq ledger -verify %s -seal %s; the seal alone proves no line was later removed and the rest re-chained)", fmt.Sprintf(what, path), seal, path, seal))
	if r.from > 0 {
		rep.Notes = append(rep.Notes, fmt.Sprintf("ledger: %s holds %d lines in all, the lines of the runs before this one included", path, r.l.Count()))
	}
	if c := egress.MaxRequests(); c > 0 {
		var said []string
		if r.stages != "" {
			said = append(said, "spent by stage: "+r.stages)
		}
		if rep.Cost != nil && rep.Cost.shareNote != "" {
			said = append(said, rep.Cost.shareNote) // how the sweep's share was spent: one note for the budget
		}
		if len(said) > 0 {
			rep.Notes = append(rep.Notes, fmt.Sprintf("request budget %d, %s", c, strings.Join(said, "; ")))
		}
	}
	// What the summary counts is what the ledger lists: a difference is an
	// internal error (audit.go), not a note to read past.
	rep.expect("requests to targets and the -proxy, against the ledger's lines to them (azhaq ledger -summary "+path+" lists them by kind)", int(rep.Requests), targets)
	if sent := egress.DNSTotal() - r.dnsFrom; r.dnsSet && dnsLines >= 0 {
		rep.expect("DNS queries, against the ledger's lines to resolvers (azhaq ledger -summary "+path+" lists them by kind)", int(sent), dnsLines)
	}
	if r.sealTo != "" {
		c, _ := ledger.Verify(path) // the file's whole count: earlier runs' lines too
		if err := sendSeal(r.sealTo, path, seal, c.Entries); err != nil {
			rep.Notes = append(rep.Notes, fmt.Sprintf("-seal-to %s: %v: the seal is only in %s, next to the run's own files", r.sealTo, err, path))
		}
	}
}

// recorded says what this run's part of the ledger holds, by what its lines
// were sent to, as a format taking the file's path, and how many of them
// went to targets or to the -proxy, which may forward them: the number the
// summary's requests is checked against.
func (r *runLedger) recorded(path string) (what string, targets, dnsLines int) {
	var reqs, conns, datagrams, probes, sources, dns, own, proxy, all int
	spent := map[string]*stageSpend{}
	count := func(class, kind, collector string, n int) {
		all += n
		switch class {
		case ledger.ClassSource:
			sources += n
		case ledger.ClassDNS:
			dns += n
		case ledger.ClassOwn:
			own += n
		case ledger.ClassProxy:
			proxy += n
			if spent["proxy"] == nil {
				spent["proxy"] = &stageSpend{}
			}
			spent["proxy"].add(kind, n)
		default:
			if kind == ledger.KindProbe {
				probes += n // bytes sent on a connection that has its own line: not a request or connection
				return
			}
			switch kind {
			case "tcp":
				conns += n
			case "udp":
				datagrams += n
			default:
				reqs += n
			}
			name := strings.TrimPrefix(collector, "azhaq-")
			if name == "" {
				name = "other"
			}
			if spent[name] == nil {
				spent[name] = &stageSpend{}
			}
			spent[name].add(kind, n)
		}
	}
	// What the ledger counted as it wrote: the file is not read again at the
	// end of a run. Only a ledger that held lines the run did not write (it
	// was opened by something else first) is read.
	var err error
	notSent := 0 // tried and never left: listed, not counted as sent
	httpNew := 0 // http lines to targets that opened a connection
	if lines, opened := r.l.Tally(); opened == r.from {
		for k, n := range lines {
			count(k.Class, k.Kind, k.Collector, n)
		}
		notSent = r.l.NotSent()
		httpNew = r.l.NewConns()
		all += notSent
		r.rate = r.l.ConnectRate(portcol.Name)
	} else {
		var rc ledger.RateCount
		err = ledger.Read(path, func(e ledger.Entry) error {
			if e.Seq > r.from && e.Kind == "tcp" && e.IsTarget() && !e.NotSent && e.Collector == portcol.Name {
				rc.Add(e.Time)
			}
			switch {
			case e.Seq <= r.from || e.Kind == ledger.KindSeal:
			case e.NotSent:
				notSent++
				all++
			default:
				count(e.Class, e.Kind, e.Collector, 1)
				if e.Kind == "http" && e.Class == ledger.ClassTarget && e.Conn == ledger.ConnNew {
					httpNew++
				}
			}
			return nil
		})
		r.rate = rc.Rate()
	}
	r.stages = stagesLine(spent)
	r.conns, r.datagrams, r.probes, r.httpConns = conns, datagrams, probes, httpNew
	if err != nil {
		return "recorded in %s, not counted (" + strings.ReplaceAll(err.Error(), "%", "%%") + ")", int(r.l.Count() - r.from), -1
	}
	targets = reqs + conns + datagrams
	var parts []string
	if targets > 0 {
		// "web": the summary's requests also hold the connections and datagrams beside them.
		counted := nOf(reqs, "web request", "web requests") + ", " + nOf(conns, "connection", "connections")
		if datagrams > 0 {
			counted += ", " + nOf(datagrams, "UDP datagram", "UDP datagrams")
		}
		if probes > 0 {
			counted += ", and " + nOf(probes, "probe", "probes") + " sent on those connections, not counted again"
		}
		parts = append(parts, fmt.Sprintf("%d to targets (%s)", targets, counted))
	}
	if sources > 0 {
		parts = append(parts, nOf(sources, "to a third-party source", "to third-party sources"))
	}
	if dns > 0 {
		parts = append(parts, nOf(dns, "DNS query", "DNS queries"))
	}
	if own > 0 {
		parts = append(parts, nOf(own, "to an endpoint of your own", "to endpoints of your own"))
	}
	if proxy > 0 {
		parts = append(parts, nOf(proxy, "request to the -proxy itself", "requests to the -proxy itself")+" (for its own answer, counted in the requests)")
	}
	if notSent > 0 {
		parts = append(parts, nOf(notSent, "request", "requests")+" not sent (the -proxy could not be reached; not counted above)")
	}
	if all == 0 {
		return "nothing recorded in %s: the run sent nothing", 0, 0
	}
	what = fmt.Sprintf("%d recorded in %%s: %s", all, strings.ReplaceAll(strings.Join(parts, ", "), "%", "%%"))
	return what, targets + proxy, dns
}

// sealRecord is the one JSON line -seal-to writes or posts.
type sealRecord struct {
	Time    time.Time `json:"time"`
	Ledger  string    `json:"ledger"`
	Seal    string    `json:"seal"`
	Entries int       `json:"entries"`
}

// sendSeal appends a sealRecord to dest, or POSTs it as JSON when dest is
// an http or https URL: a copy of the seal the run's own files, and
// whoever could edit them, do not hold.
func sendSeal(dest, ledgerPath, seal string, entries int) error {
	raw, err := json.Marshal(sealRecord{Time: time.Now().UTC(), Ledger: ledgerPath, Seal: seal, Entries: entries})
	if err != nil {
		return err
	}
	if u, err := url.Parse(dest); err == nil && (u.Scheme == "http" || u.Scheme == "https") {
		// The user's own endpoint, asked after the ledger is sealed: not recorded in it.
		client := egress.OwnClient(egress.OwnOptions{Timeout: 15 * time.Second, Follow: true})
		resp, err := client.Post(dest, "application/json", bytes.NewReader(raw))
		if err != nil {
			return err
		}
		defer resp.Body.Close() //nolint:errcheck // Response cleanup after the read.
		if resp.StatusCode >= 300 {
			return fmt.Errorf("%s", resp.Status)
		}
		return nil
	}
	f, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	defer f.Close() //nolint:errcheck // Read handle or cleanup after an earlier error.
	_, err = f.Write(append(raw, '\n'))
	return err
}

// stageSpend counts what one collector sent to targets, by kind.
type stageSpend struct{ tcp, udp, other int }

func (s *stageSpend) add(kind string, n int) {
	switch kind {
	case "tcp":
		s.tcp += n
	case "udp":
		s.udp += n
	default:
		s.other += n
	}
}

// stagesLine says what each collector sent to targets, most first: the
// ports stage in connections and datagrams, the others in requests.
func stagesLine(spent map[string]*stageSpend) string {
	type stage struct {
		name string
		n    int
		what string
	}
	var out []stage
	for name, s := range spent {
		var parts []string
		if s.tcp > 0 {
			parts = append(parts, nOf(s.tcp, "TCP connection", "TCP connections"))
		}
		if s.udp > 0 {
			parts = append(parts, nOf(s.udp, "UDP datagram", "UDP datagrams"))
		}
		if s.other > 0 {
			parts = append(parts, nOf(s.other, "request", "requests"))
		}
		out = append(out, stage{name, s.tcp + s.udp + s.other, strings.Join(parts, ", ")})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].n != out[j].n {
			return out[i].n > out[j].n
		}
		return out[i].name < out[j].name
	})
	var parts []string
	for _, st := range out {
		parts = append(parts, st.name+" "+st.what)
	}
	return strings.Join(parts, "; ")
}
