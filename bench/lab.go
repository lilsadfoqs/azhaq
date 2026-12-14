package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// The DNS lab (bench/labdns) holds azqlab.lan: real names, a wildcard
// subzone and dangling CNAMEs. 127.0.0.1:5354 is where it usually runs
// (other streams share it); when nothing answers there the bench builds
// its own on a free port.
const labDomain = "azqlab.lan"

// labLabels are the zone's own names under labDomain.
var labLabels = []string{"www", "app", "api", "mail", "dev", "vpn", "staging", "old-shop", "assets", "docs"}

var (
	labOnce sync.Once
	labAt   string
	labProc *exec.Cmd
)

// answersAt reports whether the server at addr has an A, AAAA or CNAME
// record for name: the lab's own word, asked directly.
func answersAt(addr, name string) bool {
	cli := &dns.Client{Timeout: 3 * time.Second}
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeCNAME} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), t)
		if r, _, err := cli.Exchange(q, addr); err == nil && r.Rcode == dns.RcodeSuccess && len(r.Answer) > 0 {
			return true
		}
	}
	return false
}

// addressAt is true when name resolves to an address at addr, directly or
// through its CNAME chain: what subs -live calls a live name.
func addressAt(addr, name string) bool {
	cli := &dns.Client{Timeout: 3 * time.Second}
	for _, t := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(name), t)
		r, _, err := cli.Exchange(q, addr)
		if err != nil || r.Rcode != dns.RcodeSuccess {
			continue
		}
		for _, rr := range r.Answer {
			if rr.Header().Rrtype == t {
				return true
			}
		}
	}
	return false
}

// What the lab start uses; tests replace these with stand-ins.
var (
	labShared  = "127.0.0.1:5354"
	labWait    = 5 * time.Second
	labAnswers = func(addr string) bool { return answersAt(addr, "www."+labDomain) }
	labBuild   = func(bin string) ([]byte, error) {
		return exec.Command("go", "build", "-o", bin, "./bench/labdns").CombinedOutput()
	}
	labCommand = func(bin, addr string) *exec.Cmd { return exec.Command(bin, "-addr", addr) }

	labWhy   string // why no lab answers, when none does
	labNoted bool   // the failed check is recorded once a run
)

// labAddr is the address of a DNS lab resolver, started once if needed.
// It is "" when none answers; labWhy then says why. The returned stop is a
// no-op: the lab lives until the bench exits.
func labAddr() (string, func()) {
	labOnce.Do(func() { labAt, labWhy = resolveLab() })
	return labAt, func() {}
}

// resolveLab uses the shared lab if it answers, else builds and starts its
// own, once more on a new port when the first never answered.
func resolveLab() (string, string) {
	if labAnswers(labShared) {
		return labShared, ""
	}
	bin := filepath.Join(work, "labdns")
	if out, err := labBuild(bin); err != nil {
		logf("labdns: go build: %v\n%s", err, out)
		return "", fmt.Sprintf("go build ./bench/labdns failed: %v: %s", err, clip(strings.TrimSpace(string(out)), 300))
	}
	var tried []string
	for n := 1; n <= 2; n++ {
		addr, why := startLab(bin)
		if why == "" {
			return addr, ""
		}
		logf("labdns: start %d: %s", n, why)
		tried = append(tried, fmt.Sprintf("start %d %s", n, why))
	}
	return "", "nothing answers on " + labShared + " and the lab the bench started did not either: " + strings.Join(tried, "; ")
}

// startLab runs the lab on a port found free and waits for it to answer.
// A lab that exited or stayed silent is killed; why then says what it did.
func startLab(bin string) (addr, why string) {
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", "found no free port: " + err.Error()
	}
	addr = l.LocalAddr().String()
	l.Close() //nolint:errcheck // Best-effort resource teardown.
	cmd := labCommand(bin, addr)
	var errb syncBuf
	cmd.Stderr = &errb
	if err := cmd.Start(); err != nil {
		return addr, "could not start on " + addr + ": " + err.Error()
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	for deadline := time.Now().Add(labWait); ; {
		if labAnswers(addr) {
			labProc = cmd
			return addr, ""
		}
		select {
		case err := <-exited:
			return addr, fmt.Sprintf("on %s: it exited (%v)%s", addr, err, errb.said())
		case <-time.After(100 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			break
		}
	}
	_ = cmd.Process.Kill()
	<-exited //nolint:errcheck // The client can disconnect before reading the fixture response.
	return addr, fmt.Sprintf("on %s: no answer for www.%s in %s%s", addr, labDomain, labWait, errb.said())
}

// syncBuf holds a process's stderr while it runs.
type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

// said is what the process printed, for a reason: "; it said: ..." or "; it printed nothing".
func (s *syncBuf) said() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	t := strings.Join(strings.Fields(s.b.String()), " ")
	if t == "" {
		return "; it printed nothing"
	}
	return "; it said: " + clip(t, 300)
}

const (
	labPortsCheck   = "lab: ports -pu finds the DNS lab's UDP port open"
	labLiveCheck    = "lab: subs -w -live gives the names with an address or a CNAME, as dnsx -a -cname lists them"
	labMarkCheck    = "lab: subs -live marks a name with a CNAME and no address as cname_only, and no other"
	labWildCheck    = "lab: a wildcard subzone gives only its real name"
	labDangCheck    = "lab: run -domain -passive names the dangling CNAMEs (assets, docs, old-shop)"
	labAnswersCheck = "lab: a DNS lab resolver answers"
	labNotRun       = "not run (the DNS lab did not answer)"
)

// labChecks are the checks of the lab unit that need a lab.
var labChecks = []string{labPortsCheck, labLiveCheck, labMarkCheck, labWildCheck, labDangCheck}

// noteLabDown records the one failed check for a lab that never answered.
func noteLabDown() {
	if labNoted {
		return
	}
	labNoted = true
	rec.Checks = append(rec.Checks, check{Name: labAnswersCheck, Pass: false, Detail: labWhy})
}

// skipCheck lists a check the lab's silence kept from running: it is not
// azhaq's to fail.
func skipCheck(name string) {
	if prof != "" {
		name = "[" + prof + "] " + name
	}
	rec.Checks = append(rec.Checks, check{Name: name, Skipped: true, Detail: labNotRun + ": " + labWhy})
}

// skipBar lists the two checks barOne would have recorded for a comparison.
func skipBar(name, evidence string) {
	skipCheck(name + ": results ≥ the reference's, confirmed by " + evidence)
	skipCheck(name + ": time ≤ 1.05× the reference's")
}

func stopLab() {
	if labProc != nil && labProc.Process != nil {
		_ = labProc.Process.Kill()
	}
}

// labRow is the DNS-lab section: what a reviewer reproduces offline.
type labRow struct {
	Resolver string   `json:"resolver"`
	Own      bool     `json:"own_lab"`
	UDPOpen  bool     `json:"udp_open"`
	Live     []string `json:"live"`
	Truth    []string `json:"truth"`
	Dangling []string `json:"dangling"`
	Wild     []string `json:"wildcard_zone"`
	NotRun   string   `json:"not_run,omitempty"` // set when no lab answered
}

func benchLab() *labRow {
	lab, _ := labAddr()
	row := &labRow{Resolver: lab, Own: lab != "" && lab != labShared}
	if lab == "" {
		noteLabDown()
		row.NotRun = labNotRun + ": " + labWhy
		for _, n := range labChecks {
			skipCheck(n)
		}
		return row
	}
	dir, _ := filepath.Abs(filepath.Join(work, "lab"))
	must(os.MkdirAll(dir, 0o755))
	res := filepath.Join(dir, "resolvers.txt")
	must(os.WriteFile(res, []byte(lab+"\n"), 0o644))
	port := lab[strings.LastIndex(lab, ":")+1:]

	// A UDP port scan finds the resolver and calls it DNS.
	out, m := run("lab", 2*time.Minute, dir, azhaq, "ports", "-host", "127.0.0.1", "-p", "none", "-pu", "top,"+port, "-json", "-silent")
	for _, l := range lines(out) {
		if strings.Contains(l, `"port":`+port) && strings.Contains(l, `"udp"`) && strings.Contains(l, `"open"`) {
			row.UDPOpen = true
		}
	}
	addCheck(labPortsCheck, row.UDPOpen, "azhaq ports -host 127.0.0.1 -p none -pu top,%s: %d rows%s", port, len(lines(out)), azErr(m))

	// Brute force with the lab's labels and some that are not there.
	wl := filepath.Join(dir, "words.txt")
	words := append(append([]string(nil), labLabels...), "nope", "xyz", "ghost", "wild")
	must(os.WriteFile(wl, []byte(strings.Join(words, "\n")+"\n"), 0o644))
	truth := map[string]bool{}
	for _, w := range words {
		if n := w + "." + labDomain; answersAt(lab, n) {
			truth[n] = true
		}
	}
	row.Truth = sortedKeys(truth)
	out, m = run("lab", 2*time.Minute, dir, azhaq, "subs", "-d", labDomain, "-w", wl, "-resolvers", res, "-live", "-silent", "-no-history")
	live := hostSet(lines(out))
	row.Live = sortedKeys(live)
	missing, extra := diffKeys(truth, live)
	addCheck(labLiveCheck, len(missing) == 0 && len(extra) == 0,
		"%d names resolve at the lab, azhaq printed %d; missing %v, extra %v; azhaq subs -d %s -w WORDS -resolvers LAB -live%s", len(truth), len(live), missing, extra, labDomain, azErr(m))

	// The names whose chain ends without an address are marked, the others are not.
	out, m = run("lab", 2*time.Minute, dir, azhaq, "subs", "-d", labDomain, "-w", wl, "-resolvers", res, "-live", "-json", "-silent", "-no-history")
	var unmarked []string
	for _, l := range lines(out) {
		var o struct {
			Host      string `json:"host"`
			CNAMEOnly bool   `json:"cname_only"`
		}
		if json.Unmarshal([]byte(l), &o) == nil && o.Host != "" && o.CNAMEOnly == addressAt(lab, o.Host) {
			unmarked = append(unmarked, o.Host)
		}
	}
	addCheck(labMarkCheck, len(unmarked) == 0,
		"names wrongly marked or unmarked: %v; azhaq subs -d %s -w WORDS -resolvers LAB -live -json%s", unmarked, labDomain, azErr(m))

	// The wildcard subzone: only the name that differs from the wildcard answer is real.
	ww := filepath.Join(dir, "wild-words.txt")
	must(os.WriteFile(ww, []byte("real\na\nb\nc\nd\n"), 0o644))
	out, m = run("lab", 2*time.Minute, dir, azhaq, "dns", "-d", "wild."+labDomain, "-w", ww, "-resolvers", res, "-silent")
	row.Wild = sortedKeys(hostSet(lines(out)))
	addCheck(labWildCheck, len(row.Wild) == 1 && row.Wild[0] == "real.wild."+labDomain,
		"azhaq dns -d wild.%s -w WORDS: %v (the lab answers %d for every label; only real.wild differs)%s", labDomain, row.Wild, 5, azErr(m))

	// A passive run with the brute force names the dangling CNAMEs as takeover candidates.
	db := filepath.Join(dir, "lab-"+time.Now().Format("150405")+".db")
	r := azRun("lab", 5*time.Minute, dir, "run", "-domain", labDomain, "-passive", "-sources", "none", "-skip", "azhaq-urls,azhaq-rdap",
		"-dns-brute", wl, "-allow", labDomain, "-resolvers", res, "-db", db)
	for _, n := range []string{"assets", "docs", "old-shop"} {
		if strings.Contains(r.stdout+r.stderr, "dangling): "+n+"."+labDomain) {
			row.Dangling = append(row.Dangling, n)
		}
	}
	sort.Strings(row.Dangling)
	addCheck(labDangCheck, len(row.Dangling) == 3,
		"takeover candidates named: %v; exit %d", row.Dangling, r.exit)
	_ = fmt.Sprint
	return row
}
