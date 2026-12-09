package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// connectLines counts the connects of the port scan in a ledger, by address
// and port: a count above 1 is a connect asked twice.
func connectLines(t *testing.T, path string) map[string]map[int]int {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]map[int]int{}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		var e struct{ Kind, Target, Collector string }
		if json.Unmarshal(sc.Bytes(), &e) != nil || e.Kind != "tcp" || e.Collector != "azhaq-ports" {
			continue
		}
		host, port, err := net.SplitHostPort(e.Target)
		n, err2 := strconv.Atoi(port)
		if err != nil || err2 != nil {
			continue
		}
		if out[host] == nil {
			out[host] = map[int]int{}
		}
		out[host][n]++
	}
	return out
}

var (
	notAskedIn  = regexp.MustCompile(`\((\d+) ports? not asked\)`)
	notAskedAll = regexp.MustCompile(`(\d+) ports? not asked in all`)
)

// scanStep is one run of a scan that a cap stops and azhaq resume goes on from:
// what the ledger and the summary say after it must tell one story.
type scanStep struct {
	t     *testing.T
	ledg  string
	first []int           // the first pass's ports, less those left out
	whole int             // the ports of an address that answered, all passes
	open  map[string]bool // the addresses the test gave a listener on a first-pass port
	ips   []string
}

// plan is the ports the scan has to ask of ip, as far as the rows can know it:
// the first pass, and every port once pass 1 of an address with a listener is done.
func (s *scanStep) plan(lines map[string]map[int]int, ip string) int {
	if !s.open[ip] {
		return len(s.first)
	}
	done := 0
	for _, p := range s.first {
		if lines[ip][p] > 0 {
			done++
		}
	}
	if done < len(s.first) {
		return len(s.first)
	}
	return s.whole
}

// check reads the ledger after a step. left is the ports the step's summary
// said were not asked; rep is nil for none (a finished scan).
func (s *scanStep) check(label string, rep report, code int, wantStop bool) {
	t := s.t
	t.Helper()
	lines := connectLines(t, s.ledg)
	asked, want, addrsLeft := 0, 0, 0
	for _, ip := range s.ips {
		repeats, e := 0, 0
		for p, n := range lines[ip] {
			asked++
			if n > 1 {
				repeats++
				e = p
			}
		}
		if repeats > 0 {
			t.Errorf("%s: %s was connected to twice or more on %d ports (port %d, for one)", label, ip, repeats, e)
		}
		want += s.plan(lines, ip)
		if len(lines[ip]) < s.plan(lines, ip) {
			addrsLeft++
		}
	}
	if !wantStop {
		if code != exitOK || rep.NotAsked != nil || rep.Stopped != "" {
			t.Errorf("%s: the last step ended with exit %d, stopped %q, not_asked %+v", label, code, rep.Stopped, rep.NotAsked)
		}
		if asked != want {
			t.Errorf("%s: %d ports asked in all, the plan has %d", label, asked, want)
		}
		return
	}
	if code != exitLimit {
		t.Fatalf("%s: exit %d, want the limit's: %q", label, code, rep.Stopped)
	}
	left, sum := 0, 0
	for _, m := range notAskedIn.FindAllStringSubmatch(rep.Stopped, -1) {
		n, _ := strconv.Atoi(m[1])
		sum += n
	}
	left = sum
	if rep.NotAsked != nil {
		if rep.NotAsked.Ports != sum {
			t.Errorf("%s: stopped names %d ports not asked, not_asked says %d: %q", label, sum, rep.NotAsked.Ports, rep.Stopped)
		}
		if rep.NotAsked.Addresses != addrsLeft {
			t.Errorf("%s: not_asked names %d addresses, the ledger leaves %d short of their plan", label, rep.NotAsked.Addresses, addrsLeft)
		}
	}
	if m := notAskedAll.FindStringSubmatch(rep.Stopped); m != nil && m[1] != strconv.Itoa(left) {
		t.Errorf("%s: stopped says %s ports not asked in all, its parts add to %d", label, m[1], left)
	}
	if asked+left != want {
		t.Errorf("%s: %d ports asked and %d left make %d, the plan has %d: %q", label, asked, left, asked+left, want, rep.Stopped)
	}
}

// A range scan stopped twice by -max-requests, and then resumed again and
// again to the end, asks no connect twice. After each step the ports asked so
// far and those left (the summary's not_asked and the cut it names) add to
// the plan: the first pass of every address and every port of the two that
// answer it. A cap lands in pass 1, in pass 2 of one address and in pass 2 of
// the other.
func TestRangeResumedAgainAndAgainAsksNoConnectTwiceAndKeepsTheCounts(t *testing.T) {
	first := portscan.DefaultPorts()
	skip := answersOn("127.62.5.3", first)
	skipFlag := []string{}
	if len(skip) > 0 {
		skipFlag = []string{"-port-skip", portscan.Compact(skip)}
	}
	asked := len(first) - len(skip)
	usual := portscan.UsualPorts()
	top, _ := portscan.Ports("top-1000")
	var trigger []int
	for _, p := range top {
		if !slices.Contains(usual, p) && !slices.Contains(skip, p) && p > 1024 {
			trigger = append(trigger, p)
		}
	}
	webOn(t, "127.62.5.1", trigger[0])
	webOn(t, "127.62.5.2", trigger[1])
	var firstLess []int
	for _, p := range first {
		if !slices.Contains(skip, p) {
			firstLess = append(firstLess, p)
		}
	}
	s := &scanStep{t: t, ledg: "d.db.ledger.jsonl", first: firstLess, whole: 65535 - len(skip),
		open: map[string]bool{"127.62.5.1": true, "127.62.5.2": true},
		ips:  []string{"127.62.5.0", "127.62.5.1", "127.62.5.2", "127.62.5.3"}}
	t.Chdir(t.TempDir())
	args := append([]string{"run", "-cidr", "127.62.5.0/30", "-allow", "127.62.5.0/30", "-sources", "none", "-no-paths", "-no-favicon", "-no-tech", "-port-detect", "none", "-db", "d.db"}, skipFlag...)
	caps := []int{2*asked + 100, 2*asked + 20000, 25000, 70000}
	_, rep, code := runContract(t, append(args, "-max-requests", strconv.Itoa(caps[0]))...)
	s.check("run", rep, code, true)
	for i, c := range append(caps[1:], 0) {
		_, rep, code = runContract(t, "resume", "-db", "d.db", "-max-requests", strconv.Itoa(c))
		if c > 0 && int(rep.Requests) > c {
			t.Errorf("resume %d sent %d requests under a cap of %d", i+1, rep.Requests, c)
		}
		s.check("resume "+strconv.Itoa(i+1), rep, code, c > 0)
	}
}

// The same for a name with two addresses: the second pass of one address
// holds the cap while the other has asked its first pass, and a stop between
// them writes a partial row of the second pass that asked no port. A resume
// goes on from each of those rows and asks no connect twice.
func TestNameWithTwoAddressesResumedAgainAndAgainAsksNoConnectTwice(t *testing.T) {
	zone, ep, port := twinAddrs(t)
	second := listenOnBoth(t, ep)
	t.Chdir(t.TempDir())
	var firstLess []int
	for _, p := range portscan.DefaultPorts() {
		if !slices.Contains(ep, p) {
			firstLess = append(firstLess, p)
		}
	}
	asked := len(firstLess)
	_ = port
	_ = second
	s := &scanStep{t: t, ledg: "t.db.ledger.jsonl", first: firstLess, whole: 65535 - len(ep),
		open: map[string]bool{"127.9.7.1": true, "127.9.7.2": true},
		ips:  []string{"127.9.7.1", "127.9.7.2"}}
	args := []string{"ports", "-host", "twin.test", "-detect", "none", "-resolvers", zone, "-allow", "twin.test", "-allow", "127.9.7.0/24", "-db", "t.db"}
	if len(ep) > 0 {
		args = append(args, "-ep", portscan.Compact(ep))
	}
	caps := []int{asked + 500, asked + 20000, 70000}
	_, rep, code := runContract(t, append(args, "-max-requests", strconv.Itoa(caps[0]))...)
	s.check("ports", rep, code, true)
	for i, c := range append(caps[1:], 0) {
		_, rep, code = runContract(t, "resume", "-db", "t.db", "-max-requests", strconv.Itoa(c))
		s.check("resume "+strconv.Itoa(i+1), rep, code, c > 0)
	}
	scanned, _ := portRowsOf(t, "t.db")
	for _, ip := range s.ips {
		if scanned[ip] != s.whole {
			t.Errorf("%s ended with a row of %d ports asked, want %d", ip, scanned[ip], s.whole)
		}
	}
	_ = strings.TrimSpace
}
