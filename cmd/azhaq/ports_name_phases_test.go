package main

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
)

// twinAddrs serves one port on 127.9.7.1 and .2, outside the first pass's ports
// the scan has to skip for another listener, and gives a zone for "twin.test"
// with both. It returns the zone, the ports to leave out of the scan (-ep) and the
// port.
func twinAddrs(t *testing.T) (zone string, ep []int, port int) {
	t.Helper()
	first := portscan.DefaultPorts()
	ep = answersOn("127.9.7.9", first) // a wildcard listener answers on every address
	for _, p := range first {
		if p < 1024 || slices.Contains(ep, p) {
			continue
		}
		l1, err := net.Listen("tcp", net.JoinHostPort("127.9.7.1", strconv.Itoa(p)))
		if err != nil {
			continue
		}
		l2, err := net.Listen("tcp", net.JoinHostPort("127.9.7.2", strconv.Itoa(p)))
		if err != nil {
			l1.Close()
			continue
		}
		for _, l := range []net.Listener{l1, l2} {
			t.Cleanup(func() { l.Close() })
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
		}
		port = p
		break
	}
	if port == 0 {
		t.Skip("no free port of the first pass on 127.9.7.1 and .2")
	}
	return zoneOf(t, "twin.test", []string{"127.9.7.1", "127.9.7.2"}, nil), ep, port
}

// connectOrder is the connects of the port scan, by address and port, in the
// order the ledger has them.
func connectOrder(t *testing.T, path string) (order []struct {
	IP   string
	Port int
}) {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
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
		order = append(order, struct {
			IP   string
			Port int
		}{host, n})
	}
	return order
}

// A name with two addresses is asked the first pass on both before the second
// pass on either, and without a cap each address ends with its whole row: the
// same ports asked, once each, as when the second pass came after each first.
func TestPortsDefaultOfANameWithTwoAddressesAsksPassOneOnBothFirst(t *testing.T) {
	zone, ep, port := twinAddrs(t)
	second := listenOnBoth(t, ep)
	t.Chdir(t.TempDir())
	args := []string{"ports", "-host", "twin.test", "-detect", "none", "-json", "-resolvers", zone, "-allow", "twin.test", "-allow", "127.9.7.0/24", "-db", "t.db"}
	if len(ep) > 0 {
		args = append(args, "-ep", portscan.Compact(ep))
	}
	out, errOut, code := cli(t, args...)
	if code != exitOK {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	// Only the test's own listeners: one a wildcard listener of the host opens
	// later answers on these addresses too.
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		var row struct {
			IP   string `json:"ip"`
			Port int    `json:"port"`
		}
		if json.Unmarshal([]byte(line), &row) == nil && (row.Port == port || row.Port == second) {
			got = append(got, net.JoinHostPort(row.IP, strconv.Itoa(row.Port)))
		}
	}
	sort.Strings(got)
	var wantOpen []string
	for _, ip := range []string{"127.9.7.1", "127.9.7.2"} {
		for _, p := range []int{port, second} {
			wantOpen = append(wantOpen, net.JoinHostPort(ip, strconv.Itoa(p)))
		}
	}
	sort.Strings(wantOpen)
	if !slices.Equal(got, wantOpen) {
		t.Errorf("open ports found %v, want the first- and second-pass listeners on each address %v", got, wantOpen)
	}
	scanned, _ := portRowsOf(t, "t.db")
	want := 65535 - len(ep)
	for _, ip := range []string{"127.9.7.1", "127.9.7.2"} {
		if scanned[ip] != want {
			t.Errorf("%s was asked %d ports, want %d", ip, scanned[ip], want)
		}
	}
	first := map[int]bool{}
	for _, p := range portscan.DefaultPorts() {
		first[p] = true
	}
	order := connectOrder(t, "t.db.ledger.jsonl")
	perAddr := map[string]map[int]int{}
	lastFirst, firstSecond := -1, -1
	for i, c := range order {
		if perAddr[c.IP] == nil {
			perAddr[c.IP] = map[int]int{}
		}
		perAddr[c.IP][c.Port]++
		if first[c.Port] {
			lastFirst = i
		} else if firstSecond < 0 {
			firstSecond = i
		}
	}
	if lastFirst > firstSecond {
		t.Errorf("a second-pass port was connected to (line %d) before the last first-pass port (line %d)", firstSecond, lastFirst)
	}
	for ip, ports := range perAddr {
		if len(ports) != want {
			t.Errorf("%s: %d distinct ports connected to, want %d", ip, len(ports), want)
		}
		for p, n := range ports {
			if n != 1 {
				t.Errorf("%s port %d was connected to %d times", ip, p, n)
			}
		}
	}
}

// Under -max-requests of the two first passes and a little, both addresses of a
// name are asked their first pass; the stop is in the second pass of the first.
func TestPortsDefaultCapOfANameWithTwoAddressesAsksPassOneOnBoth(t *testing.T) {
	zone, ep, _ := twinAddrs(t)
	t.Chdir(t.TempDir())
	first := portscan.DefaultPorts()
	asked := 0
	for _, p := range first {
		if !slices.Contains(ep, p) {
			asked++
		}
	}
	args := []string{"ports", "-host", "twin.test", "-detect", "none", "-json", "-resolvers", zone, "-allow", "twin.test", "-allow", "127.9.7.0/24", "-db", "c.db",
		"-max-requests", strconv.Itoa(2*asked + 300)}
	if len(ep) > 0 {
		args = append(args, "-ep", portscan.Compact(ep))
	}
	_, errOut, code := cli(t, args...)
	if code != exitLimit {
		t.Fatalf("exit %d, want the limit's\n%s", code, errOut)
	}
	got := map[string]map[int]bool{}
	for _, c := range connectOrder(t, "c.db.ledger.jsonl") {
		if got[c.IP] == nil {
			got[c.IP] = map[int]bool{}
		}
		got[c.IP][c.Port] = true
	}
	for _, ip := range []string{"127.9.7.1", "127.9.7.2"} {
		for _, p := range first {
			if !slices.Contains(ep, p) && !got[ip][p] {
				t.Fatalf("%s was not asked port %d of its first pass: the second pass of the other address spent the cap first", ip, p)
			}
		}
	}
}

// listenOnBoth opens a port of the second pass on both addresses, so the
// second pass of each has an answer of the test's own to find.
func listenOnBoth(t *testing.T, ep []int) int {
	t.Helper()
	first := map[int]bool{}
	for _, p := range portscan.DefaultPorts() {
		first[p] = true
	}
	for p := 40000; p < 65000; p++ {
		if first[p] || slices.Contains(ep, p) {
			continue
		}
		l1, err := net.Listen("tcp", net.JoinHostPort("127.9.7.1", strconv.Itoa(p)))
		if err != nil {
			continue
		}
		l2, err := net.Listen("tcp", net.JoinHostPort("127.9.7.2", strconv.Itoa(p)))
		if err != nil {
			l1.Close()
			continue
		}
		for _, l := range []net.Listener{l1, l2} {
			t.Cleanup(func() { l.Close() })
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					c.Close()
				}
			}()
		}
		return p
	}
	t.Skip("no free port of the second pass on 127.9.7.1 and .2")
	return 0
}
