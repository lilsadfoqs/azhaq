package main

import (
	"database/sql"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/portscan"
	_ "modernc.org/sqlite"
)

// addressesWithOpenIn reads the stored port rows of a workspace, checkpoints
// included, and lists the addresses any of them shows a port open on.
func addressesWithOpenIn(t *testing.T, db string) map[string]bool {
	t.Helper()
	raw, err := sql.Open("sqlite", db)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	rows, err := raw.Query(`SELECT payload FROM observations WHERE collector = 'azhaq-ports' AND kind = 'ports'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	open := map[string]bool{}
	for rows.Next() {
		var payload string
		var row struct {
			IP       string            `json:"ip"`
			Services []json.RawMessage `json:"services"`
		}
		if err := rows.Scan(&payload); err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal([]byte(payload), &row) == nil && row.IP != "" && len(row.Services) > 0 {
			open[row.IP] = true
		}
	}
	return open
}

// A default scan of a range that a limit stops tells one story in three places:
// the ports `stopped` says were not asked are `not_asked.ports`, and the
// addresses scanned less those with an open port are the addresses that
// answered nothing, counted from the stored rows and the ledger. A stop in pass
// 2 (room for pass 1 and a part of pass 2) and a stop in pass 1 that parks the
// addresses which already answered, each kept as a checkpoint row only.
func TestRunPortsStopCountsMatchTheStoredRows(t *testing.T) {
	first := portscan.DefaultPorts()
	skip := answersOn("127.55.9.3", first)
	skipFlag := []string{}
	if len(skip) > 0 {
		skipFlag = []string{"-port-skip", portscan.Compact(skip)}
	}
	asked := len(first) - len(skip)
	top, _ := portscan.Ports("top-1000")
	usual := portscan.UsualPorts()
	var trigger []int
	for _, p := range top {
		if !slices.Contains(usual, p) && !slices.Contains(skip, p) && p > 1024 {
			trigger = append(trigger, p)
		}
	}
	listening := []string{"127.55.9.1", "127.55.9.3", "127.55.9.5"}
	for i, ip := range listening {
		webOn(t, ip, trigger[i])
	}
	const addrs = 7 // the range holds 8; one is denied
	ports := regexp.MustCompile(`\((\d+) ports? not asked\)`)
	inAll := regexp.MustCompile(`(\d+) ports? not asked in all`)
	for name, budget := range map[string]int{"pass 2": addrs*asked + 20000, "pass 1": addrs*asked - 3000} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(t.TempDir())
			args := append(append([]string{"run", "-cidr", "127.55.9.0/29", "-allow", "127.55.9.0/29", "-sources", "none", "-no-paths", "-no-favicon", "-no-tech", "-deny", "127.55.9.6", "-port-detect", "none", "-db", "d.db"}, skipFlag...), "-max-requests", strconv.Itoa(budget))
			_, rep, code := runContract(t, args...)
			if code != exitLimit || rep.NotAsked == nil || rep.AddressesScanned == nil || rep.AddressesOpen == nil {
				t.Fatalf("exit %d, stopped %q, not_asked %+v, scanned %v, open %v", code, rep.Stopped, rep.NotAsked, deref(rep.AddressesScanned), deref(rep.AddressesOpen))
			}
			if name == "pass 2" && !strings.Contains(rep.Stopped, "pass 2 of 2") {
				t.Fatalf("the stop did not come in pass 2: %q", rep.Stopped)
			}
			// The ports in `stopped`, and in all when two passes were cut, are the ports not asked.
			sum := 0
			for _, m := range ports.FindAllStringSubmatch(rep.Stopped, -1) {
				n, _ := strconv.Atoi(m[1])
				sum += n
			}
			if sum != rep.NotAsked.Ports {
				t.Errorf("stopped names %d ports not asked, not_asked says %d: %q", sum, rep.NotAsked.Ports, rep.Stopped)
			}
			if m := inAll.FindStringSubmatch(rep.Stopped); m != nil && m[1] != strconv.Itoa(rep.NotAsked.Ports) {
				t.Errorf("stopped says %s ports not asked in all, not_asked %d", m[1], rep.NotAsked.Ports)
			}
			// The addresses with an open port are those the stored rows show open.
			// A stop in pass 1 can come before any listening port was asked: the
			// scan order decides, so only pass 2 must have found one.
			stored := addressesWithOpenIn(t, "d.db")
			if *rep.AddressesOpen != len(stored) || (name == "pass 2" && len(stored) == 0) {
				t.Errorf("addresses_open %d beside %d addresses with an open port in the rows: %v", *rep.AddressesOpen, len(stored), stored)
			}
			// The addresses scanned are those the ledger connected to, and what is left of them answered nothing.
			ledger := connectsByAddress(t, "d.db.ledger.jsonl")
			if *rep.AddressesScanned != len(ledger) {
				t.Errorf("addresses_scanned %d, the ledger connected to %d addresses", *rep.AddressesScanned, len(ledger))
			}
			quiet := 0
			for ip := range ledger {
				if !stored[ip] {
					quiet++
				}
			}
			if *rep.AddressesScanned-*rep.AddressesOpen != quiet {
				t.Errorf("addresses_scanned %d less addresses_open %d, the rows leave %d addresses that answered nothing", *rep.AddressesScanned, *rep.AddressesOpen, quiet)
			}
		})
	}
}
