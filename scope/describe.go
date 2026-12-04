package scope

import (
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/normalize"
)

// Entry says what one -allow or -deny entry covers, for a plan to print.
type Entry struct {
	Rule      string `json:"rule"`                // as given
	Kind      string `json:"kind"`                // domain, host, address, range or invalid
	Host      string `json:"host,omitempty"`      // the name or address, without "=", "*." or a port
	Ports     string `json:"ports"`               // "every port", or "port N only"
	Addresses uint64 `json:"addresses,omitempty"` // a range: how many addresses it holds
	Opens     string `json:"opens"`               // the same, in words
}

// Describe reads an entry as the matcher does. A deny entry holds its host
// out on every port whatever port it names, so deny says so.
func Describe(rule string, deny bool) Entry {
	e := Entry{Rule: rule, Ports: "every port"}
	trimmed := strings.TrimSpace(rule)
	if strings.Contains(trimmed, "/") {
		pf, err := netip.ParsePrefix(trimmed)
		if err != nil {
			e.Kind, e.Opens = "invalid", "not a range a run can read: it matches nothing"
			return e
		}
		e.Kind, e.Host = "range", pf.Masked().String()
		e.Addresses = Rules{}.CountAddrs(pf)
		e.Opens = fmt.Sprintf("%s (%s), on every port", addrs(e.Addresses), e.Host)
		return e
	}
	host, port := ruleHost(trimmed)
	exact := strings.HasPrefix(host, "=")
	host = normalize.Hostname(strings.TrimPrefix(host, "="))
	if host == "" {
		e.Kind, e.Opens = "invalid", "names no host: it matches nothing"
		return e
	}
	e.Host = host
	if port != "" && !deny {
		e.Ports = "port " + port + " only"
	}
	where := "on every port"
	switch {
	case deny && port != "":
		where = "on every port (a -deny entry ignores the port it names)"
	case port != "":
		where = "on port " + port + " only"
	}
	switch {
	case net.ParseIP(host) != nil:
		e.Kind = "address"
		e.Opens = fmt.Sprintf("the address %s, %s", host, where)
	case exact:
		e.Kind = "host"
		e.Opens = fmt.Sprintf("the host %s only, none of the names under it, %s", host, where)
	default:
		e.Kind = "domain"
		e.Opens = fmt.Sprintf("%s and every name under it, %s", host, where)
	}
	return e
}

// addrs is a count of addresses in words; CountAddrs caps a huge range at 2^63.
func addrs(n uint64) string {
	switch {
	case n == 1<<63:
		return "at least 2^63 addresses"
	case n == 1:
		return "1 address"
	}
	return fmt.Sprintf("%d addresses", n)
}
