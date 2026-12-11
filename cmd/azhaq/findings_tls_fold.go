package main

import (
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/certfacts"
)

// certIdentity is what makes two handshakes one certificate: subject, issuer,
// validity and names. The stored facts carry no fingerprint.
func certIdentity(c certfacts.Facts) string {
	sans := slices.Clone(c.SANs)
	sort.Strings(sans)
	return strings.Join(append([]string{c.Subject, c.Issuer, c.NotBefore, c.NotAfter}, sans...), "\x00")
}

// foldCertRecords makes one finding of the certificate records of one port, one
// certificate and one address, whatever the host was spelled as. addrs is the
// stored name-to-address map: a name it does not hold is never folded into an
// address. The record kept is the one by name (the first, as the listener's
// own fold picks it) and the other spellings are in its Also.
func foldCertRecords(es []certEntry, addrs map[string]string) []findingRecord {
	addrOf := func(host string) string {
		host = strings.ToLower(host)
		if a, err := netip.ParseAddr(host); err == nil {
			return a.Unmap().String()
		}
		return addrs[host]
	}
	groups := map[string][]int{}
	for i, e := range es {
		if a := addrOf(e.rec.Host); a != "" {
			k := a + "\x00" + strconv.Itoa(e.rec.Port) + "\x00" + e.id
			groups[k] = append(groups[k], i)
		}
	}
	drop := map[int]bool{}
	for _, g := range groups {
		if len(g) < 2 {
			continue
		}
		hosts := make([]string, 0, len(g))
		for _, i := range g {
			hosts = append(hosts, es[i].rec.Host)
		}
		sort.Strings(hosts)
		first := advisory.FirstName(hosts)
		keep := g[0]
		for _, i := range g {
			if es[i].rec.Host == first {
				keep = i
				break
			}
		}
		for _, i := range g {
			if i == keep {
				continue
			}
			drop[i] = true
			es[keep].rec.Also = append(es[keep].rec.Also, es[i].rec.Host)
			es[keep].rec.Also = append(es[keep].rec.Also, es[i].rec.Also...)
		}
		sort.Strings(es[keep].rec.Also)
		es[keep].rec.Also = slices.Compact(es[keep].rec.Also)
	}
	out := make([]findingRecord, 0, len(es))
	for i, e := range es {
		if !drop[i] {
			out = append(out, e.rec)
		}
	}
	return out
}
