package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/scope"
)

// At -depth 0 the answer for api (a CNAME to www with www's address) is the
// only DNS the run does, and www was never looked up itself: it is still a
// live name with the address that answer held, not "unresolved".
func TestCNAMETargetAtDepthZeroHoldsItsAddress(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	words := writeList(t, "api")
	_, errOut, code := cli(t, "run", "-domain", "lab.zz", "-dns-brute", words, "-sources", "none", "-resolvers", lab.addr,
		"-allow", "lab.zz", "-web-ports", "65534", "-no-paths", "-no-favicon", "-no-tech", "-no-follow", "-no-takeover",
		"-depth", "0", "-db", "b.db", "-quiet")
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	out, _, err := captureBoth(t, func() error {
		return run([]string{"query", "-db", "b.db", "-type", "Hostname", "-fields", "key,role,proof", "-json"})
	})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, l := range lines(out) {
		var row map[string]string
		if json.Unmarshal([]byte(l), &row) != nil || row["key"] != "www.lab.zz" {
			continue
		}
		found = true
		if row["role"] != "live" || !strings.Contains(row["proof"], "ips=[192.0.2.1]") {
			t.Errorf("www.lab.zz: role %q, proof %q; want live with ips=[192.0.2.1]", row["role"], row["proof"])
		}
	}
	if !found {
		t.Errorf("no row for www.lab.zz:\n%s", out)
	}
}

// scopeLab is a zone for -allow example.com that holds one of each lookup the
// scope must keep from being sent: a CNAME to a domain that does not exist
// elsewhere, a name server on another domain, a PTR for an address outside
// the allowed range and, on the web port, a page that redirects to a host
// outside it. port is that web port, on 127.0.0.1.
func scopeLab(t *testing.T) (lab *dnsLab, port string) {
	t.Helper()
	lab = startLab(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, p, _ := net.SplitHostPort(r.Host)
		http.Redirect(w, r, "http://away.other.test:"+p+"/landing", http.StatusFound)
	}))
	t.Cleanup(srv.Close)
	_, port, _ = net.SplitHostPort(srv.Listener.Addr().String())
	addLabNames(t, map[string][]string{
		"example.com.":            {"A 127.0.0.1", "SOA ns.example.com. h.example.com. 5 1 2 3 4"},
		"www.example.com.":        {"A 127.0.0.1"},
		"dangling.example.com.":   {"CNAME app.gone-co.com."},
		"axfr.example.com.":       {"A 127.0.0.1", "NS ns1.other.test.", "SOA ns1.other.test. h.other.test. 5 1 2 3 4"},
		"away.other.test.":        {"A 127.0.0.1"},
		"ns1.other.test.":         {"A 192.0.2.53"},
		"1.0.0.127.in-addr.arpa.": {"PTR www.example.com."},
		"2.0.0.127.in-addr.arpa.": {"PTR host.other.test."},
	})
	return lab, port
}

// outsideLines lists the ledger lines of a run that are not shown to be in
// scope: a dns line whose rule is not an entry of rules (the resolver it went
// to is not a target, a transfer asked of a resolver the user named carries
// that flag, and a service asked about a target carries the target's rule), an http line sent with no rule, and a line to a host rules do not allow.
func outsideLines(t *testing.T, path string, rules scope.Rules) (outside []string) {
	t.Helper()
	if err := ledger.Read(path, func(e ledger.Entry) error {
		if e.Kind == ledger.KindSeal {
			return nil
		}
		subject := e.Host
		if ip, ok := normalize.ReverseAddr(e.Host); ok && e.Class == ledger.ClassDNS {
			subject = ip.String()
		}
		line := fmt.Sprintf("%s/%s %s %s", e.Class, e.Kind, e.Method, subject)
		switch {
		case e.Class == ledger.ClassDNS && !slices.Contains(rules.Allow, e.Rule) && !strings.HasPrefix(e.Rule, "-resolvers "):
			outside = append(outside, line+": rule "+strconv.Quote(e.Rule)+" is not an -allow entry")
		case e.Class == ledger.ClassDNS:
		case subject != "" && !rules.Allows(subject):
			outside = append(outside, line+": outside the allowlist")
		case e.Class == ledger.ClassTarget && e.Kind == "http" && !e.NotSent && e.Rule == "":
			outside = append(outside, line+": no scope rule")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return outside
}

func lookupsHeld(sum map[string]any) map[string]float64 {
	out := map[string]float64{}
	m, _ := sum["lookups_held"].(map[string]any)
	for k, v := range m {
		out[k], _ = v.(float64)
	}
	return out
}

// A run under -allow example.com sends no lookup outside it: not the CNAME
// target's registration, not the reverse name of an address outside the range,
// not the host a page redirects to. Every dns line and every redirect hop
// that was sent says the rule that allowed it, and the summary counts each
// kind held.
func TestRunHoldsEveryLookupToTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	lab, port := scopeLab(t)
	_, errOut, code := cli(t, "run", "-domain", "example.com", "-cidr", "127.0.0.0/30", "-dns-brute", writeList(t, "www", "dangling"),
		"-sources", "none", "-resolvers", lab.addr, "-allow", "example.com", "-allow", "127.0.0.1/32", "-ports", port, "-web-ports", port,
		"-no-paths", "-no-favicon", "-no-tech", "-db", "b.db", "-ledger", "run.jsonl", "-json")
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d\n%s", code, errOut)
	}
	rules := scope.Rules{Allow: []string{"example.com", "127.0.0.1/32"}}
	if out := outsideLines(t, "run.jsonl", rules); len(out) != 0 {
		t.Errorf("ledger lines outside the allowlist, or with no rule:\n%s", strings.Join(out, "\n"))
	}
	for _, suffix := range []string{"gone-co.com", "other.test"} {
		if got := lab.askedAbout(suffix); len(got) != 0 {
			t.Errorf("the resolver was asked about %s: %v", suffix, got)
		}
	}
	if got := lab.askedAbout("1.0.0.127.in-addr.arpa"); len(got) == 0 {
		t.Errorf("the reverse name of the address in the range was not asked: the test holds nothing")
	}
	held := lookupsHeld(sumMap(t, errOut))
	if held["cname_targets"] != 1 || held["redirects"] < 1 {
		t.Errorf("lookups_held %v: want 1 cname_targets and the redirects the page gave", held)
	}
	n := strings.Join(noteList(sumMap(t, errOut)), "\n")
	for _, want := range []string{"not asked: 1 CNAME target on a domain outside the scope (gone-co.com)", "to a host outside the scope (away.other.test)"} {
		if !strings.Contains(n, want) {
			t.Errorf("the summary does not say %q:\n%s", want, n)
		}
	}
}

// dns under -allow example.com asks the name of a name server of the zone, on
// another domain, under the zone's rule, and sends it nothing at its address.
// The lookup it makes for the AS of an address carries the rule of the name it
// is about; an address typed outside the allowlist is not asked.
func TestDNSHoldsEveryLookupToTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	lab, _ := scopeLab(t)
	l := writeList(t, "axfr.example.com", "www.example.com")
	_, errOut, _ := cli(t, "dns", "-l", l, "-asn", "-axfr", "-r", lab.addr, "-allow", "example.com", "-ledger", "dns.jsonl", "-json", "-silent")
	rules := scope.Rules{Allow: []string{"example.com"}}
	if out := outsideLines(t, "dns.jsonl", rules); len(out) != 0 {
		t.Errorf("ledger lines outside the allowlist, or with no rule:\n%s", strings.Join(out, "\n"))
	}
	if got := lab.askedAbout("ns1.other.test"); len(got) == 0 {
		t.Errorf("the name of the zone's name server was not asked: its zone is in scope")
	}
	if got := lab.askedAbout("away.other.test"); len(got) != 0 {
		t.Errorf("the resolver was asked about a name outside the scope: %v", got)
	}
	if got := lab.askedAbout("origin.asn.cymru.com"); len(got) == 0 {
		t.Errorf("no AS lookup was made: the test holds nothing")
	}
	if held := lookupsHeld(sumMap(t, errOut)); held["names"] != 0 {
		t.Errorf("lookups_held %v: the name server's name is asked, nothing is held", held)
	}
}

// A name in scope whose parent zone is not: the zone is not probed for a
// wildcard (two random labels asked under it), and the summary counts it. This
// is the one held lookup of a zone a run reaches end to end; the reverse name
// of an address outside the scope never gets as far as a question, for the
// address is dropped before any lookup, so only unit tests reach that check.
func TestDNSHoldsTheWildcardProbeOfAZoneOutsideTheScope(t *testing.T) {
	t.Chdir(t.TempDir())
	lab := startLab(t)
	addLabNames(t, map[string][]string{"www.example.com.": {"A 127.0.0.1"}})
	_, errOut, _ := cli(t, "dns", "-l", writeList(t, "www.example.com"), "-r", lab.addr, "-allow", "=www.example.com", "-ledger", "w.jsonl", "-json", "-silent")
	if got := lab.askedAbout("www.example.com"); len(got) == 0 {
		t.Fatalf("the name was not asked: the test holds nothing")
	}
	var probes []string
	lab.names.Range(func(k, _ any) bool {
		if n := k.(string); strings.HasSuffix(n, ".example.com") && !strings.HasSuffix(n, "www.example.com") {
			probes = append(probes, n)
		}
		return true
	})
	if len(probes) != 0 {
		t.Errorf("the zone outside the scope was probed for a wildcard: %v", probes)
	}
	if held := lookupsHeld(sumMap(t, errOut)); held["wildcard_zones"] < 1 || len(held) != 1 {
		t.Errorf("lookups_held %v: want the wildcard zone counted and no other kind", held)
	}
	// A run that held nothing has no lookups_held at all.
	_, errOut, _ = cli(t, "dns", "-l", writeList(t, "www.example.com"), "-r", lab.addr, "-allow", "example.com", "-no-wildcard", "-json", "-silent")
	if _, ok := sumMap(t, errOut)["lookups_held"]; ok {
		t.Errorf("a run that held nothing has lookups_held: %v", sumMap(t, errOut)["lookups_held"])
	}
	if out := outsideLines(t, "w.jsonl", scope.Rules{Allow: []string{"=www.example.com"}}); len(out) != 0 {
		t.Errorf("ledger lines outside the allowlist, or with no rule:\n%s", strings.Join(out, "\n"))
	}
}
