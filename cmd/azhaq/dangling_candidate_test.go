package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/types"
)

// A dangling CNAME is a candidate until the service's own documented answer
// shows the name unclaimed. The zone has a name on a provider's list, one on no
// list, one under a domain nobody holds (all three answer NXDOMAIN), and, added
// to the stored answers, a provider page for an unclaimed name. Only that page's
// name is in the findings tier of report -findings and of hunt; the three are
// leads labelled candidate, each with its chain, the NXDOMAIN, the resolver and
// the dig command, and counted as candidates in the summary.
func TestDanglingCNAMEIsACandidateUntilTheServiceShowsIt(t *testing.T) {
	res := danglingLab(t)
	db := filepath.Join(t.TempDir(), "w.db")
	t.Chdir(t.TempDir())
	_, rep, code := dnsOut(t, "-d", "shop.example.org,old.example.org,legacy.example.org", "-r", res,
		"-allow", "example.org", "-allow", "nobody-holds.com", "-db", db, "-json")
	if code != exitOK {
		t.Fatalf("exit %d", code)
	}
	if rep.TakeoverCandidates != 2 || rep.TakeoverVerified != 0 {
		t.Errorf("summary: %d candidates, %d verified; want the two names a check made a takeover of, and none verified", rep.TakeoverCandidates, rep.TakeoverVerified)
	}
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	// The provider's own page for an unclaimed name, beside a CNAME to that provider,
	// as the http and dns stages store it; and the same page for a name whose DNS
	// answer also ended at NXDOMAIN.
	page := func(host string) types.StoredObservation {
		raw, _ := json.Marshal(map[string]any{"url": "https://" + host + "/", "takeover": map[string]any{"service": "GitHub Pages", "strength": "page",
			"evidence": `GitHub Pages's page for a name nobody claimed: "There isn't a GitHub Pages site here."`}})
		return types.StoredObservation{Observation: types.Observation{Collector: "azhaq-http", Payload: raw, ObservedAt: time.Now()}}
	}
	chain := func(host string, extra map[string]any) types.StoredObservation {
		p := map[string]any{"fqdn": host, "cnames": []string{"acme.github.io"}}
		for k, v := range extra {
			p[k] = v
		}
		raw, _ := json.Marshal(p)
		return types.StoredObservation{Observation: types.Observation{Collector: "azhaq-dns", Payload: raw, ObservedAt: time.Now()}}
	}
	g.obs = append(g.obs, page("pages.example.org"), chain("pages.example.org", nil),
		page("both.example.org"), chain("both.example.org", map[string]any{"dangling": map[string]any{"chain": []string{"acme.github.io"},
			"target": "acme.github.io", "rcode": "NXDOMAIN", "server": res}}))

	set := buildFindings(g)
	finding := map[string]findingRecord{}
	for _, f := range set.Findings {
		finding[f.Host+" "+f.Kind] = f
	}
	for _, h := range []string{"shop", "old", "legacy"} {
		for _, k := range []string{"dangling-dns", "takeover"} {
			if f, ok := finding[h+".example.org "+k]; ok {
				t.Errorf("%s: an unverified name is a finding: %+v", h, f)
			}
		}
	}
	if finding["pages.example.org takeover"].Label != "observed" || finding["both.example.org dangling-dns"].Label != observedDangling {
		t.Errorf("the verified names are findings: %+v", set.Findings)
	}
	leads := map[string]findingRecord{}
	for _, l := range set.Leads {
		if l.Kind == danglingKind {
			leads[l.Host] = l
		}
	}
	if len(leads) != 3 {
		t.Fatalf("dangling leads %v, want shop, old and legacy", leads)
	}
	for _, h := range []string{"shop", "old", "legacy"} {
		l := leads[h+".example.org"]
		if l.Tier != "lead" || l.Label != "candidate" || l.Severity != "info" || !strings.Contains(l.Evidence, "Candidate") ||
			!strings.Contains(l.Evidence, "answered NXDOMAIN from "+res) || !strings.Contains(l.Evidence, "(chain "+h+".example.org -> ") ||
			l.Proof == nil || !strings.HasPrefix(l.Reproduce, "dig @127.0.0.1 -p ") || !strings.Contains(l.Reproduce, "A '"+h+".example.org'") ||
			!strings.Contains(l.Excerpt, "status: NXDOMAIN") || !strings.Contains(l.Check, "NXDOMAIN again: dig ") {
			t.Errorf("%s: %+v", h, l)
		}
	}
	if c := set.counts(); c.Findings != 3 || c.Leads != 5 {
		t.Errorf("tiers %+v: want 3 findings (both names' proved pages and the stale answer of one) and 5 leads (the three candidates and two takeover leads)", c)
	}
	// The JSON line: type lead, label candidate.
	var seen int
	for _, r := range jsonLines(t, string(findingsJSONL(set))) {
		if r["kind"] == "dangling-dns" && r["type"] == "lead" && r["label"] == "candidate" {
			seen++
		}
	}
	if seen != 3 {
		t.Errorf("%d dangling-dns lines typed lead and labelled candidate, want 3", seen)
	}
	// hunt: no finding for a candidate, and one lead row for each candidate, the
	// provider's entry folded into the row of a name that has one.
	rows := huntRows(g, db, nil, 7*24*time.Hour)
	byKey := map[string]hunt.Row{}
	for _, r := range rows {
		if r.Tier == "finding" {
			if k := strings.TrimSuffix(r.Key, ".example.org"); k != "pages" && k != "both" {
				t.Errorf("a finding row for %s: %+v", r.Key, r)
			}
		}
		if r.Tier == "lead" {
			if _, dup := byKey[r.Key]; dup {
				t.Errorf("two lead rows for %s", r.Key)
			}
			byKey[r.Key] = r
		}
	}
	for _, h := range []string{"shop", "old", "legacy"} {
		r, ok := byKey[h+".example.org"]
		if !ok || !strings.Contains(r.Reasons[0].Detail, "Candidate") || !strings.HasPrefix(r.Next, "dig @127.0.0.1 -p ") || r.Check == "" {
			t.Errorf("%s: hunt row %+v", h, r)
		}
	}
	if d := byKey["shop.example.org"].Reasons[0].Detail; !strings.Contains(d, "unverified who can claim gone.azurewebsites.net") {
		t.Errorf("shop's row lost the provider's entry: %q", d)
	}
	// The name the service's own page shows is the proved takeover finding.
	if r := findHuntRow(rows, "pages.example.org"); r == nil || r.Tier != "finding" {
		t.Errorf("pages row %+v", r)
	}
}

func findHuntRow(rows []hunt.Row, key string) *hunt.Row {
	for i := range rows {
		if rows[i].Key == key {
			return &rows[i]
		}
	}
	return nil
}
