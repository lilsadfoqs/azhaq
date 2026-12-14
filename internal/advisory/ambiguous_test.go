package advisory_test

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
)

// namesIndex builds an index from map lines and one record for each product (CVE-2021-0100 and
// up, version 1.0 listed), over the pinned snapshot's KEV file.
func namesIndex(t *testing.T, lines []build.MapLine, products ...string) *advisory.Index {
	t.Helper()
	var recs []string
	for i, p := range products {
		recs = append(recs, fmt.Sprintf(`{"cve":{"id":"CVE-2021-%04d","vulnStatus":"Analyzed","configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:%s:1.0:*:*:*:*:*:*:*"}]}]}]}}`, 100+i, p))
	}
	kev, err := os.ReadFile("build/testdata/kev.json")
	if err != nil {
		t.Fatal(err)
	}
	res, err := build.Build(build.Options{
		KEV: kev, Map: lines, Built: "2026-12-12",
		Feeds: []build.Feed{{Name: "t", R: strings.NewReader(`{"timestamp":"2026-11-11T00:00:00","vulnerabilities":[` + strings.Join(recs, ",") + `]}`)}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return advisory.NewIndex(res.Meta, res.Products)
}

func matchOne(t *testing.T, ix *advisory.Index, product string) []advisory.Lead {
	t.Helper()
	leads, err := advisory.MatchIndex([]advisory.Service{{Host: "127.0.0.1", Port: 21, Product: product, Version: "1.0"}}, ix)
	if err != nil {
		t.Fatal(err)
	}
	return leads
}

// A name two products tie on is listed with both candidates and the label product ambiguous,
// never dropped; a name one product wins by tier reaches it and says which it used.
func TestAmbiguousNameIsListedWithItsCandidates(t *testing.T) {
	ix := namesIndex(t, []build.MapLine{
		{Name: "Doohickey", CPE: "a:doohickey", Source: build.SourceCPEDetect},
		{Name: "Doohickey", CPE: "b:doohickey", Source: build.SourceCPEDetect},
		{Name: "Widget", CPE: "acme:widget", Source: build.SourceCPEDetect},
		{Name: "Widget", CPE: "zeta:widget", Source: build.SourceCPEDetect},
		{Name: "Widget Suite", CPE: "acme:widget", Source: build.SourceWappalyzer},
	}, "a:doohickey", "b:doohickey", "acme:widget", "zeta:widget")

	leads := matchOne(t, ix, "Doohickey")
	if len(leads) != 2 {
		t.Fatalf("a tied name has %d leads, want one for the record of each candidate", len(leads))
	}
	want := []string{"a:doohickey", "b:doohickey"}
	for _, l := range leads {
		if l.Label != advisory.LabelConditional || !strings.HasPrefix(l.Precondition, advisory.ProductAmbiguous+": ") || !slices.Equal(l.Candidates, want) {
			t.Errorf("%s: label %q, precondition %q, candidates %v", l.AdvisoryID, l.Label, l.Precondition, l.Candidates)
		}
		if l.CPE == "" || !strings.Contains(l.Precondition, "this record is of "+l.CPE) {
			t.Errorf("%s: product %q is not said", l.AdvisoryID, l.CPE)
		}
	}
	for _, g := range advisory.Group(leads) {
		if line := g.Line(); !strings.Contains(line, "product ambiguous") || !strings.Contains(line, "a:doohickey, b:doohickey") {
			t.Errorf("line %q lacks the label or the candidates", line)
		}
	}

	leads = matchOne(t, ix, "Widget")
	if len(leads) != 1 || leads[0].Label != advisory.LabelAffected || leads[0].CPE != "acme:widget" || leads[0].Precondition != "" {
		t.Errorf("widget leads %+v, want one plain match of acme:widget", leads)
	}
	if line := leads[0].Line(); !strings.Contains(line, "NVD product acme:widget (the name also answers to zeta:widget)") {
		t.Errorf("line %q does not say which product it used", line)
	}
}

// Pure-FTPd, which the port scan names, has two lines of the source service; a version of each
// reaches its own record and the lead says which vendor's product it is.
func TestPureFTPdSaysWhichVendorItUsed(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ version, id, cpe string }{
		{"1.0.11", "CVE-2011-0418", "pureftpd:pure-ftpd"},
		{"1.0.18", "CVE-2004-0656", "pureftpd:pureftpd"},
	} {
		leads, err := advisory.MatchIndex([]advisory.Service{{Host: "127.0.0.1", Port: 21, Product: "Pure-FTPd", Version: c.version}}, ix)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range leads {
			if l.AdvisoryID != c.id {
				continue
			}
			found = true
			if l.CPE != c.cpe || l.Label != advisory.LabelAffected || !strings.Contains(l.Line(), "NVD product "+c.cpe) {
				t.Errorf("%s %s: product %q, label %q, line %q", c.id, c.version, l.CPE, l.Label, l.Line())
			}
		}
		if !found {
			t.Errorf("Pure-FTPd %s has no %s", c.version, c.id)
		}
	}
}

// The built-in index lists the names it could not settle with their candidates and keeps the
// product of a name a better source reaches.
func TestBuiltinIndexListsItsAmbiguousNames(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if got := ix.Candidates("Android"); !slices.Equal(got, []string{"google:android", "motorola:android", "samsung:android"}) || len(ix.CPEs("Android")) != 0 {
		t.Errorf("Android: candidates %v, products %v", got, ix.CPEs("Android"))
	}
	if got := ix.CPEs("Webmail"); !slices.Equal(got, []string{"roundcube:webmail"}) {
		t.Errorf("Webmail %v, want roundcube:webmail (a wappalyzer line names it)", got)
	}
	if got := ix.Candidates("Webmail"); !slices.Equal(got, []string{"rainloop:webmail", "roundcube:webmail"}) {
		t.Errorf("Webmail answers to %v", got)
	}
}
