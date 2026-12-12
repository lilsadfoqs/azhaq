package advisory_test

import (
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/advisory/build"
	"github.com/lilsadfoqs/azhaq/internal/productname"
)

func mapNotes(t *testing.T) build.MapNotes {
	t.Helper()
	f, err := os.Open("cpemap.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n, err := build.ParseMapNotes(f)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func reportedNames(t *testing.T) []build.Reported {
	t.Helper()
	r, err := build.ReportedNames("../detect/templates.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	if len(r) < 10000 {
		t.Fatalf("the code names %d products, the lists are too short", len(r))
	}
	return r
}

// A name azhaq reports (a detection template's product, a wappalyzer rule, a -cpe
// catalogue entry, a port scan name) that folds to a product the index holds
// must reach records of the index, or the header of the product map must say why
// not. Before, "Directorist" or "W3 Total Cache" named a product no line led to.
func TestEveryNameOfAnIndexedProductReachesItOrHasAReason(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	var held []string
	for _, cpes := range ix.Meta().Names {
		held = append(held, cpes...)
	}
	slices.Sort(held)
	held = slices.Compact(held)
	bad := build.UnreachedNames(reportedNames(t), held, func(n string) bool { return len(ix.CPEs(n)) > 0 }, mapNotes(t))
	for _, u := range bad {
		t.Errorf("%q (%s) folds to %v, reaches no record and has no reason in the header of cpemap.tsv", u.Name, u.From, u.Products)
	}
}

// The header's reasons are for names the code reports, and a name that reaches
// records is not also given a reason.
func TestHeaderReasonsAreForReportedNamesThatReachNothing(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	notes := mapNotes(t)
	known := map[string]bool{}
	for _, r := range reportedNames(t) {
		known[productname.Key(r.Name)] = true
	}
	for tag, m := range map[string]map[string]string{"left-out": notes.LeftOut, "no-record": notes.NoRecord} {
		for name, why := range m {
			switch {
			case !known[productname.Key(name)]:
				t.Errorf("# %s: %q is not a name azhaq reports", tag, name)
			case len(ix.CPEs(name)) > 0:
				t.Errorf("# %s: %q reaches %v", tag, name, ix.CPEs(name))
			case strings.TrimSpace(why) == "":
				t.Errorf("# %s: %q has no reason", tag, name)
			}
		}
	}
}

// A name that had no line reaches the advisories NVD has for its product: the name as a
// detection template, a wappalyzer rule or the catalogue reports it, and a version a record
// covers, give that CVE. The version and the CVE are read off the NVD record; the comment is
// the record's own range for the CPE the name maps to. A record that names the WordPress
// platform for its plugin, or the hardware of a firmware, is "conditional" (it holds on that platform), the others "affected".
func TestIdentifiedProductsReachTheirAdvisories(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, version, id, label string }{
		{"Atlassian Crowd", "2.6.3", "CVE-2013-3926", advisory.LabelAffected},            // atlassian:crowd, 2.6.3 listed
		{"Backdrop CMS", "1.11.0", "CVE-2018-1000813", advisory.LabelAffected},           // backdropcms:backdrop_cms, up to 1.11.0
		{"Broadstreet", "1.51.7", "CVE-2025-4652", advisory.LabelConditional},            // broadstreetads:broadstreet, before 1.51.8, on wordpress
		{"CasaOS", "0.2.6", "CVE-2022-24193", advisory.LabelAffected},                    // icewhale:casaos, before 0.2.7
		{"Directorist", "7.0.6.1", "CVE-2021-24981", advisory.LabelConditional},          // wpwax:directorist, before 7.0.6.2, on wordpress
		{"Fortinet FortiWeb", "4.4.3", "CVE-2012-6346", advisory.LabelAffected},          // fortinet:fortiweb, before 4.4.4
		{"GeoServer", "2.18.5", "CVE-2021-40822", advisory.LabelAffected},                // osgeo:geoserver, up to 2.18.5
		{"GrandNode", "4.40", "CVE-2019-12276", advisory.LabelAffected},                  // grandnode:grandnode, 4.40 listed
		{"Grav", "1.6.29", "CVE-2020-37256", advisory.LabelAffected},                     // getgrav:grav, before 1.6.30
		{"HashiCorp Vault", "0.10.0", "CVE-2018-19786", advisory.LabelAffected},          // hashicorp:vault, before 1.0.0
		{"Horde", "1.2.7", "CVE-2002-0181", advisory.LabelAffected},                      // horde:horde, 1.2.7 listed
		{"Masteriyo", "1.11.4", "CVE-2024-43239", advisory.LabelConditional},             // masteriyo:masteriyo, before 1.11.5, on wordpress
		{"Mastodon", "2.6.2", "CVE-2018-21018", advisory.LabelAffected},                  // joinmastodon:mastodon, before 2.6.3
		{"pandora_fms", "3.1", "CVE-2010-4278", advisory.LabelAffected},                  // artica:pandora_fms, up to 3.1
		{"Phoenix", "1.0.0", "CVE-2017-1000163", advisory.LabelAffected},                 // phoenixframework:phoenix, 1.0.0 listed
		{"Prometheus", "2.7.0", "CVE-2019-3826", advisory.LabelAffected},                 // prometheus:prometheus, before 2.7.1
		{"Rosariosis", "6.7.2", "CVE-2020-15716", advisory.LabelAffected},                // rosariosis:rosariosis, 6.7.2 listed
		{"SolarView Compact", "6.00", "CVE-2022-40881", advisory.LabelConditional},       // contec:solarview_compact_firmware, 6.00 listed, with the hardware
		{"Telesquare TLR-2005KSH", "1.0.0", "CVE-2021-46423", advisory.LabelConditional}, // telesquare:tlr-2005ksh_firmware, 1.0.0 listed, with the hardware
		{"Tenable Nessus", "5.2.3", "CVE-2014-4980", advisory.LabelAffected},             // tenable:nessus, 5.2.3 listed
		{"Yaws", "1.85", "CVE-2009-4495", advisory.LabelAffected},                        // yaws:yaws, 1.85 listed
		{"ZEROF Web Server", "2.0", "CVE-2022-25322", advisory.LabelAffected},            // zerof:web_server, 2.0 listed
	} {
		leads, err := advisory.MatchIndex([]advisory.Service{{Host: "h", Port: 80, Product: c.name, Version: c.version}}, ix)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, l := range leads {
			if l.AdvisoryID == c.id {
				found = true
				if l.Label != c.label {
					t.Errorf("%s %s / %s: %s, want %s", c.name, c.version, c.id, l.Label, c.label)
				}
			}
		}
		if !found {
			t.Errorf("%s %s has no %s among %d leads (maps to %v)", c.name, c.version, c.id, len(leads), ix.CPEs(c.name))
		}
	}
}

// These names reached their product in the index before a hand line was written for the
// product under its vendor-prefixed name (the product part of a KEV product's CPE was the
// name it was filed under); they must reach the same vendor:product after, as
// TestBuildKeepsTheNameAKEVProductHadWhenALineIsAdded holds for any product.
func TestNamesOfKEVProductsKeepReachingThemAfterALine(t *testing.T) {
	ix, err := advisory.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	for name, cpe := range map[string]string{
		"apexcentral": "trendmicro:apex_central", "apexone": "trendmicro:apex_one", "applicationexpress": "oracle:application_express",
		"ariaoperations": "vmware:aria_operations", "endpointmanager": "ivanti:endpoint_manager",
		"experiencemanagerforms": "adobe:experience_manager_forms", "expressway": "cisco:expressway", "finesse": "cisco:finesse",
		"firewall": "sophos:firewall", "fortianalyzer": "fortinet:fortianalyzer", "fortisandbox": "fortinet:fortisandbox",
		"integratedlightsoutmanager": "oracle:integrated_lights_out_manager", "managerserver": "suse:manager_server",
		"webdispatcher": "sap:web_dispatcher",
	} {
		if got := ix.CPEs(name); !slices.Contains(got, cpe) {
			t.Errorf("%q reaches %v, want %s", name, got, cpe)
		}
	}
}
