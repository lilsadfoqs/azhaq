package takeover

import (
	"strings"
	"testing"
)

func TestByCNAME(t *testing.T) {
	for _, c := range []struct {
		host                   string
		chain                  []string
		gone, registered, want bool
		service                string
	}{
		{"app.example.com", []string{"example-app.azurewebsites.net"}, true, true, true, "Azure"},
		{"app.example.com", []string{"example-app.azurewebsites.net"}, false, true, false, ""}, // it resolves: someone holds it
		{"old.example.com", []string{"cdn.forgotten-vendor.io"}, true, false, true, "domain"},
		{"old.example.com", []string{"cdn.vendor.io"}, true, true, false, ""},              // the vendor's domain exists: nothing to claim from DNS alone
		{"a.example.com", []string{"b.example.com"}, true, false, false, ""},               // the owner's own name
		{"x.example.com", []string{"x.s3.eu-west-1.amazonaws.com"}, true, true, false, ""}, // S3 says so in its page, not in DNS
	} {
		f, ok := ByCNAME(c.host, c.chain, c.gone, c.registered)
		if ok != c.want || f.Service != c.service {
			t.Errorf("%s → %v: %v %+v", c.host, c.chain, ok, f)
		}
	}
}

func TestByPage(t *testing.T) {
	if f, ok := ByPage([]string{"acme.github.io"}, []byte(`<p>There isn't a GitHub Pages site here.</p>`)); !ok || f.Service != "GitHub Pages" || f.Strength != "strong" {
		t.Errorf("github %+v %v", f, ok)
	}
	if f, ok := ByPage([]string{"files.example.com.s3.amazonaws.com"}, []byte(`<Error><Code>NoSuchBucket</Code></Error>`)); !ok || f.Service != "AWS S3" {
		t.Errorf("s3 %+v %v", f, ok)
	}
	// The words on another service's name prove nothing.
	if _, ok := ByPage([]string{"lb.example.net"}, []byte(`There isn't a GitHub Pages site here.`)); ok {
		t.Error("a page's words on another service")
	}
	if _, ok := ByPage(nil, []byte(`<html>welcome</html>`)); ok {
		t.Error("an ordinary page")
	}
}

func TestDomain(t *testing.T) {
	for host, want := range map[string]string{
		"frontend-app-1.us-west-2.elb.amazonaws.com": "amazonaws.com", // a cloud's shared suffix is no registry
		"cdn.forgotten-vendor.io":                    "forgotten-vendor.io",
		"a.b.example.co.uk":                          "example.co.uk",
		"x.github.io":                                "github.io",
	} {
		if got := Domain(host); got != want {
			t.Errorf("%s: %q, want %q", host, got, want)
		}
	}
}

// A dangling finding says it rests on NXDOMAIN alone, and which list entry
// and date it comes from; every dangling suffix has an entry.
func TestDanglingFindingNamesWhatItRestsOn(t *testing.T) {
	for _, c := range []struct{ target, entry string }{
		{"a.azureedge.net", "Azure CDN"}, {"a.azurewebsites.net", "Azure App Service"},
		{"a.elasticbeanstalk.com", "AWS Elastic Beanstalk"},
	} {
		f, ok := ByCNAME("x.example.com", []string{c.target}, true, true)
		if !ok || f.Strength != "dangling" {
			t.Fatalf("%s: %+v %v", c.target, f, ok)
		}
		if !strings.Contains(f.List, c.entry) || !strings.Contains(f.List, ListRead) {
			t.Errorf("%s: list %q", c.target, f.List)
		}
		if !strings.Contains(f.Evidence, "Who can claim the name is unverified: NXDOMAIN does not show the name is free") {
			t.Errorf("%s: evidence %q", c.target, f.Evidence)
		}
	}
	for _, s := range services {
		if !s.dangling {
			continue
		}
		for _, suf := range s.suffixes {
			if (listEntry[suf] == "") == (otherSource[suf] == "") {
				t.Errorf("%s: want the list's entry or another source, one of the two", suf)
			}
		}
	}
}

// The public list marks Fly.io "Not vulnerable": a .fly.dev CNAME, gone or
// answering Fly's "404 Not Found" page, is never a takeover finding.
func TestFlyIoIsNotClaimable(t *testing.T) {
	if Service("a.fly.dev") != "" {
		t.Error("Fly.io is a takeover service")
	}
	if f, ok := ByCNAME("x.example.com", []string{"a.fly.dev"}, true, true); ok {
		t.Errorf("a dangling fly.dev name: %+v", f)
	}
	for _, body := range []string{"404 Not Found", "<html><title>404 Not Found</title></html>", "could not find app"} {
		if f, ok := ByPage([]string{"a.fly.dev"}, []byte(body)); ok {
			t.Errorf("fly.dev page %q: %+v", body, f)
		}
	}
	for _, s := range services {
		if strings.Contains(strings.ToLower(s.name), "fly") || s.on("a.fly.dev") {
			t.Errorf("%s is on fly.dev", s.name)
		}
	}
}

// A finding says what it is: a candidate, unless the service itself answered
// that nothing is there (and the name is known to be on that service).
func TestFindingStatus(t *testing.T) {
	d, _ := ByCNAME("x.example.com", []string{"a.azurewebsites.net"}, true, true)
	if d.Status != Candidate || !strings.HasPrefix(d.Evidence, "observed: CNAME to a.azurewebsites.net; a.azurewebsites.net answered NXDOMAIN; ") ||
		!strings.Contains(d.Evidence, "is on Azure") || !strings.Contains(d.Evidence, "no check with Azure was made") {
		t.Errorf("dangling: %+v", d)
	}
	g, _ := ByCNAME("x.example.com", []string{"cdn.nobody-holds-this.io"}, true, false)
	if g.Status != Candidate || g.Strength != "strong" || !strings.Contains(g.Evidence, "may be free to register; no registry was asked") {
		t.Errorf("domain: %+v", g)
	}
	page := []byte(`<p>There isn't a GitHub Pages site here.</p>`)
	if v, _ := ByPage([]string{"acme.github.io"}, page); v.Status != Verified {
		t.Errorf("the service's own page beside a CNAME to it: %+v", v)
	}
	if p, _ := ByPage(nil, page); p.Status != Candidate || p.Strength != "page" {
		t.Errorf("a page with no CNAME known: %+v", p)
	}
	// A finding stored by an earlier version has no status: it is read as what it was.
	for _, c := range []struct {
		f    Finding
		want string
	}{
		{Finding{Strength: "dangling"}, Candidate}, {Finding{Strength: "page"}, Candidate},
		{Finding{Service: "domain", Strength: "strong"}, Candidate}, {Finding{Service: "GitHub Pages", Strength: "strong"}, Verified},
		{Finding{Strength: "strong", Status: Candidate}, Candidate},
	} {
		if got := c.f.Settled().Status; got != c.want {
			t.Errorf("%+v settles to %q, want %q", c.f, got, c.want)
		}
	}
}

// Every suffix of the Azure entry, and Traffic Manager: a name that does not
// resolve is a candidate with the list entry and date, never verified; one
// that resolves gives no row from the suffix alone.
func TestAzureSuffixesDangling(t *testing.T) {
	for _, c := range []struct{ suffix, entry string }{
		{".azurewebsites.net", "Azure App Service"}, {".cloudapp.net", "Azure Cloud Services"},
		{".cloudapp.azure.com", "Azure virtual machine public IP name"}, {".blob.core.windows.net", "Azure Blob Storage"},
		{".azure-api.net", "Azure API Management"}, {".azurehdinsight.net", "Azure HDInsight"},
		{".azureedge.net", "Azure CDN"}, {".azurecontainer.io", "Azure Container Instances"},
		{".database.windows.net", "Microsoft Azure"}, {".azuredatalakestore.net", "Microsoft Azure"},
		{".search.windows.net", "Microsoft Azure"}, {".azurecr.io", "Microsoft Azure"},
		{".redis.cache.windows.net", "Microsoft Azure"}, {".servicebus.windows.net", "Microsoft Azure"},
		{".visualstudio.com", "Microsoft Azure"},
		// not on the list: the row names its own source
		{".azure-mobile.net", ""}, {".azurefd.net", ""}, {".azurewebsites.windows.net", ""}, {".web.core.windows.net", ""},
		{".trafficmanager.net", ""},
	} {
		target := "gone-name" + c.suffix
		f, ok := ByCNAME("x.example.com", []string{target}, true, true)
		if !ok || f.Service != "Azure" || f.Strength != "dangling" || f.Status != Candidate || f.Target != target {
			t.Errorf("%s gone: %+v %v", c.suffix, f, ok)
			continue
		}
		want := "can-i-take-over-xyz, entry " + c.entry + ", read " + ListRead
		if c.entry == "" {
			want = azureTemplate
			if c.suffix == ".trafficmanager.net" {
				want = "Microsoft Learn, subdomain-takeover, the table of services (Azure Traffic Manager), read 2026-12-11"
			}
			if !strings.Contains(f.Evidence, "not on the public list: "+want) {
				t.Errorf("%s: the evidence does not say what it rests on: %s", c.suffix, f.Evidence)
			}
		}
		if f.List != want {
			t.Errorf("%s: list %q, want %q", c.suffix, f.List, want)
		}
		if f.Settled().Status == Verified {
			t.Errorf("%s: a name that did not resolve is called verified", c.suffix)
		}
		if f, ok := ByCNAME("x.example.com", []string{target}, false, true); ok {
			t.Errorf("%s resolves: %+v", c.suffix, f)
		}
		if f, ok := ByPage([]string{target}, []byte("<html>welcome</html>")); ok {
			t.Errorf("%s: a page alone: %+v", c.suffix, f)
		}
	}
}
