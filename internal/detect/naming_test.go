package detect

import (
	"bytes"
	"flag"
	"os"
	"sort"
	"strings"
	"testing"
)

var updateNames = flag.Bool("update-names", false, "rewrite testdata/product-names.golden.tsv")

// Every compiled name that the current naming changes, before and after. A
// data update that brings a name with a check word in it shows up here as a
// line to add: run with -update-names and read the diff.
func TestCompiledNamesThatChange(t *testing.T) {
	var d Data
	decodeData(embedded, &d)
	seen := map[string]bool{}
	var lines []string
	for _, u := range d.Units {
		if seen[u.Product] {
			continue
		}
		seen[u.Product] = true
		after := Product(u.Product)
		if after == "" {
			t.Errorf("%q is named \"\"", u.Product)
		}
		if after != u.Product {
			lines = append(lines, u.Product+"\t"+after)
		}
	}
	sort.Strings(lines)
	got := strings.Join(lines, "\n") + "\n"
	const golden = "testdata/product-names.golden.tsv"
	if *updateNames {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(want, []byte(got)) {
		t.Errorf("the names that change differ from %s (run with -update-names to rewrite it):\n%s", golden, got)
	}
	// Load names every unit the same way the test does.
	var loaded Data
	decode(&loaded)
	for _, u := range loaded.Units {
		if u.Product == "" || Product(u.Product) != u.Product {
			t.Errorf("loaded name %q is not settled", u.Product)
		}
	}
}

func TestProduct(t *testing.T) {
	for in, want := range map[string]string{
		"Grafana Login Panel - Detect":          "Grafana",
		"Apache Solr Admin Panel - Detect":      "Apache Solr Admin",
		"Nginx version detect":                  "Nginx",
		"Wordpress Plugin Detection":            "Wordpress Plugin",
		"Jenkins Dashboard":                     "Jenkins",
		"FingerprintHub Technology Fingerprint": "FingerprintHub Technology",
		"Exposed Kibana Dashboard Panel":        "Kibana",
		"Detect Springboot Actuators":           "Springboot Actuators",
		"Foo-Detect":                            "Foo",
		"Zabbix Login Page Detection":           "Zabbix",
		"Panel":                                 "Panel",
		"Detect":                                "Detect",
		"Pageant":                               "Pageant",
		"Subversion":                            "Subversion",
		"Cisco Web Interface - Login - Detect":  "Cisco Web Interface",
		"  Spaces Panel  ":                      "Spaces",
		"Nexus Repository Manager (NRM) Instance Detection Template": "Nexus Repository Manager",
		"MicroStrategy Instances Detection Template":                 "MicroStrategy",
		"Axigen WebMail PanelDetection":                              "Axigen WebMail",
		"MeTube Instance Detected":                                   "MeTube",
		"DWR detect test":                                            "DWR",
		"Sentry Instance":                                            "Sentry",
		"cheat.sh Instance":                                          "cheat.sh",
		"Swag Instance Default":                                      "Swag",
		"Jenkins Login Detected":                                     "Jenkins",
		"Changedetection.io":                                         "Changedetection.io",
		"Azure Container Instance":                                   "Azure Container Instance",
		"Azure Container Instance Default":                           "Azure Container Instance",
		"Django Default":                                             "Django Default",
		"Ivanti Endpoint Manager (EPM)":                              "Ivanti Endpoint Manager (EPM)",
		"Instance":                                                   "Instance",
		"Instance Detection Template":                                "Instance Detection Template",
	} {
		if got := Product(in); got != want {
			t.Errorf("Product(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHumanise(t *testing.T) {
	for in, want := range map[string]string{
		"atlassian-jira":  "atlassian jira",
		"contact_form_7":  "contact form 7",
		"  -weird_name- ": "weird name",
		"plain":           "plain",
	} {
		if got := Humanise(in); got != want {
			t.Errorf("Humanise(%q) = %q, want %q", in, got, want)
		}
	}
}
