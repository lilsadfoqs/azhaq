package detect

import (
	"net/http"
	"strings"
	"testing"
)

// A hit carries the vendor:product its template states, and a stored row says
// it as "nvd": what tells a template's name for a product from another name
// for the same one. A template that states none, or names many products by
// its matchers, carries none.
func TestHitsCarryTheProductTheirTemplateStates(t *testing.T) {
	h := http.Header{}
	h.Set("X-Jenkins", "2.138")
	h.Set("Server", "nginx/1.13.2")
	for _, c := range []struct {
		name, path, body, template, want string
	}{
		{"cpe and metadata", "/api/xml", "<hudson.model.Hudson/>", "jenkins-api-panel", "jenkins:jenkins"},
		{"hand table, stock page", "/", "<title>Welcome to nginx!</title>", "default-nginx-page", "nginx:nginx"},
		{"none stated", "/", "<title>Nginx Admin Manager</title>", "nginx-admin-panel", ""},
		{"stated wrong, set aside", "/", "Nginx UI Main Config", "nginx-ui-dashboard", ""},
	} {
		hits := Match(Response{Path: c.path, Status: 200, Header: h, Body: []byte(c.body)})
		hit, ok := find(hits, c.template)
		if !ok {
			t.Errorf("%s: %s did not match: %+v", c.name, c.template, hits)
			continue
		}
		if hit.NVD != c.want {
			t.Errorf("%s: NVD %q, want %q", c.name, hit.NVD, c.want)
		}
		for _, row := range Rows([]Hit{hit}) {
			if row["nvd"] != c.want {
				t.Errorf("%s: row nvd %q, want %q", c.name, row["nvd"], c.want)
			}
		}
	}
}

// Most templates state their product, and the matcher-named ones never do.
func TestEmbeddedUnitsStateTheirProduct(t *testing.T) {
	var d Data
	decode(&d)
	with, multi := 0, 0
	for _, u := range d.Units {
		if u.NVD != "" {
			with++
			if v, p, ok := strings.Cut(u.NVD, ":"); !ok || v == "" || p == "" || u.NVD != strings.ToLower(u.NVD) {
				t.Errorf("%s: NVD %q is not vendor:product in lower case", u.ID, u.NVD)
			}
		}
		if u.Multi {
			multi++
			if u.NVD != "" {
				t.Errorf("%s names its products by matcher and states %q", u.ID, u.NVD)
			}
		}
	}
	if with != 1365 || len(d.Units) != 2389 || multi == 0 { // the count docs/commands/hunt.md gives
		t.Errorf("%d of %d units state a product, %d are matcher-named; want 1365 of 2389", with, len(d.Units), multi)
	}
}
