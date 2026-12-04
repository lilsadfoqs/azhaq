package advisory

import (
	"testing"

	"github.com/lilsadfoqs/azhaq/types"
)

// A product only a later page of a name states is named from that page, by the
// rules the root page gets, and says which page it came from (#655).
func TestAProductAnotherPageStatesNamesTheName(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/", "status": 200, "title": "Welcome"}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/login", "status": 200,
			"headers": map[string]string{"x-powered-by": "Next.js/15.2.2"}, "tech": []string{"Next.js:15.2.2"}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/account", "status": 200, "title": "ownCloud"}),
	}
	got := appsBy(ServicesAnyVersion(obs))
	next, ok := got["app.test:3000 Next.js"]
	if !ok || next.Version != "15.2.2" || next.From != "http://app.test:3000/login" {
		t.Errorf("Next.js: %+v (all %v)", next, keysOf(got))
	}
	if oc, ok := got["app.test:3000 ownCloud"]; !ok || oc.From != "http://app.test:3000/account" || oc.Source != SourceTitle {
		t.Errorf("ownCloud: %+v (all %v)", oc, keysOf(got))
	}
	// The version is looked up as a root page's is.
	if v := appsBy(Services(obs))["app.test:3000 Next.js"]; v.Version != "15.2.2" {
		t.Errorf("no advisory lookup for the name: %+v", v)
	}
}

// A product the root and another page both name is one entry, the root's, so
// its advisories are looked up once.
func TestAProductTheRootAndAnotherPageNameIsOneEntry(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/login", "status": 200, "tech": []string{"Next.js:15.2.2"}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/", "status": 200, "tech": []string{"Next.js:15.2.2"}}),
		obsOf("azhaq-paths", "detected", map[string]any{"url": "http://app.test:3000/", "path": "/signup", "status": 200, "tech": []string{"Next.js:15.2.2"}}),
	}
	n := 0
	for _, a := range pageApps(obs) {
		if a.Product == "Next.js" {
			n++
			if a.From != "http://app.test:3000/" {
				t.Errorf("From %s: the root names it first", a.From)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d entries for Next.js, want 1", n)
	}
	n = 0
	for _, s := range Services(obs) {
		if s.Product == "Next.js" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d services for Next.js, want one lookup", n)
	}
}

// A page a catch-all host gave for another path, or asked with a query, names
// nothing; neither does a page whose rules matched nothing (prose that only
// mentions a product).
func TestAnEchoOrAQueryNamesNoProduct(t *testing.T) {
	obs := []types.StoredObservation{
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/", "status": 200, "title": "Welcome"}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/a", "status": 200, "catchall": true, "tech": []string{"Jenkins:2.440"}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/b", "status": 200, "prefix_catchall": map[string]any{"url": "http://app.test:3000/b/x"}, "tech": []string{"Grafana:9.1.0"}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/c?q=wordpress", "status": 200, "tech": []string{"WordPress:6.4.2"}}),
		obsOf("azhaq-http", "http", map[string]any{"url": "http://app.test:3000/blog", "status": 200, "title": "Why we left Next.js and ownCloud behind"}),
	}
	if apps := pageApps(obs); len(apps) != 0 {
		t.Errorf("named %+v, want none", apps)
	}
}
