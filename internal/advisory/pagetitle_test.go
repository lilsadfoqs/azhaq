package advisory

import (
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/types"
)

func pageOn(host string, extra map[string]any) types.StoredObservation {
	row := map[string]any{"url": "http://" + host + ".example.com:8080/", "ip": "127.0.0.1"}
	for k, v := range extra {
		row[k] = v
	}
	return obsOf("azhaq-http", "http", row)
}

// A page whose title is a product's name, as the shipped data knows it, is a service of that
// product, as the page writes it, with the source "page title" and no version; a generic title and
// a title of two products make none.
func TestPageAppsNameAProductByItsTitle(t *testing.T) {
	got := appsBy(ServicesAnyVersion([]types.StoredObservation{
		pageOn("one", map[string]any{"title": "Dockge"}),
		pageOn("two", map[string]any{"title": "Dashboard"}),
		pageOn("three", map[string]any{"title": "Dockge | Wekan"}),
	}))
	if s, ok := got["one.example.com:8080 Dockge"]; !ok || s.Source != SourceTitle || s.Version != "" || s.Banner != "<title>Dockge</title>" {
		t.Errorf("Dockge by its title: %+v (all %v)", s, keysOf(got))
	}
	for k := range got {
		if strings.HasPrefix(k, "two.") || strings.HasPrefix(k, "three.") {
			t.Errorf("%s: a generic title or a title of two products names none", k)
		}
	}
}

// The title is the weakest source: a detection template or a technology that names the same product
// keeps the row and its source, and the same page with none is named by its title.
func TestPageAppsTitleNameLosesToEveryOtherSource(t *testing.T) {
	tmpl := []map[string]string{{"product": "Dockge", "template": "dockge-panel"}}
	got := appsBy(ServicesAnyVersion([]types.StoredObservation{
		pageOn("bare", map[string]any{"title": "Dockge"}),
		pageOn("tmpl", map[string]any{"title": "Dockge", "detected": tmpl}),
		pageOn("tech", map[string]any{"title": "Login - Drupal", "tech": []string{"Drupal"}}),
	}))
	for host, want := range map[string]struct{ product, source string }{
		"bare": {"Dockge", SourceTitle},
		"tmpl": {"Dockge", SourceDetect},
		"tech": {"Drupal", SourceTech},
	} {
		var rows []Service
		for k, s := range got {
			if strings.HasPrefix(k, host+".") {
				rows = append(rows, s)
			}
		}
		if len(rows) != 1 || rows[0].Product != want.product || rows[0].Source != want.source {
			t.Errorf("%s: %+v, want one row of %s by %s", host, rows, want.product, want.source)
		}
	}
}

// A product only the advisory index names is shown as the page writes it, and the index still finds
// its records under that spelling.
func TestPageAppsTitleSpellingFindsTheIndexProduct(t *testing.T) {
	got := appsBy(ServicesAnyVersion([]types.StoredObservation{pageOn("one", map[string]any{"title": "ASGAROS FORUM | Home"})}))
	s, ok := got["one.example.com:8080 ASGAROS FORUM"]
	if !ok || s.Source != SourceTitle {
		t.Fatalf("no row of the page's own spelling: %v", keysOf(got))
	}
	ix, err := Builtin()
	if err != nil {
		t.Fatal(err)
	}
	if c := ix.CPEs(s.Product); len(c) != 1 || c[0] != "asgaros:asgaros_forum" {
		t.Errorf("the index finds %v for %q, want asgaros:asgaros_forum", c, s.Product)
	}
}

// Only the front page's title is read by the data: another page titled with a product's name may be
// a page about it, so it names none.
func TestPageAppsTitleNameIsTheFrontPages(t *testing.T) {
	inner := obsOf("azhaq-http", "http", map[string]any{"url": "http://one.example.com:8080/docs/dockge", "ip": "127.0.0.1", "title": "Dockge", "status": 200})
	if got := appsBy(ServicesAnyVersion([]types.StoredObservation{inner})); len(got) != 0 {
		t.Errorf("a page that is not the front page named %v", keysOf(got))
	}
}
