package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

const (
	routesFirstScripts = 121 // /a/s000.js .. /a/s120.js; s007 holds a key
	routesFirstStyles  = 80
	routesFirstSecret  = "/a/s007.js"
)

// An app with two routes (the root, and a directory listing that is a
// finding of its own) and 201 scripts and stylesheets that a request asked and
// that answered, one of which holds a key. Assets sort before /files/.
func routesFirstSite(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/":
			var b strings.Builder
			b.WriteString(`<html><head><title>Shop</title>`)
			for i := 0; i < routesFirstScripts; i++ {
				fmt.Fprintf(&b, `<script src="/a/s%03d.js"></script>`, i)
			}
			for i := 0; i < routesFirstStyles; i++ {
				fmt.Fprintf(&b, `<link rel="stylesheet" href="/a/c%03d.css">`, i)
			}
			b.WriteString(`</head><body><a href="/files/">files</a><a href="/old">old</a>`)
			for i := 0; i < 50; i++ {
				fmt.Fprintf(&b, `<img src="/a/i%03d.png">`, i)
			}
			b.WriteString(`</body></html>`)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, b.String())
		case p == "/files/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><head><title>Index of /files/</title></head><body><h1>Index of /files/</h1><ul><li>a.txt</li></ul></body></html>`)
		case p == routesFirstSecret:
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var k="AKIAIOSFODNN7EXAMPLE";`)
		case p == "/a/s001.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var u = "/api/orders/{id}"; fetch("/api/ping");`)
		case strings.HasPrefix(p, "/a/s") && strings.HasSuffix(p, ".js"):
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprintf(w, `var n = "%s";`, p)
		case strings.HasPrefix(p, "/a/c") && strings.HasSuffix(p, ".css"):
			w.Header().Set("Content-Type", "text/css")
			fmt.Fprintf(w, `/* %s */ body { margin: 0 }`, p)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func routesFirstCrawl(t *testing.T, srv *httptest.Server, args ...string) (stdout, stderr string) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error {
		return cmdCrawl(append([]string{"-u", srv.URL + "/", "-allow", "127.0.0.1", "-db", filepath.Join(t.TempDir(), "w.db")}, args...))
	})
	if err != nil && exitCode(err) != exitPartial {
		t.Fatal(err)
	}
	return out, errOut
}

func pathsOf(srv *httptest.Server, out string) []string {
	var got []string
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.HasPrefix(l, srv.URL) {
			got = append(got, strings.TrimPrefix(l, srv.URL))
		}
	}
	return got
}

func isAssetPath(p string) bool { return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".css") }

// The default text list puts the routes and the row behind a finding before the
// scripts and stylesheets, which are all still listed, and says once how many
// come after the routes; -all-rows and -json keep the order the map has.
func TestCrawlListsRoutesAndFindingsBeforeAssets(t *testing.T) {
	srv := routesFirstSite(t)
	const assets = routesFirstScripts + routesFirstStyles

	out, errOut := routesFirstCrawl(t, srv)
	got := pathsOf(srv, out)
	head := []string{"/", routesFirstSecret, "/files/"} // the order inside the group is the list's own
	if fmt.Sprint(got[:3]) != fmt.Sprint(head) {
		t.Errorf("the default list starts %v, want %v", got[:3], head)
	}
	n := 0
	for i, p := range got {
		if isAssetPath(p) {
			n++
		}
		if !isAssetPath(p) && p != "/" && i > 2 {
			t.Errorf("%s comes after the assets: %v", p, got[:5])
		}
	}
	if n != assets {
		t.Errorf("the default list holds %d scripts and stylesheets, want all %d", n, assets)
	}
	// The same rows as -all-rows, less the two URLs that answered 404, and the
	// assets after the head in the order the map has them.
	all, allErr := routesFirstCrawl(t, srv, "-all-rows")
	gotAll := pathsOf(srv, all)
	if len(got) != len(gotAll)-2 {
		t.Errorf("the default list holds %d rows, -all-rows %d (the 404s are 2)", len(got), len(gotAll))
	}
	var rest []string
	for _, p := range gotAll {
		if !slicesHas(head, p) && isAssetPath(p) {
			rest = append(rest, p)
		}
	}
	if fmt.Sprint(got[3:]) != fmt.Sprint(rest) {
		t.Errorf("the assets are not in the order -all-rows has them")
	}
	if idx := indexOf(gotAll, "/files/"); idx < assets {
		t.Errorf("-all-rows changed the order: /files/ at %d, before the assets that sort ahead of it", idx)
	}
	if strings.Contains(allErr, "listed after the routes") {
		t.Errorf("-all-rows says the assets come after the routes:\n%s", allErr)
	}

	line := fmt.Sprintf("listed after the routes: %d assets that answered: %d scripts, %d styles", assets-1, routesFirstScripts-1, routesFirstStyles)
	if !strings.Contains(errOut, "note: "+line) {
		t.Errorf("the summary has no line %q:\n%s", line, errOut)
	}
	if strings.Contains(errOut, "folded answered-asset") {
		t.Errorf("crawl folds the answered assets:\n%s", errOut)
	}
	if !strings.Contains(errOut, "folded not-found: 2 URLs") {
		t.Errorf("the other fold lines changed:\n%s", errOut)
	}
	if _, silentErr := routesFirstCrawl(t, srv, "-silent"); !strings.Contains(silentErr, "azhaq crawl: "+line) {
		t.Errorf("-silent does not say it:\n%s", silentErr)
	}

	js, jsErr := routesFirstCrawl(t, srv, "-json")
	if strings.Contains(jsErr, "listed after the routes") {
		t.Errorf("-json says the assets come after the routes:\n%s", jsErr)
	}
	rows := urlRows(t, js)
	count := 0
	for k, r := range rows {
		p := strings.TrimPrefix(k, srv.URL)
		if f, _ := r["fold"].(string); f == "answered-asset" {
			t.Errorf("-json marks %s with a new fold", p)
		}
		if !isAssetPath(p) {
			continue
		}
		count++
		if role, _ := r["role"].(string); role != "script" && role != "asset" {
			t.Errorf("-json: %s has role %v", p, r["role"])
		}
	}
	if count != assets {
		t.Errorf("-json has %d asset rows, want %d", count, assets)
	}
	// -json lists the rows in the order the map has them, as it did.
	var order []string
	for _, l := range strings.Split(strings.TrimSpace(js), "\n") {
		var row map[string]any
		if json.Unmarshal([]byte(l), &row) == nil {
			if u, _ := row["url"].(string); u != "" {
				order = append(order, strings.TrimPrefix(u, srv.URL))
			}
		}
	}
	if idx := indexOf(order, "/files/"); idx < assets {
		t.Errorf("-json changed the order: /files/ at %d", idx)
	}
}

func slicesHas(list []string, s string) bool { return indexOf(list, s) >= 0 }

func indexOf(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}
