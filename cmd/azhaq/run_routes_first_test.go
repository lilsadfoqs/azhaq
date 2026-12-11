package main

import (
	"fmt"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func routesFirstRun(t *testing.T, srv *httptest.Server, extra ...string) []string {
	t.Helper()
	return append([]string{"run", "-url", srv.URL + "/", "-allow", "127.0.0.1", "-sources", "none", "-no-paths", "-no-tech",
		"-no-favicon", "-no-history", "-ledger", "off", "-db", filepath.Join(t.TempDir(), "w.db")}, extra...)
}

// mapURLPaths are the paths of the map's URL lines, in the order printed.
func mapURLPaths(srv *httptest.Server, out string) []string {
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) > 1 && f[0] == "URL" && strings.HasPrefix(f[1], srv.URL) {
			got = append(got, strings.TrimPrefix(f[1], srv.URL))
		}
	}
	return got
}

// The default text map of run lists the routes and the rows behind a finding,
// and counts the scripts and stylesheets that answered in one line with each
// kind; the script a finding is about stays a row. -all-rows lists every one
// and -json keeps every row with its role and no new fold mark.
func TestRunListsRoutesAndCountsTheAssetsThatAnswered(t *testing.T) {
	srv := routesFirstSite(t)
	const assets = routesFirstScripts + routesFirstStyles

	out, errOut, code := cli(t, routesFirstRun(t, srv)...)
	if code != exitOK && code != exitPartial {
		t.Fatalf("exit %d:\n%s", code, errOut)
	}
	if got, want := mapURLPaths(srv, out), []string{"/", routesFirstSecret, "/files/"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("the default map lists %v, want %v", got, want)
	}
	line := fmt.Sprintf("folded answered-asset: %d assets that answered: %d scripts, %d styles", assets-1, routesFirstScripts-1, routesFirstStyles)
	if strings.Count(out, line) != 1 {
		t.Errorf("the map has no one line %q:\n%s", line, out)
	}
	if want := fmt.Sprintf("%d answered-asset", assets-1); !strings.Contains(errOut, want) {
		t.Errorf("the summary's fold note lacks %q:\n%s", want, errOut)
	}
	// The lines printed are the results the summary counts: 3 URL rows, the
	// address, and a line each for the 404s, the images no request asked and the assets.
	if !strings.Contains(errOut, "azhaq run: 7 map rows (") {
		t.Errorf("the summary does not count the 7 lines printed:\n%s", errOut)
	}

	all, allErr, _ := cli(t, routesFirstRun(t, srv, "-all-rows")...)
	n := 0
	for _, p := range mapURLPaths(srv, all) {
		if isAssetPath(p) {
			n++
		}
	}
	if n != assets {
		t.Errorf("-all-rows lists %d scripts and stylesheets, want all %d", n, assets)
	}
	if strings.Contains(all, "answered-asset") || strings.Contains(allErr, "answered-asset") {
		t.Errorf("-all-rows folds the assets that answered:\n%s", allErr)
	}

	rows, rep, _ := runContract(t, routesFirstRun(t, srv)...)
	n = 0
	for _, r := range jsonRows(t, rows) {
		key, _ := r["key"].(string)
		if !isAssetPath(key) {
			continue
		}
		n++
		if role, _ := r["role"].(string); role != "script" && role != "asset" {
			t.Errorf("%s has role %q in -json", key, role)
		}
		if f, _ := r["fold"].(string); f != "" {
			t.Errorf("%s is marked fold %q in -json", key, f)
		}
	}
	if n != assets {
		t.Errorf("-json holds %d scripts and stylesheets, want all %d", n, assets)
	}
	for _, g := range rep.Folds {
		if g.Class == "answered-asset" {
			t.Errorf("the -json summary folds the assets that answered: %+v", g)
		}
	}
}
