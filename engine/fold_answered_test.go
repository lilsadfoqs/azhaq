package engine_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/types"
)

// answeredSite is the map of an app with two routes (the root, and /zz/files
// that a finding is about), 200 assets that answered (120 scripts, 50 images,
// 20 styles, 10 fonts, all sorting before /zz), one script that holds a key, a
// templated page, a 404 and a hint only scripts name.
func answeredSite(t *testing.T) (rows []engine.MapEntry, folder *engine.Folder) {
	t.Helper()
	var ents []types.Entity
	var obs []types.StoredObservation
	add := func(path string, status int) {
		id := "e" + path
		ents = append(ents, types.Entity{ID: id, Type: types.TypeURL, Key: "http://h" + path})
		obs = append(obs, httpObs(id, fmt.Sprintf(`{"status":%d,"url":"http://h%s"}`, status, path)))
	}
	add("/", 200)
	add("/zz/files", 200)
	add("/zz/order/17", 200) // a templated page
	add("/zz/old", 404)
	for i := 0; i < 120; i++ {
		add(fmt.Sprintf("/a/s%03d.js", i), 200)
	}
	for i := 0; i < 50; i++ {
		add(fmt.Sprintf("/a/i%03d.png", i), 200)
	}
	for i := 0; i < 20; i++ {
		add(fmt.Sprintf("/a/c%03d.css", i), 200)
	}
	for i := 0; i < 10; i++ {
		add(fmt.Sprintf("/a/f%03d.woff2", i), 200)
	}
	add("/a/key.js", 200) // the script that holds a key
	ents = append(ents, types.Entity{ID: "hint", Type: types.TypeURL, Key: "http://h/zz/named"})
	obs = append(obs, crawlObs("hint", "url", `{"url":"http://h/zz/named","via":"script"}`))
	seeds := []types.Seed{{Type: types.TypeURL, Keys: map[string]string{"url": "http://h/"}}}
	return engine.BuildMap(ents, seeds, obs, nil, false), engine.NewFolder(obs)
}

func rowKeys(rows []engine.MapEntry) []string {
	var out []string
	for _, r := range rows {
		out = append(out, strings.TrimPrefix(r.Entity.Key, "http://h"))
	}
	return out
}

// The rows that are routes or behind a finding come before the first script,
// asset or templated row, each group in the order the map has; the assets that
// answered are one line with the count of each kind, without the one behind a
// finding.
func TestRoutesFirstAndTheAnsweredAssetLine(t *testing.T) {
	rows, f := answeredSite(t)
	before := rowKeys(rows)
	if i, j := indexOfKey(before, "/zz/files"), indexOfKey(before, "/a/s000.js"); i < j {
		t.Fatalf("the fixture does not show the problem: /zz/files at %d, an asset at %d", i, j)
	}

	f.Behind([]string{"http://h/zz/files", "http://h/a/key.js"})
	f.FoldAnswered()
	listed, folded := f.Split(f.RoutesFirst(rows))
	got := rowKeys(listed)
	// Routes and the rows behind a finding first, then the rest that is listed.
	if want := []string{"/", "/a/key.js", "/zz/files"}; fmt.Sprint(got[:3]) != fmt.Sprint(want) {
		t.Errorf("the list starts %v, want %v", got[:3], want)
	}
	seenLast := false
	for _, r := range listed {
		last := r.Role == "script" || r.Role == "asset" || r.Template != ""
		behind := strings.HasSuffix(r.Entity.Key, "/a/key.js")
		if last && !behind {
			seenLast = true
		} else if seenLast && r.Entity.Type == types.TypeURL {
			t.Errorf("%s comes after a script, asset or templated row: %v", r.Entity.Key, got)
		}
	}
	if !slicesContains(got, "/zz/order/17") {
		t.Errorf("the templated page is not listed: %v", got)
	}

	var line string
	asset := 0
	var lines []string
	for _, g := range f.Groups(folded) {
		lines = append(lines, g.Line())
		if g.Class == engine.FoldAnsweredAsset {
			line = g.Line()
			asset = g.Count
		}
	}
	if want := "folded answered-asset: 200 assets that answered: 120 scripts, 50 images, 20 styles, 10 fonts"; line != want || asset != 200 {
		t.Errorf("the line %q (%d rows), want %q", line, asset, want)
	}
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "folded not-found: 1 URL") {
		t.Errorf("the other fold lines stay: %q", lines)
	}
	for _, r := range folded {
		if strings.HasSuffix(r.Entity.Key, "/a/key.js") {
			t.Error("the script behind a finding is folded")
		}
	}

	// Behind and RoutesFirst alone leave out nothing: Split and Groups give what
	// they give without them, and the answered assets can still be counted.
	ordered := engine.NewFolder(nil)
	ordered.Behind([]string{"http://h/a/key.js"})
	l2, f2 := ordered.Split(ordered.RoutesFirst(rows))
	l0, f0 := engine.NewFolder(nil).Split(rows)
	if len(l2) != len(l0) || len(f2) != len(f0) || len(l2) != len(rows)-len(f0) {
		t.Errorf("RoutesFirst changed what is listed: %d listed, %d folded, against %d and %d", len(l2), len(f2), len(l0), len(f0))
	}
	if g, ok := ordered.AnsweredAssets(l2); !ok || g.Count != 200 || g.AnsweredLine() != "200 assets that answered: 120 scripts, 50 images, 20 styles, 10 fonts" {
		t.Errorf("the answered assets listed: %+v", g)
	}
	// Without the opt-in (-json, query, the stored rows) nothing is folded or marked.
	plain := engine.NewFolder(nil)
	for _, r := range rows {
		if plain.Class(r) == engine.FoldAnsweredAsset {
			t.Fatalf("%s is marked answered-asset without FoldAnswered", r.Entity.Key)
		}
	}
	if fmt.Sprint(before) != fmt.Sprint(rowKeys(rows)) {
		t.Error("RoutesFirst changed the rows it was given")
	}
}

func indexOfKey(list []string, s string) int {
	for i, x := range list {
		if x == s {
			return i
		}
	}
	return -1
}

func slicesContains(list []string, s string) bool { return indexOfKey(list, s) >= 0 }
