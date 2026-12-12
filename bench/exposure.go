package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// exposureRow counts the false hits of the path sweep (the built-in paths
// and the exposure packs) on the bench apps, against a ground list: the
// paths either app serves (truth/exposure/real-paths.txt). Juice Shop answers
// 200 to any route, which is the wildcard the guard is for.
type exposureRow struct {
	Apps []exposureApp `json:"apps"`
}

type exposureApp struct {
	App       string   `json:"app"`
	Hits      int      `json:"hits"`
	False     []string `json:"false_hits,omitempty"`      // hits whose path is not in the ground list
	FalseSoft []string `json:"false_soft_hits,omitempty"` // of those, the ones that answer like a path that cannot exist
}

func benchExposure() *exposureRow {
	dir, _ := filepath.Abs(filepath.Join(work, "exposure"))
	must(os.MkdirAll(dir, 0o755))
	raw, err := os.ReadFile("bench/truth/exposure/real-paths.txt")
	must(err)
	ground := map[string]bool{}
	for _, l := range lines(raw) {
		ground["/"+strings.TrimPrefix(l, "/")] = true
	}
	row := &exposureRow{}
	for _, app := range []string{juiceURL, vampiURL} {
		var out azResult
		beforeEach = func() { freshApp(app) }
		legWithApp(app, func() {
			out = azRun("exposure", 20*time.Minute, dir, "crawl", "-builtin-paths", "-json", "-silent", "-u", app)
		})
		beforeEach = nil
		a := exposureApp{App: app}
		seen := map[string]bool{}
		for _, l := range lines([]byte(out.stdout)) {
			var r struct {
				URL     string `json:"url"`
				Via     string `json:"via"`
				Status  int    `json:"status"`
				Catchal bool   `json:"catchall"`
			}
			if json.Unmarshal([]byte(l), &r) != nil || r.URL == "" || r.Via != "paths" || r.Status < 200 || r.Status > 299 || seen[r.URL] {
				continue
			}
			seen[r.URL] = true
			a.Hits++
			u, err := url.Parse(r.URL)
			if err != nil || ground[strings.TrimSuffix(u.Path, "/")] {
				continue
			}
			a.False = append(a.False, r.URL)
			if r.Catchal || softHit(r.URL) {
				a.FalseSoft = append(a.FalseSoft, r.URL)
			}
		}
		sort.Strings(a.False)
		sort.Strings(a.FalseSoft)
		row.Apps = append(row.Apps, a)
		addCheck("exposure: no hit of the path sweep answers like a path that cannot exist ("+app+")", len(a.FalseSoft) == 0,
			"%d hits, %d not in the ground list %s, %d of those answer like a missing path %s", a.Hits, len(a.False), clipList(a.False, 6), len(a.FalseSoft), clipList(a.FalseSoft, 6))
	}
	return row
}

func printExposure(w interface{ Write([]byte) (int, error) }, d *exposureRow) {
	fmt.Fprintf(w, "\nexposure paths, false hits\thits\tnot in the ground list\tanswer like a missing path\n") //nolint:errcheck // The client can disconnect before reading the fixture response.
	for _, a := range d.Apps {
		fmt.Fprintf(w, "%s\t%d\t%d\t%d\n", a.App, a.Hits, len(a.False), len(a.FalseSoft)) //nolint:errcheck // The client can disconnect before reading the fixture response.
	}
}
