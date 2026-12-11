package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

const liveRun = "run-live-urls"

// liveURLsDB holds the URLs a run can end with: one that answered, one an
// archive names and nothing asked, one an archive names that answered 404,
// one an archive names that answered, a script's link nobody asked, and
// debris (a glued URL in the graph; an encoded payload and a date as a path
// in the archive list beside the workspace), with a page an archive names
// that only looks like debris.
func liveURLsDB(t *testing.T) string {
	t.Helper()
	db := filepath.Join(t.TempDir(), "live.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.BeginRun(liveRun, 3, 100); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	add := func(key, collector, kind, payload string) {
		t.Helper()
		e, err := st.UpsertEntity(types.TypeURL, key, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddObservation(e.ID, types.Observation{Collector: collector, Kind: kind, Payload: json.RawMessage(payload), ObservedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	archived := func(key string) { add(key, "azhaq-urls", "url", `{"url":"`+key+`","source":"wayback"}`) }
	asked := func(key string, status int) {
		add(key, "azhaq-http", "http", fmt.Sprintf(`{"status":%d}`, status))
	}
	add("http://example.com/live", "azhaq-http", "http", `{"status":200}`)
	archived("http://example.com/only-archived")
	archived("http://example.com/archived-404")
	add("http://example.com/archived-404", "azhaq-http", "http", `{"status":404}`)
	archived("http://example.com/archived-live")
	asked("http://example.com/archived-live", 200)
	add("http://example.com/scripted", "azhaq-js", "url", `{"url":"http://example.com/scripted","via":"js-string"}`)
	archived("http://example.com/%20,%20http://example.com/guestbook.php")
	archived("http://example.com/2019/03/04/post")
	archived("http://example.com/2020-01-02") // debris by its shape, but it answered
	asked("http://example.com/2020-01-02", 200)
	st.Close()
	list := []string{
		"http://example.com/listed-only",
		"http://example.com/?%3Fid=1%27%29%3BSELECT%20PG_SLEEP%285%29--",
		"http://example.com/2019-03-04",
		"http://example.com/2019-03-04-release-notes",
		"http://example.com/only-archived", // also a graph row: listed once
	}
	var b strings.Builder
	for _, u := range list {
		line, _ := json.Marshal(map[string]string{"run": liveRun, "url": u, "source": "wayback"})
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(db+".urls.jsonl", []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	return db
}

func exportBoth(t *testing.T, db string, args ...string) ([]string, string) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error { return cmdExport(append([]string{"-db", db}, args...)) })
	if err != nil {
		t.Fatalf("%v: %v: %s", args, err, errOut)
	}
	return strings.Fields(out), errOut
}

func has(lines []string, u string) bool {
	for _, l := range lines {
		if l == u {
			return true
		}
	}
	return false
}

// export -format urls gives the URLs that answered live and were not gone;
// the archive's URLs and the gone ones stay out, and stderr says how many
// and which way to get them.
func TestExportURLsLiveByDefault(t *testing.T) {
	db := liveURLsDB(t)
	got, errOut := exportBoth(t, db, "-format", "urls")
	want := []string{"http://example.com/archived-live", "http://example.com/live", "http://example.com/2020-01-02"}
	if len(got) != 3 || !has(got, want[0]) || !has(got, want[1]) || !has(got, want[2]) {
		t.Fatalf("default list %v, want %v", got, want)
	}
	// 4 archive-only (the graph's one, the list's two that are no debris and
	// the 2019/03/04 page), 1 gone, 1 named by a script; 3 debris.
	for _, s := range []string{
		"azhaq export: left out 6 URLs with no live answer (4 only archives name, 1 gone (404 or 410), 1 named and not answered)",
		"dropped 3 archive URLs as debris (1 a date as the whole path, 1 another URL glued into the path or query, 1 scanner payload)",
		"-coverage all lists",
	} {
		if !strings.Contains(errOut, s) {
			t.Errorf("stderr lacks %q: %q", s, errOut)
		}
	}
	if n := strings.Count(strings.TrimSpace(errOut), "\n"); n != 0 {
		t.Errorf("the count is one line, got %d more: %q", n, errOut)
	}
	// -json says how each was learned.
	rows, _ := exportBoth(t, db, "-format", "urls", "-json")
	if len(rows) != 3 || !strings.Contains(strings.Join(rows, "\n"), `"coverage":"visited"`) {
		t.Errorf("json: %v", rows)
	}
}

// -coverage all adds what the run did not get a live answer for: the
// archive's URLs, the gone ones and the rest. Debris stays out, and is counted.
func TestExportURLsAllAddsArchivedAndGone(t *testing.T) {
	db := liveURLsDB(t)
	got, errOut := exportBoth(t, db, "-format", "urls", "-coverage", "all")
	for _, u := range []string{
		"http://example.com/live", "http://example.com/archived-live", "http://example.com/only-archived",
		"http://example.com/archived-404", "http://example.com/scripted", "http://example.com/listed-only",
		"http://example.com/2019-03-04-release-notes", "http://example.com/2019/03/04/post", "http://example.com/2020-01-02",
	} {
		if !has(got, u) {
			t.Errorf("%s is missing from %v", u, got)
		}
	}
	for _, bad := range []string{"PG_SLEEP", "guestbook.php", "example.com/2019-03-04\n"} {
		if strings.Contains(strings.Join(got, "\n")+"\n", bad) {
			t.Errorf("debris %q is listed: %v", bad, got)
		}
	}
	if len(got) != 9 {
		t.Errorf("%d URLs: %v", len(got), got)
	}
	if strings.Contains(errOut, "left out") || !strings.Contains(errOut, "dropped 3 archive URLs as debris") {
		t.Errorf("stderr: %q", errOut)
	}
	// An explicit coverage is the user's own selection: hint lists the
	// archive's, minus the debris.
	hints, _ := exportBoth(t, db, "-format", "urls", "-coverage", "hint")
	if has(hints, "http://example.com/live") || !has(hints, "http://example.com/listed-only") || len(hints) != 5 {
		t.Errorf("-coverage hint: %v", hints)
	}
}

// export -format targets is the web services that answered: one whose every
// answer was a 404 or a 410 is a service still (an API with nothing at /),
// and an origin only an archive names was never one.
func TestExportTargetsKeepsEveryServiceThatAnswered(t *testing.T) {
	db := filepath.Join(t.TempDir(), "t.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	for key, status := range map[string]string{
		"http://example.com/": "200", "http://example.com/old": "404",
		"http://gone.example.com/": "404", "http://gone.example.com/x": "410",
		"http://redirects.example.com/": "301",
	} {
		e, err := st.UpsertEntity(types.TypeURL, key, now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.AddObservation(e.ID, types.Observation{Collector: "azhaq-http", Kind: "application", Payload: json.RawMessage(`{"url":"` + key + `","status":` + status + `}`), ObservedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	e, err := st.UpsertEntity(types.TypeURL, "http://archived.example.com/page", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddObservation(e.ID, types.Observation{Collector: "azhaq-urls", Kind: "url", Payload: json.RawMessage(`{"url":"http://archived.example.com/page","source":"wayback"}`), ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	got, errOut := exportBoth(t, db, "-format", "targets")
	sort.Strings(got)
	if strings.Join(got, " ") != "http://example.com/ http://gone.example.com/ http://redirects.example.com/" {
		t.Errorf("targets %v", got)
	}
	if strings.Contains(errOut, "left out") {
		t.Errorf("stderr %q", errOut)
	}
	if err := cmdExport([]string{"-db", db, "-format", "targets", "-coverage", "all"}); err == nil {
		t.Error("-coverage is for urls and names")
	}
}

// The JSONL export keeps every row, what the lists leave out too.
func TestExportJSONLHoldsTheURLsTheListsLeaveOut(t *testing.T) {
	db := liveURLsDB(t)
	out, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "jsonl"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"live", "only-archived", "archived-404", "archived-live", "scripted", "guestbook.php", "2019/03/04/post"} {
		if !strings.Contains(out, "http://example.com/"+u) {
			t.Errorf("jsonl lacks %s", u)
		}
	}
}

// A workspace of an older version holds rows with no coverage: a stored
// answer other than 404 or 410 counts as live, a 404 or 410 as gone, and a
// row with neither is left out as not answered.
func TestExportURLsOfRowsWithNoCoverageLabel(t *testing.T) {
	row := func(key string, status int) engine.MapEntry {
		return engine.MapEntry{Entity: types.Entity{Type: types.TypeURL, Key: key}, Status: status}
	}
	g := &graphView{rows: []engine.MapEntry{
		row("http://example.com/a", 200), row("http://example.com/b", 301),
		row("http://example.com/c", 404), row("http://example.com/d", 410), row("http://example.com/e", 0),
	}}
	var b bytes.Buffer
	_, errText, err := captureBoth(t, func() error {
		return exportURLs(g, filepath.Join(t.TempDir(), "none.db"), listOpts{}, &b)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Fields(b.String()); strings.Join(got, " ") != "http://example.com/a http://example.com/b" {
		t.Errorf("unlabelled rows: %v", got)
	}
	if !strings.Contains(errText, "left out 3 URLs with no live answer (2 gone (404 or 410), 1 named and not answered)") {
		t.Errorf("stderr %q", errText)
	}
}
