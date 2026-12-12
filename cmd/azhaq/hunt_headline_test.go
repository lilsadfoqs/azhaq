package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Without -limit, hunt lists the headline: every finding, every name an
// outsider can register and every identification, and counts the rest by
// label in its note; -limit N lists the best N rows as it always did.
func TestHuntDefaultListIsTheHeadline(t *testing.T) {
	db := crowdedDanglingWorkspace(t) // 40 named listeners, 2 names an outsider can register, 1 other dangling name
	rows, sum := huntJSON(t, db)
	if len(rows) != 42 || sum["results"] != float64(42) {
		t.Fatalf("%d rows (results %v), want 42: the 2 names and the 40 identifications", len(rows), sum["results"])
	}
	for i, r := range rows {
		if r["rank"] != float64(i+1) {
			t.Fatalf("row %d has rank %v: the list keeps the ranks", i+1, r["rank"])
		}
		if r["key"] == "old.example.org" {
			t.Errorf("a dangling name on no list is in the default rows: %v", r)
		}
	}
	notes := fmt.Sprint(sum["notes"])
	for _, want := range []string{"43 rows have a signal", "the list is the 42 to read first", "every finding, every name an outsider can register and every identification",
		"1 are left out (1 dangling-dns)", "-limit 43 prints them all"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the note lacks %q: %s", want, notes)
		}
	}
	// -limit N: the best N rows, and the rest counted by label.
	limited, lsum := huntJSON(t, db, "-limit", "25")
	lnotes := fmt.Sprint(lsum["notes"])
	if len(limited) != 25 || !strings.Contains(lnotes, "-limit 25 printed the first 25 (best first), 18 are left out (17 identification, version-only, 1 dangling-dns)") {
		t.Errorf("-limit 25: %d rows, notes %s", len(limited), lnotes)
	}
	// Everything listed: no note about rows left out.
	if all, asum := huntJSON(t, db, "-limit", "1000"); len(all) != 43 || strings.Contains(fmt.Sprint(asum["notes"]), "left out (") {
		t.Errorf("-limit 1000: %d rows, notes %v", len(all), asum["notes"])
	}
	if _, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-limit", "0"}) }); err == nil {
		t.Error("-limit 0 is no error")
	}
}

// A run's next line counts the workspace's rows by tier and, when hunt's
// default list leaves some out, says how many it lists to read first.
func TestHuntLineSaysHowManyRowsToReadFirst(t *testing.T) {
	db := crowdedDanglingWorkspace(t)
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	line := huntLine(db, huntRows(g, db, nil, 7*24*time.Hour))
	if want := "azhaq hunt -db " + db + "   (0 findings, 40 identifications, 3 leads; it lists 42 to read first)"; line != want {
		t.Errorf("got  %s\nwant %s", line, want)
	}
}
