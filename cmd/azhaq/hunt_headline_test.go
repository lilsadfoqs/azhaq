package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// advisedWorkspace is crowdedDanglingWorkspace with an advisory stored for the
// first n listeners that have a version (20 have one), as a run stores it.
func advisedWorkspace(t *testing.T, n int) string {
	t.Helper()
	db := crowdedDanglingWorkspace(t)
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	runs, err := st.Runs()
	if err != nil || len(runs) == 0 {
		t.Fatalf("runs %v %v", runs, err)
	}
	st.UseRun(runs[len(runs)-1].ID)
	for i := 2; i <= 40 && n > 0; i, n = i+2, n-1 {
		host := fmt.Sprintf("127.0.0.%d", i)
		ent, err := st.UpsertEntity(types.TypeHostname, host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(advisory.Lead{AdvisoryID: "CVE-A", Label: "affected", Target: host + ":6379", Host: host, Port: 6379,
			Service: "redis", Product: "Redis", VersionSeen: "7.0.0", AffectedRange: "before 7.0.5",
			Advisories: []advisory.Ref{{ID: "CVE-A", Label: "affected"}}})
		if _, err := st.AddObservation(ent.ID, types.Observation{Collector: "azhaq-advisories", Kind: "advisory", Payload: raw, ObservedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

func advisedRows(rows []map[string]any) (advised, plain int) {
	for _, r := range rows {
		if r["tier"] != "identification" {
			continue
		}
		if id, _ := r["advisory_id"].(string); id != "" {
			advised++
		} else {
			plain++
		}
	}
	return advised, plain
}

// Without -limit, hunt lists the headline: every finding, every name an
// outsider can register, every identification with an advisory and one row
// for each listener those do not name, and counts the rest by label in its
// note; -limit N lists the best N rows as it always did.
func TestHuntDefaultListIsTheHeadline(t *testing.T) {
	db := advisedWorkspace(t, 12) // 40 named listeners, 12 with an advisory, 2 names an outsider can register, 1 other dangling name
	rows, sum := huntJSON(t, db)
	if len(rows) != 42 || sum["results"] != float64(42) {
		t.Fatalf("%d rows (results %v), want 42: the 2 names, the 12 identifications with an advisory and one row for each of the 28 other listeners", len(rows), sum["results"])
	}
	if advised, plain := advisedRows(rows); advised != 12 || plain != 28 {
		t.Fatalf("%d identifications with an advisory and %d without, want 12 and 11", advised, plain)
	}
	last := 0.0
	for i, r := range rows {
		rank, _ := r["rank"].(float64)
		if rank <= last {
			t.Fatalf("row %d has rank %v after %v: the list keeps the ranks, in order", i+1, r["rank"], last)
		}
		last = rank
		if r["key"] == "old.example.org" {
			t.Errorf("a dangling name on no list is in the default rows: %v", r)
		}
	}
	notes := fmt.Sprint(sum["notes"])
	for _, want := range []string{"43 rows have a signal", "the list is the 42 to read first", "every finding, every name an outsider can register and every identification with an advisory",
		"one identification for each service the list does not name yet", "1 are left out (1 dangling-dns)", "-limit 43 prints them all"} {
		if !strings.Contains(notes, want) {
			t.Errorf("the note lacks %q: %s", want, notes)
		}
	}
	// -limit N: the best N rows, and the rest counted by label.
	limited, lsum := huntJSON(t, db, "-limit", "25")
	lnotes := fmt.Sprint(lsum["notes"])
	if len(limited) != 25 || !strings.Contains(lnotes, "-limit 25 printed the first 25 (best first), 18 are left out (") {
		t.Errorf("-limit 25: %d rows, notes %s", len(limited), lnotes)
	}
	for i, r := range limited {
		if r["rank"] != float64(i+1) {
			t.Fatalf("-limit 25: row %d has rank %v", i+1, r["rank"])
		}
	}
	// Everything listed: no note about rows left out.
	if all, asum := huntJSON(t, db, "-limit", "1000"); len(all) != 43 || strings.Contains(fmt.Sprint(asum["notes"]), "left out (") {
		t.Errorf("-limit 1000: %d rows, notes %v", len(all), asum["notes"])
	}
	if _, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-limit", "0"}) }); err == nil {
		t.Error("-limit 0 is no error")
	}
}

// Twenty listeners whose advisory rests on the version alone: 19 are listed,
// the twentieth is counted in the note under its label and is not brought
// back as its listener's one row.
func TestHuntDefaultListHoldsFewerThan20VersionOnlyCandidates(t *testing.T) {
	rows, sum := huntJSON(t, advisedWorkspace(t, 20))
	if advised, plain := advisedRows(rows); len(rows) != 41 || advised != 19 || plain != 20 {
		t.Fatalf("%d rows, %d with an advisory, %d without; want 41, 19 and 20", len(rows), advised, plain)
	}
	if notes := fmt.Sprint(sum["notes"]); !strings.Contains(notes, "2 are left out (1 dangling-dns, 1 identification, version-only)") {
		t.Errorf("the note: %s", notes)
	}
}

// A run's next line counts the workspace's rows by tier and, when hunt's
// default list leaves some out, says how many it lists to read first.
func TestHuntLineSaysHowManyRowsToReadFirst(t *testing.T) {
	db := advisedWorkspace(t, 12)
	g, err := readGraph(db)
	if err != nil {
		t.Fatal(err)
	}
	line := huntLine(db, huntRows(g, db, nil, 7*24*time.Hour))
	if want := "azhaq hunt -db " + db + "   (0 findings, 40 identifications, 3 leads; it lists 42 to read first)"; line != want {
		t.Errorf("got  %s\nwant %s", line, want)
	}
}
