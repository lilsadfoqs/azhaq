package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

// crowdedDanglingWorkspace is the dangling lab's zone (shop: a CNAME to a name on
// a provider's list, old and legacy: to names on no list) with 40 listeners the
// run named, more than the 25 default rows hold.
func crowdedDanglingWorkspace(t *testing.T) string {
	t.Helper()
	res := danglingLab(t)
	db := filepath.Join(t.TempDir(), "w.db")
	t.Chdir(t.TempDir())
	if _, _, code := dnsOut(t, "-d", "shop.example.org,old.example.org,legacy.example.org", "-r", res,
		"-allow", "example.org", "-allow", "nobody-holds.com", "-db", db, "-json"); code != exitOK {
		t.Fatalf("exit %d", code)
	}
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
	for i := 1; i <= 40; i++ {
		host := fmt.Sprintf("127.0.0.%d", i)
		ent, err := st.UpsertEntity(types.TypeHostname, host, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		version := ""
		if i%2 == 0 {
			version = "7.0.0"
		}
		raw, _ := json.Marshal(map[string]any{"host": host, "ip": host, "services": []map[string]any{{"port": 6379, "service": "redis", "product": "Redis", "version": version}}})
		if _, err := st.AddObservation(ent.ID, types.Observation{Collector: "azhaq-ports", Kind: "ports", Payload: raw, ObservedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	return db
}

// A dangling CNAME whose target is on a provider's list, or under a domain nobody
// holds, is in the default rows of hunt, at the top when no finding is
// before it, however many identifications follow; one to a name on no list is not
// moved, and stays last. Every row keeps the fields it had.
func TestHuntDefaultRowsHoldAClaimableDanglingName(t *testing.T) {
	db := crowdedDanglingWorkspace(t)
	rows, sum := huntJSON(t, db)
	if len(rows) != 25 {
		t.Fatalf("%d default rows, want 25: the 2 names and the 23 best of the 40 identifications", len(rows))
	}
	all, allSum := huntJSON(t, db, "-limit", "1000")
	if len(all) != 43 {
		t.Fatalf("%d rows in all, want 40 listeners and 3 names", len(all))
	}
	byKey := func(rs []map[string]any, key string) map[string]any {
		for _, r := range rs {
			if r["key"] == key {
				return r
			}
		}
		return nil
	}
	shop, legacy, old := byKey(rows, "shop.example.org"), byKey(rows, "legacy.example.org"), byKey(all, "old.example.org")
	if shop == nil || legacy == nil || shop["rank"] != float64(2) || legacy["rank"] != float64(1) {
		t.Fatalf("the default rows lack the names a registration would settle, or not first: shop %v, legacy %v", shop, legacy)
	}
	if byKey(rows, "old.example.org") != nil || old == nil || old["rank"] != float64(len(all)) {
		t.Errorf("old.example.org is not last of the full list: %v", old)
	}
	// The same JSON fields as before, whatever the rank: the row of a name on no list has them too.
	for _, r := range []map[string]any{shop, legacy, old} {
		if r["tier"] != "lead" || r["type"] != "Hostname" || r["score"] != float64(20) || r["check"] == "" || r["check"] == nil ||
			!strings.HasPrefix(r["next"].(string), "dig @127.0.0.1 -p ") || r["proof"] == nil {
			t.Errorf("row %v", r)
		}
		if len(r) != len(old) {
			t.Errorf("row %v has other fields than %v", r, old)
		}
		for k := range r {
			if _, ok := old[k]; !ok {
				t.Errorf("field %s is only on %v", k, r["key"])
			}
		}
	}
	// A lead stays a lead in the summary.
	for name, s := range map[string]map[string]any{"default": sum, "all": allSum} {
		tiers, _ := s["tiers"].(map[string]any)
		if tiers == nil || tiers["findings"] != float64(0) {
			t.Errorf("%s summary tiers %v: want no finding", name, s["tiers"])
		}
	}
	if tiers, _ := allSum["tiers"].(map[string]any); tiers["leads"] != float64(3) || tiers["identifications"] != float64(40) {
		t.Errorf("tiers %v, want 3 leads and 40 identifications", tiers)
	}
}

// The text list does not put a lead under the findings header: the names a
// registration would settle have a header of their own before the identifications,
// the other leads come last under theirs, and no row loses its check.
func TestHuntTextListsAClaimableDanglingNameApart(t *testing.T) {
	db := crowdedDanglingWorkspace(t)
	text, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-limit", "1000"}) })
	if err != nil {
		t.Fatal(err)
	}
	var heads []string
	for _, l := range lines(text) {
		if h, _, ok := strings.Cut(l, ":"); ok && !strings.HasPrefix(l, " ") && !strings.Contains(h, "  ") {
			heads = append(heads, h)
		}
	}
	want := []string{"leads ranked ahead of the identifications (2 of 3)", "identifications (40)", "leads (1 of 3)"}
	if strings.Join(heads, "|") != strings.Join(want, "|") {
		t.Errorf("headers %q, want %q:\n%s", heads, want, text)
	}
	if strings.Contains(text, "findings (") {
		t.Errorf("a findings header:\n%s", text)
	}
	for _, l := range lines(text) {
		if strings.Contains(l, "dangling-dns") && (!strings.Contains(l, "  → check: ") || !strings.Contains(l, "  → next: dig @127.0.0.1")) {
			t.Errorf("a dangling row without its check or dig command: %s", l)
		}
	}
	// Default rows: only the first header names a count of the rows printed.
	short, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db}) })
	if err != nil {
		t.Fatal(err)
	}
	if ls := lines(short); len(ls) < 1 || !strings.HasPrefix(ls[0], "leads ranked ahead of the identifications (2 of 2): ") || strings.Contains(short, "\nleads (") {
		t.Errorf("default text:\n%s", short)
	}
}
