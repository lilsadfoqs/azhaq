package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/ledger"
	"github.com/lilsadfoqs/azhaq/store"
)

// shopMap is what one run on the shop-shaped app left, in the forms that
// are compared from one build to the next: the rows `azhaq query` lists, the
// stored observations, and the requests of the ledger. Times, hashes of
// bodies' arrival and the app's port are left out: they differ run to run.
type shopMap struct {
	Rows     []string       // query rows, one JSON object each
	Obs      []string       // stored observations: entity, collector, kind, payload
	Requests []string       // the ledger: method, path, collector, purpose, status
	ByKind   map[string]int // observations by collector and kind
	ByType   map[string]int // query rows by type
}

var (
	shopTime = regexp.MustCompile(`"(first_seen|last_seen|observed_at|asked_at|time|elapsed|elapsed_ms|duration|duration_ms|ms|rtt|latency)":("[^"]*"|[0-9.]+)`)
	// The first stage to need a directory's control asks it, so how many the
	// sweep asked itself is not the same in every run.
	shopControls = regexp.MustCompile(`"controls":\d+`)
	shopStamp    = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z`)
)

func shopNorm(s, base string) string {
	s = strings.ReplaceAll(s, strings.TrimPrefix(base, "http://"), "SHOP")
	s = shopTime.ReplaceAllString(s, `"$1":0`)
	return shopStamp.ReplaceAllString(s, "T")
}

// takeShopMap runs `azhaq run -url` on the app and reads the workspace back.
func takeShopMap(t *testing.T, base string, extra ...string) (shopMap, string) {
	t.Helper()
	dir := t.TempDir()
	db := filepath.Join(dir, "w.db")
	quietRun(t, append([]string{"run", "-url", base + "/", "-db", db, "-quiet"}, extra...))
	m := shopMap{ByKind: map[string]int{}, ByType: map[string]int{}}

	// The control requests ask for a name made up for the run: it is the same
	// name wherever the run records it.
	var ledgerLines []ledger.Entry
	if err := ledger.Read(db+".ledger.jsonl", func(e ledger.Entry) error {
		ledgerLines = append(ledgerLines, e)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var madeUp []string
	for _, e := range ledgerLines {
		if e.Purpose == "controls" {
			madeUp = append(madeUp, e.Target[strings.LastIndex(e.Target, "/")+1:])
		}
	}
	norm := func(s string) string {
		for _, n := range madeUp {
			s = strings.ReplaceAll(s, n, "CONTROL")
		}
		return shopNorm(s, base)
	}

	out, _, code := cli(t, "query", "-db", db, "-json")
	if code != 0 {
		t.Fatalf("query exited %d", code)
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var row map[string]any
		if err := json.Unmarshal([]byte(l), &row); err != nil {
			t.Fatalf("query row %q: %v", l, err)
		}
		m.ByType[fmt.Sprint(row["type"])]++
		m.Rows = append(m.Rows, norm(l))
	}
	sort.Strings(m.Rows)

	st, err := store.OpenExisting(db)
	if err != nil {
		t.Fatal(err)
	}
	obs, err := st.Observations()
	st.Close()
	if err != nil {
		t.Fatal(err)
	}
	ents := map[string]string{}
	for _, o := range obs {
		ents[o.EntityID] = ""
	}
	for _, o := range obs {
		m.ByKind[o.Collector+" "+o.Kind]++
		payload := string(o.Payload)
		if o.Kind == "guard" {
			payload = shopControls.ReplaceAllString(payload, `"controls":0`)
		}
		m.Obs = append(m.Obs, norm(fmt.Sprintf("%s|%s|%s|%s|%s", o.Source, o.Collector, o.Kind, payload, fmt.Sprint(o.Confidence))))
	}
	sort.Strings(m.Obs)

	for _, e := range ledgerLines {
		who := e.Collector
		if e.Purpose == "controls" {
			who = "any stage" // see shopControls
		}
		m.Requests = append(m.Requests, norm(fmt.Sprintf("%s %s %s %s", e.Method, e.Target, who, e.Purpose)))
	}
	sort.Strings(m.Requests)
	return m, db
}

func (m shopMap) digest(lines []string) string {
	h := sha256.New()
	for _, l := range lines {
		h.Write([]byte(l))
		h.Write([]byte{0})
	}
	return fmt.Sprintf("%x", h.Sum(nil))[:16]
}

// golden is the file the build before a change wrote of the same run.
func (m shopMap) golden() string {
	var b strings.Builder
	fmt.Fprintf(&b, "requests %d %s\n", len(m.Requests), m.digest(m.Requests))
	fmt.Fprintf(&b, "rows %d %s\n", len(m.Rows), m.digest(m.Rows))
	fmt.Fprintf(&b, "observations %d %s\n", len(m.Obs), m.digest(m.Obs))
	for _, k := range countKeys(m.ByType) {
		fmt.Fprintf(&b, "type %s %d\n", k, m.ByType[k])
	}
	for _, k := range countKeys(m.ByKind) {
		fmt.Fprintf(&b, "kind %s %d\n", k, m.ByKind[k])
	}
	return b.String()
}

func countKeys(m map[string]int) []string {
	var ks []string
	for k := range m {
		ks = append(ks, k)
	}
	sort.Strings(ks)
	return ks
}

// A run on the shop-shaped app sends the same requests, stores the same
// rows and observations and lists the same map as the run before the CPU of
// a request was brought down: the golden file is what that run left. A
// deliberate change to what a run finds rewrites it with
// AZHAQ_UPDATE_GOLDEN=1, and says so in its own commit.
func TestShopRunKeepsEveryRow(t *testing.T) {
	defer advisory.SetBuiltin(nil)()
	base, stop := startShopApp(t)
	defer stop()
	m, _ := takeShopMap(t, base)
	if len(m.Requests) < 1500 {
		t.Fatalf("the run sent %d requests; the fixture is not shop-shaped", len(m.Requests))
	}
	path := filepath.Join("testdata", "shop_run.golden")
	got := m.golden()
	if os.Getenv("AZHAQ_UPDATE_GOLDEN") == "1" {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		if dump := os.Getenv("AZHAQ_SHOP_DUMP"); dump != "" {
			_ = os.WriteFile(dump+".rows", []byte(strings.Join(m.Rows, "\n")), 0o644)
			_ = os.WriteFile(dump+".obs", []byte(strings.Join(m.Obs, "\n")), 0o644)
			_ = os.WriteFile(dump+".req", []byte(strings.Join(m.Requests, "\n")), 0o644)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("the run left a different map than the golden file:\n--- got\n%s\n--- want\n%s", got, want)
	}
}
