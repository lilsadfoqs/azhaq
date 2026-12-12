package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/engine"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/proof"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
	"time"
)

// mongoHello is a MongoDB OP_MSG answer to isMaster that names a version.
func mongoHello() string {
	elem := func(t byte, name string, val []byte) []byte {
		return append(append([]byte{t}, name+"\x00"...), val...)
	}
	str := func(s string) []byte {
		n := make([]byte, 4)
		binary.LittleEndian.PutUint32(n, uint32(len(s)+1))
		return append(n, s+"\x00"...)
	}
	f := make([]byte, 8)
	binary.LittleEndian.PutUint64(f, math.Float64bits(1))
	doc := []byte{0, 0, 0, 0}
	doc = append(doc, elem(0x08, "ismaster", []byte{1})...)
	doc = append(doc, elem(0x02, "version", str("7.0.5"))...)
	doc = append(doc, elem(0x01, "ok", f)...)
	doc = append(doc, 0)
	binary.LittleEndian.PutUint32(doc, uint32(len(doc)))
	msg := make([]byte, 16, 21+len(doc))
	binary.LittleEndian.PutUint32(msg[4:], 1)
	binary.LittleEndian.PutUint32(msg[12:], 2013)
	msg = append(msg, 0, 0, 0, 0, 0)
	msg = append(msg, doc...)
	binary.LittleEndian.PutUint32(msg, uint32(len(msg)))
	return string(msg)
}

// printedSeverities are the severities every place that prints one gives the
// rows of a product in a workspace: the run's verify lines and summary,
// report -findings, and hunt.
func printedSeverities(t *testing.T, product, runOut string, rep report, db string) map[string][]string {
	t.Helper()
	got := map[string][]string{}
	add := func(place, sev string) { got[place] = append(got[place], sev) }
	for _, r := range verifyRowsOf(t, runOut) {
		if r["product"] == product {
			add("run: verify line", r["label"].(string)+" "+r["severity"].(string))
		}
	}
	for _, r := range rep.Verify {
		if r.Product == product {
			add("run: summary verify", r.Label+" "+r.Severity)
		}
	}
	out, _, err := captureBoth(t, func() error {
		return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl"})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range jsonLines(t, out) {
		if r["product"] == product && r["severity"] != nil {
			add("report -findings: "+r["type"].(string), r["label"].(string)+" "+r["severity"].(string))
		}
	}
	hout, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range jsonLines(t, hout) {
		if r["product"] == product && r["severity"] != nil {
			add("hunt: "+r["tier"].(string), r["label"].(string)+" "+r["severity"].(string))
		}
	}
	for k := range got {
		sort.Strings(got[k])
	}
	return got
}

// The stand-ins of the issue: a Redis, a MongoDB and an Elasticsearch with no
// credential. Every place that prints a severity gives each the same one, and
// none is above the ceiling of its label and kind; the severities are logged
// as the measurement.
func TestStoresWithNoCredentialAreRatedTheSameEverywhere(t *testing.T) {
	cases := map[string]func(t *testing.T) (product, out string, rep report, db string){
		"Redis": func(t *testing.T) (string, string, report, string) {
			fx := newRedisFixture(t, redisInfoResp())
			return portsVerify(t, fx.port, "Redis")
		},
		"MongoDB": func(t *testing.T) (string, string, report, string) {
			fx := newRedisFixture(t, mongoHello())
			return portsVerify(t, fx.port, "MongoDB")
		},
		"Elasticsearch": func(t *testing.T) (string, string, report, string) {
			egress.Reset()
			t.Cleanup(egress.Reset)
			fx := newLoginFixture(t, "Elasticsearch/7.17.0", func(n int, w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/_cluster/health" {
					w.Write([]byte(`{"cluster_name":"prod-cluster","status":"green"}`))
					return
				}
				w.Write([]byte("<html>front page</html>"))
			})
			db := filepath.Join(t.TempDir(), "w.db")
			out, errOut, err := captureBoth(t, func() error { return cmdRun(loginsRunArgs(fx.URL+"/", db, "-verify")) })
			if err != nil {
				t.Fatalf("run: %v\n%s", err, errOut)
			}
			return "Elasticsearch", out, lastReport(t, errOut), db
		},
	}
	names := make([]string, 0, len(cases))
	for n := range cases {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		product, out, rep, db := cases[name](t)
		got := printedSeverities(t, product, out, rep, db)
		places := make([]string, 0, len(got))
		for p := range got {
			places = append(places, p)
		}
		sort.Strings(places)
		seen := map[string]bool{}
		for _, p := range places {
			t.Logf("MEASURE %s | %s | %s", name, p, strings.Join(got[p], ", "))
			for _, ls := range got[p] {
				seen[ls] = true
				f := strings.Fields(ls)
				if hunt.Above(f[0], verify.KindUnauthenticatedRead, f[1]) {
					t.Errorf("%s: %s prints %s, above its ceiling", name, p, ls)
				}
			}
		}
		if len(places) != 4 || len(seen) != 1 {
			t.Errorf("%s: %d places print severities %v, want 4 places and one value", name, len(places), seen)
		}
	}
}

func portsVerify(t *testing.T, port int, product string) (string, string, report, string) {
	t.Helper()
	egress.Reset()
	t.Cleanup(egress.Reset)
	db := filepath.Join(t.TempDir(), "w.db")
	out, errOut, err := captureBoth(t, func() error {
		return cmdPorts([]string{"-host", "127.0.0.1", "-p", strconv.Itoa(port), "-db", db, "-json", "-verify"})
	})
	if err != nil {
		t.Fatalf("ports: %v\n%s", err, errOut)
	}
	return product, out, lastReport(t, errOut), db
}

// A row stored with a severity above its ceiling (by an earlier azhaq) prints
// at the ceiling in report -findings, in hunt and in the Markdown, and says
// what its one read did not test.
func TestAStoredSeverityAboveItsCeilingIsLowered(t *testing.T) {
	raw, _ := json.Marshal(verify.Result{Kind: verify.KindUnauthenticatedRead, Label: verify.Proved, Severity: "high",
		Host: "127.0.0.1", Port: 6379, Target: "127.0.0.1:6379", Product: "Redis", Version: "7.2.0",
		Request: "INFO server", Evidence: "# Server redis_version:7.2.0", Command: "azhaq run -verify",
		Proof: &proof.Proof{ObservedAt: "2026-11-12T10:00:00Z", Method: "INFO server", Target: "127.0.0.1:6379", RequestBytes: "INFO server\\r\\n",
			Excerpt: "# Server redis_version:7.2.0", ExcerptPart: "response", How: "azhaq-verify", Reproduce: "printf 'INFO server' | nc 127.0.0.1 6379"}})
	g := &graphView{args: []string{"-verify"}, rows: []engine.MapEntry{},
		obs: []types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-verify", Kind: "verify", Payload: raw, ObservedAt: time.Now()}}}}
	set := buildFindings(g)
	if len(set.Findings) != 1 || set.Findings[0].Severity != "medium" || set.Findings[0].NotTested == "" {
		t.Fatalf("findings %+v, want one at medium that says what was not tested", set.Findings)
	}
	if md := string(findingsMarkdown(set)); !strings.Contains(md, "**medium** unauthenticated-read") || !strings.Contains(md, "not tested: ") {
		t.Errorf("markdown:\n%s", md)
	}
	rows := huntRows(g, "w.db", nil, 7*24*time.Hour)
	found := false
	for _, r := range rows {
		if r.Ident != nil && r.Ident.Product == "Redis" {
			found = true
			var says bool
			for _, x := range r.Reasons {
				says = says || x.Signal == "not tested"
			}
			if r.Ident.Severity != "medium" || !says {
				t.Errorf("hunt row %+v (reasons %+v), want medium and a not tested reason", r.Ident, r.Reasons)
			}
		}
	}
	if !found {
		t.Fatalf("no hunt row of the Redis: %+v", rows)
	}
}

// export -format findings and findings-md take the severity through the same
// table: a row stored above its ceiling is written at the ceiling.
func TestExportFindingsTakesSeverityThroughTheCeilingTable(t *testing.T) {
	raw, _ := json.Marshal(verify.Result{Kind: verify.KindUnauthenticatedRead, Label: verify.Proved, Severity: "high",
		Host: "127.0.0.1", Port: 6379, Target: "127.0.0.1:6379", Product: "Redis", Version: "7.2.0",
		Request: "INFO server", Evidence: "# Server redis_version:7.2.0", Command: "azhaq run -verify",
		Proof: &proof.Proof{ObservedAt: "2026-11-12T10:00:00Z", Method: "INFO server", Target: "127.0.0.1:6379", RequestBytes: "INFO server\\r\\n",
			Excerpt: "# Server redis_version:7.2.0", ExcerptPart: "response", How: "azhaq-verify", Reproduce: "printf 'INFO server' | nc 127.0.0.1 6379"}})
	db := filepath.Join(t.TempDir(), "w.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	e, _ := st.UpsertEntity(types.TypeHostname, "127.0.0.1", now)
	if _, err := st.AddObservation(e.ID, types.Observation{Collector: "azhaq-verify", Kind: "verify", Payload: raw, ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	st.Close()
	for format, want := range map[string]string{"findings": `"severity":"medium"`, "findings-md": "**medium** unauthenticated-read"} {
		var buf bytes.Buffer
		if err := exportAs(db, format, "", &buf); err != nil {
			t.Fatal(err)
		}
		if out := buf.String(); !strings.Contains(out, want) || strings.Contains(out, `"severity":"high"`) || strings.Contains(out, "**high**") {
			t.Errorf("export %s:\n%s\nwant %s and nothing above its ceiling", format, out, want)
		}
	}
}

// A secret a script carries as a guess from a name (the scanner calls it
// medium) is a lead at info in hunt, as report -findings lists it: in the text
// and in -json alike.
func TestHuntSecretRowsPrintTheCappedSeverity(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/app.js" {
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var c={apiToken:"k8Jx92LmQp7Rt5vWz3NbY6"};`)
			return
		}
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<html><title>x</title><script src="/app.js"></script></html>`)
	}))
	defer srv.Close()
	work := t.TempDir()
	t.Chdir(work)
	db := filepath.Join(work, "w.db")
	if _, _, err := captureBoth(t, func() error { return cmdRun([]string{"-url", srv.URL + "/", "-db", db, "-json"}) }); err != nil && exitCode(err) != exitPartial {
		t.Fatal(err)
	}
	rows, _ := huntJSON(t, db, "-limit", "1000")
	secrets := 0
	for _, r := range rows {
		if s := fmt.Sprint(r["reasons"]); strings.Contains(s, "generic-secret") {
			secrets++
			if !strings.Contains(s, "generic-secret (info)") {
				t.Errorf("-json row %v, want the secret at info", s)
			}
		}
	}
	text, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-limit", "1000"}) })
	if err != nil {
		t.Fatal(err)
	}
	if secrets == 0 || !strings.Contains(text, "generic-secret (info)") || strings.Contains(text, "generic-secret (medium)") {
		t.Errorf("%d secret rows in -json; text:\n%s", secrets, text)
	}
}
