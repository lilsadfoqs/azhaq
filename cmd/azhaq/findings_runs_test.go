package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/egress"
	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

func twoRunWorkspace(t *testing.T) (a, b, db, runA, runB string) {
	a, b, db, runA, runB, _ = twoRuns(t)
	return
}

// twoRuns maps two local servers, one run each, into one workspace, and
// returns the second run's summary.
func twoRuns(t *testing.T) (a, b, db, runA, runB string, second report) {
	t.Helper()
	sa, sb := everyKindSite(), everyKindSite()
	t.Cleanup(sa.Close)
	t.Cleanup(sb.Close)
	t.Chdir(t.TempDir())
	db = filepath.Join(t.TempDir(), "w.db")
	ids := make([]string, 2)
	for i, s := range []string{sa.URL, sb.URL} {
		_, rep, code := runContract(t, "run", "-url", s+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off")
		if code != exitOK && code != exitPartial {
			t.Fatalf("run %d: exit %d", i, code)
		}
		ids[i] = rep.RunID
		second = rep
	}
	if ids[0] == "" || ids[0] == ids[1] {
		t.Fatalf("run ids %q", ids)
	}
	return sa.URL, sb.URL, db, ids[0], ids[1], second
}

func urlsOfKind(recs map[string][]map[string]any, kind string) map[string]string {
	out := map[string]string{}
	for _, r := range recs[kind] {
		out[fmt.Sprint(r["url"])] = fmt.Sprint(r["run"])
	}
	return out
}

// A follow-up run into one workspace adds to the findings: report -findings
// lists both servers' rows, each naming its run, and -run limits it to one.
func TestReportFindingsReadsEveryRunOfTheWorkspace(t *testing.T) {
	a, b, db, runA, runB := twoRunWorkspace(t)
	recs, errOut := reportRecords(t, db)
	got := urlsOfKind(recs, sqlErrorKind)
	if got[a+"/orders"] != runA || got[b+"/orders"] != runB || len(got) != 2 {
		t.Errorf("sql-error rows by url and run: %v, want %s in %s and %s in %s", got, a, runA, b, runB)
	}
	if !strings.Contains(errOut, "2 runs") {
		t.Errorf("the output does not say it read 2 runs: %q", errOut)
	}
	for run, want := range map[string]string{runA: a, runB: b} {
		recs, _ := reportRecords(t, db, "-run", run)
		got := urlsOfKind(recs, sqlErrorKind)
		if len(got) != 1 || got[want+"/orders"] != run {
			t.Errorf("-run %s: %v, want only %s", run, got, want)
		}
	}
	if _, _, err := captureBoth(t, func() error { return cmdReport([]string{"-findings", "-db", db, "-run", "nonesuch"}) }); err == nil {
		t.Error("-run of a run the workspace does not hold is not refused")
	}
}

// A run read twice is one row: the same finding in two runs of one target is
// listed once, under the first run that found it.
func TestReportFindingsListsARepeatedFindingOnce(t *testing.T) {
	a, _, db, runA, _ := twoRunWorkspace(t)
	if _, _, code := runContract(t, "run", "-url", a+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
		t.Fatalf("exit %d", code)
	}
	recs, _ := reportRecords(t, db)
	rows := 0
	for _, r := range recs[sqlErrorKind] {
		if r["url"] == a+"/orders" {
			rows++
			if r["run"] != runA {
				t.Errorf("run %v, want the first run %s", r["run"], runA)
			}
		}
	}
	if rows != 1 {
		t.Errorf("%d rows of the repeated finding, want 1", rows)
	}
}

// hunt reads every run by default, each row naming its run, and -run limits it.
func TestHuntReadsEveryRunOfTheWorkspace(t *testing.T) {
	a, b, db, runA, runB := twoRunWorkspace(t)
	rows, _ := huntFindings(t, db)
	runs := map[string]string{}
	for _, r := range rows {
		if k := fmt.Sprint(r["key"]); strings.HasPrefix(k, a+"/orders") || strings.HasPrefix(k, b+"/orders") {
			runs[strings.SplitN(k, "/orders", 2)[0]] = fmt.Sprint(r["run"])
		}
	}
	if runs[a] != runA || runs[b] != runB {
		t.Errorf("hunt finding rows by server and run: %v, want %s in %s and %s in %s", runs, a, runA, b, runB)
	}
	for k, r := range rows {
		if r["run"] != runA && r["run"] != runB {
			t.Errorf("hunt row %s names run %v, want %s or %s", k, r["run"], runA, runB)
		}
	}
	only, _ := huntFindings(t, db, "-run", runA)
	for k := range only {
		if strings.Contains(k, b) {
			t.Errorf("-run %s lists a row of the other server: %s", runA, k)
		}
	}
	if len(only) == 0 || len(only) >= len(rows) {
		t.Errorf("-run lists %d rows, every run %d", len(only), len(rows))
	}
}

// The first next line of a follow-up run counts what hunt then lists, which is
// every run of the workspace; the summary's own tiers stay this run's.
func TestRunNextLineCountsWhatHuntCountsOnEveryRun(t *testing.T) {
	_, _, db, _, _, rep := twoRuns(t)
	_, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	all := lastReport(t, errOut).Tiers
	if all == nil || len(rep.Next) == 0 || !strings.Contains(rep.Next[0], "("+all.String()+")") {
		t.Errorf("next %v, want its counts to be hunt's %v", rep.Next, all)
	}
	if rep.Tiers == nil || rep.Tiers.Findings >= all.Findings {
		t.Errorf("the run's own tiers %+v should stay below the workspace's %+v", rep.Tiers, all)
	}
}

// On a workspace of two runs, report -findings, export -format findings and
// findings-md, hunt and the second run's next line count the same findings,
// and -run limits the export to one run as it does report.
func TestFindingsFormatsAgreeOnAWorkspaceOfTwoRuns(t *testing.T) {
	_, _, db, runA, _, rep := twoRuns(t)
	count := func(out string) (n int) {
		for _, r := range jsonLines(t, out) {
			if r["type"] == "finding" {
				n++
			}
		}
		return
	}
	rout, _, err := captureBoth(t, func() error { return cmdReport([]string{"-findings", "-db", db, "-format", "jsonl"}) })
	if err != nil {
		t.Fatal(err)
	}
	eout, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings"}) })
	if err != nil {
		t.Fatal(err)
	}
	_, herr, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	hn := lastReport(t, herr).Tiers.Findings
	if r, e := count(rout), count(eout); r != e || r != hn || r < 6 {
		t.Errorf("findings: report %d, export %d, hunt %d", r, e, hn)
	}
	if !strings.Contains(rep.Next[0], fmt.Sprintf("(%d findings", hn)) {
		t.Errorf("next line %q, want %d findings", rep.Next[0], hn)
	}
	md, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings-md"}) })
	if err != nil || !strings.Contains(md, fmt.Sprintf("%d findings", hn)) {
		t.Errorf("findings-md (%v) does not say %d findings", err, hn)
	}
	one, _, err := captureBoth(t, func() error { return cmdExport([]string{"-db", db, "-format", "findings", "-run", runA}) })
	if err != nil || count(one) == 0 || count(one) >= hn {
		t.Errorf("-run %s: %d findings of %d (%v)", runA, count(one), hn, err)
	}
}

// scriptSite serves a page with a SQL error route and a script that holds a
// key of a known format, a guess from a name and placeholders.
func scriptSite(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app.js":
			w.Header().Set("Content-Type", "application/javascript")
			fmt.Fprint(w, `var c={apiToken:"YOUR_TOKEN",secret:"undefined",password:"changeme123",authToken:"ab1",gh:"ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789",apiKey:"k8Jx92LmQp7Rt5vWz3NbY6"};`)
		case "/orders":
			w.WriteHeader(500)
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>Error</title><body>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version near ''' at line 1</body></html>`)
		case "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, `<html><title>x</title><body><a href="/orders">o</a><script src="/app.js"></script></body></html>`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runScriptSite(t *testing.T, url, db string) {
	t.Helper()
	if _, _, code := runContract(t, "run", "-url", url+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
		t.Fatalf("exit %d", code)
	}
}

// huntShape is hunt's rows by key, with their score and reasons and without
// the run and the time of the answer: what must not change when the same
// site is mapped twice.
func huntShape(t *testing.T, db string, extra ...string) (map[string]string, string) {
	t.Helper()
	out, errOut, err := captureBoth(t, func() error { return cmdHunt(append([]string{"-db", db, "-json", "-limit", "500"}, extra...)) })
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string]string{}
	for _, r := range jsonLines(t, out) {
		delete(r, "run")
		if p, ok := r["proof"].(map[string]any); ok {
			delete(p, "observed_at") // the clock, not the finding
		}
		raw, _ := json.Marshal(r)
		rows[fmt.Sprint(r["key"])] = strings.ReplaceAll(string(raw), db, "DB")
	}
	return rows, fmt.Sprint(lastReport(t, errOut).Notes)
}

// One script held by two runs is one script: hunt says the same of what it
// left out, and ranks the same rows with the same reasons, as after one run.
func TestHuntDoesNotCountAScriptTwiceWhenTwoRunsHoldIt(t *testing.T) {
	srv := scriptSite(t)
	t.Chdir(t.TempDir())
	one, two := filepath.Join(t.TempDir(), "one.db"), filepath.Join(t.TempDir(), "two.db")
	runScriptSite(t, srv.URL, one)
	runScriptSite(t, srv.URL, two)
	runScriptSite(t, srv.URL, two)
	wantRows, wantNotes := huntShape(t, one)
	gotRows, gotNotes := huntShape(t, two)
	if !strings.Contains(wantNotes, "4 generic-secret candidates left out") {
		t.Fatalf("one run's notes: %s", wantNotes)
	}
	if !strings.Contains(gotNotes, "4 generic-secret candidates left out") || strings.Contains(gotNotes, "8 generic-secret") {
		t.Errorf("two runs' notes: %s", gotNotes)
	}
	for k, w := range wantRows {
		if g := gotRows[k]; g != w {
			t.Errorf("row %s\n one run:  %s\n two runs: %s", k, w, g)
		}
	}
	if len(gotRows) != len(wantRows) {
		t.Errorf("%d rows after two runs, %d after one", len(gotRows), len(wantRows))
	}
}

// A route two runs each saw one URL of is one hunt row, named by its
// template; it names the run that mapped an instance, not nothing.
func TestHuntNamesTheRunOfAFoldedRoute(t *testing.T) {
	var page atomic.Value
	page.Store("6")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprintf(w, `<html><title>x</title><body><a href="/orders?page=%s">o</a></body></html>`, page.Load())
		case r.URL.Path == "/orders":
			w.WriteHeader(500)
			fmt.Fprint(w, "boom")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	t.Chdir(t.TempDir())
	db := filepath.Join(t.TempDir(), "w.db")
	var ids []string
	for _, n := range []string{"6", "7"} {
		page.Store(n)
		_, rep, code := runContract(t, "run", "-url", srv.URL+"/", "-db", db, "-allow", "127.0.0.1", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off")
		if code != exitOK && code != exitPartial {
			t.Fatalf("exit %d", code)
		}
		ids = append(ids, rep.RunID)
	}
	out, errOut, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range jsonLines(t, out) {
		if k := fmt.Sprint(r["key"]); strings.Contains(k, "/orders?page=") {
			found = true
			if r["run"] != ids[0] {
				t.Errorf("row %s names run %v, want the oldest run that mapped one of its URLs, %s", k, r["run"], ids[0])
			}
		}
	}
	if !found {
		t.Fatalf("no /orders row in %q (%s)", out, lastReport(t, errOut).Notes)
	}
}

// A roles verdict comes from the roles file and no run: after two runs of the
// workspace it is one record, and it names no run.
func TestRolesVerdictBelongsToNoRun(t *testing.T) {
	site, db, _, rolesFile := everyKindWorkspace(t)
	if _, _, code := runContract(t, "run", "-url", site.URL+"/", "-db", db, "-allow", "127.0.0.1", "-graphql", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
		t.Fatalf("second run: exit %d", code)
	}
	recs, _ := reportRecords(t, db, "-roles", rolesFile)
	cross := recs[crossRoleKind]
	if len(cross) != 1 {
		t.Fatalf("%d roles records after two runs, want 1", len(cross))
	}
	if run, ok := cross[0]["run"]; ok && run != "" {
		t.Errorf("the roles record names run %v, which did not produce it", run)
	}
	hrows, _ := huntFindings(t, db, "-roles", rolesFile)
	h := hrows[site.URL+"/rest/basket/4711|"+crossRoleKind]
	if h == nil {
		t.Fatal("hunt lists no roles row")
	}
	if run, ok := h["run"]; ok && run != "" {
		t.Errorf("hunt names run %v for the roles row", run)
	}
}

// A listener the first run found is that run's, though a later run is the one
// that read it: the row names the run that mapped the service.
func TestHuntServiceRowNamesTheRunThatMappedIt(t *testing.T) {
	egress.Reset()
	t.Cleanup(egress.Reset)
	fx := newRedisFixture(t, redisInfoResp())
	db := filepath.Join(t.TempDir(), "w.db")
	var ids []string
	for _, extra := range [][]string{nil, {"-verify"}} {
		_, errOut, err := captureBoth(t, func() error {
			return cmdPorts(append([]string{"-host", "127.0.0.1", "-p", strconv.Itoa(fx.port), "-db", db, "-json"}, extra...))
		})
		if err != nil {
			t.Fatalf("ports: %v\n%s", err, errOut)
		}
		ids = append(ids, lastReport(t, errOut).RunID)
	}
	if ids[0] == "" || ids[0] == ids[1] {
		t.Fatalf("run ids %q", ids)
	}
	out, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", db, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, r := range jsonLines(t, out) {
		if k := fmt.Sprint(r["key"]); strings.HasSuffix(k, ":"+strconv.Itoa(fx.port)) {
			seen++
			if r["run"] != ids[0] {
				t.Errorf("%v row %s names run %v, want %s that mapped it", r["type"], k, r["run"], ids[0])
			}
		}
	}
	if seen == 0 {
		t.Fatalf("no row for port %d in %s", fx.port, out)
	}
}

func advisoryPart(run string, l advisory.Lead) *graphView {
	raw, _ := json.Marshal(l)
	o := types.StoredObservation{Observation: types.Observation{Collector: "azhaq-advisories", Kind: "advisory", Payload: raw}}
	return &graphView{run: run, args: []string{"-url", "http://127.0.0.1/"}, obs: []types.StoredObservation{o}}
}

// One advisory of one service that an earlier run only matched by version and
// a later run read the version of is one record, the stronger label's, not one
// for each run.
func TestAdvisoryAnsweredInALaterRunIsListedOnce(t *testing.T) {
	lead := advisory.Lead{AdvisoryID: "CVE-1", URL: "https://example.com/CVE-1", Target: "127.0.0.1", Host: "127.0.0.1", Port: 80,
		Product: "nginx", VersionSeen: "1.18.0", Label: advisory.LabelAffected}
	read := lead
	read.Confidence, read.ConfirmReq, read.Read = advisory.Observed, "GET /version", "GET /version answered 200"
	g := &graphView{args: []string{"-url", "http://127.0.0.1/"}, parts: []*graphView{advisoryPart("run-a", lead), advisoryPart("run-b", read)}}
	set := buildFindings(g)
	var got []string
	for _, rs := range [][]findingRecord{set.Findings, set.Identifications, set.Leads} {
		for _, r := range rs {
			if r.AdvisoryID == "CVE-1" {
				got = append(got, r.Label+"@"+r.Run)
			}
		}
	}
	if len(got) != 1 || got[0] != "version-read@run-b" {
		t.Errorf("CVE-1 is listed as %v, want once, as the version-read of run-b", got)
	}
}

// Two runs that each folded some of the same class of hints fold the distinct
// hints of both, not the larger count of one run.
func TestFoldedHintsOfTwoRunsAreTheirUnion(t *testing.T) {
	db := filepath.Join(t.TempDir(), "x.db")
	st, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	for i, imgs := range [][]string{{"a.png", "b.png"}, {"b.png", "c.png"}} {
		if err := st.BeginRun(fmt.Sprintf("run-%d", i), 3, 0); err != nil {
			t.Fatal(err)
		}
		now := time.Now().UTC()
		page, _ := st.UpsertEntity(types.TypeURL, "http://app.example.com/", now)
		if _, err := st.AddObservation(page.ID, types.Observation{Collector: "azhaq-http", Kind: "http", Payload: json.RawMessage(`{"status":200}`), ObservedAt: now}); err != nil {
			t.Fatal(err)
		}
		for _, img := range imgs {
			key := "http://app.example.com/img/" + img
			e, _ := st.UpsertEntity(types.TypeURL, key, now)
			_ = st.AddEdge(page.ID, e.ID, "FOUND", now)
			if _, err := st.AddObservation(page.ID, types.Observation{Collector: "azhaq-crawl", Kind: "url", Payload: json.RawMessage(fmt.Sprintf(`{"url":%q,"via":"js-string"}`, key)), ObservedAt: now}); err != nil {
				t.Fatal(err)
			}
		}
	}
	st.Close()
	got := 0
	for _, l := range reportLines(t, db, "-format", "jsonl") {
		if l["type"] == "folded" && l["class"] == "beyond-depth" {
			got = int(l["count"].(float64))
		}
	}
	if got != 3 {
		t.Errorf("beyond-depth folds %d hints after two runs of 2 (one shared), want the 3 distinct", got)
	}
}

// A site mapped twice into one workspace is hunted as it is after one run:
// the same rows, once each, with the same score and reasons.
func TestHuntListsARepeatedFindingOnce(t *testing.T) {
	site := everyKindSite()
	t.Cleanup(site.Close)
	t.Chdir(t.TempDir())
	one, two := filepath.Join(t.TempDir(), "one.db"), filepath.Join(t.TempDir(), "two.db")
	for _, db := range []string{one, two, two} {
		if _, _, code := runContract(t, "run", "-url", site.URL+"/", "-db", db, "-allow", "127.0.0.1", "-graphql", "-no-tech", "-no-paths", "-no-favicon", "-sources", "none", "-ledger", "off"); code != exitOK && code != exitPartial {
			t.Fatalf("exit %d", code)
		}
	}
	want, _ := huntShape(t, one)
	got, _ := huntShape(t, two)
	if len(want) < 4 {
		t.Fatalf("one run ranks %d rows", len(want))
	}
	for k, w := range want {
		if g := got[k]; g != strings.ReplaceAll(w, one, two) {
			t.Errorf("row %s\n one run:  %s\n two runs: %s", k, w, g)
		}
	}
	if len(got) != len(want) {
		t.Errorf("%d rows after two runs, %d after one", len(got), len(want))
	}
	out, _, err := captureBoth(t, func() error { return cmdHunt([]string{"-db", two, "-json", "-limit", "500"}) })
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]bool{}
	for _, r := range jsonLines(t, out) {
		k := fmt.Sprint(r["tier"], r["type"], r["key"])
		if keys[k] {
			t.Errorf("row %s listed twice", k)
		}
		keys[k] = true
	}
}
